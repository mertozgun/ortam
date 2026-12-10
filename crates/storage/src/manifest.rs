//! The manifest of a disk: for each 1 MiB slot, whether it is the base image's, all zeros, or a
//! chunk of a pack. A manifest is complete: it never refers to another one.
//!
//! The stored form is versioned (ADR 0024). A manifest object is a clear header and a sealed
//! body; the body is a table, compressed when that makes it smaller. A table has one encoding.
//! All integers are big-endian.
//!
//! ```text
//! object  magic "ORTAMMAN" | format version u16 | nonce [12] | sealed body
//! body    codec u8 | table length u32 | encoded table
//! table   slot bytes u32 | base SHA-256 [32] | base version length u8 | base version
//!         | slot count u32 | pack count u32
//!         | per pack, ids ascending: id [16] | nonce prefix [8] | chunks per object u8
//!           | stored bytes u64
//!         | per slot: 0 base, 1 zeros, 2 raw chunk, 3 zstd chunk
//!         | per chunk, in slot order: pack u32 | chunk number u32 | offset u32 | length u32
//! ```
//!
//! A chunk lies in the object `chunk number / chunks per object` of its pack, at `offset`,
//! `length` bytes long. Each pack says how many chunks its objects hold (1 to
//! `MAX_CHUNKS_PER_OBJECT`); whoever reads a pack takes the number from its entry.

use crate::chunk::{
    Codec, Encoder, MAX_SEALED_CHUNK_BYTES, MIN_SEALED_CHUNK_BYTES, NoncePrefix, SLOT_BYTES,
    SealedChunk, decode_exact,
};
use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use md5::Md5;
use ortam_proto::{MAX_CHUNKS_PER_OBJECT, UploadedManifestStats, valid_chunks_per_object};
use ortam_seal::TAG_BYTES;
use rand::RngCore;
use sha2::{Digest, Sha256};
use uuid::Uuid;

const MAGIC: &[u8; 8] = b"ORTAMMAN";
const FORMAT_VERSION: u16 = 1;
const HEADER_BYTES: usize = 8 + 2 + 12;
const BODY_PREFIX_BYTES: usize = 1 + 4;
const PACK_RECORD_BYTES: usize = 16 + 8 + 1 + 8;
const CHUNK_RECORD_BYTES: usize = 16;
const ZSTD_LEVEL: i32 = 1;

/// The largest disk a manifest describes: 1 TiB.
pub const MAX_SLOTS: usize = 1 << 20;
/// The most packs a manifest refers to. Saves fold small packs together to stay within it
/// (`compact.rs`; a disk has seldom more than 200), so what a restore point costs PostgreSQL, a
/// Start and GC stays bounded.
pub const MAX_PACKS: usize = 1024;

/// The longest table of a disk of at most `max_slots` slots.
fn max_table_bytes(max_slots: usize) -> usize {
    let base = 4 + 32 + 1 + usize::from(u8::MAX);
    base + 4 + 4 + MAX_PACKS * PACK_RECORD_BYTES + max_slots * (1 + CHUNK_RECORD_BYTES)
}

/// The largest manifest object of a disk of at most `max_slots` slots.
pub fn max_manifest_bytes(max_slots: usize) -> usize {
    HEADER_BYTES + BODY_PREFIX_BYTES + max_table_bytes(max_slots) + TAG_BYTES
}

/// The base image a disk is a change to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseRef {
    pub version: String,
    /// Of the raw image.
    pub sha256: [u8; 32],
}

impl BaseRef {
    pub fn new(version: &str, sha256_hex: &str) -> Result<Self> {
        let mut sha256 = [0u8; 32];
        hex::decode_to_slice(sha256_hex, &mut sha256)
            .with_context(|| format!("the SHA-256 of base image {version}"))?;
        Ok(Self { version: version.to_owned(), sha256 })
    }

    pub fn sha256_hex(&self) -> String {
        hex::encode(self.sha256)
    }
}

/// A pack a manifest refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackEntry {
    pub id: Uuid,
    pub nonce_prefix: NoncePrefix,
    /// How many chunks each of its objects holds; the last object may hold fewer.
    pub chunks_per_object: u32,
    /// The size of its objects together, dead chunks included.
    pub stored_bytes: u64,
}

/// Where the data of a slot is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkRef {
    /// Index into [`RootManifest::packs`].
    pub pack: u32,
    pub chunk_index: u32,
    pub offset: u32,
    pub length: u32,
    pub codec: Codec,
}

impl ChunkRef {
    /// The object of its pack that holds the chunk, for a pack of `chunks_per_object`.
    pub fn object_index(&self, chunks_per_object: u32) -> u32 {
        self.chunk_index / chunks_per_object
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    /// The base image's, which past its end is zeros.
    Base,
    Zero,
    Chunk(ChunkRef),
}

/// What a save found in a slot it read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadSlot {
    Zero(u32),
    Chunk(SealedChunk),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootManifest {
    pub base: BaseRef,
    /// Ascending by id; each is referred to by at least one slot.
    pub packs: Vec<PackEntry>,
    pub slots: Vec<Slot>,
}

impl RootManifest {
    /// The manifest of a disk of `slot_count` slots that is the base image, except for what
    /// `prev`, the manifest of an earlier and no larger state of the disk, says of it, except
    /// for what a save `read` since. The chunks in `read` are of `new_pack`.
    pub fn next(
        base: &BaseRef,
        slot_count: u32,
        prev: Option<&RootManifest>,
        new_pack: Option<PackEntry>,
        read: &[ReadSlot],
    ) -> Result<Self> {
        let (mut packs, mut slots) = match prev {
            Some(prev) => {
                ensure!(prev.base == *base, "the previous manifest is of another base image");
                ensure!(
                    prev.slots.len() <= slot_count as usize,
                    "the previous manifest is of a larger disk"
                );
                (prev.packs.clone(), prev.slots.clone())
            }
            None => (Vec::new(), Vec::new()),
        };
        slots.resize(slot_count as usize, Slot::Base);
        let new_index = packs.len() as u32;
        packs.extend(new_pack);
        for found in read {
            let (slot, now) = match *found {
                ReadSlot::Zero(slot) => (slot, Slot::Zero),
                ReadSlot::Chunk(c) => {
                    ensure!(new_pack.is_some(), "a chunk without a pack");
                    let chunk = ChunkRef {
                        pack: new_index,
                        chunk_index: c.chunk_index,
                        offset: c.offset,
                        length: c.length,
                        codec: c.codec,
                    };
                    (c.slot, Slot::Chunk(chunk))
                }
            };
            *slots.get_mut(slot as usize).context("a slot outside the disk")? = now;
        }
        let mut manifest = Self { base: base.clone(), packs, slots };
        manifest.tidy_packs();
        manifest.check()?;
        Ok(manifest)
    }

    /// Drops the packs no slot refers to and sorts the others.
    fn tidy_packs(&mut self) {
        let mut used = vec![false; self.packs.len()];
        for (_, chunk) in self.chunks() {
            used[chunk.pack as usize] = true;
        }
        let mut kept: Vec<u32> = (0..self.packs.len() as u32).filter(|&p| used[p as usize]).collect();
        kept.sort_by_key(|&p| self.packs[p as usize].id);
        let mut renumbered = vec![0u32; self.packs.len()];
        for (new, &old) in kept.iter().enumerate() {
            renumbered[old as usize] = new as u32;
        }
        self.packs = kept.iter().map(|&p| self.packs[p as usize]).collect();
        for slot in &mut self.slots {
            if let Slot::Chunk(chunk) = slot {
                chunk.pack = renumbered[chunk.pack as usize];
            }
        }
    }

    pub fn disk_bytes(&self) -> u64 {
        self.slots.len() as u64 * SLOT_BYTES as u64
    }

    /// Every slot that is a chunk, in slot order.
    pub fn chunks(&self) -> impl Iterator<Item = (u32, &ChunkRef)> {
        self.slots.iter().enumerate().filter_map(|(slot, s)| match s {
            Slot::Chunk(chunk) => Some((slot as u32, chunk)),
            Slot::Base | Slot::Zero => None,
        })
    }

    pub fn pack_ids(&self) -> impl Iterator<Item = Uuid> {
        self.packs.iter().map(|p| p.id)
    }

    /// What every table must satisfy, so that nothing a manifest says of a chunk can be
    /// impossible or say two things.
    fn check(&self) -> Result<()> {
        ensure!(
            (1..=usize::from(u8::MAX)).contains(&self.base.version.len()),
            "a base image version of {} bytes",
            self.base.version.len()
        );
        ensure!((1..=MAX_SLOTS).contains(&self.slots.len()), "a disk of {} slots", self.slots.len());
        ensure!(self.packs.len() <= MAX_PACKS, "{} packs, the most is {MAX_PACKS}", self.packs.len());
        ensure!(self.packs.is_sorted_by(|a, b| a.id < b.id), "packs out of order");
        for pack in &self.packs {
            ensure!(
                valid_chunks_per_object(pack.chunks_per_object),
                "pack {} of {} chunks per object, must be 1 to {MAX_CHUNKS_PER_OBJECT}",
                pack.id,
                pack.chunks_per_object
            );
        }

        let mut live = vec![0u64; self.packs.len()];
        let mut places = Vec::new();
        for (slot, chunk) in self.chunks() {
            let payload = (chunk.length as usize).checked_sub(TAG_BYTES);
            ensure!(
                payload.is_some_and(|payload| chunk.codec.allows(payload, SLOT_BYTES)),
                "slot {slot}: a {:?} chunk of {} bytes",
                chunk.codec,
                chunk.length
            );
            ensure!((chunk.chunk_index as usize) < MAX_SLOTS, "slot {slot}: chunk {}", chunk.chunk_index);
            let live = live.get_mut(chunk.pack as usize).context("a pack that is not listed")?;
            *live += u64::from(chunk.length);
            places.push((chunk.pack, chunk.chunk_index, chunk.offset, chunk.length));
        }
        for (pack, live) in self.packs.iter().zip(live) {
            ensure!(live > 0, "pack {} is not used", pack.id);
            ensure!(
                (live..=MAX_SLOTS as u64 * MAX_SEALED_CHUNK_BYTES as u64).contains(&pack.stored_bytes),
                "pack {} of {} bytes holds {live} in use",
                pack.id,
                pack.stored_bytes
            );
        }

        // Within an object, chunks follow each other without a gap. Chunks no slot refers to
        // any more leave a gap that can have held exactly them.
        places.sort_unstable();
        let mut before: Option<(u32, u32, u64)> = None;
        for (pack, chunk_index, offset, length) in places {
            let k = self.packs[pack as usize].chunks_per_object;
            let (object, position) = (chunk_index / k, u64::from(chunk_index % k));
            let (next_position, end) = match before {
                Some((p, chunk, end)) if (p, chunk / k) == (pack, object) => {
                    ensure!(chunk != chunk_index, "chunk {chunk} of a pack is in two slots");
                    (u64::from(chunk % k) + 1, end)
                }
                _ => (0, 0),
            };
            let skipped = position - next_position;
            let possible = end + skipped * MIN_SEALED_CHUNK_BYTES as u64
                ..=end + skipped * MAX_SEALED_CHUNK_BYTES as u64;
            ensure!(
                possible.contains(&u64::from(offset)),
                "chunk {chunk_index} of a pack cannot be at {offset}"
            );
            let end = u64::from(offset) + u64::from(length);
            ensure!(
                end <= self.packs[pack as usize].stored_bytes,
                "chunk {chunk_index} of a pack ends at {end}, after the pack"
            );
            before = Some((pack, chunk_index, end));
        }
        Ok(())
    }

    fn encode(&self) -> Result<Vec<u8>> {
        self.check()?;
        let mut table = Vec::new();
        table.extend_from_slice(&(SLOT_BYTES as u32).to_be_bytes());
        table.extend_from_slice(&self.base.sha256);
        table.push(u8::try_from(self.base.version.len())?);
        table.extend_from_slice(self.base.version.as_bytes());
        table.extend_from_slice(&u32::try_from(self.slots.len())?.to_be_bytes());
        table.extend_from_slice(&u32::try_from(self.packs.len())?.to_be_bytes());
        for pack in &self.packs {
            table.extend_from_slice(pack.id.as_bytes());
            table.extend_from_slice(&pack.nonce_prefix);
            table.push(u8::try_from(pack.chunks_per_object)?);
            table.extend_from_slice(&pack.stored_bytes.to_be_bytes());
        }
        table.extend(self.slots.iter().map(|slot| match slot {
            Slot::Base => 0,
            Slot::Zero => 1,
            Slot::Chunk(chunk) => 2 + chunk.codec.byte(),
        }));
        for (_, chunk) in self.chunks() {
            for number in [chunk.pack, chunk.chunk_index, chunk.offset, chunk.length] {
                table.extend_from_slice(&number.to_be_bytes());
            }
        }
        Ok(table)
    }

    /// Reads a table. Counts are checked against what is there before anything is allocated.
    fn decode(table: &[u8], max_slots: usize) -> Result<Self> {
        let mut rest = Fields(table);
        let slot_bytes = rest.u32()?;
        ensure!(slot_bytes as usize == SLOT_BYTES, "slots of {slot_bytes} bytes");
        let sha256 = rest.array()?;
        let version_len = usize::from(rest.array::<1>()?[0]);
        let version = std::str::from_utf8(rest.take(version_len)?)
            .context("the base image version is not text")?
            .to_owned();
        let slot_count = rest.u32()? as usize;
        ensure!(slot_count <= max_slots, "{slot_count} slots, the disk has at most {max_slots}");
        let pack_count = rest.u32()? as usize;
        ensure!(pack_count <= MAX_PACKS, "{pack_count} packs, the most is {MAX_PACKS}");
        let mut pack_records = Fields(rest.take(pack_count * PACK_RECORD_BYTES)?);
        let mut packs = Vec::with_capacity(pack_count);
        for _ in 0..pack_count {
            packs.push(PackEntry {
                id: Uuid::from_bytes(pack_records.array()?),
                nonce_prefix: pack_records.array()?,
                chunks_per_object: u32::from(pack_records.array::<1>()?[0]),
                stored_bytes: u64::from_be_bytes(pack_records.array()?),
            });
        }
        let kinds = rest.take(slot_count)?;
        let mut slots = Vec::with_capacity(slot_count);
        for &kind in kinds {
            slots.push(match kind {
                0 => Slot::Base,
                1 => Slot::Zero,
                _ => Slot::Chunk(ChunkRef {
                    codec: Codec::from_byte(kind - 2).with_context(|| format!("slot kind {kind}"))?,
                    pack: rest.u32()?,
                    chunk_index: rest.u32()?,
                    offset: rest.u32()?,
                    length: rest.u32()?,
                }),
            });
        }
        ensure!(rest.0.is_empty(), "{} bytes after the table", rest.0.len());
        let manifest = Self { base: BaseRef { version, sha256 }, packs, slots };
        manifest.check()?;
        Ok(manifest)
    }
}

/// Reads fields off the front of a byte string.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let Some((taken, rest)) = self.0.split_at_checked(n) else {
            bail!("the manifest ends early");
        };
        self.0 = rest;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into()?)
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }
}

/// Binds the header, the manifest's id and the base image, and not the Sandbox: Sandboxes cloned
/// from a Snapshot share its restore point, and with it this manifest.
fn aad(header: &[u8], manifest_id: Uuid, base: &BaseRef) -> Vec<u8> {
    let mut aad = b"ortam:manifest:".to_vec();
    aad.extend_from_slice(header);
    aad.extend_from_slice(manifest_id.as_bytes());
    aad.extend_from_slice(&base.sha256);
    aad.extend_from_slice(base.version.as_bytes());
    aad
}

/// The object that stores `manifest`, sealed under the manifest's own key.
pub fn seal_manifest(
    manifest: &RootManifest,
    manifest_id: Uuid,
    key: &[u8; 32],
) -> Result<(Bytes, UploadedManifestStats)> {
    let table = manifest.encode()?;
    let mut encoder = Encoder::new(ZSTD_LEVEL)?;
    let (codec, encoded) = encoder.encode(&table)?;
    let mut body = Vec::with_capacity(BODY_PREFIX_BYTES + encoded.len());
    body.push(codec.byte());
    body.extend_from_slice(&u32::try_from(table.len())?.to_be_bytes());
    body.extend_from_slice(encoded);

    // Random, so that two manifests sealed under one key (a request executed twice) differ.
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let mut object = Vec::with_capacity(HEADER_BYTES + body.len() + TAG_BYTES);
    object.extend_from_slice(MAGIC);
    object.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
    object.extend_from_slice(&nonce);
    let aad = aad(&object, manifest_id, &manifest.base);
    ortam_seal::seal_append(key, &nonce, &aad, &body, &mut object).context("seal manifest")?;

    let stats = UploadedManifestStats {
        size_bytes: object.len() as u64,
        sha256_hex: hex::encode(Sha256::digest(&object)),
        md5_hex: hex::encode(Md5::digest(&object)),
    };
    Ok((Bytes::from(object), stats))
}

/// Opens the manifest object `object` of a disk of at most `max_slots` slots on `base`: checks
/// its SHA-256, its format, its authenticity under its id and `base`, and everything a table must
/// satisfy. It allocates no more than such a disk's manifest can need.
pub fn open_manifest(
    object: &[u8],
    expected_sha256: &str,
    manifest_id: Uuid,
    base: &BaseRef,
    key: &[u8; 32],
    max_slots: usize,
) -> Result<RootManifest> {
    ensure!(
        object.len() <= max_manifest_bytes(max_slots),
        "a manifest of {} bytes for a disk of at most {max_slots} slots",
        object.len()
    );
    let actual_sha = hex::encode(Sha256::digest(object));
    if !actual_sha.eq_ignore_ascii_case(expected_sha256) {
        bail!("manifest sha256 mismatch: expected {expected_sha256}, got {actual_sha}");
    }
    let (header, sealed) = object.split_at_checked(HEADER_BYTES).context("not a manifest: too short")?;
    let mut fields = Fields(header);
    ensure!(fields.take(MAGIC.len())? == MAGIC, "not a manifest");
    let version = u16::from_be_bytes(fields.array()?);
    ensure!(version == FORMAT_VERSION, "manifest format {version}, this build reads {FORMAT_VERSION}");
    let nonce = fields.array()?;
    let body = ortam_seal::open(key, &nonce, &aad(header, manifest_id, base), sealed)
        .context("manifest AEAD authentication failed")?;

    let mut fields = Fields(&body);
    let codec = fields.array::<1>()?[0];
    let codec = Codec::from_byte(codec).with_context(|| format!("manifest codec {codec}"))?;
    let table_len = fields.u32()? as usize;
    ensure!(table_len <= max_table_bytes(max_slots), "a manifest table of {table_len} bytes");
    let mut table = vec![0u8; table_len];
    decode_exact(codec, fields.0, &mut table).context("decode the manifest table")?;
    let manifest = RootManifest::decode(&table, max_slots)?;
    ensure!(manifest.base == *base, "the manifest is of another base image");
    Ok(manifest)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ortam_proto::DEFAULT_CHUNKS_PER_OBJECT;
    use rand::{Rng, SeedableRng, rngs::StdRng, seq::SliceRandom};

    pub(crate) fn base() -> BaseRef {
        BaseRef::new("ubuntu-24.04-0123456789ab", &"0123456789abcdef".repeat(4)).unwrap()
    }

    /// A manifest as a series of saves leaves it: each save rewrites some random slots in a pack
    /// of its own, and some slots to zeros.
    pub(crate) fn saved_manifest(rng: &mut StdRng, slot_count: u32, saves: usize) -> RootManifest {
        let mut manifest = RootManifest::next(&base(), slot_count, None, None, &[]).unwrap();
        for _ in 0..saves {
            let touched = rng.gen_range(1..=slot_count.min(40));
            let mut read = Vec::new();
            let mut pack = PackWriter::new(rng.r#gen());
            let mut slots: Vec<u32> = (0..slot_count).collect();
            slots.shuffle(rng);
            for &slot in &slots[..touched as usize] {
                if rng.gen_bool(0.2) {
                    read.push(ReadSlot::Zero(slot));
                } else {
                    read.push(ReadSlot::Chunk(pack.chunk(rng, slot)));
                }
            }
            let entry = (pack.stored > 0).then(|| pack.entry());
            manifest =
                RootManifest::next(&base(), slot_count, Some(&manifest), entry, &read).unwrap();
        }
        manifest
    }

    /// Lays out chunks as a pack upload does, without sealing anything.
    pub(crate) struct PackWriter {
        pub id: Uuid,
        chunks_per_object: u32,
        next: u32,
        offset: u32,
        pub stored: u64,
    }

    impl PackWriter {
        pub fn new(id: u128) -> Self {
            Self::of(id, DEFAULT_CHUNKS_PER_OBJECT)
        }

        /// A pack whose objects hold `chunks_per_object` chunks.
        pub fn of(id: u128, chunks_per_object: u32) -> Self {
            Self { id: Uuid::from_u128(id), chunks_per_object, next: 0, offset: 0, stored: 0 }
        }

        pub fn chunk(&mut self, rng: &mut StdRng, slot: u32) -> SealedChunk {
            let raw = rng.gen_bool(0.3);
            self.sized(slot, if raw { MAX_SEALED_CHUNK_BYTES as u32 } else { rng.gen_range(17..1_048_592) })
        }

        pub fn sized(&mut self, slot: u32, length: u32) -> SealedChunk {
            let raw = length == MAX_SEALED_CHUNK_BYTES as u32;
            if self.next.is_multiple_of(self.chunks_per_object) {
                self.offset = 0;
            }
            let chunk = SealedChunk {
                slot,
                chunk_index: self.next,
                offset: self.offset,
                length,
                codec: if raw { Codec::Raw } else { Codec::Zstd },
            };
            self.next += 1;
            self.offset += length;
            self.stored += u64::from(length);
            chunk
        }

        pub fn entry(&self) -> PackEntry {
            PackEntry {
                id: self.id,
                nonce_prefix: [7; 8],
                chunks_per_object: self.chunks_per_object,
                stored_bytes: self.stored,
            }
        }
    }

    fn sha(object: &[u8]) -> String {
        hex::encode(Sha256::digest(object))
    }

    /// A manifest object around any body, authentic under `key`.
    fn object_around(body: &[u8], id: Uuid, key: &[u8; 32]) -> Vec<u8> {
        let mut object = MAGIC.to_vec();
        object.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
        object.extend_from_slice(&[3; 12]);
        let aad = aad(&object, id, &base());
        ortam_seal::seal_append(key, &[3; 12], &aad, body, &mut object).unwrap();
        object
    }

    #[test]
    fn next_applies_a_save_to_the_previous_manifest() {
        let chunk = |slot, chunk_index, offset| SealedChunk {
            slot,
            chunk_index,
            offset,
            length: 100,
            codec: Codec::Zstd,
        };
        let entry = |id, stored_bytes| PackEntry {
            id: Uuid::from_u128(id),
            nonce_prefix: [id as u8; 8],
            chunks_per_object: DEFAULT_CHUNKS_PER_OBJECT,
            stored_bytes,
        };
        let read = [
            ReadSlot::Chunk(chunk(1, 0, 0)),
            ReadSlot::Chunk(chunk(2, 1, 100)),
            ReadSlot::Zero(3),
        ];
        let first = RootManifest::next(&base(), 5, None, Some(entry(9, 200)), &read).unwrap();
        let at = |pack, chunk_index, offset| {
            Slot::Chunk(ChunkRef { pack, chunk_index, offset, length: 100, codec: Codec::Zstd })
        };
        let expected = vec![Slot::Base, at(0, 0, 0), at(0, 1, 100), Slot::Zero, Slot::Base];
        assert_eq!(first.slots, expected);
        assert_eq!(first.disk_bytes(), 5 << 20);

        // A larger disk; a pack that sorts before the first one; a slot of every kind replaced.
        let read = [
            ReadSlot::Zero(1),
            ReadSlot::Chunk(chunk(3, 0, 0)),
            ReadSlot::Chunk(chunk(6, 1, 100)),
        ];
        let second =
            RootManifest::next(&base(), 7, Some(&first), Some(entry(2, 200)), &read).unwrap();
        let expected = vec![
            Slot::Base,
            Slot::Zero,
            at(1, 1, 100),
            at(0, 0, 0),
            Slot::Base,
            Slot::Base,
            at(0, 1, 100),
        ];
        assert_eq!(second.slots, expected);
        assert_eq!(second.packs, vec![entry(2, 200), entry(9, 200)]);

        // The last chunk of a pack replaced: the pack is not referred to any more.
        let third = RootManifest::next(&base(), 7, Some(&second), None, &[ReadSlot::Zero(2)]).unwrap();
        assert_eq!(third.packs, vec![entry(2, 200)]);
        assert_eq!(third.slots[3], at(0, 0, 0));

        assert!(RootManifest::next(&base(), 6, Some(&second), None, &[]).is_err(), "smaller disk");
        assert!(RootManifest::next(&base(), 7, None, None, &[ReadSlot::Zero(7)]).is_err());
        assert!(RootManifest::next(&base(), 7, None, None, &[ReadSlot::Chunk(chunk(1, 0, 0))]).is_err());
        for other in [
            BaseRef { version: "other".into(), ..base() },
            BaseRef { sha256: [0; 32], ..base() },
        ] {
            assert!(RootManifest::next(&other, 7, Some(&second), None, &[]).is_err());
        }
    }

    #[test]
    fn any_saved_manifest_comes_back_the_same_and_its_table_has_one_encoding() {
        let mut rng = StdRng::seed_from_u64(1);
        for round in 0..60 {
            let slots = rng.gen_range(1..300);
            let manifest = saved_manifest(&mut rng, slots, round % 12);
            let table = manifest.encode().unwrap();
            let decoded = RootManifest::decode(&table, MAX_SLOTS).unwrap();
            assert_eq!(decoded, manifest);
            assert_eq!(decoded.encode().unwrap(), table);

            let (id, key) = (Uuid::new_v4(), [round as u8; 32]);
            let (object, stats) = seal_manifest(&manifest, id, &key).unwrap();
            assert_eq!((stats.size_bytes, &stats.sha256_hex), (object.len() as u64, &sha(&object)));
            let open = |base: &BaseRef, id, key, max_slots| {
                open_manifest(&object, &stats.sha256_hex, id, base, key, max_slots)
            };
            assert_eq!(open(&base(), id, &key, slots as usize).unwrap(), manifest);
            assert!(open(&base(), id, &key, slots as usize - 1).is_err());
            assert!(open(&base(), Uuid::new_v4(), &key, MAX_SLOTS).is_err());
            assert!(open(&base(), id, &[0xFF; 32], MAX_SLOTS).is_err());
            let other_hash = BaseRef { sha256: [1; 32], ..base() };
            assert!(open(&other_hash, id, &key, MAX_SLOTS).is_err());
            let other_version = BaseRef { version: "ubuntu-24.04-0123456789ac".into(), ..base() };
            assert!(open(&other_version, id, &key, MAX_SLOTS).is_err());
        }
    }

    /// Whatever bytes a table consists of: refused, or exactly the one encoding of what it means.
    #[test]
    fn a_changed_cut_or_extended_table_is_refused_or_means_exactly_what_it_says() {
        let mut rng = StdRng::seed_from_u64(2);
        for _ in 0..20 {
            let slots = rng.gen_range(1..40);
            let manifest = saved_manifest(&mut rng, slots, 4);
            let table = manifest.encode().unwrap();
            for cut in 0..table.len() {
                assert!(RootManifest::decode(&table[..cut], MAX_SLOTS).is_err(), "cut at {cut}");
            }
            assert!(RootManifest::decode(&[&table[..], &[0]].concat(), MAX_SLOTS).is_err());
            for _ in 0..400 {
                let mut changed = table.clone();
                for _ in 0..rng.gen_range(1..4) {
                    let at = rng.gen_range(0..changed.len());
                    changed[at] = if rng.gen_bool(0.5) { rng.r#gen() } else { changed[at] ^ (1 << rng.gen_range(0..8)) };
                }
                if let Ok(decoded) = RootManifest::decode(&changed, MAX_SLOTS) {
                    assert_eq!(decoded.encode().unwrap(), changed);
                }
            }
        }
    }

    #[test]
    fn counts_larger_than_what_is_there_are_refused_before_anything_is_allocated() {
        let table = saved_manifest(&mut StdRng::seed_from_u64(3), 8, 2).encode().unwrap();
        let counts_at = 4 + 32 + 1 + base().version.len();
        for (at, what) in [(counts_at, "slots"), (counts_at + 4, "packs")] {
            for huge in [u32::MAX, 1 << 30, MAX_SLOTS as u32 + 1] {
                let mut changed = table.clone();
                changed[at..at + 4].copy_from_slice(&huge.to_be_bytes());
                assert!(RootManifest::decode(&changed, MAX_SLOTS).is_err(), "{huge} {what}");
            }
            let mut none = table.clone();
            none[at..at + 4].copy_from_slice(&0u32.to_be_bytes());
            assert!(RootManifest::decode(&none, MAX_SLOTS).is_err(), "no {what}");
        }
    }

    /// Each rule of the table on its own: a manifest that breaks only that one is refused, by the
    /// encoder and therefore by the decoder, which apply the same check.
    #[test]
    fn every_rule_of_a_table_is_enforced() {
        // Chunks per object: `k` is an object's first chunk after the first object, `last` its last.
        let (k, last) = (8, 7);
        let packed = |id: u128, chunks_per_object, stored_bytes| PackEntry {
            id: Uuid::from_u128(id),
            nonce_prefix: [0; 8],
            chunks_per_object,
            stored_bytes,
        };
        let pack = |id: u128, stored_bytes| packed(id, k, stored_bytes);
        let chunk = |pack, chunk_index, offset, length, codec| {
            Slot::Chunk(ChunkRef { pack, chunk_index, offset, length, codec })
        };
        let zstd = |chunk_index, offset, length| chunk(0, chunk_index, offset, length, Codec::Zstd);
        let check = |packs: &[PackEntry], slots: &[Slot]| {
            RootManifest { base: base(), packs: packs.to_vec(), slots: slots.to_vec() }.check()
        };
        let (most, raw) = (MAX_SEALED_CHUNK_BYTES as u32, MAX_SEALED_CHUNK_BYTES as u32);
        let full = u64::from(most) * u64::from(k);

        check(&[pack(1, 200)], &[zstd(0, 0, 100), zstd(1, 100, 100)]).unwrap();
        check(&[], &[Slot::Base]).unwrap();
        // Packs: ascending, listed once, used, as large as what is used of them, not endless.
        let two = [zstd(0, 0, 100), chunk(1, 0, 0, 100, Codec::Zstd)];
        check(&[pack(1, 100), pack(2, 100)], &two).unwrap();
        assert!(check(&[pack(2, 100), pack(1, 100)], &two).is_err());
        assert!(check(&[pack(1, 100), pack(1, 100)], &two).is_err());
        assert!(check(&[pack(1, 100)], &two).is_err());
        assert!(check(&[pack(1, 100), pack(2, 100), pack(3, 100)], &two).is_err());
        assert!(check(&[pack(1, 99), pack(2, 100)], &two).is_err());
        let most_stored = MAX_SLOTS as u64 * u64::from(most);
        check(&[pack(1, most_stored)], &two[..1]).unwrap();
        assert!(check(&[pack(1, most_stored + 1)], &two[..1]).is_err());
        check(&[pack(1, 1100)], &[zstd(7, 1000, 100)]).unwrap();
        assert!(check(&[pack(1, 1099)], &[zstd(7, 1000, 100)]).is_err(), "ends after its pack");
        // Lengths: a raw chunk has one, a compressed one is shorter and not empty.
        for (codec, length, fine) in [
            (Codec::Raw, raw, true),
            (Codec::Raw, raw - 1, false),
            (Codec::Raw, raw + 1, false),
            (Codec::Zstd, raw - 1, true),
            (Codec::Zstd, raw, false),
            (Codec::Zstd, 17, true),
            (Codec::Zstd, 16, false),
            (Codec::Zstd, 0, false),
            (Codec::Zstd, u32::MAX, false),
        ] {
            let slots = [chunk(0, 0, 0, length, codec)];
            assert_eq!(check(&[pack(1, full)], &slots).is_ok(), fine, "{codec:?} {length}");
        }
        // Places: the first chunk of an object at its start, the next right after it, and
        // after n chunks that are not in use any more, where n chunks can have ended.
        for (slots, fine) in [
            (vec![zstd(0, 1, 100)], false),
            (vec![zstd(k, 0, 100)], true),
            (vec![zstd(k, 1, 100)], false),
            (vec![zstd(1, 16, 100)], false),
            (vec![zstd(1, 17, 100)], true),
            (vec![zstd(1, most, 100)], true),
            (vec![zstd(1, most + 1, 100)], false),
            (vec![zstd(last, last * 17, 100)], true),
            (vec![zstd(last, last * 17 - 1, 100)], false),
            (vec![chunk(0, last, last * most, raw, Codec::Raw)], true),
            (vec![chunk(0, last, last * most + 1, raw, Codec::Raw)], false),
            (vec![zstd(0, 0, 100), zstd(1, 99, 100)], false),
            (vec![zstd(0, 0, 100), zstd(1, 101, 100)], false),
            (vec![zstd(0, 0, 100), zstd(2, 117, 100)], true),
            (vec![zstd(0, 0, 100), zstd(2, 116, 100)], false),
            (vec![zstd(0, 0, 100), zstd(2, 100 + most, 100)], true),
            (vec![zstd(0, 0, 100), zstd(2, 101 + most, 100)], false),
            (vec![zstd(0, 0, 100), zstd(7, 100, 100)], false),
            (vec![zstd(1, 100, 100), zstd(0, 0, 100)], true),
            (vec![zstd(0, 0, 100), zstd(0, 0, 100)], false),
            (vec![zstd(last, last * 17 + 1000, 100), zstd(k, 0, 100)], true),
            (vec![zstd(last, last * 17 + 1000, 100), zstd(k, last * 17 + 1100, 100)], false),
            (vec![zstd(MAX_SLOTS as u32 - 1, 1000, 100)], true),
            (vec![zstd(MAX_SLOTS as u32, 1000, 100)], false),
            (vec![zstd(u32::MAX, 1000, 100)], false),
        ] {
            assert_eq!(check(&[pack(1, full)], &slots).is_ok(), fine, "{slots:?}");
        }
        // Chunks per object: 1 to the most, and the places in each pack by its own number.
        for (chunks_per_object, fine) in
            [(0, false), (1, true), (MAX_CHUNKS_PER_OBJECT, true), (MAX_CHUNKS_PER_OBJECT + 1, false)]
        {
            let packs = [packed(1, chunks_per_object, 100)];
            assert_eq!(check(&packs, &[zstd(0, 0, 100)]).is_ok(), fine, "{chunks_per_object} chunks per object");
        }
        let mixed = |slots: &[Slot]| check(&[packed(1, 4, full), packed(2, 16, full)], slots);
        // Chunk 4 starts an object of a pack of 4 chunks per object, not of one of 16; chunk 16
        // starts one of 16, and chunk 3 is the last of an object of 4.
        mixed(&[zstd(4, 0, 100), chunk(1, 15, 15 * 17, 100, Codec::Zstd)]).unwrap();
        assert!(mixed(&[zstd(4, 0, 100), chunk(1, 4, 0, 100, Codec::Zstd)]).is_err());
        assert!(mixed(&[zstd(3, 0, 100), chunk(1, 16, 0, 100, Codec::Zstd)]).is_err());
        mixed(&[zstd(3, 3 * 17, 100), chunk(1, 16, 0, 100, Codec::Zstd)]).unwrap();
        // Sizes of the disk, of the pack table and of the base image's name.
        assert!(check(&[], &[]).is_err());
        check(&[], &vec![Slot::Zero; MAX_SLOTS]).unwrap();
        assert!(check(&[], &vec![Slot::Zero; MAX_SLOTS + 1]).is_err());
        let many = |n: u32| {
            let packs: Vec<_> = (0..n).map(|p| pack(u128::from(p), 100)).collect();
            let slots: Vec<_> = (0..n).map(|p| chunk(p, 0, 0, 100, Codec::Zstd)).collect();
            check(&packs, &slots)
        };
        many(MAX_PACKS as u32).unwrap();
        assert!(many(MAX_PACKS as u32 + 1).is_err());
        for (version, fine) in [("", false), ("v", true), (&"v".repeat(255), true), (&"v".repeat(256), false)] {
            let named = BaseRef { version: version.into(), ..base() };
            let manifest = RootManifest { base: named, packs: vec![], slots: vec![Slot::Base] };
            assert_eq!(manifest.encode().is_ok(), fine, "{} bytes", version.len());
        }
    }

    #[test]
    fn an_object_is_refused_for_its_format_its_size_its_hash_and_its_encoding() {
        let (id, key) = (Uuid::new_v4(), [0x42u8; 32]);
        let manifest = saved_manifest(&mut StdRng::seed_from_u64(4), 64, 3);
        let table = manifest.encode().unwrap();
        let open = |object: &[u8]| {
            open_manifest(object, &sha(object), id, &base(), &key, 64).map_err(|e| format!("{e:#}"))
        };
        let body = |codec: u8, table_len: u32, payload: &[u8]| {
            [&[codec][..], &table_len.to_be_bytes(), payload].concat()
        };
        let sealed = |codec, table_len, payload: &[u8]| object_around(&body(codec, table_len, payload), id, &key);
        let len = table.len() as u32;
        let compressed = zstd::bulk::compress(&table, 1).unwrap();

        let good = sealed(0, len, &table);
        assert_eq!(open(&good).unwrap(), manifest);
        assert_eq!(open(&sealed(1, len, &compressed)).unwrap(), manifest);
        assert!(open(&sealed(2, len, &table)).unwrap_err().contains("codec 2"));
        for wrong in [len - 1, len + 1, 0] {
            assert!(open(&sealed(0, wrong, &table)).is_err());
            assert!(open(&sealed(1, wrong, &compressed)).is_err());
        }
        // A small object that would decode to far more than such a disk's table.
        let bomb = zstd::bulk::compress(&vec![0u8; 16 << 20], 3).unwrap();
        assert!(open(&sealed(1, 16 << 20, &bomb)).unwrap_err().contains("table of"));
        assert!(open(&sealed(1, len, &bomb)).is_err());
        // Padded: a frame, then one that decodes to nothing.
        let skippable = [0x50, 0x2a, 0x4d, 0x18, 4, 0, 0, 0, 1, 2, 3, 4];
        assert!(open(&sealed(1, len, &[&compressed[..], &skippable].concat())).is_err());
        assert!(open(&object_around(&[0, 0, 0], id, &key)).is_err());

        // The header: magic, version, nonce; each is authenticated too.
        let mut other = good.clone();
        other[0] ^= 1;
        assert!(open(&other).unwrap_err().contains("not a manifest"));
        let mut newer = good.clone();
        newer[9] = 2;
        assert!(open(&newer).unwrap_err().contains("format 2"));
        for at in 10..good.len() {
            let mut changed = good.clone();
            changed[at] ^= 0x80;
            assert!(open(&changed).unwrap_err().contains("authentication"), "byte {at}");
        }
        for cut in 0..40 {
            assert!(open(&good[..cut]).is_err());
        }
        assert!(open_manifest(&good, &"0".repeat(64), id, &base(), &key, 64).is_err());
        let large = vec![0u8; max_manifest_bytes(64) + 1];
        assert!(open(&large).unwrap_err().contains("at most 64 slots"));

        // Two seals under one key never share a nonce.
        let objects: Vec<_> =
            (0..3).map(|_| seal_manifest(&manifest, id, &key).unwrap().0).collect();
        assert!(objects[0][10..22] != objects[1][10..22] && objects[1][10..22] != objects[2][10..22]);
    }

    /// The stored format: these bytes must never change within a format version.
    #[test]
    fn the_bytes_of_a_table() {
        let mut manifest = saved_manifest(&mut StdRng::seed_from_u64(5), 1, 0);
        manifest.base = BaseRef { version: "b-1".into(), sha256: [0xAB; 32] };
        manifest.packs = vec![PackEntry {
            id: Uuid::from_u128(0x0102030405060708090a0b0c0d0e0f10),
            nonce_prefix: [0xCD; 8],
            chunks_per_object: 12,
            stored_bytes: 0x0203,
        }];
        manifest.slots = vec![
            Slot::Base,
            Slot::Chunk(ChunkRef { pack: 0, chunk_index: 12, offset: 0, length: 0x40, codec: Codec::Zstd }),
            Slot::Zero,
        ];
        let mut expected = vec![0, 0x10, 0, 0];
        expected.extend([0xAB; 32]);
        expected.extend([3, b'b', b'-', b'1', 0, 0, 0, 3, 0, 0, 0, 1]);
        expected.extend(1u8..=16);
        expected.extend([0xCD; 8]);
        expected.extend([12]);
        expected.extend([0, 0, 0, 0, 0, 0, 2, 3]);
        expected.extend([0, 3, 1]);
        expected.extend([0, 0, 0, 0]);
        expected.extend([0, 0, 0, 12]);
        expected.extend([0, 0, 0, 0, 0, 0, 0, 0x40]);
        assert_eq!(manifest.encode().unwrap(), expected);

        let id = Uuid::from_u128(0x0102030405060708090a0b0c0d0e0f10);
        let mut aad_bytes = b"ortam:manifest:".to_vec();
        aad_bytes.extend([1, 2, 3]);
        aad_bytes.extend(1u8..=16);
        aad_bytes.extend([0xAB; 32]);
        aad_bytes.extend(b"b-1");
        assert_eq!(aad(&[1, 2, 3], id, &manifest.base), aad_bytes);
        let (object, _) = seal_manifest(&manifest, id, &[1; 32]).unwrap();
        assert_eq!(&object[..10], b"ORTAMMAN\x00\x01");
    }

    /// The largest manifest there is: a fully written 1 TiB disk, its chunks spread over as many
    /// packs as a manifest can refer to, every record different.
    #[test]
    fn a_full_1_tib_disk_fits() {
        let mut rng = StdRng::seed_from_u64(6);
        // Packs of every number of chunks per object.
        let mut packs: Vec<PackWriter> = (0..MAX_PACKS as u128)
            .map(|id| PackWriter::of(id, 1 + id as u32 % MAX_CHUNKS_PER_OBJECT))
            .collect();
        let mut slots = Vec::with_capacity(MAX_SLOTS);
        for slot in 0..MAX_SLOTS as u32 {
            let pack = rng.gen_range(0..MAX_PACKS);
            let c = packs[pack].chunk(&mut rng, slot);
            slots.push(Slot::Chunk(ChunkRef {
                pack: pack as u32,
                chunk_index: c.chunk_index,
                offset: c.offset,
                length: c.length,
                codec: c.codec,
            }));
        }
        let manifest = RootManifest {
            base: BaseRef { version: "v".repeat(255), ..base() },
            packs: packs.iter().map(PackWriter::entry).collect(),
            slots,
        };
        assert_eq!(manifest.disk_bytes(), 1 << 40);
        let table = manifest.encode().unwrap();
        assert_eq!(table.len(), max_table_bytes(MAX_SLOTS));
        let key = [1u8; 32];
        let (object, stats) = seal_manifest(&manifest, Uuid::nil(), &key).unwrap();
        println!("1 TiB: table {} bytes, object {} bytes", table.len(), object.len());
        assert!(object.len() <= max_manifest_bytes(MAX_SLOTS));
        assert!(object.len() <= crate::s3::MAX_OBJECT_GET_BYTES);
        let opened =
            open_manifest(&object, &stats.sha256_hex, Uuid::nil(), &manifest.base, &key, MAX_SLOTS);
        assert!(opened.unwrap() == manifest);
    }
}
