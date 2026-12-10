//! One stored chunk: a 1 MiB slot of a disk, compressed when that makes it smaller, then sealed
//! with AES-256-GCM under its pack's key (ADR 0024). Where a chunk lies and how it was encoded is
//! in the manifest; the chunk authenticates it.

use crate::block_source::SlotBuf;
use anyhow::{Context, Result, bail, ensure};
use ortam_proto::{GRANULE_BYTES, MAX_CHUNKS_PER_OBJECT};
use ortam_seal::TAG_BYTES;
use rand::RngCore;
use std::sync::LazyLock;
use tokio::sync::Semaphore;
use uuid::Uuid;
use zeroize::Zeroizing;

/// The bytes of a slot, and of a chunk before it is encoded.
pub const SLOT_BYTES: usize = GRANULE_BYTES as usize;
/// The longest a sealed chunk can be, and the length of every one that is stored raw.
pub const MAX_SEALED_CHUNK_BYTES: usize = SLOT_BYTES + TAG_BYTES;
/// The shortest a sealed chunk can be: one byte of payload.
pub const MIN_SEALED_CHUNK_BYTES: usize = 1 + TAG_BYTES;
/// The longest an object of any pack can be: `MAX_CHUNKS_PER_OBJECT` chunks stored raw.
pub const MAX_OBJECT_BYTES: usize = max_object_bytes(MAX_CHUNKS_PER_OBJECT);
// Every object is read whole by one GET.
const _: () = assert!(MAX_OBJECT_BYTES <= crate::s3::MAX_OBJECT_GET_BYTES);

/// The longest an object of `chunks_per_object` chunks can be: all of them stored raw.
pub const fn max_object_bytes(chunks_per_object: u32) -> usize {
    chunks_per_object as usize * MAX_SEALED_CHUNK_BYTES
}
/// Why 1: ADR 0024.
const ZSTD_LEVEL: i32 = 1;

/// How a payload was encoded before it was sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    Raw,
    Zstd,
}

impl Codec {
    pub(crate) fn byte(self) -> u8 {
        match self {
            Self::Raw => 0,
            Self::Zstd => 1,
        }
    }

    pub(crate) fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Raw),
            1 => Some(Self::Zstd),
            _ => None,
        }
    }

    /// Whether a payload of this codec can be `payload` bytes long when it decodes to `raw`:
    /// what compression does not make smaller is stored raw.
    pub(crate) fn allows(self, payload: usize, raw: usize) -> bool {
        match self {
            Self::Raw => payload == raw,
            Self::Zstd => (1..raw).contains(&payload),
        }
    }
}

/// Compresses payloads, and leaves those that get no smaller as they are.
pub(crate) struct Encoder {
    zstd: zstd::bulk::Compressor<'static>,
    compressed: Vec<u8>,
}

impl Encoder {
    pub(crate) fn new(level: i32) -> Result<Self> {
        Ok(Self {
            zstd: zstd::bulk::Compressor::new(level).context("set up zstd")?,
            compressed: Vec::new(),
        })
    }

    pub(crate) fn encode<'a>(&'a mut self, raw: &'a [u8]) -> Result<(Codec, &'a [u8])> {
        self.compressed.clear();
        self.compressed.reserve(zstd::zstd_safe::compress_bound(raw.len()));
        self.zstd.compress_to_buffer(raw, &mut self.compressed).context("zstd")?;
        if Codec::Zstd.allows(self.compressed.len(), raw.len()) {
            Ok((Codec::Zstd, &self.compressed))
        } else {
            Ok((Codec::Raw, raw))
        }
    }
}

/// How a zstd frame (RFC 8878) begins. zstd can be built to decode older formats and to skip
/// frames; neither is part of the stored format.
const ZSTD_MAGIC: [u8; 4] = 0xFD2F_B528u32.to_le_bytes();

/// Decodes `payload` into `out`, which must come out exactly full: no allocation and no write
/// goes by a length the payload states.
pub(crate) fn decode_exact(codec: Codec, payload: &[u8], out: &mut [u8]) -> Result<()> {
    ensure!(
        codec.allows(payload.len(), out.len()),
        "a {codec:?} payload of {} bytes cannot decode to {}",
        payload.len(),
        out.len()
    );
    match codec {
        Codec::Raw => out.copy_from_slice(payload),
        Codec::Zstd => {
            // zstd would decode several frames, or skip some, in one call.
            match zstd::zstd_safe::find_frame_compressed_size(payload) {
                Ok(frame) if frame == payload.len() && payload.starts_with(&ZSTD_MAGIC) => {}
                _ => bail!("the payload is not exactly one zstd frame"),
            }
            let raw_len = out.len();
            let written = zstd::bulk::decompress_to_buffer(payload, out).context("zstd")?;
            ensure!(written == raw_len, "the payload decodes to {written} bytes, not {raw_len}");
        }
    }
    Ok(())
}

/// The random part of a pack's chunk nonces, drawn anew for every upload. Control makes a key
/// for one pack and hands it out once; this keeps nonces apart also when a request with that key
/// is executed twice.
pub type NoncePrefix = [u8; 8];

/// What a chunk is, all of it authenticated with the chunk.
#[derive(Debug, Clone, Copy)]
pub struct ChunkId {
    pub pack_id: Uuid,
    pub nonce_prefix: NoncePrefix,
    pub chunk_index: u32,
    pub slot: u32,
    pub codec: Codec,
}

impl ChunkId {
    fn nonce(&self) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&self.nonce_prefix);
        nonce[8..].copy_from_slice(&self.chunk_index.to_be_bytes());
        nonce
    }

    fn aad(&self) -> Vec<u8> {
        let mut aad = Vec::with_capacity(41);
        aad.extend_from_slice(b"ortam:chunk:");
        aad.extend_from_slice(self.pack_id.as_bytes());
        aad.extend_from_slice(&self.chunk_index.to_be_bytes());
        aad.extend_from_slice(&self.slot.to_be_bytes());
        aad.push(self.codec.byte());
        aad.extend_from_slice(&(SLOT_BYTES as u32).to_be_bytes());
        aad
    }
}

/// Where a sealed chunk lies in its pack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedChunk {
    pub slot: u32,
    pub chunk_index: u32,
    /// Within the object that holds it, the pack's object number `chunk_index / chunks per object`.
    pub offset: u32,
    pub length: u32,
    pub codec: Codec,
}

/// Seals the chunks of one pack. It owns the pack's key and the running chunk number, so a
/// (key, nonce) pair is used once; sealed bytes are only ever sent again, never sealed again.
pub struct PackSealer {
    pack_id: Uuid,
    key: Zeroizing<[u8; 32]>,
    nonce_prefix: NoncePrefix,
    next_chunk: u32,
    encoder: Encoder,
}

impl PackSealer {
    pub fn new(pack_id: Uuid, key: [u8; 32]) -> Result<Self> {
        let mut nonce_prefix = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut nonce_prefix);
        Ok(Self {
            pack_id,
            key: Zeroizing::new(key),
            nonce_prefix,
            next_chunk: 0,
            encoder: Encoder::new(ZSTD_LEVEL)?,
        })
    }

    pub fn nonce_prefix(&self) -> NoncePrefix {
        self.nonce_prefix
    }

    /// How many chunks it has sealed, which is the number of the next one.
    pub fn chunk_count(&self) -> u32 {
        self.next_chunk
    }

    /// Appends the sealed `raw` of `slot` to `object`.
    pub fn seal(&mut self, slot: u32, raw: &[u8], object: &mut Vec<u8>) -> Result<SealedChunk> {
        ensure!(raw.len() == SLOT_BYTES, "a slot is {SLOT_BYTES} bytes, got {}", raw.len());
        let chunk_index = self.next_chunk;
        self.next_chunk = chunk_index.checked_add(1).context("too many chunks in one pack")?;
        let (codec, payload) = self.encoder.encode(raw)?;
        let id = ChunkId {
            pack_id: self.pack_id,
            nonce_prefix: self.nonce_prefix,
            chunk_index,
            slot,
            codec,
        };
        let offset = object.len();
        ortam_seal::seal_append(&self.key, &id.nonce(), &id.aad(), payload, object)
            .context("AES-256-GCM seal failed")?;
        Ok(SealedChunk {
            slot,
            chunk_index,
            offset: u32::try_from(offset)?,
            length: u32::try_from(object.len() - offset)?,
            codec,
        })
    }
}

/// Opens sealed chunks, reusing its buffers.
pub struct ChunkOpener {
    payload: Zeroizing<Vec<u8>>,
    raw: SlotBuf,
}

impl Default for ChunkOpener {
    fn default() -> Self {
        Self {
            payload: Zeroizing::new(Vec::with_capacity(MAX_SEALED_CHUNK_BYTES)),
            raw: SlotBuf::default(),
        }
    }
}

impl ChunkOpener {
    /// The 1 MiB that `sealed` holds. It is authenticated before any of it is decoded.
    pub fn open(&mut self, key: &[u8; 32], id: &ChunkId, sealed: &[u8]) -> Result<&SlotBuf> {
        ensure!(sealed.len() <= MAX_SEALED_CHUNK_BYTES, "a sealed chunk of {} bytes", sealed.len());
        ortam_seal::open_into(key, &id.nonce(), &id.aad(), sealed, &mut self.payload)
            .context("AEAD authentication failed")?;
        decode_exact(id.codec, &self.payload, &mut self.raw)?;
        Ok(&self.raw)
    }
}

/// How many chunks this process compresses and seals at the same time: a quarter of the
/// server's threads, whatever the number of saves under way. A permit is held for one chunk.
static SEALERS: LazyLock<Semaphore> = LazyLock::new(|| {
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    Semaphore::new((threads / 4).max(1))
});

/// Waits, on a blocking thread of a runtime, for one of the [`SEALERS`] permits.
pub(crate) fn sealing_permit() -> tokio::sync::SemaphorePermit<'static> {
    tokio::runtime::Handle::current()
        .block_on(SEALERS.acquire())
        .expect("the semaphore is never closed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{Rng, SeedableRng, rngs::StdRng};

    const KEY: [u8; 32] = [0x42; 32];

    fn noise(seed: u64) -> Vec<u8> {
        let mut raw = vec![0u8; SLOT_BYTES];
        StdRng::seed_from_u64(seed).fill_bytes(&mut raw);
        raw
    }

    fn text() -> Vec<u8> {
        b"the same words over and over ".iter().copied().cycle().take(SLOT_BYTES).collect()
    }

    fn id(sealer: &PackSealer, chunk: &SealedChunk) -> ChunkId {
        ChunkId {
            pack_id: sealer.pack_id,
            nonce_prefix: sealer.nonce_prefix(),
            chunk_index: chunk.chunk_index,
            slot: chunk.slot,
            codec: chunk.codec,
        }
    }

    #[test]
    fn a_chunk_is_stored_compressed_only_when_that_is_smaller_and_opens_to_the_same_bytes() {
        let mut sealer = PackSealer::new(Uuid::new_v4(), KEY).unwrap();
        let mut object = Vec::new();
        let mut codecs = Vec::new();
        for (slot, raw) in [(7, text()), (8, noise(1)), (9, text())] {
            let chunk = sealer.seal(slot, &raw, &mut object).unwrap();
            let sealed = &object[chunk.offset as usize..][..chunk.length as usize];
            match chunk.codec {
                Codec::Raw => assert_eq!(sealed.len(), MAX_SEALED_CHUNK_BYTES),
                Codec::Zstd => assert!(sealed.len() < MAX_SEALED_CHUNK_BYTES),
            }
            codecs.push(chunk.codec);
            assert_eq!(ChunkOpener::default().open(&KEY, &id(&sealer, &chunk), sealed).unwrap()[..], raw);
        }
        assert_eq!(codecs, [Codec::Zstd, Codec::Raw, Codec::Zstd]);
        assert!(object.len() < MAX_SEALED_CHUNK_BYTES + 8192, "{}", object.len());
        assert_eq!(sealer.chunk_count(), 3);
    }

    #[test]
    fn every_authenticated_property_of_a_chunk_is_checked() {
        let mut sealer = PackSealer::new(Uuid::new_v4(), KEY).unwrap();
        let mut sealed = Vec::new();
        let chunk = sealer.seal(5, &text(), &mut sealed).unwrap();
        let right = id(&sealer, &chunk);
        let mut opener = ChunkOpener::default();
        opener.open(&KEY, &right, &sealed).unwrap();
        for wrong in [
            ChunkId { pack_id: Uuid::new_v4(), ..right },
            ChunkId { nonce_prefix: [0; 8], ..right },
            ChunkId { chunk_index: 1, ..right },
            ChunkId { slot: 6, ..right },
            ChunkId { codec: Codec::Raw, ..right },
        ] {
            let err = opener.open(&KEY, &wrong, &sealed).err().unwrap().to_string();
            assert!(err.contains("authentication"), "{wrong:?}: {err}");
        }
        assert!(opener.open(&[0; 32], &right, &sealed).is_err());
        for at in [0, sealed.len() / 2, sealed.len() - 1] {
            let mut flipped = sealed.clone();
            flipped[at] ^= 1;
            assert!(opener.open(&KEY, &right, &flipped).is_err());
        }
        assert!(opener.open(&KEY, &right, &sealed[..sealed.len() - 1]).is_err());
        assert!(opener.open(&KEY, &right, &[]).is_err());
    }

    /// The stored format: these bytes must never change within a format version.
    #[test]
    fn the_nonce_and_the_additional_data_of_a_chunk() {
        let id = ChunkId {
            pack_id: Uuid::from_u128(0x0102030405060708090a0b0c0d0e0f10),
            nonce_prefix: [9; 8],
            chunk_index: 0x11121314,
            slot: 0x21222324,
            codec: Codec::Zstd,
        };
        let mut aad = b"ortam:chunk:".to_vec();
        aad.extend((1u8..=16).collect::<Vec<_>>());
        aad.extend([0x11, 0x12, 0x13, 0x14, 0x21, 0x22, 0x23, 0x24, 1, 0, 0x10, 0, 0]);
        assert_eq!(id.aad(), aad);
        assert_eq!(id.nonce(), [9, 9, 9, 9, 9, 9, 9, 9, 0x11, 0x12, 0x13, 0x14]);
        assert_eq!(ChunkId { codec: Codec::Raw, ..id }.aad()[36], 0);
    }

    #[test]
    fn nonces_differ_within_an_upload_and_between_two_uploads_under_one_key() {
        let pack = Uuid::new_v4();
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..3 {
            let mut sealer = PackSealer::new(pack, KEY).unwrap();
            let mut object = Vec::new();
            for _ in 0..4 {
                let chunk = sealer.seal(1, &text(), &mut object).unwrap();
                assert!(seen.insert(id(&sealer, &chunk).nonce()), "nonce reused");
            }
        }
        let mut sealer = PackSealer::new(pack, KEY).unwrap();
        sealer.next_chunk = u32::MAX;
        assert!(sealer.seal(1, &text(), &mut Vec::new()).is_err());
    }

    /// An authenticated payload is still decoded within bounds: a node may have sealed anything.
    #[test]
    fn decoding_never_takes_or_gives_another_length() {
        let open_sealed = |codec, payload: &[u8]| {
            let id = ChunkId {
                pack_id: Uuid::nil(),
                nonce_prefix: [1; 8],
                chunk_index: 0,
                slot: 0,
                codec,
            };
            let mut sealed = Vec::new();
            ortam_seal::seal_append(&KEY, &id.nonce(), &id.aad(), payload, &mut sealed).unwrap();
            ChunkOpener::default()
                .open(&KEY, &id, &sealed)
                .map(|raw| raw.to_vec())
                .map_err(|e| format!("{e:#}"))
        };
        let zstd = |raw: &[u8]| zstd::bulk::compress(raw, 1).unwrap();
        assert_eq!(open_sealed(Codec::Zstd, &zstd(&text())).unwrap(), text());
        // Too much (a bomb), too little, nothing.
        for raw_len in [SLOT_BYTES + 1, 64 << 20, SLOT_BYTES - 1, 1, 0] {
            assert!(open_sealed(Codec::Zstd, &zstd(&vec![7u8; raw_len])).is_err(), "{raw_len}");
        }
        // A frame that does not state its content size, with a 128 MiB window.
        let mut streamed = zstd::stream::Encoder::new(Vec::new(), 1).unwrap();
        streamed.window_log(27).unwrap();
        std::io::Write::write_all(&mut streamed, &vec![7u8; 64 << 20]).unwrap();
        assert!(open_sealed(Codec::Zstd, &streamed.finish().unwrap()).is_err());
        // Two frames, skippable frames, trailing bytes: the decoded length is right, the
        // encoding is not the one frame it must be.
        let half = zstd(&vec![7u8; SLOT_BYTES / 2]);
        let whole = zstd(&text());
        let skippable = [0x50, 0x2a, 0x4d, 0x18, 4, 0, 0, 0, 1, 2, 3, 4];
        for payload in [
            [half.as_slice(), &half].concat(),
            [whole.as_slice(), &skippable].concat(),
            [&skippable, whole.as_slice()].concat(),
            [whole.as_slice(), &[0]].concat(),
            skippable.to_vec(),
            whole[..whole.len() - 1].to_vec(),
        ] {
            assert!(open_sealed(Codec::Zstd, &payload).is_err());
        }
        // The formats before zstd 1.0 (v0.1 to v0.7): whatever follows, they are not decoded.
        for magic in 0xFD2F_B51Eu32..=0xFD2F_B527 {
            let old = [&magic.to_le_bytes(), &whole[4..]].concat();
            let err = open_sealed(Codec::Zstd, &old).unwrap_err();
            assert!(err.contains("not exactly one zstd frame"), "{magic:x}: {err}");
        }
        assert!(open_sealed(Codec::Zstd, &[]).is_err());
        // Not smaller than the slot: such a chunk is stored raw.
        let grown = zstd::bulk::compress(&noise(1), 1).unwrap();
        assert!(grown.len() > SLOT_BYTES);
        assert!(open_sealed(Codec::Zstd, &noise(1)).is_err());
        assert!(decode_exact(Codec::Zstd, &grown, &mut vec![0; SLOT_BYTES]).is_err());
        assert_eq!(open_sealed(Codec::Raw, &noise(1)).unwrap(), noise(1));
        for raw_len in [0, SLOT_BYTES - 1] {
            assert!(open_sealed(Codec::Raw, &noise(1)[..raw_len]).is_err());
        }
        assert!(open_sealed(Codec::Raw, &[noise(1), vec![0]].concat()).is_err());
    }

    #[test]
    fn damaged_frames_decode_to_nothing_or_to_exactly_one_slot() {
        let mut rng = StdRng::seed_from_u64(24);
        let valid = zstd::bulk::compress(&text(), 1).unwrap();
        // A guard after the slot shows any write past it.
        let mut out = vec![0xEEu8; SLOT_BYTES + 64];
        for round in 0..2000 {
            let mut payload = valid.clone();
            for _ in 0..rng.gen_range(1..4) {
                let at = rng.gen_range(0..payload.len());
                payload[at] = rng.r#gen();
            }
            if round % 3 == 0 {
                payload.truncate(rng.gen_range(0..payload.len()));
            }
            let _ = decode_exact(Codec::Zstd, &payload, &mut out[..SLOT_BYTES]);
            assert!(out[SLOT_BYTES..].iter().all(|&b| b == 0xEE));
        }
    }
}
