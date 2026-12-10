//! Control's checks of what a node uploaded, before it commits a restore point. They prove that
//! what is stored is what the node sealed, and that everything the manifest refers to is there;
//! only opening the chunks would prove that they are what the disk held.

use crate::chunk::{MAX_SEALED_CHUNK_BYTES, MIN_SEALED_CHUNK_BYTES};
use crate::manifest::{BaseRef, RootManifest, Slot, max_manifest_bytes, open_manifest};
use crate::pack::object_key;
use crate::s3::{BlobStore, ObjectMeta};
use anyhow::{Context, Result, bail, ensure};
use futures_util::stream::{self, StreamExt, TryStreamExt};
use ortam_proto::{
    MAX_CHUNKS_PER_OBJECT, ManifestRef, UploadedManifestStats, UploadedObjectDigest, UploadedPackStats,
    objects_in_flight, valid_chunks_per_object,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use uuid::Uuid;

/// Whole objects downloaded and hashed at once by all checks of a process (when an ETag does not
/// settle an object), counted in chunks: an object takes as many turns as its pack's objects
/// hold chunks, so 128 chunks' worth, about 128 MiB in memory at most, whatever the packs.
/// Checks of background saves (autosaves, retries of Final uploads, idle Stops) hold at most
/// three quarters of them, so a requested Stop, a Snapshot or a promotion finds turns left. The
/// GET itself also takes one of the store's request turns for each attempt, after these. One
/// check downloads as many objects at once as a save of its pack has on their way.
const DOWNLOAD_CHUNKS: usize = 128;
const BACKGROUND_DOWNLOAD_CHUNKS: usize = DOWNLOAD_CHUNKS * 3 / 4;
const _: () = assert!(BACKGROUND_DOWNLOAD_CHUNKS >= MAX_CHUNKS_PER_OBJECT as usize);
static DOWNLOAD_TURNS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(DOWNLOAD_CHUNKS);
static BACKGROUND_DOWNLOAD_TURNS: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(BACKGROUND_DOWNLOAD_CHUNKS);

/// What Control allocated for a save, and what it knows of the disk.
pub struct Allocation<'a> {
    pub pack_id: Uuid,
    pub pack_prefix: &'a str,
    /// The chunks each object of the pack holds, as Control chose it for the pack.
    pub chunks_per_object: u32,
    pub manifest_id: Uuid,
    pub manifest_key: &'a str,
    pub manifest_aes_key: &'a [u8; 32],
    pub base: &'a BaseRef,
    pub max_slots: usize,
    /// The disk is no smaller than this: no save loses a disk's end.
    pub min_disk_bytes: u64,
    /// The manifest this save was to build on, if any.
    pub prev: Option<&'a ManifestRef>,
    /// A background save's (an autosave, a retry of a Final upload, an idle Stop): its requests and
    /// downloads leave turns to those of a requested Stop, a Snapshot or a promotion.
    pub background: bool,
}

/// A save that can be committed.
#[derive(Debug, Clone)]
pub struct VerifiedUpload {
    pub manifest: RootManifest,
    pub manifest_stats: UploadedManifestStats,
}

/// Checks a whole save: the objects of its pack, its manifest, that the manifest lays out the
/// new pack as it is stored, and that everything else in it is as in the manifest it builds on.
pub async fn verify_upload(
    store: &dyn BlobStore,
    allocated: &Allocation<'_>,
    pack: Option<&UploadedPackStats>,
    reported: &UploadedManifestStats,
) -> Result<VerifiedUpload> {
    ensure!(pack.is_none_or(|stats| stats.chunk_count > 0), "a pack without chunks");
    let nothing = UploadedPackStats { chunk_count: 0, object_count: 0, packed_bytes: 0, objects: vec![] };
    let k = allocated.chunks_per_object;
    verify_pack_objects(store, allocated.pack_prefix, pack.unwrap_or(&nothing), k, allocated.background)
        .await
        .context("pack")?;
    let max_bytes = max_manifest_bytes(allocated.max_slots) as u64;
    ensure!(
        (1..=max_bytes).contains(&reported.size_bytes),
        "manifest of {} bytes, the most for this disk is {max_bytes}",
        reported.size_bytes
    );
    let key = allocated.manifest_key;
    let meta = store.head(key).await.with_context(|| format!("HEAD manifest {key}"))?;
    let meta = meta.with_context(|| format!("manifest {key} not found in S3"))?;
    ensure!(
        meta.size_bytes == reported.size_bytes,
        "manifest {key} S3 size {} != reported {}",
        meta.size_bytes,
        reported.size_bytes
    );
    let manifest = {
        let object =
            store.get(key).await.with_context(|| format!("download manifest {key}"))?;
        open_manifest(
            &object,
            &reported.sha256_hex,
            allocated.manifest_id,
            allocated.base,
            allocated.manifest_aes_key,
            allocated.max_slots,
        )
        .context("manifest")?
    };
    ensure!(
        manifest.disk_bytes() >= allocated.min_disk_bytes,
        "the manifest is of a disk of {} bytes, it has at least {}",
        manifest.disk_bytes(),
        allocated.min_disk_bytes
    );
    let inherits = manifest.pack_ids().any(|id| pack.is_none() || id != allocated.pack_id);
    let prev = match allocated.prev {
        Some(prev) if inherits => Some(load_manifest(store, prev, allocated).await?),
        _ => None,
    };
    check_against(&manifest, prev.as_ref(), pack.map(|stats| (allocated.pack_id, k, stats)))?;
    Ok(VerifiedUpload { manifest, manifest_stats: reported.clone() })
}

async fn load_manifest(
    store: &dyn BlobStore,
    prev: &ManifestRef,
    allocated: &Allocation<'_>,
) -> Result<RootManifest> {
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(&prev.key_hex, key.as_mut()).context("decode the manifest key")?;
    let object = store.get(&prev.s3_key).await.context("download the previous manifest")?;
    open_manifest(
        &object,
        &prev.sha256_hex,
        prev.manifest_id,
        allocated.base,
        &key,
        allocated.max_slots,
    )
    .context("the previous manifest")
}

/// Checks a manifest against the one it builds on and the new pack, of objects of the chunks per
/// object given, whose objects were found to be stored: the new pack's entry has that number,
/// its chunks are all in it and fill its objects exactly, and every other chunk is where the
/// previous manifest has it, in a pack whose entry is as there. So by induction every chunk a
/// committed manifest refers to is one its pack's own commit accounted for.
fn check_against(
    manifest: &RootManifest,
    prev: Option<&RootManifest>,
    new_pack: Option<(Uuid, u32, &UploadedPackStats)>,
) -> Result<()> {
    let new_index = match new_pack {
        Some((id, _, _)) => {
            let index = manifest.packs.iter().position(|p| p.id == id);
            Some(index.with_context(|| format!("the manifest does not refer to its pack {id}"))? as u32)
        }
        None => None,
    };
    let mut new_chunks = Vec::new();
    for (slot, chunk) in manifest.chunks() {
        if Some(chunk.pack) == new_index {
            new_chunks.push((chunk.chunk_index, chunk.offset, chunk.length));
            continue;
        }
        let pack = &manifest.packs[chunk.pack as usize];
        let inherited = prev.and_then(|prev| match prev.slots.get(slot as usize) {
            Some(Slot::Chunk(before)) => Some((before, &prev.packs[before.pack as usize])),
            _ => None,
        });
        let Some((before, before_pack)) = inherited else {
            bail!("slot {slot} refers to pack {}, which it did not before", pack.id);
        };
        let same = (before.chunk_index, before.offset, before.length, before.codec)
            == (chunk.chunk_index, chunk.offset, chunk.length, chunk.codec);
        ensure!(same && pack == before_pack, "slot {slot} refers to another chunk of pack {} than before", pack.id);
    }
    let (Some((id, k, stats)), Some(index)) = (new_pack, new_index) else {
        return Ok(());
    };
    let entry_k = manifest.packs[index as usize].chunks_per_object;
    ensure!(entry_k == k, "the manifest says pack {id} has objects of {entry_k} chunks, it was allocated {k}");
    ensure!(
        manifest.packs[index as usize].stored_bytes == stats.packed_bytes,
        "the manifest says pack {id} has {} bytes, {} are stored",
        manifest.packs[index as usize].stored_bytes,
        stats.packed_bytes
    );
    let sizes: BTreeMap<u32, u64> =
        stats.objects.iter().map(|o| (o.object_index, o.size_bytes)).collect();
    new_chunks.sort_unstable();
    ensure!(
        new_chunks.len() == stats.chunk_count as usize,
        "the manifest refers to {} chunks of pack {id}, it has {}",
        new_chunks.len(),
        stats.chunk_count
    );
    // A manifest has no chunk twice, none before its place and none over another (it was checked
    // when it was opened), so these are all the numbers and each object is filled from its start.
    let last = new_chunks.len() - 1;
    for (n, &(chunk_index, offset, length)) in new_chunks.iter().enumerate() {
        ensure!(chunk_index as usize == n, "the manifest does not refer to chunk {n} of pack {id}");
        if n == last || (chunk_index + 1).is_multiple_of(k) {
            let object = chunk_index / k;
            let end = u64::from(offset) + u64::from(length);
            ensure!(
                sizes.get(&object) == Some(&end),
                "the manifest fills {end} bytes of object {object} of pack {id}, stored: {:?}",
                sizes.get(&object)
            );
        }
    }
    Ok(())
}

/// Control's own check of the pack objects under `s3_prefix`. A node's report proves nothing
/// by itself (a retried upload is answered 412 whatever is stored), so Control lists the
/// prefix, refuses any key it does not expect or that the listing names twice, and checks the
/// number of objects and each one's size and ETag as listed, or its SHA-256 when the ETag does
/// not settle it. Links are create-only, so a listed key holds the bytes first put there; this
/// holds for bucket configurations that pass the store qualification, not for versioned ones.
/// The pack's objects hold `chunks_per_object` chunks each, the last one up to that many. For a
/// report of no chunks the prefix must be empty.
pub async fn verify_pack_objects(
    store: &dyn BlobStore,
    s3_prefix: &str,
    stats: &UploadedPackStats,
    chunks_per_object: u32,
    background: bool,
) -> Result<()> {
    let k = chunks_per_object;
    ensure!(valid_chunks_per_object(k), "objects of {k} chunks, must be 1 to {MAX_CHUNKS_PER_OBJECT}");
    let list_pref = format!("{}/", s3_prefix.trim_end_matches('/'));
    let expected_objects = stats.chunk_count.div_ceil(k);
    ensure!(
        stats.object_count == expected_objects && stats.objects.len() == expected_objects as usize,
        "{} chunks are {expected_objects} objects, the node reported {} and {} digests",
        stats.chunk_count,
        stats.object_count,
        stats.objects.len()
    );
    let mut reported: BTreeMap<u32, &UploadedObjectDigest> = BTreeMap::new();
    for d in &stats.objects {
        let index = d.object_index;
        ensure!(index < expected_objects, "reported object_index {index} out of range");
        let hex = |s: &str, len| s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit());
        ensure!(hex(&d.sha256_hex, 64) && hex(&d.md5_hex, 32), "object {index}: malformed digest");
        let chunks = u64::from((stats.chunk_count - index * k).min(k));
        ensure!(
            (chunks * MIN_SEALED_CHUNK_BYTES as u64..=chunks * MAX_SEALED_CHUNK_BYTES as u64)
                .contains(&d.size_bytes),
            "object {index}: {chunks} chunks cannot be {} bytes",
            d.size_bytes
        );
        ensure!(reported.insert(index, d).is_none(), "duplicate reported object_index {index}");
    }
    let packed_bytes: u64 = stats.objects.iter().map(|o| o.size_bytes).sum();
    ensure!(
        stats.packed_bytes == packed_bytes,
        "pack packed_bytes {} != {packed_bytes} of its objects",
        stats.packed_bytes
    );

    let mut listed: BTreeMap<String, ObjectMeta> = BTreeMap::new();
    for object in store.list_prefix(&list_pref).await.with_context(|| format!("list_prefix {list_pref}"))? {
        let key = object.key.clone();
        ensure!(listed.insert(key.clone(), object).is_none(), "the listing of {list_pref} names {key} twice");
    }
    let expected: BTreeMap<String, UploadedObjectDigest> =
        reported.into_iter().map(|(index, d)| (object_key(s3_prefix, index), d.clone())).collect();
    if expected.is_empty() && !listed.is_empty() {
        // A node that uploaded and then reports nothing must not pass as having saved nothing.
        bail!("node reported no chunks, but {} object(s) lie under pack prefix {list_pref}", listed.len());
    }
    if let Some(extra) = listed.keys().find(|key| !expected.contains_key(*key)) {
        bail!("unexpected extra object key '{extra}' found under pack prefix {list_pref}");
    }
    let mut unsettled = Vec::new();
    for (key, digest) in expected {
        let object = listed.get(&key).with_context(|| format!("pack object {key} not found in S3 under {list_pref}"))?;
        if !settled_by(object, &digest)? {
            unsettled.push((key, digest));
        }
    }
    stream::iter(unsettled)
        .map(|(key, digest)| async move { check_content(store, &key, &digest, k, background).await })
        .buffer_unordered(objects_in_flight(k))
        .try_collect::<()>()
        .await
}

/// Checks the listed size of a stored object, and returns whether its listed ETag settles its
/// content: 32 hex digits equal to the reported MD5 are what one PUT of these bytes produces.
fn settled_by(object: &ObjectMeta, reported: &UploadedObjectDigest) -> Result<bool> {
    let size = reported.size_bytes;
    ensure!(object.size_bytes == size, "S3 object {} size {} != reported {size}", object.key, object.size_bytes);
    Ok(object.etag.len() == 32
        && object.etag.bytes().all(|b| b.is_ascii_hexdigit())
        && object.etag.eq_ignore_ascii_case(&reported.md5_hex))
}

/// Downloads an object of a pack of `chunks_per_object` whose ETag is another value, a multipart
/// or an opaque one, and compares its SHA-256.
async fn check_content(
    store: &dyn BlobStore,
    key: &str,
    reported: &UploadedObjectDigest,
    chunks_per_object: u32,
    background: bool,
) -> Result<()> {
    // Held until the object is hashed and dropped.
    let _background_turn = match background {
        true => Some(BACKGROUND_DOWNLOAD_TURNS.acquire_many(chunks_per_object).await.context("download turns closed")?),
        false => None,
    };
    let _turn = DOWNLOAD_TURNS.acquire_many(chunks_per_object).await.context("download turns closed")?;
    let raw = store.get(key).await.with_context(|| format!("verify SHA-256 for {key}"))?;
    let size = reported.size_bytes;
    ensure!(raw.len() as u64 == size, "S3 object {key} downloaded size {} != {size}", raw.len());
    let actual = hex::encode(Sha256::digest(&raw));
    ensure!(
        actual.eq_ignore_ascii_case(&reported.sha256_hex),
        "S3 object {key} SHA-256 mismatch: expected {}, got {actual}",
        reported.sha256_hex
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_source::BlockDeviceSource;
    use crate::chunk::SLOT_BYTES;
    use crate::manifest::tests::{base, saved_manifest};
    use crate::manifest::{ChunkRef, ReadSlot, seal_manifest};
    use crate::pack::{PackUploader, UploadResult};
    use crate::s3::{LocalDirStore, PresignedHttpClient, PutOutcome};
    use bytes::Bytes;
    use md5::Md5;
    use rand::{Rng, RngCore, SeedableRng, rngs::StdRng};
    use std::sync::Arc;

    fn digest(object_index: u32, body: &[u8]) -> UploadedObjectDigest {
        UploadedObjectDigest {
            object_index,
            size_bytes: body.len() as u64,
            sha256_hex: hex::encode(Sha256::digest(body)),
            md5_hex: hex::encode(Md5::digest(body)),
        }
    }

    /// Chunks per object.
    const K: usize = ortam_proto::DEFAULT_CHUNKS_PER_OBJECT as usize;

    fn pack_stats(chunk_count: u32, bodies: &[Vec<u8>]) -> UploadedPackStats {
        let objects: Vec<_> = (0..).zip(bodies).map(|(i, b)| digest(i, b)).collect();
        UploadedPackStats {
            chunk_count,
            object_count: objects.len() as u32,
            packed_bytes: objects.iter().map(|o| o.size_bytes).sum(),
            objects,
        }
    }

    async fn store_pack(store: &LocalDirStore, prefix: &str, bodies: &[Vec<u8>]) {
        for (i, body) in (0..).zip(bodies) {
            store.put_create_only(&object_key(prefix, i), Bytes::from(body.clone())).await.unwrap();
        }
    }

    /// A store whose listing is rewritten by a test, and that counts the HEADs and GETs it
    /// answers. Everything else goes to a `LocalDirStore`.
    struct Listing {
        inner: LocalDirStore,
        rewrite: fn(Vec<ObjectMeta>) -> Vec<ObjectMeta>,
        heads: std::sync::atomic::AtomicUsize,
        gets: std::sync::atomic::AtomicUsize,
        /// A GET waits for this many permits before it reads (a test holds them to keep GETs open).
        gate: Option<Arc<tokio::sync::Semaphore>>,
    }

    impl Listing {
        fn new(dir: &std::path::Path, rewrite: fn(Vec<ObjectMeta>) -> Vec<ObjectMeta>) -> Self {
            let counter = || std::sync::atomic::AtomicUsize::new(0);
            Self { inner: LocalDirStore::new(dir).unwrap(), rewrite, heads: counter(), gets: counter(), gate: None }
        }

        fn counts(&self) -> (usize, usize) {
            use std::sync::atomic::Ordering::SeqCst;
            (self.heads.load(SeqCst), self.gets.load(SeqCst))
        }
    }

    #[async_trait::async_trait]
    impl BlobStore for Listing {
        async fn put_create_only(&self, key: &str, body: Bytes) -> Result<()> {
            self.inner.put_create_only(key, body).await
        }
        async fn put_create_only_file(&self, key: &str, path: &std::path::Path) -> Result<()> {
            self.inner.put_create_only_file(key, path).await
        }
        async fn get(&self, key: &str) -> Result<Bytes> {
            self.gets.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let Some(gate) = &self.gate {
                let _open = gate.acquire().await.unwrap();
            }
            self.inner.get(key).await
        }
        async fn head(&self, key: &str) -> Result<Option<ObjectMeta>> {
            self.heads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.head(key).await
        }
        async fn delete(&self, key: &str) -> Result<()> {
            self.inner.delete(key).await
        }
        async fn delete_batch(&self, keys: &[String]) -> Result<Vec<(String, String)>> {
            self.inner.delete_batch(keys).await
        }
        async fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
            Ok((self.rewrite)(self.inner.list_prefix(prefix).await?))
        }
        async fn exists(&self, key: &str) -> Result<bool> {
            self.inner.exists(key).await
        }
        fn presign_put_create_only(
            &self,
            object_index: u32,
            key: &str,
            expires_secs: u64,
            content_length: u64,
            sha256_hex: Option<&str>,
        ) -> Result<ortam_proto::PresignedUploadLink> {
            self.inner.presign_put_create_only(object_index, key, expires_secs, content_length, sha256_hex)
        }
        fn presign_get(&self, key: &str, expires_secs: u64) -> Result<String> {
            self.inner.presign_get(key, expires_secs)
        }
    }

    /// The check takes size and ETag from the listing: with ETags that are the MD5 it neither
    /// asks about nor downloads a single object; an ETag that is not settles nothing, and that
    /// object alone is downloaded and its SHA-256 decides.
    #[tokio::test]
    async fn the_listing_settles_a_pack_without_a_request_per_object() {
        let dir = tempfile::tempdir().unwrap();
        let bodies = [vec![1u8; K * 1000], vec![2u8; 3 * 1000]];
        let good = pack_stats(K as u32 + 3, &bodies);
        let as_listed = Listing::new(dir.path(), |listed| listed);
        store_pack(&as_listed.inner, "packs/p", &bodies).await;
        verify_pack_objects(&as_listed, "packs/p", &good, K as u32, false).await.unwrap();
        assert_eq!(as_listed.counts(), (0, 0));

        type Rewrite = fn(Vec<ObjectMeta>) -> Vec<ObjectMeta>;
        let unsettled: &[(&str, Rewrite)] = &[
            ("no ETag", |mut l| {
                l[1].etag.clear();
                l
            }),
            ("a multipart ETag", |mut l| {
                l[1].etag = format!("{}-2", l[1].etag);
                l
            }),
            ("an ETag that is not the MD5", |mut l| {
                l[1].etag = "0".repeat(32);
                l
            }),
            ("an ETag that is not hex", |mut l| {
                l[1].etag = "z".repeat(32);
                l
            }),
        ];
        for (what, rewrite) in unsettled {
            let store = Listing::new(dir.path(), *rewrite);
            verify_pack_objects(&store, "packs/p", &good, K as u32, false).await.unwrap();
            assert_eq!(store.counts(), (0, 1), "{what}: the one object is downloaded");
            let mut other = good.clone();
            other.objects[1] = digest(1, &vec![3u8; 3000]);
            other.objects[1].md5_hex = good.objects[1].md5_hex.clone();
            let err = verify_pack_objects(&store, "packs/p", &other, K as u32, false).await.unwrap_err().to_string();
            assert!(err.contains("SHA-256 mismatch"), "{what}: {err}");
        }

        let refused: &[(&str, &str, Rewrite)] = &[
            ("a listed size other than the reported one", "size", |mut l| {
                l[0].size_bytes += 1;
                l
            }),
            ("a key listed twice", "twice", |mut l| {
                l.push(l[0].clone());
                l
            }),
            ("a key missing from the listing", "not found", |mut l| {
                l.pop();
                l
            }),
        ];
        for (what, says, rewrite) in refused {
            let store = Listing::new(dir.path(), *rewrite);
            let err = verify_pack_objects(&store, "packs/p", &good, K as u32, false).await.unwrap_err().to_string();
            assert!(err.contains(says), "{what}: {err}");
            assert_eq!(store.counts(), (0, 0), "{what}");
        }
    }

    /// A pack of more objects than one page of a listing holds is checked from the listing
    /// whole, still without a request per object.
    #[tokio::test]
    async fn a_pack_of_more_than_a_thousand_objects_is_checked_from_its_listing() {
        let dir = tempfile::tempdir().unwrap();
        let bodies: Vec<Vec<u8>> = (0..1100u32).map(|i| i.to_le_bytes().repeat(K * 17 / 4 + 1)).collect();
        let stats = pack_stats(1100 * K as u32, &bodies);
        let store = Listing::new(dir.path(), |listed| listed);
        store_pack(&store.inner, "packs/big", &bodies).await;
        verify_pack_objects(&store, "packs/big", &stats, K as u32, false).await.unwrap();
        assert_eq!(store.counts(), (0, 0));
    }

    /// With every download turn of the background checks taken, a Stop's check still downloads,
    /// and another background check waits for a turn.
    #[tokio::test]
    async fn background_checks_leave_download_turns_to_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let bodies = [vec![1u8; K * 1000], vec![2u8; 3 * 1000]];
        let good = pack_stats(K as u32 + 3, &bodies);
        let mut store = Listing::new(dir.path(), |mut l| {
            l[0].etag.clear();
            l
        });
        store_pack(&store.inner, "packs/b", &bodies).await;
        // All the background downloads there are turns for, under way and held open.
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        store.gate = Some(gate.clone());
        let store = Arc::new(store);
        let held: Vec<_> = (0..(BACKGROUND_DOWNLOAD_CHUNKS / K))
            .map(|_| {
                let (store, good) = (store.clone(), good.clone());
                tokio::spawn(async move { verify_pack_objects(store.as_ref(), "packs/b", &good, K as u32, true).await })
            })
            .collect();
        let soon = std::time::Duration::from_secs(10);
        tokio::time::timeout(soon, async {
            while store.counts().1 < (BACKGROUND_DOWNLOAD_CHUNKS / K) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the background downloads start");
        let background = verify_pack_objects(store.as_ref(), "packs/b", &good, K as u32, true);
        tokio::pin!(background);
        assert!(tokio::time::timeout(std::time::Duration::from_millis(300), &mut background).await.is_err());
        assert_eq!(store.counts().1, (BACKGROUND_DOWNLOAD_CHUNKS / K), "one more background download waits for a turn");
        // A foreground check gets its download while they are all held (the gate is shut: the
        // thirteenth GET can only be the foreground one).
        let foreground = {
            let (store, good) = (store.clone(), good.clone());
            tokio::spawn(async move { verify_pack_objects(store.as_ref(), "packs/b", &good, K as u32, false).await })
        };
        tokio::time::timeout(soon, async {
            while store.counts().1 < (BACKGROUND_DOWNLOAD_CHUNKS / K) + 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a foreground check downloads beside them");
        gate.add_permits(64);
        tokio::time::timeout(soon, foreground).await.expect("it ends").unwrap().unwrap();
        tokio::time::timeout(soon, background).await.expect("it goes on with a turn").unwrap();
        for check in held {
            check.await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn the_objects_of_a_pack_must_be_all_there_as_reported_and_no_others() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalDirStore::new(dir.path()).unwrap();
        // K + 3 chunks: a full object and one of three.
        let bodies = [vec![1u8; K * 1000], vec![2u8; 3 * 1000]];
        let good = pack_stats(K as u32 + 3, &bodies);
        store_pack(&store, "packs/p", &bodies).await;
        verify_pack_objects(&store, "packs/p", &good, K as u32, false).await.unwrap();

        type Change = fn(&mut UploadedPackStats);
        let wrong: &[(&str, Change)] = &[
            ("chunks of one object", |s| s.chunk_count = K as u32),
            ("chunks of three objects", |s| s.chunk_count = 2 * K as u32 + 1),
            ("object count", |s| s.object_count = 3),
            ("a digest missing", |s| {
                s.objects.pop();
            }),
            ("an index twice", |s| s.objects[1].object_index = 0),
            ("an index too high", |s| s.objects[1].object_index = 2),
            ("size", |s| {
                s.objects[0].size_bytes += 1;
                s.packed_bytes += 1;
            }),
            ("total", |s| s.packed_bytes += 1),
            ("sha", |s| s.objects[0].sha256_hex = "zz".repeat(32)),
            ("short sha", |s| s.objects[0].sha256_hex = "00".repeat(31)),
            ("md5", |s| s.objects[0].md5_hex = "zz".repeat(16)),
            ("too small for its chunks", |s| {
                s.objects[1].size_bytes = 3 * 17 - 1;
                s.packed_bytes = K as u64 * 1000 + 3 * 17 - 1;
            }),
            ("too large for its chunks", |s| {
                s.objects[1].size_bytes = 3 * 1_048_592 + 1;
                s.packed_bytes = K as u64 * 1000 + 3 * 1_048_592 + 1;
            }),
        ];
        for (what, change) in wrong {
            let mut stats = good.clone();
            change(&mut stats);
            assert!(verify_pack_objects(&store, "packs/p", &stats, K as u32, false).await.is_err(), "{what}");
        }
        // Another content of the reported size: MD5 and SHA-256 tell.
        let mut other = good.clone();
        other.objects[1] = digest(1, &vec![3u8; 3000]);
        let err = verify_pack_objects(&store, "packs/p", &other, K as u32, false).await.unwrap_err().to_string();
        assert!(err.contains("SHA-256 mismatch"), "{err}");
        // An ETag that is not the MD5 is not trusted, the content is.
        let mut opaque = good.clone();
        opaque.objects[0].md5_hex = "00".repeat(16);
        verify_pack_objects(&store, "packs/p", &opaque, K as u32, false).await.unwrap();

        store.put_create_only("packs/p/stray", Bytes::from_static(b"bad")).await.unwrap();
        let err = verify_pack_objects(&store, "packs/p", &good, K as u32, false).await.unwrap_err().to_string();
        assert!(err.contains("unexpected extra object"), "{err}");
        store.delete("packs/p/stray").await.unwrap();
        store.delete(&object_key("packs/p", 1)).await.unwrap();
        let err = verify_pack_objects(&store, "packs/p", &good, K as u32, false).await.unwrap_err().to_string();
        assert!(err.contains("not found in S3"), "{err}");

        let nothing = pack_stats(0, &[]);
        verify_pack_objects(&store, "packs/empty", &nothing, K as u32, false).await.unwrap();
        let err = verify_pack_objects(&store, "packs/p", &nothing, K as u32, false).await.unwrap_err().to_string();
        assert!(err.contains("reported no chunks"), "{err}");
    }

    /// A save made by the uploader, as Control sees it.
    struct Save {
        store: Arc<LocalDirStore>,
        pack_id: Uuid,
        manifest_id: Uuid,
        up: UploadResult,
    }

    const KEY: [u8; 32] = [9; 32];

    async fn save(
        store: &Arc<LocalDirStore>,
        dir: &std::path::Path,
        disk: &[u8],
        touched: &[u32],
        prev: Option<&RootManifest>,
    ) -> Save {
        let path = dir.join("disk.img");
        std::fs::write(&path, disk).unwrap();
        let source = Arc::new(BlockDeviceSource::open_readonly(&path).unwrap());
        let pack_id = Uuid::new_v4();
        let up = PackUploader::upload_to_store(
            store.clone(),
            source,
            &format!("packs/{pack_id}"),
            &base(),
            touched,
            prev,
            pack_id,
            K as u32,
            KEY,
        )
        .await
        .unwrap();
        Save { store: store.clone(), pack_id, manifest_id: Uuid::new_v4(), up }
    }

    impl Save {
        fn key(&self) -> String {
            format!("manifests/{}", self.manifest_id)
        }

        /// Uploads `manifest` in this save's place, as a node does.
        async fn put_manifest(&mut self, manifest: &RootManifest) -> UploadedManifestStats {
            self.manifest_id = Uuid::new_v4();
            let (object, stats) = seal_manifest(manifest, self.manifest_id, &KEY).unwrap();
            let size = object.len() as u64;
            let link = self.store.presign_put_create_only(0, &self.key(), 60, size, None).unwrap();
            let client = PresignedHttpClient::new().unwrap();
            let put = client.put_create_only_link(&link, object.clone()).await.unwrap();
            assert_eq!(put, PutOutcome::Created);
            // A retry after a lost response is answered 412; Control checks what is stored.
            let again = client.put_create_only_link(&link, object).await.unwrap();
            assert_eq!(again, PutOutcome::AlreadyExists);
            stats
        }

        fn manifest_ref(&self, stats: &UploadedManifestStats) -> ManifestRef {
            ManifestRef {
                disk_bytes: self.up.manifest.disk_bytes(),
                manifest_id: self.manifest_id,
                s3_key: self.key(),
                get_url: String::new(),
                sha256_hex: stats.sha256_hex.clone(),
                size_bytes: stats.size_bytes,
                key_hex: hex::encode(KEY),
            }
        }

        async fn verify(
            &self,
            stats: &UploadedManifestStats,
            prev: Option<&ManifestRef>,
            max_slots: usize,
        ) -> std::result::Result<VerifiedUpload, String> {
            let base = base();
            let allocated = Allocation {
                pack_id: self.pack_id,
                pack_prefix: &format!("packs/{}", self.pack_id),
                chunks_per_object: K as u32,
                manifest_id: self.manifest_id,
                manifest_key: &self.key(),
                manifest_aes_key: &KEY,
                base: &base,
                max_slots,
                min_disk_bytes: prev.map_or(0, |prev| prev.disk_bytes),
                prev,
                background: false,
            };
            let pack = self.up.uploaded_pack.as_ref();
            let verified = verify_upload(self.store.as_ref(), &allocated, pack, stats);
            verified.await.map_err(|e| format!("{e:#}"))
        }

        /// Whether Control would take `manifest` for this save.
        async fn accepts(
            &mut self,
            manifest: &RootManifest,
            prev: Option<&ManifestRef>,
        ) -> std::result::Result<(), String> {
            let stats = self.put_manifest(manifest).await;
            self.verify(&stats, prev, 100).await.map(|v| assert_eq!(v.manifest, *manifest))
        }
    }

    fn noise(slots: usize, seed: u64) -> Vec<u8> {
        let mut disk = vec![0u8; slots * SLOT_BYTES];
        StdRng::seed_from_u64(seed).fill_bytes(&mut disk);
        disk
    }

    #[tokio::test]
    async fn an_honest_save_of_every_kind_is_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(LocalDirStore::new(dir.path().join("s3")).unwrap());
        let all: Vec<u32> = (0..20).collect();
        let mut disk = noise(20, 1);
        disk[5 * SLOT_BYTES..7 * SLOT_BYTES].fill(0);

        // The first save: a complete change to the base image.
        let mut first = save(&store, dir.path(), &disk, &all, None).await;
        let first_manifest = first.up.manifest.clone();
        first.accepts(&first_manifest, None).await.unwrap();
        let stats = first.put_manifest(&first_manifest).await;
        let first_ref = first.manifest_ref(&stats);

        // One that builds on it, on a disk that was grown.
        disk.extend(noise(4, 2));
        disk[3 * SLOT_BYTES] ^= 1;
        let mut second = save(&store, dir.path(), &disk, &[3, 21], Some(&first_manifest)).await;
        let second_manifest = second.up.manifest.clone();
        assert_eq!(second_manifest.packs.len(), 2);
        second.accepts(&second_manifest, Some(&first_ref)).await.unwrap();

        // A previous manifest was there and the node compared with the base image instead.
        let mut full = save(&store, dir.path(), &disk, &all, None).await;
        let full_manifest = full.up.manifest.clone();
        full.accepts(&full_manifest, Some(&first_ref)).await.unwrap();

        // Only zeros, and nothing at all: no pack.
        let mut zeroed = disk.clone();
        zeroed[3 * SLOT_BYTES..4 * SLOT_BYTES].fill(0);
        for touched in [&[3u32][..], &[]] {
            let mut save = save(&store, dir.path(), &zeroed, touched, Some(&first_manifest)).await;
            assert!(save.up.uploaded_pack.is_none());
            let manifest = save.up.manifest.clone();
            save.accepts(&manifest, Some(&first_ref)).await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_manifest_that_is_not_the_previous_one_plus_the_new_pack_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(LocalDirStore::new(dir.path().join("s3")).unwrap());
        // A disk of 2 x (K + 2) slots; the second save touches K + 2 of them, a full object and
        // one of two, and leaves the first pack half live (more dead would compact it away).
        let n = 2 * (K + 2);
        let all: Vec<u32> = (0..n as u32).collect();
        let disk = noise(n, 3);
        let mut first = save(&store, dir.path(), &disk, &all, None).await;
        let first_manifest = first.up.manifest.clone();
        let stats = first.put_manifest(&first_manifest).await;
        let first_ref = first.manifest_ref(&stats);

        let touched: Vec<u32> = (0..K as u32 + 2).collect();
        let mut second = save(&store, dir.path(), &noise(n, 4), &touched, Some(&first_manifest)).await;
        let good = second.up.manifest.clone();
        second.accepts(&good, Some(&first_ref)).await.unwrap();
        let (new, old) = {
            let at = |id| good.packs.iter().position(|p| p.id == id).unwrap();
            (at(second.pack_id), at(first.pack_id))
        };
        let chunk_at = |m: &RootManifest, slot: usize| match m.slots[slot] {
            Slot::Chunk(chunk) => chunk,
            _ => panic!("slot {slot} is no chunk"),
        };

        let refers = format!("refers to {} chunks", K + 1);
        let last_of_first = format!("refer to chunk {}", K - 1);
        type Change<'a> = Box<dyn Fn(&mut RootManifest) + 'a>;
        let wrong: Vec<(&str, &str, Change)> = vec![
            ("a new chunk left out", &refers, Box::new(|m| m.slots[K + 1] = Slot::Zero)),
            ("a new chunk left out in the middle", &refers, Box::new(|m| m.slots[4] = Slot::Base)),
            ("two old chunks exchanged", "another chunk", Box::new(|m| m.slots.swap(K + 4, K + 5))),
            ("an old chunk in a slot that had another", "another chunk", Box::new(|m| m.slots[K + 6] = m.slots[K + 4])),
            ("a superseded old chunk for a free slot", "which it did not before", Box::new(|m| {
                m.slots.push(Slot::Chunk(ChunkRef { pack: old as u32, ..chunk_at(&first_manifest, 2) }));
            })),
            ("an old chunk said to be longer", "another chunk", Box::new(|m| {
                let mut c = chunk_at(m, n - 1);
                c.length -= 1;
                c.codec = crate::chunk::Codec::Zstd;
                m.slots[n - 1] = Slot::Chunk(c);
            })),
            ("the old pack's nonces", "another chunk", Box::new(|m| m.packs[old].nonce_prefix[0] ^= 1)),
            ("the old pack's size", "another chunk", Box::new(|m| m.packs[old].stored_bytes += 1)),
            ("a chunk of the first object said to be in the second", &last_of_first, Box::new(|m| {
                // K + 2 chunks, as many as there are, and they fill the second object: but the
                // first object's last one is not among them.
                let (a, mut b) = (chunk_at(m, K), chunk_at(m, K + 1));
                let mut c = b;
                b.codec = crate::chunk::Codec::Zstd;
                b.length = 1000;
                c.codec = crate::chunk::Codec::Zstd;
                (c.chunk_index, c.offset, c.length) = (K as u32 + 2, a.length + 1000, b.length + a.length - 2000);
                m.slots[K + 1] = Slot::Chunk(b);
                m.slots[K - 1] = Slot::Chunk(c);
            })),
            ("the new pack's size", "bytes, ", Box::new(|m| m.packs[new].stored_bytes += 1)),
            ("the end of the new pack's last object", "of object 1", Box::new(|m| {
                let mut c = chunk_at(m, K + 1);
                c.length -= 1;
                c.codec = crate::chunk::Codec::Zstd;
                m.slots[K + 1] = Slot::Chunk(c);
            })),
            ("the end of the new pack's first object", "of object 0", Box::new(|m| {
                let mut c = chunk_at(m, K - 1);
                c.length -= 1;
                c.codec = crate::chunk::Codec::Zstd;
                m.slots[K - 1] = Slot::Chunk(c);
            })),
        ];
        for (what, expected, change) in wrong {
            let mut manifest = good.clone();
            change(&mut manifest);
            // An exchange can leave a chunk twice, which no manifest can be: those are refused
            // before they are even stored.
            match seal_manifest(&manifest, Uuid::new_v4(), &KEY) {
                Ok(_) => {
                    let err = second.accepts(&manifest, Some(&first_ref)).await.unwrap_err();
                    assert!(err.contains(expected), "{what}: {err}");
                }
                Err(e) => assert!(e.to_string().contains("two slots"), "{what}: {e:#}"),
            }
        }
        // The new pack not referred to, and an inherited pack when nothing is built on.
        let err = second.accepts(&first_manifest, Some(&first_ref)).await.unwrap_err();
        assert!(err.contains("does not refer to its pack"), "{err}");
        let err = second.accepts(&good, None).await.unwrap_err();
        assert!(err.contains("which it did not before"), "{err}");
        // A smaller disk than before, whether it inherits anything or not.
        let mut smaller = good.clone();
        smaller.slots.truncate(n - 1);
        let err = second.accepts(&smaller, Some(&first_ref)).await.unwrap_err();
        assert!(err.contains("at least"), "{err}");
        let mut full = save(&store, dir.path(), &noise(n - 1, 3), &all[..n - 1], None).await;
        let full_manifest = full.up.manifest.clone();
        let err = full.accepts(&full_manifest, Some(&first_ref)).await.unwrap_err();
        assert!(err.contains("at least"), "{err}");
        // A pack the node did not report.
        let stats = second.put_manifest(&good).await;
        let reported = second.up.uploaded_pack.take();
        let err = second.verify(&stats, Some(&first_ref), 100).await.unwrap_err();
        assert!(err.contains("reported no chunks"), "{err}");
        second.up.uploaded_pack = reported;
        // A disk larger than the Sandbox's.
        assert!(second.verify(&stats, Some(&first_ref), n - 1).await.is_err());
        second.verify(&stats, Some(&first_ref), n).await.unwrap();
        // Another size or hash than what is stored, and a manifest that is not there.
        let mut other = stats.clone();
        other.size_bytes += 1;
        assert!(second.verify(&other, Some(&first_ref), 100).await.unwrap_err().contains("S3 size"));
        let mut other = stats.clone();
        other.sha256_hex = "00".repeat(32);
        assert!(second.verify(&other, Some(&first_ref), 100).await.unwrap_err().contains("mismatch"));
        let mut other = stats.clone();
        other.size_bytes = max_manifest_bytes(n) as u64 + 1;
        assert!(second.verify(&other, Some(&first_ref), n).await.unwrap_err().contains("the most"));
        second.manifest_id = Uuid::new_v4();
        assert!(second.verify(&stats, Some(&first_ref), 100).await.unwrap_err().contains("not found"));
    }

    /// A pack of one object lays its chunks out the same way whatever its chunks per object, so
    /// only the entry tells: one that says another number than Control allocated is refused.
    #[test]
    fn a_new_pack_must_say_the_chunks_per_object_it_was_allocated() {
        let mut rng = StdRng::seed_from_u64(9);
        let prev = saved_manifest(&mut rng, 20, 2);
        let mut pack = crate::manifest::tests::PackWriter::of(rng.r#gen(), 16);
        let read: Vec<ReadSlot> = (0..3).map(|s| ReadSlot::Chunk(pack.chunk(&mut rng, s))).collect();
        let entry = pack.entry();
        let manifest = RootManifest::next(&base(), 20, Some(&prev), Some(entry), &read).unwrap();
        let size_bytes = entry.stored_bytes;
        let object = UploadedObjectDigest { object_index: 0, size_bytes, sha256_hex: String::new(), md5_hex: String::new() };
        let stats = UploadedPackStats { chunk_count: 3, object_count: 1, packed_bytes: size_bytes, objects: vec![object] };
        check_against(&manifest, Some(&prev), Some((entry.id, 16, &stats))).unwrap();
        let err = check_against(&manifest, Some(&prev), Some((entry.id, 8, &stats))).unwrap_err();
        assert!(format!("{err:#}").contains("it was allocated 8"), "{err:#}");
    }

    /// Whatever chunk reference is changed in whatever way: Control refuses the manifest.
    #[test]
    fn no_changed_reference_passes() {
        let mut rng = StdRng::seed_from_u64(6);
        for _ in 0..40 {
            let slots = rng.gen_range(K as u32 + 2..K as u32 + 52);
            let prev = saved_manifest(&mut rng, slots, 3);
            let mut pack = crate::manifest::tests::PackWriter::new(rng.r#gen());
            let read: Vec<ReadSlot> =
                (0..slots.min(K as u32 + 1)).map(|s| ReadSlot::Chunk(pack.chunk(&mut rng, s))).collect();
            let entry = pack.entry();
            let manifest =
                RootManifest::next(&base(), slots, Some(&prev), Some(entry), &read).unwrap();
            let mut sizes = vec![0u64; read.len().div_ceil(K)];
            for found in &read {
                if let ReadSlot::Chunk(c) = found {
                    sizes[c.chunk_index as usize / K] += u64::from(c.length);
                }
            }
            let objects: Vec<_> = (0..)
                .zip(&sizes)
                .map(|(object_index, &size_bytes)| UploadedObjectDigest {
                    object_index,
                    size_bytes,
                    sha256_hex: String::new(),
                    md5_hex: String::new(),
                })
                .collect();
            let stats = UploadedPackStats {
                chunk_count: read.len() as u32,
                object_count: objects.len() as u32,
                packed_bytes: sizes.iter().sum(),
                objects,
            };
            let check = |m: &RootManifest| check_against(m, Some(&prev), Some((entry.id, K as u32, &stats)));
            check(&manifest).unwrap();
            // The new pack's entry must say what was allocated.
            let other = Some((entry.id, 2 * K as u32, &stats));
            assert!(check_against(&manifest, Some(&prev), other).is_err());
            for _ in 0..200 {
                let mut changed = manifest.clone();
                let with_chunks: Vec<usize> =
                    (0..slots as usize).filter(|&s| matches!(changed.slots[s], Slot::Chunk(_))).collect();
                let at = with_chunks[rng.gen_range(0..with_chunks.len())];
                let Slot::Chunk(mut c) = changed.slots[at] else { unreachable!() };
                match rng.gen_range(0..5) {
                    0 => c.pack = rng.gen_range(0..changed.packs.len() as u32),
                    // A pack's entry, the new one's or an inherited one's, says another size.
                    4 => changed.packs[c.pack as usize].chunks_per_object = rng.gen_range(1..=MAX_CHUNKS_PER_OBJECT),
                    1 => c.chunk_index = rng.gen_range(0..40),
                    2 => c.offset = c.offset.wrapping_add(rng.gen_range(0..3)),
                    _ => c.length = c.length.wrapping_sub(rng.gen_range(0..3)),
                }
                changed.slots[at] = Slot::Chunk(c);
                // What `open_manifest` would refuse never gets here.
                if changed != manifest && seal_manifest(&changed, Uuid::nil(), &KEY).is_ok() {
                    assert!(check(&changed).is_err(), "{at}: {c:?}");
                }
            }
        }
    }
}
