//! Packs: the changed 1 MiB slots of a disk as sealed chunks (`chunk.rs`), stored a number of
//! them to an object, which Control chooses for each pack and the pack's entry in a manifest
//! records. This module uploads a pack and makes the manifest that names it, and restores a disk
//! from a manifest.
//!
//! A node uploads through create-only PUT links and restores through GET links, all signed by
//! Control, a few at a time; it holds no object-storage credentials.

use crate::block_source::{BlockDeviceTarget, SlotBuf, SlotSource, SlotTarget};
use crate::chunk::{ChunkId, ChunkOpener, PackSealer, max_object_bytes, sealing_permit};
use crate::compact::SavePlan;
use crate::manifest::{BaseRef, ChunkRef, PackEntry, ReadSlot, RootManifest, Slot};
use crate::s3::{BlobStore, PresignedHttpClient};
use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use md5::Md5;
use ortam_proto::{
    CHUNKS_IN_FLIGHT, MAX_CHUNKS_PER_OBJECT, PackKey, PackObject, PresignRestoreResp, PresignedUploadLink,
    RESTORE_LINKS_PER_REQUEST, UploadedObjectDigest, UploadedPackStats, objects_in_flight, valid_chunks_per_object,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;
use uuid::Uuid;
use zeroize::Zeroizing;

/// A link is picked for an upload only while more than this is left of its lifetime, as
/// far as this host can tell.
const LINK_EXPIRY_MARGIN_SECS: u64 = 30;
/// How long a save goes on reading unchanged slots for compaction once it has read the rest.
const COMPACTION_TIME: Duration = Duration::from_secs(30);
/// How long the links signed by the `BlobStore` wrappers below are valid.
const WRAPPER_LINK_TTL_SECS: u64 = 600;

#[derive(Debug, Clone)]
pub struct UploadResult {
    pub manifest: RootManifest,
    pub uploaded_pack: Option<UploadedPackStats>,
}

/// The key of object `object_index` of the pack under `s3_prefix`.
pub fn object_key(s3_prefix: &str, object_index: u32) -> String {
    format!("{}/{object_index:016x}", s3_prefix.trim_end_matches('/'))
}

/// Links, and when they were asked for: before the request that was answered was sent, so they
/// live at least from then.
pub struct Asked<T> {
    pub at: Instant,
    pub links: T,
}

pub type LinksFuture<T> = Pin<Box<dyn Future<Output = Result<Asked<T>>> + Send>>;

/// Until when a link asked for at `asked_at` is used, on this host's monotonic clock: `ttl_secs`
/// less a margin, so that the hosts' wall clocks need not agree.
fn fresh_until(asked_at: Instant, ttl_secs: u64) -> Instant {
    asked_at + Duration::from_secs(ttl_secs.saturating_sub(LINK_EXPIRY_MARGIN_SECS))
}

fn is_fresh(until: Instant) -> bool {
    Instant::now() < until
}

/// An upload link and until when it is used.
struct TimedLink {
    link: PresignedUploadLink,
    fresh_until: Instant,
}

impl TimedLink {
    /// A link that carries no `ttl_secs` goes by its wall-clock expiry.
    fn new(link: PresignedUploadLink, asked_at: Instant) -> Self {
        let fresh_until = if link.ttl_secs > 0 {
            fresh_until(asked_at, link.ttl_secs)
        } else {
            let left = (link.expires_at - chrono::Utc::now()).to_std().unwrap_or_default();
            fresh_until(Instant::now(), left.as_secs())
        };
        Self { link, fresh_until }
    }
}

/// A sealed object that is to be uploaded. Its bytes are sent as they are, however often.
struct SealedObject {
    index: u32,
    body: Bytes,
}

/// What the reader of a save found, once every object it sealed is on its way.
struct ReadDisk {
    read: Vec<ReadSlot>,
    sealer: PackSealer,
}

/// Reads the required slots and, for [`COMPACTION_TIME`], the optional ones, seals those that
/// are not all zeros and sends the objects of `chunks_per_object` chunks off, in order. Runs on
/// a blocking thread, where it compresses and seals in turn with the other saves.
fn read_and_seal(
    source: &dyn SlotSource,
    plan: SavePlan,
    mut sealer: PackSealer,
    chunks_per_object: u32,
    objects: tokio::sync::mpsc::Sender<SealedObject>,
) -> Result<ReadDisk> {
    let required = plan.required();
    let mut raw = SlotBuf::default();
    let mut read = Vec::with_capacity(required.len());
    let mut object = Vec::with_capacity(max_object_bytes(chunks_per_object));
    let mut object_index = 0;
    let mut send = |object: &mut Vec<u8>| {
        // A copy of the object's own size: what waits to be uploaded takes no more than that.
        let sealed = SealedObject { index: object_index, body: Bytes::copy_from_slice(object) };
        object.clear();
        object_index += 1;
        objects.blocking_send(sealed).ok().context("upload consumer dropped")
    };
    let required = required.into_iter().map(|slot| (slot, true));
    let optional = plan.optional().map(|slot| (slot, false));
    let mut optional_until = None;
    for (slot, required) in required.chain(optional) {
        if !required
            && Instant::now() > *optional_until.get_or_insert_with(|| Instant::now() + COMPACTION_TIME)
        {
            break;
        }
        // A dropped upload must release the device promptly, also while it reads a long run of
        // zero slots and has nothing to send.
        ensure!(!objects.is_closed(), "upload consumer dropped");
        source.read_slot(slot, &mut raw)?;
        if raw.iter().all(|&b| b == 0) {
            source.done_with(slot);
            read.push(ReadSlot::Zero(slot));
            continue;
        }
        let chunk = {
            let _permit = sealing_permit();
            sealer.seal(slot, &raw, &mut object)?
        };
        source.done_with(slot);
        read.push(ReadSlot::Chunk(chunk));
        if sealer.chunk_count().is_multiple_of(chunks_per_object) {
            send(&mut object)?;
        }
    }
    if !object.is_empty() {
        send(&mut object)?;
    }
    Ok(ReadDisk { read, sealer })
}

/// Uploads the objects as they come, through links asked for a batch at a time once their
/// lengths are known. Returns the digests in order, or the first error, once no upload is under
/// way any more.
///
/// At most `depth` objects are being uploaded and `depth` more wait for a link or a turn; a
/// batch of links is for `depth` objects, except for the last, so a save of n objects asks
/// n / `depth` times, rounded up.
async fn upload_objects<F>(
    client: PresignedHttpClient,
    mut objects: tokio::sync::mpsc::Receiver<SealedObject>,
    depth: usize,
    uploaded_one: Arc<dyn Fn(u64) + Send + Sync>,
    mut ask: F,
) -> Result<Vec<UploadedObjectDigest>>
where
    F: FnMut(u32, Vec<u64>) -> LinksFuture<Vec<PresignedUploadLink>>,
{
    // A `JoinSet` aborts its uploads when this future is dropped (a cancelled autosave).
    let mut in_flight: JoinSet<Result<UploadedObjectDigest>> = JoinSet::new();
    let mut uploaded = Vec::new();
    let mut record = |joined: Result<Result<UploadedObjectDigest>, tokio::task::JoinError>| {
        uploaded.push(joined.context("upload worker panicked")??);
        anyhow::Ok(())
    };
    let result: Result<()> = async {
        let mut ready: VecDeque<SealedObject> = VecDeque::new();
        let mut linked: VecDeque<(SealedObject, TimedLink)> = VecDeque::new();
        let mut reading = true;
        loop {
            while in_flight.len() < depth
                && let Some((object, link)) = linked.pop_front()
            {
                if !is_fresh(link.fresh_until) {
                    // All that wait were linked at the same time: ask for all of them again.
                    ready.push_front(object);
                    for (index, (object, _)) in linked.drain(..).enumerate() {
                        ready.insert(index + 1, object);
                    }
                    break;
                }
                let (client, uploaded_one) = (client.clone(), uploaded_one.clone());
                // Told as each PUT ends, also while the loop waits for the next links.
                in_flight.spawn(async move { upload_object(&client, object, link).await.inspect(|object| uploaded_one(object.size_bytes)) });
            }
            let last_batch = !reading && !ready.is_empty();
            if linked.is_empty() && in_flight.len() < depth && (ready.len() >= depth || last_batch) {
                let batch: Vec<SealedObject> = ready.drain(..ready.len().min(depth)).collect();
                let first = batch[0].index;
                let sizes = batch.iter().map(|o| o.body.len() as u64).collect();
                let Asked { at, links } = ask(first, sizes).await.with_context(|| {
                    format!("no upload links from object {first} on (save remains pending)")
                })?;
                ensure!(links.len() == batch.len(), "{} links for {} objects", links.len(), batch.len());
                for (object, link) in batch.into_iter().zip(links) {
                    let link = TimedLink::new(link, at);
                    let length = object.body.len();
                    ensure!(
                        is_fresh(link.fresh_until)
                            && link.link.object_index == object.index
                            && signed_length(&link.link) == Some(length as u64),
                        "Control did not supply a fresh link for the {length} bytes of object {}",
                        object.index
                    );
                    linked.push_back((object, link));
                }
                continue;
            }
            if !reading && ready.is_empty() && linked.is_empty() && in_flight.is_empty() {
                return Ok(());
            }
            tokio::select! {
                object = objects.recv(), if reading && ready.len() + linked.len() < depth => {
                    match object {
                        Some(object) => ready.push_back(object),
                        None => reading = false,
                    }
                }
                Some(joined) = in_flight.join_next() => record(joined)?,
            }
        }
    }
    .await;
    // A reader that is blocked in `blocking_send` would otherwise never return.
    drop(objects);
    in_flight.shutdown().await;
    result?;
    uploaded.sort_by_key(|o| o.object_index);
    Ok(uploaded)
}

/// The body length `link` was signed for.
fn signed_length(link: &PresignedUploadLink) -> Option<u64> {
    link.required_headers.get("content-length")?.parse().ok()
}

async fn upload_object(
    client: &PresignedHttpClient,
    object: SealedObject,
    link: TimedLink,
) -> Result<UploadedObjectDigest> {
    let body = object.body.clone();
    let digests = tokio::task::spawn_blocking(move || {
        (hex::encode(Sha256::digest(&body)), hex::encode(Md5::digest(&body)))
    });
    let (sha256_hex, md5_hex) = digests.await?;
    let size_bytes = object.body.len() as u64;
    client.put_create_only_link_until(&link.link, object.body, Some(link.fresh_until)).await?;
    Ok(UploadedObjectDigest { object_index: object.index, size_bytes, sha256_hex, md5_hex })
}

pub struct PackUploader;

impl PackUploader {
    /// Saves a disk: stores the slots of `plan` that are not all zeros as the pack `pack_id`, in
    /// objects of `chunks_per_object` chunks, and returns the manifest that names it. With
    /// `prev` the disk is that manifest's except for the slots of the plan; without it, the base
    /// image's.
    ///
    /// `ask(first object index, lengths)` gets Control's create-only PUT links for consecutive
    /// objects, each signed for the length of one. If it fails, so does the upload, and nothing
    /// counts as saved. Objects already uploaded stay where they are: a node never deletes from
    /// object storage, Control's garbage collection removes partial uploads.
    #[allow(clippy::too_many_arguments)]
    pub async fn upload<F>(
        client: PresignedHttpClient,
        source: Arc<dyn SlotSource>,
        base: &BaseRef,
        plan: SavePlan,
        prev: Option<&RootManifest>,
        pack_id: Uuid,
        chunks_per_object: u32,
        key: [u8; 32],
        ask: F,
    ) -> Result<UploadResult>
    where
        F: FnMut(u32, Vec<u64>) -> LinksFuture<Vec<PresignedUploadLink>>,
    {
        Self::upload_telling(client, source, base, plan, prev, pack_id, chunks_per_object, key, Arc::new(|_| {}), ask).await
    }

    /// [`PackUploader::upload`], which tells `uploaded_one` the size of each object as soon as it
    /// is stored: how a save knows its upload goes on while it reads nothing more of its disk.
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_telling<F>(
        client: PresignedHttpClient,
        source: Arc<dyn SlotSource>,
        base: &BaseRef,
        plan: SavePlan,
        prev: Option<&RootManifest>,
        pack_id: Uuid,
        chunks_per_object: u32,
        key: [u8; 32],
        uploaded_one: Arc<dyn Fn(u64) + Send + Sync>,
        ask: F,
    ) -> Result<UploadResult>
    where
        F: FnMut(u32, Vec<u64>) -> LinksFuture<Vec<PresignedUploadLink>>,
    {
        ensure!(
            valid_chunks_per_object(chunks_per_object),
            "objects of {chunks_per_object} chunks, must be 1 to {MAX_CHUNKS_PER_OBJECT}"
        );
        let key = Zeroizing::new(key);
        let slot_count = source.slot_count();
        let sealer = PackSealer::new(pack_id, *key)?;
        let nonce_prefix = sealer.nonce_prefix();
        let (sender, receiver) = tokio::sync::mpsc::channel(1);
        let reader = tokio::task::spawn_blocking(move || {
            read_and_seal(&*source, plan, sealer, chunks_per_object, sender)
        });

        let uploaded = upload_objects(client, receiver, objects_in_flight(chunks_per_object), uploaded_one, ask).await;
        let read = reader.await.context("reader task panicked").and_then(|read| read);
        // A failed upload stops the reader; a failed reader ends the upload early.
        let objects = uploaded?;
        let ReadDisk { read, sealer } = read?;

        let packed_bytes = objects.iter().map(|o| o.size_bytes).sum();
        let chunk_count = sealer.chunk_count();
        let new_pack = (chunk_count > 0).then_some(PackEntry {
            id: pack_id,
            nonce_prefix,
            chunks_per_object,
            stored_bytes: packed_bytes,
        });
        let manifest = RootManifest::next(base, slot_count, prev, new_pack, &read)?;
        Ok(UploadResult {
            manifest,
            uploaded_pack: (chunk_count > 0).then(|| UploadedPackStats {
                chunk_count,
                object_count: objects.len() as u32,
                packed_bytes,
                objects,
            }),
        })
    }

    /// For tests and benchmarks that hold a `BlobStore`: signs create-only PUT links as they
    /// are needed and uploads through `PresignedHttpClient`.
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_to_store(
        store: Arc<dyn BlobStore>,
        source: Arc<dyn SlotSource>,
        s3_prefix: &str,
        base: &BaseRef,
        touched: &[u32],
        prev: Option<&RootManifest>,
        pack_id: Uuid,
        chunks_per_object: u32,
        key: [u8; 32],
    ) -> Result<UploadResult> {
        let s3_prefix = s3_prefix.to_owned();
        let ask = move |first: u32, sizes: Vec<u64>| {
            let (store, s3_prefix) = (store.clone(), s3_prefix.clone());
            let links = (first..).zip(sizes).map(move |(index, size)| {
                let key = object_key(&s3_prefix, index);
                store.presign_put_create_only(index, &key, WRAPPER_LINK_TTL_SECS, size, None)
            });
            let links: Result<Vec<_>> = links.collect();
            Box::pin(async move { Ok(Asked { at: Instant::now(), links: links? }) }) as LinksFuture<_>
        };
        let client = PresignedHttpClient::new()?;
        let plan = SavePlan::of(prev, touched);
        Self::upload(client, source, base, plan, prev, pack_id, chunks_per_object, key, ask).await
    }
}

/// The chunks of one object that a restore writes.
struct ObjectToRestore {
    /// Of the pack the object is in, which says how many chunks its objects hold.
    pack: PackEntry,
    key: Arc<Zeroizing<[u8; 32]>>,
    object_index: u32,
    chunks: Vec<(u32, ChunkRef)>,
}

impl ObjectToRestore {
    fn write_into(&self, target: &dyn SlotTarget, body: &[u8]) -> Result<()> {
        let mut opener = ChunkOpener::default();
        for (slot, chunk) in &self.chunks {
            let id = ChunkId {
                pack_id: self.pack.id,
                nonce_prefix: self.pack.nonce_prefix,
                chunk_index: chunk.chunk_index,
                slot: *slot,
                codec: chunk.codec,
            };
            let start = chunk.offset as usize;
            let raw = body
                .get(start..start + chunk.length as usize)
                .context("the object is too short")
                .and_then(|sealed| opener.open(&self.key, &id, sealed))
                .with_context(|| format!("chunk {} of pack {}", chunk.chunk_index, self.pack.id))?;
            target.write_slot(*slot, raw)?;
        }
        Ok(())
    }
}

/// The objects `manifest` needs, each once, with the chunks it needs of them.
fn objects_to_restore(
    manifest: &RootManifest,
    keys: &[PackKey],
) -> Result<VecDeque<ObjectToRestore>> {
    let mut by_id = BTreeMap::new();
    for pack in keys {
        let mut key = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(&pack.key_hex, key.as_mut()).context("decode pack key hex")?;
        by_id.insert(pack.pack_id, Arc::new(key));
    }
    let keys = manifest.packs.iter().map(|pack| {
        by_id.get(&pack.id).with_context(|| format!("missing decryption key for pack {}", pack.id))
    });
    let keys = keys.collect::<Result<Vec<_>>>()?;

    let mut chunks: Vec<(u32, ChunkRef)> = manifest.chunks().map(|(slot, &c)| (slot, c)).collect();
    chunks.sort_unstable_by_key(|(_, c)| (c.pack, c.chunk_index));
    let object_of = |c: &ChunkRef| (c.pack, c.object_index(manifest.packs[c.pack as usize].chunks_per_object));
    let objects = chunks
        .chunk_by(|(_, a), (_, b)| object_of(a) == object_of(b))
        .map(|chunks| ObjectToRestore {
            pack: manifest.packs[chunks[0].1.pack as usize],
            key: keys[chunks[0].1.pack as usize].clone(),
            object_index: object_of(&chunks[0].1).1,
            chunks: chunks.to_vec(),
        });
    Ok(objects.collect())
}

/// Whether `object` may start downloading while objects of `chunks_in_flight` chunks are: a
/// restore has [`CHUNKS_IN_FLIGHT`] chunks' worth of objects on their way, each taking its
/// pack's chunks per object, and always at least one object.
fn fits(chunks_in_flight: u32, object: &ObjectToRestore) -> bool {
    chunks_in_flight == 0 || chunks_in_flight + object.pack.chunks_per_object <= CHUNKS_IN_FLIGHT
}

/// What the target of a restore holds where the manifest says zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetHolds {
    /// It may be anything, such as the base image's content: zeros are written.
    Anything,
    /// Every byte of it reads zero: nothing is written.
    Zeros,
}

/// A restore wrote nothing for this long: no object was written, and no answer with links came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoreStalled(pub Duration);

impl std::fmt::Display for RestoreStalled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the restore wrote nothing for {} s", self.0.as_secs())
    }
}

impl std::error::Error for RestoreStalled {}

/// A restore that its caller gave up ([`Ends::given_up`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoreGivenUp;

impl std::fmt::Display for RestoreGivenUp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the restore was given up")
    }
}

impl std::error::Error for RestoreGivenUp {}

/// What ends a restore before it is done.
#[derive(Clone)]
pub struct Ends {
    /// It writes nothing for this long: [`RestoreStalled`].
    pub stall: Duration,
    /// This says so, looked at every [`GIVEN_UP_LOOKED_AT_EVERY`]: [`RestoreGivenUp`].
    pub given_up: Arc<dyn Fn() -> bool + Send + Sync>,
}

impl Ends {
    /// Only a stall of `stall` ends the restore.
    pub fn stall(stall: Duration) -> Self {
        Self { stall, given_up: Arc::new(|| false) }
    }
}

/// How often a restore looks whether its caller gave it up.
pub const GIVEN_UP_LOOKED_AT_EVERY: Duration = Duration::from_secs(1);

/// A restore's target, with when it last wrote a slot to it.
struct Written {
    target: Arc<dyn SlotTarget>,
    last: std::sync::Mutex<tokio::time::Instant>,
}

impl Written {
    fn last(&self) -> tokio::time::Instant {
        *self.last.lock().unwrap()
    }

    /// `step`'s outcome, or [`RestoreStalled`] once nothing was written for `ends.stall`
    /// meanwhile, or [`RestoreGivenUp`] once its caller gave the restore up.
    async fn unless_ended<T>(&self, ends: &Ends, step: impl Future<Output = T>) -> Result<T> {
        tokio::pin!(step);
        loop {
            if (ends.given_up)() {
                return Err(RestoreGivenUp.into());
            }
            let stalled_at = self.last() + ends.stall;
            tokio::select! {
                done = &mut step => return Ok(done),
                _ = tokio::time::sleep_until(stalled_at.min(tokio::time::Instant::now() + GIVEN_UP_LOOKED_AT_EVERY)) => {
                    if self.last() + ends.stall <= tokio::time::Instant::now() {
                        return Err(RestoreStalled(ends.stall).into());
                    }
                }
            }
        }
    }
}

impl SlotTarget for Written {
    fn slot_count(&self) -> u32 {
        self.target.slot_count()
    }

    fn write_slot(&self, slot: u32, buf: &SlotBuf) -> Result<()> {
        self.target.write_slot(slot, buf)?;
        *self.last.lock().unwrap() = tokio::time::Instant::now();
        Ok(())
    }

    fn sync(&self) -> Result<()> {
        self.target.sync()
    }
}

pub struct DeltaRestorer;

impl DeltaRestorer {
    /// Writes what `manifest` says differs from its base image onto `target`; the slots that are
    /// the base image's are the caller's. `ask` gets Control's GET links for the pack objects it
    /// names, in the same order; it is asked as the restore goes, [`RESTORE_LINKS_PER_REQUEST`] at
    /// a time, so a restore may take longer than a link lives. It is bounded by its progress, not
    /// by time: it fails with [`RestoreStalled`] when it writes nothing for `ends.stall`, whether
    /// it waits for objects or for links, and with [`RestoreGivenUp`] once `ends.given_up` says so.
    #[allow(clippy::too_many_arguments)]
    pub async fn restore<F>(
        client: PresignedHttpClient,
        target: Arc<dyn SlotTarget>,
        holds: TargetHolds,
        manifest: &RootManifest,
        keys: &[PackKey],
        ask: F,
        ends: Ends,
    ) -> Result<()>
    where
        F: FnMut(Vec<PackObject>) -> LinksFuture<PresignRestoreResp>,
    {
        ensure!(
            target.slot_count() as usize >= manifest.slots.len(),
            "the restore target has {} slots, the disk {}",
            target.slot_count(),
            manifest.slots.len()
        );
        // Whatever was written goes to the device before this returns, also when the restore
        // failed, wherever it failed: the caller gives the volume up, and what a volume holds
        // must not go on growing after that.
        let restored = Self::restore_slots(client, target.clone(), holds, manifest, keys, ask, &ends).await;
        let synced = tokio::task::spawn_blocking(move || target.sync()).await?;
        restored?;
        synced
    }

    async fn restore_slots<F>(
        client: PresignedHttpClient,
        target: Arc<dyn SlotTarget>,
        holds: TargetHolds,
        manifest: &RootManifest,
        keys: &[PackKey],
        mut ask: F,
        ends: &Ends,
    ) -> Result<()>
    where
        F: FnMut(Vec<PackObject>) -> LinksFuture<PresignRestoreResp>,
    {
        let mut objects = objects_to_restore(manifest, keys)?;
        let zeros = (0u32..).zip(&manifest.slots).filter(|(_, s)| **s == Slot::Zero);
        let zeros: Vec<u32> = match holds {
            TargetHolds::Anything => zeros.map(|(slot, _)| slot).collect(),
            TargetHolds::Zeros => Vec::new(),
        };
        if !zeros.is_empty() {
            let target = target.clone();
            tokio::task::spawn_blocking(move || -> Result<()> {
                let zero = SlotBuf::default();
                zeros.into_iter().try_for_each(|slot| target.write_slot(slot, &zero))
            })
            .await??;
        }

        let mut linked: VecDeque<(ObjectToRestore, String)> = VecDeque::new();
        let mut links_until = Instant::now();
        // Each worker returns the chunks it held a place for.
        let mut in_flight: JoinSet<Result<u32>> = JoinSet::new();
        let mut chunks_in_flight = 0;
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let written = Arc::new(Written { target, last: std::sync::Mutex::new(tokio::time::Instant::now()) });
        let result: Result<()> = async {
            loop {
                if !linked.is_empty() && !is_fresh(links_until) {
                    // They were asked for together: ask for those that are left again.
                    for (object, _) in linked.drain(..).rev() {
                        objects.push_front(object);
                    }
                }
                while linked.front().is_some_and(|(object, _)| fits(chunks_in_flight, object))
                    && let Some((object, url)) = linked.pop_front()
                {
                    let (client, target, mut stopped) = (client.clone(), written.clone(), stopped.clone());
                    let chunks = object.pack.chunks_per_object;
                    chunks_in_flight += chunks;
                    in_flight.spawn(async move {
                        let body = tokio::select! {
                            body = client.get_url(&url) => body?,
                            _ = stopped.wait_for(|stop| *stop) => bail!("another object failed"),
                        };
                        tokio::task::spawn_blocking(move || object.write_into(&*target, &body)).await??;
                        Ok(chunks)
                    });
                }
                if linked.is_empty() && objects.front().is_some_and(|object| fits(chunks_in_flight, object)) {
                    let count = objects.len().min(RESTORE_LINKS_PER_REQUEST);
                    let named = objects.iter().take(count).map(|o| PackObject {
                        pack_id: o.pack.id,
                        object_index: o.object_index,
                    });
                    let asked = written.unless_ended(ends, ask(named.collect())).await?;
                    let Asked { at, links } = asked.context("no download links")?;
                    let urls = links.get_urls;
                    ensure!(urls.len() == count, "{} links for {count} objects", urls.len());
                    links_until = fresh_until(at, links.ttl_secs);
                    ensure!(is_fresh(links_until), "Control did not supply fresh download links");
                    linked.extend(objects.drain(..count).zip(urls));
                    continue;
                }
                match written.unless_ended(ends, in_flight.join_next()).await? {
                    Some(joined) => chunks_in_flight -= joined.context("restore worker panicked")??,
                    None => return Ok(()),
                }
            }
        }
        .await;
        // No worker writes on after this returns: after a failure those that download give up,
        // and those that write, which nothing can abort, are waited for.
        stop.send_replace(true);
        while in_flight.join_next().await.is_some() {}
        result
    }

    /// For tests and benchmarks that hold a `BlobStore`, where pack `id` lies under
    /// `<s3_prefix>/<id>`: signs GET links as they are needed and restores onto a file or device
    /// that holds the base image through `PresignedHttpClient`.
    pub async fn restore_from_store(
        store: Arc<dyn BlobStore>,
        s3_prefix: &str,
        target_path: impl AsRef<Path>,
        manifest: &RootManifest,
        keys: &[PackKey],
    ) -> Result<()> {
        let s3_prefix = s3_prefix.to_owned();
        let ask = move |objects: Vec<PackObject>| {
            let urls: Result<Vec<String>> = objects
                .iter()
                .map(|o| {
                    let key = object_key(&format!("{s3_prefix}/{}", o.pack_id), o.object_index);
                    store.presign_get(&key, WRAPPER_LINK_TTL_SECS)
                })
                .collect();
            let links = urls
                .map(|get_urls| PresignRestoreResp { get_urls, ttl_secs: WRAPPER_LINK_TTL_SECS });
            Box::pin(async move { Ok(Asked { at: Instant::now(), links: links? }) }) as LinksFuture<_>
        };
        let target = Arc::new(BlockDeviceTarget::open(target_path)?);
        let stall = Duration::from_secs(ortam_proto::PROGRESS_STALL_SECS);
        Self::restore(PresignedHttpClient::new()?, target, TargetHolds::Anything, manifest, keys, ask, Ends::stall(stall)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_source::BlockDeviceSource;
    use crate::block_source::tests::{Event, MemoryDisk};
    use crate::chunk::SLOT_BYTES;
    use crate::manifest::tests::base;
    use crate::s3::LocalDirStore;
    use rand::{Rng, RngCore, SeedableRng, rngs::StdRng};
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    /// The chunks per object of the packs these tests store, unless a test says otherwise.
    const K: u32 = ortam_proto::DEFAULT_CHUNKS_PER_OBJECT;
    /// How long the restores of these tests may write nothing, unless a test says otherwise.
    const STALL: Duration = Duration::from_secs(ortam_proto::PROGRESS_STALL_SECS);

    /// A disk image of `slots` slots: some zero, some text, some noise.
    fn image(seed: u64, slots: usize) -> Vec<u8> {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut image = vec![0u8; slots * SLOT_BYTES];
        for slot in image.chunks_mut(SLOT_BYTES) {
            match rng.gen_range(0..4) {
                0 => {}
                1 => rng.fill_bytes(slot),
                _ => {
                    let word: [u8; 13] = rng.r#gen();
                    slot.iter_mut().zip(word.iter().cycle()).for_each(|(b, w)| *b = *w);
                }
            }
        }
        image
    }

    fn source(dir: &Path, name: &str, image: &[u8]) -> Arc<BlockDeviceSource> {
        let path = dir.join(name);
        std::fs::write(&path, image).unwrap();
        Arc::new(BlockDeviceSource::open_readonly(&path).unwrap())
    }

    /// A disk of `slots` slots of one byte repeated, written a slot at a time.
    fn repeated_source(dir: &Path, name: &str, byte: u8, slots: usize) -> Arc<BlockDeviceSource> {
        use std::io::Write;
        let path = dir.join(name);
        let mut file = std::fs::File::create(&path).unwrap();
        let slot = vec![byte; SLOT_BYTES];
        for _ in 0..slots {
            file.write_all(&slot).unwrap();
        }
        Arc::new(BlockDeviceSource::open_readonly(&path).unwrap())
    }

    /// Objects enough that the reader waits: 8 on their way, 8 linked or waiting for links, one
    /// in the channel, one handed on, and more.
    const MANY_OBJECTS: usize = 25;

    fn open_target(path: &Path) -> Arc<BlockDeviceTarget> {
        Arc::new(BlockDeviceTarget::open(path).unwrap())
    }

    fn changed_slots(before: &[u8], after: &[u8]) -> Vec<u32> {
        let pairs = before.chunks(SLOT_BYTES).zip(after.chunks(SLOT_BYTES)).enumerate();
        pairs.filter(|(_, (b, a))| b != a).map(|(slot, _)| slot as u32).collect()
    }

    fn asked_now<T>(links: Result<T>) -> LinksFuture<T>
    where
        T: Send + 'static,
    {
        Box::pin(async move { Ok(Asked { at: Instant::now(), links: links? }) })
    }

    fn key(id: Uuid) -> [u8; 32] {
        Sha256::digest(id.as_bytes()).into()
    }

    fn keys(manifest: &RootManifest) -> Vec<PackKey> {
        let keys = manifest.pack_ids();
        keys.map(|pack_id| PackKey { pack_id, key_hex: hex::encode(key(pack_id)) }).collect()
    }

    async fn save(
        store: &Arc<dyn BlobStore>,
        source: Arc<BlockDeviceSource>,
        touched: &[u32],
        prev: Option<&RootManifest>,
    ) -> UploadResult {
        save_in(store, source, touched, prev, K).await.unwrap()
    }

    /// A save into a pack of objects of `chunks_per_object` chunks.
    async fn save_in(
        store: &Arc<dyn BlobStore>,
        source: Arc<BlockDeviceSource>,
        touched: &[u32],
        prev: Option<&RootManifest>,
        chunks_per_object: u32,
    ) -> Result<UploadResult> {
        let id = Uuid::new_v4();
        let (prefix, store) = (format!("packs/{id}"), store.clone());
        let base = base();
        PackUploader::upload_to_store(store, source, &prefix, &base, touched, prev, id, chunks_per_object, key(id)).await
    }

    fn local_store(dir: &Path) -> Arc<dyn BlobStore> {
        Arc::new(LocalDirStore::new(dir.join("s3")).unwrap())
    }

    #[tokio::test]
    async fn every_save_of_a_chain_restores_bit_for_bit() {
        let dir = tempfile::tempdir().unwrap();
        let store = local_store(dir.path());
        let base_image = image(1, 40);
        let mut now = base_image.clone();
        let mut manifest = None;
        for round in 0..6u64 {
            let before = now.clone();
            let fresh = image(100 + round, 40);
            for slot in (round as usize..40).step_by(round as usize + 2) {
                let range = slot * SLOT_BYTES..(slot + 1) * SLOT_BYTES;
                now[range.clone()].copy_from_slice(&fresh[range]);
            }
            let touched = changed_slots(&before, &now);
            let disk = source(dir.path(), "disk.img", &now);
            let saved = save(&store, disk, &touched, manifest.as_ref()).await;
            let stats = saved.uploaded_pack.unwrap();
            let sizes = stats.objects.iter().map(|o| o.size_bytes).sum::<u64>();
            assert_eq!((stats.packed_bytes, stats.object_count), (sizes, stats.chunk_count.div_ceil(K)));

            let restored = dir.path().join("restored.img");
            std::fs::write(&restored, &base_image).unwrap();
            DeltaRestorer::restore_from_store(
                store.clone(),
                "packs",
                &restored,
                &saved.manifest,
                &keys(&saved.manifest),
            )
            .await
            .unwrap();
            assert!(std::fs::read(&restored).unwrap() == now, "round {round}");
            manifest = Some(saved.manifest);
        }
        // Compaction stored chunks again on the way, and the chain still names several packs.
        assert!(manifest.unwrap().packs.len() > 1);
    }

    /// Each pack says how many chunks its objects hold, and a restore takes the number from it:
    /// a disk whose packs differ in it restores bit for bit.
    #[tokio::test]
    async fn packs_of_different_object_sizes_restore_together() {
        let dir = tempfile::tempdir().unwrap();
        let store = local_store(dir.path());
        let base_image = image(1, 40);
        let mut now = base_image.clone();
        let mut manifest: Option<RootManifest> = None;
        for (round, k) in [3, 16, 1, ortam_proto::MAX_CHUNKS_PER_OBJECT, 8].into_iter().enumerate() {
            let before = now.clone();
            let fresh = image(200 + round as u64, 40);
            for slot in (round..40).step_by(round + 1) {
                let range = slot * SLOT_BYTES..(slot + 1) * SLOT_BYTES;
                now[range.clone()].copy_from_slice(&fresh[range]);
            }
            let touched = changed_slots(&before, &now);
            let disk = source(dir.path(), "disk.img", &now);
            let saved = save_in(&store, disk, &touched, manifest.as_ref(), k).await.unwrap();
            let stats = saved.uploaded_pack.unwrap();
            assert_eq!(stats.object_count, stats.chunk_count.div_ceil(k), "{k} chunks per object");
            let new = |p: &&PackEntry| !manifest.as_ref().is_some_and(|m| m.packs.contains(p));
            let new: Vec<_> = saved.manifest.packs.iter().filter(new).collect();
            assert!(new.len() == 1 && new[0].chunks_per_object == k, "the new pack's entry: {new:?}");
            let restored = dir.path().join("restored.img");
            std::fs::write(&restored, &base_image).unwrap();
            let keys = keys(&saved.manifest);
            DeltaRestorer::restore_from_store(store.clone(), "packs", &restored, &saved.manifest, &keys).await.unwrap();
            assert!(std::fs::read(&restored).unwrap() == now, "round {round}");
            manifest = Some(saved.manifest);
        }
        let sizes: BTreeSet<u32> = manifest.unwrap().packs.iter().map(|p| p.chunks_per_object).collect();
        assert!(sizes.len() > 2, "{sizes:?}");
        // No pack of objects of no chunks, or of more than the most.
        let disk = source(dir.path(), "disk.img", &now);
        for k in [0, ortam_proto::MAX_CHUNKS_PER_OBJECT + 1] {
            let err = save_in(&store, disk.clone(), &[0], None, k).await.unwrap_err();
            assert!(format!("{err:#}").contains("must be 1 to"), "{k}: {err:#}");
        }
    }

    /// A restore has `CHUNKS_IN_FLIGHT` chunks' worth of objects on their way, so fewer of the
    /// larger ones: two objects of 32 chunks, where it would have three of 8 on their way.
    #[tokio::test]
    async fn a_restore_has_as_many_chunks_on_their_way_whatever_the_object_size() {
        let dir = tempfile::tempdir().unwrap();
        let store = local_store(dir.path());
        let k = ortam_proto::MAX_CHUNKS_PER_OBJECT;
        assert_eq!(CHUNKS_IN_FLIGHT / k, 2);
        let n = 3 * k as usize;
        let image = vec![0x11u8; n * SLOT_BYTES];
        let all: Vec<u32> = (0..n as u32).collect();
        let saved = save_in(&store, source(dir.path(), "a.img", &image), &all, None, k).await.unwrap().manifest;
        // The first eight answers take two seconds, and links are good for one: what waits for
        // a place is asked for again.
        let base_url = slow_store(store, |n| Duration::from_secs(if n < 8 { 2 } else { 0 })).await;
        let target = dir.path().join("target.img");
        std::fs::write(&target, vec![0u8; image.len()]).unwrap();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let asks = asked.clone();
        let ask = move |objects: Vec<PackObject>| {
            asks.lock().unwrap().push(objects.len());
            let get_urls = objects
                .iter()
                .map(|o| format!("{base_url}/{}", object_key(&format!("packs/{}", o.pack_id), o.object_index)))
                .collect();
            asked_now(Ok(PresignRestoreResp { get_urls, ttl_secs: LINK_EXPIRY_MARGIN_SECS + 1 }))
        };
        let keys = keys(&saved);
        DeltaRestorer::restore(PresignedHttpClient::new().unwrap(), open_target(&target), TargetHolds::Anything, &saved, &keys, ask, Ends::stall(STALL))
            .await
            .unwrap();
        assert!(std::fs::read(&target).unwrap() == image);
        assert_eq!(*asked.lock().unwrap(), [3, 1]);
    }

    #[tokio::test]
    async fn a_restore_writes_zero_slots_only_onto_what_may_hold_something_else() {
        let dir = tempfile::tempdir().unwrap();
        let store = local_store(dir.path());
        let mut disk = vec![0x11u8; 8 * SLOT_BYTES];
        disk[2 * SLOT_BYTES..4 * SLOT_BYTES].fill(0);
        // Slots 0 and 5 to 7 are the base image's.
        let saved = save(&store, source(dir.path(), "a.img", &disk), &[1, 2, 3, 4], None).await.manifest;
        let restore = async |holds| {
            let target = Arc::new(MemoryDisk::new(vec![0xEE; 8 * SLOT_BYTES]));
            let store = store.clone();
            let ask = move |objects: Vec<PackObject>| {
                let url = |o: &PackObject| {
                    store.presign_get(&object_key(&format!("packs/{}", o.pack_id), o.object_index), 60)
                };
                let urls: Result<Vec<_>> = objects.iter().map(url).collect();
                asked_now(urls.map(|get_urls| PresignRestoreResp { get_urls, ttl_secs: 60 }))
            };
            let (client, keys) = (PresignedHttpClient::new().unwrap(), keys(&saved));
            let restored = DeltaRestorer::restore(client, target.clone(), holds, &saved, &keys, ask, Ends::stall(STALL)).await;
            let mut events = target.events();
            // Whatever was written is synced, also when the restore failed.
            assert_eq!(events.pop(), Some(Event::Synced));
            events.sort_unstable();
            (restored, events, target)
        };
        for (holds, slots) in [(TargetHolds::Anything, vec![1, 2, 3, 4]), (TargetHolds::Zeros, vec![1, 4])] {
            let (restored, events, target) = restore(holds).await;
            restored.unwrap();
            assert_eq!(events, slots.into_iter().map(Event::Written).collect::<Vec<_>>(), "{holds:?}");
            for (slot, content) in target.content.lock().unwrap().chunks(SLOT_BYTES).enumerate() {
                let expected = match slot {
                    1 | 4 => 0x11,
                    2 | 3 if holds == TargetHolds::Anything => 0,
                    _ => 0xEE,
                };
                assert!(content.iter().all(|&b| b == expected), "{holds:?}: slot {slot}");
            }
        }
        let object = object_key(&format!("packs/{}", saved.packs[0].id), 0);
        store.delete(&object).await.unwrap();
        for (holds, slots) in [(TargetHolds::Anything, vec![2, 3]), (TargetHolds::Zeros, vec![])] {
            let (restored, events, _) = restore(holds).await;
            assert!(restored.is_err());
            assert_eq!(events, slots.into_iter().map(Event::Written).collect::<Vec<_>>(), "{holds:?}");
        }
        // What is not known to be on the drive is not restored.
        let nothing = RootManifest::next(&base(), 1, None, None, &[]).unwrap();
        let target = MemoryDisk { sync_fails: true, ..MemoryDisk::new(vec![0; SLOT_BYTES]) };
        let none = |_| asked_now(Err(anyhow::anyhow!("nothing is needed")));
        let (client, holds) = (PresignedHttpClient::new().unwrap(), TargetHolds::Zeros);
        assert!(DeltaRestorer::restore(client, Arc::new(target), holds, &nothing, &[], none, Ends::stall(STALL)).await.is_err());
        // A disk that is all the base image's is not restored onto a smaller one either.
        let (client, small) = (PresignedHttpClient::new().unwrap(), Arc::new(MemoryDisk::new(vec![0; SLOT_BYTES])));
        let larger = RootManifest::next(&base(), 2, None, None, &[]).unwrap();
        assert!(DeltaRestorer::restore(client, small, holds, &larger, &[], none, Ends::stall(STALL)).await.is_err());
    }

    #[tokio::test]
    async fn an_upload_stores_what_the_plan_says_and_is_done_with_each_slot_once() {
        let dir = tempfile::tempdir().unwrap();
        let store = local_store(dir.path());
        let all: Vec<u32> = (0..100).collect();
        let full = source(dir.path(), "a.img", &vec![0x11; 100 * SLOT_BYTES]);
        let before = save(&store, full, &all, None).await.manifest;
        // Most of it is freed, so the next save moves what is left; one slot of that is written
        // after the plan was made.
        let mut now = vec![0u8; 100 * SLOT_BYTES];
        now[..9 * SLOT_BYTES].fill(0x11);
        let freed: Vec<u32> = (9..100).collect();
        let mut plan = SavePlan::of(Some(&before), &freed);
        assert!(plan.optional().eq(0..9));
        plan.mark_changed(4);
        now[4 * SLOT_BYTES] = 0x22;
        let disk = Arc::new(MemoryDisk::new(now));
        let (id, client, signer) = (Uuid::new_v4(), PresignedHttpClient::new().unwrap(), store.clone());
        let ask = move |first: u32, sizes: Vec<u64>| {
            let links = (first..).zip(sizes).map(|(i, size)| {
                signer.presign_put_create_only(i, &object_key(&format!("packs/{id}"), i), 60, size, None)
            });
            asked_now(links.collect())
        };
        let (base, prev) = (base(), Some(&before));
        let saved = PackUploader::upload(client, disk.clone(), &base, plan, prev, id, K, key(id), ask).await;
        let saved = saved.unwrap().manifest;
        let order: Vec<u32> = [vec![4], freed, vec![0, 1, 2, 3, 5, 6, 7, 8]].concat();
        let events: Vec<Event> = order.iter().flat_map(|&s| [Event::Read(s), Event::Done(s)]).collect();
        assert_eq!(disk.events(), events);
        assert_eq!(saved.pack_ids().collect::<Vec<_>>(), [id]);
        let restored = dir.path().join("restored.img");
        std::fs::write(&restored, vec![0xEE; 100 * SLOT_BYTES]).unwrap();
        DeltaRestorer::restore_from_store(store, "packs", &restored, &saved, &keys(&saved)).await.unwrap();
        assert!(std::fs::read(&restored).unwrap() == *disk.content.lock().unwrap());
    }

    #[tokio::test]
    async fn damaged_missing_or_exchanged_objects_fail_a_restore() {
        let dir = tempfile::tempdir().unwrap();
        let store = local_store(dir.path());
        // A full object and one more (of 12 chunks at most).
        let n = K as usize + 12.min(K as usize);
        let noise = |seed| {
            let mut slots = vec![0u8; n * SLOT_BYTES];
            StdRng::seed_from_u64(seed).fill_bytes(&mut slots);
            slots
        };
        let all: Vec<u32> = (0..n as u32).collect();
        let disk = source(dir.path(), "disk.img", &noise(1));
        let saved = save(&store, disk, &all, None).await.manifest;
        let pack = saved.packs[0].id;
        let target = dir.path().join("target.img");
        std::fs::write(&target, vec![0u8; n * SLOT_BYTES]).unwrap();
        let restore = |manifest: RootManifest, keys: Vec<PackKey>, target: std::path::PathBuf| {
            let store = store.clone();
            async move {
                DeltaRestorer::restore_from_store(store, "packs", target, &manifest, &keys)
                    .await
                    .map_err(|e| format!("{e:#}"))
            }
        };
        restore(saved.clone(), keys(&saved), target.clone()).await.unwrap();

        let object = object_key(&format!("packs/{pack}"), 1);
        let good = store.get(&object).await.unwrap().to_vec();
        let mut flipped = good.clone();
        flipped[2 * SLOT_BYTES] ^= 1;
        for (bad, expected) in [
            (flipped, "AEAD authentication failed"),
            (good[..good.len() - 1].to_vec(), "too short"),
            (vec![], "too short"),
        ] {
            store.delete(&object).await.unwrap();
            store.put_create_only(&object, Bytes::from(bad)).await.unwrap();
            let err = restore(saved.clone(), keys(&saved), target.clone()).await.unwrap_err();
            assert!(err.contains(expected), "{err}");
        }
        store.delete(&object).await.unwrap();
        assert!(restore(saved.clone(), keys(&saved), target.clone()).await.is_err());
        store.put_create_only(&object, Bytes::from(good)).await.unwrap();

        // Two slots whose references were exchanged: each chunk knows its slot.
        let mut exchanged = saved.clone();
        exchanged.slots.swap(3, 4);
        let err = restore(exchanged, keys(&saved), target.clone()).await.unwrap_err();
        assert!(err.contains("AEAD authentication failed"), "{err}");
        let err = restore(saved.clone(), vec![], target.clone()).await.unwrap_err();
        assert!(err.contains("missing decryption key"), "{err}");
        let small = dir.path().join("small.img");
        std::fs::write(&small, vec![0u8; (n - 1) * SLOT_BYTES]).unwrap();
        let err = restore(saved.clone(), keys(&saved), small).await.unwrap_err();
        assert!(err.contains("restore target"), "{err}");
        restore(saved.clone(), keys(&saved), target).await.unwrap();
    }

    #[tokio::test]
    async fn links_are_asked_for_in_batches_of_the_sealed_lengths() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(LocalDirStore::new(dir.path().join("s3")).unwrap());
        // 8 x k + (k - 1) noise slots: 9 objects, the last one chunk short (k chunks per object).
        let k = K;
        let short = k - 1;
        let n = 8 * k + short;
        let mut noise = vec![0u8; n as usize * SLOT_BYTES];
        StdRng::seed_from_u64(5).fill_bytes(&mut noise);
        let asked = Arc::new(Mutex::new(Vec::new()));
        let id = Uuid::new_v4();
        let (asks, signer) = (asked.clone(), store.clone());
        // A slot listed twice is still stored once.
        let touched: Vec<u32> = (0..n).chain([7]).collect();
        let saved = PackUploader::upload(
            PresignedHttpClient::new().unwrap(),
            source(dir.path(), "disk.img", &noise),
            &base(),
            SavePlan::of(None, &touched),
            None,
            id,
            K,
            key(id),
            move |first, sizes| {
                asks.lock().unwrap().push((first, sizes.clone()));
                let links: Result<Vec<_>> = (first..)
                    .zip(sizes)
                    .map(|(i, size)| {
                        signer.presign_put_create_only(i, &object_key("packs/p", i), 60, size, None)
                    })
                    .collect();
                asked_now(links)
            },
        )
        .await
        .unwrap();
        let full = max_object_bytes(K) as u64;
        let last = full / u64::from(k) * u64::from(short);
        let per_request = objects_in_flight(K);
        // Eight full objects asked for a batch at a time, then the short one.
        let mut expected: Vec<(u32, Vec<u64>)> =
            (0..8u32).step_by(per_request).map(|first| (first, vec![full; per_request.min(8 - first as usize)])).collect();
        match expected.last_mut() {
            Some((_, sizes)) if sizes.len() < per_request => sizes.push(last),
            _ => expected.push((8, vec![last])),
        }
        assert_eq!(*asked.lock().unwrap(), expected);
        let stats = saved.uploaded_pack.unwrap();
        assert_eq!((stats.chunk_count, stats.object_count), (n, 9));
    }

    #[tokio::test]
    async fn a_link_of_another_object_length_or_count_or_a_stale_one_is_not_used() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(LocalDirStore::new(dir.path().join("s3")).unwrap());
        let disk = source(dir.path(), "disk.img", &vec![0x5Au8; 2 * SLOT_BYTES]);
        for (wrong, expected) in [
            ("length", "fresh link"),
            ("index", "fresh link"),
            ("stale", "fresh link"),
            ("none", "0 links for 1"),
        ] {
            let (signer, id) = (store.clone(), Uuid::new_v4());
            let err = PackUploader::upload(
                PresignedHttpClient::new().unwrap(),
                disk.clone(),
                &base(),
                SavePlan::of(None, &[0, 1]),
                None,
                id,
                K,
                key(id),
                move |first, sizes| {
                    let (mut index, mut ttl, mut length) = (first, 60, sizes[0]);
                    match wrong {
                        "length" => length += 1,
                        "index" => index += 1,
                        _ => ttl = LINK_EXPIRY_MARGIN_SECS,
                    }
                    let link = signer
                        .presign_put_create_only(index, &format!("packs/{id}/0"), ttl, length, None)
                        .map(|l| if wrong == "none" { vec![] } else { vec![l] });
                    asked_now(link)
                },
            )
            .await
            .unwrap_err();
            assert!(format!("{err:#}").contains(expected), "{wrong}: {err:#}");
            assert!(store.list_prefix(&format!("packs/{id}/")).await.unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn control_unreachable_for_the_next_batch_fails_the_save_without_hanging() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(LocalDirStore::new(dir.path().join("s3")).unwrap());
        // More objects than may be on their way at a time.
        let n = MANY_OBJECTS * K as usize;
        let disk = repeated_source(dir.path(), "big.img", 0x5A, n);
        let touched: Vec<u32> = (0..n as u32).collect();
        let (id, base) = (Uuid::new_v4(), base());
        let signer = store.clone();
        let upload = PackUploader::upload(
            PresignedHttpClient::new().unwrap(),
            disk.clone(),
            &base,
            SavePlan::of(None, &touched),
            None,
            id,
            K,
            key(id),
            move |first, sizes| {
                let links = if first == 0 {
                    (first..)
                        .zip(sizes)
                        .map(|(i, s)| signer.presign_put_create_only(i, &object_key("packs/p", i), 60, s, None))
                        .collect()
                } else {
                    Err(anyhow::anyhow!("control unreachable"))
                };
                asked_now(links)
            },
        );
        let result = tokio::time::timeout(Duration::from_secs(20), upload).await.expect("hung");
        let err = format!("{:#}", result.unwrap_err());
        let next = format!("object {}", objects_in_flight(K));
        assert!(err.contains("control unreachable") && err.contains(&next), "{err}");
        // What was uploaded stays for Control's garbage collection; a node never deletes.
        assert!((1..=objects_in_flight(K)).contains(&store.list_prefix("packs/p/").await.unwrap().len()));
        // The reader gave the device up.
        assert_eq!(Arc::strong_count(&disk), 1);
    }

    #[tokio::test]
    async fn a_dropped_upload_releases_the_disk_while_it_waits_for_links() {
        let dir = tempfile::tempdir().unwrap();
        let n = MANY_OBJECTS * K as usize;
        let disk = repeated_source(dir.path(), "big.img", 0x5A, n);
        let touched: Vec<u32> = (0..n as u32).collect();
        let (id, base) = (Uuid::new_v4(), base());
        let upload = PackUploader::upload(
            PresignedHttpClient::new().unwrap(),
            disk.clone(),
            &base,
            SavePlan::of(None, &touched),
            None,
            id,
            K,
            key(id),
            |_, _| Box::pin(std::future::pending()),
        );
        assert!(tokio::time::timeout(Duration::from_secs(2), upload).await.is_err());
        for _ in 0..200 {
            if Arc::strong_count(&disk) == 1 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the reader still holds the device");
    }

    #[tokio::test]
    async fn a_failed_put_ends_the_save_while_the_reader_waits_to_hand_on_more() {
        // The first PUT is refused at once, the seven beside it take a minute.
        let (target, requests) = crate::s3::test_http::slow_target(403, |n| {
            Duration::from_secs(if n == 0 { 0 } else { 60 })
        })
        .await;
        let dir = tempfile::tempdir().unwrap();
        // More objects than may be on their way at a time.
        let n = MANY_OBJECTS * K as usize;
        let disk = repeated_source(dir.path(), "big.img", 0x5A, n);
        let touched: Vec<u32> = (0..n as u32).collect();
        let (id, base) = (Uuid::new_v4(), base());
        let upload = PackUploader::upload(
            PresignedHttpClient::new().unwrap(),
            disk.clone(),
            &base,
            SavePlan::of(None, &touched),
            None,
            id,
            K,
            key(id),
            move |first, sizes| {
                let links = (first..).zip(sizes).map(|(object_index, size)| PresignedUploadLink {
                    object_index,
                    key: "k".into(),
                    put_url: format!("{target}/{object_index}"),
                    required_headers: BTreeMap::from([("content-length".to_owned(), size.to_string())]),
                    expires_at: chrono::Utc::now(),
                    ttl_secs: 60,
                });
                asked_now(Ok(links.collect()))
            },
        );
        let result = tokio::time::timeout(Duration::from_secs(20), upload).await.expect("hung");
        let err = format!("{:#}", result.unwrap_err());
        assert!(err.contains("403"), "{err}");
        assert!(requests.load(std::sync::atomic::Ordering::SeqCst) <= objects_in_flight(K));
        assert_eq!(Arc::strong_count(&disk), 1, "the reader still holds the device");
    }

    #[tokio::test]
    async fn links_live_from_when_the_request_that_was_answered_was_sent() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(LocalDirStore::new(dir.path().join("s3")).unwrap());
        let disk = source(dir.path(), "disk.img", &vec![0x5Au8; SLOT_BYTES]);
        let base = base();
        for (age, fine) in [(0, true), (29, true), (31, false)] {
            let (signer, id) = (store.clone(), Uuid::new_v4());
            let saved = PackUploader::upload(
                PresignedHttpClient::new().unwrap(),
                disk.clone(),
                &base,
                SavePlan::of(None, &[0]),
                None,
                id,
                K,
                key(id),
                move |first, sizes| {
                    let key = object_key(&format!("packs/{id}"), first);
                    let link = signer.presign_put_create_only(first, &key, 60, sizes[0], None);
                    let at = Instant::now() - Duration::from_secs(age);
                    Box::pin(async move { Ok(Asked { at, links: vec![link?] }) })
                },
            );
            assert_eq!(saved.await.is_ok(), fine, "asked for {age} s ago");
        }
    }

    #[tokio::test]
    async fn a_failing_upload_is_not_retried_once_its_link_is_no_longer_fresh() {
        let (base_url, requests) = crate::s3::test_http::echo_target(500).await;
        let link = PresignedUploadLink {
            object_index: 0,
            key: "packs/p/0".into(),
            put_url: format!("{base_url}/bucket/packs/p/0"),
            required_headers: BTreeMap::from([("content-length".to_owned(), "3".to_owned())]),
            expires_at: chrono::Utc::now() + chrono::Duration::seconds(31),
            ttl_secs: LINK_EXPIRY_MARGIN_SECS + 1,
        };
        // The link stays fresh for 280 ms more. The third attempt comes at least 300 ms after
        // the first (backoffs of at least 100 and 200 ms), so it can never be within that; the
        // first is, and on a quick machine the second.
        let asked_at = Instant::now() - Duration::from_millis(720);
        let object = SealedObject { index: 0, body: Bytes::from_static(b"abc") };
        let link = TimedLink::new(link, asked_at);
        let err = upload_object(&PresignedHttpClient::new().unwrap(), object, link).await.unwrap_err();
        let sent = requests.load(std::sync::atomic::Ordering::SeqCst);
        assert!((1..=2).contains(&sent), "{sent} attempts: {err:#}");
        assert!(format!("{err:#}").contains("no longer fresh"), "{err:#}");
    }

    #[tokio::test]
    async fn a_batch_whose_links_went_stale_while_it_waited_is_linked_again() {
        // D objects on their way at once (D links a request): the first object is stored at once,
        // the D after it take 2 s, the others are quick.
        const D: usize = objects_in_flight(K);
        let (target, _) = crate::s3::test_http::slow_target(200, |n| {
            Duration::from_secs(if (1..D + 1).contains(&n) { 2 } else { 0 })
        })
        .await;
        let (sender, receiver) = tokio::sync::mpsc::channel(2 * D);
        for index in 0..2 * D as u32 {
            let body = Bytes::from(vec![index as u8; 100]);
            sender.try_send(SealedObject { index, body }).ok().unwrap();
        }
        drop(sender);
        let asked = Arc::new(Mutex::new(Vec::new()));
        let asks = asked.clone();
        let digests = upload_objects(PresignedHttpClient::new().unwrap(), receiver, D, Arc::new(|_| {}), move |first, sizes| {
            asks.lock().unwrap().push((first, sizes.len()));
            // The second batch's links are good for one second.
            let ttl_secs = if first == D as u32 { LINK_EXPIRY_MARGIN_SECS + 1 } else { 60 };
            let links = (first..).zip(sizes).map(|(object_index, size)| PresignedUploadLink {
                object_index,
                key: "k".into(),
                put_url: format!("{target}/{object_index}"),
                required_headers: BTreeMap::from([("content-length".to_owned(), size.to_string())]),
                expires_at: chrono::Utc::now(),
                ttl_secs,
            });
            let links = links.collect();
            asked_now(Ok(links))
        });
        let digests = digests.await.unwrap();
        let indices: Vec<u32> = digests.iter().map(|d| d.object_index).collect();
        assert_eq!(indices, (0..2 * D as u32).collect::<Vec<_>>());
        assert_eq!(digests[D + 1].sha256_hex, hex::encode(Sha256::digest([(D + 1) as u8; 100])));
        // What waited longer than that is asked for again, together.
        assert_eq!(*asked.lock().unwrap(), [(0, D), (D as u32, D), (D as u32 + 1, D - 1)]);
    }

    /// Each object is told as soon as it is stored, also while the next batch's links are still
    /// asked for: a save's clock sees its upload go on.
    #[tokio::test]
    async fn each_stored_object_is_told_at_once_also_while_links_are_asked_for() {
        // The first batch's objects take a moment each; the second batch's links take longer.
        const D: usize = objects_in_flight(K);
        let (target, _) = crate::s3::test_http::slow_target(200, |n| Duration::from_millis(if n < D { 200 } else { 0 })).await;
        let (sender, receiver) = tokio::sync::mpsc::channel(2 * D);
        for index in 0..2 * D as u32 {
            sender.try_send(SealedObject { index, body: Bytes::from(vec![index as u8; 100]) }).ok().unwrap();
        }
        drop(sender);
        let told = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let seen_while_asking = Arc::new(Mutex::new(None));
        let (counts, seen) = (told.clone(), seen_while_asking.clone());
        let tell: Arc<dyn Fn(u64) + Send + Sync> = Arc::new(move |bytes| {
            counts.fetch_add(bytes, std::sync::atomic::Ordering::SeqCst);
        });
        let digests = upload_objects(PresignedHttpClient::new().unwrap(), receiver, D, tell, move |first, sizes| {
            let links: Vec<PresignedUploadLink> = (first..)
                .zip(sizes)
                .map(|(object_index, size)| PresignedUploadLink {
                    object_index,
                    key: "k".into(),
                    put_url: format!("{target}/{object_index}"),
                    required_headers: BTreeMap::from([("content-length".to_owned(), size.to_string())]),
                    expires_at: chrono::Utc::now(),
                    ttl_secs: 60,
                })
                .collect();
            let (told, seen) = (told.clone(), seen.clone());
            Box::pin(async move {
                if first > 0 {
                    // While this ask is answered, the first batch's other objects are stored.
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                    *seen.lock().unwrap() = Some(told.load(std::sync::atomic::Ordering::SeqCst));
                }
                Ok(Asked { at: Instant::now(), links })
            })
        });
        assert_eq!(digests.await.unwrap().len(), 2 * D);
        let seen = seen_while_asking.lock().unwrap().expect("the second batch was asked for");
        assert_eq!(seen, 100 * D as u64, "every object of the first batch was told before the next links came");
    }

    #[tokio::test]
    async fn a_restore_asks_for_links_a_batch_at_a_time_and_only_for_what_it_needs() {
        let dir = tempfile::tempdir().unwrap();
        let store = local_store(dir.path());
        // 75 saves of one slot each, so 75 packs of one object; then a save that rewrites the
        // first four slots, so the first four packs are no longer used: 72 objects to restore.
        let n = 75;
        let first = vec![0x11u8; n * SLOT_BYTES];
        let disk = source(dir.path(), "a.img", &first);
        let mut saved = None;
        for slot in 0..n as u32 {
            saved = Some(save(&store, disk.clone(), &[slot], saved.as_ref()).await.manifest);
        }
        let mut now = first.clone();
        now[..4 * SLOT_BYTES].fill(0x22);
        let touched: Vec<u32> = (0..4).collect();
        let disk = source(dir.path(), "b.img", &now);
        let saved = save(&store, disk, &touched, saved.as_ref()).await.manifest;
        let target = dir.path().join("target.img");
        std::fs::write(&target, vec![0u8; now.len()]).unwrap();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let asks = asked.clone();
        DeltaRestorer::restore(
            PresignedHttpClient::new().unwrap(),
            open_target(&target),
            TargetHolds::Anything,
            &saved,
            &keys(&saved),
            move |objects| {
                asks.lock().unwrap().push(objects.clone());
                let urls: Result<Vec<_>> = objects
                    .iter()
                    .map(|o| store.presign_get(&object_key(&format!("packs/{}", o.pack_id), o.object_index), 60))
                    .collect();
                let answer = urls.map(|get_urls| PresignRestoreResp { get_urls, ttl_secs: 60 });
                asked_now(answer)
            },
            Ends::stall(STALL),
        )
        .await
        .unwrap();
        assert!(std::fs::read(&target).unwrap() == now);
        let asked = asked.lock().unwrap();
        let per_request = RESTORE_LINKS_PER_REQUEST;
        assert_eq!(asked.iter().map(Vec::len).collect::<Vec<_>>(), [per_request, per_request, 72 - 2 * per_request]);
        // The 71 packs still used and the last save's one.
        let distinct: BTreeSet<_> = asked.iter().flatten().map(|o| (o.pack_id, o.object_index)).collect();
        assert_eq!(distinct.len(), 72);
    }

    /// Serves `store`'s objects, the n-th request (from 0) after `delay(n)`.
    async fn slow_store(store: Arc<dyn BlobStore>, delay: fn(usize) -> Duration) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            for n in 0.. {
                let (mut socket, _) = listener.accept().await.unwrap();
                let store = store.clone();
                tokio::spawn(async move {
                    let mut request = [0u8; 4096];
                    let got = socket.read(&mut request).await.unwrap();
                    let request = String::from_utf8_lossy(&request[..got]).into_owned();
                    let path = request.split_whitespace().nth(1).unwrap()[1..].to_owned();
                    let body = store.get(&path).await.unwrap();
                    tokio::time::sleep(delay(n)).await;
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    socket.write_all(head.as_bytes()).await.unwrap();
                    socket.write_all(&body).await.unwrap();
                });
            }
        });
        base_url
    }

    #[tokio::test]
    async fn a_restore_outlives_its_links() {
        let dir = tempfile::tempdir().unwrap();
        let store = local_store(dir.path());
        // 20 objects (20 saves of one slot: as many packs of one object): eight on their way
        // for 2 s, while links are good for one.
        let image = vec![0x11u8; 20 * SLOT_BYTES];
        let disk = source(dir.path(), "a.img", &image);
        let mut saved = None;
        for slot in 0..20 {
            saved = Some(save(&store, disk.clone(), &[slot], saved.as_ref()).await.manifest);
        }
        let saved = saved.unwrap();
        let base_url = slow_store(store, |n| Duration::from_secs(if n < 8 { 2 } else { 0 })).await;
        let target = dir.path().join("target.img");
        std::fs::write(&target, vec![0u8; image.len()]).unwrap();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let keys = keys(&saved);
        let restore = |ttl_secs: u64, count: usize| {
            let asks = asked.clone();
            let base_url = base_url.clone();
            DeltaRestorer::restore(
                PresignedHttpClient::new().unwrap(),
                open_target(&target),
                TargetHolds::Anything,
                &saved,
                &keys,
                move |objects| {
                    asks.lock().unwrap().push(objects.len());
                    let mut get_urls: Vec<String> = objects
                        .iter()
                        .map(|o| {
                            let key = object_key(&format!("packs/{}", o.pack_id), o.object_index);
                            format!("{base_url}/{key}")
                        })
                        .collect();
                    get_urls.truncate(count);
                    asked_now(Ok(PresignRestoreResp { get_urls, ttl_secs }))
                },
                Ends::stall(STALL),
            )
        };
        let err = format!("{:#}", restore(60, 19).await.unwrap_err());
        assert!(err.contains("19 links for 20 objects"), "{err}");
        let err = format!("{:#}", restore(LINK_EXPIRY_MARGIN_SECS, 20).await.unwrap_err());
        assert!(err.contains("fresh download links"), "{err}");
        asked.lock().unwrap().clear();
        restore(LINK_EXPIRY_MARGIN_SECS + 1, 20).await.unwrap();
        assert!(std::fs::read(&target).unwrap() == image);
        let asked = asked.lock().unwrap();
        assert_eq!(asked[..2], [20, 20 - objects_in_flight(K)], "{asked:?}");
    }

    /// A restore of `objects` objects of one slot each, the n-th downloaded after `delay(n)`.
    async fn restore_objects(dir: &Path, objects: u32, delay: fn(usize) -> Duration, ends: Ends) -> (Result<()>, Arc<BlockDeviceTarget>, Duration) {
        let store = local_store(dir);
        let mut noise = vec![0u8; objects as usize * SLOT_BYTES];
        StdRng::seed_from_u64(9).fill_bytes(&mut noise);
        let mut saved = None;
        let disk = source(dir, "a.img", &noise);
        for slot in 0..objects {
            saved = Some(save(&store, disk.clone(), &[slot], saved.as_ref()).await.manifest);
        }
        let saved = saved.unwrap();
        let base_url = slow_store(store, delay).await;
        let path = dir.join("target.img");
        std::fs::write(&path, vec![0u8; noise.len()]).unwrap();
        let target = open_target(&path);
        let ask = move |objects: Vec<PackObject>| {
            let get_urls = objects.iter().map(|o| format!("{base_url}/{}", object_key(&format!("packs/{}", o.pack_id), o.object_index))).collect();
            asked_now(Ok(PresignRestoreResp { get_urls, ttl_secs: 600 }))
        };
        let began = Instant::now();
        let restored = DeltaRestorer::restore(PresignedHttpClient::new().unwrap(), target.clone(), TargetHolds::Anything, &saved, &keys(&saved), ask, ends).await;
        let took = began.elapsed();
        if restored.is_ok() {
            assert!(std::fs::read(&path).unwrap() == noise);
        }
        (restored, target, took)
    }

    #[tokio::test]
    async fn a_restore_that_goes_forward_is_not_cut_however_long_it_takes() {
        let dir = tempfile::tempdir().unwrap();
        // 48 objects, each 400 ms on its way, so about 2.4 s in all: longer than the bound,
        // with no gap as long.
        let (restored, _, took) = restore_objects(dir.path(), 48, |_| Duration::from_millis(400), Ends::stall(Duration::from_secs(1))).await;
        restored.unwrap();
        assert!(took > Duration::from_secs(2), "{took:?}");
    }

    #[tokio::test]
    async fn a_restore_that_writes_nothing_for_its_bound_fails_and_leaves_no_worker() {
        let dir = tempfile::tempdir().unwrap();
        // The first 8 objects come; then every object takes a minute.
        let delay = |n| Duration::from_secs(if n < 8 { 0 } else { 60 });
        let (restored, target, took) = restore_objects(dir.path(), 24, delay, Ends::stall(Duration::from_secs(1))).await;
        let err = restored.unwrap_err();
        assert_eq!(err.downcast_ref::<RestoreStalled>(), Some(&RestoreStalled(Duration::from_secs(1))), "{err:#}");
        assert!(took < Duration::from_secs(10), "{took:?}");
        assert_eq!(Arc::strong_count(&target), 1, "a worker outlived the restore");
    }

    /// A target whose writes wait until it is opened.
    struct Gate {
        target: Arc<BlockDeviceTarget>,
        open: Mutex<bool>,
        opened: std::sync::Condvar,
        writing: std::sync::atomic::AtomicUsize,
    }

    impl SlotTarget for Gate {
        fn slot_count(&self) -> u32 {
            self.target.slot_count()
        }

        fn write_slot(&self, slot: u32, buf: &SlotBuf) -> Result<()> {
            self.writing.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut open = self.open.lock().unwrap();
            while !*open {
                open = self.opened.wait(open).unwrap();
            }
            drop(open);
            self.target.write_slot(slot, buf)
        }

        fn sync(&self) -> Result<()> {
            self.target.sync()
        }
    }

    /// A write that hangs stalls the restore, which returns only once that write has ended: no
    /// write to the disk outlives it.
    #[tokio::test]
    async fn a_restore_that_stalls_in_a_write_returns_only_after_the_write() {
        let dir = tempfile::tempdir().unwrap();
        let store = local_store(dir.path());
        let disk = source(dir.path(), "a.img", &vec![0x11u8; 4 * SLOT_BYTES]);
        let saved = save(&store, disk, &[0, 1, 2, 3], None).await.manifest;
        let path = dir.path().join("target.img");
        std::fs::write(&path, vec![0u8; 4 * SLOT_BYTES]).unwrap();
        let gate = Arc::new(Gate { target: open_target(&path), open: Mutex::new(false), opened: std::sync::Condvar::new(), writing: Default::default() });
        let ask = move |objects: Vec<PackObject>| {
            let urls: Result<Vec<_>> = objects
                .iter()
                .map(|o| store.presign_get(&object_key(&format!("packs/{}", o.pack_id), o.object_index), 60))
                .collect();
            asked_now(urls.map(|get_urls| PresignRestoreResp { get_urls, ttl_secs: 60 }))
        };
        let keys = keys(&saved);
        let target: Arc<dyn SlotTarget> = gate.clone();
        let restore = tokio::spawn(async move {
            DeltaRestorer::restore_slots(PresignedHttpClient::new().unwrap(), target, TargetHolds::Zeros, &saved, &keys, ask, &Ends::stall(Duration::from_millis(300))).await
        });
        // Past the bound, the write still hangs, and so does the restore.
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(gate.writing.load(std::sync::atomic::Ordering::SeqCst) > 0, "a write began");
        assert!(!restore.is_finished(), "the restore returned while a write to the disk went on");
        *gate.open.lock().unwrap() = true;
        gate.opened.notify_all();
        let err = tokio::time::timeout(Duration::from_secs(10), restore).await.expect("returned").unwrap().unwrap_err();
        assert!(err.downcast_ref::<RestoreStalled>().is_some(), "{err:#}");
        assert_eq!(Arc::strong_count(&gate), 1, "a worker outlived the restore");
    }

    /// A restore its caller gives up ends within about a second, also while its downloads hang,
    /// and leaves no worker.
    #[tokio::test]
    async fn a_restore_that_its_caller_gives_up_ends_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let given_up = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = given_up.clone();
        let ends = Ends { stall: STALL, given_up: Arc::new(move || flag.load(std::sync::atomic::Ordering::SeqCst)) };
        let giving_up = async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            given_up.store(true, std::sync::atomic::Ordering::SeqCst);
        };
        // The first 8 objects come; then every object takes a minute.
        let delay = |n| Duration::from_secs(if n < 8 { 0 } else { 60 });
        let ((restored, target, took), ()) = tokio::join!(restore_objects(dir.path(), 24, delay, ends), giving_up);
        let err = restored.unwrap_err();
        assert!(err.downcast_ref::<RestoreGivenUp>().is_some(), "{err:#}");
        assert!(took < Duration::from_secs(5), "{took:?}");
        assert_eq!(Arc::strong_count(&target), 1, "a worker outlived the restore");
    }

    #[tokio::test]
    async fn a_restore_whose_links_do_not_come_fails_at_its_bound() {
        let dir = tempfile::tempdir().unwrap();
        let store = local_store(dir.path());
        let disk = source(dir.path(), "a.img", &vec![0x11u8; 4 * SLOT_BYTES]);
        let saved = save(&store, disk, &[0, 1, 2, 3], None).await.manifest;
        let target = dir.path().join("target.img");
        std::fs::write(&target, vec![0u8; 4 * SLOT_BYTES]).unwrap();
        let never = |_| Box::pin(std::future::pending()) as LinksFuture<PresignRestoreResp>;
        let keys = keys(&saved);
        let restore = DeltaRestorer::restore(PresignedHttpClient::new().unwrap(), open_target(&target), TargetHolds::Anything, &saved, &keys, never, Ends::stall(Duration::from_millis(300)));
        let err = tokio::time::timeout(Duration::from_secs(10), restore).await.expect("waited").unwrap_err();
        assert!(err.downcast_ref::<RestoreStalled>().is_some(), "{err:#}");
    }

    #[tokio::test]
    async fn a_failed_restore_does_not_wait_for_the_other_downloads() {
        let dir = tempfile::tempdir().unwrap();
        let store = local_store(dir.path());
        let disk = source(dir.path(), "a.img", &vec![0x11u8; 80 * SLOT_BYTES]);
        let all: Vec<u32> = (0..80).collect();
        let saved = save(&store, disk, &all, None).await.manifest;
        // The first object is refused at once, the others take a minute.
        let (target_url, _) = crate::s3::test_http::slow_target(403, |n| {
            Duration::from_secs(if n == 0 { 0 } else { 60 })
        })
        .await;
        let target = dir.path().join("target.img");
        std::fs::write(&target, vec![0u8; 80 * SLOT_BYTES]).unwrap();
        let keys = keys(&saved);
        let (client, target) = (PresignedHttpClient::new().unwrap(), open_target(&target));
        let restore = DeltaRestorer::restore(client, target, TargetHolds::Anything, &saved, &keys, move |objects| {
            let get_urls = objects.iter().map(|o| format!("{target_url}/{}", o.object_index)).collect();
            asked_now(Ok(PresignRestoreResp { get_urls, ttl_secs: 600 }))
        }, Ends::stall(STALL));
        let restored = tokio::time::timeout(Duration::from_secs(20), restore).await.expect("waited");
        let err = format!("{:#}", restored.unwrap_err());
        assert!(err.contains("403"), "{err}");
    }

    #[tokio::test]
    async fn a_failed_restore_returns_only_after_its_workers_ended() {
        let dir = tempfile::tempdir().unwrap();
        let store = local_store(dir.path());
        let mut noise = vec![0u8; 64 * SLOT_BYTES];
        StdRng::seed_from_u64(8).fill_bytes(&mut noise);
        let all: Vec<u32> = (0..64).collect();
        let saved = save(&store, source(dir.path(), "a.img", &noise), &all, None).await.manifest;
        // One of eight objects that are restored at the same time is missing.
        store.delete(&object_key(&format!("packs/{}", saved.packs[0].id), 0)).await.unwrap();
        let path = dir.path().join("target.img");
        std::fs::write(&path, vec![0u8; noise.len()]).unwrap();
        let target = open_target(&path);
        let ask = move |objects: Vec<PackObject>| {
            let urls: Result<Vec<_>> = objects
                .iter()
                .map(|o| store.presign_get(&object_key(&format!("packs/{}", o.pack_id), o.object_index), 60))
                .collect();
            asked_now(urls.map(|get_urls| PresignRestoreResp { get_urls, ttl_secs: 60 }))
        };
        let restored = DeltaRestorer::restore_slots(
            PresignedHttpClient::new().unwrap(),
            target.clone(),
            TargetHolds::Anything,
            &saved,
            &keys(&saved),
            ask,
            &Ends::stall(STALL),
        )
        .await;
        // Every worker holds the target while it may write to it.
        assert_eq!(Arc::strong_count(&target), 1, "a worker outlived the restore");
        assert!(restored.is_err());
    }
}
