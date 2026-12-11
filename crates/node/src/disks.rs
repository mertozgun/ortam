//! A Sandbox's disk on this node (ADR 0025): how a Start makes or takes it, how it is saved at
//! rest, how it ends, goes to quarantine, and is told of to Control.

use crate::record::{DiskRecord, QuarantineRecord};
use crate::volumes::{Kind, Room, Starting, Volume};
use crate::save_clock::{Moved, SaveClock};
use crate::{NodeState, OpErr, Operation, SaveTarget};
use anyhow::{Context, Result, bail, ensure};
use ortam_proto::{CachedSandboxEntry, QuarantinedDiskReport, UploadedManifestStats};
use ortam_storage::{BlockDeviceSource, BlockDeviceTarget, Digests, RootManifest, SavePlan, SlotBuf, SlotDigest, SlotSource};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{info, warn};
use uuid::Uuid;

/// How long a Start waits for wipes to make its room before it answers that space is being
/// cleared.
pub(crate) const WAIT_FOR_WIPES: Duration = Duration::from_secs(120);
/// A compare that has its turn later than this, and the time to read its disk, before its
/// save's ceiling is not begun.
const READ_AND_UPLOAD: Duration = Duration::from_secs(60);
/// How long a save at rest tries to download the manifest it builds on before it reads its
/// disk: one request's own limit, so that a store that does not answer leaves the save most of its
/// stall bound for the read, which moves.
const PREFETCH_FOR: Duration = Duration::from_secs(60);
/// What a compare is taken to read at the least.
const READ_BYTES_PER_SEC: u64 = 500 << 20;

/// The volumes a compare is reading. A compare is not cancelled once it reads, but whoever
/// waited for it can be: what removes, renames or grows the volume waits for the read to end.
#[derive(Default)]
pub struct Readers(Mutex<BTreeMap<String, usize>>);

/// One read of a volume, for as long as it lasts.
pub struct Reading {
    readers: Arc<Readers>,
    name: String,
}

impl Readers {
    pub fn start(self: &Arc<Self>, kind: &Kind) -> Reading {
        let name = kind.name();
        *self.0.lock().unwrap().entry(name.clone()).or_default() += 1;
        Reading { readers: self.clone(), name }
    }

    /// Whether something reads the volume now.
    pub fn any_of(&self, kind: &Kind) -> bool {
        self.0.lock().unwrap().get(&kind.name()).is_some_and(|n| *n > 0)
    }

    /// Until nothing reads the volume.
    pub async fn none_of(&self, kind: &Kind) {
        let name = kind.name();
        while self.0.lock().unwrap().get(&name).is_some_and(|n| *n > 0) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

impl Drop for Reading {
    fn drop(&mut self) {
        let mut counts = self.readers.0.lock().unwrap();
        if let Some(n) = counts.get_mut(&self.name) {
            *n -= 1;
            if *n == 0 {
                counts.remove(&self.name);
            }
        }
    }
}

/// A disk read whole and compared.
pub struct Compared {
    kind: Kind,
    device: crate::volumes::group::Device,
    /// What the kernel counted as written to it before it was read.
    written: u64,
    source: Arc<BlockDeviceSource>,
    digests: Digests,
    changed: Vec<u32>,
    incremental: bool,
    /// Every slot was read, not only the candidates.
    whole: bool,
    /// Last: it ends once the source is closed.
    reading: Reading,
}

/// A save at rest that was made.
pub struct Saved {
    /// `None`: nothing differed from the restore point Control named.
    pub uploaded: Option<(ortam_storage::UploadResult, UploadedManifestStats)>,
    /// Built on the restore point Control named.
    pub incremental: bool,
    /// Every slot was read.
    pub compared: bool,
    pub changed_bytes: u64,
    pub digests: Digests,
}

/// A disk's source for an upload, which holds the disk's reading for as long as anything reads
/// it, also a reader the upload left behind when it was dropped.
struct HeldSource {
    source: Arc<BlockDeviceSource>,
    _reading: Arc<Reading>,
    moved: Moved,
}

impl SlotSource for HeldSource {
    fn slot_count(&self) -> u32 {
        self.source.slot_count()
    }

    fn read_slot(&self, slot: u32, buf: &mut SlotBuf) -> Result<()> {
        self.source.read_slot(slot, buf)?;
        self.moved.add(buf.len() as u64);
        Ok(())
    }

    fn done_with(&self, slot: u32) {
        self.source.done_with(slot)
    }
}

/// A disk read for a compare, which counts what it reads for the save's clock.
struct CountedSource<'a> {
    source: &'a BlockDeviceSource,
    moved: &'a Moved,
}

impl SlotSource for CountedSource<'_> {
    fn slot_count(&self) -> u32 {
        self.source.slot_count()
    }

    fn read_slot(&self, slot: u32, buf: &mut SlotBuf) -> Result<()> {
        self.source.read_slot(slot, buf)?;
        self.moved.add(buf.len() as u64);
        Ok(())
    }

    fn done_with(&self, slot: u32) {
        self.source.done_with(slot)
    }
}

/// `work` until it ends or the save's clock gives up (it stalled, or its ceiling came); then the
/// work is dropped, which tells a compare's read to stop (`StopOnDrop`) and an upload's requests
/// to end. Every caller of `compare_at_rest` (a Stop, a promote, a stopped save) has its whole
/// compare and upload bounded so.
pub(crate) async fn give_up<T>(clock: &SaveClock, work: impl std::future::Future<Output = T>, what: &str) -> Result<T> {
    tokio::select! {
        biased;
        expired = clock.expired() => bail!("{what} gave up: {}", clock.why(expired)),
        done = work => Ok(done),
    }
}

/// Sets its flag when dropped: a compare whose answer nobody waits for any more stops reading.
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Whether a cold Start that restores `restoring` may replace a complete disk of its Sandbox
/// with this record; `committed`: restore points Control says it committed that the disk may be
/// saved as.
fn replaceable(record: Option<&DiskRecord>, restoring: Option<uuid::Uuid>, committed: &[uuid::Uuid]) -> Result<()> {
    match record {
        // Without a record it may be anything; with one that is not doomed and not saved, it is
        // newer than what object storage has.
        None => bail!("this node holds a disk of the Sandbox that may be newer than its restore point; it is not replaced"),
        Some(r) if r.local_dirty() && !r.doomed => {
            bail!("this node holds a disk of the Sandbox that may be newer than its restore point; it is not replaced")
        }
        // Saved as another restore point than one Control named as committed: Control decides
        // about that disk first (ADR 0025's table), and the Start is asked again.
        Some(r) if r.saved_as.is_some_and(|rp| Some(rp) != restoring && !committed.contains(&rp)) => Err(anyhow::Error::new(DiskBeingSettled)),
        Some(_) => Ok(()),
    }
}

/// A Start meets a disk of its Sandbox saved as another restore point. Control decides about it
/// on the next heartbeat (every 3 s) and the node acts on its answer: asked again after this, the
/// Start finds it gone, quarantined, or (rarely) still there, and waits once more.
#[derive(Debug)]
struct DiskBeingSettled;

const DISK_BEING_SETTLED_SECS: u64 = 10;

impl std::fmt::Display for DiskBeingSettled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("this node holds a disk of the Sandbox saved as another restore point; Control decides about it before it is replaced")
    }
}

impl std::error::Error for DiskBeingSettled {}

/// How long the restore of a Start may write nothing before it fails.
pub(crate) const RESTORE_STALL: Duration = Duration::from_secs(ortam_proto::PROGRESS_STALL_SECS);
/// What a Start whose restore stalled says to ask again after: object storage that did not
/// deliver for minutes may be back soon, or not.
const RESTORE_STALLED_RETRY_SECS: u64 = 30;

/// A Start refused before its VM exists: `restore_stalled` when its restore wrote nothing for
/// [`RESTORE_STALL`], which may go better later; `server_shutting_down` when the server began to
/// shut down meanwhile, which another server may take.
pub(crate) fn refused_or_stalled(e: anyhow::Error) -> OpErr {
    if e.downcast_ref::<ortam_storage::RestoreStalled>().is_some() {
        return OpErr::Later(ortam_proto::RESTORE_STALLED, RESTORE_STALLED_RETRY_SECS);
    }
    if e.downcast_ref::<ServerShuttingDown>().is_some() || e.downcast_ref::<ortam_storage::RestoreGivenUp>().is_some() {
        return OpErr::Later(ortam_proto::SERVER_SHUTTING_DOWN, crate::SHUTTING_DOWN_RETRY_SECS);
    }
    OpErr::StartRejected(e)
}

/// The server began to shut down while a Start got its disk ready: what it waited for or
/// downloaded is given up, so that the drain need not wait for it, and another server takes the
/// Start (`refused_or_stalled`).
#[derive(Debug)]
pub(crate) struct ServerShuttingDown;

impl std::fmt::Display for ServerShuttingDown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the server shuts down: the Start is given up before its VM")
    }
}

impl std::error::Error for ServerShuttingDown {}

/// How often a Start that waits looks whether the server began to shut down.
const DRAIN_LOOKED_AT_EVERY: Duration = Duration::from_secs(1);

/// How a refusal to replace a disk is answered: `503` to be asked again for a disk Control is
/// about to decide about, else a refused Start.
fn refused_start(e: anyhow::Error) -> OpErr {
    match e.downcast_ref::<DiskBeingSettled>() {
        Some(_) => OpErr::Later(ortam_proto::DISK_BEING_SETTLED, DISK_BEING_SETTLED_SECS),
        None => OpErr::StartRejected(e),
    }
}

impl NodeState {
    /// The device of a Sandbox's disk, for its VM.
    pub(crate) fn disk_path(&self, id: Uuid) -> String {
        self.volumes.path(&Kind::Disk(id)).to_string_lossy().into_owned()
    }

    /// The record of the disk here, if the disk is the volume it names and is complete.
    pub(crate) fn disk_here(&self, id: Uuid) -> Result<Option<(DiskRecord, Volume)>> {
        let Some(record) = self.records.disk(id)? else { return Ok(None) };
        let volume = self.volumes.find(&Kind::Disk(id))?;
        Ok(volume.filter(|v| v.lvm_uuid == record.lvm_uuid && !v.incomplete).map(|v| (record, v)))
    }

    /// Waits for room while it is being cleared, up to the Start's own patience.
    /// `step`'s outcome, or [`ServerShuttingDown`] once the server begins to shut down: for what a
    /// Start waits for before its VM, which then is not booted anyway.
    pub(crate) async fn unless_draining<T>(&self, step: impl std::future::Future<Output = T>) -> Result<T> {
        tokio::pin!(step);
        loop {
            if self.shutdown.draining() {
                return Err(ServerShuttingDown.into());
            }
            tokio::select! {
                done = &mut step => return Ok(done),
                () = tokio::time::sleep(DRAIN_LOOKED_AT_EVERY) => {}
            }
        }
    }

    pub(crate) async fn with_room<T: Send + 'static>(&self, make: impl Fn() -> Result<Room<T>> + Send + Sync + 'static) -> Result<T, OpErr> {
        let make = Arc::new(make);
        let until = Instant::now() + WAIT_FOR_WIPES;
        loop {
            let made = make.clone();
            match tokio::task::spawn_blocking(move || made()).await?.map_err(OpErr::StartRejected)? {
                Room::Made(made) => return Ok(made),
                Room::Lacking(why) => return Err(OpErr::StartRejected(anyhow::anyhow!("no room for the disk: {why}"))),
                Room::Clearing(_) if self.shutdown.draining() => {
                    return Err(OpErr::Later(ortam_proto::SERVER_SHUTTING_DOWN, crate::SHUTTING_DOWN_RETRY_SECS));
                }
                Room::Clearing(_) if Instant::now() < until => tokio::time::sleep(Duration::from_secs(1)).await,
                Room::Clearing(secs) => return Err(OpErr::Later(ortam_proto::SPACE_BEING_CLEARED, secs)),
            }
        }
    }

    /// Makes and fills the disk of a cold Start, and completes it: steps 1 to 5 of ADR 0025's
    /// Start. The caller holds the Sandbox's lock, the base image is here, and the manifest is
    /// open. A disk that is ahead of storage is never given up for it.
    pub(crate) async fn build_disk(&self, req: &ortam_proto::NodeStartSandboxReq, manifest: Option<&RootManifest>) -> Result<(Starting, Volume), OpErr> {
        let (id, restoring, replaceable_as) = (req.sandbox_id, req.restore_point_id, req.replaceable_saved_as.clone());
        self.readers.none_of(&Kind::Disk(id)).await;
        let st = self.clone();
        let old = tokio::task::spawn_blocking(move || -> Result<Option<Volume>> {
            let volume = st.volumes.find(&Kind::Disk(id))?;
            let record = st.records.disk(id)?;
            if let Some(volume) = &volume
                && !volume.incomplete
            {
                replaceable(record.as_ref().filter(|r| r.lvm_uuid == volume.lvm_uuid), restoring, &replaceable_as)?;
            }
            Ok(volume)
        })
        .await?
        .map_err(refused_start)?;
        if let Some(old) = old {
            if !self.let_go_of_marks(id, Some((req.cluster_epoch.max(1), req.generation)), crate::MARKS_PATIENCE).await.map_err(OpErr::StartRejected)? {
                return Err(OpErr::StartRejected(anyhow::anyhow!("a save of the disk this Start replaces is still under way")));
            }
            let st = self.clone();
            tokio::task::spawn_blocking(move || -> Result<(), OpErr> {
                // A fence that closed since the Start was admitted, up to the rename itself: the
                // disk is for the quarantine.
                if !st.volumes.release_unless(&Kind::Disk(id), Some(&old.lvm_uuid), || st.quarantine_pending()).map_err(OpErr::StartRejected)? {
                    return Err(OpErr::Conflict(format!("not replacing the disk of {id}: this node has not yet moved every local disk into quarantine")));
                }
                st.records.remove_disk(id).map_err(OpErr::StartRejected)
            })
            .await
            .map_err(|e| OpErr::Other(e.into()))??;
        }

        let (volumes, bytes, base) = (self.volumes.clone(), disk_bytes(req.disk_gib)?, req.base_version.clone());
        let (starting, fresh) = self.with_room(move || volumes.make_disk(id, bytes, &base)).await?;
        let filled = self.fill_disk(req, &fresh.0, manifest).await;
        let built = async {
            let digests = filled?;
            let record = DiskRecord {
                sandbox_id: id,
                lvm_uuid: fresh.0.lvm_uuid.clone(),
                cluster_epoch: req.cluster_epoch.max(1),
                generation: req.generation,
                base_version: req.base_version.clone(),
                saved_as: None,
                doomed: true,
            };
            let st = self.clone();
            let restore_point = req.restore_point_id.filter(|_| manifest.is_some());
            tokio::task::spawn_blocking(move || -> Result<Volume> {
                st.records.write_disk(&record)?;
                if let Some(restore_point) = restore_point {
                    st.records.write_digests(id, restore_point, &digests, Some(restore_point))?;
                }
                st.volumes.complete(fresh, None)
            })
            .await?
        };
        match built.await {
            Ok(volume) => Ok((starting, volume)),
            Err(e) => {
                let st = self.clone();
                // Not complete: it is no disk, and goes whatever the record says.
                let given_up = tokio::task::spawn_blocking(move || st.volumes.release_unfinished(&Kind::Disk(id))).await;
                if let Ok(Err(e)) | Err(e) = given_up.map_err(anyhow::Error::from) {
                    warn!(sandbox_id = %id, "a disk that was not finished stays until the next start of the node: {e:#}");
                }
                Err(refused_or_stalled(e))
            }
        }
    }

    /// Writes into a new disk what it is to hold, and flushes it.
    async fn fill_disk(&self, req: &ortam_proto::NodeStartSandboxReq, disk: &Volume, manifest: Option<&RootManifest>) -> Result<Digests> {
        // Waiting for a turn is not standing still: the fills that hold the turns go forward, or
        // end at their own bound.
        let progress = self.starts.of(req.sandbox_id);
        let queued = |queued| {
            if let Some(progress) = &progress {
                progress.queued(queued);
            }
        };
        queued(true);
        let one_of_two = self.unless_draining(self.fills.acquire()).await;
        queued(false);
        let _one_of_two = one_of_two??;
        let (bases, version) = (self.volume_bases.clone(), req.base_version.clone());
        let base_digests = tokio::task::spawn_blocking(move || bases.digests(&version)).await??;
        let (volumes, base_kind) = (self.volumes.clone(), Kind::Base(req.base_version.clone()));
        tokio::task::spawn_blocking(move || volumes.ready(&base_kind)).await??;
        let base = BlockDeviceSource::open_readonly(self.volumes.path(&Kind::Base(req.base_version.clone())))?;
        let target = BlockDeviceTarget::open(self.volumes.path(&disk.kind))?;
        let filled = crate::fill::fill(target, base, &base_digests, manifest, progress.clone(), |target| async move {
            let manifest = manifest.context("a restore without a manifest")?;
            self.restore_disk(req, target, manifest).await
        })
        .await;
        if let Some(progress) = progress {
            let (written, writing, longest_gap) = progress.filled();
            info!(
                sandbox_id = %req.sandbox_id,
                "filled the disk: {written} bytes in {:.1} s, at most {} ms between two writes ({})",
                writing.as_secs_f64(),
                longest_gap.as_millis(),
                if filled.is_ok() { "done" } else { "failed" }
            );
        }
        filled.context("fill the disk")
    }

    /// A warm Start's disk: grown if it is to be larger. A save that was cancelled for this
    /// Start may still be closing the disk for a moment.
    pub(crate) async fn take_disk(&self, id: Uuid, disk_gib: i32, run: (i64, i64)) -> Result<(Starting, Volume), OpErr> {
        // An earlier run's save lets go of the disk before it may be grown.
        if !self.let_go_of_marks(id, Some(run), crate::MARKS_PATIENCE).await.map_err(OpErr::StartRejected)? {
            return Err(OpErr::StartRejected(anyhow::anyhow!("a save of the disk is still under way")));
        }
        self.readers.none_of(&Kind::Disk(id)).await;
        for _ in 0..50 {
            let volumes = self.volumes.clone();
            let device = tokio::task::spawn_blocking(move || volumes.ready(&Kind::Disk(id))).await.map_err(|e| OpErr::Other(e.into()))?;
            if device.map_err(OpErr::StartRejected)?.open == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let (volumes, bytes) = (self.volumes.clone(), disk_bytes(disk_gib)?);
        self.with_room(move || volumes.start_disk(id, bytes)).await
    }

    /// Right before its VM is launched: the guest cannot discard on the disk.
    pub(crate) fn no_discards(&self, id: Uuid) -> Result<()> {
        let device = self.volumes.ready(&Kind::Disk(id))?;
        let limit = self.volumes.group().set_discard_limit(&device, 0)?;
        ensure!(limit == 0, "the disk's discards cannot be switched off ({limit} bytes)");
        Ok(())
    }

    /// Reads a disk nothing writes to, whole, and compares it with the restore point Control
    /// names if this node has its digests, else with the base image. One disk is read at a time,
    /// a Stop's first. `stopped`: its read ends at the next slot once that is set (a save that was
    /// cancelled), as it does when this is dropped; whoever waits for the compare need not wait.
    /// `candidates`: the only slots that can differ (the marks of a Stop), read instead of all.
    /// `clock`: the save's; the compare gives up when it does, and its wait for the turn to read
    /// the whole disk is no stall.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn compare_at_rest(
        &self,
        kind: &Kind,
        base_version: &str,
        named: Option<Uuid>,
        has_prev: bool,
        first: bool,
        candidates: Option<Vec<u32>>,
        clock: &Arc<SaveClock>,
        stopped: Arc<AtomicBool>,
    ) -> Result<Compared> {
        // All of it, the lookups and the base's digests too, ends when the clock gives up.
        let compare = self.compare_at_rest_until(kind, base_version, named, has_prev, first, candidates, clock, stopped);
        give_up(clock, compare, "the compare of the disk").await?
    }

    #[allow(clippy::too_many_arguments)]
    async fn compare_at_rest_until(
        &self,
        kind: &Kind,
        base_version: &str,
        named: Option<Uuid>,
        has_prev: bool,
        first: bool,
        candidates: Option<Vec<u32>>,
        clock: &Arc<SaveClock>,
        stopped: Arc<AtomicBool>,
    ) -> Result<Compared> {
        // Whoever stops waiting for it (a cancel, Control gone, its clock) stops its read too.
        let _stop_when_dropped = StopOnDrop(stopped.clone());
        // LVM's report and the digest file are read off the runtime's workers.
        let (st, of) = (self.clone(), kind.clone());
        let (volume, reference) = tokio::task::spawn_blocking(move || -> Result<_> {
            let volume = st.volumes.find(&of)?.context("the disk went away")?;
            let slots = volume.bytes.div_ceil(ortam_proto::GRANULE_BYTES) as u32;
            let reference = match (&of, named, has_prev) {
                (Kind::Disk(id), Some(rp), true) => st.records.digests(*id, rp, slots),
                _ => None,
            };
            Ok((volume, reference))
        })
        .await??;
        let incremental = reference.is_some();
        let reference = match reference {
            Some(reference) => reference,
            None => {
                let (bases, version) = (self.volume_bases.clone(), base_version.to_owned());
                tokio::task::spawn_blocking(move || bases.digests(&version)).await??
            }
        };
        // The marks of a Stop name what changed since what Control names, or since the base when
        // it names nothing: only those slots are read. Otherwise every slot, one disk at a time.
        let candidates = candidates.filter(|_| incremental || named.is_none());
        // Begun only with time left before the ceiling, and the marks' read stopped at it.
        let ceiling = clock.ceiling_at();
        let read_until = ceiling.into_std();
        if read_until.checked_sub(READ_AND_UPLOAD).is_none_or(|latest| latest <= Instant::now()) {
            bail!("not enough time left to read the disk before the save's ceiling");
        }
        // A reader that an earlier save or compare of this disk left behind when it was dropped
        // holds the device open: it ends first (it stops at its next slot or chunk). That is no
        // turn of another save's: a reader that does not end is a stall.
        self.readers.none_of(kind).await;
        let turn = match candidates {
            Some(_) => None,
            None => {
                // What is left must be enough to read the whole disk and upload what differs.
                let needed = READ_AND_UPLOAD + Duration::from_secs(volume.bytes / READ_BYTES_PER_SEC);
                let latest = ceiling.checked_sub(needed).filter(|latest| *latest > tokio::time::Instant::now());
                let latest = latest.context("not enough time left to read the disk before the save's ceiling")?;
                // The wait for another compare's read goes on while that read does.
                let compares = self.compares.clone();
                let waiting = clock.waiting_while(Arc::new(move || compares.went_on()));
                let turn = tokio::time::timeout_at(latest, self.compares.turn(first, clock.moved().clone())).await.context("no turn to read the disk in time for the save's ceiling")?;
                drop(waiting);
                // A turn handed over right at the latest start is too late as well.
                ensure!(tokio::time::Instant::now() <= latest, "the turn to read the disk came too late for the save's ceiling");
                Some(turn)
            }
        };
        let whole = candidates.is_none();
        // A compare stopped before it reads registers no reading and opens nothing.
        ensure!(!stopped.load(std::sync::atomic::Ordering::SeqCst), "the compare was stopped before it read the disk");
        let reading = self.readers.start(kind);
        let (path, volumes, of, reference) = (self.volumes.path(kind), self.volumes.clone(), kind.clone(), Arc::new(reference));
        // What it reads counts for its save, and so for the saves that wait for its turn.
        let moved = clock.moved().clone();
        let known = reference.clone();
        // The reading goes with the source it read, and ends after it: also when nobody waits
        // for this compare any more and the answer is dropped.
        let read = tokio::task::spawn_blocking(move || -> Result<(crate::volumes::group::Device, Arc<BlockDeviceSource>, Digests, u64, Reading)> {
            let _turn = turn;
            // The disk as it is once this compare's turn has come.
            ensure!(!stopped.load(std::sync::atomic::Ordering::SeqCst), "the compare was stopped before it read the disk");
            let device = volumes.ready(&of)?;
            ensure!(device.open == 0, "something has the disk open");
            // What a VM or anybody wrote is on the drive before it is read.
            std::fs::File::open(&path)?.sync_all().context("flush the disk")?;
            let written = volumes.group().written(&device)?;
            let source = Arc::new(BlockDeviceSource::open_readonly(&path)?);
            let counted = CountedSource { source: &source, moved: &moved };
            let digests = match candidates {
                None => Digests::of_unless(&counted, &stopped)?,
                Some(candidates) => {
                    let mut buf = SlotBuf::default();
                    let mut read = Vec::with_capacity(candidates.len());
                    for slot in candidates {
                        ensure!(Instant::now() < read_until, "the disk was not read before the save's ceiling");
                        ensure!(!stopped.load(Ordering::Relaxed), "the read of the disk was stopped");
                        counted.read_slot(slot, &mut buf)?;
                        read.push((slot, SlotDigest::of(&buf)));
                    }
                    known.with(source.slot_count(), read)?
                }
            };
            Ok((device, source, digests, written, reading))
        });
        // Once its clock gives up nobody waits for it (a Stop's, a promote's, a stopped save's):
        // this compare is dropped, which tells its read to stop at its next slot; the read keeps
        // the disk's reading until it does.
        let (device, source, digests, written, reading) = read.await??;
        let changed = digests.changed_from(&reference);
        Ok(Compared { kind: kind.clone(), device, written, source, digests, changed, incremental, whole, reading })
    }

    /// The manifest a save at rest may build on, downloaded at its start while the link Control
    /// signed for it is fresh: the save may wait and read for longer than that link lives. Only
    /// if this node has the digests of what Control names (else the save will not build on it),
    /// and `None` if the download fails or takes longer than [`PREFETCH_FOR`]: the upload then
    /// downloads it once it knows it needs it, as before, so a save that uploads nothing does not
    /// fail for it, nor stall for it.
    pub(crate) async fn prev_of_save(&self, op: &Operation, kind: &Kind, named: Option<Uuid>, save: &SaveTarget<'_>) -> Option<RootManifest> {
        let (mref, clock, named) = (save.prev?, op.clock.clone()?, named?);
        let Kind::Disk(id) = *kind else { return None };
        let st = self.clone();
        let prefetch = async {
            let has_digests = tokio::task::spawn_blocking(move || match st.volumes.find(&Kind::Disk(id)) {
                Ok(Some(volume)) => st.records.digests(id, named, volume.bytes.div_ceil(ortam_proto::GRANULE_BYTES) as u32).is_some(),
                _ => false,
            });
            anyhow::ensure!(has_digests.await.unwrap_or(false), "this node has not the digests of what Control names");
            self.fetch_and_open_manifest(mref, save.base, clock.moved()).await
        };
        match give_up(&clock, tokio::time::timeout(PREFETCH_FOR, prefetch), "the download of the manifest it builds on").await {
            Ok(Ok(Ok(prev))) => Some(prev),
            Ok(Ok(Err(e))) | Err(e) => {
                info!(sandbox_id = %op.sandbox_id, "the manifest a save builds on was not downloaded at its start: {e:#}");
                None
            }
            Ok(Err(_)) => {
                info!(sandbox_id = %op.sandbox_id, "the manifest a save builds on was not downloaded within {} s at its start", PREFETCH_FOR.as_secs());
                None
            }
        }
    }

    /// Uploads what a compare found, building on `prev` (from [`NodeState::prev_of_save`]) if
    /// the compare was against it. `skip_unchanged`: nothing is uploaded when nothing differs
    /// from the restore point Control names; else a manifest is, of the same disk.
    pub(crate) async fn upload_compared(&self, op: Operation, compared: Compared, save: SaveTarget<'_>, prev: Option<RootManifest>, skip_unchanged: bool) -> Result<Saved> {
        // Bound first, dropped last: after the source, also on an early return. The upload's
        // reader holds it too, so a reader still at work after this was dropped (a cancel, a
        // deadline) keeps the disk from LVM until it is done.
        let Compared { reading, kind, device, written, source, digests, changed, incremental, whole } = compared;
        let op_clock = op.clock.clone();
        let reading = Arc::new(reading);
        let changed_bytes = changed.len() as u64 * ortam_proto::GRANULE_BYTES;
        let uploaded = if skip_unchanged && incremental && changed.is_empty() {
            // Its own descriptor is no other holder.
            drop(source);
            None
        } else {
            let clock = op.clock.clone().context("a save without a clock")?;
            let source: Arc<dyn SlotSource> = Arc::new(HeldSource { source, _reading: reading.clone(), moved: clock.moved().clone() });
            let save = SaveTarget { prev: save.prev.filter(|_| incremental), ..save };
            let prev = match (save.prev, prev) {
                (Some(_), Some(prev)) => Some(prev),
                (Some(mref), None) => Some(give_up(&clock, self.fetch_and_open_manifest(mref, save.base, clock.moved()), "the download of the manifest it builds on").await??),
                (None, _) => None,
            };
            let plan = SavePlan::of(prev.as_ref(), &changed);
            Some(self.upload_capture(op, source, plan, prev.as_ref(), save).await?)
        };
        // Nothing wrote to it meanwhile, nor holds it open to write, or the digests would not be
        // of what it is.
        // Under the save's clock too: a look at LVM that hangs ends the save (the disk's reading
        // is let go of only once nothing reads the disk, whatever this look does).
        let volumes = self.volumes.clone();
        let unchanged = tokio::task::spawn_blocking(move || -> Result<bool> {
            let after = volumes.ready(&kind)?;
            Ok(after.dev == device.dev && after.open == 0 && volumes.group().written(&after)? == written)
        });
        let unchanged = match &op_clock {
            Some(clock) => give_up(clock, unchanged, "the look at the disk after its upload").await???,
            None => unchanged.await??,
        };
        drop(reading);
        ensure!(unchanged, "the disk was written while it was saved");
        Ok(Saved { uploaded, incremental, compared: whole, changed_bytes, digests })
    }

    /// Both: a save at rest from the volume itself.
    /// `candidates`: the only slots that can differ (the marks of a Stop), or `None`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn save_at_rest(&self, op: Operation, kind: Kind, save: SaveTarget<'_>, named: Option<Uuid>, candidates: Option<Vec<u32>>, first: bool, skip_unchanged: bool) -> Result<Saved> {
        let clock = op.clock.clone().context("a save without a clock")?;
        let prev = self.prev_of_save(&op, &kind, named, &save).await;
        let compared = self.compare_at_rest(&kind, &save.base.version, named, save.prev.is_some(), first, candidates, &clock, Arc::default()).await?;
        self.upload_compared(op, compared, save, prev, skip_unchanged).await
    }

    /// Notes a save at rest: the digests, then the record, at `generation` (Control's, never
    /// lower than the disk's). Not if the record names another disk or activation by now.
    pub(crate) fn note_saved(&self, id: Uuid, pair: (i64, i64), generation: i64, target: Uuid, digests: &Digests) -> Result<()> {
        let record = self.records.disk(id)?.context("the disk's record went away")?;
        ensure!(record.pair() == pair && !record.doomed, "the disk's record changed during the save");
        ensure!(generation >= record.generation, "Control's generation {generation} is below the disk's {}", record.generation);
        self.records.write_digests(id, target, digests, Some(target))?;
        self.records.write_disk(&DiskRecord { saved_as: Some(target), generation, ..record })
    }

    /// Ends a Sandbox's disk: its output, the volume (renamed, then wiped), its record. `false`
    /// when the volume could not be given up; the record then stays, and so does the report.
    /// Removes the disk of a Sandbox, and its record. `uuid`: only that volume; a disk that is
    /// another one loses the record that is not its own, and goes to quarantine.
    pub(crate) async fn remove_local_disk(&self, id: Uuid, uuid: Option<&str>, bound: Option<(i64, i64)>) -> Result<bool> {
        if !self.let_go_of_marks(id, bound, crate::MARKS_PATIENCE).await? {
            warn!(sandbox_id = %id, "the disk is not given up: a copy of its save is still under way");
            return Ok(false);
        }
        // The output goes first: if that fails, disk and record are both still there.
        crate::exec::cleanup_sandbox_execs(&self.executions, &self.spools, id).await?;
        self.readers.none_of(&Kind::Disk(id)).await;
        let (st, uuid) = (self.clone(), uuid.map(str::to_owned));
        let released = tokio::task::spawn_blocking(move || {
            // A fence that closed since the caller was admitted, up to the rename itself: the disk
            // is for the quarantine.
            let released = st.volumes.release_unless(&Kind::Disk(id), uuid.as_deref(), || st.quarantine_pending())?;
            ensure!(released, "a quarantine of every local disk is pending");
            Ok(())
        })
        .await?;
        if let Err(e) = released {
            warn!(sandbox_id = %id, "the disk could not be given up: {e:#}");
            return Ok(false);
        }
        self.records.remove_disk(id)?;
        let _ = std::fs::remove_dir_all(self.runs_dir().join(NodeState::short_id(id)));
        Ok(true)
    }

    /// Moves the disk of a Sandbox whose VM is stopped into quarantine. `record` is its record,
    /// if there is one. Returns whether no disk of the Sandbox is outside quarantine any more.
    pub(crate) async fn quarantine_disk(&self, id: Uuid, restore_epoch: i64, record: Option<DiskRecord>, bound: Option<(i64, i64)>) -> bool {
        match self.let_go_of_marks(id, bound, crate::MARKS_PATIENCE).await {
            Ok(true) => {}
            Ok(false) => {
                warn!(sandbox_id = %id, "moving the disk into quarantine waits for a copy of its save");
                return false;
            }
            Err(e) => {
                warn!(sandbox_id = %id, "moving the disk into quarantine waits: {e:#}");
                return false;
            }
        }
        self.readers.none_of(&Kind::Disk(id)).await;
        let st = self.clone();
        let done = tokio::task::spawn_blocking(move || -> Result<()> {
            // A disk is gone only once its going is flushed: a rename whose flush failed is not.
            let Some(disk) = st.volumes.find_flushed(&Kind::Disk(id))? else {
                return st.records.remove_disk(id);
            };
            if disk.incomplete {
                // Never a disk: it goes.
                st.volumes.release(&disk.kind, Some(&disk.lvm_uuid))?;
                return st.records.remove_disk(id);
            }
            let record = record.filter(|r| r.lvm_uuid == disk.lvm_uuid);
            // Without its record the run the disk is from is not known: the Sandbox's journal may
            // be of a later one (a Start writes it before it touches a disk). Control takes
            // `(0, 0)` as possibly older than any restore point.
            let (source_epoch, source_generation) = record.as_ref().map_or((0, 0), |r| r.pair());
            let quarantined = QuarantineRecord {
                quarantine_id: crate::volumes::start::quarantine_id(st.volumes.binding(), &disk.lvm_uuid),
                sandbox_id: id,
                restore_epoch,
                source_epoch,
                source_generation,
                restore_point_id: record.as_ref().and_then(|r| r.saved_as),
                base_version: record.map(|r| r.base_version).or(disk.base.clone()).unwrap_or_default(),
                created_at: chrono::Utc::now(),
            };
            st.volumes.quarantine(&st.records, &quarantined, &disk)?;
            info!(sandbox_id = %id, quarantine_id = %quarantined.quarantine_id, restore_epoch, "moved a local disk into quarantine");
            Ok(())
        })
        .await;
        match done {
            Ok(Ok(())) => true,
            Ok(Err(e)) => {
                warn!(sandbox_id = %id, "moving the disk into quarantine failed: {e:#}");
                false
            }
            Err(e) => {
                warn!(sandbox_id = %id, "moving the disk into quarantine failed: {e:#}");
                false
            }
        }
    }

    /// The disks here, for Control. Fails, and with it the heartbeat, when a record cannot be
    /// read. A complete disk without its record is not reported: it goes to quarantine
    /// (`quarantine_strays`), and is reported from there.
    pub(crate) fn cached_disks(&self) -> Result<Vec<CachedSandboxEntry>> {
        let records = self.records.disks()?;
        let volumes = self.volumes.list()?;
        let in_use = self.volumes.in_use();
        let mut out = Vec::new();
        for volume in &volumes {
            let Kind::Disk(id) = volume.kind else { continue };
            let record = records.iter().find(|r| r.sandbox_id == id && r.lvm_uuid == volume.lvm_uuid);
            let record = match record {
                Some(record) => record.clone(),
                // Read once more: a Start may have written it since the list was read.
                None => match self.records.disk(id)?.filter(|r| r.lvm_uuid == volume.lvm_uuid) {
                    Some(record) => record,
                    None => continue,
                },
            };
            if record.doomed || volume.incomplete {
                continue;
            }
            out.push(CachedSandboxEntry {
                sandbox_id: id,
                cluster_epoch: record.cluster_epoch,
                generation: record.generation,
                restore_point_id: record.saved_as,
                local_dirty: record.local_dirty(),
                kept_mib: if in_use.contains_key(&id) { 0 } else { (volume.bytes >> 20) as i64 },
            });
        }
        Ok(out)
    }

    /// A complete disk without its record that nothing starts, runs or holds open goes to
    /// quarantine, as a starting node does with it (ADR 0025, point 3): one that was open then is
    /// taken here once it is let go. Each under its Sandbox's lock, if that is free now.
    pub(crate) async fn quarantine_strays(&self) {
        let (records, in_use, group) = (self.records.clone(), self.volumes.in_use(), self.volumes.clone());
        let Ok(Ok(volumes)) = tokio::task::spawn_blocking(move || group.list()).await else { return };
        for volume in volumes.into_iter().filter(|v| !v.incomplete) {
            let Kind::Disk(id) = volume.kind else { continue };
            let stray = |in_use: &std::collections::BTreeMap<Uuid, u64>| {
                let recordless = records.disk(id).is_ok_and(|record| record.is_none_or(|r| r.lvm_uuid != volume.lvm_uuid));
                recordless && !in_use.contains_key(&id) && !self.running_vms.lock().unwrap().contains_key(&id)
            };
            if !stray(&in_use) {
                continue;
            }
            let lock = self.sandbox_lock(id);
            let Ok(_guard) = lock.try_lock() else { continue };
            // A disk being saved is left for a later pass.
            if self.autosaves.in_flight(id).is_some() {
                continue;
            }
            // Seen again under the lock: a Start or a Delete may have come meanwhile.
            let (group, seen) = (self.volumes.clone(), volume.lvm_uuid.clone());
            let same = tokio::task::spawn_blocking(move || group.find(&Kind::Disk(id)).map(|v| v.is_some_and(|v| v.lvm_uuid == seen && !v.incomplete)));
            if !matches!(same.await, Ok(Ok(true))) || !stray(&self.volumes.in_use()) {
                continue;
            }
            warn!(sandbox_id = %id, volume = %volume.name, "a disk without its record goes to quarantine");
            let epoch = self.observed_cluster_epoch.load(std::sync::atomic::Ordering::SeqCst);
            self.quarantine_disk(id, epoch, None, None).await;
        }
    }

    /// Every disk in quarantine here, also one whose record is lost: it is still there.
    pub(crate) fn quarantined_disks(&self) -> Result<Vec<QuarantinedDiskReport>> {
        let mut out = Vec::new();
        for volume in self.volumes.list()? {
            let Kind::Quarantined(id) = volume.kind else { continue };
            let record = self.records.quarantined(id)?;
            let sandbox_from_tag = volume.sandbox.unwrap_or_default();
            out.push(QuarantinedDiskReport {
                quarantine_id: id,
                sandbox_id: record.as_ref().map_or(sandbox_from_tag, |r| r.sandbox_id),
                lv_name: volume.name.clone(),
                size_bytes: volume.bytes,
                restore_epoch: record.as_ref().map_or(0, |r| r.restore_epoch),
                source_epoch: record.as_ref().map_or(0, |r| r.source_epoch),
                source_generation: record.as_ref().map_or(0, |r| r.source_generation),
                restore_point_id: record.as_ref().and_then(|r| r.restore_point_id),
                base_version: record.map(|r| r.base_version).or(volume.base).unwrap_or_default(),
            });
        }
        Ok(out)
    }
}

/// The bytes of a disk of `gib`, which must be one a Sandbox can have.
pub(crate) fn disk_bytes(gib: i32) -> Result<u64, OpErr> {
    if !(1..=1024).contains(&gib) {
        return Err(OpErr::StartRejected(anyhow::anyhow!("no disk has {gib} GiB")));
    }
    Ok(u64::from(gib.unsigned_abs()) << 30)
}

#[cfg(test)]
mod replace_tests {
    use super::*;

    fn record(saved_as: Option<uuid::Uuid>, doomed: bool) -> DiskRecord {
        DiskRecord { sandbox_id: uuid::Uuid::nil(), lvm_uuid: "u".into(), cluster_epoch: 1, generation: 1, base_version: "b".into(), saved_as, doomed }
    }

    /// A cold Start replaces only a disk that holds nothing it may not have: one whose boot is
    /// doomed, or one saved as the very restore point it restores.
    #[test]
    fn a_cold_start_replaces_only_what_it_restores_or_what_is_doomed() {
        let (restoring, other) = (uuid::Uuid::from_u128(1), uuid::Uuid::from_u128(2));
        assert!(replaceable(None, Some(restoring), &[]).is_err());
        assert!(replaceable(Some(&record(None, false)), Some(restoring), &[]).is_err());
        assert!(replaceable(Some(&record(None, true)), Some(restoring), &[]).is_ok());
        assert!(replaceable(Some(&record(Some(restoring), false)), Some(restoring), &[]).is_ok());
        assert!(replaceable(Some(&record(Some(other), false)), Some(restoring), &[]).is_err());
        assert!(replaceable(Some(&record(Some(other), false)), None, &[]).is_err());
        // Saved as a restore point Control committed: a copy of what storage has.
        assert!(replaceable(Some(&record(Some(other), false)), Some(restoring), &[other]).is_ok());
        // Control's word for another restore point, or for a written disk, replaces nothing.
        let third = uuid::Uuid::from_u128(3);
        assert!(replaceable(Some(&record(Some(other), false)), Some(restoring), &[third]).is_err());
        assert!(replaceable(Some(&record(None, false)), Some(restoring), &[other]).is_err());
    }

    /// An upload's reader that outlives whoever waited for the upload (a cancel, a deadline)
    /// still holds the disk's reading: nothing gives the disk to LVM while it reads.
    #[test]
    fn the_reading_of_a_disk_lasts_as_long_as_its_last_reader() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk");
        std::fs::write(&path, vec![0u8; 1 << 20]).unwrap();
        let readers = Arc::new(Readers::default());
        let kind = Kind::Disk(uuid::Uuid::from_u128(7));
        let reading = Arc::new(readers.start(&kind));
        let held = HeldSource { source: Arc::new(BlockDeviceSource::open_readonly(&path).unwrap()), _reading: reading.clone(), moved: Moved::default() };
        drop(reading);
        assert_eq!(readers.0.lock().unwrap().get(&kind.name()), Some(&1));
        drop(held);
        assert_eq!(readers.0.lock().unwrap().get(&kind.name()), None);
    }

    /// What a save at rest reads counts for its clock: the slots its upload reads, and those its
    /// compare reads.
    #[test]
    fn what_a_save_at_rest_reads_counts_for_its_clock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk");
        std::fs::write(&path, vec![7u8; 2 << 20]).unwrap();
        let source = Arc::new(BlockDeviceSource::open_readonly(&path).unwrap());
        let save = Moved::default();
        let before = save.last_ms();
        std::thread::sleep(Duration::from_millis(5));
        let mut buf = SlotBuf::default();
        let held = HeldSource { source: source.clone(), _reading: Arc::new(Arc::new(Readers::default()).start(&Kind::Disk(Uuid::from_u128(1)))), moved: save.clone() };
        held.read_slot(0, &mut buf).unwrap();
        let upload = save.last_ms();
        assert!(upload > before, "the upload's read counts");
        std::thread::sleep(Duration::from_millis(5));
        CountedSource { source: &source, moved: &save }.read_slot(1, &mut buf).unwrap();
        assert!(save.last_ms() > upload, "the compare's read counts");
    }

    /// A disk Control is about to decide about is answered `503 disk_being_settled` with a time
    /// to ask again, which the CLI waits for; a disk that may be newer stays a refused Start.
    #[test]
    fn a_disk_being_settled_is_answered_503_to_be_asked_again() {
        let settled = replaceable(Some(&record(Some(uuid::Uuid::from_u128(2)), false)), Some(uuid::Uuid::from_u128(1)), &[]).unwrap_err();
        let (status, axum::Json(body)) = refused_start(settled).into_http();
        assert_eq!(status, axum::http::StatusCode::SERVICE_UNAVAILABLE);
        let told: ortam_proto::NodeTryLater = serde_json::from_value(body).unwrap();
        assert_eq!((told.error.as_str(), told.retry_after_secs), (ortam_proto::DISK_BEING_SETTLED, DISK_BEING_SETTLED_SECS));
        let newer = replaceable(Some(&record(None, false)), Some(uuid::Uuid::from_u128(1)), &[]).unwrap_err();
        assert_eq!(refused_start(newer).into_http().0, axum::http::StatusCode::UNPROCESSABLE_ENTITY);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A restore that stalled is told apart from other refusals through the context added on
    /// the way up.
    #[test]
    fn a_stalled_restore_is_a_refusal_to_ask_again() {
        let stalled = Err::<(), _>(anyhow::Error::from(ortam_storage::RestoreStalled(RESTORE_STALL)))
            .context("fill the disk")
            .unwrap_err();
        assert!(matches!(refused_or_stalled(stalled), OpErr::Later(ortam_proto::RESTORE_STALLED, RESTORE_STALLED_RETRY_SECS)));
        assert!(matches!(refused_or_stalled(anyhow::anyhow!("no room")), OpErr::StartRejected(_)));
    }
}
