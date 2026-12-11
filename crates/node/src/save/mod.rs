//! Saves of running disks (ADR 0025, points 6 to 8): who holds each running disk's marks, the
//! lanes, and how a Snapshot request becomes a save. Linux only: elsewhere a running disk is not
//! saved, and a stopped one is saved at rest as before.

#[cfg(target_os = "linux")]
mod copy;
#[cfg(target_os = "linux")]
mod lanes;
#[cfg(target_os = "linux")]
mod rounds;
#[cfg(target_os = "linux")]
mod running;
#[cfg(all(test, target_os = "linux"))]
mod tests;

#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(not(target_os = "linux"))]
pub use other::*;

/// What the disk is known to equal when its VM starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    /// Written since anything that is stored, or not known.
    Dirty,
    Base,
    RestorePoint(uuid::Uuid),
}

#[cfg(not(target_os = "linux"))]
mod other {
    use crate::volumes::Volumes;
    use ortam_proto::SaveFigures;
    use uuid::Uuid;

    pub struct Saves;

    impl Saves {
        pub fn start(_: u8, _: Volumes, _: &str) -> anyhow::Result<Self> {
            Ok(Self)
        }
        pub fn begin(&self, _: Uuid, _: super::Start) -> anyhow::Result<()> {
            Ok(())
        }
        pub fn adopt(&self, _: Uuid) {}
        pub fn forget(&self, _: Uuid, _: std::time::Duration) -> anyhow::Result<bool> {
            Ok(true)
        }
        pub fn drop_unstarted(&self, _: Uuid) {}
        pub fn at_rest(&self, _: Uuid, _: Option<Uuid>, _: std::time::Duration) -> Option<Vec<u32>> {
            None
        }
        pub fn unwritten_since(&self, _: Uuid) -> Option<Uuid> {
            None
        }
        pub fn figures(&self) -> SaveFigures {
            SaveFigures::default()
        }
    }

    pub fn forget_earlier_cuts(_: &str) -> anyhow::Result<()> {
        Ok(())
    }

    pub async fn save_running(
        _: &crate::NodeState,
        _: std::sync::Arc<tokio::sync::Mutex<()>>,
        req: ortam_proto::NodeSnapshotReq,
        _: std::time::Instant,
        _: crate::autosave::AutosaveSlot,
    ) -> Result<ortam_proto::NodeSnapshotResp, crate::OpErr> {
        Err(crate::OpErr::Conflict(format!("a running Sandbox's disk ({}) is not saved on this system", req.sandbox_id)))
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::copy::{Cancel, LaneSource, SLOT, Stage};
    use super::lanes::{LaneCtx, Lanes, Want};
    use super::rounds::{self, Ask, Env, Progress, Refusal, Report, Saved};
    use super::running::{Disks, Hint, Out, Running};
    use crate::save_clock::{Expired, Moved, SaveClock};
    use crate::autosave::AutosaveSlot;
    use crate::volumes::{Identity, Kind, Volumes};
    use crate::{NodeState, OpErr, Operation};
    use anyhow::{Context, Result};
    use ortam_capture::cut::{Cut, Device, Disk, Known, Refused};
    use ortam_capture::guard::Holds;
    use ortam_capture::kernel::{Host, Source, written_sectors};
    use ortam_proto::vsock::GuestReq;
    use ortam_proto::{NodeSnapshotReq, NodeSnapshotResp, SaveFigures, UploadedManifestStats};
    use ortam_storage::{BaseRef, Digests, RootManifest, SavePlan};
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tokio::sync::Mutex as AsyncMutex;
    use tracing::{error, info, warn};
    use uuid::Uuid;

    const AUDIT_EVERY: Duration = Duration::from_secs(24 * 3600);
    /// How long a Snapshot waits for a lock that is held for a moment.
    const SNAPSHOT_PATIENCE: Duration = Duration::from_secs(5);
    /// How long a cancelled save is waited for before its answer is given without it: the
     /// save notes what it found itself when it ends.
    const LET_GO: Duration = Duration::from_secs(30);

    /// The table `ortam-resume@<group>` and the node share: one per group, so a node never trusts
    /// the helper of another group.
    pub fn table_of(vg: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(format!("/run/ortam/resume-{vg}.table"))
    }

    /// As the node starts, before LVM changes any of the group's volumes: what an earlier node of
    /// the group left in the table is freed. A volume still suspended is the helper's to resume;
    /// until it has, the node does not start (it is started again), so that no LVM command acts on
    /// a device that has an entry.
    pub fn forget_earlier_cuts(vg: &str) -> Result<()> {
        let Some(holds) = resume_table(vg)? else {
            // No helper ever ran for the group: nobody holds anything of it.
            return Ok(());
        };
        holds.forget().map_err(|e| match e.kind() {
            std::io::ErrorKind::InvalidData => anyhow::anyhow!(
                "{e}: the table {} was written by an ortam-resume or ortam-node of another build. It is in /run, so a restart of the server clears it; the node does not start",
                table_of(vg).display()
            ),
            _ => anyhow::Error::new(e).context("ortam-resume still acts on a volume of the group: the node does not start"),
        })?;
        anyhow::ensure!(!holds.table.holds_any(), "ortam-resume has not yet resumed a volume an earlier node held: the node does not start");
        Ok(())
    }

    /// The group's table and device-mapper, if `ortam-resume@<group>` made the table.
    fn resume_table(vg: &str) -> Result<Option<Arc<Holds>>> {
        if !table_of(vg).try_exists().context("the resume table")? {
            return Ok(None);
        }
        Ok(Some(Arc::new(Holds::open(&table_of(vg), vg).context("the resume table and device-mapper")?)))
    }

    /// A lane run of a save: unless the request is sent back for the compare read or cancelled
    /// from outside, its Sandbox counts from its start in the queue (`Running::served_ms`), a
    /// success too (its answer may be lost, and Control then asks again with the old age), its
    /// deadline and every other failure included: a Sandbox whose saves fail, or whose answers
    /// are lost, does not keep the lane from others (ADR 0025, point 7).
    struct Turned {
        running: Arc<Running>,
        at: i64,
        counts: bool,
    }

    impl Drop for Turned {
        fn drop(&mut self) {
            if self.counts {
                self.running.served_ms.store(self.at, SeqCst);
            }
        }
    }

    /// Saves refused by reason, and compares made, since the node started (ADR 0025, point 10).
    #[derive(Default)]
    struct Counts {
        not_converged: AtomicU64,
        untrusted: AtomicU64,
        audit: AtomicU64,
        compares: AtomicU64,
    }

    pub struct Saves {
        /// The group's resume table: the marker's, or, if it did not start, the one the helper
        /// made, to retire holds all the same.
        resume: Option<Arc<Holds>>,
        lanes: Arc<Lanes>,
        host: Option<Arc<Host>>,
        volumes: Volumes,
        disks: Arc<Disks>,
        counts: Counts,
    }

    impl Saves {
        /// The lanes' threads, and the write marker with its self-test. Without a marker that
        /// passed it the node's storage is at fault and no running disk is saved.
        pub fn start(lanes: u8, volumes: Volumes, vg: &str) -> Result<Self> {
            let lanes = Lanes::start(lanes, volumes.clone())?;
            let host = start_marker(&volumes, vg);
            volumes.set_fault("marker", host.as_ref().err().map(|e| format!("the write marker: {e:#}")));
            // A table that is there and cannot be opened refuses the start.
            let resume = match &host {
                Ok(host) => Some(host.holds().clone()),
                Err(_) => resume_table(vg)?,
            };
            // Only a cut or `ortam-resume` resumes a Sandbox's disk they may hold: one the saves
            // hold (a cut may come at any time, and Stop's look at it at rest), or one the table
            // holds. They act on disks alone.
            let disks: Arc<Disks> = Arc::default();
            let (held, table) = (Arc::downgrade(&disks), resume.clone());
            volumes.leave_holds_to(Box::new(move |kind, uuid| {
                let Kind::Disk(id) = kind else { return false };
                held.upgrade().is_some_and(|disks| disks.holds(*id)) || table.as_ref().is_some_and(|holds| holds.table.holds(uuid))
            }));
            Ok(Self { lanes, host: host.ok(), resume, volumes, disks, counts: Default::default() })
        }

        /// Right before the disk's VM starts, at rest: its marks are cleared, relative to `known`.
        /// Runs LVM commands.
        pub fn begin(&self, id: Uuid, known: super::Start) -> Result<()> {
            let Some(host) = &self.host else { return Ok(()) };
            anyhow::ensure!(self.forget(id, SNAPSHOT_PATIENCE)?, "an earlier save of the disk still holds it");
            let known = match known {
                super::Start::Dirty => Known::Nothing,
                super::Start::Base => Known::Base,
                super::Start::RestorePoint(rp) => Known::RestorePoint(*rp.as_bytes()),
            };
            self.disks.insert(id, self.describe(host, id, Some(known))?);
            Ok(())
        }

        /// A disk whose VM ran before this process: its first cut starts its marks over, and its
        /// first save compares.
        pub fn adopt(&self, id: Uuid) {
            let Some(host) = &self.host else { return };
            match self.describe(host, id, None) {
                Ok(running) => self.disks.insert(id, running),
                Err(e) => warn!(sandbox_id = %id, "the running disk is not saved until it stops: {e:#}"),
            }
        }

        /// The disk's entry, its marks cleared relative to `known` (the disk at rest), or, without
        /// it, standing for nothing until the first cut.
        fn describe(&self, host: &Arc<Host>, id: Uuid, known: Option<Known>) -> Result<Running> {
            let kind = Kind::Disk(id);
            let device = self.volumes.ready(&kind)?;
            let Identity { dm_uuid, drives, bytes } = self.volumes.identity(&kind)?.context("the disk went away")?;
            let mut marks = host.volume(&dm_uuid);
            marks.note().context("the disk's marks")?;
            let mut capture = Disk::new(host.volume(&dm_uuid)).context("the disk's marks")?;
            if let Some(known) = known {
                capture.begin(known).context("clear the disk's marks")?;
            }
            // Spread over the day by the Sandbox's id.
            let first = AUDIT_EVERY.mul_f64((id.as_u128() % 86_400) as f64 / 86_400.0);
            Ok(Running::new(capture, known.unwrap_or(Known::Nothing), marks, drives, device.dev, bytes, Instant::now() + first))
        }

        /// The disk is no longer the node's to save, once its save, already cancelled, let go of
        /// it, and `ortam-resume` is done with every earlier hold of it (`Holds::retire`), which it
        /// waits for at most `patience`. `false`: either still holds it, and LVM must not change
        /// the disk yet.
        pub fn forget(&self, id: Uuid, patience: Duration) -> Result<bool> {
            let until = Instant::now() + patience;
            if !self.disks.let_go(id, until) {
                return Ok(false);
            }
            self.retire(id, until)
        }

        /// `ortam-resume` is done with every hold of the disk a cut of this or an earlier node
        /// made, by `until`. Also for a disk this process never held: an earlier node may have.
        /// `false`: the helper still acts on one; an error: LVM or device-mapper did not answer.
        fn retire(&self, id: Uuid, until: Instant) -> Result<bool> {
            // Only a volume LVM says is not there needs nothing; a report that failed is no answer.
            let Some(Identity { dm_uuid: uuid, .. }) = self.volumes.identity(&Kind::Disk(id)).context("the disk's holds cannot be retired")? else {
                return Ok(true);
            };
            // Without a table no helper ever ran for the group.
            let Some(holds) = &self.resume else { return Ok(true) };
            loop {
                match holds.retire(&uuid) {
                    Ok(()) => return Ok(true),
                    Err(e) if e.kind() == std::io::ErrorKind::ResourceBusy && Instant::now() < until => std::thread::sleep(Duration::from_millis(20)),
                    Err(e) if e.kind() == std::io::ErrorKind::ResourceBusy => {
                        warn!(sandbox_id = %id, "the resume helper still holds the disk: {e}");
                        return Ok(false);
                    }
                    Err(e) => return Err(e).context("the disk's holds cannot be retired"),
                }
            }
        }

        /// A Start that did not answer: its entry goes if nothing holds its marks. No LVM command
        /// and no helper: its holds were retired when it began.
        pub fn drop_unstarted(&self, id: Uuid) {
            self.disks.drop_unleased(id);
        }

        /// What a save that ended says of the disk, on the lane's thread, also when nobody waits
        /// for its answer any more.
        fn note_end<U>(&self, id: Uuid, running: &Arc<Running>, saved: &Result<Saved<U>, Refusal>, report: &Report, ask: &Ask) {
            let counts = &self.counts;
            if report.compared && report.rounds > 0 {
                counts.compares.fetch_add(1, SeqCst);
            }
            {
                let mut hint = running.hint.lock().unwrap();
                if let Some(known) = report.known {
                    *hint = Hint { known, pending: None };
                }
                if let Ok(Saved::Uploaded(_)) = saved {
                    hint.pending = Some(ask.target);
                }
            }
            match saved {
                Ok(saved) => {
                    if ask.audit {
                        *running.audit_at.lock().unwrap() = Instant::now() + AUDIT_EVERY;
                    }
                    let equals = match saved {
                        Saved::Uploaded(_) => Some(ask.target),
                        Saved::Unchanged => ask.committed,
                    };
                    *running.saved.lock().unwrap() = report.written_before_cut.zip(equals).map(|(sectors, rp)| (rp, sectors));
                }
                Err(refusal) => {
                    if report.known == Some(Known::Nothing) || matches!(refusal, Refusal::Untrusted(_) | Refusal::Audit(_)) {
                        *running.saved.lock().unwrap() = None;
                    }
                    let count = match refusal {
                        Refusal::NotConverged => Some(&counts.not_converged),
                        Refusal::Untrusted(_) => Some(&counts.untrusted),
                        Refusal::Audit(slot) => {
                            error!(sandbox_id = %id, slot, "a fault of Ortam: a slot differs that no mark accounts for");
                            Some(&counts.audit)
                        }
                        _ => None,
                    };
                    count.map(|c| c.fetch_add(1, SeqCst));
                }
            }
        }

        /// Once nothing has the disk open: the slots written since what is known, if that is what
        /// Control names (or the base, when it names nothing). `None`: the disk is compared, also
        /// when its save, already cancelled, has not let go of it within `patience`. The disk's
        /// marks end here.
        pub fn at_rest(&self, id: Uuid, committed: Option<Uuid>, patience: Duration) -> Option<Vec<u32>> {
            let until = Instant::now() + patience;
            let running = self.disks.get(id)?;
            // A save that still has the marks then takes the entry out when it ends.
            let mut lease = self.disks.lease(id, &running, until, None, true).ok()?;
            let (settled, known) = lease.settle(committed.map(|rp| *rp.as_bytes()));
            let named = committed.map_or(Known::Base, |rp| Known::RestorePoint(*rp.as_bytes()));
            let at_rest = settled.at_rest();
            // Only now: until the disk is at rest, the node's look at the group leaves it alone.
            lease.end();
            drop(lease);
            match at_rest {
                Ok(Some(blocks)) if known == named => {
                    let per_slot = (SLOT / super::copy::BLOCK / 64) as usize;
                    Some(blocks.words().chunks(per_slot).enumerate().filter(|(_, words)| words.iter().any(|w| *w != 0)).map(|(slot, _)| slot as u32).collect())
                }
                Ok(_) => None,
                Err(e) => {
                    warn!(sandbox_id = %id, "the stopped disk is compared: {e}");
                    None
                }
            }
        }

        /// The restore point the running disk still equals: nothing was written since the last
        /// cut of the save that made or found it, and no daily compare is due.
        pub fn unwritten_since(&self, id: Uuid) -> Option<Uuid> {
            let running = self.disks.get(id)?;
            if Instant::now() >= *running.audit_at.lock().unwrap() {
                return None;
            }
            let (restore_point, sectors) = (*running.saved.lock().unwrap())?;
            let unwritten = written_sectors(running.dev.0, running.dev.1).ok()? == sectors;
            let words = running.bytes.div_ceil(ortam_capture::table::EXTENT) as usize * ortam_capture::table::EXTENT_WORDS;
            (unwritten && (0..words).all(|index| running.marks.peek(index) == 0)).then_some(restore_point)
        }

        pub fn figures(&self) -> SaveFigures {
            let (waiting, longest_wait_ms) = self.lanes.waiting();
            let pending = self.disks.values().iter().filter(|r| r.hint.lock().unwrap().pending.is_some()).count() as u64;
            let (in_flight, uploading) = self.lanes.in_flight();
            SaveFigures {
                in_flight,
                uploading,
                waiting,
                longest_wait_ms,
                pending,
                not_converged: self.counts.not_converged.load(SeqCst),
                untrusted: self.counts.untrusted.load(SeqCst),
                audit: self.counts.audit.load(SeqCst),
                compares: self.counts.compares.load(SeqCst),
            }
        }
    }

    fn start_marker(volumes: &Volumes, vg: &str) -> Result<Arc<Host>> {
        let sources: Vec<Source> = volumes.physical_volumes()?.into_iter().map(|(path, first, extents)| Source { path, first, extents }).collect();
        let host = Host::start(&sources, vg, &table_of(vg))?;
        let probe = volumes.identity(&Kind::Probe)?.context("there is no probe volume")?.dm_uuid;
        host.self_test(&probe, ortam_capture::selftest::QUALIFIED_KERNELS).context("the write marker's self-test")?;
        Ok(host)
    }

    /// A save of a running disk, for a Snapshot or an autosave (ADR 0025, point 7).
    pub async fn save_running(
        st: &NodeState,
        lock: Arc<AsyncMutex<()>>,
        req: NodeSnapshotReq,
        received: Instant,
        slot: AutosaveSlot,
    ) -> Result<NodeSnapshotResp, OpErr> {
        let id = req.sandbox_id;
        let pair = (req.cluster_epoch.max(1), req.generation);
        let runs = || st.running_vms.lock().unwrap().get(&id).map(|vm| (vm.cluster_epoch.max(1), vm.generation)) == Some(pair);
        let Some(running) = st.saves.disks.get(id) else {
            return Err(match runs() {
                true => OpErr::Other(anyhow::anyhow!("untrusted: the marks of the running disk of {id} are not kept; it is saved when it stops")),
                false => OpErr::Conflict(format!("the run of {id} this save is of has ended")),
            });
        };
        if !st.saves.lanes.pinned() {
            return Err(OpErr::Other(anyhow::anyhow!("a thread of a save lane is not locked in memory: no disk is cut")));
        }
        // What it moves counts for the saves that wait for a lane too.
        let clock = SaveClock::new(tokio::time::Instant::from_std(received));
        // A lane run's own: one that answered `MustCompare` may still be its lane's for a moment,
        // and a bump of it must not cancel the run that follows.
        let fresh = || (Arc::new(Cancel::waking(st.saves.disks.wake())), Arc::new(Progress::default()));
        let ((mut cancel, mut progress), timed_out) = (fresh(), Arc::new(std::sync::Mutex::new(None::<Expired>)));
        // A cancel of the slot sets the lane's flag too (one that came before at once).
        let attach = |cancel: &Arc<Cancel>| {
            let cancel = cancel.clone();
            slot.attach(move || cancel.set());
        };
        // The deadline ends the save only if it comes before its commit: it cancels it then.
        attach(&cancel);
        let slot_cancel = slot.cancel_handle();
        let ends = |flag: &Arc<Cancel>| {
            let (timed_out, flag, slot_cancel, clock) = (timed_out.clone(), flag.clone(), slot_cancel.clone(), clock.clone());
            async move {
                tokio::select! {
                    biased;
                    () = slot_cancel.cancelled() => {}
                    // A bump cancels by the flag alone.
                    () = flag.wait() => {}
                    expired = clock.expired() => match flag.set_for_deadline() {
                        Some(true) => *timed_out.lock().unwrap() = Some(expired),
                        // Another cancel came first: it is that one's.
                        Some(false) => {}
                        // Committed first: its record goes ahead, and its answer comes.
                        None => std::future::pending::<()>().await,
                    },
                }
            }
        };
        let gave_up = || *timed_out.lock().unwrap();
        let late = |expired: Expired| OpErr::Other(anyhow::anyhow!("the save of {id} gave up: {}", clock.why(expired)));
        let ended = |what: &str| match gave_up() {
            Some(expired) => late(expired),
            None => OpErr::Conflict(format!("the save of {id} was cancelled {what}")),
        };
        // What the request names of the disk is what it is: a save against another base image
        // would store the wrong slots.
        let (audit, hint, named) = (Instant::now() >= *running.audit_at.lock().unwrap(), *running.hint.lock().unwrap(), req.prev_restore_point_id.map(|rp| *rp.as_bytes()));
        let looked = {
            let (st, slots, base) = (st.clone(), running.bytes.div_ceil(SLOT) as u32, req.base_version.clone());
            let rp = req.prev_restore_point_id.filter(|_| req.prev_manifest.is_some());
            tokio::task::spawn_blocking(move || -> Result<(bool, bool)> {
                let same_base = st.records.disk(id)?.is_some_and(|record| record.base_version == base);
                Ok((same_base, rp.is_some_and(|rp| st.records.digests(id, rp, slots).is_some())))
            })
        };
        let (same_base, file) = tokio::select! {
            biased;
            () = ends(&cancel) => return Err(ended("while it looked at the disk's records")),
            looked = looked => looked??,
        };
        if !same_base {
            return Err(OpErr::Conflict(format!("the running disk of {id} is not of base image '{}'", req.base_version)));
        }
        let known = match hint.pending {
            Some(pending) if named == Some(*pending.as_bytes()) => Known::RestorePoint(*pending.as_bytes()),
            _ => hint.known,
        };
        let mut compare = audit
            || match known {
                Known::RestorePoint(k) => !(file && named == Some(k)),
                Known::Base => file,
                Known::Nothing => true,
            };
        // The manifest it builds on, while the link Control signed for it is fresh: the save may
        // wait longer than that link lives for its lane. Only if it can build on it (this node has
        // the digests of what Control names), as its lane would have downloaded it.
        let base = BaseRef::new(&req.base_version, &req.base_sha256)?;
        let prev = match req.prev_manifest.as_ref().filter(|_| file) {
            None => None,
            Some(mref) => tokio::select! {
                biased;
                () = ends(&cancel) => return Err(ended("while it downloaded the manifest it builds on")),
                fetched = st.fetch_and_open_manifest(mref, &base, clock.moved()) => Some(Arc::new(fetched.map_err(OpErr::Other)?)),
            },
        };
        let mut queued_ms = 0;
        // The lane run of this request, once it is handed to the lane.
        let mut turned: Option<Turned>;
        let (saved, report, captured_at) = loop {
            // Not known: as old as can be; never older than its last turn.
            let as_of = req.current_as_of.map_or(i64::MIN, |at| at.timestamp_millis()).max(running.served_ms.load(SeqCst));
            let want = Want { sandbox: id, as_of, autosave: req.autosave, compare, drives: running.drives.clone(), cancel: cancel.clone(), progress: progress.clone(), moved: clock.moved().clone() };
            let queued = Instant::now();
            // Cancelled already, or past its deadline, it asks for no lane: it bumps nobody.
            if cancel.is_set() {
                return Err(ended("before it asked for a lane"));
            }
            if let Some(expired) = clock.expired_now() {
                match cancel.set_for_deadline() {
                    Some(true) => {
                        *timed_out.lock().unwrap() = Some(expired);
                        return Err(late(expired));
                    }
                    Some(false) => return Err(ended("before it asked for a lane")),
                    None => {}
                }
            }
            let turn = match wait_for_lane(&st.saves.lanes, want, &clock, ends(&cancel)).await {
                Ok(turn) => turn,
                Err(false) => return Err(ended("while it waited for a lane")),
                Err(true) => return Err(OpErr::Other(anyhow::anyhow!("the drive of the disk of {id} is at fault: its autosave waits for nothing"))),
            };
            queued_ms += queued.elapsed().as_millis() as u64;
            let turn_ms = chrono::Utc::now().timestamp_millis();
            // The Sandbox's lock until the save holds the disk's marks: then it needs it no more.
            let guard = match req.autosave {
                true => lock.clone().try_lock_owned().ok(),
                false => tokio::select! {
                    biased;
                    () = ends(&cancel) => return Err(ended("while it waited for the Sandbox")),
                    guard = tokio::time::timeout(SNAPSHOT_PATIENCE, lock.clone().lock_owned()) => guard.ok(),
                },
            };
            let guard = guard.ok_or_else(|| OpErr::Conflict(format!("the Sandbox {id} is busy")))?;
            st.verify_rpc_cluster_fence("Snapshot", id, req.cluster_epoch, req.barrier_token)?;
            if !runs() || !st.saves.disks.current(id, &running) {
                return Err(OpErr::Conflict(format!("the run of {id} this save is of has ended")));
            }
            // A cancel that came while it waited is seen before the lane's thread begins.
            if tokio::time::timeout(Duration::ZERO, ends(&cancel)).await.is_ok() {
                return Err(ended("while it waited"));
            }

            let env = NodeEnv { st: st.clone(), handle: tokio::runtime::Handle::current(), req: req.clone(), base: base.clone(), prev: prev.clone(), clock: clock.clone(), cancel: cancel.clone(), dev: running.dev };
            let n = turn.n;
            let reserve = {
                let (lanes, progress) = (st.saves.lanes.clone(), progress.clone());
                Box::new(move || lanes.reserve_compare(n, &progress))
            };
            let ask = Ask {
                committed: req.prev_restore_point_id,
                target: req.target_restore_point_id,
                audit,
                may_skip: req.autosave,
                has_prev: req.prev_manifest.is_some(),
                bytes: running.bytes,
                may_compare: compare,
                reserve_compare: reserve,
            };
            let (held, holds) = tokio::sync::oneshot::channel();
            let (give, mut take) = tokio::sync::oneshot::channel();
            let captured_at = chrono::Utc::now();
            let (lanes, job_running, job_cancel, saves, job_progress, moved) = (st.saves.lanes.clone(), running.clone(), cancel.clone(), st.saves.clone(), progress.clone(), clock.moved().clone());
            turned = Some(Turned { running: running.clone(), at: turn_ms, counts: true });
            turn.run(Box::new(move |ctx: &LaneCtx| {
                let lane_from = Instant::now();
                info!(sandbox_id = %id, lane = ctx.n, "a save took its lane");
                let (mut stage, mut report) = (None, Report::default());
                let saved = on_lane(ctx, &lanes, &saves, id, &job_running, &env, &ask, &job_cancel, &job_progress, moved, held, &mut stage, &mut report);
                job_progress.comparing.store(false, SeqCst);
                drop(env);
                let _ = give.send((saved, report));
                let reader_ms = super::copy::once_unread(stage).as_millis() as u64;
                // How long a lane was this save's, for who measures lanes (exp40's stalled upload),
                // and how its end came (gate 14F).
                let (cancelled, upload_began, cancelled_in_upload) = (job_cancel.is_set(), job_progress.upload_began.load(SeqCst), job_progress.cancelled_in_upload.load(SeqCst));
                info!(sandbox_id = %id, lane = ctx.n, held_ms = lane_from.elapsed().as_millis() as u64, cancelled, upload_began, cancelled_in_upload, reader_ms, "a save let go of its lane");
            }));
            tokio::pin!(holds);
            let held = tokio::select! {
                biased;
                () = ends(&cancel) => None,
                held = &mut holds => Some(held),
            };
            if held.is_none() {
                cancel.set();
                let _ = holds.await;
            }
            drop(guard);
            // A cancel that came as the lane ended wins.
            let result = match cancel.is_set() {
                false => tokio::select! {
                    biased;
                    () = ends(&cancel) => None,
                    result = &mut take => Some(result),
                },
                true => None,
            };
            let result = match result {
                Some(result) => result,
                None => {
                    cancel.set();
                    // A save stuck in a drive keeps its lane, not the Sandbox's other saves; and
                    // its slot, the disk's reservation, until the lane lets go of the disk.
                    match tokio::time::timeout(LET_GO, &mut take).await {
                        Ok(result) => result,
                        Err(_) => {
                            let late_now = gave_up();
                            if late_now.is_none() {
                                turned.iter_mut().for_each(|turned| turned.counts = false);
                            }
                            slot.hold_until(async move {
                                let _ = take.await;
                            });
                            return Err(match late_now {
                                Some(expired) => late(expired),
                                None => OpErr::Other(anyhow::anyhow!("the cancelled save of {id} waits for a drive")),
                            });
                        }
                    }
                }
            };
            let (saved, report) = result.map_err(|_| OpErr::Other(anyhow::anyhow!("the lane of the save of {id} went away")))?;
            match saved {
                // Its lane is free for others while it waits for the compare read: no turn yet.
                Err(Refusal::MustCompare) if !cancel.is_set() => {
                    turned.iter_mut().for_each(|turned| turned.counts = false);
                    compare = true;
                    (cancel, progress) = fresh();
                    attach(&cancel);
                }
                Err(Refusal::MustCompare) => break (Err(Refusal::cancelled()), report, captured_at),
                saved => break (saved, report, captured_at),
            }
        };
        // A cancel or the deadline came first: what the save did after it is not an answer
        // (Control commits nothing of it; its marks stay until Control names what is saved).
        // A cancel from outside (a Stop, a Snapshot's bump) took its turn away.
        // A refused save says how long its cuts held the disk too: one that held it long is worth seeing.
        let held = report.pause.as_millis();
        // How long the save worked without moving anything at most: what its stall bound is
        // measured against.
        info!(sandbox_id = %id, longest_still_ms = clock.longest_still().as_millis() as u64, node_ms = received.elapsed().as_millis() as u64, moved_bytes = clock.moved().bytes(), "a save of a running disk ended");
        if cancel.is_set() {
            if gave_up().is_none() {
                turned.iter_mut().for_each(|turned| turned.counts = false);
            }
            // What the save refused for (a disk still held, a hold taken over) is said too.
            let refused = match &saved {
                Err(Refusal::Conflict(_)) | Ok(_) => String::new(),
                Err(Refusal::Failed(e)) => format!("; it was refused: {e:#}"),
                Err(refusal) => format!("; it was refused: {refusal:?}"),
            };
            return Err(match ended("before it ended") {
                OpErr::Conflict(why) => OpErr::Conflict(format!("{why} (longest hold {held} ms){refused}")),
                OpErr::Other(e) => OpErr::Other(anyhow::anyhow!("{e:#} (longest hold {held} ms){refused}")),
                other => other,
            });
        }
        let saved = saved.map_err(|refusal| match refusal {
            Refusal::Conflict(why) => OpErr::Conflict(format!("the save of {id}: {why} (longest hold {held} ms)")),
            Refusal::MustCompare => unreachable!("a save sent back for the compare read queues again"),
            Refusal::NotConverged => OpErr::Other(anyhow::anyhow!("not_converged: the disk of {id} was written faster than it could be copied (longest hold {held} ms)")),
            Refusal::Untrusted(why) => OpErr::Other(anyhow::anyhow!("untrusted: {why}; the next save of {id} compares (longest hold {held} ms)")),
            Refusal::Audit(slot) => OpErr::Other(anyhow::anyhow!("audit: slot {slot} of {id} differs without a mark; the next save compares (longest hold {held} ms)")),
            Refusal::Failed(e) => OpErr::Other(anyhow::anyhow!("{e:#} (longest hold {held} ms)")),
        })?;
        // Its answer is a success: a bumped autosave of the Sandbox may be bumped again.
        st.saves.lanes.succeeded(id);
        let (manifest_stats, new_pack_stats) = match saved {
            Saved::Uploaded((up, stats)) => (Some(stats), up.uploaded_pack),
            Saved::Unchanged => (None, None),
        };
        Ok(NodeSnapshotResp {
            ok: true,
            pause_ms: report.pause.as_millis() as u64,
            rounds: report.rounds,
            staged_bytes: report.staged_bytes,
            queued_ms,
            compared: report.compared,
            captured_at,
            unchanged: manifest_stats.is_none(),
            manifest_stats,
            new_pack_stats,
            incremental: report.incremental,
            changed_bytes: report.changed_bytes,
            upload_ms: report.upload.as_millis() as u64,
            node_ms: received.elapsed().as_millis() as u64,
        })
    }

    /// Waits for a lane, until `ends`: a wait for other saves, which goes on while those that can
    /// give it one move (`Lanes::went_on_for`), and stalls as they do.
    pub(super) async fn wait_for_lane(lanes: &Arc<Lanes>, want: Want, clock: &Arc<SaveClock>, ends: impl std::future::Future<Output = ()>) -> Result<super::lanes::Turn, bool> {
        let (of, drives, compare) = (lanes.clone(), want.drives.clone(), want.compare);
        let _waiting = clock.waiting_while(Arc::new(move || of.went_on_for(&drives, compare)));
        lanes.turn(want, ends).await
    }

    /// On the lane's thread: the disk's marks, if they are still this run's, the lane's volume,
    /// the save.
    #[allow(clippy::too_many_arguments)]
    fn on_lane(
        ctx: &LaneCtx,
        lanes: &Arc<Lanes>,
        saves: &Saves,
        id: Uuid,
        running: &Arc<Running>,
        env: &NodeEnv,
        ask: &Ask,
        cancel: &Arc<Cancel>,
        progress: &Progress,
        moved: Moved,
        held: tokio::sync::oneshot::Sender<()>,
        stage: &mut Option<Arc<Stage>>,
        report: &mut Report,
    ) -> Result<Saved<<NodeEnv as Env>::Uploaded>, Refusal> {
        let until = Instant::now() + if ask.may_skip { Duration::ZERO } else { SNAPSHOT_PATIENCE };
        // While the save has the marks, the entry stays the disk's.
        let mut capture = saves.disks.lease(id, running, until, Some(cancel), false).map_err(|out| match out {
            Out::Ended => Refusal::Conflict("the run this save is of has ended".into()),
            Out::Held => Refusal::Conflict("its marks are held".into()),
            Out::Cancelled => Refusal::cancelled(),
        })?;
        let _ = held.send(());
        if !lanes.pinned() {
            return Err(Refusal::Failed(anyhow::anyhow!("a thread of a save lane is not locked in memory: no disk is cut")));
        }
        if cancel.is_set() {
            return Err(Refusal::cancelled());
        }
        let (n, bytes) = (ctx.n, running.bytes);
        let (path, lane_drives, lane_table) = env.off_lane(move |lanes: &Lanes| lanes.lane_volume(n, bytes), lanes).map_err(|e| Refusal::Failed(e.context(format!("lane {n}"))))?;
        let drives = (running.drives.clone(), lane_drives);
        let file = std::fs::OpenOptions::new().read(true).write(true).custom_flags(libc::O_DIRECT).open(&path);
        let file = file.inspect_err(|_| lanes.unmade(n)).context("open the lane")?;
        let lane = rounds::Lane { pool: &ctx.pool, file, table: lane_table, cancel: cancel.clone(), progress, hold: rounds::HOLD, drives: &drives, moved };
        let saved = rounds::save(&mut *capture, lane, env, ask, stage, report);
        ctx.pool.set(None);
        if capture.dirty_since_boot_unknown() {
            report.known = Some(Known::Nothing);
        }
        // Noted while the marks are held, so in the order the saves were made, and also when
        // nobody waits for the answer any more.
        saves.note_end(id, running, &saved, report, ask);
        saved
    }

    struct NodeEnv {
        st: NodeState,
        handle: tokio::runtime::Handle,
        req: NodeSnapshotReq,
        base: BaseRef,
        /// The manifest the save builds on, downloaded when the request came.
        prev: Option<Arc<RootManifest>>,
        clock: Arc<SaveClock>,
        cancel: Arc<Cancel>,
        dev: (u32, u32),
    }

    impl NodeEnv {
        /// Runs `work` on the runtime from the lane's thread, until it ends or the save is
        /// cancelled.
        fn wait<T>(&self, work: impl std::future::Future<Output = Result<T>>) -> Result<T> {
            self.handle.block_on(async {
                tokio::select! {
                    biased;
                    () = self.cancel.wait() => Err(rounds::CancelledWait.into()),
                    done = work => done,
                }
            })
        }

        /// What starts a process or reads a file runs on the runtime's blocking threads: the lane's
        /// thread has a stack a child would not get.
        fn off_lane<T: Send + 'static, A: Send + Sync + 'static>(&self, work: impl FnOnce(&A) -> Result<T> + Send + 'static, with: &Arc<A>) -> Result<T> {
            let with = with.clone();
            self.handle.block_on(self.handle.spawn_blocking(move || work(&with)))?
        }

        fn st_off_lane<T: Send + 'static>(&self, work: impl FnOnce(&NodeState) -> Result<T> + Send + 'static) -> Result<T> {
            let st = Arc::new(self.st.clone());
            self.off_lane(work, &st)
        }
    }

    impl Env for NodeEnv {
        type Uploaded = (ortam_storage::UploadResult, UploadedManifestStats);

        fn digests(&self, restore_point: Uuid, slots: u32) -> Option<Digests> {
            let id = self.req.sandbox_id;
            self.st_off_lane(move |st| Ok(st.records.digests(id, restore_point, slots))).ok().flatten()
        }

        fn base_digests(&self) -> Result<Digests> {
            let version = self.req.base_version.clone();
            self.st_off_lane(move |st| st.volume_bases.digests(&version))
        }

        fn prev_manifest(&self) -> Result<Option<RootManifest>> {
            // Downloaded when the request came if this node had the digests then; the lane found
            // them now, so it builds on it: downloaded now, as it was before.
            match (&self.prev, self.req.prev_manifest.as_ref()) {
                (Some(prev), _) => Ok(Some(RootManifest::clone(prev))),
                (None, Some(mref)) => self.wait(self.st.fetch_and_open_manifest(mref, &self.base, self.clock.moved())).map(Some),
                (None, None) => Ok(None),
            }
        }

        fn sync_guest(&self) {
            let vm = self.st.running_vms.lock().unwrap().get(&self.req.sandbox_id).cloned();
            let Some(vm) = vm else { return };
            let synced = self.wait(async move { crate::guest_simple_rpc(vm.vsock(), &GuestReq::Sync, Duration::from_secs(1)).await.map(drop) });
            if let Err(e) = synced {
                warn!(sandbox_id = %self.req.sandbox_id, "the guest did not sync: {e:#}");
            }
        }

        fn written(&self) -> Option<u64> {
            written_sectors(self.dev.0, self.dev.1).ok()
        }

        fn upload(&self, source: Arc<LaneSource>, plan: SavePlan, prev: Option<&RootManifest>) -> Result<Self::Uploaded> {
            let req = &self.req;
            let op = Operation {
                name: if req.autosave { "Autosave" } else { "Snapshot" },
                sandbox_id: req.sandbox_id,
                generation: req.generation,
                op_id: req.snapshot_id,
                cluster_epoch: req.cluster_epoch,
                barrier_token: req.barrier_token,
                clock: Some(self.clock.clone()),
            };
            let save = NodeState::save_target(req, &self.base);
            self.wait(self.st.upload_capture(op, source, plan, prev, save))
        }

        fn fence(&self) -> Result<(), Refusal> {
            let req = &self.req;
            match self.st.verify_rpc_cluster_fence("Snapshot", req.sandbox_id, req.cluster_epoch, req.barrier_token) {
                Ok(()) => Ok(()),
                Err(OpErr::Conflict(why)) => Err(Refusal::Conflict(why)),
                Err(other) => Err(Refusal::Failed(anyhow::anyhow!("{other:?}"))),
            }
        }

        fn write_digests(&self, digests: Digests) -> Result<()> {
            let (id, target, named) = (self.req.sandbox_id, self.req.target_restore_point_id, self.req.prev_restore_point_id);
            self.st_off_lane(move |st| st.records.write_digests(id, target, &digests, named))
        }

        fn held(&self, held: Duration, cut: &Result<Cut, Refused>) {
            let held_ms = held.as_millis() as u64;
            match cut {
                Ok(_) => info!(sandbox_id = %self.req.sandbox_id, held_ms, "a cut held the disk"),
                Err(refused) => info!(sandbox_id = %self.req.sandbox_id, held_ms, %refused, "a cut held the disk"),
            }
        }

        fn last_copy(&self, copied: rounds::LastCopied) {
            let ms = |d: Duration| (d.as_secs_f64() * 1e4).round() / 10.0;
            let (estimate_ms, budget_ms, copy_ms) = (ms(copied.estimate), ms(copied.budget), ms(copied.took));
            info!(sandbox_id = %self.req.sandbox_id, round = copied.round, estimate_ms, budget_ms, copy_ms, capped = copied.capped, "a last copy");
        }
    }
}
