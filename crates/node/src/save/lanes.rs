//! The lanes of a node (ADR 0025, point 7): one thread each that runs one save at a time with
//! the lane's copy threads, and the queue in front of them.

use super::copy::{Cancel, Io, Pace, Pool};
use super::rounds::Progress;
use crate::save_clock::Moved;
use crate::volumes::{Kind, Volumes};
use anyhow::Context;
use ortam_capture::guard::boot_ms;
use ortam_capture::table::Segments;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use tracing::warn;
use uuid::Uuid;

/// Copy threads of a node, shared out among its lanes.
const COPY_THREADS: u32 = 8;
/// A hold, a copy or an upload's read that lasted this long makes the drives of its lane
/// suspect: no save that needs them gets a lane.
const STUCK: Duration = Duration::from_secs(1);
/// ... and this long, a fault of the node's storage.
const FAULT: Duration = Duration::from_secs(10);
/// A lane whose volume could not be had is not given out for this long.
const BROKEN: Duration = Duration::from_secs(60);
/// An autosave that waited while this many Snapshots got a lane goes before any further Snapshot
/// (ADR 0025, point 7).
pub const SNAPSHOTS_IN_A_ROW: u8 = 2;

pub struct Want {
    pub sandbox: Uuid,
    /// When its Sandbox's saved state was last known current, in milliseconds since the epoch
    /// (`NodeSnapshotReq::current_as_of`): among autosaves the oldest is served first.
    pub as_of: i64,
    /// Not a Snapshot: Snapshots are served first.
    pub autosave: bool,
    /// Reads all of its disk first: one such read at a time.
    pub compare: bool,
    /// The physical volumes of its disk.
    pub drives: BTreeSet<String>,
    pub cancel: Arc<Cancel>,
    pub progress: Arc<Progress>,
    /// What it moves, for its clock and for those that wait for its lane.
    pub moved: Moved,
}

struct Waiter {
    id: u64,
    want: Want,
    since: Instant,
    give: oneshot::Sender<u8>,
    /// Of an autosave: the Snapshots that got a lane while it waited.
    passed: u8,
}

#[derive(Default)]
struct LaneState {
    running: Option<Want>,
    /// The physical volumes of the lane's volume, as last made.
    drives: BTreeSet<String>,
    /// Its size as found ready or last made, if nothing released it and no command on it failed
    /// since: a save of a disk no larger runs no LVM command.
    made: u64,
    /// Not given out before then.
    broken_until: Option<Instant>,
    /// Released to be made again smaller.
    replacing: bool,
    /// Where the lane's bytes are, as last made: read with its identity, not by every save.
    table: Option<Arc<Segments>>,
}

struct Queue {
    lanes: Vec<LaneState>,
    waiting: Vec<Waiter>,
    /// Sandboxes whose autosave a Snapshot cancelled, until one succeeds.
    bumped: BTreeSet<Uuid>,
    next: u64,
}

/// What a save runs with on its lane's thread.
pub struct LaneCtx {
    pub n: u8,
    pub pool: Pool,
}

pub type Job = Box<dyn FnOnce(&LaneCtx) + Send>;

pub struct Lanes {
    queue: Mutex<Queue>,
    /// Of each lane: whether an LVM command for its volume is under way, since when.
    making: Vec<AtomicU64>,
    jobs: Vec<std::sync::mpsc::Sender<Job>>,
    /// Of each lane: when its copy threads and its uploader's reader began the I/O under way.
    busy: Vec<Arc<[AtomicU64]>>,
    /// Of each lane: a thread of it runs on a stack that is not locked in memory.
    unpinned: Vec<Arc<AtomicBool>>,
    volumes: Volumes,
}

/// A lane that is this save's. Given back when dropped, unless its job went to the lane.
pub struct Turn {
    lanes: Arc<Lanes>,
    pub n: u8,
    armed: bool,
}

/// The order of the queue (ADR 0025, point 7): Snapshots first, as they came; then the save whose
/// Sandbox's saved state is the oldest. Nothing is kept from when a save came but its place among
/// equals: a Sandbox has one autosave at a time, and once it is saved its next one is younger than
/// every waiter, so each waiter comes first in turn.
pub fn rank(want: &Want, since: Instant, id: u64) -> (bool, i64, Instant, u64) {
    (want.autosave, if want.autosave { want.as_of } else { 0 }, since, id)
}

/// The waiter that gets the next lane, of those that may have one (number, what it wants, since
/// when, its place, the Snapshots that got a lane while it waited), by `rank`; but an autosave
/// that waited while `SNAPSHOTS_IN_A_ROW` Snapshots got a lane goes before the Snapshots: a flood
/// of Snapshots does not keep an autosave from the lanes, also when it could not have one for a
/// while (the one compare at a time).
pub fn choose<'a>(waiting: impl Iterator<Item = (usize, &'a Want, Instant, u64, u8)>) -> Option<usize> {
    waiting.min_by_key(|(_, want, since, id, passed)| (!(want.autosave && *passed >= SNAPSHOTS_IN_A_ROW), rank(want, *since, *id))).map(|(i, ..)| i)
}

/// A lane other than `except` has the compare read and reads: a compare waiting for a stuck
/// drive leaves it to the disks of other drives.
fn comparing(queue: &Queue, except: Option<usize>, stuck: &BTreeSet<String>) -> bool {
    queue.lanes.iter().enumerate().filter(|(n, _)| Some(*n) != except).any(|(n, lane)| {
        let reads = |r: &Want| r.drives.is_disjoint(stuck) && lane.drives.is_disjoint(stuck) && !stuck.contains(&format!("lane {n}"));
        lane.running.as_ref().is_some_and(|r| r.progress.comparing.load(SeqCst) && reads(r))
    })
}

impl Lanes {
    /// When the waits for a lane of a save of a disk on `drives` last went on in a way that can
    /// give it one (`save_clock::now_ms`): the saves on the lanes moving, and the wipe of a lane
    /// being made again; nothing while a drive of its own disk is stuck (no lane helps it then);
    /// while it waits to compare, only the save that has the one compare read.
    pub fn went_on_for(&self, drives: &BTreeSet<String>, compare: bool) -> u64 {
        let queue = self.queue.lock().unwrap();
        let stuck = self.stuck(&queue, STUCK);
        if !drives.is_disjoint(&stuck) {
            return 0;
        }
        // The compare reads that keep a compare waiting, as the dispatch counts them (`comparing`):
        // not those on stuck drives.
        let readers = queue.lanes.iter().enumerate().filter_map(|(n, lane)| {
            let reads = |r: &Want| r.drives.is_disjoint(&stuck) && lane.drives.is_disjoint(&stuck) && !stuck.contains(&format!("lane {n}"));
            lane.running.as_ref().filter(|r| r.progress.comparing.load(SeqCst) && reads(r))
        });
        if let Some(read) = readers.map(|r| r.moved.last_ms()).max().filter(|_| compare) {
            return read;
        }
        // A lane made again comes once its room is wiped: that goes on as its wipe does, while no
        // drive is stuck and the storage is whole. A lane whose room is wiped and that is still
        // not made (its `lvcreate` fails) is no progress.
        let remade = queue.lanes.iter().any(|lane| lane.replacing) && stuck.is_empty() && self.volumes.fault().is_none();
        let wiped = if remade { self.volumes.wipe_went_on_ms() } else { 0 };
        let on_lanes = queue.lanes.iter().filter_map(|lane| lane.running.as_ref()).map(|r| r.moved.last_ms()).max().unwrap_or(0);
        on_lanes.max(wiped)
    }

    /// The lanes' threads and their copy threads, made and locked in memory before any save. A
    /// thread whose stack could not be locked is a fault of the node's storage.
    pub fn start(count: u8, volumes: Volumes) -> std::io::Result<Arc<Self>> {
        let pace = Arc::new(Pace::default());
        let copiers = (COPY_THREADS / u32::from(count)).max(2);
        let (mut jobs, mut takes, mut pools, mut busy, mut unpinned) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for n in 0..count {
            let (send, take) = std::sync::mpsc::channel::<Job>();
            let pool = Pool::spawn(copiers, pace.clone(), &format!("lane{n}"))?;
            busy.push(pool.busy());
            unpinned.push(pool.unpinned());
            jobs.push(send);
            takes.push(take);
            pools.push(pool);
        }
        let mut states: Vec<LaneState> = (0..count).map(|_| LaneState::default()).collect();
        for (n, state) in (0..count).zip(&mut states) {
            if let Ok(Some(lane)) = volumes.identity(&Kind::Lane(n)) {
                state.drives = lane.drives;
                // Its live table is what LVM says: it may be used as it is.
                if volumes.ready(&Kind::Lane(n)).is_ok() {
                    state.made = lane.bytes;
                }
            }
        }
        let queue = Queue { lanes: states, waiting: Vec::new(), bumped: BTreeSet::new(), next: 0 };
        let making = (0..count).map(|_| AtomicU64::new(0)).collect();
        let lanes = Arc::new(Self { queue: Mutex::new(queue), making, jobs, busy, unpinned, volumes });
        let (pinned, results) = std::sync::mpsc::channel::<()>();
        for (n, (take, pool)) in (0..count).zip(takes.into_iter().zip(pools)) {
            let (lanes, pinned) = (lanes.clone(), pinned.clone());
            std::thread::Builder::new().name(format!("lane{n}")).spawn(move || {
                if let Err(e) = ortam_capture::pinned::pin_thread() {
                    warn!(lane = n, "the stack of a lane's thread is not locked in memory: {e}");
                    lanes.unpinned[usize::from(n)].store(true, SeqCst);
                }
                drop(pinned);
                let ctx = LaneCtx { n, pool };
                while let Ok(job) = take.recv() {
                    job(&ctx);
                    lanes.free(n);
                }
            })?;
        }
        drop(pinned);
        // No save before every lane's thread knows whether its stack is locked.
        results.iter().for_each(drop);
        lanes.volumes.set_fault("lanes", (!lanes.pinned()).then(|| "a thread of a save lane is not locked in memory".to_owned()));
        // Off the heartbeat, and apart: telling a stuck drive never waits for an LVM command,
        // which a drive that does not answer can hold up.
        for (name, every) in [("lanes", Lanes::watch as fn(&Lanes)), ("lane-room", Lanes::keep_room)] {
            let watched = Arc::downgrade(&lanes);
            std::thread::Builder::new().name(name.into()).spawn(move || {
                while let Some(lanes) = watched.upgrade() {
                    every(&lanes);
                    drop(lanes);
                    std::thread::sleep(Duration::from_secs(1));
                }
            })?;
        }
        Ok(lanes)
    }

    /// Waits for a lane, holding nothing: a lane for `want`, once one is free for it. `Err(true)`: its disk's drive is at fault and
    /// it is an autosave, answered at once; `Err(false)`: `cancelled` came first.
    pub async fn turn(self: &Arc<Self>, want: Want, cancelled: impl std::future::Future<Output = ()>) -> Result<Turn, bool> {
        // A save cancelled already bumps nobody.
        if want.cancel.is_set() {
            return Err(false);
        }
        let (give, take) = oneshot::channel();
        let id = {
            let mut queue = self.queue.lock().unwrap();
            let id = queue.next;
            queue.next += 1;
            let (bump, sandbox, compare, drives) = (!want.autosave, want.sandbox, want.compare, want.drives.clone());
            queue.waiting.push(Waiter { id, want, since: Instant::now(), give, passed: 0 });
            self.dispatch(&mut queue);
            if bump && queue.waiting.iter().any(|w| w.id == id) {
                let stuck = self.stuck(&queue, STUCK);
                // Only a lane the Snapshot could then have: its drives answer, a compare needs the
                // compare read too, and no autosave that two Snapshots passed waits (it would
                // take the lane).
                let passed = queue.waiting.iter().any(|w| w.want.autosave && w.passed >= SNAPSHOTS_IN_A_ROW && w.want.drives.is_disjoint(&stuck));
                if drives.is_disjoint(&stuck) && !passed {
                    let needs_read = compare && comparing(&queue, None, &stuck);
                    bump_one(&mut queue, sandbox, &stuck, needs_read);
                }
            }
            id
        };
        // However the wait ends, also when this future is dropped, its place is given up, and a
        // lane given to it meanwhile is given back.
        struct Waiting {
            lanes: Arc<Lanes>,
            id: u64,
            take: Option<oneshot::Receiver<u8>>,
        }
        impl Drop for Waiting {
            fn drop(&mut self) {
                let Some(mut take) = self.take.take() else { return };
                let mut queue = self.lanes.queue.lock().unwrap();
                queue.waiting.retain(|w| w.id != self.id);
                if let Ok(n) = take.try_recv() {
                    queue.lanes[usize::from(n)].running = None;
                    self.lanes.dispatch(&mut queue);
                }
            }
        }
        let mut waiting = Waiting { lanes: self.clone(), id, take: Some(take) };
        // The queue is looked at again on every change and every second (`watch`).
        tokio::select! {
            biased;
            () = cancelled => Err(false),
            given = waiting.take.as_mut().expect("waiting") => {
                waiting.take = None;
                // Its place was dropped only for a drive at fault.
                given.map(|n| Turn { lanes: self.clone(), n, armed: true }).map_err(|_| true)
            }
        }
    }

    /// Lane `n`'s save takes the compare read if no other lane has it.
    pub fn reserve_compare(&self, n: u8, progress: &Progress) -> bool {
        let queue = self.queue.lock().unwrap();
        let taken = comparing(&queue, Some(usize::from(n)), &self.stuck(&queue, STUCK));
        if !taken {
            progress.comparing.store(true, SeqCst);
        }
        !taken
    }

    /// Every thread of every lane runs on a stack locked in memory: a disk may be cut.
    pub fn pinned(&self) -> bool {
        !self.unpinned.iter().any(|flag| flag.load(SeqCst))
    }

    pub fn succeeded(&self, sandbox: Uuid) {
        self.queue.lock().unwrap().bumped.remove(&sandbox);
    }

    /// The drives that a cut, a read or write of a copy, an upload's read or an LVM command of a
    /// lane has waited for longer than `limit`: of the disk for a cut or a read from it, of the
    /// lane for the rest.
    fn stuck(&self, queue: &Queue, limit: Duration) -> BTreeSet<String> {
        let now = boot_ms();
        let old = |since: &AtomicU64| {
            let since = since.load(SeqCst);
            since != 0 && now.saturating_sub(since) > limit.as_millis() as u64
        };
        let mut stuck = BTreeSet::new();
        for (n, ((lane, busy), making)) in queue.lanes.iter().zip(&self.busy).zip(&self.making).enumerate() {
            if old(making) {
                stuck.extend(lane.drives.iter().cloned());
                // A lane being made has no drives yet; it is a fault all the same.
                stuck.insert(format!("lane {n}"));
            }
            let Some(running) = &lane.running else { continue };
            let copiers = busy.len() / 2;
            let disk = old(&running.progress.cutting_since) || (0..copiers).any(|who| old(&busy[Io::Disk.of(who)]));
            let lane_io = old(&busy[busy.len() - 1]) || (0..copiers).any(|who| old(&busy[Io::Lane.of(who)]));
            if disk {
                stuck.extend(running.drives.iter().cloned());
            }
            if lane_io {
                stuck.extend(lane.drives.iter().cloned());
            }
        }
        stuck
    }

    /// Gives free lanes to the first waiters that may have them; notes a stuck drive as a fault.
    fn dispatch(&self, queue: &mut Queue) {
        let stuck = self.stuck(queue, STUCK);
        let faulty = self.stuck(queue, FAULT);
        let fault = (!faulty.is_empty()).then(|| format!("saves wait for drives {faulty:?} for more than {} s", FAULT.as_secs()));
        self.volumes.set_fault("saves", fault);
        self.volumes.set_fault("lanes", (!self.pinned()).then(|| "a thread of a save lane is not locked in memory".to_owned()));
        // An autosave of a disk on a drive at fault waits for nothing here: answered at once, it
        // gives Control's place for the node's autosaves to a disk on another drive.
        queue.waiting.retain(|w| !w.want.autosave || w.want.drives.is_disjoint(&faulty));
        let now = Instant::now();
        loop {
            let comparing = comparing(queue, None, &stuck);
            // Any free lane, whatever drive it is on: one slow upload never holds every save. A
            // drive that hangs can hold every lane; it is a storage fault (ADR 0025, point 7).
            let free = queue.lanes.iter().position(|l| {
                l.running.is_none() && !l.replacing && l.broken_until.is_none_or(|until| until <= now) && l.drives.is_disjoint(&stuck)
            });
            let Some(n) = free else { return };
            let may = |w: &Waiter| !(w.want.compare && comparing) && w.want.drives.is_disjoint(&stuck);
            let best = choose(queue.waiting.iter().enumerate().filter(|(_, w)| may(w)).map(|(i, w)| (i, &w.want, w.since, w.id, w.passed)));
            let Some(i) = best else { return };
            let waiter = queue.waiting.remove(i);
            // Its whole read reserved from now on, not only once it begins.
            waiter.want.progress.comparing.store(waiter.want.compare, SeqCst);
            if waiter.give.send(n as u8).is_ok() {
                if !waiter.want.autosave {
                    // Every autosave that waits, whether it may have a lane now or not.
                    queue.waiting.iter_mut().filter(|w| w.want.autosave).for_each(|w| w.passed = w.passed.saturating_add(1));
                }
                queue.lanes[n].running = Some(waiter.want);
            }
        }
    }

    fn free(&self, n: u8) {
        let mut queue = self.queue.lock().unwrap();
        queue.lanes[usize::from(n)].running = None;
        self.dispatch(&mut queue);
    }

    /// Every second: the fault of a stuck drive is noted also when nobody waits for a lane.
    fn watch(&self) {
        self.dispatch(&mut self.queue.lock().unwrap());
    }

    /// Lanes made again, or released when larger than needed; not while a drive is stuck, as
    /// an LVM command flushes every drive.
    fn keep_room(&self) {
        let replacing = {
            let queue = self.queue.lock().unwrap();
            if !self.stuck(&queue, STUCK).is_empty() {
                return;
            }
            queue.lanes.iter().position(|l| l.replacing && l.running.is_none())
        };
        let need = self.volumes.in_use().into_values().max().unwrap_or(0);
        match replacing {
            // No disk here: no save needs it; the first that does makes it again (a try to make
            // it while its room was still wiped does not hold that one back).
            Some(n) if need == 0 => {
                let mut queue = self.queue.lock().unwrap();
                (queue.lanes[n].replacing, queue.lanes[n].broken_until) = (false, None);
                self.dispatch(&mut queue);
            }
            Some(n) => {
                if self.lane_volume(n as u8, need).is_ok() {
                    let mut queue = self.queue.lock().unwrap();
                    queue.lanes[n].replacing = false;
                    self.dispatch(&mut queue);
                }
            }
            _ => self.shrink_one(need),
        }
    }

    /// Releases one idle lane that is larger than any disk here needs, the first such. Nobody
    /// gets it until it is made again.
    fn shrink_one(&self, need: u64) {
        for n in 0..self.making.len() {
            let kind = Kind::Lane(n as u8);
            let too_large = matches!(self.volumes.find(&kind), Ok(Some(lane)) if lane.bytes > need.next_multiple_of(4 << 20));
            if !too_large {
                continue;
            }
            {
                let mut queue = self.queue.lock().unwrap();
                let lane = &mut queue.lanes[n];
                if lane.running.is_some() || lane.replacing {
                    continue;
                }
                // Out of the queue from now on.
                (lane.replacing, lane.made, lane.table) = (true, 0, None);
            }
            let released = self.making(n as u8, || self.volumes.release(&kind, None));
            let released = released.inspect_err(|e| warn!(lane = n, "a lane larger than needed stays: {e:#}")).is_ok();
            // A Start may have come meanwhile.
            let need = self.volumes.in_use().into_values().max().unwrap_or(0);
            let mut queue = self.queue.lock().unwrap();
            // With no disk here no save needs it: the first that does makes it again.
            queue.lanes[n].replacing = released && need > 0;
            if released {
                (queue.lanes[n].drives, queue.lanes[n].broken_until) = (BTreeSet::new(), None);
            }
            self.dispatch(&mut queue);
            return;
        }
    }

    /// An LVM command for lane `n`'s volume, seen by whoever looks for a stuck drive.
    fn making<T>(&self, n: u8, command: impl FnOnce() -> anyhow::Result<T>) -> anyhow::Result<T> {
        self.making[usize::from(n)].store(boot_ms().max(1), SeqCst);
        let done = command();
        self.making[usize::from(n)].store(0, SeqCst);
        done
    }

    /// The lane's volume, at least `bytes` large, and the drives it is on. Runs LVM commands. A
    /// lane that cannot be had is not given out for a while.
    pub fn lane_volume(&self, n: u8, bytes: u64) -> anyhow::Result<(std::path::PathBuf, BTreeSet<String>, Arc<Segments>)> {
        let path = self.volumes.path(&Kind::Lane(n));
        let (made, drives, table) = {
            let queue = self.queue.lock().unwrap();
            let lane = &queue.lanes[usize::from(n)];
            (lane.made, lane.drives.clone(), lane.table.clone())
        };
        if let Some(table) = table.filter(|_| made >= bytes && path.exists()) {
            return Ok((path, drives, table));
        }
        let identity = || {
            let identity = self.volumes.identity(&Kind::Lane(n))?.context("the lane went away")?;
            let table = ortam_capture::dm::Control::open()?.table(&identity.dm_uuid)?;
            anyhow::Ok((identity.drives, Arc::new(table)))
        };
        let made = self.making(n, || self.volumes.lane(n, bytes).and_then(|lane| Ok((lane.bytes, identity()?))));
        let mut queue = self.queue.lock().unwrap();
        let lane = &mut queue.lanes[usize::from(n)];
        match made {
            Ok((made, (drives, table))) => {
                (lane.drives, lane.broken_until, lane.made, lane.table) = (drives.clone(), None, made, Some(table.clone()));
                Ok((path, drives, table))
            }
            Err(e) => {
                // Whatever the failed command left is looked at again before the lane is used.
                (lane.broken_until, lane.made, lane.table) = (Some(Instant::now() + BROKEN), 0, None);
                Err(e)
            }
        }
    }

    /// The lane's volume could not be opened: it is looked at again before the next save uses it.
    pub fn unmade(&self, n: u8) {
        let lane = &mut self.queue.lock().unwrap().lanes[usize::from(n)];
        (lane.made, lane.table) = (0, None);
    }

    /// Saves waiting for a lane, and how long the first has waited.
    pub fn waiting(&self) -> (u64, u64) {
        let queue = self.queue.lock().unwrap();
        let longest = queue.waiting.iter().map(|w| w.since.elapsed().as_millis() as u64).max().unwrap_or(0);
        (queue.waiting.len() as u64, longest)
    }

    /// Saves that have a lane, and of those, the ones that upload.
    pub fn in_flight(&self) -> (u64, u64) {
        let queue = self.queue.lock().unwrap();
        let running = queue.lanes.iter().filter_map(|l| l.running.as_ref());
        let (all, uploading) = running.fold((0, 0), |(all, up), r| (all + 1, up + u64::from(r.progress.uploading.load(SeqCst))));
        (all, uploading)
    }
}

/// A Snapshot that waits cancels one autosave of another Sandbox that is not uploading yet,
/// the same one once until it has succeeded.
/// `needs_read`: the Snapshot compares and another save has the compare read: only that save's
/// lane helps.
fn bump_one(queue: &mut Queue, snapshot_of: Uuid, stuck: &BTreeSet<String>, needs_read: bool) {
    let bumped = &queue.bumped;
    let lanes = queue.lanes.iter().enumerate().filter(|(n, l)| l.drives.is_disjoint(stuck) && !stuck.contains(&format!("lane {n}")));
    let victim = lanes.filter_map(|(_, l)| l.running.as_ref()).find(|r| {
        let ends = r.cancel.is_set() || !r.drives.is_disjoint(stuck);
        let helps = !needs_read || r.progress.comparing.load(SeqCst);
        r.autosave && r.sandbox != snapshot_of && !ends && helps && !r.progress.upload_began.load(SeqCst) && !bumped.contains(&r.sandbox)
    });
    // One that committed meanwhile is not bumped: it ends saved.
    if let Some(victim) = victim.filter(|victim| victim.cancel.set()) {
        let sandbox = victim.sandbox;
        queue.bumped.insert(sandbox);
    }
}

impl Turn {
    /// The job runs on the lane's thread, which gives the lane back once it returned.
    pub fn run(mut self, job: Job) {
        self.armed = false;
        if self.lanes.jobs[usize::from(self.n)].send(job).is_err() {
            self.lanes.free(self.n);
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        if self.armed {
            self.lanes.free(self.n);
        }
    }
}
