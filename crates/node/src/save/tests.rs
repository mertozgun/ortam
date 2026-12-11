//! The save engine against B's real cut over a fake device: a file stands for the physical
//! volume, and a guest thread writes into it while saves run, stopped only while the disk is
//! held. Every save that ends is compared byte for byte with the disk at its last cut.

use super::copy::{BLOCK, Cancel, DEPTH, Done, Drives, Estimate, HeldFlag, IO_COST, LONG_RUN, LaneSource, Pace, Pool, Rate, SLOT, Stage, Who};
use super::rounds::{self, Ask, Env, Lane, Progress, Refusal, Report, Saved};
use ortam_capture::cut::{Cut, Device, Disk, Known, Refused, Stat};
use ortam_capture::dm::Status;
use ortam_capture::marker::Counted;
use ortam_capture::table::Segments;
use ortam_capture::view::{Sources, View};
use ortam_storage::manifest::{ChunkRef, PackEntry, Slot};
use ortam_storage::{BaseRef, Codec, Digests, RootManifest, SavePlan, SlotBuf, SlotSource};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

const EXTENT: u64 = 4 << 20;
/// Two claims of the copy threads and part of a third.
const EXTENTS: u64 = 9;
const BYTES: u64 = EXTENTS * EXTENT;
const SLOTS: u32 = (BYTES / SLOT) as u32;

/// A small random generator: the tests need no more.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

#[derive(Default)]
struct GuestState {
    suspended: bool,
    /// The test reads what the disk held at a cut: writes wait, as while suspended.
    reading: bool,
    in_flight: u64,
    stat: u64,
    counted: u64,
    open: i32,
    suspends: u64,
    /// From this suspend on, each holds the disk this much longer (a slow drain).
    slow_from: Option<(u64, Duration)>,
    /// A cut waits until the writer wrote this many blocks since the last suspend, or stopped
    /// (`Writes::Each`): what a cut finds does not depend on how the host schedules the writer.
    cut_waits_for: Option<u64>,
    /// Writes since the last suspend.
    since_suspend: u64,
}

/// The disk and the guest that writes it.
struct Guest {
    state: Mutex<GuestState>,
    wake: Condvar,
    file: File,
    marks: Vec<AtomicU64>,
    /// What the disk held at each suspend, kept as a copy on write: before the first write to a
    /// block after suspend `e`, the block as it was then, as `(e, block, content)`. A suspend
    /// copies and allocates nothing, as a real cut allocates nothing while it holds the disk
    /// (a fault or allocation there would wait for whatever else holds the process's memory map).
    before: Mutex<Vec<(u64, u64, Vec<u8>)>>,
    /// The suspend after which each block's content was last kept in `before`.
    kept_after: Vec<AtomicU64>,
    /// A write the marker does not see, though the counts are right: what the daily compare finds.
    misplace: AtomicBool,
}

impl Guest {
    fn new(dir: &std::path::Path) -> Arc<Self> {
        let file = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(true).open(dir.join("pv")).unwrap();
        file.set_len(BYTES).unwrap();
        Arc::new(Self {
            state: Mutex::default(),
            wake: Condvar::new(),
            file,
            marks: (0..EXTENTS as usize * ortam_capture::table::EXTENT_WORDS).map(|_| AtomicU64::new(0)).collect(),
            before: Mutex::default(),
            kept_after: (0..BYTES / BLOCK).map(|_| AtomicU64::new(0)).collect(),
            misplace: AtomicBool::new(false),
        })
    }

    /// As the kernel has it: the bio is marked and counted when it is mapped, written, then
    /// counted as written. It waits while the device is suspended.
    fn write(&self, offset: u64, data: &[u8]) {
        let mut state = self.state.lock().unwrap();
        while state.suspended || state.reading {
            state = self.wake.wait(state).unwrap();
        }
        state.in_flight += 1;
        state.since_suspend += 1;
        let (first, last) = (offset / BLOCK, (offset + data.len() as u64 - 1) / BLOCK);
        if state.suspends > 0 {
            for block in first..=last {
                if self.kept_after[block as usize].swap(state.suspends, SeqCst) != state.suspends {
                    let content = self.read(block * BLOCK, BLOCK as usize);
                    self.before.lock().unwrap().push((state.suspends, block, content));
                }
            }
        }
        let place = if self.misplace.swap(false, SeqCst) { (first + SLOT / BLOCK) % (BYTES / BLOCK) } else { first };
        for block in place..=last.max(place) {
            self.marks[(block / 64) as usize].fetch_or(1 << (block % 64), SeqCst);
        }
        state.counted += data.len() as u64 / 512;
        drop(state);
        self.file.write_all_at(data, offset).unwrap();
        let mut state = self.state.lock().unwrap();
        state.in_flight -= 1;
        state.stat += data.len() as u64 / 512;
        self.wake.notify_all();
    }

    fn read(&self, offset: u64, len: usize) -> Vec<u8> {
        let mut buf = vec![0; len];
        self.file.read_exact_at(&mut buf, offset).unwrap();
        buf
    }

    /// The disk as it was at suspend `number`: as it is now, with every block written since put
    /// back, the latest first.
    fn cut(&self, number: u64) -> Vec<u8> {
        let mut state = self.state.lock().unwrap();
        assert!((1..=state.suspends).contains(&number), "no suspend {number}: {} so far", state.suspends);
        state.reading = true;
        while state.in_flight > 0 {
            state = self.wake.wait(state).unwrap();
        }
        let mut image = self.read(0, BYTES as usize);
        for (after, block, content) in self.before.lock().unwrap().iter().rev() {
            if *after >= number {
                let at = (*block * BLOCK) as usize;
                image[at..at + content.len()].copy_from_slice(content);
            }
        }
        state.reading = false;
        self.wake.notify_all();
        image
    }
}

/// How fast a test's writer writes.
#[derive(Clone, Copy)]
enum Writes {
    /// At most this many writes between two suspends of the disk: a writer that leaves room,
    /// whatever the host's speed.
    PerCut(u64),
    /// Exactly this many between two cuts: a cut waits for them, before it holds the disk.
    Each(u64),
    /// This long after each write.
    Sleep(Duration),
    /// Without a pause.
    Free,
}

struct Fake {
    guest: Arc<Guest>,
    sources: Arc<Sources>,
}

impl Device for Fake {
    fn kept(&self) -> bool {
        true
    }
    fn note(&mut self) -> std::io::Result<(Segments, Status)> {
        Ok((self.table()?, self.status()?))
    }
    fn table(&self) -> std::io::Result<Segments> {
        Segments::parse([(0, BYTES / 512, "linear", "250:0 0")])
    }
    fn status(&self) -> std::io::Result<Status> {
        let state = self.guest.state.lock().unwrap();
        Ok(Status { major: 253, minor: 7, open_count: state.open, suspended: state.suspended, inactive: false })
    }
    fn suspend(&self) -> std::io::Result<()> {
        let mut state = self.guest.state.lock().unwrap();
        state.suspended = true;
        while state.in_flight > 0 {
            state = self.guest.wake.wait(state).unwrap();
        }
        state.suspends += 1;
        state.since_suspend = 0;
        if let Some((from, slow)) = state.slow_from
            && state.suspends >= from
        {
            std::thread::sleep(slow);
        }
        Ok(())
    }
    fn resume(&self) -> std::io::Result<()> {
        self.guest.state.lock().unwrap().suspended = false;
        self.guest.wake.notify_all();
        Ok(())
    }
    fn stat(&self) -> std::io::Result<Stat> {
        let state = self.guest.state.lock().unwrap();
        Ok(Stat { in_flight: state.in_flight, sectors: state.stat })
    }
    fn counted(&self) -> Counted {
        Counted { sectors: self.guest.state.lock().unwrap().counted, lost: 0 }
    }
    fn peek(&self, index: usize) -> u64 {
        self.guest.marks[index].load(SeqCst)
    }
    fn take(&self, index: usize) -> u64 {
        self.guest.marks[index].swap(0, SeqCst)
    }
    /// Asked right before a cut holds the disk: a writer of `Writes::Each` has written its
    /// blocks since the last cut by then.
    fn poller_is_awake(&self) -> bool {
        let mut state = self.guest.state.lock().unwrap();
        while state.cut_waits_for.is_some_and(|n| state.since_suspend < n) {
            state = self.guest.wake.wait_timeout(state, Duration::from_millis(1)).unwrap().0;
        }
        true
    }
    fn flush(&self) -> std::io::Result<()> {
        self.guest.file.sync_all()
    }
    fn view(&self, table: &Arc<Segments>) -> View {
        View::new(table.clone(), self.sources.clone())
    }
}

/// A disk image as a source of slots.
struct Image(Vec<u8>);
impl SlotSource for Image {
    fn slot_count(&self) -> u32 {
        (self.0.len() as u64 / SLOT) as u32
    }
    fn read_slot(&self, slot: u32, buf: &mut SlotBuf) -> anyhow::Result<()> {
        buf.copy_from_slice(&self.0[(u64::from(slot) * SLOT) as usize..][..SLOT as usize]);
        Ok(())
    }
}

fn digests(image: &[u8]) -> Digests {
    Digests::of(&Image(image.to_vec())).unwrap()
}

fn base() -> BaseRef {
    BaseRef::new("test", &"00".repeat(32)).unwrap()
}

/// Object storage and Control as the engine sees them: an upload is the image it makes, from
/// what it builds on and the slots it read from the lane.
#[derive(Default)]
struct FakeEnv {
    images: Mutex<BTreeMap<Uuid, Vec<u8>>>,
    digests: Mutex<BTreeMap<Uuid, Digests>>,
    committed: Mutex<Option<Uuid>>,
    target: Mutex<Uuid>,
    /// What the previous manifest is, when a save builds on one.
    manifest: Mutex<Option<RootManifest>>,
    guest: Mutex<Option<Arc<Guest>>>,
    /// The slots each upload read.
    read: Mutex<Vec<Vec<u32>>>,
    /// Every cut's hold, as told.
    holds: Mutex<Vec<Duration>>,
    /// Every last copy, as told.
    last_copies: Mutex<Vec<rounds::LastCopied>>,
    /// Uploads fail.
    fail_upload: AtomicBool,
    /// Cancelled as its upload ends, before the save commits.
    cancel_in_upload: Mutex<Option<Arc<super::copy::Cancel>>>,
}

impl Env for FakeEnv {
    type Uploaded = Vec<u8>;
    fn digests(&self, restore_point: Uuid, _: u32) -> Option<Digests> {
        self.digests.lock().unwrap().get(&restore_point).cloned()
    }
    fn base_digests(&self) -> anyhow::Result<Digests> {
        Ok(Digests::of_zeros(SLOTS))
    }
    fn prev_manifest(&self) -> anyhow::Result<Option<RootManifest>> {
        let manifest = self.manifest.lock().unwrap().clone();
        Ok(Some(manifest.unwrap_or(RootManifest { base: base(), packs: Vec::new(), slots: vec![Slot::Base; SLOTS as usize] })))
    }
    fn sync_guest(&self) {}
    fn written(&self) -> Option<u64> {
        Some(self.guest.lock().unwrap().as_ref()?.state.lock().unwrap().stat)
    }
    fn upload(&self, source: Arc<LaneSource>, plan: SavePlan, prev: Option<&RootManifest>) -> anyhow::Result<Vec<u8>> {
        anyhow::ensure!(!self.fail_upload.load(SeqCst), "the upload failed");
        let committed = *self.committed.lock().unwrap();
        let mut image = match (prev, committed) {
            (Some(_), Some(rp)) => self.images.lock().unwrap()[&rp].clone(),
            _ => vec![0; BYTES as usize],
        };
        let mut buf = SlotBuf::default();
        let slots: Vec<u32> = plan.required().into_iter().chain(plan.optional()).collect();
        for &slot in &slots {
            source.read_slot(slot, &mut buf)?;
            image[(u64::from(slot) * SLOT) as usize..][..SLOT as usize].copy_from_slice(&buf);
        }
        self.read.lock().unwrap().push(slots);
        if let Some(cancel) = self.cancel_in_upload.lock().unwrap().take() {
            cancel.set();
        }
        Ok(image)
    }
    fn fence(&self) -> Result<(), Refusal> {
        Ok(())
    }
    fn write_digests(&self, digests: Digests) -> anyhow::Result<()> {
        let target = *self.target.lock().unwrap();
        self.digests.lock().unwrap().insert(target, digests);
        Ok(())
    }
    fn held(&self, held: Duration, _cut: &Result<Cut, Refused>) {
        self.holds.lock().unwrap().push(held);
    }

    fn last_copy(&self, copied: rounds::LastCopied) {
        self.last_copies.lock().unwrap().push(copied);
    }
}

struct Bench {
    _dir: tempfile::TempDir,
    /// Its pool's pace, which also says how long the test drive takes for an I/O.
    pace: Arc<Pace>,
    guest: Arc<Guest>,
    disk: Disk<Fake>,
    pool: Pool,
    lane: File,
    env: FakeEnv,
    hold: Duration,
    /// The disk's drives and the lane's.
    drives: Drives,
    /// What its saves moved, as their clocks count it.
    moved: crate::save_clock::Moved,
}

impl Bench {
    /// The lane's table: one segment on a physical volume of its own, of whole extents, at least as large as the lane
    /// file.
    fn lane_table(&self) -> Arc<Segments> {
        let sectors = self.lane.metadata().unwrap().len().div_ceil(ortam_capture::table::EXTENT) * ortam_capture::table::EXTENT / 512;
        Arc::new(Segments::parse([(0, sectors, "linear", "250:9 0")]).unwrap())
    }

    /// A disk of zeros, at rest, marks cleared relative to the base.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let guest = Guest::new(dir.path());
        let sources = Arc::new(Sources::from_files(vec![(250, 0, guest.file.try_clone().unwrap())]));
        let mut disk = Disk::new(Fake { guest: guest.clone(), sources }).unwrap();
        disk.begin(Known::Base).unwrap();
        guest.state.lock().unwrap().open = 1;
        // Larger than the disk, as a lane made for a larger one.
        let lane = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(true).open(dir.path().join("lane")).unwrap();
        lane.set_len(BYTES * 5 / 2).unwrap();
        let env = FakeEnv { guest: Mutex::new(Some(guest.clone())), ..FakeEnv::default() };
        let pace = Arc::new(Pace::default());
        Self { pool: Pool::spawn(2, pace.clone(), "test").unwrap(), pace, lane, guest, disk, env, hold: rounds::HOLD, drives: Drives::default(), moved: Default::default(), _dir: dir }
    }

    /// One save; if it uploaded, what it made is checked against the disk at its last cut, and
    /// becomes what Control names.
    fn save(&mut self, audit: bool, may_skip: bool) -> (Result<Saved<Vec<u8>>, Refusal>, Report) {
        self.save_with(Arc::default(), audit, may_skip)
    }

    /// The same with the lane's cancel given.
    fn save_with(&mut self, cancel: Arc<super::copy::Cancel>, audit: bool, may_skip: bool) -> (Result<Saved<Vec<u8>>, Refusal>, Report) {
        let target = Uuid::new_v4();
        *self.env.target.lock().unwrap() = target;
        let committed = *self.env.committed.lock().unwrap();
        let ask = Ask { committed, target, audit, may_skip, has_prev: committed.is_some(), bytes: BYTES, may_compare: true, reserve_compare: Box::new(|| true) };
        let progress = Progress::default();
        let lane = Lane { pool: &self.pool, file: self.lane.try_clone().unwrap(), table: self.lane_table(), cancel, progress: &progress, hold: self.hold, drives: &self.drives, moved: self.moved.clone() };
        let (mut stage, mut report) = (None, Report::default());
        let saved = rounds::save(&mut self.disk, lane, &self.env, &ask, &mut stage, &mut report);
        self.pool.set(None);
        if let Ok(Saved::Uploaded(image)) = &saved {
            let at_cut = self.guest.cut(report.cut);
            assert!(image == &at_cut, "the save of cut {} differs from the disk at that cut", report.cut);
            assert_eq!(self.env.digests.lock().unwrap()[&target], digests(image), "the digests are of what was uploaded");
            self.env.images.lock().unwrap().insert(target, image.clone());
            *self.env.committed.lock().unwrap() = Some(target);
        }
        (saved, report)
    }

    /// Writes 4 KiB at random places, now and then puts back what a place held before, at `pace`.
    fn writer(&self, seed: u64, pace: Writes) -> (Arc<AtomicBool>, std::thread::JoinHandle<u64>) {
        let (stop, guest) = (Arc::new(AtomicBool::new(false)), self.guest.clone());
        let stopped = stop.clone();
        // Armed before the writer runs, so no cut comes before it; and let go of however the
        // writer ends (a panic too), so no cut waits for a writer that is gone.
        let (mut since, mut cut) = (0, guest.state.lock().unwrap().suspends);
        if let Writes::Each(each) = pace {
            guest.state.lock().unwrap().cut_waits_for = Some(each);
        }
        struct LetGo(Arc<Guest>);
        impl Drop for LetGo {
            fn drop(&mut self) {
                let mut state = self.0.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                state.cut_waits_for = None;
                drop(state);
                self.0.wake.notify_all();
            }
        }
        let handle = std::thread::spawn(move || {
            let _let_go = LetGo(guest.clone());
            let (mut rng, mut writes, mut undo) = (Rng(seed), 0, Vec::new());
            while !stopped.load(SeqCst) {
                if let Writes::PerCut(per_cut) | Writes::Each(per_cut) = pace {
                    let mut state = guest.state.lock().unwrap();
                    if state.suspends != cut {
                        (since, cut) = (0, state.suspends);
                    }
                    if since >= per_cut {
                        // Until the next suspend, or a stop.
                        state = guest.wake.wait_timeout(state, Duration::from_millis(10)).unwrap().0;
                        drop(state);
                        continue;
                    }
                    since += 1;
                }
                let offset = rng.next() % (BYTES / 4096) * 4096;
                if rng.next() % 8 == 0 && !undo.is_empty() {
                    let (at, old): (u64, Vec<u8>) = undo.swap_remove(rng.next() as usize % undo.len());
                    guest.write(at, &old);
                } else {
                    undo.push((offset, guest.read(offset, 4096)));
                    let data: Vec<u8> = (0..4096).map(|_| rng.next() as u8).collect();
                    guest.write(offset, &data);
                }
                writes += 1;
                if let Writes::Sleep(pause) = pace {
                    std::thread::sleep(pause);
                }
            }
            writes
        });
        (stop, handle)
    }
}

#[test]
fn every_save_of_a_written_disk_is_the_disk_at_its_last_cut() {
    for (seed, pace) in [(1, Writes::PerCut(1)), (2, Writes::PerCut(8)), (3, Writes::Free)] {
        let mut bench = Bench::new();
        let (stop, writer) = bench.writer(seed, pace);
        let (mut uploaded, mut refused) = (0, Vec::new());
        for _ in 0..12 {
            let (saved, report) = bench.save(false, true);
            match saved {
                Ok(Saved::Uploaded(_)) => uploaded += 1,
                Ok(Saved::Unchanged) => {}
                Err(refusal) => {
                    // A refused save's cuts held the disk too, and say how long.
                    assert!(report.pause > Duration::ZERO, "seed {seed}: {refusal:?} with no hold");
                    refused.push(format!("{refusal:?}"));
                }
            }
        }
        stop.store(true, SeqCst);
        let writes = writer.join().unwrap();
        // A writer without a pause rewrites all of this small disk faster than it can be copied:
        // those saves give up, and none of them is wrong. One that leaves room converges.
        if matches!(pace, Writes::PerCut(_)) {
            assert!(uploaded >= 6, "seed {seed}: {uploaded} of 12 saves uploaded while {writes} writes ran; refused: {refused:?}");
        }
        assert!(refused.iter().all(|r| r == "NotConverged"), "seed {seed}: {refused:?}");
        // Quiet now: the next save is the whole disk as it is.
        assert!(matches!(bench.save(false, true).0, Ok(Saved::Uploaded(_))));
        assert!(matches!(bench.save(false, true).0, Ok(Saved::Unchanged)), "nothing was written since");
    }
}

/// What a save reads from its disk and writes to its lane counts for its clock: the slot it
/// copied, read from the disk, written to the lane and read from the lane by its upload.
#[test]
fn what_a_save_copies_counts_for_its_clock() {
    let mut bench = Bench::new();
    bench.guest.write(2 * SLOT, &[1; 4096]);
    let (saved, report) = bench.save(false, true);
    assert!(matches!(saved, Ok(Saved::Uploaded(_))), "{report:?}");
    assert!(bench.moved.bytes() >= 3 * SLOT, "{} bytes moved", bench.moved.bytes());
}

/// A save's pause is its longest hold of every cut, a later one's too, not only the first's.
#[test]
fn a_saves_pause_is_its_longest_hold_of_any_cut() {
    let mut bench = Bench::new();
    bench.guest.write(2 * SLOT, &[1; 4096]);
    // The first cut is quick; every later one holds the disk 40 ms longer.
    bench.guest.state.lock().unwrap().slow_from = Some((2, Duration::from_millis(40)));
    let (saved, report) = bench.save(false, true);
    assert!(matches!(saved, Ok(Saved::Uploaded(_))), "{report:?}");
    assert!(report.pause >= Duration::from_millis(40), "{report:?}");
    // Each cut's hold is told as it happens, once for every suspend, the long ones too.
    let told = bench.env.holds.lock().unwrap().clone();
    let suspends = bench.guest.state.lock().unwrap().suspends;
    assert_eq!(told.len() as u64, suspends, "{told:?}");
    assert!(told.iter().any(|held| *held >= Duration::from_millis(40)), "{told:?}");
}

/// A save's end is decided once: one cancelled before its commit (here, as its upload ends)
/// records nothing; one committed records, and a cancel after that changes nothing.
#[test]
fn a_save_cancelled_before_its_commit_records_nothing_and_one_committed_stays() {
    let mut bench = Bench::new();
    bench.guest.write(2 * SLOT, &[1; 4096]);
    let cancel = Arc::new(super::copy::Cancel::default());
    *bench.env.cancel_in_upload.lock().unwrap() = Some(cancel.clone());
    let recorded = bench.env.digests.lock().unwrap().len();
    let (saved, report) = bench.save_with(cancel, false, true);
    assert!(matches!(saved, Err(Refusal::Conflict(_))), "{:?} {report:?}", saved.as_ref().err());
    assert_eq!(bench.env.digests.lock().unwrap().len(), recorded, "a cancelled save writes no digests");
    let cancel = Arc::new(super::copy::Cancel::default());
    let (saved, report) = bench.save_with(cancel.clone(), false, true);
    assert!(matches!(saved, Ok(Saved::Uploaded(_))), "{report:?}");
    assert_eq!(bench.env.digests.lock().unwrap().len(), recorded + 1);
    assert!(!cancel.set() && !cancel.is_set(), "a cancel after the commit changes nothing");
}

/// Cancelled or committed, once: the first wins.
#[test]
fn a_cancel_and_a_commit_are_decided_once() {
    let committed = super::copy::Cancel::default();
    assert!(committed.commit());
    assert!(!committed.set() && !committed.is_set() && !committed.commit());
    let cancelled = super::copy::Cancel::default();
    assert!(cancelled.set() && cancelled.is_set());
    assert!(!cancelled.commit() && cancelled.set());
}

#[test]
fn what_an_upload_that_control_did_not_name_held_is_saved_again() {
    let mut bench = Bench::new();
    bench.guest.write(2 * SLOT, &[1; 4096]);
    assert!(matches!(bench.save(false, true).0, Ok(Saved::Uploaded(_))));
    let named = *bench.env.committed.lock().unwrap();
    bench.guest.write(6 * SLOT, &[2; 4096]);
    assert!(matches!(bench.save(false, true).0, Ok(Saved::Uploaded(_))));
    // Control never named that upload: the next save builds on the one before it, and holds
    // slot 6 too.
    *bench.env.committed.lock().unwrap() = named;
    bench.guest.write(9 * SLOT, &[3; 4096]);
    let (saved, report) = bench.save(false, true);
    assert!(matches!(saved, Ok(Saved::Uploaded(_))), "{report:?}");
    assert_eq!(report.changed_bytes, 2 * SLOT, "slots 6 and 9");
}

#[test]
fn saves_whose_last_copies_overrun_are_the_disk_at_their_cut() {
    let (mut bench, mut overruns, mut uploaded) = (Bench::new(), 0, 0);
    // Too short for most last copies.
    bench.hold = Duration::from_millis(1);
    let (stop, writer) = bench.writer(4, Writes::Sleep(Duration::from_millis(3)));
    for _ in 0..12 {
        let (saved, report) = bench.save(false, true);
        overruns += report.overruns;
        match saved {
            Ok(Saved::Uploaded(_)) => uploaded += 1,
            Ok(Saved::Unchanged) | Err(Refusal::NotConverged) => {}
            Err(other) => panic!("{other:?}"),
        }
    }
    stop.store(true, SeqCst);
    writer.join().unwrap();
    assert!(overruns > 0 && uploaded > 0, "{overruns} overruns, {uploaded} uploads");
}

#[test]
fn a_snapshot_of_an_unchanged_disk_still_uploads_a_manifest() {
    let mut bench = Bench::new();
    bench.guest.write(5 * SLOT, &[7; 4096]);
    assert!(matches!(bench.save(false, true).0, Ok(Saved::Uploaded(_))));
    let (saved, report) = bench.save(false, false);
    assert!(matches!(saved, Ok(Saved::Uploaded(_))), "a Snapshot never answers unchanged");
    assert_eq!(report.changed_bytes, 0);
}

#[test]
fn a_slot_written_and_put_back_during_a_save_is_saved_as_it_is_at_the_cut() {
    let mut bench = Bench::new();
    bench.guest.write(3 * SLOT, &[1; 4096]);
    assert!(matches!(bench.save(false, true).0, Ok(Saved::Uploaded(_))));
    // Written and put back between the first cut and the last, many times over.
    let guest = bench.guest.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();
    let flipper = std::thread::spawn(move || {
        while !stopped.load(SeqCst) {
            guest.write(3 * SLOT, &[2; 4096]);
            guest.write(3 * SLOT, &[1; 4096]);
            guest.write(9 * SLOT + 8192, &[3; 4096]);
            guest.write(9 * SLOT + 8192, &[0; 4096]);
        }
    });
    for may_skip in [true, false, true, false] {
        let (saved, _) = bench.save(false, may_skip);
        assert!(matches!(saved, Ok(_) | Err(Refusal::NotConverged)), "{:?}", saved.err());
    }
    stop.store(true, SeqCst);
    flipper.join().unwrap();
}

#[test]
fn a_compare_finds_what_differs_and_saves_by_marks_from_then_on() {
    let mut bench = Bench::new();
    bench.guest.write(2 * SLOT, &[9; 4096]);
    assert!(matches!(bench.save(false, true).0, Ok(Saved::Uploaded(_))));
    // The node forgot what the marks are relative to: the next save compares.
    bench.disk.settle(None).0.distrust();
    bench.guest.write(7 * SLOT, &[4; 8192]);
    let (saved, report) = bench.save(false, true);
    assert!(matches!(saved, Ok(Saved::Uploaded(_))) && report.compared && report.incremental, "{report:?}");
    assert_eq!(report.changed_bytes, SLOT, "only the slot written since differs");
    bench.guest.write(11 * SLOT, &[5; 4096]);
    let (saved, report) = bench.save(false, true);
    assert!(matches!(saved, Ok(Saved::Uploaded(_))) && !report.compared, "{report:?}");
}

#[test]
fn the_daily_compare_finds_a_write_without_its_mark_and_the_next_save_compares() {
    let mut bench = Bench::new();
    bench.guest.write(SLOT, &[1; 4096]);
    assert!(matches!(bench.save(false, true).0, Ok(Saved::Uploaded(_))));
    // Right counts, wrong place: an ordinary save would not see it, the daily compare does.
    bench.guest.misplace.store(true, SeqCst);
    bench.guest.write(13 * SLOT, &[6; 4096]);
    assert!(matches!(bench.save(true, true).0, Err(Refusal::Audit(13))));
    let (saved, report) = bench.save(false, true);
    assert!(matches!(saved, Ok(Saved::Uploaded(_))) && report.compared, "{report:?}");
}

#[test]
fn a_daily_compare_of_a_disk_nobody_writes_passes_and_keeps_what_is_known() {
    let mut bench = Bench::new();
    bench.guest.write(SLOT, &[1; 4096]);
    assert!(matches!(bench.save(false, true).0, Ok(Saved::Uploaded(_))));
    let (saved, report) = bench.save(true, true);
    assert!(matches!(saved, Ok(Saved::Unchanged)) && report.compared, "{report:?}");
    let (saved, report) = bench.save(false, true);
    assert!(matches!(saved, Ok(Saved::Unchanged)) && !report.compared, "{report:?}");
}

/// A manifest of packs that are mostly dead bytes, one live slot each: a save empties some of
/// them, optionally.
fn many_packs() -> RootManifest {
    let packs: Vec<PackEntry> = (0..u128::from(SLOTS)).map(|i| PackEntry { id: Uuid::from_u128(i + 1), nonce_prefix: [7; 8], chunks_per_object: ortam_proto::DEFAULT_CHUNKS_PER_OBJECT, stored_bytes: 4 * SLOT }).collect();
    let slots = (0..SLOTS).map(|slot| {
        let chunk = ChunkRef { pack: slot, chunk_index: 0, offset: 0, length: 100, codec: Codec::Zstd };
        Slot::Chunk(chunk)
    });
    RootManifest { base: base(), packs, slots: slots.collect() }
}

#[test]
fn moves_are_staged_and_uploaded_and_a_plan_cut_short_names_no_slot_that_was_not_staged() {
    for optional_time in [Duration::from_secs(60), Duration::ZERO] {
        let bench = Bench::new();
        let view = bench.disk.device().view(&Arc::new(bench.disk.device().table().unwrap()));
        let stage = Arc::new(Stage::new(view, bench.lane.try_clone().unwrap(), bench.lane_table(), Arc::new(Digests::of_zeros(SLOTS)), Arc::default(), bench.pool.busy()).unwrap());
        bench.pool.set(Some(stage.clone()));
        stage.changed.set(0);
        stage.staged.set(0);
        let plan = rounds::stage_moves(&stage, &bench.pool, Some(&many_packs()), optional_time).unwrap();
        bench.pool.set(None);
        assert!(!stage.optional_over(), "the optional time ends with the optional moves");
        let named: Vec<u32> = plan.required().into_iter().chain(plan.optional()).collect();
        match optional_time.is_zero() {
            // No time for optional moves: the plan keeps none of them.
            true => assert_eq!(named, [0]),
            false => assert!(named.len() > 1, "the plan moves slots: {named:?}"),
        }
        for slot in &named {
            assert!(stage.staged.get(u64::from(*slot)), "slot {slot} is in the plan but not staged ({optional_time:?})");
        }
        let source = LaneSource { stage: stage.clone(), read: Default::default(), pace: bench.pace.clone() };
        let mut buf = SlotBuf::default();
        for slot in 0..SLOTS {
            assert_eq!(source.read_slot(slot, &mut buf).is_ok(), stage.staged.get(u64::from(slot)), "the lane gives slot {slot} only if staged");
        }
    }
}

/// A slot forced alone (a move of the plan) is left out of a copy once the optional time is over,
/// and staged by any copy outside it.
#[test]
fn a_forced_slot_is_left_out_only_once_the_optional_time_is_over() {
    let bench = Bench::new();
    let view = bench.disk.device().view(&Arc::new(bench.disk.device().table().unwrap()));
    let stage = Arc::new(Stage::new(view, bench.lane.try_clone().unwrap(), bench.lane_table(), Arc::new(Digests::of_zeros(SLOTS)), Arc::default(), bench.pool.busy()).unwrap());
    bench.pool.set(Some(stage.clone()));
    stage.force.set(3);
    stage.drop_optional_at(Some(std::time::Instant::now()));
    bench.pool.copy(&stage).unwrap();
    assert!(!stage.staged.get(3), "over");
    stage.drop_optional_at(None);
    bench.pool.copy(&stage).unwrap();
    assert!(stage.staged.get(3));
    bench.pool.set(None);
}

#[test]
fn a_lane_larger_than_the_disk_has_the_disks_slots() {
    let mut bench = Bench::new();
    bench.guest.write(0, &[8; 4096]);
    let (saved, _) = bench.save(false, true);
    let Ok(Saved::Uploaded(image)) = saved else { panic!("saved") };
    assert_eq!(image.len() as u64, BYTES);
    assert!(bench.env.read.lock().unwrap().iter().flatten().all(|slot| *slot < SLOTS));
}

#[test]
fn a_lane_is_given_back_only_once_the_uploaders_reader_let_go_of_its_stage() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    use std::time::Duration;
    let stage = Arc::new(());
    let (reader, let_go) = (stage.clone(), Arc::new(AtomicBool::new(false)));
    let said = let_go.clone();
    let uploader = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        said.store(true, SeqCst);
        drop(reader);
    });
    let waited = super::copy::once_unread(Some(stage));
    assert!(let_go.load(SeqCst), "the lane would be given back while the reader still holds the stage");
    assert!(waited >= Duration::from_millis(150), "{waited:?}");
    uploader.join().unwrap();
    assert!(super::copy::once_unread::<()>(None) < Duration::from_millis(50));
}

/// A save's cancel ends whoever waits for it, set while it waits or before.
#[tokio::test]
async fn a_cancel_ends_its_waits_at_once_whenever_it_is_set() {
    let cancel = Arc::new(super::copy::Cancel::default());
    let waiting = tokio::spawn({
        let cancel = cancel.clone();
        async move { cancel.wait().await }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!waiting.is_finished());
    cancel.set();
    tokio::time::timeout(Duration::from_millis(10), waiting).await.expect("woken at once").unwrap();
    tokio::time::timeout(Duration::from_millis(10), cancel.wait()).await.expect("set before the wait");
}

/// Who has a running disk's marks (`running`), beside `ortam-resume`: interleavings of a save, a
/// Stop, a new run and the helper.
mod owner {
    use super::super::copy::Cancel;
    use super::super::running::{Disks, Out, Running};
    use super::{Fake, Guest, Sources};
    use ortam_capture::cut::{Cut, Device, Disk, Known, Refused, Stat};
    use ortam_capture::dm::Status;
    use ortam_capture::guard::{Claim, TAKE_OVER_MS, Table, boot_ms};
    use ortam_capture::marker::Counted;
    use ortam_capture::table::Segments;
    use ortam_capture::view::View;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;
    use uuid::Uuid;

    const UUID: &str = "LVM-owner";
    const ID: Uuid = Uuid::from_u128(7);

    /// When the helper looks at the table during a cut: before the cut keeps its hold, or after.
    #[derive(Clone, Copy, PartialEq)]
    enum Look {
        BeforeKeep,
        AfterKeep,
    }

    /// The test's disk as the node's `Volume` is to `ortam-resume`: each hold has an entry in the
    /// table they share.
    struct Watched {
        fake: Fake,
        table: Arc<Table>,
        helper: Arc<Table>,
        claim: AtomicU64,
        look: Arc<Mutex<Option<Look>>>,
        /// Its resumes fail, but the helper's.
        stuck: Arc<AtomicBool>,
    }

    impl Watched {
        fn look(&self, now: Look) {
            if *self.look.lock().unwrap() == Some(now) {
                *self.look.lock().unwrap() = None;
                // The helper resumes nothing here: the hold is taken over all the same.
                assert!(self.helper.look(boot_ms() + TAKE_OVER_MS, |_, _| Ok(())));
            }
        }
    }

    impl Device for Watched {
        fn note(&mut self) -> std::io::Result<(Segments, Status)> {
            self.fake.note()
        }
        fn table(&self) -> std::io::Result<Segments> {
            self.fake.table()
        }
        fn status(&self) -> std::io::Result<Status> {
            self.fake.status()
        }
        fn suspend(&self) -> std::io::Result<()> {
            self.claim.store(self.table.claim(UUID)?.raw(), SeqCst);
            self.fake.suspend()
        }
        fn kept(&self) -> bool {
            self.look(Look::BeforeKeep);
            let kept = Claim::from_raw(self.claim.load(SeqCst)).is_some_and(|claim| self.table.keep(claim));
            self.look(Look::AfterKeep);
            kept
        }
        fn resume(&self) -> std::io::Result<()> {
            if self.stuck.load(SeqCst) {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            self.fake.resume()?;
            if let Some(claim) = Claim::from_raw(self.claim.swap(0, SeqCst)) {
                self.table.free(claim);
            }
            Ok(())
        }
        fn stat(&self) -> std::io::Result<Stat> {
            self.fake.stat()
        }
        fn counted(&self) -> Counted {
            self.fake.counted()
        }
        fn peek(&self, index: usize) -> u64 {
            self.fake.peek(index)
        }
        fn take(&self, index: usize) -> u64 {
            self.fake.take(index)
        }
        fn poller_is_awake(&self) -> bool {
            true
        }
        fn flush(&self) -> std::io::Result<()> {
            self.fake.flush()
        }
        fn view(&self, table: &Arc<Segments>) -> View {
            self.fake.view(table)
        }
    }

    struct Node {
        _dir: tempfile::TempDir,
        guest: Arc<Guest>,
        disks: Disks<Watched>,
        table: Arc<Table>,
        helper: Arc<Table>,
        look: Arc<Mutex<Option<Look>>>,
        stuck: Arc<AtomicBool>,
    }

    impl Node {
        /// A running disk with an entry, its marks relative to the base.
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let guest = Guest::new(dir.path());
            let path = dir.path().join("table");
            let (table, helper) = (Arc::new(Table::open(&path, "vg").unwrap()), Arc::new(Table::serve(&path, "vg").unwrap()));
            let node = Self { guest, disks: Disks::default(), table, helper, look: Arc::default(), stuck: Arc::default(), _dir: dir };
            node.run();
            node
        }
        fn device(&self) -> Watched {
            let sources = Arc::new(Sources::from_files(vec![(250, 0, self.guest.file.try_clone().unwrap())]));
            let fake = Fake { guest: self.guest.clone(), sources };
            Watched { fake, table: self.table.clone(), helper: self.helper.clone(), claim: AtomicU64::new(0), look: self.look.clone(), stuck: self.stuck.clone() }
        }
        /// A run of the disk begins: its entry is new.
        fn run(&self) -> Arc<Running<Watched>> {
            let mut disk = Disk::new(self.device()).unwrap();
            self.guest.state.lock().unwrap().open = 0;
            disk.begin(Known::Base).unwrap();
            self.guest.state.lock().unwrap().open = 1;
            self.disks.insert(ID, Running::new(disk, Known::Base, self.device(), Default::default(), (253, 7), super::BYTES, Instant::now()));
            self.disks.get(ID).unwrap()
        }
        /// As the node's look at the group asks (`Saves::start`): only a cut or the helper may
        /// resume the disk.
        fn left_alone(&self) -> bool {
            self.disks.holds(ID) || self.table.holds(UUID)
        }
    }

    fn cut(disk: &mut Disk<Watched>) -> Result<Cut, Refused> {
        disk.settle(None).0.cut(true)
    }

    /// The cut's resume failed: the disk stays suspended and its hold in the table. The save and
    /// then the Stop let go of the disk; the helper resumes it a second later. The node's look at
    /// the group leaves the disk alone all the while, until the node retires the hold.
    #[test]
    fn a_late_helper_keeps_the_disk_from_lvm_after_the_save_and_the_stop_let_go() {
        let node = Node::new();
        let running = node.disks.get(ID).unwrap();
        let mut lease = node.disks.lease(ID, &running, Instant::now(), None, false).unwrap();
        node.stuck.store(true, SeqCst);
        assert!(matches!(cut(&mut lease), Err(Refused::Io(_))));
        assert!(node.guest.state.lock().unwrap().suspended);
        // The Stop gives up on the save: its end takes the entry out.
        assert!(!node.disks.let_go(ID, Instant::now()));
        assert!(node.left_alone());
        drop(lease);
        assert!(!node.disks.holds(ID));
        assert!(node.left_alone(), "the table still holds it");
        node.stuck.store(false, SeqCst);
        let guest = node.guest.clone();
        assert!(node.helper.look(boot_ms() + TAKE_OVER_MS, |uuid, _| {
            assert_eq!(uuid, UUID);
            guest.state.lock().unwrap().suspended = false;
            guest.wake.notify_all();
            Ok(())
        }));
        assert!(node.left_alone(), "until the node retires the hold");
        node.table.retire(UUID).unwrap();
        assert!(!node.left_alone());
    }

    /// The helper takes the hold over before the cut keeps it: the cut is not used, its marks
    /// go back to the entry, which stays the disk's; the next save cuts the disk.
    #[test]
    fn a_takeover_before_the_cut_kept_its_hold_leaves_the_cut_unused_and_the_marks_home() {
        let node = Node::new();
        let running = node.disks.get(ID).unwrap();
        let mut lease = node.disks.lease(ID, &running, Instant::now(), None, false).unwrap();
        *node.look.lock().unwrap() = Some(Look::BeforeKeep);
        assert!(matches!(cut(&mut lease), Err(Refused::Untrusted("ortam-resume ended the hold"))));
        assert!(lease.dirty_since_boot_unknown());
        assert!(node.left_alone());
        drop(lease);
        assert!(node.disks.current(ID, &running) && !node.table.holds(UUID));
        let mut lease = node.disks.lease(ID, &running, Instant::now(), None, false).expect("the marks are home");
        assert!(matches!(cut(&mut lease), Ok(Cut::Round { .. })));
    }

    /// The helper takes the hold over after the cut kept it: what was checked stands, the cut is
    /// used, and its own resume ends the hold.
    #[test]
    fn a_takeover_after_the_cut_kept_its_hold_leaves_the_cut_used() {
        let node = Node::new();
        let running = node.disks.get(ID).unwrap();
        let mut lease = node.disks.lease(ID, &running, Instant::now(), None, false).unwrap();
        *node.look.lock().unwrap() = Some(Look::AfterKeep);
        node.guest.write(super::SLOT, &[1; 4096]);
        let Ok(Cut::Round { blocks, .. }) = cut(&mut lease) else { panic!("the cut is used") };
        assert_eq!(blocks.count(), 1);
        assert!(node.look.lock().unwrap().is_none(), "the helper looked");
        assert!(!lease.dirty_since_boot_unknown() && !node.table.holds(UUID));
    }

    /// A save that is cancelled while it waits for the marks takes none; one that has them gives
    /// them back when it ends, to the entry, or, if the Stop gave up on it meanwhile, takes the
    /// entry out then.
    #[test]
    fn a_cancelled_save_gives_the_marks_back_and_a_stop_that_gave_up_on_it_ends_the_entry_then() {
        let node = Node::new();
        let running = node.disks.get(ID).unwrap();
        let lease = node.disks.lease(ID, &running, Instant::now(), None, false).unwrap();
        let cancel = Cancel::default();
        cancel.set();
        let later = Instant::now() + std::time::Duration::from_secs(5);
        assert_eq!(node.disks.lease(ID, &running, later, Some(&cancel), false).err(), Some(Out::Cancelled));
        assert_eq!(node.disks.lease(ID, &running, Instant::now(), None, false).err(), Some(Out::Held));
        node.disks.drop_unleased(ID);
        assert!(node.disks.current(ID, &running), "a Start that did not answer leaves an entry whose marks are out");
        drop(lease);
        assert!(node.disks.current(ID, &running));
        let lease = node.disks.lease(ID, &running, Instant::now(), None, false).expect("given back");
        assert!(!node.disks.let_go(ID, Instant::now()));
        assert!(node.disks.holds(ID), "while the save has the marks");
        drop(lease);
        assert!(!node.disks.holds(ID));
        assert_eq!(node.disks.lease(ID, &running, Instant::now(), None, false).err(), Some(Out::Ended));
        assert!(node.disks.let_go(ID, Instant::now()));
        // The Stop's look at the disk at rest gives up the same way.
        let running = node.run();
        let lease = node.disks.lease(ID, &running, Instant::now(), None, false).unwrap();
        assert_eq!(node.disks.lease(ID, &running, Instant::now(), None, true).err(), Some(Out::Held));
        assert!(node.disks.holds(ID));
        drop(lease);
        assert!(!node.disks.holds(ID));
    }

    /// A new run begins only once the old save let go of the marks; the old save then never has
    /// the new run's marks, and a lease of an old entry that ends late leaves the new one as it is.
    #[test]
    fn an_old_save_that_ends_after_a_new_run_began_leaves_the_new_run_alone() {
        let node = Node::new();
        let old = node.disks.get(ID).unwrap();
        let lease = node.disks.lease(ID, &old, Instant::now(), None, false).unwrap();
        // The Stop and the next Start's look (`Saves::begin`) give up on the save.
        assert!(!node.disks.let_go(ID, Instant::now()));
        assert!(!node.disks.let_go(ID, Instant::now()));
        drop(lease);
        let new = node.run();
        assert_eq!(node.disks.lease(ID, &old, Instant::now(), None, false).err(), Some(Out::Ended));
        drop(node.disks.lease(ID, &new, Instant::now(), None, false).expect("the new run's marks are home"));
        // A new entry in place of one whose marks were out (a node that started again adopts the
        // disk): the old lease's end changes nothing of it, ended or not.
        for ended in [false, true] {
            let old = node.disks.get(ID).unwrap();
            let mut lease = node.disks.lease(ID, &old, Instant::now(), None, false).unwrap();
            // The old marks are told apart by what they know.
            lease.settle(None).0.distrust();
            if ended {
                lease.end();
            }
            let new = node.run();
            drop(lease);
            assert!(node.disks.current(ID, &new));
            let lease = node.disks.lease(ID, &new, Instant::now(), None, false).expect("the new run's marks are home");
            assert!(!lease.dirty_since_boot_unknown(), "the new run's own marks");
            drop(lease);
            assert_eq!(node.disks.lease(ID, &old, Instant::now(), None, false).err(), Some(Out::Ended));
        }
    }

    /// Who waits for a disk's marks is woken when they are given back, the entry goes or its save
    /// is cancelled, not when its patience is over.
    #[test]
    fn a_wait_for_the_marks_ends_as_soon_as_they_are_back_the_entry_goes_or_a_cancel_comes() {
        use std::time::Duration;
        /// `what` a moment from now, beside `wait`, which must end within a few seconds.
        fn beside<T>(what: impl FnOnce() + Send, wait: impl FnOnce() -> T) -> T {
            std::thread::scope(|threads| {
                threads.spawn(|| {
                    std::thread::sleep(Duration::from_millis(100));
                    what();
                });
                let waited = Instant::now();
                let out = wait();
                assert!(waited.elapsed() < Duration::from_secs(3), "woken, not timed out");
                out
            })
        }
        let node = Node::new();
        let running = node.disks.get(ID).unwrap();
        let patience = Instant::now() + Duration::from_secs(30);
        let lease = node.disks.lease(ID, &running, Instant::now(), None, false).unwrap();
        let back = beside(move || drop(lease), || node.disks.lease(ID, &running, patience, None, false));
        drop(back.expect("given back"));

        let lease = node.disks.lease(ID, &running, Instant::now(), None, false).unwrap();
        let cancel = Cancel::waking(node.disks.wake());
        let out = beside(|| { cancel.set(); }, || node.disks.lease(ID, &running, patience, Some(&cancel), false));
        assert_eq!(out.err(), Some(Out::Cancelled));

        // The Stop gives up on the save: its end takes the entry out.
        assert!(!node.disks.let_go(ID, Instant::now()));
        let out = beside(move || drop(lease), || node.disks.lease(ID, &running, patience, None, false));
        assert_eq!(out.err(), Some(Out::Ended));

        let running = node.run();
        let lease = node.disks.lease(ID, &running, Instant::now(), None, false).unwrap();
        assert!(beside(move || drop(lease), || node.disks.let_go(ID, patience)));
    }
}

mod queue {
    use super::super::lanes::{Lanes, SNAPSHOTS_IN_A_ROW, Turn, Want, choose};
    use super::super::rounds::Progress;
    use crate::record::Records;
    use crate::volumes::{self, Volumes};
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::Ordering::SeqCst;
    use std::time::Duration;
    use uuid::Uuid;

    fn lanes(dir: &std::path::Path) -> Arc<Lanes> {
        let group = volumes::fake::FakeGroup::new(&[16384]);
        let files = dir.join("volumes");
        std::fs::create_dir_all(&files).unwrap();
        group.with(|s| s.files = Some(files));
        let process = std::fs::File::create(dir.join("group.lock")).unwrap();
        let volumes = Volumes::open(Arc::new(group), dir, process, 2, Arc::default()).unwrap();
        volumes.reconcile(&Records::new(dir), &BTreeMap::new()).unwrap();
        Lanes::start(2, volumes).unwrap()
    }

    fn want(id: u128, as_of: i64, autosave: bool, compare: bool) -> Want {
        Want {
            sandbox: Uuid::from_u128(id),
            as_of,
            autosave,
            compare,
            drives: Default::default(),
            cancel: Arc::default(),
            progress: Arc::new(Progress::default()),
            // A save's clock's count, as `save_running` gives its want.
            moved: crate::save_clock::SaveClock::new(tokio::time::Instant::now()).moved().clone(),
        }
    }

    async fn now(lanes: &Arc<Lanes>, want: Want) -> Turn {
        let turn = lanes.turn(want, std::future::pending());
        tokio::time::timeout(Duration::from_secs(5), turn).await.expect("a free lane").unwrap()
    }

    /// Waits in the queue from now on; says which it is when it has a lane.
    fn waiter(lanes: &Arc<Lanes>, want: Want, got: tokio::sync::mpsc::UnboundedSender<(u128, Turn)>) {
        let (lanes, id) = (lanes.clone(), want.sandbox.as_u128());
        tokio::spawn(async move {
            let turn = lanes.turn(want, std::future::pending()).await.unwrap();
            let _ = got.send((id, turn));
        });
    }

    /// Snapshots first, as they came; then the autosave whose Sandbox's saved state is oldest,
    /// whenever it came and whether it compares or not.
    #[tokio::test]
    async fn snapshots_go_first_then_the_save_of_the_oldest_saved_state() {
        let dir = tempfile::tempdir().unwrap();
        let lanes = lanes(dir.path());
        let (a, b) = (now(&lanes, want(1, 0, true, false)).await, now(&lanes, want(2, 0, true, false)).await);
        let (got, mut order) = tokio::sync::mpsc::unbounded_channel();
        for (id, as_of, autosave) in [(3, 300, true), (4, 100, true), (5, 500, false), (6, 200, true), (7, 0, false)] {
            waiter(&lanes, want(id, as_of, autosave, id == 4), got.clone());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        drop((a, b));
        let mut seen = Vec::new();
        for _ in 0..5 {
            let (id, turn) = order.recv().await.unwrap();
            seen.push(id);
            drop(turn);
        }
        assert_eq!(seen[..2].iter().copied().collect::<std::collections::BTreeSet<_>>(), [5, 7].into(), "{seen:?}");
        assert_eq!(seen[2..], [4, 6, 3], "{seen:?}");
    }

    /// No waiter starves (ADR 0025, point 7): 48 Sandboxes on one lane (the other stalled), each
    /// asking again an interval after its last save, saves of 1 to 8 s, a Snapshot every 30 s,
    /// and every fifth Sandbox's saves failing (asked again a minute later, counted from its last
    /// turn, as `save_running` does); the queue's own order (`rank`) picks the next. Every
    /// autosave is served before any Sandbox is served twice after it came, and each saving
    /// Sandbox's saved state is never older than its interval plus one round of the others.
    #[test]
    fn no_waiter_starves_on_one_lane() {
        let start = std::time::Instant::now();
        let (interval, sandboxes) = (300_000_i64, 48_u128);
        // (when it asks, the Sandbox, its saved state's time or its last turn's; 0 for a Snapshot)
        let mut asks: Vec<(i64, u128, i64)> = (0..sandboxes).map(|n| ((n as i64) * 997 % interval, n + 1, -((n as i64) * 7_919 % interval))).collect();
        asks.extend((0..120).map(|k| (k * 30_000, 1000 + k as u128, 0)));
        let mut waiting: Vec<(Want, std::time::Instant, u64, i64)> = Vec::new();
        let (mut clock, mut next_id, mut oldest_age) = (0_i64, 0_u64, 0_i64);
        let mut served_since: std::collections::BTreeMap<u128, u32> = Default::default();
        while clock < 3_600_000 {
            asks.sort();
            while asks.first().is_some_and(|a| a.0 <= clock) {
                let (at, n, as_of) = asks.remove(0);
                let snapshot = n >= 1000;
                waiting.push((want(n, as_of, !snapshot, false), start + Duration::from_millis(at as u64), next_id, at));
                next_id += 1;
            }
            let Some(i) = choose(waiting.iter().enumerate().map(|(i, (w, since, id, _))| (i, w, *since, *id, 0))) else {
                clock = asks.iter().map(|a| a.0).min().unwrap_or(i64::MAX);
                continue;
            };
            let (w, _, _, came) = waiting.remove(i);
            let turn_at = clock.max(came);
            let n = w.sandbox.as_u128();
            // Others served since each waiter came: none waits for two of the same Sandbox.
            for (other, ..) in &waiting {
                let count = served_since.entry(other.sandbox.as_u128() * 1_000_000 + n).or_default();
                *count += 1;
                assert!(*count <= 1 || n >= 1000, "Sandbox {n} served twice while {} waited", other.sandbox.as_u128());
            }
            served_since.retain(|key, _| key / 1_000_000 != n);
            let took = 1_000 + (n as i64 * 131 % 7_000);
            clock = clock.max(came) + took;
            if n < 1000 && n % 5 == 0 {
                // Failed: its saved state stays; it counts from this turn.
                asks.push((clock + 60_000, n, turn_at));
            } else if n < 1000 {
                oldest_age = oldest_age.max(clock - w.as_of);
                asks.push((clock + interval, n, clock));
            }
        }
        assert!(oldest_age < interval + 48 * 8_000 + 120_000, "a saved state {oldest_age} ms old");
    }

    /// A flood of Snapshots does not keep the autosaves from the lane (ADR 0025, point 7): two
    /// Sandboxes ask for a Snapshot again as soon as theirs has the lane, for an hour, beside 48
    /// autosaving Sandboxes on one lane; the order is the queue's own (`choose`, with each
    /// autosave's count of Snapshots that got the lane while it waited). No Snapshot gets the lane
    /// while an autosave waits that `SNAPSHOTS_IN_A_ROW` passed; every autosave gets the lane after
    /// at most one round of the other autosaves with their Snapshots, and no saved state grows
    /// older than the interval plus that.
    #[test]
    fn a_flood_of_snapshots_keeps_no_autosave_waiting_for_ever() {
        let start = std::time::Instant::now();
        let (interval, sandboxes) = (300_000_i64, 48_u128);
        let mut asks: Vec<(i64, u128, i64)> = (0..sandboxes).map(|n| ((n as i64) * 997 % interval, n + 1, -((n as i64) * 7_919 % interval))).collect();
        asks.extend([(0, 1001, 0), (0, 1002, 0)]);
        let mut waiting: Vec<(Want, std::time::Instant, u64, i64, u8)> = Vec::new();
        let (mut clock, mut next_id, mut oldest_age, mut longest_wait) = (0_i64, 0_u64, 0_i64, 0_i64);
        while clock < 3_600_000 {
            asks.sort();
            while asks.first().is_some_and(|a| a.0 <= clock) {
                let (at, n, as_of) = asks.remove(0);
                waiting.push((want(n, as_of, n < 1000, false), start + Duration::from_millis(at as u64), next_id, at, 0));
                next_id += 1;
            }
            let Some(i) = choose(waiting.iter().enumerate().map(|(i, (w, since, id, _, passed))| (i, w, *since, *id, *passed))) else {
                clock = asks.iter().map(|a| a.0).min().unwrap_or(i64::MAX);
                continue;
            };
            let (w, _, _, came, _) = waiting.remove(i);
            if !w.autosave {
                assert!(waiting.iter().all(|(w, .., passed)| !w.autosave || *passed < SNAPSHOTS_IN_A_ROW));
                waiting.iter_mut().filter(|(w, ..)| w.autosave).for_each(|(.., passed)| *passed += 1);
            }
            let n = w.sandbox.as_u128();
            let took = 1_000 + (n as i64 * 131 % 7_000);
            if w.autosave {
                longest_wait = longest_wait.max(clock.max(came) - came);
            }
            clock = clock.max(came) + took;
            if n >= 1000 {
                // Asked again at once.
                asks.push((clock, n, 0));
            } else {
                oldest_age = oldest_age.max(clock - w.as_of);
                asks.push((clock + interval, n, clock));
            }
        }
        // A round of 48 autosaves of up to 8 s, with two Snapshots of up to 8 s after each.
        let round = 48 * 8_000 * (1 + i64::from(SNAPSHOTS_IN_A_ROW));
        assert!(longest_wait < round, "an autosave waited {longest_wait} ms");
        assert!(oldest_age < interval + round + 8_000, "a saved state {oldest_age} ms old");
    }

    /// An autosave that may not have a lane for a while (it compares while another compare reads)
    /// is not passed over for ever by Snapshots that keep coming: once two Snapshots got a lane
    /// while it waited, it goes before the next one, as soon as it may compare.
    #[tokio::test]
    async fn an_autosave_kept_back_by_the_one_compare_goes_before_further_snapshots() {
        let dir = tempfile::tempdir().unwrap();
        let lanes = lanes(dir.path());
        // A Snapshot that compares on one lane, one that does not on the other.
        let (mut comparing, mut plain) = (now(&lanes, want(10, 0, false, true)).await, now(&lanes, want(20, 0, false, false)).await);
        let (got, mut order) = tokio::sync::mpsc::unbounded_channel();
        waiter(&lanes, want(1, 0, true, true), got.clone());
        tokio::time::sleep(Duration::from_millis(20)).await;
        for k in 1..=4 {
            waiter(&lanes, want(10 + k, 0, false, true), got.clone());
            tokio::time::sleep(Duration::from_millis(20)).await;
            waiter(&lanes, want(20 + k, 0, false, false), got.clone());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let mut seen = Vec::new();
        for _ in 0..2 {
            drop(plain);
            let (id, turn) = order.recv().await.unwrap();
            (plain, seen) = (turn, [seen, vec![id]].concat());
            drop(comparing);
            let (id, turn) = order.recv().await.unwrap();
            (comparing, seen) = (turn, [seen, vec![id]].concat());
        }
        assert_eq!(seen, [21, 11, 22, 1]);
    }

    #[tokio::test]
    async fn one_compare_at_a_time_and_the_other_lane_goes_on() {
        let dir = tempfile::tempdir().unwrap();
        let lanes = lanes(dir.path());
        let comparing = want(1, 0, true, true);
        comparing.progress.comparing.store(true, SeqCst);
        let progress = comparing.progress.clone();
        let _first = now(&lanes, comparing).await;
        // A compare of the oldest saved state still waits for the other compare's read.
        let (got, mut granted) = tokio::sync::mpsc::unbounded_channel();
        waiter(&lanes, want(2, i64::MIN, true, true), got.clone());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(granted.try_recv().is_err(), "a second compare waits");
        drop(now(&lanes, want(3, 0, true, false)).await);
        progress.comparing.store(false, SeqCst);
        // Looked at again within a second.
        let (id, _turn) = tokio::time::timeout(Duration::from_secs(3), granted.recv()).await.unwrap().unwrap();
        assert_eq!(id, 2);
    }

    #[tokio::test]
    async fn a_compare_stuck_in_its_drive_leaves_the_compare_read_to_disks_of_other_drives() {
        let dir = tempfile::tempdir().unwrap();
        let lanes = lanes(dir.path());
        let mut stuck = want(1, 0, true, true);
        stuck.drives = ["drive-a".to_owned()].into();
        let progress = stuck.progress.clone();
        let _first = now(&lanes, stuck).await;
        progress.comparing.store(true, SeqCst);
        let mut other = want(2, 0, true, true);
        other.drives = ["drive-b".to_owned()].into();
        let (got, mut granted) = tokio::sync::mpsc::unbounded_channel();
        waiter(&lanes, other, got);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(granted.try_recv().is_err(), "a compare that reads waits for the other");
        // Its cut has waited for drive-a for 2 s.
        progress.cutting_since.store(ortam_capture::guard::boot_ms().saturating_sub(2000).max(1), SeqCst);
        let (id, _turn) = tokio::time::timeout(Duration::from_secs(3), granted.recv()).await.unwrap().unwrap();
        assert_eq!(id, 2);
    }

    #[tokio::test]
    async fn an_autosave_of_a_disk_on_a_drive_at_fault_is_answered_at_once_and_others_go_on() {
        let dir = tempfile::tempdir().unwrap();
        let lanes = lanes(dir.path());
        let mut stuck = want(1, 0, true, false);
        stuck.drives = ["drive-a".to_owned()].into();
        // Its cut has waited for drive-a for 11 s: at fault.
        stuck.progress.cutting_since.store(ortam_capture::guard::boot_ms().saturating_sub(11_000).max(1), SeqCst);
        let _first = now(&lanes, stuck).await;
        let mut same_drive = want(2, 0, true, false);
        same_drive.drives = ["drive-a".to_owned()].into();
        let refused = tokio::time::timeout(Duration::from_secs(1), lanes.turn(same_drive, std::future::pending())).await;
        assert!(matches!(refused, Ok(Err(true))), "answered at once, without a lane, as a fault");
        let mut other = want(3, 0, true, false);
        other.drives = ["drive-b".to_owned()].into();
        drop(now(&lanes, other).await);
    }

    /// The wait of a save for a lane, as `save_running` makes it (`wait_for_lane`): it goes on
    /// for many stall bounds while the saves on the lanes move, and stalls once they stop.
    #[tokio::test]
    async fn a_save_waiting_for_a_lane_goes_on_while_the_lanes_move_and_stalls_once_they_stop() {
        let dir = tempfile::tempdir().unwrap();
        let lanes = lanes(dir.path());
        let (a, b) = (want(1, 0, true, false), want(2, 0, true, false));
        // What the save on lane 0 moves: its clock's count, as `save_running` gives its want.
        let holder = a.moved.clone();
        let (_a, _b) = (now(&lanes, a).await, now(&lanes, b).await);
        let (stall, moving_for) = (Duration::from_millis(300), Duration::from_millis(1500));
        let clock = crate::save_clock::SaveClock::with(tokio::time::Instant::now(), stall, Duration::from_secs(60));
        let feeder = std::thread::spawn(move || {
            let until = std::time::Instant::now() + moving_for;
            while std::time::Instant::now() < until {
                std::thread::sleep(Duration::from_millis(50));
                holder.add(1 << 20);
            }
        });
        let ends = {
            let clock = clock.clone();
            async move {
                clock.expired().await;
            }
        };
        let began = std::time::Instant::now();
        let waited = tokio::time::timeout(Duration::from_secs(10), super::super::linux::wait_for_lane(&lanes, want(3, 0, true, false), &clock, ends)).await;
        let took = began.elapsed();
        feeder.join().unwrap();
        assert!(matches!(waited, Ok(Err(false))), "it waited for no lane, or its clock did not end it");
        assert!(took >= moving_for, "it stalled while the lanes moved: {took:?}");
        assert!(took < moving_for + stall + Duration::from_millis(700), "it did not stall once they stopped: {took:?}");
    }

    /// A save that waits for a lane goes on while what can give it one moves: the lanes' saves;
    /// not while a drive of its own disk is stuck, however the other lanes move; while it waits
    /// to compare, only the save that has the compare read, not one whose compare is stuck.
    #[tokio::test]
    async fn a_lane_waiter_goes_on_only_with_what_can_give_it_a_lane() {
        let dir = tempfile::tempdir().unwrap();
        let lanes = lanes(dir.path());
        // It compares too, on its stuck drive: the dispatch does not count it as the compare read.
        let mut stuck = want(1, 0, true, true);
        stuck.drives = ["drive-a".to_owned()].into();
        stuck.progress.cutting_since.store(ortam_capture::guard::boot_ms().saturating_sub(2_000).max(1), SeqCst);
        let stuck_compares = stuck.progress.clone();
        let comparing = want(2, 0, true, true);
        comparing.progress.comparing.store(true, SeqCst);
        let (on_a, compares) = (stuck.moved.clone(), comparing.moved.clone());
        let (_a, _b) = (now(&lanes, stuck).await, now(&lanes, comparing).await);
        assert!(stuck_compares.comparing.load(SeqCst), "the stuck save holds a compare read");
        let (drive_a, drive_b): (std::collections::BTreeSet<String>, std::collections::BTreeSet<String>) = (["drive-a".to_owned()].into(), ["drive-b".to_owned()].into());
        std::thread::sleep(Duration::from_millis(20));
        let lanes_went_on = crate::save_clock::now_ms();
        on_a.add(1);
        assert!(lanes.went_on_for(&drive_b, false) >= lanes_went_on, "the lanes move");
        assert_eq!(lanes.went_on_for(&drive_a, false), 0, "its own drive is stuck: nothing it waits for goes on");
        assert!(lanes.went_on_for(&drive_b, true) < lanes_went_on, "it waits for the compare read that counts, which did not move");
        std::thread::sleep(Duration::from_millis(20));
        compares.add(1);
        assert!(lanes.went_on_for(&drive_b, true) > lanes_went_on, "the compare read moved");
    }

    #[tokio::test]
    async fn a_snapshot_that_compares_cancels_only_the_autosave_that_has_the_compare_read() {
        let dir = tempfile::tempdir().unwrap();
        let lanes = lanes(dir.path());
        let (plain, comparing) = (want(1, 0, true, false), want(2, 0, true, true));
        let (plain_cancel, comparing_cancel) = (plain.cancel.clone(), comparing.cancel.clone());
        comparing.progress.comparing.store(true, SeqCst);
        let (_a, _b) = (now(&lanes, plain).await, now(&lanes, comparing).await);
        let (got, _granted) = tokio::sync::mpsc::unbounded_channel();
        waiter(&lanes, want(3, 0, false, true), got);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(comparing_cancel.is_set(), "the compare's lane is the one that helps");
        assert!(!plain_cancel.is_set(), "freeing the other lane would not let it compare");
    }

    #[tokio::test]
    async fn a_lane_stays_taken_while_an_uploaders_reader_holds_its_stage() {
        let dir = tempfile::tempdir().unwrap();
        let lanes = lanes(dir.path());
        let (first, _other) = (now(&lanes, want(1, 0, true, false)).await, now(&lanes, want(2, 0, true, false)).await);
        // The save's job ends as a save's job does: it gives the lane back once nobody else
        // holds its stage. The uploader's reader still does.
        let stage = Arc::new(());
        let reader = stage.clone();
        first.run(Box::new(move |_: &super::super::lanes::LaneCtx| {
            super::super::copy::once_unread(Some(stage));
        }));
        let (got, mut granted) = tokio::sync::mpsc::unbounded_channel();
        waiter(&lanes, want(3, 0, true, false), got);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(granted.try_recv().is_err(), "the lane went to another save while the reader held the stage");
        drop(reader);
        let (id, _turn) = tokio::time::timeout(Duration::from_secs(3), granted.recv()).await.unwrap().unwrap();
        assert_eq!(id, 3);
    }

    #[tokio::test]
    async fn a_snapshot_cancels_another_sandboxs_autosave_once_until_it_succeeded() {
        let dir = tempfile::tempdir().unwrap();
        let lanes = lanes(dir.path());
        let (x, y) = (want(1, 0, true, false), want(2, 0, true, false));
        let (x_cancel, y_cancel) = (x.cancel.clone(), y.cancel.clone());
        y.progress.upload_began.store(true, SeqCst);
        let (_x, _y) = (now(&lanes, x).await, now(&lanes, y).await);
        let (got, _granted) = tokio::sync::mpsc::unbounded_channel();
        let snapshot = |id| want(id, 0, false, false);
        waiter(&lanes, snapshot(3), got.clone());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(x_cancel.is_set(), "the autosave that is not uploading is cancelled");
        assert!(!y_cancel.is_set(), "one that uploads is not");
        x_cancel.clear();
        waiter(&lanes, snapshot(4), got.clone());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!x_cancel.is_set(), "the same autosave once until it succeeded");
        lanes.succeeded(Uuid::from_u128(1));
        waiter(&lanes, snapshot(5), got.clone());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(x_cancel.is_set());
        // A Sandbox's own autosave is not cancelled this way.
        x_cancel.clear();
        lanes.succeeded(Uuid::from_u128(1));
        waiter(&lanes, snapshot(1), got);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!x_cancel.is_set());
    }

    /// A Snapshot cancels no autosave while one that two Snapshots passed waits: the lane freed
    /// would be that autosave's.
    #[tokio::test]
    async fn a_snapshot_cancels_no_autosave_while_one_that_two_snapshots_passed_waits() {
        let dir = tempfile::tempdir().unwrap();
        let lanes = lanes(dir.path());
        let running = want(1, 0, true, false);
        let running_cancel = running.cancel.clone();
        let (_running, mut snapshot) = (now(&lanes, running).await, now(&lanes, want(10, 0, false, false)).await);
        let (got, mut granted) = tokio::sync::mpsc::unbounded_channel();
        waiter(&lanes, want(2, 0, true, false), got.clone());
        tokio::time::sleep(Duration::from_millis(20)).await;
        // Two Snapshots get the lane while the autosave of Sandbox 2 waits.
        for k in 11..=12 {
            waiter(&lanes, want(k, 0, false, false), got.clone());
            tokio::time::sleep(Duration::from_millis(20)).await;
            drop(snapshot);
            let (id, turn) = granted.recv().await.unwrap();
            assert_eq!(id, k);
            snapshot = turn;
        }
        // (Those Snapshots came before the autosave was passed, and one of them bumped Sandbox 1:
        // as if that bump was forgotten.)
        running_cancel.clear();
        lanes.succeeded(Uuid::from_u128(1));
        waiter(&lanes, want(13, 0, false, false), got);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!running_cancel.is_set(), "the autosave on the lane is not cancelled for a lane Sandbox 2 would take");
        drop(snapshot);
        assert_eq!(granted.recv().await.unwrap().0, 2);
    }

    #[tokio::test]
    async fn a_queued_save_is_cancelled_at_once_and_keeps_no_lane() {
        let dir = tempfile::tempdir().unwrap();
        let lanes = lanes(dir.path());
        let (a, b) = (now(&lanes, want(1, 0, true, false)).await, now(&lanes, want(2, 0, true, false)).await);
        let (cancel, cancelled) = tokio::sync::oneshot::channel::<()>();
        let queued = {
            let lanes = lanes.clone();
            let cancelled = async {
                let _ = cancelled.await;
            };
            tokio::spawn(async move { lanes.turn(want(3, 0, true, false), cancelled).await.is_err_and(|fault| !fault) })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(lanes.waiting().0, 1);
        cancel.send(()).unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(200), queued).await.unwrap().unwrap(), "cancelled at once");
        assert_eq!(lanes.waiting().0, 0);
        drop((a, b));
        let (_c, _d) = (now(&lanes, want(4, 0, true, false)).await, now(&lanes, want(5, 0, true, false)).await);
    }
}

/// What the copy of a cut's blocks costs: each run of blocks side by side once (across the words of
/// a slot's marks too), a slot not staged yet whole; and the claim of slots that costs one copy
/// thread the most.
#[test]
fn the_estimate_counts_runs_once_and_a_slot_not_staged_whole() {
    let mut bench = Bench::new();
    let view = bench.disk.device().view(&Arc::new(bench.disk.device().table().unwrap()));
    let stage = Stage::new(view, bench.lane.try_clone().unwrap(), bench.lane_table(), Arc::new(Digests::of_zeros(SLOTS)), Arc::default(), bench.pool.busy()).unwrap();
    stage.staged.set(0);
    stage.staged.set(1);
    // Slot 0: blocks 0-2 in one write, block 10; slot 1: block 5, blocks 63 and 64 in two writes (one run across two
    // words); slot 2, not staged: one block; slot 3: nothing.
    bench.guest.write(0, &[1; 3 * 4096]);
    bench.guest.write(10 * BLOCK, &[1; 4096]);
    bench.guest.write(SLOT + 5 * BLOCK, &[1; 4096]);
    bench.guest.write(SLOT + 63 * BLOCK, &[1; 4096]);
    bench.guest.write(SLOT + 64 * BLOCK, &[1; 4096]);
    bench.guest.write(2 * SLOT + 7 * BLOCK, &[1; 4096]);
    let ortam_capture::cut::Cut::Round { blocks, .. } = bench.disk.settle(None).0.cut(false).unwrap() else { panic!("a round") };
    let run = |blocks: u64| blocks * BLOCK + IO_COST;
    let small = run(3) + run(1) + run(1) + run(2);
    // All three slots are one claim of one copy thread: what it adds is its cost at a thread's
    // rate less at the drive's.
    let rate = Rate { small: 1e8, big: 1e9, small_drive: 4e8, big_drive: 2e9 };
    let claim_tail = small as f64 * (1.0 / 1e8 - 1.0 / 4e8) + (SLOT + IO_COST) as f64 * (1.0 / 1e9 - 1.0 / 2e9);
    assert_eq!(stage.estimate(&blocks, &rate), Estimate { small, big: SLOT + IO_COST, claim_tail });
}

/// A long run of a staged slot costs what a whole slot does and is counted with them: a slot
/// written whole, and a run one block longer than the longest short one, beside a short one and
/// one exactly the longest short one.
#[test]
fn the_estimate_counts_a_long_run_as_a_whole_slot() {
    let mut bench = Bench::new();
    let view = bench.disk.device().view(&Arc::new(bench.disk.device().table().unwrap()));
    let stage = Stage::new(view, bench.lane.try_clone().unwrap(), bench.lane_table(), Arc::new(Digests::of_zeros(SLOTS)), Arc::default(), bench.pool.busy()).unwrap();
    stage.staged.set(0);
    stage.staged.set(1);
    let long = LONG_RUN + BLOCK;
    bench.guest.write(0, &vec![1; SLOT as usize]);
    bench.guest.write(SLOT, &vec![1; long as usize]);
    bench.guest.write(SLOT + SLOT / 2, &[1; 4096]);
    bench.guest.write(SLOT + 3 * SLOT / 4, &vec![1; LONG_RUN as usize]);
    let ortam_capture::cut::Cut::Round { blocks, .. } = bench.disk.settle(None).0.cut(false).unwrap() else { panic!("a round") };
    let rate = Rate { small: 1e8, big: 1e9, small_drive: 1e8, big_drive: 1e9 };
    let (small, big) = (BLOCK + IO_COST + LONG_RUN + IO_COST, SLOT + IO_COST + long + IO_COST);
    assert_eq!(stage.estimate(&blocks, &rate), Estimate { small, big, claim_tail: 0.0 });
}

/// A last copy takes the I/Os in their turn at its drive when it begins (half the depth in whole
/// slots), its cost at the drive's rates, and what its last claim adds.
#[test]
fn a_copy_takes_its_cost_at_the_drive_and_what_its_last_claim_adds() {
    let rate = Rate { small: 1e8, big: 1e9, small_drive: 4e8, big_drive: 2e9 };
    let first = f64::from(DEPTH) / 2.0 * (SLOT + IO_COST) as f64 / 2e9;
    let runs = Estimate { small: 4_000_000, big: 0, claim_tail: 0.003 };
    assert!((rate.seconds(&runs) - (first + 0.01 + 0.003)).abs() < 1e-12);
    let slots = Estimate { small: 0, big: 40_000_000, claim_tail: 0.0 };
    assert!((rate.seconds(&slots) - (first + 0.02)).abs() < 1e-12);
    let both = Estimate { small: 4_000_000, big: 40_000_000, claim_tail: 0.005 };
    assert!((rate.seconds(&both) - (first + 0.01 + 0.02 + 0.005)).abs() < 1e-12);
    assert_eq!(rate.seconds(&Estimate::default()), 0.0);
}

/// The copy threads take every slot of every claim, a partial last claim too: a staged slot gets
/// exactly its marked runs (across the words of its marks), a forced one is staged whole, and
/// nothing else of the lane is written.
#[test]
fn a_copy_takes_each_marked_run_of_every_claim_and_nothing_else() {
    let bench = Bench::new();
    let view = bench.disk.device().view(&Arc::new(bench.disk.device().table().unwrap()));
    let stage = Stage::new(view, bench.lane.try_clone().unwrap(), bench.lane_table(), Arc::new(Digests::of_zeros(SLOTS)), Arc::default(), bench.pool.busy()).unwrap();
    let stage = Arc::new(stage);
    bench.pool.set(Some(stage.clone()));
    let disk: Vec<u8> = (0..BYTES).map(|i| (i % 251) as u8 + 1).collect();
    bench.guest.file.write_all_at(&disk, 0).unwrap();
    let per_slot = SLOT / BLOCK;
    // Runs across words 0/1, 1/2, the last block of a slot; slots in the first claim, the second, the partial last.
    let marked: Vec<(u64, u64)> = vec![(0, 62), (0, 63), (0, 64), (17, 127), (17, 128), (17, 129), (33, 255), (34, 0)];
    for slot in [0, 17, 33, 34] {
        stage.staged.set(slot);
    }
    for (slot, block) in &marked {
        stage.work.set(slot * per_slot + block);
    }
    stage.force.set(20);
    bench.pool.copy(&stage).unwrap();
    bench.pool.set(None);
    let lane = { let mut lane = vec![0; BYTES as usize]; bench.lane.read_exact_at(&mut lane, 0).unwrap(); lane };
    for at in (0..BYTES).step_by(BLOCK as usize) {
        let (slot, block) = (at / SLOT, at % SLOT / BLOCK);
        let want = slot == 20 || marked.contains(&(slot, block));
        let range = at as usize..(at + BLOCK) as usize;
        assert_eq!(lane[range.clone()] == disk[range.clone()], want, "slot {slot} block {block}");
        if !want {
            assert!(lane[range].iter().all(|b| *b == 0), "slot {slot} block {block} was written");
        }
    }
    assert!(stage.staged.get(20));
}

/// What a save learned of its copies stays with its lane for the next save on the same drives, a
/// save that was refused too; a disk on other drives, or the lane made again on other drives,
/// begins from the priors.
#[test]
fn the_lane_keeps_what_a_save_learned_for_saves_on_the_same_drives() {
    let mut bench = Bench::new();
    let drives = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<BTreeSet<_>>();
    bench.drives = (drives(&["nvme0n1", "nvme1n1"]), drives(&["nvme0n1"]));
    bench.env.fail_upload.store(true, SeqCst);
    for slot in 0..u64::from(SLOTS) {
        bench.guest.write(slot * SLOT, &[1; 4096]);
    }
    let (saved, _) = bench.save(false, false);
    assert!(matches!(saved, Err(Refusal::Failed(_))), "{:?}", saved.err());
    let learned = bench.pool.rate(&bench.drives);
    assert_ne!(learned.big, Rate::FIRST.big, "round 1 copied whole slots");
    assert_eq!(bench.pool.rate(&(drives(&["nvme2n1"]), drives(&["nvme0n1"]))), Rate::FIRST);
    assert_eq!(bench.pool.rate(&(drives(&["nvme0n1", "nvme1n1"]), drives(&["nvme1n1"]))), Rate::FIRST);
}

/// A thread that asks for a turn at `device` of `pace`, as `who` (`Some(flag)`: a last copy with
/// that flag; `None` with `upload`: an upload; else an ordinary copy). Once it has the turn it
/// says `name` on `order` and keeps the turn until it is told to let go. Returns once it waits, or
/// once it has the turn.
fn waiter(pace: &Arc<Pace>, device: (u32, u32), name: &'static str, held: Option<HeldFlag>, upload: bool, order: &std::sync::mpsc::Sender<&'static str>) -> std::sync::mpsc::Sender<()> {
    let (pace2, order, (go, let_go), (asked, given)) = (pace.clone(), order.clone(), std::sync::mpsc::channel(), std::sync::mpsc::channel());
    let waiting = pace.waiting(device);
    std::thread::spawn(move || {
        let cancel = Cancel::default();
        let who = match (&held, upload) {
            (Some(held), _) => Who::Last(held),
            (None, true) => Who::Upload,
            (None, false) => Who::Copy,
        };
        let _turn = pace2.turn(device, SLOT, who, &cancel).unwrap();
        let _ = asked.send(());
        order.send(name).unwrap();
        let _ = let_go.recv();
    });
    while pace.waiting(device) == waiting && given.try_recv().is_err() {
        std::thread::sleep(Duration::from_millis(1));
    }
    go
}

/// At one drive the next turn goes to a held disk's last copy, and while that save's disk is held
/// no other kind gets one there; then to one upload while no other upload's read is under way,
/// then in the order they were asked for (another upload too); another drive's turns are its own.
#[test]
fn turns_go_to_a_held_last_copy_then_one_upload_then_in_order_per_volume() {
    let pace = Arc::new(Pace::with_depth(2));
    let (cancel, a, b) = (Cancel::default(), (250, 1), (250, 2));
    let held = HeldFlag::new(false);
    let _registered = pace.register(&[a], held.clone());
    let (one, two) = (pace.turn(a, SLOT, Who::Copy, &cancel).unwrap(), pace.turn(a, SLOT, Who::Copy, &cancel).unwrap());
    held.set(true);
    // Another volume is not held up by `a`.
    drop(pace.turn(b, SLOT, Who::Copy, &cancel).unwrap());
    let (order, said) = std::sync::mpsc::channel();
    let first = waiter(&pace, a, "first", None, false, &order);
    let up1 = waiter(&pace, a, "up1", None, true, &order);
    let _up2 = waiter(&pace, a, "up2", None, true, &order);
    let _second = waiter(&pace, a, "second", None, false, &order);
    let last = waiter(&pace, a, "last", Some(held.clone()), false, &order);
    let next = || said.recv_timeout(Duration::from_secs(5)).unwrap();
    drop(one);
    assert_eq!(next(), "last");
    // Room for one more MiB once `two` goes, but the save's disk is held.
    drop(two);
    assert!(said.recv_timeout(Duration::from_millis(100)).is_err(), "an I/O beside a held last copy");
    last.send(()).unwrap();
    assert!(said.recv_timeout(Duration::from_millis(100)).is_err(), "an I/O while a save's disk is held");
    held.set(false);
    pace.wake();
    // `up1` goes ahead, and `first` fits beside it.
    let mut both = [next(), next()];
    both.sort();
    assert_eq!(both, ["first", "up1"]);
    // `up1` ends: the turn before was `first`'s, so `up2` goes ahead of `second`.
    up1.send(()).unwrap();
    assert_eq!(next(), "up2");
    first.send(()).unwrap();
    assert_eq!(next(), "second");
}

/// A last copy whose hold ended while it waited goes in the order it asked, as an ordinary copy.
#[test]
fn a_last_copy_whose_hold_ended_waits_in_order() {
    let pace = Arc::new(Pace::with_depth(1));
    let (cancel, a) = (Cancel::default(), (250, 1));
    let turn = pace.turn(a, SLOT, Who::Copy, &cancel).unwrap();
    let (order, said) = std::sync::mpsc::channel();
    let held = HeldFlag::new(true);
    let first = waiter(&pace, a, "first", None, false, &order);
    let _late = waiter(&pace, a, "late", Some(held.clone()), false, &order);
    held.set(false);
    drop(turn);
    let next = || said.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(next(), "first");
    first.send(()).unwrap();
    assert_eq!(next(), "late");
}

/// Uploads that always want the drive never keep an ordinary copy from it, also with a small I/O
/// in its turn there all along: no more than one upload goes ahead of it.
#[test]
fn uploads_never_starve_an_ordinary_copy() {
    let pace = Arc::new(Pace::with_depth(2));
    let stop = Arc::new(AtomicBool::new(false));
    let small = pace.turn((250, 1), 4096, Who::Copy, &Cancel::default()).unwrap();
    let uploads: Vec<_> = (0..3)
        .map(|_| {
            let (pace, stop) = (pace.clone(), stop.clone());
            std::thread::spawn(move || {
                let cancel = Cancel::default();
                while !stop.load(SeqCst) {
                    let _turn = pace.turn((250, 1), SLOT, Who::Upload, &cancel).unwrap();
                    std::thread::sleep(Duration::from_millis(2));
                }
            })
        })
        .collect();
    let (done, copied) = std::sync::mpsc::channel();
    let copy = {
        let pace = pace.clone();
        std::thread::spawn(move || {
            let cancel = Cancel::default();
            for _ in 0..50 {
                let _turn = pace.turn((250, 1), SLOT, Who::Copy, &cancel).unwrap();
                std::thread::sleep(Duration::from_millis(1));
            }
            done.send(()).unwrap();
        })
    };
    let finished = copied.recv_timeout(Duration::from_secs(10));
    stop.store(true, SeqCst);
    uploads.into_iter().for_each(|u| u.join().unwrap());
    copy.join().unwrap();
    drop(small);
    assert!(finished.is_ok(), "the ordinary copy did not get 50 turns in 10 s");
}

/// No more than the depth's MiB at one volume at once, and as much as that when asked for; small
/// I/Os fit beside each other; one I/O larger than the depth is let in alone.
#[test]
fn turns_at_a_volume_are_at_most_its_depth() {
    let pace = Arc::new(Pace::with_depth(2));
    let (inside, most) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let (pace, inside, most) = (pace.clone(), inside.clone(), most.clone());
            std::thread::spawn(move || {
                let cancel = Cancel::default();
                for _ in 0..20 {
                    let _turn = pace.turn((250, 1), SLOT, Who::Copy, &cancel).unwrap();
                    most.fetch_max(inside.fetch_add(1, SeqCst) + 1, SeqCst);
                    std::thread::sleep(Duration::from_millis(1));
                    inside.fetch_sub(1, SeqCst);
                }
            })
        })
        .collect();
    threads.into_iter().for_each(|t| t.join().unwrap());
    assert!(most.load(SeqCst) <= 2, "{} MiB at once", most.load(SeqCst));
    let cancel = Cancel::default();
    // As much as the depth when asked for: two MiB at once, without waiting.
    drop((pace.turn((250, 1), SLOT, Who::Copy, &cancel).unwrap(), pace.turn((250, 1), SLOT, Who::Copy, &cancel).unwrap()));
    // Small I/Os: all of 2 MiB of them at once.
    let small: Vec<_> = (0..512).map(|_| pace.turn((250, 1), 4096, Who::Copy, &cancel).unwrap()).collect();
    let (order, said) = std::sync::mpsc::channel();
    let _more = waiter(&pace, (250, 1), "more", None, false, &order);
    assert!(said.recv_timeout(Duration::from_millis(100)).is_err(), "a 2 MiB depth took a 1 MiB I/O beside 2 MiB of small ones");
    drop(small);
    assert_eq!(said.recv_timeout(Duration::from_secs(5)).unwrap(), "more");
    // 1 MiB and 4 KiB under way: another MiB waits, and a 4 KiB I/O that would fit waits behind it.
    let pace = Arc::new(Pace::with_depth(2));
    let (big, small) = (pace.turn((250, 1), SLOT, Who::Copy, &cancel).unwrap(), pace.turn((250, 1), 4096, Who::Copy, &cancel).unwrap());
    let waits = waiter(&pace, (250, 1), "waits", None, false, &order);
    let behind = {
        let (pace, order) = (pace.clone(), order.clone());
        std::thread::spawn(move || {
            let _turn = pace.turn((250, 1), 4096, Who::Copy, &Cancel::default()).unwrap();
            order.send("behind").unwrap();
        })
    };
    while pace.waiting((250, 1)) < 2 {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(said.recv_timeout(Duration::from_millis(100)).is_err(), "1 MiB + 4 KiB + 1 MiB at a 2 MiB depth, or 4 KiB ahead of it");
    drop(small);
    assert_eq!(said.recv_timeout(Duration::from_secs(5)).unwrap(), "waits");
    waits.send(()).unwrap();
    assert_eq!(said.recv_timeout(Duration::from_secs(5)).unwrap(), "behind");
    behind.join().unwrap();
    drop(big);
    // An I/O larger than the depth is let in when nothing is under way, and alone.
    let pace = Arc::new(Pace::with_depth(2));
    let huge = pace.turn((250, 1), 3 * SLOT, Who::Copy, &cancel).unwrap();
    let _after = waiter(&pace, (250, 1), "after", None, false, &order);
    assert!(said.recv_timeout(Duration::from_millis(100)).is_err(), "an I/O beside one larger than the depth");
    drop(huge);
    assert_eq!(said.recv_timeout(Duration::from_secs(5)).unwrap(), "after");
}

/// A cancelled save takes no turn, also one that is free.
#[test]
fn a_cancelled_save_takes_no_free_turn() {
    let (pace, cancel) = (Pace::with_depth(1), Cancel::default());
    cancel.set();
    assert_eq!(pace.turn((250, 1), SLOT, Who::Copy, &cancel).map(drop).map_err(|e| e.kind()), Err(std::io::ErrorKind::Interrupted));
    // The volume's turn is still there for others.
    assert!(pace.turn((250, 1), SLOT, Who::Copy, &Cancel::default()).is_ok());
}

/// A save that is cancelled while it waits for a turn stops waiting, and the turn goes to the
/// next in line: behind an ordinary copy, an upload or a held last copy that went ahead of it.
#[test]
fn a_cancelled_wait_for_a_turn_ends_and_passes_it_on() {
    for kind in 0..3 {
        let pace = Arc::new(Pace::with_depth(1));
        let (one, other, a) = (Arc::new(Cancel::default()), Cancel::default(), (250, 1));
        let held = pace.turn(a, SLOT, Who::Copy, &other).unwrap();
        let waits = {
            let (pace, one, flag) = (pace.clone(), one.clone(), HeldFlag::new(true));
            std::thread::spawn(move || {
                let who = [Who::Copy, Who::Upload, Who::Last(&flag)][kind];
                pace.turn(a, SLOT, who, &one).map(drop).map_err(|e| e.kind())
            })
        };
        while pace.waiting(a) == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        let (order, said) = std::sync::mpsc::channel();
        let _next = waiter(&pace, a, "next", None, false, &order);
        one.set();
        assert_eq!(waits.join().unwrap(), Err(std::io::ErrorKind::Interrupted));
        drop(held);
        assert_eq!(said.recv_timeout(Duration::from_secs(5)).unwrap(), "next");
    }
}

/// A waiter whose hold ends while another waits behind it lets that one know at once: a turn
/// that is free is never left for the next look (here 10 s).
#[test]
fn a_last_copy_whose_hold_ended_lets_the_next_one_go_at_once() {
    for _ in 0..20 {
        let pace = Arc::new(Pace::with_depth_and_look(1, Duration::from_secs(10)));
        let a = (250, 1);
        let turn = pace.turn(a, SLOT, Who::Copy, &Cancel::default()).unwrap();
        let (order, said) = std::sync::mpsc::channel();
        let (ended, holds) = (HeldFlag::new(true), HeldFlag::new(true));
        let first = waiter(&pace, a, "ended", Some(ended.clone()), false, &order);
        let second = waiter(&pace, a, "holds", Some(holds), false, &order);
        ended.set(false);
        drop(turn);
        assert_eq!(said.recv_timeout(Duration::from_secs(5)).unwrap(), "holds");
        second.send(()).unwrap();
        assert_eq!(said.recv_timeout(Duration::from_secs(5)).unwrap(), "ended");
        first.send(()).unwrap();
    }
}

/// While a save's disk is held, its drives (both of a disk and a lane on two, a partition's
/// drive) take only held last copies, though there is room and no copy thread has asked yet;
/// another save's drive does not; [`Pace::wake`] after the hold lets the others in at once (the
/// look here is 10 s), as dropping the registration does.
#[test]
fn a_held_save_has_its_drives_to_itself() {
    let pace = Arc::new(Pace::with_depth_and_look(2, Duration::from_secs(10)));
    let (a, b, c) = ((250, 1), (250, 2), (250, 3));
    let held = HeldFlag::new(true);
    let registered = pace.register(&[a, b, a], held.clone());
    let (order, said) = std::sync::mpsc::channel();
    let at_a = waiter(&pace, a, "a", None, false, &order);
    let at_b = waiter(&pace, b, "b", None, true, &order);
    let at_c = waiter(&pace, c, "c", None, false, &order);
    assert_eq!(said.recv_timeout(Duration::from_secs(5)).unwrap(), "c");
    assert!(said.recv_timeout(Duration::from_millis(100)).is_err(), "an I/O at a held save's drive");
    // The save's own last copy goes.
    let (_, with) = pace.io_in_turn(a, Who::Last(&held), &Cancel::default(), SLOT, || Ok(())).unwrap();
    assert_eq!(with, 1);
    held.set(false);
    pace.wake();
    let mut names = [said.recv_timeout(Duration::from_secs(5)).unwrap(), said.recv_timeout(Duration::from_secs(5)).unwrap()];
    names.sort();
    assert_eq!(names, ["a", "b"]);
    [at_a, at_b, at_c].iter().for_each(|w| w.send(()).unwrap());
    // Held again, then registered no more: the drive is open.
    held.set(true);
    drop(registered);
    let other = waiter(&pace, a, "again", None, false, &order);
    assert_eq!(said.recv_timeout(Duration::from_secs(5)).unwrap(), "again");
    other.send(()).unwrap();
}

/// A last copy holds its save's drives only if it has work: its flag is set as its threads are
/// started, never for a copy with nothing to do (not even for a moment, as it would close the
/// drives to others until they looked again); an ordinary copy never sets it.
#[test]
fn only_a_last_copy_with_work_holds_its_drives() {
    let bench = Bench::new();
    let view = bench.disk.device().view(&Arc::new(bench.disk.device().table().unwrap()));
    let stage = Arc::new(Stage::new(view, bench.lane.try_clone().unwrap(), bench.lane_table(), Arc::new(Digests::of_zeros(SLOTS)), Arc::default(), bench.pool.busy()).unwrap());
    bench.pool.set(Some(stage.clone()));
    assert!(!bench.pool.start(&stage, false));
    assert!(!stage.held_flag().held());
    stage.force.set(3);
    assert!(bench.pool.start(&stage, true));
    bench.pool.wait();
    assert!(!stage.held_flag().held(), "an ordinary copy held its drives");
    stage.force.set(4);
    assert!(bench.pool.start(&stage, false));
    assert!(stage.held_flag().held());
    bench.pool.wait();
    stage.hold_ended();
    bench.pool.set(None);
}

/// A copy with nothing to do starts no thread and has not ended: what an earlier copy's threads
/// left is not its end.
#[test]
fn a_copy_with_nothing_to_do_has_no_end() {
    let bench = Bench::new();
    let view = bench.disk.device().view(&Arc::new(bench.disk.device().table().unwrap()));
    let stage = Arc::new(Stage::new(view, bench.lane.try_clone().unwrap(), bench.lane_table(), Arc::new(Digests::of_zeros(SLOTS)), Arc::default(), bench.pool.busy()).unwrap());
    bench.pool.set(Some(stage.clone()));
    stage.force.set(3);
    bench.pool.copy(&stage).unwrap();
    assert!(stage.ended().is_some());
    bench.pool.copy(&stage).unwrap();
    assert!(stage.ended().is_none());
    bench.pool.set(None);
}

/// A partition's turns are its drive's: what sysfs says it is a partition of.
#[test]
fn a_partition_takes_turns_at_its_drive() {
    let sysfs = tempfile::tempdir().unwrap();
    let root = sysfs.path();
    let (drive, part) = (root.join("devices/nvme0n1"), root.join("devices/nvme0n1/nvme0n1p3"));
    std::fs::create_dir_all(&part).unwrap();
    std::fs::create_dir_all(root.join("dev/block")).unwrap();
    std::fs::write(drive.join("dev"), "259:0\n").unwrap();
    std::fs::write(part.join("dev"), "259:3\n").unwrap();
    std::fs::write(part.join("partition"), "3\n").unwrap();
    std::os::unix::fs::symlink(&part, root.join("dev/block/259:3")).unwrap();
    std::os::unix::fs::symlink(&drive, root.join("dev/block/259:0")).unwrap();
    assert_eq!(super::copy::drive_of(root, (259, 3)), (259, 0));
    assert_eq!(super::copy::drive_of(root, (259, 0)), (259, 0));
    assert_eq!(super::copy::drive_of(root, (8, 1)), (8, 1));
}

#[test]
fn the_rate_is_what_each_kind_of_copy_did_in_its_threads_time() {
    let mut rate = Rate::FIRST;
    // 32 runs of 4 KiB in 16 ms of the threads' time at the drives, 4 ms of the drive's; no whole slot.
    let runs = Done { small: 32 * (BLOCK + IO_COST), small_ns: 16_000_000, small_drive_ns: 4_000_000, ..Done::default() };
    rate.learn(Done::default(), runs);
    let small = 32.0 * (BLOCK + IO_COST) as f64;
    assert_eq!(rate, Rate { small: small / 0.016, small_drive: small / 0.004, ..Rate::FIRST });
    // Both kinds in one copy: each is learned from its own time.
    let both = Done { small: runs.small + 1_000_000, small_ns: runs.small_ns + 1_000_000, small_drive_ns: runs.small_drive_ns + 500_000, big: SLOT + IO_COST, big_ns: 2_000_000, big_drive_ns: 1_000_000 };
    rate.learn(runs, both);
    let learned = Rate { small: 1e9, big: (SLOT + IO_COST) as f64 / 0.002, small_drive: 2e9, big_drive: (SLOT + IO_COST) as f64 / 0.001 };
    assert_eq!(rate, learned);
    // A copy that did nothing teaches nothing.
    rate.learn(both, both);
    assert_eq!(rate, learned);
}

/// On a drive where an I/O costs about as much as moving 64 KiB, a writer that leaves 100 blocks
/// between two cuts: their last copy (about 28 ms on one thread) is never admitted to an early
/// round's 15 ms, and a late round's holds stay within 100 ms.
#[test]
fn a_last_copy_is_admitted_only_if_its_ios_fit_the_rounds_budget() {
    for (seed, per_cut) in [(5, 100)] {
        let mut bench = Bench::new();
        // 262 us an I/O and 4 ns a byte: 278 us for 4 KiB, 4.46 ms for a slot.
        bench.pace.drive.0.store(278_000, SeqCst);
        bench.pace.drive.1.store(4_460_000, SeqCst);
        // Every slot staged by the first save's first round: the writer's blocks are runs from then on.
        for slot in 0..u64::from(SLOTS) {
            bench.guest.write(slot * SLOT, &[1; 4096]);
        }
        let (stop, writer) = bench.writer(seed, Writes::Each(per_cut));
        let mut uploaded = 0;
        for _ in 0..3 {
            let (saved, report) = bench.save(false, true);
            if matches!(saved, Ok(Saved::Uploaded(_))) {
                uploaded += 1;
                assert!(report.rounds > 8, "{per_cut} a cut: an early round's last copy: {report:?}");
                assert!(report.pause <= rounds::LATE_BUDGET + Duration::from_millis(10), "{per_cut} a cut: {report:?}");
            }
            assert_eq!(report.overruns, 0, "{per_cut} a cut: {report:?}");
        }
        stop.store(true, SeqCst);
        writer.join().unwrap();
        assert!(uploaded >= 2, "{per_cut} a cut: {uploaded} of 3 saves uploaded");
        // Every last copy is told, each admitted within its budget and none past its hold.
        let copies = bench.env.last_copies.lock().unwrap().clone();
        assert!(!copies.is_empty(), "{copies:?}");
        assert!(copies.iter().all(|c| c.estimate <= c.budget && !c.capped), "{copies:?}");
    }
}

/// A last copy that overran runs on after the resume. Blocks of its set that the guest writes right
/// then (with the drive's pace, two or three of them already staged by it) are marked for the next
/// cut and copied again by a later round: the upload is the disk at its last cut, though the overran set is not copied
/// again as a whole.
#[test]
fn a_block_written_after_an_overran_copy_staged_it_is_saved_as_the_disk_holds_it_at_the_cut() {
    let mut bench = Bench::new();
    bench.hold = Duration::from_millis(110);
    // 20 ms for each read or write of a run: the 5 runs of the first last copy, one claim, take one
    // thread 200 ms, and two or three of them are staged when the hold ends.
    bench.pace.drive.0.store(20_000_000, SeqCst);
    bench.pace.drive.1.store(250_000, SeqCst);
    for slot in 0..u64::from(SLOTS) {
        bench.guest.write(slot * SLOT, &[1; 4096]);
    }
    let blocks: Vec<u64> = (0..5).map(|slot| slot * SLOT + 7 * BLOCK).collect();
    let (guest, before) = (bench.guest.clone(), bench.guest.state.lock().unwrap().suspends);
    let writer = std::thread::spawn(move || writes_around_an_overrun(&guest, before, &blocks));
    let (saved, report) = bench.save(false, false);
    let (held, written) = writer.join().unwrap().unwrap_or_else(|why| panic!("{why}: {report:?}"));
    // The cut after the first writes was the overrun (its hold 110 ms; the others take a few), and
    // the second writes came before the saved cut.
    assert!(held >= Duration::from_millis(50), "{held:?}: {report:?}");
    assert!(written < report.cut, "written after suspend {written}: {report:?}");
    assert_eq!(report.overruns, 1, "{report:?}");
    // The overrun is told: the cutter stopped waiting for it, and it took longer than its budget.
    let copies = bench.env.last_copies.lock().unwrap().clone();
    let capped: Vec<_> = copies.iter().filter(|c| c.capped).collect();
    assert_eq!(capped.len(), 1, "{copies:?}");
    assert!(capped[0].took > capped[0].budget && capped[0].estimate <= capped[0].budget, "{copies:?}");
    assert!(matches!(saved, Ok(Saved::Uploaded(_))), "{:?} {report:?}", saved.err());
}

/// Writes `blocks` once after the save's first cut (the first suspend after `before`), so that they
/// are the next cut's set, and again as soon as that next cut has let the disk go; how long that cut
/// was seen holding it, and the last suspend before the second writes were done.
fn writes_around_an_overrun(guest: &Guest, before: u64, blocks: &[u64]) -> Result<(Duration, u64), &'static str> {
    let until = Instant::now() + Duration::from_secs(10);
    let state = |f: &dyn Fn(&GuestState) -> bool| {
        let mut state = guest.state.lock().unwrap();
        while !f(&state) && Instant::now() < until {
            state = guest.wake.wait_timeout(state, Duration::from_millis(1)).unwrap().0;
        }
        f(&state)
    };
    if !state(&|s| s.suspends > before && !s.suspended) {
        return Err("no first cut");
    }
    blocks.iter().for_each(|&at| guest.write(at, &[2; 4096]));
    let written = guest.state.lock().unwrap().suspends;
    if !state(&|s| s.suspends > written) {
        return Err("no cut after the first writes");
    }
    let held = Instant::now();
    if !state(&|s| !s.suspended) {
        return Err("the cut after the first writes did not let the disk go");
    }
    let held = held.elapsed();
    blocks.iter().for_each(|&at| guest.write(at, &[3; 4096]));
    Ok((held, guest.state.lock().unwrap().suspends))
}

/// A drive whose small I/Os are 45 times slower than the save first takes them to be (30 ms
/// each): the first last copy of 5 blocks (taken to need 7 ms) overruns, by a wide margin even
/// if two of its writes hit one block (3 runs on a thread: 180 ms against the 110 ms hold), and
/// the save neither tries another last copy right after it nor one that what it measured says
/// will not fit (the next set, 10 blocks, would still fit the prior's 15 ms).
#[test]
fn a_last_copy_that_overran_teaches_the_rate() {
    let mut bench = Bench::new();
    bench.hold = Duration::from_millis(110);
    bench.pace.drive.0.store(30_000_000, SeqCst);
    bench.pace.drive.1.store(250_000, SeqCst);
    for slot in 0..u64::from(SLOTS) {
        bench.guest.write(slot * SLOT, &[1; 4096]);
    }
    // Each cut waits for the writer's 5 writes: the first last copy has its blocks however the
    // host schedules the writer.
    let (stop, writer) = bench.writer(6, Writes::Each(5));
    for n in 0..3 {
        let (saved, report) = bench.save(false, true);
        assert!(matches!(saved, Ok(_) | Err(Refusal::NotConverged)), "{report:?}");
        // The first save's first last copy overruns, and nothing after it does: the next saves on the lane begin with
        // what it measured.
        assert_eq!(report.overruns, u32::from(n == 0), "{report:?}");
    }
    stop.store(true, SeqCst);
    writer.join().unwrap();
}
