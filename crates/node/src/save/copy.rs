//! Copies from a running disk into its lane: a lane's copy threads, and what one save staged
//! there (ADR 0025, point 7). What the cutter writes while it holds a disk is on pinned pages,
//! and it wakes the copy threads and waits for them with futexes on such pages.

use crate::save_clock::Moved;
use ortam_capture::cut::{Blocks, LastCopy};
use ortam_capture::guard::boot_ms;
use ortam_capture::pinned::{Countdown, Pinned, pin_thread};
use ortam_capture::table::Segments;
use ortam_capture::view::View;
use ortam_storage::{Digests, SlotBuf, SlotDigest, SlotSource};
use std::collections::BTreeSet;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub const BLOCK: u64 = ortam_capture::table::BLOCK;
pub const SLOT: u64 = 1 << 20;
pub const SLOT_BLOCKS: u64 = SLOT / BLOCK;
/// The words of marks of one slot.
const SLOT_WORDS: usize = (SLOT_BLOCKS / 64) as usize;
/// A copy of `n` bytes in one read and one write takes about as long as `n + IO_COST` bytes
/// would at the drive's rate: one I/O costs about as much as moving 64 KiB (exp45: on one drive
/// under load, 4 KiB copies at 13,000-23,000 a second, whole slots at 400-1,000).
pub const IO_COST: u64 = 64 << 10;

/// The marked blocks of one slot: block `b` is bit `b % 64` of word `b / 64`.
pub type SlotMarks = [u64; SLOT_WORDS];
/// Slots a copy thread takes at once: one look at a shared counter per 16 MiB of a disk. A
/// thread copies its slots one after another.
const CLAIM: u64 = 16;
/// What one copy thread does a second of runs of staged slots until this save measured it: about
/// 700 runs of 4 KiB a second (exp45: 13,000-23,000 for four threads on a drive under load).
const SMALL_PRIOR: f64 = 5e7;
/// The same for whole slots: a round that brings the first changes is never the last, so they
/// are measured before a last copy has any.
const BIG_PRIOR: f64 = 2.5e8;
/// What a copy thread is taken to spend at least, so that a measurement stays finite.
const SHORTEST: f64 = 1e-6;

/// What a copy costs, by kind: short runs of staged slots; whole slots and long runs. And the
/// most that one claim of [`CLAIM`] slots adds when one thread copies it alone at the end
/// (see [`Rate::seconds`]).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Estimate {
    pub small: u64,
    pub big: u64,
    pub claim_tail: f64,
}

/// What this lane's copies did a second, in cost, by kind (short runs; whole slots and long
/// runs), from the latest copy of the kind (any copy, a last one too): `small` and `big` in one
/// copy thread's own time at the drive (its waits for turns left out); `small_drive` and
/// `big_drive` in the drive's time, each I/O's time divided by how many I/Os were in their turn
/// at its drive when it got its own (no more than the lane has threads).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rate {
    pub small: f64,
    pub big: f64,
    pub small_drive: f64,
    pub big_drive: f64,
}

/// The drives a save's copies read and write: the disk's, and the lane's.
pub type Drives = (BTreeSet<String>, BTreeSet<String>);

/// What copies did, by kind: cost, the nanoseconds of the copy threads' own I/O on it, and those
/// divided as for [`Rate`]'s drive rates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Done {
    pub small: u64,
    pub small_ns: u64,
    pub small_drive_ns: u64,
    pub big: u64,
    pub big_ns: u64,
    pub big_drive_ns: u64,
}

impl Rate {
    pub const FIRST: Rate = Rate { small: SMALL_PRIOR, big: BIG_PRIOR, small_drive: SMALL_PRIOR, big_drive: BIG_PRIOR };

    /// About how long a last copy takes at one drive: the I/Os in their turn there when it begins
    /// ([`DEPTH`] MiB, as long as half as many whole slots take), then its cost at the drive
    /// rates, then what its last claim adds (`claim_tail`). An estimate, not a bound: ADR 0025
    /// lists how it errs; the hold's cap is what bounds a copy.
    pub fn seconds(&self, e: &Estimate) -> f64 {
        if e.small == 0 && e.big == 0 {
            return 0.0;
        }
        let first = f64::from(DEPTH) / 2.0 * (SLOT + IO_COST) as f64 / self.big_drive;
        first + e.small as f64 / self.small_drive + e.big as f64 / self.big_drive + e.claim_tail
    }

    /// What the copies did since `before`: a kind they did is what they now do.
    pub fn learn(&mut self, before: Done, now: Done) {
        let rate = |cost: u64, ns: u64| cost as f64 / (ns as f64 / 1e9).max(SHORTEST);
        if now.small > before.small {
            let cost = now.small - before.small;
            self.small = rate(cost, now.small_ns - before.small_ns);
            self.small_drive = rate(cost, now.small_drive_ns - before.small_drive_ns);
        }
        if now.big > before.big {
            let cost = now.big - before.big;
            self.big = rate(cost, now.big_ns - before.big_ns);
            self.big_drive = rate(cost, now.big_drive_ns - before.big_drive_ns);
        }
    }
}

/// The first block at or after `from` that is marked (`set`) or not, or `SLOT_BLOCKS`.
fn next_block(marks: &SlotMarks, from: u64, set: bool) -> u64 {
    let mut block = from;
    while block < SLOT_BLOCKS {
        let word = (block / 64) as usize;
        let bits = if set { marks[word] } else { !marks[word] } >> (block % 64);
        if bits != 0 {
            return block + u64::from(bits.trailing_zeros());
        }
        block = (word as u64 + 1) * 64;
    }
    SLOT_BLOCKS
}

/// The runs of marked blocks side by side, as (first block, blocks), in order: each is copied
/// with one read and one write.
pub fn runs(marks: &SlotMarks) -> impl Iterator<Item = (u64, u64)> + '_ {
    let mut at = 0;
    std::iter::from_fn(move || {
        let first = next_block(marks, at, true);
        if first == SLOT_BLOCKS {
            return None;
        }
        at = next_block(marks, first, false);
        Some((first, at - first))
    })
}
/// How many MiB of the saves' reads and writes are at one drive at once: a guest's write there
/// waits behind no more than this (and one I/O, whatever its size, is always let). Measured
/// (exp50, PM983): at 2 guests' 4 KiB writes kept a p99 of 0.8-1.3 ms, at 3 2.4-2.9 ms; a copy
/// alone moved 737-741 MiB/s at 2, 838 at 3, the drive's most.
pub(super) const DEPTH: u32 = 2;
/// A run of a staged slot longer than this costs more for its bytes than for being an I/O, and
/// is counted with whole slots, whose rate is that of moving bytes.
pub(super) const LONG_RUN: u64 = IO_COST;
/// How often a save that waits for its turn looks whether it was cancelled.
const TURN_LOOK: Duration = Duration::from_millis(50);
/// The cutter's words of a stage.
const ORDINARY: usize = 0;
const NEXT: usize = 1;
const HELD: usize = 2;
const ENDED: usize = 3;

/// Bits on pinned pages that several threads set and read without a lock.
pub struct Bits {
    words: *const AtomicU64,
    len: usize,
    _memory: Pinned,
}
// SAFETY: the words are reached only as atomics.
unsafe impl Send for Bits {}
// SAFETY: as above.
unsafe impl Sync for Bits {}

impl Bits {
    pub fn new(bits: u64) -> io::Result<Self> {
        let mut memory = Pinned::new(bits.div_ceil(64) as usize)?;
        let len = memory.len();
        // `AtomicU64` has the layout of `u64`. The memory is reached only through this pointer,
        // taken from its one mutable borrow, from now on.
        let words = memory.as_mut_ptr().cast::<AtomicU64>().cast_const();
        Ok(Self { words, len, _memory: memory })
    }
    pub fn words(&self) -> &[AtomicU64] {
        // SAFETY: `len` words of the mapping `_memory` owns.
        unsafe { std::slice::from_raw_parts(self.words, self.len) }
    }
    pub fn set(&self, bit: u64) {
        self.words()[(bit / 64) as usize].fetch_or(1 << (bit % 64), SeqCst);
    }
    /// Sets every bit set in `words`, word by word. Allocates nothing.
    pub fn or(&self, words: &[u64]) {
        for (to, from) in self.words().iter().zip(words) {
            if *from != 0 {
                to.fetch_or(*from, SeqCst);
            }
        }
    }
    pub fn unset(&self, bit: u64) {
        self.words()[(bit / 64) as usize].fetch_and(!(1 << (bit % 64)), SeqCst);
    }
    pub fn get(&self, bit: u64) -> bool {
        self.words().get((bit / 64) as usize).is_some_and(|w| w.load(SeqCst) >> (bit % 64) & 1 == 1)
    }
    pub fn any(&self) -> bool {
        self.words().iter().any(|w| w.load(SeqCst) != 0)
    }
    /// In ascending order. Allocates nothing.
    pub fn ones(&self) -> impl Iterator<Item = u64> + '_ {
        self.words().iter().enumerate().flat_map(|(i, word)| {
            let mut left = word.load(SeqCst);
            std::iter::from_fn(move || {
                let bit = (left != 0).then(|| left.trailing_zeros())?;
                left &= left - 1;
                Some(i as u64 * 64 + u64::from(bit))
            })
        })
    }
}

/// A word on a pinned page that copy threads sleep on until the cutter rings it.
struct Bell {
    word: *const AtomicU32,
    _memory: Pinned,
}
// SAFETY: the word is reached only as an atomic.
unsafe impl Send for Bell {}
// SAFETY: as above.
unsafe impl Sync for Bell {}

impl Bell {
    fn new() -> io::Result<Self> {
        let mut memory = Pinned::new(1)?;
        // As in `Bits`: the first half of the pinned word, reached only through this pointer.
        let word = memory.as_mut_ptr().cast::<AtomicU32>().cast_const();
        Ok(Self { word, _memory: memory })
    }
    fn word(&self) -> &AtomicU32 {
        // SAFETY: a word of the mapping `_memory` owns.
        unsafe { &*self.word }
    }
    fn ring(&self) {
        self.word().fetch_add(1, SeqCst);
        // SAFETY: wakes the waiters on a live atomic.
        unsafe { libc::syscall(libc::SYS_futex, self.word, libc::FUTEX_WAKE | libc::FUTEX_PRIVATE_FLAG, i32::MAX) };
    }
    /// Returns once the bell rang after `seen`, with what it says now.
    fn wait(&self, seen: u32) -> u32 {
        loop {
            let now = self.word().load(SeqCst);
            if now != seen {
                return now;
            }
            // SAFETY: waits on a live atomic while it holds `seen`; every return looks again.
            unsafe { libc::syscall(libc::SYS_futex, self.word, libc::FUTEX_WAIT | libc::FUTEX_PRIVATE_FLAG, seen, std::ptr::null::<libc::timespec>()) };
        }
    }
}

/// How the saves of a node use its drives: at most [`DEPTH`] MiB of their reads and writes at
/// each drive at once, in turns. The next turn goes to the I/O of a last copy whose disk is
/// held; then to an upload's read of its lane, if no other upload's is under way there and the
/// turn before was not an upload's (on a deadline, so it never waits behind ordinary copies; and
/// they never wait behind more than one upload); then to the I/O that came first. While a save's
/// last copy holds its disk, no other kind of I/O gets a turn at any of that save's drives (see
/// [`Pace::register`]). Copy threads and uploaders wait here; the cutter never does.
pub struct Pace {
    /// [`DEPTH`], but in tests.
    depth: u32,
    /// [`TURN_LOOK`], but in tests.
    look: Duration,
    queues: Mutex<Vec<Queue>>,
    turned: Condvar,
    /// The drive each physical volume is on, as looked up: partitions of one drive share its
    /// turns.
    drives: Mutex<Vec<((u32, u32), (u32, u32))>>,
    /// Where they are looked up; tests, whose volumes are made up, look up none.
    sysfs: Option<&'static std::path::Path>,
    /// The next [`Registered`].
    registrations: AtomicU64,
    /// Tests: how long each read and write of a copy takes besides the file's own time, in
    /// nanoseconds, one of less than a slot and one of a slot: a drive whose I/Os cost.
    #[cfg(test)]
    pub drive: (AtomicU64, AtomicU64),
}

/// Whether a save's last copy holds its disk: a word of the stage's pinned control words, which
/// the cutter sets and clears while it holds the disk.
#[derive(Clone)]
pub struct HeldFlag(Arc<Bits>);

impl HeldFlag {
    pub fn held(&self) -> bool {
        self.0.words()[HELD].load(SeqCst) != 0
    }

    /// Tests: a flag of its own.
    #[cfg(test)]
    pub fn new(held: bool) -> Self {
        let flag = Self(Arc::new(Bits::new(4 * 64).unwrap()));
        flag.set(held);
        flag
    }

    #[cfg(test)]
    pub fn set(&self, held: bool) {
        self.0.words()[HELD].store(u64::from(held), SeqCst);
    }
}

/// Whose I/O waits for a turn.
#[derive(Clone, Copy)]
pub enum Who<'a> {
    /// An ordinary copy's.
    Copy,
    /// A last copy's: it goes first while its disk is held.
    Last(&'a HeldFlag),
    /// An upload's read of its lane.
    Upload,
}

/// What a waiting I/O is now, in the order turns go to them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Class {
    Held,
    Upload,
    Other,
}

/// One drive's turns.
struct Queue {
    drive: (u32, u32),
    /// Bytes of the I/Os in their turn now, those I/Os, and the uploads' reads among them.
    bytes: u64,
    turns: u32,
    uploading: u32,
    /// The turn given last was an upload's.
    upload_last: bool,
    next: u64,
    /// The I/Os waiting: ticket, and what each was when it last looked.
    waiting: Vec<(u64, Class)>,
    /// The saves with a disk or a lane here: their [`Registered`] and their flag.
    saves: Vec<(u64, HeldFlag)>,
}

impl Queue {
    /// While a save with a disk or a lane here has its disk held, only held last copies get a
    /// turn.
    fn eligible(&self, class: Class) -> bool {
        class == Class::Held || !self.saves.iter().any(|(_, flag)| flag.held())
    }

    /// When a waiting I/O's turn comes: by class, then ticket. Only the oldest upload, only while
    /// no upload's read is under way and the turn before was not an upload's, goes ahead of the
    /// others.
    fn rank(&self, ticket: u64, class: Class) -> (Class, u64) {
        let oldest_upload = || self.waiting.iter().all(|&(t, c)| c != Class::Upload || t >= ticket);
        match class {
            Class::Upload if self.uploading == 0 && !self.upload_last && oldest_upload() => (Class::Upload, ticket),
            Class::Upload => (Class::Other, ticket),
            class => (class, ticket),
        }
    }
}

impl Default for Pace {
    fn default() -> Self {
        Self {
            depth: DEPTH,
            look: TURN_LOOK,
            queues: Mutex::default(),
            turned: Condvar::new(),
            drives: Mutex::default(),
            sysfs: (!cfg!(test)).then(|| std::path::Path::new("/sys")),
            registrations: AtomicU64::new(0),
            #[cfg(test)]
            drive: (AtomicU64::new(0), AtomicU64::new(0)),
        }
    }
}

/// The whole drive that the block device `device` is, or is a partition of, from sysfs under
/// `root`; `device` itself when sysfs does not say.
pub fn drive_of(root: &std::path::Path, (major, minor): (u32, u32)) -> (u32, u32) {
    let at = root.join(format!("dev/block/{major}:{minor}"));
    let parent = || -> Option<(u32, u32)> {
        at.join("partition").exists().then_some(())?;
        let dev = std::fs::read_to_string(at.canonicalize().ok()?.parent()?.join("dev")).ok()?;
        let (major, minor) = dev.trim().split_once(':')?;
        Some((major.parse().ok()?, minor.parse().ok()?))
    };
    parent().unwrap_or((major, minor))
}

/// A save's place at its drives ([`Pace::register`]), until it is dropped.
pub struct Registered<'p> {
    pace: &'p Pace,
    id: u64,
    at: Vec<usize>,
}

impl Drop for Registered<'_> {
    fn drop(&mut self) {
        let mut queues = self.pace.queues.lock().unwrap();
        for &at in &self.at {
            queues[at].saves.retain(|(id, _)| *id != self.id);
        }
        drop(queues);
        self.pace.turned.notify_all();
    }
}

impl Pace {
    #[cfg(test)]
    pub fn with_depth(depth: u32) -> Self {
        Self { depth, ..Self::default() }
    }

    /// Tests: a waiter that is not woken looks again only after `look`.
    #[cfg(test)]
    pub fn with_depth_and_look(depth: u32, look: Duration) -> Self {
        Self { depth, look, ..Self::default() }
    }

    /// Tests: how many I/Os wait for a turn at `drive`.
    #[cfg(test)]
    pub fn waiting(&self, drive: (u32, u32)) -> usize {
        self.queues.lock().unwrap().iter().find(|q| q.drive == drive).map_or(0, |q| q.waiting.len())
    }

    /// The drive of a physical volume: looked up once.
    fn drive(&self, device: (u32, u32)) -> (u32, u32) {
        if let Some(&(_, drive)) = self.drives.lock().unwrap().iter().find(|(d, _)| *d == device) {
            return drive;
        }
        let drive = self.sysfs.map_or(device, |sysfs| drive_of(sysfs, device));
        self.drives.lock().unwrap().push((device, drive));
        drive
    }

    /// The queue of `drive`, made if there is none.
    fn queue(queues: &mut Vec<Queue>, drive: (u32, u32)) -> usize {
        match queues.iter().position(|q| q.drive == drive) {
            Some(at) => at,
            None => {
                queues.push(Queue { drive, bytes: 0, turns: 0, uploading: 0, upload_last: false, next: 0, waiting: Vec::new(), saves: Vec::new() });
                queues.len() - 1
            }
        }
    }

    /// A save with its disk and its lane on `devices` (physical volumes): while `flag` says its
    /// disk is held, only held last copies get a turn at their drives, also between a copy
    /// thread's I/Os and before its first one there. The clearing of the flag lets the others in
    /// at their next look (within [`TURN_LOOK`]), or at once after [`Pace::wake`].
    pub fn register(&self, devices: &[(u32, u32)], flag: HeldFlag) -> Registered<'_> {
        let drives: BTreeSet<(u32, u32)> = devices.iter().map(|&device| self.drive(device)).collect();
        let id = self.registrations.fetch_add(1, SeqCst);
        let mut queues = self.queues.lock().unwrap();
        let at: Vec<usize> = drives.into_iter().map(|drive| Self::queue(&mut queues, drive)).collect();
        for &at in &at {
            queues[at].saves.push((id, flag.clone()));
        }
        Registered { pace: self, id, at }
    }

    /// Every waiter looks again now: a flag was cleared.
    pub fn wake(&self) {
        // Under the lock: a waiter that found the flag set is waiting by now, and is woken.
        let _queues = self.queues.lock().unwrap();
        self.turned.notify_all();
    }

    /// One read or write of `bytes` by a copy; only tests' drives take time here.
    #[cfg_attr(not(test), allow(unused_variables))]
    fn io(&self, bytes: u64) {
        #[cfg(test)]
        {
            let ns = if bytes < SLOT { self.drive.0.load(SeqCst) } else { self.drive.1.load(SeqCst) };
            if ns > 0 {
                std::thread::sleep(Duration::from_nanos(ns));
            }
        }
    }

    /// Waits for a turn at the drive of `device`, which ends when it is dropped; `Interrupted`
    /// once `cancel` is set instead. A last copy whose hold ended waits as an ordinary copy from
    /// its next look: when a turn there ends, another waiter's class changes, or within `look`.
    pub(super) fn turn(&self, device: (u32, u32), bytes: u64, who: Who<'_>, cancel: &Cancel) -> io::Result<Turn<'_>> {
        let drive = self.drive(device);
        let class = || match who {
            Who::Upload => Class::Upload,
            Who::Last(flag) if flag.held() => Class::Held,
            _ => Class::Other,
        };
        let mut queues = self.queues.lock().unwrap();
        let at = Self::queue(&mut queues, drive);
        let q = &mut queues[at];
        let ticket = q.next;
        q.next += 1;
        q.waiting.push((ticket, class()));
        loop {
            let q = &mut queues[at];
            let mine = q.waiting.iter().position(|&(t, _)| t == ticket).expect("a waiting ticket");
            // A cancelled save takes no turn, also one that is free.
            if cancel.is_set() {
                q.waiting.swap_remove(mine);
                self.turned.notify_all();
                return Err(io::ErrorKind::Interrupted.into());
            }
            let now = class();
            if q.waiting[mine].1 != now {
                // Others may come first now, or no longer after it.
                q.waiting[mine].1 = now;
                self.turned.notify_all();
            }
            let next = q.waiting.iter().map(|&(t, c)| q.rank(t, c)).min();
            let fits = q.bytes == 0 || q.bytes.checked_add(bytes).is_some_and(|b| b <= u64::from(self.depth) * SLOT);
            if next == Some(q.rank(ticket, now)) && fits && q.eligible(now) {
                q.waiting.swap_remove(mine);
                let upload = matches!(who, Who::Upload);
                q.bytes += bytes;
                q.turns += 1;
                q.uploading += u32::from(upload);
                q.upload_last = upload;
                let with = q.turns;
                // The next in line may have a turn too.
                self.turned.notify_all();
                return Ok(Turn { pace: self, at, bytes, upload, with });
            }
            queues = self.turned.wait_timeout(queues, self.look).unwrap().0;
        }
    }

    /// One read or write of `len` bytes at `device`, in its turn: the time of the I/O itself, and
    /// how many I/Os were in their turn at the drive when it got its own, its own included.
    pub(super) fn io_in_turn(&self, device: (u32, u32), who: Who<'_>, cancel: &Cancel, len: u64, io: impl FnOnce() -> io::Result<()>) -> io::Result<(Duration, u32)> {
        let turn = self.turn(device, len, who, cancel)?;
        let began = Instant::now();
        self.io(len);
        io()?;
        Ok((began.elapsed(), turn.with))
    }
}

/// A save I/O's turn at a drive.
pub(super) struct Turn<'a> {
    pace: &'a Pace,
    at: usize,
    bytes: u64,
    upload: bool,
    /// I/Os in their turn at the drive when it was given, its own included.
    with: u32,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut queues = self.pace.queues.lock().unwrap();
        let q = &mut queues[self.at];
        q.bytes -= self.bytes;
        q.turns -= 1;
        q.uploading -= u32::from(self.upload);
        drop(queues);
        self.pace.turned.notify_all();
    }
}

/// Wakes a thread that waits for what it cannot lock: a disk's marks given back, its entry gone,
/// a cancel. Its lock is taken last and only for a moment.
#[derive(Default)]
pub struct Wake {
    changes: Mutex<u64>,
    changed: Condvar,
}

impl Wake {
    /// Looked at before the waiter looks at what it waits for.
    pub fn seen(&self) -> u64 {
        *self.changes.lock().unwrap()
    }
    pub fn changed(&self) {
        *self.changes.lock().unwrap() += 1;
        self.changed.notify_all();
    }
    /// Until something changed since `seen`, or `until`.
    pub fn wait(&self, seen: u64, until: Instant) {
        let mut changes = self.changes.lock().unwrap();
        while *changes == seen {
            let Some(left) = until.checked_duration_since(Instant::now()).filter(|left| !left.is_zero()) else { return };
            changes = self.changed.wait_timeout(changes, left).unwrap().0;
        }
    }
}

/// A save's end, decided once: cancelled or committed (its record goes ahead), whichever comes
/// first. Its lane's threads look at it, and a cancel wakes whoever waits for it.
#[derive(Default)]
pub struct Cancel {
    /// `ACTIVE`, `CANCELLED` or `COMMITTED`; it leaves `ACTIVE` once.
    state: std::sync::atomic::AtomicU8,
    woken: tokio::sync::Notify,
    /// Of the disks' marks, which a save waits for on its lane.
    wake: Option<Arc<Wake>>,
}

impl Cancel {
    pub fn waking(wake: Arc<Wake>) -> Self {
        Self { wake: Some(wake), ..Self::default() }
    }
    /// Cancels the save unless it was committed: whether it is cancelled now.
    pub fn set(&self) -> bool {
        match self.state.compare_exchange(ACTIVE, CANCELLED, SeqCst, SeqCst) {
            Ok(_) => {
                self.woken.notify_waiters();
                if let Some(wake) = &self.wake {
                    wake.changed();
                }
                true
            }
            Err(state) => state == CANCELLED,
        }
    }
    /// Cancels the save for its deadline: `Some(true)` if this cancel decided its end, `Some(false)`
    /// if another cancel had, `None` if it was committed.
    pub fn set_for_deadline(&self) -> Option<bool> {
        match self.state.load(SeqCst) {
            COMMITTED => None,
            CANCELLED => Some(false),
            _ => match self.state.compare_exchange(ACTIVE, CANCELLED, SeqCst, SeqCst) {
                Ok(_) => {
                    self.woken.notify_waiters();
                    if let Some(wake) = &self.wake {
                        wake.changed();
                    }
                    Some(true)
                }
                Err(state) => (state == CANCELLED).then_some(false),
            },
        }
    }
    /// Commits the save unless it was cancelled: whether its record may go ahead.
    pub fn commit(&self) -> bool {
        self.state.compare_exchange(ACTIVE, COMMITTED, SeqCst, SeqCst).is_ok()
    }
    /// Allocates nothing and takes no lock.
    pub fn is_set(&self) -> bool {
        self.state.load(SeqCst) == CANCELLED
    }
    pub async fn wait(&self) {
        let woken = self.woken.notified();
        tokio::pin!(woken);
        // Set before or after it is looked at, it is seen.
        woken.as_mut().enable();
        if !self.is_set() {
            woken.await;
        }
    }
    #[cfg(test)]
    pub fn clear(&self) {
        self.state.store(ACTIVE, SeqCst);
    }
}

const ACTIVE: u8 = 0;
const CANCELLED: u8 = 1;
const COMMITTED: u8 = 2;

/// Returns once nobody but the caller holds the stage, such as the uploader's reader of the lane
/// after its save ended: only then may the lane be given to another save. How long it waited.
pub fn once_unread<T>(stage: Option<Arc<T>>) -> std::time::Duration {
    let from = std::time::Instant::now();
    if let Some(stage) = stage {
        while Arc::strong_count(&stage) > 1 {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    from.elapsed()
}

/// What one save staged in its lane, by slot of the disk. Lives as long as a copy thread or the
/// uploader's reader holds it; only then is the lane given back.
pub struct Stage {
    pub view: View,
    lane: File,
    /// Where the lane's bytes are: the physical volume of each.
    lane_table: Arc<Segments>,
    pub slots: u32,
    /// Written whole in this save: only these are uploaded.
    pub staged: Bits,
    /// Changed since what the save builds on.
    pub changed: Bits,
    /// Slots staged whole by the next copy, not as changes: moves of the plan.
    pub force: Bits,
    /// Blocks the next copy copies; the copy threads take them.
    pub work: Bits,
    /// What each slot holds in what the save builds on.
    reference: Arc<Digests>,
    /// [`ORDINARY`]: a copy of an ordinary round, which leaves out a slot it read whole that
    /// holds what it held. [`NEXT`]: the next slot a copy thread takes. [`HELD`]: while a last
    /// copy's disk is held, its I/Os go first ([`Who::Last`]); on pinned pages, as the cutter
    /// sets and clears it while it holds the disk.
    control: Arc<Bits>,
    /// [`HELD`] of `control`, as the turns read it.
    held: HeldFlag,
    /// While the optional moves are staged: from this moment (`epoch` nanoseconds) a forced slot
    /// is not staged any more.
    optional_until: AtomicU64,
    epoch: Instant,
    /// When the read from the disk ([`Io::Disk`]) and the write to the lane ([`Io::Lane`]) under
    /// way in each copy thread began, and last the uploader's read of the lane (boot
    /// milliseconds; 0: none): how a stuck drive is told, and which.
    busy: Arc<[AtomicU64]>,
    pub cancel: Arc<Cancel>,
    failed: AtomicBool,
    error: Mutex<Option<String>>,
    /// Bytes read from the disk.
    pub read: AtomicU64,
    /// Bytes written to the lane.
    pub written: AtomicU64,
    /// What the save moved, for its clock: reads of the disk, writes and the uploader's reads of
    /// the lane.
    moved: Moved,
    /// What the copies did, as [`Done`] counts it: short runs of staged slots; whole slots and
    /// long runs. A slot read whole and left out because it holds what it held counts in neither.
    done: [AtomicU64; 6],
}

impl Stage {
    /// `lane` is open `O_DIRECT` for reading and writing, and at least as large as the disk.
    pub fn new(view: View, lane: File, lane_table: Arc<Segments>, reference: Arc<Digests>, cancel: Arc<Cancel>, busy: Arc<[AtomicU64]>) -> io::Result<Self> {
        let slots = view.bytes().div_ceil(SLOT);
        let control = Arc::new(Bits::new(4 * 64)?);
        Ok(Self {
            view,
            lane,
            lane_table,
            slots: u32::try_from(slots).map_err(|_| io::Error::other("a disk of too many slots"))?,
            staged: Bits::new(slots)?,
            changed: Bits::new(slots)?,
            force: Bits::new(slots)?,
            work: Bits::new(slots * SLOT_BLOCKS)?,
            reference,
            control: control.clone(),
            held: HeldFlag(control),
            optional_until: AtomicU64::new(u64::MAX),
            epoch: Instant::now(),
            busy,
            cancel,
            failed: AtomicBool::new(false),
            error: Mutex::new(None),
            read: AtomicU64::new(0),
            written: AtomicU64::new(0),
            moved: Moved::default(),
            done: [const { AtomicU64::new(0) }; 6],
        })
    }

    /// What it moves counts for this save's clock.
    pub fn moving(mut self, moved: Moved) -> Self {
        self.moved = moved;
        self
    }

    /// The physical volumes of the disk and of the part of the lane it uses.
    pub fn devices(&self) -> io::Result<Vec<(u32, u32)>> {
        let mut devices = self.view.devices();
        devices.extend(self.lane_table.pieces(0, self.view.bytes())?.map(|piece| (piece.major, piece.minor)));
        Ok(devices)
    }

    /// Whether its last copy holds the disk.
    pub fn held_flag(&self) -> HeldFlag {
        self.held.clone()
    }

    /// The last copy's disk is not held any more: its I/Os wait as an ordinary copy's.
    pub fn hold_ended(&self) {
        self.control.words()[HELD].store(0, SeqCst);
    }

    /// What the copies did so far.
    pub fn done(&self) -> Done {
        let [small, small_ns, small_drive_ns, big, big_ns, big_drive_ns] = self.done.each_ref().map(|d| d.load(SeqCst));
        Done { small, small_ns, small_drive_ns, big, big_ns, big_drive_ns }
    }

    /// The error of a copy that failed, once the copies ended.
    pub fn failure(&self) -> io::Result<()> {
        self.going_on()?;
        match self.failed.load(SeqCst) {
            true => Err(io::Error::other(self.error.lock().unwrap().clone().unwrap_or_default())),
            false => Ok(()),
        }
    }

    /// `None`: no time is over.
    pub fn drop_optional_at(&self, at: Option<Instant>) {
        self.optional_until.store(at.map_or(u64::MAX, |at| at.saturating_duration_since(self.epoch).as_nanos() as u64), SeqCst);
    }

    pub fn optional_over(&self) -> bool {
        self.epoch.elapsed().as_nanos() as u64 >= self.optional_until.load(SeqCst)
    }

    /// What the copy of `blocks` costs, as the copy threads count it: a staged slot its runs (a
    /// run longer than [`LONG_RUN`] as a whole slot is), another one whole; and of its claims, the
    /// most one adds when one thread copies it at the threads' rate after the rest went at the
    /// drive's. Allocates nothing.
    pub fn estimate(&self, blocks: &Blocks, rate: &Rate) -> Estimate {
        let mut e = Estimate::default();
        let mut claim = (0, 0);
        for (slot, words) in blocks.words().chunks(SLOT_WORDS).enumerate() {
            if slot as u64 % CLAIM == 0 {
                claim = (0, 0);
            }
            let marks: SlotMarks = words.try_into().expect("a slot's words");
            if marks == [0; SLOT_WORDS] {
                continue;
            }
            match self.staged.get(slot as u64) {
                true => {
                    for (_, blocks) in runs(&marks) {
                        let cost = blocks * BLOCK + IO_COST;
                        match blocks * BLOCK > LONG_RUN {
                            true => (e.big, claim.1) = (e.big + cost, claim.1 + cost),
                            false => (e.small, claim.0) = (e.small + cost, claim.0 + cost),
                        }
                    }
                }
                false => (e.big, claim.1) = (e.big + SLOT + IO_COST, claim.1 + SLOT + IO_COST),
            }
            let tail = |cost: u64, thread: f64, drive: f64| cost as f64 * (1.0 / thread - 1.0 / drive).max(0.0);
            e.claim_tail = e.claim_tail.max(tail(claim.0, rate.small, rate.small_drive) + tail(claim.1, rate.big, rate.big_drive));
        }
        e
    }

    fn fail(&self, error: io::Error) {
        if !self.failed.swap(true, SeqCst) {
            *self.error.lock().unwrap() = Some(error.to_string());
        }
    }

    /// Between the read and the write of every copy.
    fn going_on(&self) -> io::Result<()> {
        match self.cancel.is_set() {
            true => Err(io::ErrorKind::Interrupted.into()),
            false => Ok(()),
        }
    }

    /// One read or write, with when it began noted for whoever looks for a stuck drive.
    fn io<T>(&self, at: usize, work: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        self.busy[at].store(boot_ms().max(1), SeqCst);
        let done = work();
        self.busy[at].store(0, SeqCst);
        done
    }

    /// The part of copy thread `who`, and when it ended ([`Stage::ended`]).
    fn run(&self, who: usize, buf: &mut SlotBuf, pace: &Pace) {
        self.claims(who, buf, pace);
        self.control.words()[ENDED].fetch_max(self.epoch.elapsed().as_nanos() as u64, SeqCst);
    }

    /// When the latest copy's last thread ended, if one did since it began.
    pub fn ended(&self) -> Option<Instant> {
        let ns = self.control.words()[ENDED].load(SeqCst);
        (ns > 0).then(|| self.epoch + Duration::from_nanos(ns))
    }

    /// [`CLAIM`] slots claimed at a time.
    fn claims(&self, who: usize, buf: &mut SlotBuf, pace: &Pace) {
        let words = self.work.words();
        loop {
            let first = self.control.words()[NEXT].fetch_add(1, SeqCst) * CLAIM;
            if first >= u64::from(self.slots) {
                return;
            }
            for slot in first..(first + CLAIM).min(u64::from(self.slots)) {
                if self.failed.load(SeqCst) || self.cancel.is_set() {
                    return;
                }
                let mut marks: SlotMarks = [0; SLOT_WORDS];
                for (mark, word) in marks.iter_mut().zip(&words[slot as usize * SLOT_WORDS..][..SLOT_WORDS]) {
                    *mark = if word.load(SeqCst) == 0 { 0 } else { word.swap(0, SeqCst) };
                }
                if marks == [0; SLOT_WORDS] && !self.force.get(slot) {
                    continue;
                }
                if let Err(e) = self.slot(who, slot, &marks, buf, pace) {
                    return self.fail(e);
                }
            }
        }
    }

    /// A staged slot gets its marked blocks, in place. Another one is read whole and staged,
    /// unless an ordinary round finds that a marked one holds what it held, or it is forced only
    /// (a move of the plan) and the optional time is over. Moves the plan keeps are staged, so
    /// they never come here again.
    fn slot(&self, who: usize, slot: u64, marks: &SlotMarks, buf: &mut SlotBuf, pace: &Pace) -> io::Result<()> {
        let at = slot * SLOT;
        let ordinary = self.control.words()[ORDINARY].load(SeqCst) != 0;
        let marked = *marks != [0; SLOT_WORDS];
        // A slot is on one physical volume of the disk, and one of the lane: extents are 4 MiB.
        let (disk, lane) = (self.view.device_at(at)?, self.lane_table.device_at(at)?);
        let cancel = &*self.cancel;
        // A last copy goes first while its disk is held, not once the hold ended: each I/O looks.
        let by = match ordinary {
            true => Who::Copy,
            false => Who::Last(&self.held),
        };
        // An I/O's time in the drive's: divided by the I/Os in their turn with it, no more than
        // this lane has threads (a last copy has no more at once).
        let threads = ((self.busy.len() - 1) / 2).max(1) as u32;
        let ns = |(took, with): (Duration, u32)| (took.as_nanos() as u64, took.as_nanos() as u64 / u64::from(with.clamp(1, threads)));
        let count = |kind: usize, len: u64, read: (u64, u64), written: (u64, u64)| {
            self.done[kind].fetch_add(len + IO_COST, SeqCst);
            self.done[kind + 1].fetch_add(read.0 + written.0, SeqCst);
            self.done[kind + 2].fetch_add(read.1 + written.1, SeqCst);
        };
        if self.staged.get(slot) {
            for (first, blocks) in runs(marks) {
                let (from, len) = (first * BLOCK, blocks * BLOCK);
                let range = from as usize..(from + len) as usize;
                self.going_on()?;
                let read = pace.io_in_turn(disk, by, cancel, len, || self.io(Io::Disk.of(who), || self.view.read(at + from, &mut buf[range.clone()])))?;
                self.moved.add(len);
                self.going_on()?;
                let written = pace.io_in_turn(lane, by, cancel, len, || self.io(Io::Lane.of(who), || self.lane.write_all_at(&buf[range.clone()], at + from)))?;
                self.moved.add(len);
                self.read.fetch_add(len, SeqCst);
                self.written.fetch_add(len, SeqCst);
                count(if len > LONG_RUN { 3 } else { 0 }, len, ns(read), ns(written));
            }
            if marked {
                self.changed.set(slot);
            }
            return Ok(());
        }
        if !marked && self.optional_over() {
            return Ok(());
        }
        self.going_on()?;
        let read = pace.io_in_turn(disk, by, cancel, SLOT, || self.io(Io::Disk.of(who), || self.view.read(at, buf)))?;
        self.read.fetch_add(SLOT, SeqCst);
        self.moved.add(SLOT);
        if ordinary && marked && self.reference.unchanged(slot as u32, SlotDigest::of(buf)) {
            return Ok(());
        }
        self.going_on()?;
        let written = pace.io_in_turn(lane, by, cancel, SLOT, || self.io(Io::Lane.of(who), || self.lane.write_all_at(buf, at)))?;
        self.written.fetch_add(SLOT, SeqCst);
        self.moved.add(SLOT);
        count(3, SLOT, ns(read), ns(written));
        self.staged.set(slot);
        // Staged: a later copy has nothing to do for it unless it is marked.
        self.force.unset(slot);
        if marked {
            self.changed.set(slot);
        }
        Ok(())
    }
}

/// Which drive an I/O of a copy thread waits for.
#[derive(Clone, Copy)]
pub enum Io {
    Disk,
    Lane,
}

impl Io {
    /// Where in the pool's `busy` it is noted: two places per copy thread, then the uploader's,
    /// which reads the lane.
    pub fn of(self, who: usize) -> usize {
        2 * who + self as usize
    }
}

/// A lane's copy threads.
pub struct Pool {
    shared: Arc<Shared>,
}

struct Shared {
    threads: u32,
    /// A thread of the lane, its own or a copy thread, whose stack could not be locked.
    unpinned: Arc<AtomicBool>,
    bell: Bell,
    /// Set between saves only, while no copy is under way.
    stage: Mutex<Option<Arc<Stage>>>,
    countdown: Countdown,
    pace: Arc<Pace>,
    busy: Arc<[AtomicU64]>,
    /// What the lane's latest save on each set of drives learned of its copies: where the next
    /// one on them begins.
    rates: Mutex<Vec<(Drives, Rate)>>,
}

impl Pool {
    /// The pace and turns the pool's copies keep, which the upload's reads of its lane keep too.
    pub fn pace(&self) -> Arc<Pace> {
        self.shared.pace.clone()
    }

    pub fn spawn(threads: u32, pace: Arc<Pace>, name: &str) -> io::Result<Self> {
        let busy: Arc<[AtomicU64]> = (0..=2 * threads).map(|_| AtomicU64::new(0)).collect();
        let unpinned = Arc::new(AtomicBool::new(false));
        let shared = Arc::new(Shared { threads, unpinned, bell: Bell::new()?, stage: Mutex::new(None), countdown: Countdown::new()?, pace, busy, rates: Mutex::default() });
        let (pinned, results) = std::sync::mpsc::channel();
        for who in 0..threads {
            let (shared, pinned) = (shared.clone(), pinned.clone());
            std::thread::Builder::new().name(format!("{name}-copy{who}")).spawn(move || copy_thread(&shared, who as usize, pinned))?;
        }
        drop(pinned);
        // No save before every copy thread knows whether its stack is locked.
        results.iter().for_each(drop);
        Ok(Self { shared })
    }

    /// What the lane's latest save on `drives` learned of its copies (outside any hold).
    pub fn rate(&self, drives: &Drives) -> Rate {
        self.shared.rates.lock().unwrap().iter().find(|(d, _)| d == drives).map_or(Rate::FIRST, |(_, rate)| *rate)
    }

    pub fn keep_rate(&self, drives: &Drives, rate: Rate) {
        let mut rates = self.shared.rates.lock().unwrap();
        match rates.iter_mut().find(|(d, _)| d == drives) {
            Some((_, kept)) => *kept = rate,
            None => rates.push((drives.clone(), rate)),
        }
    }

    /// When each copy thread's I/O under way began ([`Io::of`]), and last the uploader's.
    pub fn busy(&self) -> Arc<[AtomicU64]> {
        self.shared.busy.clone()
    }

    /// Set when a thread of the lane runs on a stack that is not locked in memory.
    pub fn unpinned(&self) -> Arc<AtomicBool> {
        self.shared.unpinned.clone()
    }

    /// Between saves, once every copy ended.
    pub fn set(&self, stage: Option<Arc<Stage>>) {
        *self.shared.stage.lock().unwrap() = stage;
    }

    /// The copy threads take what `work` and `force` of the stage name; whether there was any.
    /// A last copy (not `ordinary`) with work holds its save's drives from here ([`HELD`]); one
    /// with none never does. Allocates nothing and takes no lock: a cutter calls it while it
    /// holds a disk.
    pub(super) fn start(&self, stage: &Stage, ordinary: bool) -> bool {
        let control = stage.control.words();
        control[ENDED].store(0, SeqCst);
        if !stage.work.any() && !stage.force.any() {
            return false;
        }
        if !ordinary {
            control[HELD].store(1, SeqCst);
        }
        control[ORDINARY].store(u64::from(ordinary), SeqCst);
        control[NEXT].store(0, SeqCst);
        self.shared.countdown.set(self.shared.threads);
        self.shared.bell.ring();
        true
    }

    fn done_by(&self, deadline: Instant) -> bool {
        self.shared.countdown.wait_until(deadline)
    }

    /// Waits for every copy under way, however long a drive takes.
    pub fn wait(&self) {
        while !self.done_by(Instant::now() + Duration::from_secs(1)) {}
    }

    /// An ordinary copy of what the stage names, while the disk runs, waited for.
    pub fn copy(&self, stage: &Stage) -> io::Result<()> {
        self.start(stage, true);
        self.wait();
        stage.failure()
    }
}

fn copy_thread(shared: &Shared, who: usize, pinned: std::sync::mpsc::Sender<()>) {
    if let Err(e) = pin_thread() {
        tracing::warn!("the stack of a copy thread is not locked: {e}");
        shared.unpinned.store(true, SeqCst);
    }
    drop(pinned);
    let mut buf = SlotBuf::default();
    // The bell rang 0 times when the pool was made, whenever this thread begins.
    let mut seen = 0;
    loop {
        seen = shared.bell.wait(seen);
        let stage = shared.stage.lock().unwrap().clone();
        if let Some(stage) = stage {
            stage.run(who, &mut buf, &shared.pace);
        }
        // Let go of the stage first: the lane is given back once nobody holds it.
        shared.countdown.done();
    }
}

/// The copy of the last changes while the cutter holds the disk.
pub struct Last<'a> {
    pub pool: &'a Pool,
    pub stage: &'a Stage,
    pub rate: Rate,
    /// How long the copy may take: the round's budget.
    pub budget: Duration,
    /// False right after a last copy overran: that round is ordinary.
    pub may_end: bool,
    /// Whether the copy was started while the disk was held.
    pub started: bool,
    /// What the latest estimate said, in seconds; when the copy began (none: it had nothing to
    /// do), and when the cutter saw it end (none: it waited no longer).
    pub estimate: f64,
    pub began: Option<Instant>,
    pub ended: Option<Instant>,
}

impl Last<'_> {
    pub fn new<'a>(pool: &'a Pool, stage: &'a Stage, rate: Rate, budget: Duration, may_end: bool) -> Last<'a> {
        Last { pool, stage, rate, budget, may_end, started: false, estimate: 0.0, began: None, ended: None }
    }
}

impl LastCopy for Last<'_> {
    fn fits(&mut self, blocks: &Blocks) -> bool {
        if !self.may_end {
            return false;
        }
        if !self.stage.changed.any() && blocks.count() > 0 {
            // A round that brings the first changes is never the last.
            return false;
        }
        self.estimate = self.rate.seconds(&self.stage.estimate(blocks, &self.rate));
        self.estimate <= self.budget.as_secs_f64()
    }

    fn start(&mut self, blocks: &Blocks) {
        self.stage.work.or(blocks.words());
        self.started = true;
        let now = Instant::now();
        // A copy with nothing to do starts no thread, and holds no drive.
        if self.pool.start(self.stage, false) {
            self.began = Some(now);
        }
    }

    fn done_by(&mut self, deadline: Instant) -> Option<io::Result<()>> {
        let done = self.pool.done_by(deadline);
        // The cutter waits no longer: the copy's drives are open again (a copy that overran goes
        // on as an ordinary one).
        self.stage.hold_ended();
        if !done {
            return None;
        }
        self.ended = Some(Instant::now());
        Some(match self.stage.failed.load(SeqCst) || self.stage.cancel.is_set() {
            true => Err(io::ErrorKind::Other.into()),
            false => Ok(()),
        })
    }
}

/// A lane as the uploader reads it: the disk's slots, of which only those staged whole in this
/// save. The digests of the save are of what it read.
pub struct LaneSource {
    pub stage: Arc<Stage>,
    pub read: Mutex<Vec<(u32, SlotDigest)>>,
    /// The node's saves' turns at the drives: the upload's reads of the lane take them too.
    pub pace: Arc<Pace>,
}

impl SlotSource for LaneSource {
    fn slot_count(&self) -> u32 {
        self.stage.slots
    }

    fn read_slot(&self, slot: u32, buf: &mut SlotBuf) -> anyhow::Result<()> {
        anyhow::ensure!(self.stage.staged.get(u64::from(slot)), "slot {slot} was not staged whole in this save");
        let uploader = self.stage.busy.len() - 1;
        let at = u64::from(slot) * SLOT;
        let lane = self.stage.lane_table.device_at(at)?;
        self.pace.io_in_turn(lane, Who::Upload, &self.stage.cancel, SLOT, || self.stage.io(uploader, || self.stage.lane.read_exact_at(buf, at)))?;
        self.stage.moved.add(SLOT);
        self.read.lock().unwrap().push((slot, SlotDigest::of(buf)));
        Ok(())
    }
}
