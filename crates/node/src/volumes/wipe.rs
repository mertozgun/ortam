//! How the extents of a volume that ended become free: every `trash_*` volume is made zero, read
//! back whole, and only then removed (ADR 0025, point 4). One at a time, the smallest first, in
//! the background.

use super::group::{EXTENT, Lv, Raw, Report};
use super::{Kind, Volumes};
use anyhow::{Context, Result, bail, ensure};
use ortam_storage::SlotBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tracing::{info, warn};

/// Discards of at most this much, back to back: the kernel's limit on one (`set_discard_limit`).
/// Zeros are written, and volumes read back, at these rates at most, each piece spaced on its
/// own: one that took long is not made up for by the next. So wiped by discard, 20 GiB beside 40
/// neighbours that write and flush kept their fsync p99 within 1.5x of idle (exp43, G3).
const DISCARD_PIECE: u64 = 1 << 30;
const WRITE_BYTES_PER_SEC: u64 = 400_000_000;
const READ_BYTES_PER_SEC: u64 = 1_000_000_000;
const PIECE: usize = 1 << 20;
/// What a wipe by discard took on a drive that was not busy otherwise (exp43): 20 GiB in 21.5 s,
/// nearly all of it the read-back.
const BY_DISCARD: (u64, f64) = (20 << 30, 21.5);
/// After a wipe that failed, another one is begun no earlier.
const RETRY_AFTER: Duration = Duration::from_secs(10);
/// A wipe thread that did nothing for this long while there is something to wipe is stalled:
/// it looks for volumes at least every minute, and tells how far it is before every piece.
const STALLED: Duration = Duration::from_secs(120);
/// What a Start that waits for room is told to wait, at least and at most.
const RETRY_AFTER_SECS: (u64, u64) = (5, 600);

#[derive(Clone, Default)]
pub struct Signal(Arc<(Mutex<bool>, Condvar)>);

impl Signal {
    pub fn wake(&self) {
        *self.0.0.lock().unwrap() = true;
        self.0.1.notify_all();
    }

    fn wait(&self, at_most: Duration) {
        let woken = self.0.0.lock().unwrap();
        let (mut woken, _) = self.0.1.wait_timeout_while(woken, at_most, |woken| !*woken).unwrap();
        *woken = false;
    }
}

/// What the wipe thread tells the rest of the node: how long the wipes ahead take, and whether
/// it goes on. How long is estimated for drives that are not busy otherwise.
pub struct Watch(Mutex<Seen>);

struct Seen {
    /// Seconds per byte of a wipe, the way volumes are wiped now.
    per_byte: f64,
    /// The volume being wiped, and the seconds of its wipe that are left.
    wiping: Option<(String, f64)>,
    /// When the wipe thread last looked for volumes or told how far it is.
    alive: Instant,
    /// When a wipe last went on (`save_clock::now_ms`): what a save that waits for a lane being
    /// made again goes on with.
    went_on_ms: u64,
    /// Why a wipe of the last round failed.
    failed: Option<String>,
}

impl Default for Watch {
    fn default() -> Self {
        Self(Mutex::new(Seen { per_byte: 0.0, wiping: None, alive: Instant::now(), failed: None, went_on_ms: 0 }))
    }
}

impl Watch {
    fn seen(&self) -> MutexGuard<'_, Seen> {
        self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Seconds until at least `bytes` of the trash in `report` are wiped.
    pub fn secs_to_wipe(&self, report: &Report, bytes: u64) -> f64 {
        let seen = self.seen();
        let wiping = seen.wiping.as_ref();
        let (mut wiped, mut secs) = (0, 0.0);
        for lv in order(report, wiping.map(|(name, _)| name.as_str())) {
            if wiped >= bytes {
                break;
            }
            let size = lv.extents * EXTENT;
            secs += match wiping {
                Some((name, left)) if *name == lv.name => *left,
                _ => size as f64 * seen.per_byte,
            };
            wiped += size;
        }
        secs
    }

    /// When a wipe under way last went on ([`crate::save_clock::now_ms`]); 0 while none is, or
    /// once one failed or the wipe thread stood still.
    pub fn went_on_ms(&self) -> u64 {
        let seen = self.seen();
        let well = seen.wiping.is_some() && seen.failed.is_none() && seen.alive.elapsed() <= STALLED;
        if well { seen.went_on_ms } else { 0 }
    }

    /// How long a Start that lacks `bytes` that are being wiped is told to wait.
    pub fn retry_after(&self, report: &Report, bytes: u64) -> u64 {
        (self.secs_to_wipe(report, bytes).ceil() as u64).clamp(RETRY_AFTER_SECS.0, RETRY_AFTER_SECS.1)
    }

    /// Why the wipe does not go on, asked while there is something to wipe: a wipe of the last
    /// round failed, or the wipe thread did nothing for `STALLED`.
    pub fn fault(&self) -> Option<String> {
        let seen = self.seen();
        let idle = seen.alive.elapsed();
        if idle > STALLED {
            return Some(format!("stalled: the wipe did nothing for {} s", idle.as_secs()));
        }
        seen.failed.as_ref().map(|failed| format!("failed: {failed}"))
    }

    pub(super) fn looked(&self, per_byte: f64) {
        let mut seen = self.seen();
        (seen.per_byte, seen.alive) = (per_byte, Instant::now());
    }

    /// `left_secs` of the wipe of `volume` are left.
    pub(super) fn progress(&self, volume: &str, left_secs: f64) {
        let mut seen = self.seen();
        match &mut seen.wiping {
            Some((name, left)) if name == volume => *left = left_secs,
            wiping => *wiping = Some((volume.to_owned(), left_secs)),
        }
        seen.alive = Instant::now();
        seen.went_on_ms = crate::save_clock::now_ms();
    }

    fn ended(&self) {
        let mut seen = self.seen();
        (seen.wiping, seen.alive) = (None, Instant::now());
    }

    pub(super) fn failed(&self, failed: Option<String>) {
        self.seen().failed = failed;
    }
}

/// The order trash is wiped in: `wiping` first, then the smallest, so that room comes in small
/// steps.
fn order<'a>(report: &'a Report, wiping: Option<&str>) -> Vec<&'a Lv> {
    let mut trash: Vec<&Lv> = report.lvs.iter().filter(|lv| Kind::of(&lv.name) == Kind::Trash).collect();
    trash.sort_by_key(|lv| (Some(lv.name.as_str()) != wiping, lv.extents, lv.name.clone()));
    trash
}

/// The time pieces are spaced by.
pub trait Clock: Send + Sync {
    fn now(&self) -> Instant;
    fn sleep(&self, long: Duration);
}

struct Real;

impl Clock for Real {
    fn now(&self) -> Instant {
        Instant::now()
    }
    fn sleep(&self, long: Duration) {
        std::thread::sleep(long);
    }
}

/// Sleeps what is left of a piece's time at `per_sec`, given that it began at `began`.
fn rest(clock: &dyn Clock, len: u64, per_sec: u64, began: Instant) {
    clock.sleep(Duration::from_secs_f64(len as f64 / per_sec as f64).saturating_sub(clock.now() - began));
}

fn pieces(bytes: u64, piece: u64) -> impl Iterator<Item = (u64, u64)> {
    (0..bytes.div_ceil(piece)).map(move |i| (i * piece, piece.min(bytes - i * piece)))
}

/// `left` is told, before each piece of a pass, the bytes of the pass that are left.
fn write_zeros(raw: &dyn Raw, per_sec: u64, clock: &dyn Clock, left: &dyn Fn(u64)) -> Result<()> {
    let zeros = SlotBuf::default();
    for (at, len) in pieces(raw.bytes(), PIECE as u64) {
        left(raw.bytes() - at);
        let began = clock.now();
        raw.write_at(at, &zeros[..len as usize])?;
        rest(clock, len, per_sec, began);
    }
    Ok(())
}

/// `false`: a discard was refused. An I/O error is an error.
fn discard(raw: &dyn Raw, left: &dyn Fn(u64)) -> Result<bool> {
    for (at, len) in pieces(raw.bytes(), DISCARD_PIECE) {
        left(raw.bytes() - at);
        if !raw.discard(at, len)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether all of it reads zero.
fn reads_zero(raw: &dyn Raw, per_sec: u64, clock: &dyn Clock, left: &dyn Fn(u64)) -> Result<bool> {
    let mut buf = SlotBuf::default();
    for (at, len) in pieces(raw.bytes(), PIECE as u64) {
        left(raw.bytes() - at);
        let began = clock.now();
        let buf = &mut buf[..len as usize];
        // Nothing that is left in the buffer passes for what the drive answered.
        buf.fill(0xa5);
        raw.read_at(at, buf)?;
        // SAFETY: every bit pattern is a `u128`.
        let (head, words, tail) = unsafe { buf.align_to::<u128>() };
        if head.iter().chain(tail).any(|b| *b != 0) || words.iter().any(|w| *w != 0) {
            return Ok(false);
        }
        rest(clock, len, per_sec, began);
    }
    Ok(true)
}

/// Whether all of it reads zero, and nobody wrote to it while it was read; and the kernel's
/// count of writes to it then.
fn read_back(raw: &dyn Raw, per_sec: u64, clock: &dyn Clock, left: &dyn Fn(u64)) -> Result<(bool, u64)> {
    let before = raw.writes()?;
    let zero = reads_zero(raw, per_sec, clock, left)?;
    ensure!(raw.writes()? == before, "something wrote to the volume while it was read back");
    Ok((zero, before))
}

/// How a volume is made zero: by discard where the drives can be trusted with it.
pub struct Wiper {
    pub discards: AtomicBool,
    pub write_per_sec: u64,
    pub read_per_sec: u64,
    pub clock: Arc<dyn Clock>,
}

impl Wiper {
    pub fn new(discards: bool) -> Self {
        Self { discards: AtomicBool::new(discards), write_per_sec: WRITE_BYTES_PER_SEC, read_per_sec: READ_BYTES_PER_SEC, clock: Arc::new(Real) }
    }

    /// Seconds per byte of the two passes of a wipe on drives that are not busy otherwise, by
    /// discard or by zeros: made zero, and read back. By discard, all of it is the read-back's.
    fn per_byte(&self, by_discard: bool) -> (f64, f64) {
        match by_discard {
            true => (0.0, BY_DISCARD.1 / BY_DISCARD.0 as f64),
            false => (1.0 / self.write_per_sec as f64, 1.0 / self.read_per_sec as f64),
        }
    }

    /// Makes the volume zero and has seen it so. An I/O error, or a byte that is not zero after
    /// zeros were written, fails it. Returns the kernel's count of writes to the volume while it
    /// was seen zero: a later count that differs means it may no longer be. `left` is told,
    /// before each piece, the seconds of the wipe that are left.
    pub fn wipe(&self, raw: &dyn Raw, discards_allowed: bool, left: &dyn Fn(f64)) -> Result<u64> {
        let bytes = raw.bytes() as f64;
        if discards_allowed && self.discards.load(Ordering::Relaxed) {
            let (first, read) = self.per_byte(true);
            match discard(raw, &|to_go| left(to_go as f64 * first + bytes * read))? {
                true => {
                    raw.flush()?;
                    if let (true, written) = read_back(raw, self.read_per_sec, &*self.clock, &|to_go| left(to_go as f64 * read))? {
                        return Ok(written);
                    }
                    warn!("a drive does not read zero after a discard: from now on volumes are wiped with zeros");
                    self.discards.store(false, Ordering::Relaxed);
                }
                false => {
                    warn!("a drive refuses a discard: from now on volumes are wiped with zeros");
                    self.discards.store(false, Ordering::Relaxed);
                }
            }
        }
        let (first, read) = self.per_byte(false);
        write_zeros(raw, self.write_per_sec, &*self.clock, &|to_go| left(to_go as f64 * first + bytes * read))?;
        raw.flush()?;
        let (zero, written) = read_back(raw, self.read_per_sec, &*self.clock, &|to_go| left(to_go as f64 * read))?;
        ensure!(zero, "a volume does not read zero after zeros were written");
        Ok(written)
    }
}

impl Volumes {
    /// Whether drives' discards are used for wiping: every one is NVMe, and a discard of `probe`
    /// reads zero afterwards. Run once, as the node starts.
    pub fn probe_discards(&self) -> Result<bool> {
        let report = self.group().report()?;
        if !report.pvs.iter().all(|pv| pv.nvme && !pv.missing) || !self.locked()?.absent().is_empty() {
            return Ok(false);
        }
        let device = self.ready(&Kind::Probe)?;
        let allowed = self.group().set_discard_limit(&device, DISCARD_PIECE)? > 0;
        let raw = self.group().open(&device)?;
        let mut pattern = SlotBuf::default();
        pattern.fill(0x5a);
        for (at, len) in pieces(raw.bytes(), PIECE as u64) {
            raw.write_at(at, &pattern[..len as usize])?;
        }
        raw.flush()?;
        if !allowed || !discard(&*raw, &|_| {})? {
            return Ok(false);
        }
        raw.flush()?;
        reads_zero(&*raw, u64::MAX, &Real, &|_| {})
    }

    /// Wipes the first volume that ended in `order`, and removes it. `false`: there was none to
    /// wipe.
    pub fn wipe_one(&self, wiper: &Wiper, skip: &mut Vec<String>) -> Result<bool> {
        let report = self.group().report()?;
        let trash = order(&report, None).into_iter().find(|lv| !skip.contains(&lv.name)).map(super::Volume::of);
        let Some(trash) = trash else { return Ok(false) };
        skip.push(trash.name.clone());
        let wiped = self.wipe_volume(wiper, &trash);
        self.0.wiping.ended();
        wiped.with_context(|| format!("wipe {}", trash.name))?;
        skip.pop();
        Ok(true)
    }

    fn wipe_volume(&self, wiper: &Wiper, trash: &super::Volume) -> Result<()> {
        // Trash has many names, so `ready` cannot be asked by kind.
        let device = self.ready_lv(&trash.name, &trash.lvm_uuid)?;
        self.group().settle();
        ensure!(device.open == 0, "something has it open");
        // Open for as long as it is wiped, and nobody else has it: then nobody can get it.
        let raw = self.group().open(&device)?;
        let now = self.group().devices()?.into_iter().find(|d| d.dev == device.dev && d.lv_uuid == device.lv_uuid);
        let now = now.context("its device went away")?;
        ensure!(now.open == 1, "something has it open");
        ensure!(now.table == device.table && !now.suspended, "its device was changed");
        let allowed = self.group().set_discard_limit(&device, DISCARD_PIECE).is_ok_and(|limit| limit > 0);
        let written = wiper.wipe(&*raw, allowed, &|left_secs| self.0.wiping.progress(&trash.name, left_secs))?;
        let after = self.group().devices()?.into_iter().find(|d| d.dev == device.dev && d.lv_uuid == device.lv_uuid);
        ensure!(after.is_some_and(|d| d.open == 1 && d.table == device.table && !d.suspended), "its device was opened or changed while it was wiped");
        drop(raw);
        self.remove_wiped(&trash.name, &trash.lvm_uuid, &device, written)
    }

    fn ready_lv(&self, name: &str, uuid: &str) -> Result<super::Device> {
        let locked = self.locked()?;
        locked.no_drive_absent()?;
        let lv = locked.report.lv(name).filter(|lv| lv.uuid == uuid).context("the volume went away")?;
        locked.ready(lv)
    }

    /// What was read back as zero becomes free. If LVM refuses, the reading counts for nothing:
    /// the next try wipes all of it again.
    fn remove_wiped(&self, name: &str, uuid: &str, wiped: &super::Device, written: u64) -> Result<()> {
        let locked = self.locked()?;
        let lv = locked.report.lv(name).filter(|lv| lv.uuid == uuid).context("the volume went away")?;
        ensure!(!super::is_open(&locked.devices, lv), "something has {name} open");
        // Between the read-back and here, nothing wrote to it, and its device is the one read.
        let now = locked.devices.iter().find(|d| d.lv_uuid.as_deref() == Some(uuid)).context("its device went away")?;
        ensure!(now.dev == wiped.dev && now.table == wiped.table, "its device was changed after it was read back");
        ensure!(self.group().written(now)? == written, "something wrote to it after it was read back");
        locked.no_drive_absent()?;
        self.group().remove(name)?;
        self.group().flush()?;
        if self.group().report()?.lv(name).is_some() {
            bail!("LVM did not remove {name}");
        }
        info!(volume = %name, "wiped and removed");
        Ok(())
    }

    /// Wipes what there is to wipe, for as long as the node runs.
    pub fn wipe_for_ever(&self, wiper: &Wiper) {
        loop {
            let (mut skip, mut failed) = (Vec::new(), None);
            loop {
                let (first, read) = wiper.per_byte(wiper.discards.load(Ordering::Relaxed));
                self.0.wiping.looked(first + read);
                let tried = skip.len();
                match self.wipe_one(wiper, &mut skip) {
                    // A wipe that worked, with none failed in this round so far: what failed
                    // before is over.
                    Ok(true) if skip.is_empty() => {
                        failed = None;
                        self.0.wiping.failed(None);
                    }
                    Ok(true) => {}
                    Ok(false) => break,
                    // One volume failed: the others are tried before it is again.
                    Err(e) if skip.len() > tried => {
                        warn!("{e:#}; it is tried again");
                        failed = Some(format!("{e:#}"));
                        self.0.wiping.failed(failed.clone());
                    }
                    // Nothing can be listed: later.
                    Err(e) => {
                        warn!("the volumes to wipe cannot be listed: {e:#}");
                        failed = Some(format!("the volumes to wipe cannot be listed: {e:#}"));
                        self.0.wiping.failed(failed.clone());
                        skip.push(String::new());
                        break;
                    }
                }
            }
            // Nothing failed in this round: what failed before is over.
            self.0.wiping.failed(failed);
            self.0.wiper.wait(if skip.is_empty() { Duration::from_secs(60) } else { RETRY_AFTER });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A save that waits for a lane being made again goes on with that lane's wipe: when the wipe
    /// last went on, nothing when none runs, and nothing once one failed.
    #[test]
    fn a_wipe_says_when_it_last_went_on_while_it_runs() {
        let watch = Watch::default();
        assert_eq!(watch.went_on_ms(), 0, "no wipe runs");
        let before = crate::save_clock::now_ms();
        std::thread::sleep(Duration::from_millis(5));
        watch.progress("trash_0000000000000001", 3.0);
        let first = watch.went_on_ms();
        assert!(first > before, "{first} after {before}");
        std::thread::sleep(Duration::from_millis(5));
        watch.progress("trash_0000000000000001", 2.0);
        assert!(watch.went_on_ms() > first);
        watch.failed(Some("an I/O error".into()));
        assert_eq!(watch.went_on_ms(), 0, "a wipe failed");
        watch.failed(None);
        watch.ended();
        assert_eq!(watch.went_on_ms(), 0, "the wipe ended");
    }
    use std::cell::{Cell, RefCell};

    struct Disk {
        content: RefCell<Vec<u8>>,
        calls: RefCell<Vec<(&'static str, Instant)>>,
        discard: fn(&mut [u8]) -> Result<bool>,
        write: fn(&mut [u8]) -> Result<()>,
        read_fails_at: Option<u64>,
        late_writes: Cell<u64>,
        /// The nth call of this kind takes this long.
        stall: Option<(&'static str, usize, Duration)>,
        clock: Arc<Fake>,
    }

    /// Time that passes only by what is slept, or stalled.
    struct Fake(Mutex<Instant>);

    impl Clock for Fake {
        fn now(&self) -> Instant {
            *self.0.lock().unwrap()
        }
        fn sleep(&self, long: Duration) {
            *self.0.lock().unwrap() += long;
        }
    }

    // Used by one thread.
    unsafe impl Send for Disk {}

    impl Disk {
        fn new(discard: fn(&mut [u8]) -> Result<bool>) -> Self {
            Self::of(3 * PIECE + 4096, discard)
        }
        fn of(bytes: usize, discard: fn(&mut [u8]) -> Result<bool>) -> Self {
            let write = |to: &mut [u8]| {
                to.fill(0);
                Ok(())
            };
            Self { content: RefCell::new(vec![7; bytes]), calls: RefCell::default(), discard, write, read_fails_at: None, late_writes: Default::default(), stall: None, clock: Arc::new(Fake(Mutex::new(Instant::now()))) }
        }
        fn call(&self, what: &'static str) {
            let nth = self.called(what);
            self.calls.borrow_mut().push((what, self.clock.now()));
            if let Some((kind, n, long)) = self.stall
                && kind == what
                && n == nth
            {
                self.clock.sleep(long);
            }
        }
        fn called(&self, what: &str) -> usize {
            self.calls.borrow().iter().filter(|(c, _)| *c == what).count()
        }
        fn kinds(&self) -> Vec<&'static str> {
            self.calls.borrow().iter().map(|(c, _)| *c).collect()
        }
        /// When each call of this kind began.
        fn times(&self, what: &str) -> Vec<Instant> {
            self.calls.borrow().iter().filter(|(c, _)| *c == what).map(|(_, at)| *at).collect()
        }
        fn is_zero(&self) -> bool {
            self.content.borrow().iter().all(|b| *b == 0)
        }
    }

    impl Raw for Disk {
        fn bytes(&self) -> u64 {
            self.content.borrow().len() as u64
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
            self.call("read");
            // Somebody else writes while it is read back.
            if self.called("read") == 2 && self.late_writes.get() == 1 {
                self.late_writes.set(2);
            }
            ensure!(self.read_fails_at.is_none_or(|at| !(offset..offset + buf.len() as u64).contains(&at)), "I/O error");
            buf.copy_from_slice(&self.content.borrow()[offset as usize..][..buf.len()]);
            Ok(())
        }
        fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
            self.call("write");
            assert!(buf.iter().all(|b| *b == 0));
            (self.write)(&mut self.content.borrow_mut()[offset as usize..][..buf.len()])
        }
        fn discard(&self, offset: u64, len: u64) -> Result<bool> {
            self.call("discard");
            (self.discard)(&mut self.content.borrow_mut()[offset as usize..][..len as usize])
        }
        fn flush(&self) -> Result<()> {
            self.call("flush");
            Ok(())
        }
        fn writes(&self) -> Result<u64> {
            Ok((self.called("write") + self.called("discard")) as u64 + self.late_writes.get())
        }
    }

    fn zeroing(to: &mut [u8]) -> Result<bool> {
        to.fill(0);
        Ok(true)
    }

    const UNWATCHED: &dyn Fn(f64) = &|_| {};

    /// At no rate.
    fn fast(discards: bool) -> Wiper {
        Wiper { write_per_sec: u64::MAX, read_per_sec: u64::MAX, ..Wiper::new(discards) }
    }

    #[test]
    fn a_volume_counts_as_wiped_only_once_all_of_it_was_read_as_zero() {
        // By discard, where it works: every byte is read after the flush.
        let (disk, wiper) = (Disk::new(zeroing), fast(true));
        wiper.wipe(&disk, true, UNWATCHED).unwrap();
        assert_eq!(disk.kinds(), ["discard", "flush", "read", "read", "read", "read"]);
        assert!(disk.is_zero());

        // Not where the drives are not trusted with it, or the kernel allows none.
        for (trusted, allowed) in [(false, true), (true, false)] {
            let disk = Disk::new(zeroing);
            fast(trusted).wipe(&disk, allowed, UNWATCHED).unwrap();
            assert_eq!(disk.kinds(), ["write", "write", "write", "write", "flush", "read", "read", "read", "read"]);
            assert!(disk.is_zero());
        }

        // A discard that is refused, or that leaves one byte: zeros over all of it, and for ever.
        let one_byte_left = |to: &mut [u8]| {
            to.fill(0);
            *to.last_mut().unwrap() = 1;
            Ok(true)
        };
        for broken in [one_byte_left as fn(&mut [u8]) -> Result<bool>, |_| Ok(false)] {
            let (disk, wiper) = (Disk::new(broken), fast(true));
            wiper.wipe(&disk, true, UNWATCHED).unwrap();
            assert!(disk.is_zero());
            let next = Disk::new(zeroing);
            wiper.wipe(&next, true, UNWATCHED).unwrap();
            assert_eq!(next.called("discard"), 0);
        }
    }

    #[test]
    fn a_wipe_fails_where_the_drive_does() {
        let lost = |_: &mut [u8]| Ok(());
        let disk = Disk { write: lost, ..Disk::new(zeroing) };
        assert!(fast(false).wipe(&disk, true, UNWATCHED).unwrap_err().to_string().contains("does not read zero"));
        let disk = Disk { write: |_| bail!("I/O error"), ..Disk::new(zeroing) };
        assert!(fast(false).wipe(&disk, true, UNWATCHED).is_err());
        // A discard that fails, as opposed to one that is refused: this wipe fails, the way stays.
        let (disk, wiper) = (Disk::new(|_| bail!("I/O error")), fast(true));
        assert!(wiper.wipe(&disk, true, UNWATCHED).is_err() && wiper.discards.load(Ordering::Relaxed));
        assert_eq!(disk.called("write"), 0);
        // Also in the middle of reading back, after either way; the way stays what it was.
        for discards in [true, false] {
            let wiper = fast(discards);
            let disk = Disk { read_fails_at: Some(3 * PIECE as u64), ..Disk::new(zeroing) };
            assert!(wiper.wipe(&disk, true, UNWATCHED).is_err());
            assert_eq!(wiper.discards.load(Ordering::Relaxed), discards);
        }
    }

    #[test]
    fn a_write_by_somebody_else_while_it_is_read_back_fails_the_wipe() {
        let disk = Disk::new(zeroing);
        disk.late_writes.set(1);
        assert!(fast(true).wipe(&disk, true, UNWATCHED).unwrap_err().to_string().contains("wrote to the volume"));
    }

    /// The gaps between `times`.
    fn gaps(times: &[Instant]) -> Vec<Duration> {
        times.windows(2).map(|w| w[1] - w[0]).collect()
    }

    /// A volume of so many bytes that only takes discards, and keeps none of its content.
    struct Large {
        bytes: u64,
        discards: RefCell<Vec<(u64, u64)>>,
    }

    impl Raw for Large {
        fn bytes(&self) -> u64 {
            self.bytes
        }
        fn read_at(&self, _: u64, _: &mut [u8]) -> Result<()> {
            unreachable!()
        }
        fn write_at(&self, _: u64, _: &[u8]) -> Result<()> {
            unreachable!()
        }
        fn discard(&self, offset: u64, len: u64) -> Result<bool> {
            self.discards.borrow_mut().push((offset, len));
            Ok(true)
        }
        fn flush(&self) -> Result<()> {
            unreachable!()
        }
        fn writes(&self) -> Result<u64> {
            unreachable!()
        }
    }

    /// A discard is of the kernel's limit, 1 GiB, and the next one follows it at once.
    #[test]
    fn discards_go_in_pieces_of_1_gib_back_to_back() {
        const GIB: u64 = 1 << 30;
        let large = Large { bytes: 64 * GIB + 4096, discards: RefCell::default() };
        let began = Instant::now();
        assert!(discard(&large, &|_| {}).unwrap());
        let took = began.elapsed();
        let pieces: Vec<_> = (0..64).map(|n| (n * GIB, GIB)).chain([(64 * GIB, 4096)]).collect();
        assert_eq!(*large.discards.borrow(), pieces);
        // 65 discards 1 ms apart would take 64 ms.
        assert!(took < Duration::from_millis(50), "{took:?}");
    }

    /// Before each piece a wipe tells the seconds of it that are left, from the whole estimate
    /// down: by discard 20 GiB in 21.5 s, by zeros at the rates of the writes and the reads.
    #[test]
    fn a_wipe_tells_how_long_it_has_left() {
        let (by_discard, by_zeros) = (Wiper::new(true).per_byte(true), Wiper::new(true).per_byte(false));
        assert!(((by_discard.0 + by_discard.1) * (20u64 << 30) as f64 - 21.5).abs() < 1e-9, "{by_discard:?}");
        assert_eq!(by_zeros, (1.0 / 400e6, 1.0 / 1e9));
        for discards in [true, false] {
            let (disk, wiper) = (Disk::of(4 * PIECE, zeroing), Wiper::new(discards));
            let told = RefCell::new(Vec::new());
            wiper.wipe(&disk, true, &|left| told.borrow_mut().push(left)).unwrap();
            let (first, read) = wiper.per_byte(discards);
            let told = told.borrow();
            assert_eq!(told.len(), if discards { 1 + 4 } else { 4 + 4 }, "before each piece: {told:?}");
            assert_eq!(told[0], (4 * PIECE) as f64 * (first + read));
            assert!(told.windows(2).all(|w| w[0] >= w[1]), "{told:?}");
            assert_eq!(*told.last().unwrap(), PIECE as f64 * read);
        }
    }

    /// Every piece that is read or written takes its time at the rate, the one after a piece that
    /// took long as well: no burst makes up for it.
    #[test]
    fn a_piece_that_stalled_is_not_followed_by_a_burst() {
        // 1 MiB in 25 ms.
        let (per_sec, piece) = (40 << 20, Duration::from_millis(25));
        // Pieces of the reads after a discard, and of the writes and the reads by zeros; one
        // that took longer than its time, and one that took part of it.
        for (what, discards) in [("read", true), ("read", false), ("write", false)] {
            for (stalled, took) in [(150, 150), (10, 25)].map(|(s, t)| (Duration::from_millis(s), Duration::from_millis(t))) {
                let disk = Disk { stall: Some((what, 1, stalled)), ..Disk::of(6 * PIECE, zeroing) };
                let wiper = Wiper { read_per_sec: per_sec, write_per_sec: per_sec, clock: disk.clock.clone(), ..fast(discards) };
                wiper.wipe(&disk, true, UNWATCHED).unwrap();
                // The last piece's time ends where its pass does: at the flush after the writes,
                // at the end of the wipe after the reads.
                let mut times = disk.times(what);
                times.push(if what == "write" { disk.times("flush")[0] } else { disk.clock.now() });
                assert_eq!(gaps(&times), [piece, took, piece, piece, piece, piece], "{what}, discards {discards}, stalled {stalled:?}");
            }
        }
    }

    /// The real clock sleeps: 4 pieces at 1 MiB in 25 ms take 100 ms at least.
    #[test]
    fn a_wipe_on_the_real_clock_takes_its_time() {
        let (disk, wiper) = (Disk::of(2 * PIECE, zeroing), Wiper { read_per_sec: 40 << 20, write_per_sec: 40 << 20, ..Wiper::new(false) });
        let began = Instant::now();
        wiper.wipe(&disk, true, UNWATCHED).unwrap();
        let took = began.elapsed();
        assert!(took >= Duration::from_millis(100), "{took:?}");
    }

    #[test]
    fn the_smallest_trash_is_wiped_first_and_the_one_being_wiped_before_it() {
        let lv = |name: &str, extents| Lv { name: name.into(), uuid: name.into(), tags: Default::default(), extents, segments: None, places: Default::default() };
        let report = Report {
            uuid: "vg".into(),
            tags: Default::default(),
            extent_bytes: EXTENT,
            pvs: Vec::new(),
            lvs: vec![lv("trash_000000000000000c", 30), lv("sbx_00000000000000000000000000000001", 1), lv("trash_000000000000000a", 20), lv("trash_000000000000000b", 10)],
        };
        let names = |wiping| order(&report, wiping).iter().map(|lv| lv.name.clone()).collect::<Vec<_>>();
        assert_eq!(names(None), ["trash_000000000000000b", "trash_000000000000000a", "trash_000000000000000c"]);
        assert_eq!(names(Some("trash_000000000000000c")), ["trash_000000000000000c", "trash_000000000000000b", "trash_000000000000000a"]);

        // What a Start waits for: the one being wiped by what is left of it, then the smallest.
        let watch = Watch::default();
        watch.looked(1.0 / EXTENT as f64);
        assert_eq!(watch.secs_to_wipe(&report, 1), 10.0);
        assert_eq!(watch.secs_to_wipe(&report, 11 * EXTENT), 30.0);
        assert_eq!(watch.secs_to_wipe(&report, u64::MAX), 60.0);
        watch.progress("trash_000000000000000c", 7.0);
        assert_eq!(watch.secs_to_wipe(&report, 1), 7.0);
        assert_eq!(watch.secs_to_wipe(&report, u64::MAX), 37.0);
        assert_eq!(watch.retry_after(&report, 1), 7);
        watch.ended();
        // Told to wait 5 s at least, 10 minutes at most.
        watch.looked(0.0);
        assert_eq!(watch.retry_after(&report, 1), 5);
        watch.looked(100.0 / EXTENT as f64);
        assert_eq!(watch.retry_after(&report, 1), 600);
    }

    #[test]
    fn a_wipe_that_failed_or_stalled_is_told() {
        let watch = Watch::default();
        assert_eq!(watch.fault(), None);
        watch.failed(Some("I/O error".into()));
        assert_eq!(watch.fault().as_deref(), Some("failed: I/O error"));
        watch.failed(None);
        watch.seen().alive = Instant::now() - STALLED - Duration::from_secs(1);
        assert!(watch.fault().is_some_and(|f| f.starts_with("stalled: ")), "{:?}", watch.fault());
        // A stall shows also while an earlier wipe's failure is still told.
        watch.failed(Some("I/O error".into()));
        assert!(watch.fault().is_some_and(|f| f.starts_with("stalled: ")), "{:?}", watch.fault());
        watch.progress("trash_000000000000000a", 1.0);
        assert_eq!(watch.fault().as_deref(), Some("failed: I/O error"));
        watch.failed(None);
        assert_eq!(watch.fault(), None);
    }
}
