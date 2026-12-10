//! The cut of a running disk, and what its marks are relative to.

use std::fmt;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::Uuid;
use crate::dm::Status;
use crate::marker::Counted;
use crate::pinned::Pinned;
use crate::table::{EXTENT_WORDS, Segments};
use crate::view::View;

/// Between a resume and the next suspend of a disk: the guest runs.
pub const RUNS_BETWEEN_CUTS: Duration = Duration::from_millis(100);
/// A cut that held the disk longer is not used: far from the second after which `ortam-resume` takes a hold over.
pub const LONGEST_HOLD: Duration = Duration::from_millis(700);

const CLOSES_WITHIN: Duration = Duration::from_secs(1);

/// A set of blocks (`table::BLOCK`) of one disk: block `b` is bit `b % 64` of word `b / 64`.
pub struct Blocks(Pinned);

impl Blocks {
    fn new(words: usize) -> io::Result<Self> {
        Pinned::new(words).map(Self)
    }
    fn copy(&self) -> io::Result<Self> {
        let mut to = Self::new(self.0.len())?;
        to.0.copy_from_slice(&self.0);
        Ok(to)
    }
    pub fn count(&self) -> u64 {
        self.0.iter().map(|w| u64::from(w.count_ones())).sum()
    }
    /// The words, block `b` being bit `b % 64` of word `b / 64`.
    pub fn words(&self) -> &[u64] {
        &self.0
    }
    pub fn contains(&self, block: u64) -> bool {
        self.0.get((block / 64) as usize).is_some_and(|w| w >> (block % 64) & 1 == 1)
    }
    pub fn insert(&mut self, block: u64) {
        self.0[(block / 64) as usize] |= 1 << (block % 64);
    }
    /// In ascending order. Allocates nothing.
    pub fn iter(&self) -> impl Iterator<Item = u64> + '_ {
        self.0.iter().enumerate().flat_map(|(i, word)| {
            let mut left = *word;
            std::iter::from_fn(move || {
                let bit = (left != 0).then(|| left.trailing_zeros())?;
                left &= left - 1;
                Some(i as u64 * 64 + u64::from(bit))
            })
        })
    }
}

/// What a disk's marks are relative to. In memory, like the marks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Known {
    Nothing,
    Base,
    RestorePoint(Uuid),
}

/// The copy of the last changes. `fits` and `start` are called, and `done_by` waits, while the disk is held: none of
/// them allocates, takes a lock that a copy thread takes, or waits for one longer than `done_by` is told.
pub trait LastCopy {
    fn fits(&mut self, blocks: &Blocks) -> bool;
    /// Takes what it needs of `blocks`: they are the next cut's after this one. What it writes is on pages that a
    /// `fork` elsewhere in the process does not share (`Pinned`, `Countdown`).
    fn start(&mut self, blocks: &Blocks);
    /// `None`: not ended at `deadline`. What was started goes on and is the caller's to wait for, whatever the cut
    /// answers.
    fn done_by(&mut self, deadline: Instant) -> Option<io::Result<()>>;
}

/// How long the writes of the disk were held: from before the suspend until after the resume.
pub enum Cut {
    /// The saved point: with these blocks the copy is the disk as it was at the cut.
    Final { blocks: Blocks, cut: u64, held: Duration },
    /// `overran`: the copy of these blocks was started and had not ended; it goes on after the resume, and a block
    /// written since is marked for the next cut.
    Round { blocks: Blocks, held: Duration, overran: bool },
}

#[derive(Debug)]
pub enum Refused {
    /// Nobody would resume the disk if this process ended: `ortam-resume` has not looked at its table for a second.
    NoPoller,
    /// Not cut, or cut and not used; nothing is wrong with the marks. The save ends: what a cut that was not used took
    /// is in what the next save's first cut gives (`since_known`).
    Busy(&'static str),
    Io(io::Error),
    /// The last copy failed; the disk runs, its marks are as they were.
    Copy(io::Error),
    /// The marks do not stand for what was written. `known` is nothing now.
    Untrusted(&'static str),
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoPoller => f.write_str("ortam-resume does not look after suspended disks"),
            Self::Busy(why) => write!(f, "the disk cannot be cut now: {why}"),
            Self::Io(e) => write!(f, "the disk cannot be cut: {e}"),
            Self::Copy(e) => write!(f, "the last changes were not copied: {e}"),
            Self::Untrusted(why) => write!(f, "the marks of the disk are not trusted: {why}"),
        }
    }
}
impl std::error::Error for Refused {}

/// `ResourceBusy` is `ortam-resume`'s table: no cut now.
fn refused(e: io::Error) -> Refused {
    match e.kind() {
        io::ErrorKind::ResourceBusy => Refused::Busy("ortam-resume still acts on an earlier hold, or its table is full"),
        _ => Refused::Io(e),
    }
}

/// The block device's own statistics; `in_flight` is read before the sectors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    pub in_flight: u64,
    pub sectors: u64,
}

/// The kernel, as a cut uses it. Only `note`, `table` and `view` allocate.
pub trait Device: Send {
    /// Finds the device, its statistics and the marks of its extents anew.
    fn note(&mut self) -> io::Result<(Segments, Status)>;
    fn table(&self) -> io::Result<Segments>;
    fn status(&self) -> io::Result<Status>;
    /// Tells `ortam-resume` of the hold first. `ResourceBusy`: it still acts on an earlier hold of the disk, or its
    /// table is full.
    fn suspend(&self) -> io::Result<()>;
    /// While the disk is still held, after the last check: `ortam-resume` did not take the hold over, and nothing it
    /// does from now on changes what was checked.
    fn kept(&self) -> bool;
    fn resume(&self) -> io::Result<()>;
    fn stat(&self) -> io::Result<Stat>;
    fn counted(&self) -> Counted;
    /// Word `index` of the disk's marks (`table::EXTENT_WORDS` per extent, in the table's order): read, or exchanged
    /// with none.
    fn peek(&self, index: usize) -> u64;
    fn take(&self, index: usize) -> u64;
    /// `ortam-resume` would end a hold that lasts.
    fn poller_is_awake(&self) -> bool;
    /// At rest, before the disk is the node's to give to LVM: `ortam-resume` is done with every earlier hold of it.
    fn flush(&self) -> io::Result<()>;
    fn view(&self, table: &Arc<Segments>) -> View;
}

/// What the counters were when the marks were cleared.
struct Baseline {
    stat: u64,
    counted: Counted,
}

struct Pending {
    target: Uuid,
    cut: u64,
}

/// Everything the save engine knows of how a disk is cut. There is one per disk; a save, a Stop or a Start holds it.
pub struct Disk<D: Device> {
    device: D,
    table: Arc<Segments>,
    number: (u32, u32),
    /// `None`: the marks stand for nothing until they are cleared.
    baseline: Option<Baseline>,
    known: Known,
    /// Written since `known`, as far as cuts have taken it from the marks.
    since: Blocks,
    round: Blocks,
    cut: u64,
    pending: Option<Pending>,
    resumed: Option<Instant>,
    /// How long the last cut held the disk, also one that was then refused; `None` if it did not
    /// suspend it.
    last_held: Option<Duration>,
}

/// What a hold found. No error in it was made while the disk was held.
enum Held {
    Round { overran: bool },
    Final,
    /// The marks were cleared.
    Fresh(Baseline),
}

/// Resumes the disk, whatever ends the hold.
struct Hold<'a, D: Device>(&'a D);
impl<D: Device> Hold<'_, D> {
    /// `ortam-resume` resumes it if this fails.
    fn release(self) -> io::Result<()> {
        let device = self.0;
        std::mem::forget(self);
        device.resume().or_else(|_| device.resume())
    }
}
impl<D: Device> Drop for Hold<'_, D> {
    fn drop(&mut self) {
        let _ = self.0.resume();
    }
}

impl<D: Device> Disk<D> {
    /// Its marks stand for nothing until `begin`, or the first cut.
    pub fn new(mut device: D) -> io::Result<Self> {
        let (table, status) = device.note()?;
        let words = table.extents().count() * EXTENT_WORDS;
        Ok(Self {
            device,
            number: (status.major, status.minor),
            baseline: None,
            known: Known::Nothing,
            since: Blocks::new(words)?,
            round: Blocks::new(words)?,
            table: Arc::new(table),
            cut: 0,
            pending: None,
            resumed: None,
            last_held: None,
        })
    }
    pub fn device(&self) -> &D {
        &self.device
    }

    /// Allocates nothing: it is also called while the disk is held.
    fn distrust(&mut self) {
        self.baseline = None;
        self.known = Known::Nothing;
        self.pending = None;
    }

    fn note(&mut self) -> io::Result<Status> {
        let (table, status) = self.device.note()?;
        let words = table.extents().count() * EXTENT_WORDS;
        if words != self.since.0.len() {
            (self.since, self.round) = (Blocks::new(words)?, Blocks::new(words)?);
        }
        (self.table, self.number) = (Arc::new(table), (status.major, status.minor));
        Ok(status)
    }

    /// The device is the one that was noted, with its table and nothing that would change it.
    fn as_noted(&self) -> Result<Status, Refused> {
        let status = self.device.status().map_err(Refused::Io)?;
        if (status.major, status.minor) != self.number {
            return Err(Refused::Untrusted("another device number"));
        }
        if status.inactive {
            return Err(Refused::Untrusted("a table waits for a resume"));
        }
        if self.device.table().map_err(Refused::Io)? != *self.table {
            return Err(Refused::Untrusted("another table"));
        }
        Ok(status)
    }

    /// Conservation: everything the device wrote or discarded was counted by the marker, and nothing was lost.
    fn conserved(baseline: &Baseline, stat: Stat, counted: Counted) -> Result<(), &'static str> {
        if stat.in_flight != 0 {
            return Err("writes in flight of a drained disk");
        }
        if counted.lost != baseline.counted.lost {
            return Err("a write that has no mark");
        }
        if stat.sectors.checked_sub(baseline.stat) != counted.sectors.checked_sub(baseline.counted.sectors) {
            return Err("marked and written sectors differ");
        }
        Ok(())
    }

    /// The whole cut.
    fn run(&mut self, all: bool, copy: Option<(&mut dyn LastCopy, Duration)>) -> Result<Cut, Refused> {
        self.last_held = None;
        if let Some(rest) = self.resumed.and_then(|t| RUNS_BETWEEN_CUTS.checked_sub(t.elapsed())) {
            std::thread::sleep(rest);
        }
        // A distrusted disk was noted by `settle`: a table changed since is refused below, as for any other disk.
        if self.baseline.is_none() {
            self.distrust();
            if self.table.bytes() == 0 {
                self.note().map_err(Refused::Io)?;
            }
        }
        let status = self.as_noted();
        if let Err(Refused::Untrusted(_)) = status {
            self.distrust();
        }
        if status?.suspended {
            return Err(Refused::Busy("it is suspended"));
        }
        if !self.device.poller_is_awake() {
            return Err(Refused::NoPoller);
        }
        // Every cut that may take marks has a number of its own: an upload of an earlier one clears nothing.
        self.cut += 1;
        let began = Instant::now();
        self.device.suspend().map_err(refused)?;
        let hold = Hold(&self.device);
        let mut copied = Ok(());
        let held = Self::held(&self.device, self.baseline.as_ref(), &mut self.since, &mut self.round, all, copy, &mut copied);
        let kept = self.device.kept();
        if let Err(e) = hold.release() {
            // At least this long, and still suspended, until ortam-resume resumes it: nothing more
            // is asked of it now.
            self.last_held = Some(began.elapsed());
            self.distrust();
            return Err(Refused::Io(io::Error::new(e.kind(), format!("the disk is still held: its resume failed: {e}"))));
        }
        self.resumed = Some(Instant::now());
        let held_for = began.elapsed();
        self.last_held = Some(held_for);
        let unchanged = self.as_noted();
        let held = match (held, unchanged) {
            (Err(why), _) => Err(Refused::Untrusted(why)),
            (_, Err(e)) => Err(e),
            (Ok(_), Ok(_)) if !kept => Err(Refused::Untrusted("ortam-resume ended the hold")),
            (Ok(held), Ok(_)) => Ok(held),
        };
        // A device that cannot be asked proves nothing about the marks.
        if let Err(Refused::Untrusted(_) | Refused::Io(_)) = held {
            self.distrust();
        }
        let (last, overran) = match held? {
            Held::Final => (true, false),
            Held::Round { overran } => (false, overran),
            Held::Fresh(baseline) => {
                self.baseline = Some(baseline);
                (false, false)
            }
        };
        copied.map_err(Refused::Copy)?;
        // Its marks are in `since`, for the next save's first cut.
        if held_for > LONGEST_HOLD {
            return Err(Refused::Busy("it was held for longer than 700 ms"));
        }
        let blocks = self.round.copy().map_err(Refused::Io)?;
        Ok(if last { Cut::Final { blocks, cut: self.cut, held: held_for } } else { Cut::Round { blocks, held: held_for, overran } })
    }

    /// While the disk is held: allocates nothing, writes to pinned memory and its own stack only.
    fn held(
        device: &D,
        baseline: Option<&Baseline>,
        since: &mut Blocks,
        round: &mut Blocks,
        all: bool,
        copy: Option<(&mut dyn LastCopy, Duration)>,
        copied: &mut io::Result<()>,
    ) -> Result<Held, &'static str> {
        const GONE: &str = "the device cannot be asked";
        let drained = Instant::now();
        let stat = device.stat().map_err(|_| GONE)?;
        let counted = device.counted();
        let fresh = baseline.is_none();
        if let Some(baseline) = baseline {
            Self::conserved(baseline, stat, counted)?;
        } else {
            since.0.fill(0);
        }
        for (index, (since, round)) in since.0.iter_mut().zip(round.0.iter_mut()).enumerate() {
            let taken = device.take(index);
            if fresh {
                *round = 0;
            } else {
                *since |= taken;
                *round = if all { *since } else { taken };
            }
        }
        // Nobody but a cut suspends a running disk: still suspended means suspended all the time. A resume by somebody
        // else lets writes through before it clears the flag: those are in flight, written, counted or marked here.
        let undisturbed = || {
            let now = device.stat().map_err(|_| GONE)?;
            let quiet = now == stat && now.in_flight == 0 && device.counted() == counted;
            if !quiet || (0..round.0.len()).any(|e| device.peek(e) != 0) {
                return Err("written while it was held");
            }
            match device.status().map_err(|_| GONE)? {
                Status { suspended: true, inactive: false, .. } => Ok(()),
                _ => Err("resumed, or its table replaced, while it was held"),
            }
        };
        undisturbed()?;
        if fresh {
            return Ok(Held::Fresh(Baseline { stat: stat.sectors, counted }));
        }
        let Some((copy, hold)) = copy else {
            return Ok(Held::Round { overran: false });
        };
        if !copy.fits(round) {
            return Ok(Held::Round { overran: false });
        }
        copy.start(round);
        match copy.done_by(drained + hold) {
            None => return Ok(Held::Round { overran: true }),
            Some(result) => *copied = result,
        }
        undisturbed()?;
        Ok(Held::Final)
    }

    /// Something may look into a device that was just closed (udev).
    fn at_rest_soon(&self) -> io::Result<bool> {
        let until = Instant::now() + CLOSES_WITHIN;
        loop {
            let status = self.device.status()?;
            let rest = !status.suspended && !status.inactive && status.open_count == 0;
            if rest || status.open_count == 0 || Instant::now() > until {
                return Ok(rest);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn clear(&mut self) -> io::Result<()> {
        self.baseline = None;
        let before = (self.device.stat()?, self.device.counted());
        for index in 0..self.since.0.len() {
            self.device.take(index);
        }
        self.since.0.fill(0);
        if before != (self.device.stat()?, self.device.counted()) || before.0.in_flight != 0 {
            return Err(io::Error::other("a disk that is written to is not at rest"));
        }
        self.baseline = Some(Baseline { stat: before.0.sectors, counted: before.1 });
        Ok(())
    }
}

impl<D: Device> Disk<D> {
    /// At rest, before a VM starts: the table is read, the marks are cleared, the counters noted.
    pub fn begin(&mut self, known: Known) -> io::Result<()> {
        self.distrust();
        self.note()?;
        if !self.at_rest_soon()? {
            return Err(io::Error::other("not at rest"));
        }
        self.clear()?;
        self.known = known;
        Ok(())
    }

    /// `committed` is the restore point Control names. If it is the one the last save uploaded, it is what is known
    /// now. Only with what this returns can the disk be cut, so the last upload's fate is decided first.
    pub fn settle(&mut self, committed: Option<Uuid>) -> (Settled<'_, D>, Known) {
        if let Some(pending) = self.pending.take().filter(|p| Some(p.target) == committed && p.cut == self.cut) {
            self.known = Known::RestorePoint(pending.target);
            self.since.0.fill(0);
        }
        // The view of a distrusted disk is of its table as it is now, or, if that cannot be read, of nothing.
        if self.baseline.is_none() && self.note().is_err() {
            self.table = Arc::default();
        }
        let known = self.known;
        (Settled(self), known)
    }

    /// What was written since the VM started cannot be told from the marks: the disk has to be compared.
    pub fn dirty_since_boot_unknown(&self) -> bool {
        self.known == Known::Nothing
    }
}

/// A disk whose last upload's fate is decided (`Disk::settle`): only so can it be cut.
pub struct Settled<'a, D: Device>(&'a mut Disk<D>);

impl<D: Device> Settled<'_, D> {
    /// The blocks written since the last cut; with `since_known` all that were since `known`. Refused saves and the
    /// cut that starts marks over give a set that means nothing: `known` is nothing then.
    pub fn cut(&mut self, since_known: bool) -> Result<Cut, Refused> {
        self.0.run(since_known, None)
    }
    /// How long the last cut held the disk, whatever came of it.
    pub fn last_held(&self) -> Option<Duration> {
        self.0.last_held
    }
    /// The saved point if the last changes fit: the disk is held until their copy is done, for at most `hold` after
    /// its writes have drained.
    pub fn cut_and_copy(&mut self, since_known: bool, copy: &mut dyn LastCopy, hold: Duration) -> Result<Cut, Refused> {
        self.0.run(since_known, Some((copy, hold)))
    }
    /// The disk as it was at `cut` was stored as `target`; `settle` learns whether that became the restore point.
    pub fn uploaded(self, target: Uuid, cut: u64) {
        self.0.pending = (self.0.baseline.is_some()).then_some(Pending { target, cut });
    }
    /// After a compare with `known`: the blocks of `differing` join those written since.
    pub fn known_again(&mut self, known: Known, differing: &mut dyn Iterator<Item = u64>) {
        for block in differing {
            self.0.since.insert(block);
        }
        if self.0.baseline.is_some() {
            self.0.known = known;
        }
    }
    /// Written since the last cut.
    pub fn marked_now(&self, block: u64) -> bool {
        let index = (block / 64) as usize;
        index < self.0.since.0.len() && self.0.device.peek(index) >> (block % 64) & 1 == 1
    }
    /// The disk as it is, while it runs.
    pub fn view(&self) -> View {
        self.0.device.view(&self.0.table)
    }
    /// A compare found what the marks do not account for: nothing is known, and the next cut starts them over.
    pub fn distrust(&mut self) {
        self.0.distrust();
    }
    /// Once nothing has the disk open: flushed, then the blocks written since `known`, or `None` if it is nothing.
    pub fn at_rest(self) -> Result<Option<Blocks>, Refused> {
        let disk = self.0;
        if disk.baseline.is_none() && disk.table.bytes() == 0 {
            disk.note().map_err(Refused::Io)?;
        }
        let status = disk.as_noted();
        if let Err(Refused::Untrusted(_)) = status {
            disk.distrust();
        }
        status?;
        // A flush of a suspended disk would wait for its resume.
        if !disk.at_rest_soon().map_err(Refused::Io)? {
            return Err(Refused::Busy("it is not at rest"));
        }
        disk.device.flush().map_err(refused)?;
        if !disk.at_rest_soon().map_err(Refused::Io)? {
            return Err(Refused::Busy("it is not at rest"));
        }
        disk.cut += 1;
        let Some(baseline) = disk.baseline.as_ref().map(|b| Baseline { stat: b.stat, counted: b.counted }) else {
            disk.distrust();
            return Ok(None);
        };
        let found = disk.device.stat().map(|stat| (stat, disk.device.counted()));
        let (stat, counted) = found.inspect_err(|_| disk.distrust()).map_err(Refused::Io)?;
        if let Err(why) = Disk::<D>::conserved(&baseline, stat, counted) {
            disk.distrust();
            return Err(Refused::Untrusted(why));
        }
        for (index, since) in disk.since.0.iter_mut().enumerate() {
            *since |= disk.device.take(index);
        }
        // Nothing may have written since the counters were read, nor anything changed the device.
        let still = disk.device.stat().map(|now| (now, disk.device.counted())).ok() == Some((stat, counted));
        if !still || disk.as_noted().is_err() || !disk.at_rest_soon().unwrap_or(false) {
            disk.distrust();
            return Err(Refused::Untrusted("written or changed while it was taken at rest"));
        }
        if disk.known == Known::Nothing { Ok(None) } else { disk.since.copy().map(Some).map_err(Refused::Io) }
    }
}

#[cfg(test)]
#[path = "cut_tests.rs"]
mod tests;
