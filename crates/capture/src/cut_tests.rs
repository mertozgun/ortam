//! Against a device whose guest writes, and that `ortam-resume` resumes, before any call a cut makes.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::table::Segments;

const EXTENTS: u64 = 3;
/// Blocks of one extent: the exhaustive test puts its writes in different extents, whose words are taken at different
/// calls.
const EXTENT_BLOCKS: u64 = crate::table::EXTENT_WORDS as u64 * 64;
type Marks = [[u64; crate::table::EXTENT_WORDS]; EXTENTS as usize];

/// A call of the fake for word `index` is a place where an event can happen.
fn stepped(index: usize) -> bool {
    matches!(index % crate::table::EXTENT_WORDS, 0) || index % crate::table::EXTENT_WORDS == crate::table::EXTENT_WORDS - 1
}

/// Word `index` of the disk's marks.
fn word(marks: &mut Marks, index: usize) -> &mut u64 {
    &mut marks[index / crate::table::EXTENT_WORDS][index % crate::table::EXTENT_WORDS]
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Event {
    /// Accounted, counted by the marker, marked, ended: all at once.
    Write(u64),
    /// Accounted only; `Step` takes it to the next of these, and so does a drain.
    Begin(u64),
    Step,
    /// Somebody else resumes the device: half of it (writes go on, the flag still says suspended), or whole.
    HalfResume,
    Resume,
}

#[derive(Default)]
struct State {
    suspended: bool,
    blocked: bool,
    inactive: bool,
    moved: bool,
    other_table: bool,
    asleep: bool,
    /// `ortam-resume` took the hold over; still acts on an earlier one.
    taken: bool,
    busy: bool,
    /// How long a hold lasts, besides its calls.
    slow: Duration,
    open: i32,
    /// The block and the steps done.
    in_flight: Vec<(u64, u8)>,
    /// What the disk was at each question for its statistics.
    seen: Vec<BTreeMap<u64, u64>>,
    stat: u64,
    sectors: u64,
    lost: u64,
    marks: Marks,
    /// The disk: how often each block was written.
    content: BTreeMap<u64, u64>,
    waiting: Vec<u64>,
    /// What happens before call number `n`.
    events: Vec<(usize, Event)>,
    call: usize,
    calls: Vec<&'static str>,
    resumed_by_us: usize,
    fails: Option<&'static str>,
    loaded_while_held: bool,
    /// `iostats` switched off: nothing is accounted.
    stats_off: bool,
    /// The kernel's sum of per-CPU counts in flight can miss one (a read that begins and ends on two CPUs).
    in_flight_hidden: bool,
    /// A program built with plain atomics: the marks can be seen before the count.
    marks_first: bool,
    /// Writes the program does not see (the kernel skipped it): accounted and written, never counted or marked.
    missed: Vec<u64>,
}

impl State {
    fn advance(&mut self) {
        for i in 0..self.in_flight.len() {
            let (block, step) = &mut self.in_flight[i];
            *step += 1;
            let (count, mark) = if self.marks_first { (2, 1) } else { (1, 2) };
            match *step {
                _ if self.missed.contains(block) && *step < 3 => {}
                s if s == count => self.sectors += crate::table::BLOCK_SECTORS,
                s if s == mark => *word(&mut self.marks, (*block / 64) as usize) |= 1 << (*block % 64),
                _ => {
                    *self.content.entry(*block).or_default() += 1;
                    self.stat += crate::table::BLOCK_SECTORS;
                }
            }
        }
        self.in_flight.retain(|(_, step)| *step < 3);
    }
    fn drain(&mut self) {
        while !self.in_flight.is_empty() {
            self.advance();
        }
    }
    fn event(&mut self, event: Event) {
        match event {
            Event::Write(b) | Event::Begin(b) if self.blocked => self.waiting.push(b),
            Event::Write(b) => {
                self.in_flight.push((b, 0));
                self.drain();
            }
            Event::Begin(b) => self.in_flight.push((b, 0)),
            Event::Step => self.advance(),
            Event::HalfResume | Event::Resume => {
                self.blocked = false;
                self.in_flight.extend(self.waiting.drain(..).map(|b| (b, 0)));
                self.suspended &= event == Event::HalfResume;
            }
        }
    }
    fn step(&mut self, what: &'static str) -> io::Result<()> {
        let now = self.call;
        self.call += 1;
        self.calls.push(what);
        for (_, event) in self.events.iter().filter(|(at, _)| *at == now).copied().collect::<Vec<_>>() {
            self.event(event);
        }
        if self.fails == Some(what) { Err(io::Error::other("told to fail")) } else { Ok(()) }
    }
}

#[derive(Default, Clone)]
struct Fake(Arc<FakeState>);
#[derive(Default)]
struct FakeState(RefCell<State>);
// SAFETY: these tests have one thread.
unsafe impl Sync for FakeState {}

impl Fake {
    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.0.0.borrow_mut())
    }
    fn events(&self, events: &[(usize, Event)]) {
        self.with(|s| (s.call, s.calls, s.events) = (0, Vec::new(), events.to_vec()));
    }
    fn write(&self, block: u64) {
        self.with(|s| s.event(Event::Write(block)));
    }
}

impl Device for Fake {
    fn note(&mut self) -> io::Result<(Segments, Status)> {
        Ok((self.table()?, self.with(|s| Status { major: 253, minor: 7, open_count: s.open, suspended: s.suspended, inactive: s.inactive })))
    }
    fn table(&self) -> io::Result<Segments> {
        self.with(|s| s.step("table"))?;
        let at = if self.with(|s| s.other_table) { "8:0 8192" } else { "8:0 0" };
        Segments::parse([(0, EXTENTS * 8192, "linear", at)])
    }
    fn status(&self) -> io::Result<Status> {
        self.with(|s| s.step("status"))?;
        Ok(self.with(|s| Status { major: 253, minor: 7 + u32::from(s.moved), open_count: s.open, suspended: s.suspended, inactive: s.inactive }))
    }
    fn suspend(&self) -> io::Result<()> {
        if self.with(|s| s.busy) {
            return Err(io::ErrorKind::ResourceBusy.into());
        }
        self.with(|s| s.step("suspend"))?;
        std::thread::sleep(self.with(|s| s.slow));
        self.with(|s| {
            s.blocked = true;
            s.inactive |= s.loaded_while_held;
            s.drain();
            s.suspended = true;
        });
        Ok(())
    }
    fn kept(&self) -> bool {
        let _ = self.with(|s| s.step("kept"));
        self.with(|s| !s.taken)
    }
    fn resume(&self) -> io::Result<()> {
        self.with(|s| s.step("resume"))?;
        self.with(|s| {
            s.resumed_by_us += 1;
            s.inactive = false;
            s.event(Event::Resume);
        });
        Ok(())
    }
    fn stat(&self) -> io::Result<Stat> {
        self.with(|s| {
            s.seen.push(s.content.clone());
            s.step("stat")
        })?;
        Ok(self.with(|s| if s.stats_off { Stat { in_flight: 0, sectors: 0 } } else { Stat { in_flight: if s.in_flight_hidden { 0 } else { s.in_flight.len() as u64 }, sectors: s.stat } }))
    }
    fn counted(&self) -> Counted {
        let _ = self.with(|s| s.step("counted"));
        self.with(|s| Counted { sectors: s.sectors, lost: s.lost })
    }
    // Somebody else's write lands before the first and the last word of each extent, not between every two words:
    // the cut does the same for each word, and a call per word would make the exhaustive test 16 times longer
    // squared. The test's writes are in such words.
    fn peek(&self, index: usize) -> u64 {
        if stepped(index) {
            let _ = self.with(|s| s.step("peek"));
        }
        self.with(|s| *word(&mut s.marks, index))
    }
    fn take(&self, index: usize) -> u64 {
        if stepped(index) {
            let _ = self.with(|s| s.step("take"));
        }
        self.with(|s| std::mem::take(word(&mut s.marks, index)))
    }
    fn poller_is_awake(&self) -> bool {
        self.with(|s| !s.asleep)
    }
    fn flush(&self) -> io::Result<()> {
        assert!(self.with(|s| !s.suspended), "a flush of a suspended disk waits for ever");
        if self.with(|s| s.busy) {
            return Err(io::ErrorKind::ResourceBusy.into());
        }
        self.with(|s| s.step("flush"))
    }
    fn view(&self, _: &Arc<Segments>) -> View {
        unreachable!()
    }
}

/// The staged copy of the disk.
struct Copier {
    fake: Fake,
    image: BTreeMap<u64, u64>,
    fits: bool,
    ends: bool,
    error: bool,
}
impl Copier {
    fn copy(&mut self, blocks: &Blocks) {
        for b in blocks.iter() {
            let _ = self.fake.with(|s| s.step("copy"));
            self.image.insert(b, self.fake.with(|s| s.content.get(&b).copied().unwrap_or(0)));
        }
    }
}
impl LastCopy for Copier {
    fn fits(&mut self, _: &Blocks) -> bool {
        self.fits
    }
    fn start(&mut self, blocks: &Blocks) {
        self.copy(blocks);
    }
    fn done_by(&mut self, _: Instant) -> Option<io::Result<()>> {
        self.ends.then(|| if self.error { Err(io::ErrorKind::InvalidData.into()) } else { Ok(()) })
    }
}

fn disk() -> (Fake, Disk<Fake>, Copier) {
    let fake = Fake::default();
    let mut disk = Disk::new(fake.clone()).unwrap();
    disk.begin(Known::Base).unwrap();
    disk.resumed = None;
    let copier = Copier { fake: fake.clone(), image: BTreeMap::new(), fits: true, ends: true, error: false };
    (fake, disk, copier)
}
fn cut(disk: &mut Disk<Fake>, all: bool) -> Result<Vec<u64>, Refused> {
    disk.resumed = None;
    let Cut::Round { blocks, .. } = disk.settle(None).0.cut(all)? else { panic!() };
    Ok(blocks.iter().collect())
}
fn last(disk: &mut Disk<Fake>, copier: &mut Copier) -> Result<Cut, Refused> {
    disk.resumed = None;
    disk.settle(None).0.cut_and_copy(false, copier, Duration::from_millis(250))
}
const HOLD: Duration = Duration::from_millis(250);

#[test]
fn a_round_is_what_was_written_since_the_last_and_the_first_is_all() {
    let (fake, mut disk, _) = disk();
    fake.write(0);
    fake.write(63);
    fake.write(64);
    assert_eq!(cut(&mut disk, false).unwrap(), [0, 63, 64]);
    fake.write(191);
    fake.write(3 * EXTENT_BLOCKS - 1);
    assert_eq!(cut(&mut disk, false).unwrap(), [191, 3 * EXTENT_BLOCKS - 1]);
    assert_eq!(cut(&mut disk, false).unwrap(), []);
    assert_eq!(cut(&mut disk, true).unwrap(), [0, 63, 64, 191, 3 * EXTENT_BLOCKS - 1]);
    assert!(fake.with(|s| !s.suspended && s.resumed_by_us == 4));
}

#[test]
fn only_a_named_upload_clears_what_was_written_before_its_cut() {
    let (fake, mut disk, mut copier) = disk();
    let save = |disk: &mut Disk<Fake>, copier: &mut Copier, committed, target: u8| {
        disk.resumed = None;
        let (mut settled, known) = disk.settle(committed);
        let Cut::Final { cut, .. } = settled.cut_and_copy(true, copier, HOLD).unwrap() else { panic!() };
        settled.uploaded([target; 16], cut);
        known
    };
    fake.write(1);
    assert_eq!(save(&mut disk, &mut copier, None, 1), Known::Base);
    fake.write(2);
    // Control names another: the first upload never was.
    assert_eq!(save(&mut disk, &mut copier, Some([9; 16]), 2), Known::Base);
    assert_eq!(disk.since.iter().collect::<Vec<_>>(), [1, 2]);
    fake.write(3);
    assert_eq!(save(&mut disk, &mut copier, Some([2; 16]), 3), Known::RestorePoint([2; 16]));
    assert_eq!(disk.since.iter().collect::<Vec<_>>(), [3]);
    // A cut after the uploaded one: what it took is not in that upload.
    fake.write(4);
    disk.cut += 1;
    assert_eq!(disk.settle(Some([3; 16])).1, Known::RestorePoint([2; 16]));
}

/// A write that is at any step while a cut makes any call, and somebody else's resume before it. The saved point is the
/// disk as it was when it was checked last, and a write that ended later has its mark still.
#[test]
fn whatever_happens_between_two_calls_a_saved_point_is_the_disk() {
    let (fake, mut disk, mut copier) = disk();
    fake.write(5);
    fake.events(&[]);
    last(&mut disk, &mut copier).unwrap();
    let calls = fake.with(|s| s.call);
    let (mut points, mut rounds, mut refused) = (0, 0, BTreeSet::new());
    for (resume, hidden) in [None, Some(Event::HalfResume), Some(Event::Resume)].into_iter().flat_map(|r| [(r, false), (r, true)]) {
        for begin in 0..calls {
            for marked in begin..calls.min(begin + 8) {
                for counted in marked..calls.min(marked + 8) {
                    for ended in counted..=calls {
                        for (block, with_copy) in [(5, true), (2 * EXTENT_BLOCKS + 2, true), (3 * EXTENT_BLOCKS - 1, true), (5, false)] {
                            let (fake, mut disk, mut copier) = self::disk();
                            for b in [5, 6, EXTENT_BLOCKS] {
                                fake.write(b);
                            }
                            fake.with(|s| s.in_flight_hidden = hidden);
                            let mut events: Vec<_> = resume.map(|e| (begin, e)).into_iter().collect();
                            events.push((begin, Event::Begin(block)));
                            events.extend([marked, counted, ended].map(|at| (at, Event::Step)));
                            fake.events(&events);
                            let result = if with_copy { last(&mut disk, &mut copier).map(drop) } else { cut(&mut disk, false).map(drop) };
                            match result {
                                Ok(()) => {
                                    let (calls, seen) = fake.with(|s| (s.calls.clone(), s.seen.clone()));
                                    let resumed = calls.iter().position(|c| *c == "resume").unwrap();
                                    let checks = |calls: &[&str]| calls.iter().filter(|c| **c == "stat").count();
                                    let checked = &seen[seen.len() - checks(&calls)..][checks(&calls[..resumed]) - 1];
                                    if with_copy {
                                        points += 1;
                                        assert_eq!(&copier.image, checked, "{events:?}");
                                    }
                                    rounds += 1;
                                    fake.with(|s| s.drain());
                                    let (later, mut live) = fake.with(|s| (s.content.clone(), s.marks));
                                    for (b, n) in later {
                                        let mark = *word(&mut live, (b / 64) as usize) >> (b % 64) & 1 == 1;
                                        assert!(mark || checked.get(&b) == Some(&n), "block {b} lost: {events:?}");
                                    }
                                }
                                Err(Refused::Untrusted(why)) => {
                                    assert!(disk.dirty_since_boot_unknown());
                                    refused.insert(why);
                                }
                                Err(e) => panic!("{e}"),
                            }
                        }
                    }
                }
            }
        }
    }
    println!("{points} saved points, {rounds} rounds, refused: {refused:?}");
    assert!(points > 1000 && refused.len() >= 3);
}

#[test]
fn a_write_that_is_not_counted_lost_or_counted_twice_is_refused_until_a_compare() {
    for wrong in [|s: &mut State| s.stat += 8, |s: &mut State| s.sectors += 8, |s: &mut State| s.lost += 1, |s: &mut State| s.stat = 0] {
        let (fake, mut disk, mut copier) = disk();
        fake.write(1);
        cut(&mut disk, true).unwrap();
        fake.write(2);
        fake.with(wrong);
        assert!(matches!(last(&mut disk, &mut copier), Err(Refused::Untrusted(_))));
        assert!(disk.dirty_since_boot_unknown() && fake.with(|s| !s.suspended));
        // Without a cut that starts the marks over, nothing is known.
        disk.settle(None).0.known_again(Known::Base, &mut std::iter::empty());
        assert!(disk.dirty_since_boot_unknown());
        // The next cut starts over; what a compare finds is known again, with what was written meanwhile.
        fake.write(3);
        assert_eq!(cut(&mut disk, true).unwrap(), []);
        fake.write(4);
        disk.settle(None).0.known_again(Known::Base, &mut std::iter::once(100));
        assert!(!disk.dirty_since_boot_unknown());
        assert_eq!(cut(&mut disk, true).unwrap(), [4, 100]);
    }
}

#[test]
fn another_table_or_device_is_refused_before_and_after_the_hold() {
    for wrong in [|s: &mut State| s.inactive = true, |s: &mut State| s.moved = true, |s: &mut State| s.other_table = true] {
        let (fake, mut disk, _) = disk();
        fake.with(wrong);
        assert!(matches!(cut(&mut disk, true), Err(Refused::Untrusted(_))));
        assert!(fake.with(|s| !s.calls.contains(&"suspend")));
        assert!(disk.dirty_since_boot_unknown());
    }
    let (fake, mut disk, mut copier) = disk();
    copier.fits = true;
    fake.write(1);
    struct Swaps<'a>(&'a Fake);
    impl LastCopy for Swaps<'_> {
        fn fits(&mut self, _: &Blocks) -> bool {
            true
        }
        fn start(&mut self, _: &Blocks) {
            self.0.with(|s| s.other_table = true);
        }
        fn done_by(&mut self, _: Instant) -> Option<io::Result<()>> {
            Some(Ok(()))
        }
    }
    let cut = disk.settle(None).0.cut_and_copy(false, &mut Swaps(&fake), HOLD);
    assert!(matches!(cut, Err(Refused::Untrusted(_))) && disk.dirty_since_boot_unknown());
}

#[test]
fn a_refusal_that_says_nothing_of_the_marks_leaves_them() {
    let (fake, mut disk, mut copier) = disk();
    fake.write(1);
    fake.with(|s| s.asleep = true);
    assert!(matches!(cut(&mut disk, true), Err(Refused::NoPoller)));
    fake.with(|s| (s.asleep, s.suspended) = (false, true));
    assert!(matches!(cut(&mut disk, true), Err(Refused::Busy(_))));
    fake.with(|s| (s.suspended, s.fails) = (false, Some("suspend")));
    assert!(matches!(cut(&mut disk, true), Err(Refused::Io(_))));
    fake.with(|s| s.fails = None);
    copier.error = true;
    assert!(matches!(last(&mut disk, &mut copier), Err(Refused::Copy(_))));
    copier.ends = false;
    assert!(matches!(last(&mut disk, &mut copier), Ok(Cut::Round { overran: true, .. })));
    copier.fits = false;
    assert!(matches!(last(&mut disk, &mut copier), Ok(Cut::Round { overran: false, .. })));
    assert!(!disk.dirty_since_boot_unknown());
    assert_eq!(cut(&mut disk, true).unwrap(), [1]);
    assert!(fake.with(|s| !s.suspended));
}

/// Whatever else the checks say, a hold that `ortam-resume` took over is not a saved point.
#[test]
fn a_hold_ortam_resume_took_over_is_not_used() {
    for last_round in [false, true] {
        let (fake, mut disk, mut copier) = disk();
        fake.write(1);
        fake.with(|s| s.taken = true);
        let cut = if last_round { last(&mut disk, &mut copier).map(drop) } else { cut(&mut disk, false).map(drop) };
        assert!(matches!(cut, Err(Refused::Untrusted(_))) && disk.dirty_since_boot_unknown());
        let calls = fake.with(|s| s.calls.clone());
        let at = |call| calls.iter().position(|c| *c == call).unwrap();
        assert!(calls.iter().rposition(|c| *c == "peek").unwrap() < at("kept") && at("kept") < at("resume"));
        assert!(fake.with(|s| !s.suspended));
    }
}

/// A hold that was too long, or one ortam-resume still acts on: no cut, and the marks it took are the next save's.
#[test]
fn a_long_hold_is_not_used_and_its_marks_stay() {
    let (fake, mut disk, mut copier) = disk();
    fake.write(1);
    fake.with(|s| s.slow = LONGEST_HOLD + Duration::from_millis(20));
    assert!(matches!(last(&mut disk, &mut copier), Err(Refused::Busy(_))));
    // The refused cut's hold is known all the same.
    assert!(disk.last_held.is_some_and(|held| held > LONGEST_HOLD), "{:?}", disk.last_held);
    // A cut refused before it suspends the disk held nothing: the hold before is not its.
    fake.with(|s| (s.slow, s.suspended) = (Duration::ZERO, true));
    assert!(matches!(last(&mut disk, &mut copier), Err(Refused::Busy(_))));
    assert_eq!(disk.last_held, None);
    fake.with(|s| (s.suspended, s.busy) = (false, true));
    fake.write(2);
    assert!(matches!(last(&mut disk, &mut copier), Err(Refused::Busy(_))));
    assert!(fake.with(|s| !s.suspended));
    fake.with(|s| s.busy = false);
    fake.write(3);
    assert_eq!(cut(&mut disk, false).unwrap(), [2, 3]);
    assert_eq!(cut(&mut disk, true).unwrap(), [1, 2, 3]);
    assert!(!disk.dirty_since_boot_unknown());
}

#[test]
fn a_resume_that_fails_is_tried_again_and_never_a_saved_point() {
    let (fake, mut disk, mut copier) = disk();
    fake.with(|s| s.fails = Some("resume"));
    assert!(matches!(last(&mut disk, &mut copier), Err(Refused::Io(e)) if e.to_string().contains("still held")));
    // A hold whose resume failed is known all the same, at least as long as it was.
    assert!(disk.last_held.is_some());
    assert_eq!(fake.with(|s| s.calls.iter().filter(|c| **c == "resume").count()), 2);
    fake.with(|s| s.fails = Some("stat"));
    fake.with(|s| s.event(Event::Resume));
    assert!(matches!(last(&mut disk, &mut copier), Err(Refused::Untrusted(_))));
    assert!(fake.with(|s| !s.suspended) && disk.dirty_since_boot_unknown());
}

#[test]
fn a_panic_of_the_copy_resumes_the_disk() {
    let (fake, mut disk, _) = disk();
    struct Panics;
    impl LastCopy for Panics {
        fn fits(&mut self, _: &Blocks) -> bool {
            true
        }
        fn start(&mut self, _: &Blocks) {
            panic!("as the test wants")
        }
        fn done_by(&mut self, _: Instant) -> Option<io::Result<()>> {
            None
        }
    }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(disk.settle(None).0.cut_and_copy(false, &mut Panics, HOLD))));
    assert!(result.is_err() && fake.with(|s| !s.suspended));
}

#[test]
fn a_disk_found_running_starts_at_its_first_cut() {
    let fake = Fake::default();
    fake.write(1);
    let mut disk = Disk::new(fake.clone()).unwrap();
    assert!(disk.dirty_since_boot_unknown());
    assert_eq!(cut(&mut disk, true).unwrap(), []);
    fake.write(2);
    assert_eq!(cut(&mut disk, true).unwrap(), [2]);
    assert!(disk.dirty_since_boot_unknown());
}

#[test]
fn at_rest_everything_since_known_is_given_and_nothing_if_unknown() {
    let (fake, mut disk, _) = disk();
    fake.write(1);
    cut(&mut disk, true).unwrap();
    fake.write(2);
    fake.with(|s| s.open = 1);
    assert!(matches!(disk.settle(None).0.at_rest(), Err(Refused::Busy(_))));
    assert!(disk.begin(Known::Base).is_err());
    fake.with(|s| (s.open, s.suspended) = (0, true));
    assert!(matches!(disk.settle(None).0.at_rest(), Err(Refused::Busy(_))));
    assert!(disk.begin(Known::Base).is_err());
    // ortam-resume still acts on an earlier hold: not now.
    fake.with(|s| (s.suspended, s.busy) = (false, true));
    assert!(matches!(disk.settle(None).0.at_rest(), Err(Refused::Busy(_))));
    fake.with(|s| s.busy = false);
    disk.known = Known::Base;
    disk.begin(Known::Base).unwrap();
    fake.write(3);
    cut(&mut disk, true).unwrap();
    fake.write(4);
    let blocks = disk.settle(None).0.at_rest().unwrap().unwrap();
    assert_eq!(blocks.iter().collect::<Vec<_>>(), [3, 4]);
    fake.with(|s| s.in_flight.push((7, 0)));
    assert!(matches!(disk.settle(None).0.at_rest(), Err(Refused::Untrusted(_))));
    assert!(disk.settle(None).0.at_rest().unwrap().is_none());
}

#[test]
fn a_cut_that_failed_after_the_marks_were_taken_is_after_any_upload() {
    let (fake, mut disk, mut copier) = disk();
    let Cut::Final { cut, .. } = last(&mut disk, &mut copier).unwrap() else { panic!() };
    fake.write(8);
    disk.settle(None).0.at_rest().unwrap();
    disk.settle(None).0.uploaded([2; 16], cut);
    disk.settle(Some([2; 16]));
    assert_eq!(cut_of(&disk), [8]);
    let Cut::Final { cut, .. } = last(&mut disk, &mut copier).unwrap() else { panic!() };
    fake.write(9);
    copier.error = true;
    assert!(matches!(last(&mut disk, &mut copier), Err(Refused::Copy(_))));
    disk.settle(None).0.uploaded([1; 16], cut);
    disk.settle(Some([1; 16]));
    assert_eq!(cut_of(&disk), [8, 9]);
}

#[test]
fn a_disk_distrusted_by_a_compare_starts_its_marks_over() {
    let (fake, mut disk, _) = disk();
    fake.write(1);
    disk.settle(None).0.distrust();
    assert!(disk.dirty_since_boot_unknown());
    assert_eq!(cut(&mut disk, true).unwrap(), []);
    assert!(fake.with(|s| s.calls.iter().filter(|c| **c == "table").count()) >= 3);
}

/// A view of a distrusted disk is of its table as it is when the save begins, never of the one noted before.
#[test]
fn a_view_is_of_the_table_the_disk_has_now() {
    let (fake, mut disk, _) = disk();
    fake.with(|s| s.other_table = true);
    assert!(matches!(cut(&mut disk, true), Err(Refused::Untrusted(_))));
    assert_eq!(disk.table.extents().next(), Some((8, 0, 0)));
    let noted = fake.with(|s| s.calls.iter().filter(|c| **c == "table").count());
    disk.settle(None);
    assert!(fake.with(|s| s.calls.iter().filter(|c| **c == "table").count()) > noted);
    assert_eq!(disk.table.extents().next(), Some((8, 0, 8192)));
    // The table changes after `settle` noted it, before the first cut: refused, not noted again quietly.
    let (mut settled, _) = disk.settle(None);
    fake.with(|s| s.other_table = false);
    assert!(matches!(settled.cut(true), Err(Refused::Untrusted(_))));
    fake.with(|s| s.fails = Some("table"));
    disk.settle(None).0.distrust();
    disk.settle(None);
    assert_eq!(disk.table.bytes(), 0);
}

#[test]
fn an_upload_is_named_once() {
    let (fake, mut disk, mut copier) = disk();
    fake.write(1);
    let Cut::Final { cut, .. } = last(&mut disk, &mut copier).unwrap() else { panic!() };
    disk.settle(None).0.uploaded([1; 16], cut);
    disk.settle(Some([1; 16]));
    disk.settle(Some([1; 16])).0.known_again(Known::RestorePoint([1; 16]), &mut std::iter::once(3));
    fake.write(2);
    disk.settle(Some([1; 16])).0.at_rest().unwrap();
    disk.settle(Some([1; 16]));
    assert_eq!(cut_of(&disk), [2, 3]);
}

/// Until the last check ends, a resume by anyone else or a table to switch to is noticed, also if nothing was written.
#[test]
fn a_hold_that_was_not_one_is_refused() {
    for event in [Event::Resume, Event::HalfResume] {
        let (fake, mut disk, mut copier) = disk();
        fake.write(1);
        fake.events(&[]);
        last(&mut disk, &mut copier).unwrap();
        // After the last check, the hold is the cut's (`kept`): what happens later changes nothing that was checked.
        let kept = fake.with(|s| s.calls.iter().position(|c| *c == "kept").unwrap());
        let suspend = fake.with(|s| s.calls.iter().position(|c| *c == "suspend").unwrap());
        for at in suspend + 1..kept {
            fake.write(1);
            fake.events(&[(at, event)]);
            let result = last(&mut disk, &mut copier);
            assert_eq!(result.is_err(), event == Event::Resume, "{event:?} at {at}");
            let _ = cut(&mut disk, false);
            disk.settle(None).0.known_again(Known::Base, &mut std::iter::empty());
        }
    }
    let (fake, mut disk, _) = disk();
    struct Loads<'a>(&'a Fake);
    impl LastCopy for Loads<'_> {
        fn fits(&mut self, _: &Blocks) -> bool {
            true
        }
        fn start(&mut self, _: &Blocks) {
            self.0.with(|s| s.inactive = true);
        }
        fn done_by(&mut self, _: Instant) -> Option<io::Result<()>> {
            Some(Ok(()))
        }
    }
    let result = disk.settle(None).0.cut_and_copy(false, &mut Loads(&fake), HOLD);
    assert!(matches!(result, Err(Refused::Untrusted(_))));
    // Nothing is accounted any more: only the marks show what got through.
    let (fake, mut disk, mut copier) = self::disk();
    fake.with(|s| s.stats_off = true);
    fake.write(2);
    cut(&mut disk, true).unwrap_err();
    cut(&mut disk, true).unwrap();
    fake.events(&[]);
    last(&mut disk, &mut copier).unwrap();
    let take = fake.with(|s| s.calls.iter().rposition(|c| *c == "take").unwrap());
    fake.events(&[(take + 1, Event::HalfResume), (take + 1, Event::Write(9))]);
    assert!(matches!(last(&mut disk, &mut copier), Err(Refused::Untrusted(_))));
    // A write the program did not see (7.0 skips it now and then) that got through and ended: only the device's
    // own count shows it.
    cut(&mut disk, true).unwrap();
    fake.with(|s| (s.stats_off, s.missed) = (false, vec![9]));
    let _ = cut(&mut disk, true);
    cut(&mut disk, true).unwrap();
    fake.events(&[]);
    last(&mut disk, &mut copier).unwrap();
    let take = fake.with(|s| s.calls.iter().rposition(|c| *c == "take").unwrap());
    fake.events(&[(take + 1, Event::HalfResume), (take + 1, Event::Write(9))]);
    assert!(matches!(last(&mut disk, &mut copier), Err(Refused::Untrusted(_))));
    // The same, still in flight: only the count of writes in flight shows it.
    cut(&mut disk, true).unwrap();
    fake.events(&[]);
    last(&mut disk, &mut copier).unwrap();
    let take = fake.with(|s| s.calls.iter().rposition(|c| *c == "take").unwrap());
    fake.events(&[(take + 1, Event::HalfResume), (take + 1, Event::Begin(9))]);
    assert!(matches!(last(&mut disk, &mut copier), Err(Refused::Untrusted(_))));
    // A program with plain atomics, without the device's counts: marked, not counted yet; only the marks show it.
    fake.with(|s| (s.stats_off, s.missed, s.marks_first) = (true, vec![], true));
    let _ = cut(&mut disk, true);
    cut(&mut disk, true).unwrap();
    fake.events(&[]);
    last(&mut disk, &mut copier).unwrap();
    let take = fake.with(|s| s.calls.iter().rposition(|c| *c == "take").unwrap());
    fake.events(&[(take + 1, Event::HalfResume), (take + 1, Event::Begin(9)), (take + 1, Event::Step)]);
    assert!(matches!(last(&mut disk, &mut copier), Err(Refused::Untrusted(_))));
    fake.with(|s| (s.stats_off, s.marks_first) = (true, false));
    // The same, counted and not marked yet: only the count shows it.
    cut(&mut disk, true).unwrap();
    fake.events(&[]);
    last(&mut disk, &mut copier).unwrap();
    let take = fake.with(|s| s.calls.iter().rposition(|c| *c == "take").unwrap());
    fake.events(&[(take + 1, Event::HalfResume), (take + 1, Event::Begin(9)), (take + 1, Event::Step)]);
    assert!(matches!(last(&mut disk, &mut copier), Err(Refused::Untrusted(_))));
    // Nothing is accounted, and a write got through, was marked and counted before the marks were taken.
    let (fake, mut disk, mut copier) = self::disk();
    fake.with(|s| s.stats_off = true);
    fake.write(2);
    cut(&mut disk, true).unwrap_err();
    cut(&mut disk, true).unwrap();
    fake.events(&[]);
    last(&mut disk, &mut copier).unwrap();
    let take = fake.with(|s| s.calls.iter().position(|c| *c == "take").unwrap());
    fake.events(&[(take, Event::HalfResume), (take, Event::Begin(9)), (take, Event::Step), (take, Event::Step)]);
    assert!(matches!(last(&mut disk, &mut copier), Err(Refused::Untrusted(_))));
    // Loaded before the check that follows the marks, and gone (cleared by a resume) after it.
    let (fake, mut disk, _) = self::disk();
    fake.write(1);
    fake.with(|s| s.loaded_while_held = true);
    assert!(matches!(cut(&mut disk, true), Err(Refused::Untrusted(_))));
}

fn cut_of(disk: &Disk<Fake>) -> Vec<u64> {
    disk.since.iter().collect()
}

#[test]
fn at_rest_a_write_or_a_new_table_while_the_marks_are_taken_is_refused() {
    let (fake, mut disk, _) = disk();
    fake.write(1);
    fake.events(&[]);
    disk.settle(None).0.at_rest().unwrap();
    let take = fake.with(|s| s.calls.iter().position(|c| *c == "take").unwrap());
    fake.events(&[(take, Event::Write(70))]);
    assert!(matches!(disk.settle(None).0.at_rest(), Err(Refused::Untrusted(_))));
    // Distrusted; `settle` noted its table; a table that changes after that is refused, not noted again.
    let (settled, _) = disk.settle(None);
    fake.with(|s| s.other_table = true);
    assert!(matches!(settled.at_rest(), Err(Refused::Untrusted(_))));
}

#[test]
fn cuts_of_a_disk_are_100_ms_apart() {
    let (_fake, mut disk, _) = disk();
    cut(&mut disk, true).unwrap();
    let first = Instant::now();
    disk.settle(None).0.cut(false).unwrap();
    assert!(first.elapsed() >= Duration::from_millis(95));
}
