//! One save of a running disk, on its lane's thread (ADR 0025, point 7): the first cut and its
//! whole slots, the plan and its moves, rounds until a last one, the upload from the lane.

use crate::save_clock::Moved;
use super::copy::{Bits, Cancel, Drives, LaneSource, Last, Pool, Rate, SLOT, SLOT_BLOCKS, Stage};
use ortam_capture::cut::{Cut, Device, Disk, Known, Refused, Settled};
use ortam_capture::guard::boot_ms;
use ortam_capture::table::Segments;
use ortam_storage::{Digests, RootManifest, SavePlan};
use std::fs::File;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::SeqCst};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// The longest the writes of a disk wait for the copy of its last changes, once they drained.
pub const HOLD: Duration = Duration::from_millis(250);
pub(super) const EARLY_BUDGET: Duration = Duration::from_millis(15);
pub(super) const LATE_BUDGET: Duration = Duration::from_millis(100);
const LAST_ROUND: u32 = 12;
/// Optional moves are dropped this long after the required ones are staged.
const OPTIONAL_TIME: Duration = Duration::from_secs(30);
const MOST_OPTIONAL: usize = 1024;
/// Optional moves are staged in plan order, this many at a time, so that what is staged when
/// time runs out is a prefix of the plan's list.
const OPTIONAL_BATCH: usize = 64;
/// A save's rate, given back to its lane, for saves on the same drives, when the save ends.
struct KeptRate<'a>(&'a Pool, &'a Drives, Rate);

impl Drop for KeptRate<'_> {
    fn drop(&mut self) {
        self.0.keep_rate(self.1, self.2);
    }
}

/// An ordinary copy, waited for, and what it teaches of the rate.
fn measured(pool: &Pool, stage: &Stage, rate: &mut Rate) -> std::io::Result<()> {
    let before = stage.done();
    pool.copy(stage)?;
    rate.learn(before, stage.done());
    Ok(())
}

/// What a save of a running disk needs of the node. Whatever starts a process or touches a
/// file runs off the lane's thread, whose stack a child would not have.
pub trait Env {
    type Uploaded;
    fn digests(&self, restore_point: Uuid, slots: u32) -> Option<Digests>;
    fn base_digests(&self) -> anyhow::Result<Digests>;
    fn prev_manifest(&self) -> anyhow::Result<Option<RootManifest>>;
    fn sync_guest(&self);
    /// Sectors the disk wrote and discarded so far, if they can be read.
    fn written(&self) -> Option<u64>;
    fn upload(&self, source: Arc<LaneSource>, plan: SavePlan, prev: Option<&RootManifest>) -> anyhow::Result<Self::Uploaded>;
    /// No fence overtook the save.
    fn fence(&self) -> Result<(), Refusal>;
    /// A cut held the disk this long, and what came of it: told as it happens, whatever comes of
    /// the save (a log line of the node's).
    fn held(&self, held: Duration, cut: &Result<Cut, Refused>);
    /// A last copy ended: told after the copies did, whatever came of the cut.
    fn last_copy(&self, copied: LastCopied);
    fn write_digests(&self, digests: Digests) -> anyhow::Result<()>;
}

pub struct Ask {
    /// The restore point Control names.
    pub committed: Option<Uuid>,
    pub target: Uuid,
    /// The daily compare is due.
    pub audit: bool,
    /// An autosave: nothing is uploaded when nothing differs from what Control names.
    pub may_skip: bool,
    /// Control names the previous manifest: a save can build on it.
    pub has_prev: bool,
    /// The disk's size: a view of another is refused.
    pub bytes: u64,
    /// It has the one compare read of the lanes.
    pub may_compare: bool,
    /// A save that finds it must compare though it was not queued as one takes the compare read
    /// if nobody has it, or else gives its lane back and queues again as a compare.
    pub reserve_compare: Box<dyn Fn() -> bool + Send + Sync>,
}

/// Where a save stands, for the queue, status and deadlines by progress.
#[derive(Default)]
pub struct Progress {
    pub rounds: AtomicU32,
    pub staged_bytes: AtomicU64,
    /// Reads all of its disk now.
    pub comparing: AtomicBool,
    /// Uploads now (the node's `uploading` figure).
    pub uploading: AtomicBool,
    /// Its upload began: no Snapshot bumps it any more, also once the upload ended.
    pub upload_began: AtomicBool,
    /// Its upload ended because the save was cancelled.
    pub cancelled_in_upload: AtomicBool,
    /// Boot milliseconds when a cut of this save began; 0: none under way.
    pub cutting_since: AtomicU64,
}

#[derive(Debug, Default)]
pub struct Report {
    /// The longest any cut held the disk's writes, also a cut that was then refused.
    pub pause: Duration,
    /// Cuts made.
    pub rounds: u32,
    pub staged_bytes: u64,
    pub compared: bool,
    pub incremental: bool,
    pub changed_bytes: u64,
    pub upload: Duration,
    /// Sectors the disk had written right before its last cut: if that is still all, nothing
    /// was written since the saved point.
    pub written_before_cut: Option<u64>,
    /// The number of the last cut, the saved point.
    pub cut: u64,
    /// Last copies that did not end within the hold.
    pub overruns: u32,
    /// What the disk's marks are relative to when the save ended; `None` if it never settled.
    pub known: Option<Known>,
}

/// A last copy: its round, what the estimate said, the round's budget, how long it took, and
/// whether the cutter stopped waiting for it (its hold's cap).
#[derive(Clone, Copy, Debug)]
pub struct LastCopied {
    pub round: u32,
    pub estimate: Duration,
    pub budget: Duration,
    pub took: Duration,
    pub capped: bool,
}

pub enum Saved<U> {
    Uploaded(U),
    /// Nothing differs from the restore point Control names.
    Unchanged,
}

#[derive(Debug)]
pub enum Refusal {
    NotConverged,
    Untrusted(String),
    /// This slot differs from what is known though no mark accounts for it.
    Audit(u32),
    /// Cancelled, busy, or overtaken by a fence: not now, and nothing is wrong with the disk.
    Conflict(String),
    /// It must read the whole disk, and another save reads its disk now: it queues again.
    MustCompare,
    Failed(anyhow::Error),
}

impl Refusal {
    pub fn cancelled() -> Self {
        Self::Conflict("it was cancelled".into())
    }
}

impl From<Refused> for Refusal {
    fn from(refused: Refused) -> Self {
        match refused {
            Refused::Busy(_) => Self::Conflict(refused.to_string()),
            Refused::Untrusted(_) => Self::Untrusted(refused.to_string()),
            Refused::NoPoller | Refused::Io(_) | Refused::Copy(_) => Self::Failed(anyhow::anyhow!("{refused}")),
        }
    }
}

impl From<anyhow::Error> for Refusal {
    fn from(e: anyhow::Error) -> Self {
        if e.is::<CancelledWait>() || e.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::Interrupted) {
            Self::cancelled()
        } else {
            Self::Failed(e)
        }
    }
}

impl From<std::io::Error> for Refusal {
    fn from(e: std::io::Error) -> Self {
        anyhow::Error::from(e).into()
    }
}

/// A lane as a save uses it.
pub struct Lane<'a> {
    pub pool: &'a Pool,
    /// The lane's volume, open for this save, and where its bytes are.
    pub file: File,
    pub table: Arc<Segments>,
    pub cancel: Arc<Cancel>,
    pub progress: &'a Progress,
    /// [`HOLD`], but in tests.
    pub hold: Duration,
    /// What the lane learns of copies is kept for saves on the same drives.
    pub drives: &'a Drives,
    /// What the save moves, for its clock.
    pub moved: Moved,
}

/// One save. `stage` is what the lane's thread waits for before it gives the lane back.
pub fn save<E: Env, D: Device>(
    capture: &mut Disk<D>,
    lane: Lane<'_>,
    env: &E,
    ask: &Ask,
    stage: &mut Option<Arc<Stage>>,
    report: &mut Report,
) -> Result<Saved<E::Uploaded>, Refusal> {
    let named = ask.committed.map(|rp| Known::RestorePoint(*rp.as_bytes()));
    let (mut settled, known) = capture.settle(ask.committed.map(|rp| *rp.as_bytes()));
    report.known = Some(known);
    let view = settled.view();
    if view.bytes() != ask.bytes {
        return Err(Refusal::Failed(anyhow::anyhow!("the disk's table is not known now ({} bytes, not {})", view.bytes(), ask.bytes)));
    }
    let slots = u32::try_from(view.bytes().div_ceil(SLOT)).map_err(|_| anyhow::anyhow!("a disk of too many slots"))?;
    let file = ask.committed.filter(|_| ask.has_prev).and_then(|rp| env.digests(rp, slots));
    let by_marks = !ask.audit
        && match known {
            Known::RestorePoint(_) => Some(known) == named && file.is_some(),
            Known::Base => file.is_none(),
            Known::Nothing => false,
        };
    report.incremental = file.is_some();
    let (reference, compared_with) = match file {
        Some(file) => (file, named.expect("a digest file of a named restore point")),
        None => (env.base_digests()?, Known::Base),
    };
    if !by_marks && !ask.may_compare && !(ask.reserve_compare)() {
        return Err(Refusal::MustCompare);
    }
    // The daily compare keeps what is known and its marks: whatever differs must be marked. It
    // can tell that only against the digests of what is known.
    let audit = ask.audit && known == compared_with;
    report.compared = !by_marks;
    let prev = if report.incremental { env.prev_manifest()? } else { None };
    let reference = Arc::new(reference);
    let shared = Arc::new(Stage::new(view, lane.file, lane.table.clone(), reference.clone(), lane.cancel.clone(), lane.pool.busy())?.moving(lane.moved.clone()));
    *stage = Some(shared.clone());
    let stage = &*shared;
    lane.pool.set(Some(shared.clone()));
    let pool = lane.pool;
    // While its last copy holds the disk, only held last copies take turns at its drives.
    let pace = pool.pace();
    let _registered = pace.register(&stage.devices()?, stage.held_flag());

    // The first cut: a slot it names, or every slot of a compare, is read whole.
    if lane.cancel.is_set() {
        return Err(Refusal::cancelled());
    }
    lane.progress.comparing.store(!by_marks, SeqCst);
    let made = timed(lane.progress, report, || settled.cut(true));
    note_hold(env, &settled, &made, report);
    let Cut::Round { blocks, .. } = made? else {
        unreachable!("an ordinary cut is never the last");
    };
    let first = Bits::new(u64::from(slots))?;
    blocks.iter().for_each(|block| first.set(block / SLOT_BLOCKS));
    match by_marks {
        true => stage.work.or(blocks.words()),
        false => stage.work.words().iter().for_each(|word| word.store(!0, SeqCst)),
    }
    drop(blocks);
    // It begins where the lane's latest save on these drives left off, and leaves what
    // it learned however it ends.
    let mut kept = KeptRate(pool, lane.drives, pool.rate(lane.drives));
    let rate = &mut kept.2;
    measured(pool, stage, rate)?;
    lane.progress.comparing.store(false, SeqCst);
    if audit {
        let marked = |slot: u64| first.get(slot) || (0..SLOT_BLOCKS).any(|b| settled.marked_now(slot * SLOT_BLOCKS + b));
        if let Some(slot) = stage.changed.ones().find(|&slot| !marked(slot)) {
            settled.distrust();
            report.known = Some(Known::Nothing);
            return Err(Refusal::Audit(slot as u32));
        }
    } else if !by_marks {
        // Done once, and kept if the save fails later: the compare is complete.
        let mut differing = stage.changed.ones().flat_map(|slot| slot * SLOT_BLOCKS..(slot + 1) * SLOT_BLOCKS);
        settled.known_again(compared_with, &mut differing);
        report.known = Some(compared_with);
    }
    let known_now = if by_marks || audit { known } else { compared_with };
    env.sync_guest();

    let mut plan: Option<SavePlan> = None;
    let mut may_end = true;
    let (final_cut, final_empty) = 'rounds: {
        for round in 2.. {
            lane.progress.staged_bytes.store(stage.written.load(SeqCst), SeqCst);
            if lane.cancel.is_set() {
                return Err(Refusal::cancelled());
            }
            // After an overrun in the last round but one, the last could not end the save.
            if round > LAST_ROUND || round == LAST_ROUND && !may_end || stage.read.load(SeqCst) > 4 * stage.view.bytes() {
                return Err(Refusal::NotConverged);
            }
            if plan.is_none() && stage.changed.any() {
                let before = stage.done();
                plan = Some(stage_moves(stage, pool, prev.as_ref(), OPTIONAL_TIME)?);
                rate.learn(before, stage.done());
            }
            let budget = if round <= 8 { EARLY_BUDGET } else { LATE_BUDGET };
            let (mut last, before) = (Last::new(pool, stage, *rate, budget, may_end), stage.done());
            may_end = true;
            report.written_before_cut = env.written();
            let made = timed(lane.progress, report, || settled.cut_and_copy(false, &mut last, lane.hold));
            // The disk was resumed: a copy that overran goes on without going ahead of others,
            // and those that waited for the hold go on now.
            stage.hold_ended();
            pace.wake();
            note_hold(env, &settled, &made, report);
            if last.started {
                pool.wait();
                // A last copy that did some work and neither failed nor was cancelled is told:
                // from its start to when its last thread ended.
                if let (Some(began), Some(ended), Ok(())) = (last.began, stage.ended(), stage.failure()) {
                    let took = ended.saturating_duration_since(began);
                    env.last_copy(LastCopied { round, estimate: Duration::from_secs_f64(last.estimate.max(0.0)), budget, took, capped: last.ended.is_none() });
                }
                // A cut that was refused says why (untrusted, still held, too long), whatever its
                // copy did: the copy's own failure (its real error, or the cancel that stopped it)
                // stands for a cut that was made or one refused for that copy.
                if matches!(made, Ok(_) | Err(Refused::Copy(_))) {
                    stage.failure()?;
                }
                // A copy that ran whole teaches the rate; one that overran was slower than
                // expected: the next round is an ordinary one, whatever it would cost.
                if made.is_ok() {
                    rate.learn(before, stage.done());
                    may_end = !matches!(made, Ok(Cut::Round { overran: true, .. }));
                }
            }
            match made {
                Ok(Cut::Final { blocks, cut, .. }) => {
                    report.cut = cut;
                    break 'rounds (cut, blocks.count() == 0);
                }
                // Its copy ran to the end while the disk ran, as an ordinary round's copy does: a
                // block written since is marked for the next cut, before the write reaches the drive.
                Ok(Cut::Round { overran: true, .. }) => report.overruns += 1,
                // The last round's copy could not end the save.
                Ok(Cut::Round { .. }) if round == LAST_ROUND => return Err(Refusal::NotConverged),
                Ok(Cut::Round { blocks, overran: false, .. }) => {
                    stage.work.or(blocks.words());
                    measured(pool, stage, rate)?;
                }
                Err(Refused::Untrusted(why)) => {
                    report.known = Some(Known::Nothing);
                    return Err(Refusal::Untrusted(why.into()));
                }
                Err(refused) => return Err(refused.into()),
            }
        }
        unreachable!("rounds end by a last cut or a refusal")
    };
    report.staged_bytes = stage.written.load(SeqCst);
    let changed: Vec<u32> = stage.changed.ones().map(|slot| slot as u32).collect();
    report.changed_bytes = changed.len() as u64 * SLOT;
    if ask.may_skip && changed.is_empty() && final_empty && Some(known_now) == named {
        // Recorded as unchanged only if it was not cancelled first, and under the fence.
        env.fence()?;
        if !lane.cancel.commit() {
            return Err(Refusal::cancelled());
        }
        return Ok(Saved::Unchanged);
    }

    // Every slot changed in any round is stored, whatever the plan made of it.
    let mut plan = plan.unwrap_or_else(|| SavePlan::of(prev.as_ref(), &changed));
    let required = plan.required();
    changed.iter().filter(|slot| !required.contains(slot)).for_each(|&slot| plan.mark_changed(slot));
    let source = Arc::new(LaneSource { stage: shared.clone(), read: Default::default(), pace: pool.pace() });
    // A cancel that came before the upload ends the save here, not in an upload that never began.
    if lane.cancel.is_set() {
        return Err(Refusal::cancelled());
    }
    lane.progress.upload_began.store(true, SeqCst);
    lane.progress.uploading.store(true, SeqCst);
    let began = Instant::now();
    let uploaded = env.upload(source.clone(), plan, prev.as_ref());
    lane.progress.uploading.store(false, SeqCst);
    if uploaded.as_ref().err().is_some_and(|e| e.is::<CancelledWait>()) {
        lane.progress.cancelled_in_upload.store(true, SeqCst);
    }
    let uploaded = uploaded?;
    report.upload = began.elapsed();
    env.fence()?;
    // Its record goes ahead only if it was not cancelled first; a cancel after this leaves it.
    if !lane.cancel.commit() {
        return Err(Refusal::cancelled());
    }
    let read = std::mem::take(&mut *source.read.lock().unwrap());
    env.write_digests(reference.with(slots, read)?)?;
    settled.uploaded(*ask.target.as_bytes(), final_cut);
    Ok(Saved::Uploaded(uploaded))
}

/// What an `Env` wait answers when the save's cancel ended it: the cancel, not the work, ended it.
#[derive(Debug)]
pub struct CancelledWait;

impl std::fmt::Display for CancelledWait {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the save was cancelled while it waited")
    }
}

impl std::error::Error for CancelledWait {}

/// Every cut's hold counts in the save's pause and is told at once, one that was then refused too.
/// It is told after the disk is resumed, except after a resume that failed: then the disk stays held
/// until ortam-resume resumes it, within a second, whatever this thread does, and the hold told is
/// what it was at least.
fn note_hold<E: Env, D: Device>(env: &E, settled: &Settled<'_, D>, made: &Result<Cut, Refused>, report: &mut Report) {
    if let Some(held) = settled.last_held() {
        report.pause = report.pause.max(held);
        env.held(held, made);
    }
}

/// A cut, counted, and seen by whoever looks for a stuck drive while it lasts.
fn timed(progress: &Progress, report: &mut Report, cut: impl FnOnce() -> Result<Cut, Refused>) -> Result<Cut, Refused> {
    progress.cutting_since.store(boot_ms().max(1), SeqCst);
    let made = cut();
    progress.cutting_since.store(0, SeqCst);
    if made.is_ok() {
        report.rounds += 1;
        progress.rounds.store(report.rounds, SeqCst);
    }
    made
}

/// The plan, made once from the slots changed so far, and its moves staged right away: the
/// required ones, then the optional ones in plan order for at most `optional_time`; the plan
/// keeps those of them that were staged without a gap.
pub(super) fn stage_moves(stage: &Stage, pool: &Pool, prev: Option<&RootManifest>, optional_time: Duration) -> anyhow::Result<SavePlan> {
    let changed: Vec<u32> = stage.changed.ones().map(|slot| slot as u32).collect();
    let mut plan = SavePlan::of(prev, &changed);
    plan.keep_optional(MOST_OPTIONAL);
    plan.required().into_iter().map(u64::from).filter(|&slot| !stage.changed.get(slot)).for_each(|slot| stage.force.set(slot));
    pool.copy(stage)?;
    let optional: Vec<u32> = plan.optional().collect();
    stage.drop_optional_at(Some(Instant::now() + optional_time));
    for batch in optional.chunks(OPTIONAL_BATCH) {
        if stage.optional_over() {
            break;
        }
        batch.iter().for_each(|&slot| stage.force.set(u64::from(slot)));
        pool.copy(stage)?;
    }
    stage.drop_optional_at(None);
    let kept = optional.iter().take_while(|&&slot| stage.staged.get(u64::from(slot))).count();
    optional[kept..].iter().for_each(|&slot| stage.force.unset(u64::from(slot)));
    plan.keep_optional(kept);
    Ok(plan)
}
