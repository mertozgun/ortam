//! The saves on this node, one per Sandbox at a time: autosaves (ADR 0013), user Snapshots, saves
//! of a stopped disk whose Final upload failed (ADR 0015) and a Stop's Final. A save's slot is the
//! reservation of its disk: it is claimed only under the Sandbox's lock, and freed only once the
//! save no longer reads the disk (`AutosaveSlot::hold_until`). Whatever changes the disk cancels
//! the slot under that lock and waits for it to be free.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use crate::save_clock::{Expired, SaveClock};
use tokio::sync::Notify;
use tokio::time::Instant;
use uuid::Uuid;

/// What a slot's save is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaveKind {
    Autosave,
    Snapshot,
    /// The save of a stopped disk (ADR 0015).
    AtRest,
    /// A Stop's Final save.
    Final,
}

#[derive(Clone, Default)]
/// Per Sandbox, its save in flight.
pub struct AutosaveSlots(Arc<Mutex<BTreeMap<Uuid, InFlight>>>);

struct InFlight {
    kind: SaveKind,
    /// The run (epoch, generation) whose disk it saves.
    of: (i64, i64),
    cancel: Arc<Cancelled>,
    /// Cancels a running save's lane, with the slot: whether it is cancelled (not committed).
    lane: Option<Box<dyn Fn() -> bool + Send + Sync>>,
}

/// A slot's cancel: once set it stays set, and whoever waits for it wakes.
#[derive(Default)]
struct Cancelled {
    flag: AtomicBool,
    woken: Notify,
}

/// Held for the length of one save; dropping it frees the Sandbox's slot.
pub struct AutosaveSlot {
    slots: AutosaveSlots,
    sandbox_id: Uuid,
    cancel: Arc<Cancelled>,
}

impl AutosaveSlots {
    /// Claims the Sandbox's slot for a save of the disk of run `of`, or `None` when a save of it
    /// is in flight. The caller holds the Sandbox's lock.
    pub fn begin(&self, sandbox_id: Uuid, kind: SaveKind, of: (i64, i64)) -> Option<AutosaveSlot> {
        let mut slots = self.0.lock().unwrap();
        if slots.contains_key(&sandbox_id) {
            return None;
        }
        let cancel = Arc::new(Cancelled::default());
        slots.insert(sandbox_id, InFlight { kind, of, cancel: cancel.clone(), lane: None });
        Some(AutosaveSlot { slots: self.clone(), sandbox_id, cancel })
    }

    /// What is in flight for the Sandbox: its kind, its run and whether it was cancelled.
    pub fn in_flight(&self, sandbox_id: Uuid) -> Option<(SaveKind, (i64, i64), bool)> {
        self.0.lock().unwrap().get(&sandbox_id).map(|f| (f.kind, f.of, f.cancel.flag.load(SeqCst)))
    }

    /// The Sandboxes with a save in flight.
    pub fn sandboxes(&self) -> Vec<Uuid> {
        self.0.lock().unwrap().keys().copied().collect()
    }

    /// Cancels the Sandbox's save in flight, whatever its run (a restore fence's).
    pub fn cancel(&self, sandbox_id: Uuid) {
        if let Some(f) = self.0.lock().unwrap().get(&sandbox_id) {
            f.set();
        }
    }

    /// Cancels the Sandbox's save in flight if it is the one `save` is the cancel of: a later save
    /// in its slot is left alone.
    pub fn cancel_this(&self, sandbox_id: Uuid, save: &SlotCancel) {
        if let Some(f) = self.0.lock().unwrap().get(&sandbox_id).filter(|f| Arc::ptr_eq(&f.cancel, &save.0)) {
            f.set();
        }
    }

    /// The same, only for a save of a run at most `at_most`: a request about an older run leaves
    /// the save of a newer one alone.
    pub fn cancel_at_most(&self, sandbox_id: Uuid, at_most: (i64, i64)) {
        if let Some(f) = self.0.lock().unwrap().get(&sandbox_id).filter(|f| f.of <= at_most) {
            f.set();
        }
    }

    /// Cancels an autosave of run `of` (not a Snapshot, nor a save of a stopped disk). `None`:
    /// nothing in flight; else whether it was such an autosave.
    pub fn cancel_autosave_of(&self, sandbox_id: Uuid, of: (i64, i64)) -> Option<bool> {
        let slots = self.0.lock().unwrap();
        let f = slots.get(&sandbox_id)?;
        let theirs = f.kind == SaveKind::Autosave && f.of == of;
        if theirs {
            f.set();
        }
        Some(theirs)
    }

    /// Until the Sandbox's slot is free, or `until`: whether it is.
    pub async fn wait_free(&self, sandbox_id: Uuid, until: Instant) -> bool {
        loop {
            if !self.0.lock().unwrap().contains_key(&sandbox_id) {
                return true;
            }
            if Instant::now() >= until {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

impl InFlight {
    /// A save committed on its lane before this cancel is not cancelled: it records.
    fn set(&self) {
        if self.lane.as_ref().is_none_or(|lane| lane()) {
            self.cancel.set();
        }
    }
}

impl Cancelled {
    fn set(&self) {
        self.flag.store(true, SeqCst);
        self.woken.notify_waiters();
    }
}

/// A slot's cancel, to wait for apart from the slot.
#[derive(Clone)]
pub struct SlotCancel(Arc<Cancelled>);

impl SlotCancel {
    /// Completes once the save has been cancelled; at once if it was already.
    pub async fn cancelled(&self) {
        let woken = self.0.woken.notified();
        tokio::pin!(woken);
        woken.as_mut().enable();
        if !self.0.flag.load(SeqCst) {
            woken.await;
        }
    }
}

impl AutosaveSlot {
    /// Completes once this save has been cancelled; at once if it was already.
    pub async fn cancelled(&self) {
        self.cancel_handle().cancelled().await;
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.flag.load(SeqCst)
    }

    pub fn cancel_handle(&self) -> SlotCancel {
        SlotCancel(self.cancel.clone())
    }

    /// How to set the lane cancel of the running save in this slot: a cancel of the slot sets it
    /// from now on, and one that came before sets it at once. Replaces the one attached before.
    pub fn attach(&self, lane: impl Fn() -> bool + Send + Sync + 'static) {
        let mut slots = self.slots.0.lock().unwrap();
        if self.cancel.flag.load(SeqCst) {
            lane();
        }
        if let Some(f) = slots.get_mut(&self.sandbox_id) {
            f.lane = Some(Box::new(lane));
        }
    }

    /// Frees the slot only once `done` completes (the save's last reading of the disk ended), in
    /// the background: the answer need not wait for a read stuck in a drive, the reservation does.
    pub fn hold_until(self, done: impl Future<Output = ()> + Send + 'static) {
        tokio::spawn(async move {
            done.await;
            drop(self);
        });
    }
}

/// Why an autosave's upload was dropped before it finished.
#[derive(Debug, PartialEq, Eq)]
pub enum UploadStopped {
    /// A Stop, Snapshot or Delete for the Sandbox arrived.
    Cancelled,
    /// The save's clock gave up: it stalled, or its ceiling came (Control is about to stop waiting).
    GaveUp(Expired),
}

impl AutosaveSlot {
    /// Runs `upload` to its end, or drops it as soon as this autosave is cancelled or `clock`
    /// gives up. Dropping the upload stops it.
    pub async fn run<T>(
        &self,
        clock: &SaveClock,
        upload: impl Future<Output = T>,
    ) -> Result<T, UploadStopped> {
        // A cancel or the clock that came in the same poll as the upload's end wins.
        tokio::select! {
            biased;
            () = self.cancelled() => Err(UploadStopped::Cancelled),
            expired = clock.expired() => Err(UploadStopped::GaveUp(expired)),
            done = upload => Ok(done),
        }
    }
}

impl Drop for AutosaveSlot {
    fn drop(&mut self) {
        self.slots.0.lock().unwrap().remove(&self.sandbox_id);
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// A cancel of one save never reaches a later save in the Sandbox's slot.
    #[test]
    fn a_cancel_of_a_save_leaves_the_save_after_it_alone() {
        let (slots, id) = (AutosaveSlots::default(), Uuid::from_u128(1));
        let first = slots.begin(id, SaveKind::Snapshot, (1, 1)).unwrap();
        let of_first = first.cancel_handle();
        drop(first);
        let later = slots.begin(id, SaveKind::Autosave, (1, 1)).unwrap();
        slots.cancel_this(id, &of_first);
        assert!(!later.is_cancelled());
        slots.cancel_this(id, &later.cancel_handle());
        assert!(later.is_cancelled());
    }

    #[test]
    fn one_autosave_per_sandbox_until_the_slot_is_dropped() {
        let slots = AutosaveSlots::default();
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let first = slots.begin(a, SaveKind::Autosave, (1, 1)).expect("first autosave for a Sandbox starts");
        assert!(slots.begin(a, SaveKind::Autosave, (1, 1)).is_none(), "second autosave for the same Sandbox must be refused");
        assert!(slots.begin(b, SaveKind::Autosave, (1, 1)).is_some(), "another Sandbox is not affected");
        drop(first);
        assert!(slots.begin(a, SaveKind::Autosave, (1, 1)).is_some(), "the slot frees when the autosave ends");
    }

    #[tokio::test]
    async fn a_cancel_at_most_a_run_leaves_a_newer_runs_save_alone() {
        let (slots, id) = (AutosaveSlots::default(), Uuid::new_v4());
        let slot = slots.begin(id, SaveKind::Autosave, (1, 4)).unwrap();
        slots.cancel_at_most(id, (1, 3));
        assert!(tokio::time::timeout(Duration::from_millis(50), slot.cancelled()).await.is_err(), "a save of run 4 is not cancelled for run 3");
        slots.cancel_at_most(id, (1, 4));
        tokio::time::timeout(Duration::from_secs(1), slot.cancelled()).await.expect("a save of run 4 is cancelled for run 4");
    }

    /// A cancel stays set: it is seen however often, and a lane cancel attached after it is set at
    /// once; one attached before is set by it.
    #[tokio::test]
    async fn a_cancel_stays_and_reaches_the_lane_attached_before_or_after() {
        let (slots, id) = (AutosaveSlots::default(), Uuid::new_v4());
        let slot = slots.begin(id, SaveKind::Autosave, (1, 1)).unwrap();
        let before = Arc::new(AtomicBool::new(false));
        let lane = before.clone();
        slot.attach(move || { lane.store(true, Ordering::SeqCst); true });
        slots.cancel(id);
        assert!(before.load(Ordering::SeqCst) && slot.is_cancelled());
        for _ in 0..2 {
            tokio::time::timeout(Duration::from_millis(50), slot.cancelled()).await.expect("a cancel is seen every time");
        }
        let after = Arc::new(AtomicBool::new(false));
        let lane = after.clone();
        slot.attach(move || { lane.store(true, Ordering::SeqCst); true });
        assert!(after.load(Ordering::SeqCst), "a lane attached after the cancel is set at once");
        assert_eq!(slots.in_flight(id), Some((SaveKind::Autosave, (1, 1), true)));
    }

    /// A Snapshot cancels only an autosave of its own run.
    #[test]
    fn a_snapshot_cancels_only_an_autosave_of_its_run() {
        let (slots, id) = (AutosaveSlots::default(), Uuid::new_v4());
        let other = slots.begin(id, SaveKind::AtRest, (1, 3)).unwrap();
        assert_eq!(slots.cancel_autosave_of(id, (1, 3)), Some(false));
        assert!(!other.is_cancelled());
        drop(other);
        let older = slots.begin(id, SaveKind::Autosave, (1, 2)).unwrap();
        assert_eq!(slots.cancel_autosave_of(id, (1, 3)), Some(false));
        assert!(!older.is_cancelled());
        drop(older);
        let theirs = slots.begin(id, SaveKind::Autosave, (1, 3)).unwrap();
        assert_eq!(slots.cancel_autosave_of(id, (1, 3)), Some(true));
        assert!(theirs.is_cancelled());
        drop(theirs);
        assert_eq!(slots.cancel_autosave_of(id, (1, 3)), None);
    }

    /// A slot handed over stays taken until what it waits for is done, then is free.
    #[tokio::test]
    async fn a_slot_held_until_its_reading_ends_is_free_only_then() {
        let (slots, id) = (AutosaveSlots::default(), Uuid::new_v4());
        let slot = slots.begin(id, SaveKind::AtRest, (1, 3)).unwrap();
        let (done, reading_ended) = tokio::sync::oneshot::channel::<()>();
        slot.hold_until(async move {
            let _ = reading_ended.await;
        });
        assert!(!slots.wait_free(id, Instant::now() + Duration::from_millis(100)).await, "freed while still read");
        assert!(slots.begin(id, SaveKind::AtRest, (1, 3)).is_none());
        done.send(()).unwrap();
        assert!(slots.wait_free(id, Instant::now() + Duration::from_secs(1)).await);
    }

    #[tokio::test]
    async fn cancel_reaches_a_waiting_autosave_and_one_that_waits_later() {
        let slots = AutosaveSlots::default();
        let id = Uuid::from_u128(7);

        // Cancelled while it waits (the upload is running).
        let slot = slots.begin(id, SaveKind::Autosave, (1, 1)).unwrap();
        let canceller = slots.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            canceller.cancel(id);
        });
        tokio::time::timeout(Duration::from_secs(2), slot.cancelled())
            .await
            .expect("cancel must reach an autosave that is waiting");
        drop(slot);

        // Cancelled before it waits (during the pause): still seen.
        let slot = slots.begin(id, SaveKind::Autosave, (1, 1)).unwrap();
        slots.cancel(id);
        tokio::time::timeout(Duration::from_secs(2), slot.cancelled())
            .await
            .expect("cancel must not be lost when it arrives before the upload starts");
        drop(slot);

        // A cancel for a finished autosave does not hit the next one, and a cancel for another
        // Sandbox does not hit this one.
        slots.cancel(id);
        let slot = slots.begin(id, SaveKind::Autosave, (1, 1)).unwrap();
        slots.cancel(Uuid::from_u128(8));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), slot.cancelled())
                .await
                .is_err(),
            "an autosave must not see a cancel that was not for it"
        );
    }

    /// Sets its flag when dropped, to show an upload future was really dropped.
    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn upload_runs_to_its_end_or_is_dropped_on_cancel_and_when_its_clock_gives_up() {
        let slots = AutosaveSlots::default();
        let id = Uuid::from_u128(9);
        let never_ending_upload = |dropped: &Arc<AtomicBool>| {
            let flag = DropFlag(dropped.clone());
            async move {
                let _flag = flag;
                std::future::pending::<()>().await;
            }
        };

        let long = SaveClock::with(Instant::now(), Duration::from_secs(60), Duration::from_secs(600));
        let slot = slots.begin(id, SaveKind::Autosave, (1, 1)).unwrap();
        assert_eq!(slot.run(&long, async { 7 }).await, Ok(7));

        let dropped = Arc::new(AtomicBool::new(false));
        let canceller = slots.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            canceller.cancel(id);
        });
        let stopped = slot.run(&long, never_ending_upload(&dropped)).await;
        assert_eq!(stopped, Err(UploadStopped::Cancelled));
        assert!(dropped.load(Ordering::SeqCst), "a cancelled upload must be dropped");

        // A cancel stays: a later run of a cancelled save is cancelled at once.
        let dropped = Arc::new(AtomicBool::new(false));
        assert_eq!(slot.run(&long, never_ending_upload(&dropped)).await, Err(UploadStopped::Cancelled));
        drop(slot);

        let slot = slots.begin(id, SaveKind::Autosave, (1, 1)).unwrap();
        let dropped = Arc::new(AtomicBool::new(false));
        let stalls = SaveClock::with(Instant::now(), Duration::from_millis(20), Duration::from_secs(600));
        let stopped = slot.run(&stalls, never_ending_upload(&dropped)).await;
        assert_eq!(stopped, Err(UploadStopped::GaveUp(Expired::Stalled)));
        assert!(dropped.load(Ordering::SeqCst), "an upload whose save stalled must be dropped");
    }

}
