//! When a save gives up (ADR 0027): once it has moved nothing for [`STALL`] while it works, or
//! at [`CEILING`] after it was asked for, whatever its progress. Every kind of save has one: an
//! autosave, a Snapshot, a Stop's, a save of a stopped disk, a promote.

use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;

/// A save that moves nothing for this long while it works has stalled.
pub const STALL: Duration = Duration::from_secs(ortam_proto::PROGRESS_STALL_SECS);
/// No save goes on longer than this after it was asked for.
pub const CEILING: Duration = Duration::from_secs(ortam_proto::PROGRESS_CEILING_SECS);
/// How often the clock looks again at the latest, as moves and waits change when it stalls.
const LOOK_EVERY: Duration = Duration::from_secs(1);

/// Why a save gave up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expired {
    Stalled,
    Ceiling,
}

impl Expired {
    /// The words of an error, a log line and a refusal.
    pub fn why(self, stall: Duration, ceiling: Duration) -> String {
        match self {
            Self::Stalled => format!("stalled: nothing moved for {} s", stall.as_secs()),
            Self::Ceiling => format!("not finished within {} s", ceiling.as_secs()),
        }
    }
}

/// Milliseconds on a clock of this process, which never goes back.
pub fn now_ms() -> u64 {
    static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    EPOCH.get_or_init(std::time::Instant::now).elapsed().as_millis() as u64
}

/// What a count of moved bytes knows.
#[derive(Default)]
struct Count {
    bytes: AtomicU64,
    /// When bytes were last added, or the count was told to start again ([`now_ms`]).
    last_ms: AtomicU64,
    /// The longest time between two of those.
    longest_ms: AtomicU64,
}

impl Count {
    fn at(ms: u64) -> Arc<Self> {
        Arc::new(Self { last_ms: AtomicU64::new(ms), ..Self::default() })
    }

    fn add(&self, bytes: u64, now: u64) {
        self.bytes.fetch_add(bytes, SeqCst);
        let before = self.last_ms.fetch_max(now, SeqCst);
        self.longest_ms.fetch_max(now.saturating_sub(before), SeqCst);
    }
}

/// Bytes a save moved: read from a disk or a lane, written to a lane, stored as an object, and
/// when. Fed by whoever moves them, from any thread; it allocates nothing and takes no lock, so
/// copy threads add to it while the cutter holds a disk. Those who wait for a turn this save
/// holds (a lane, the compare read) look at it.
#[derive(Clone)]
pub struct Moved(Arc<Count>);

impl Default for Moved {
    fn default() -> Self {
        Self(Count::at(now_ms()))
    }
}

impl Moved {
    pub fn add(&self, bytes: u64) {
        self.0.add(bytes, now_ms());
    }

    /// When bytes were last added ([`now_ms`]).
    pub fn last_ms(&self) -> u64 {
        self.0.last_ms.load(SeqCst)
    }

    /// How many bytes were added.
    pub fn bytes(&self) -> u64 {
        self.0.bytes.load(SeqCst)
    }
}

/// When what a save waits for last went on ([`now_ms`]).
pub type WentOn = Arc<dyn Fn() -> u64 + Send + Sync>;

/// What a save waits for, if anything.
enum Wait {
    /// A turn that others hold, and the latest time it went on that was seen, from when the wait
    /// began: the save goes on while they do. Kept, so that a moment in which the holders say
    /// nothing (a drive slow for a second, a turn handed on) is no stall of its own.
    On(WentOn, Arc<AtomicU64>),
    /// Something that tells no progress: only the ceiling ends it.
    Plain,
}

/// One save's clock.
pub struct SaveClock {
    received: Instant,
    stall: Duration,
    ceiling: Duration,
    moved: Moved,
    waiting: Mutex<Option<Wait>>,
}

impl SaveClock {
    /// The clock of a save asked for at `received`.
    pub fn new(received: Instant) -> Arc<Self> {
        Self::with(received, STALL, CEILING)
    }

    pub fn with(received: Instant, stall: Duration, ceiling: Duration) -> Arc<Self> {
        // It counts from when the request came.
        let came_ms = now_ms().saturating_sub(received.elapsed().as_millis() as u64);
        let moved = Moved(Count::at(came_ms));
        Arc::new(Self { received, stall, ceiling, moved, waiting: Mutex::new(None) })
    }

    pub fn moved(&self) -> &Moved {
        &self.moved
    }

    pub fn received(&self) -> Instant {
        self.received
    }

    pub fn ceiling_at(&self) -> Instant {
        self.received + self.ceiling
    }

    pub fn why(&self, expired: Expired) -> String {
        expired.why(self.stall, self.ceiling)
    }

    /// The longest the save worked without moving anything so far, the stillness under way
    /// included (waits for others not counted).
    pub fn longest_still(&self) -> Duration {
        let now = now_ms();
        let count = &self.moved.0;
        let now_still = match *self.waiting.lock().unwrap() {
            None => now.saturating_sub(count.last_ms.load(SeqCst)),
            Some(_) => 0,
        };
        Duration::from_millis(count.longest_ms.load(SeqCst).max(now_still))
    }

    /// While the guard lives the save waits for a turn that others hold (a lane, the compare
    /// read): it goes on while they do, `went_on` telling when they last went on in a way that
    /// can end this wait, and stalls as they do.
    pub fn waiting_while(self: &Arc<Self>, went_on: WentOn) -> Waiting {
        // From the save's own last progress: a wait whose holders do not move is no fresh start.
        self.wait(Wait::On(went_on, Arc::new(AtomicU64::new(self.moved.last_ms()))))
    }

    /// While the guard lives the save waits for something that tells no progress (a base image
    /// download shared with Starts): only the ceiling ends it.
    pub fn waiting(self: &Arc<Self>) -> Waiting {
        self.wait(Wait::Plain)
    }

    fn wait(self: &Arc<Self>, wait: Wait) -> Waiting {
        // The stillness before the wait counts as the save's own longest, and the wait goes on
        // from there.
        let count = &self.moved.0;
        count.longest_ms.fetch_max(now_ms().saturating_sub(count.last_ms.load(SeqCst)), SeqCst);
        *self.waiting.lock().unwrap() = Some(wait);
        Waiting { clock: self.clone(), own_before: count.last_ms.load(SeqCst), began: now_ms() }
    }

    /// When the save last went on, in [`now_ms`]; `None` while it waits for what tells no progress.
    fn went_on_ms(&self) -> Option<u64> {
        // The holders are asked without the lock: what they do is theirs.
        let (own, holders) = {
            let waiting = self.waiting.lock().unwrap();
            let own = self.moved.last_ms();
            match &*waiting {
                None => return Some(own),
                Some(Wait::Plain) => return None,
                Some(Wait::On(holders, seen)) => (own, (holders.clone(), seen.clone())),
            }
        };
        let (holders, seen) = holders;
        let theirs = holders().min(now_ms());
        Some(own.max(seen.fetch_max(theirs, SeqCst).max(theirs)))
    }

    /// Whether the save has given up by now, and why.
    pub fn expired_now(&self) -> Option<Expired> {
        if Instant::now() >= self.ceiling_at() {
            return Some(Expired::Ceiling);
        }
        let went_on = self.went_on_ms()?;
        (now_ms().saturating_sub(went_on) >= self.stall.as_millis() as u64).then_some(Expired::Stalled)
    }

    /// Ends when the save gives up. Any number of these may wait at once.
    pub async fn expired(&self) -> Expired {
        loop {
            if let Some(expired) = self.expired_now() {
                return expired;
            }
            // At the latest when it would stall if nothing moves meanwhile, and at least every
            // `LOOK_EVERY`, as moves and waits change that.
            let now = now_ms();
            let stalls_in = self.went_on_ms().map_or(LOOK_EVERY, |went_on| Duration::from_millis((went_on + self.stall.as_millis() as u64).saturating_sub(now)));
            let next = (Instant::now() + stalls_in.min(LOOK_EVERY)).min(self.ceiling_at());
            tokio::time::sleep_until(next).await;
        }
    }
}

/// A wait for another's turn, until dropped: the save counts from its end.
pub struct Waiting {
    clock: Arc<SaveClock>,
    /// When the save last went on before the wait, and when the wait began.
    own_before: u64,
    began: u64,
}

impl Drop for Waiting {
    /// The time spent waiting is not the save's own: it goes on as if the wait took no time, its
    /// stillness before the wait kept. So a wait that ends at once changes nothing, and a save
    /// that got its turn late is not charged for it.
    fn drop(&mut self) {
        let mut waiting = self.clock.waiting.lock().unwrap();
        let waited = now_ms().saturating_sub(self.began);
        self.clock.moved.0.last_ms.fetch_max(self.own_before + waited, SeqCst);
        *waiting = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tests run on real time, at a thousandth of the product's scale: what is 150 s there is
    /// 150 ms here.
    const MS: fn(u64) -> Duration = Duration::from_millis;

    fn clock(stall: u64, ceiling: u64) -> Arc<SaveClock> {
        SaveClock::with(Instant::now(), MS(stall), MS(ceiling))
    }

    #[tokio::test]
    async fn a_save_that_moves_nothing_stalls_after_its_bound() {
        let clock = clock(150, 3600);
        tokio::time::sleep(MS(100)).await;
        assert_eq!(clock.expired_now(), None);
        let began = Instant::now();
        assert_eq!(clock.expired().await, Expired::Stalled);
        assert!(began.elapsed() < MS(140), "{:?}", began.elapsed());
        assert!(SaveClock::with(Instant::now(), STALL, CEILING).why(Expired::Stalled).contains("150 s"));
    }

    #[tokio::test]
    async fn a_save_that_keeps_moving_goes_on_past_many_stall_bounds_until_its_ceiling() {
        let clock = clock(150, 1200);
        let moved = clock.moved().clone();
        let feeder = tokio::spawn(async move {
            loop {
                tokio::time::sleep(MS(50)).await;
                moved.add(1 << 20);
            }
        });
        tokio::time::sleep(MS(600)).await;
        assert_eq!(clock.expired_now(), None, "moving for four stall bounds is no reason to give up");
        assert_eq!(clock.expired().await, Expired::Ceiling);
        assert!(Instant::now() >= clock.ceiling_at());
        assert!(clock.longest_still() < MS(150), "{:?}", clock.longest_still());
        feeder.abort();
    }

    #[tokio::test]
    async fn a_save_that_waits_for_a_turn_goes_on_while_its_holders_move_and_stalls_with_them() {
        let holder = Moved::default();
        let clock = clock(150, 10_000);
        let wait = clock.waiting_while(on(&holder));
        for _ in 0..8 {
            tokio::time::sleep(MS(50)).await;
            holder.add(1 << 20);
            assert_eq!(clock.expired_now(), None, "the save that holds the lane moves: the waiter goes on");
        }
        // The holder stands still (a drive that does not answer): so does the waiter.
        assert_eq!(clock.expired().await, Expired::Stalled, "a waiter behind a stuck save stalls with it");
        // A wait that ends, however long, is not the save's own stillness: it goes on as if the
        // wait took no time.
        drop(wait);
        assert_eq!(clock.expired_now(), None, "the time waited is not charged to the save");
        assert!(clock.longest_still() < MS(100), "a wait is not the save's own stillness: {:?}", clock.longest_still());
        // And a wait that ends at once changes nothing: the stillness before it goes on.
        let clock = self::clock(150, 10_000);
        tokio::time::sleep(MS(120)).await;
        holder.add(1);
        drop(clock.waiting_while(on(&holder)));
        tokio::time::sleep(MS(40)).await;
        assert_eq!(clock.expired_now(), Some(Expired::Stalled), "the holders' progress is not the save's");
    }

    /// What the holders say can drop for a moment (a drive slow for a second, a turn handed on):
    /// the wait keeps the latest progress it saw, so that is no stall of its own.
    #[test]
    fn a_moment_in_which_the_holders_say_nothing_is_no_stall() {
        let clock = clock(300, 10_000);
        let holders = Arc::new(AtomicU64::new(now_ms()));
        let said = holders.clone();
        let _wait = clock.waiting_while(Arc::new(move || said.load(SeqCst)));
        for _ in 0..8 {
            std::thread::sleep(MS(50));
            holders.store(now_ms(), SeqCst);
            assert_eq!(clock.expired_now(), None);
        }
        holders.store(0, SeqCst);
        assert_eq!(clock.expired_now(), None, "the holders went on 50 ms ago");
        std::thread::sleep(MS(320));
        assert_eq!(clock.expired_now(), Some(Expired::Stalled));
    }

    #[tokio::test]
    async fn a_plain_wait_is_no_stall_but_ends_at_the_ceiling() {
        let clock = clock(150, 10_000);
        let wait = clock.waiting();
        tokio::time::sleep(MS(500)).await;
        assert_eq!(clock.expired_now(), None, "a save that waits for a base image has not stalled");
        drop(wait);
        tokio::time::sleep(MS(160)).await;
        assert_eq!(clock.expired_now(), Some(Expired::Stalled));
        let clock = self::clock(150, 400);
        let _wait = clock.waiting();
        assert_eq!(clock.expired().await, Expired::Ceiling);
    }

    fn on(holder: &Moved) -> WentOn {
        let holder = holder.clone();
        Arc::new(move || holder.last_ms())
    }
}
