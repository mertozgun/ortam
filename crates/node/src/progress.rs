//! How long ago each Start under way last went forward, for the heartbeat (ADR 0027): Control
//! waits for a Start as long as it goes forward.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use uuid::Uuid;

/// One Start's progress. It goes forward when it begins a step or writes to its new disk.
pub struct Progress {
    state: Mutex<State>,
}

struct State {
    last: Instant,
    /// What the Start does now, as far as it matters for its progress.
    doing: Doing,
    written_bytes: u64,
    /// The longest time between two writes to the disk, for the log.
    longest_gap: Duration,
    first_write: Option<Instant>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Doing {
    Other,
    /// Waits for a turn to fill its disk: it goes forward as the fills that hold the turns do.
    Queued,
    Filling,
}

impl Progress {
    fn new() -> Self {
        let now = Instant::now();
        Self { state: Mutex::new(State { last: now, doing: Doing::Other, written_bytes: 0, longest_gap: Duration::ZERO, first_write: None }) }
    }

    /// The Start began a step.
    pub fn step(&self) {
        let mut state = self.state.lock().unwrap();
        state.last = Instant::now();
    }

    /// The Start wrote `bytes` more to its new disk.
    pub fn wrote(&self, bytes: u64) {
        // Taken under the lock: writes from several threads never move `last` back.
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        if state.first_write.is_some() {
            state.longest_gap = state.longest_gap.max(now.saturating_duration_since(state.last));
        } else {
            state.first_write = Some(now);
        }
        state.written_bytes += bytes;
        state.last = now;
    }

    /// The Start waits for a turn to fill its disk (`true`), or has one (`false`).
    pub fn queued(&self, queued: bool) {
        let mut state = self.state.lock().unwrap();
        state.doing = if queued { Doing::Queued } else { Doing::Filling };
        state.last = Instant::now();
    }

    /// The fill is over: what it wrote, how long it wrote, and the longest time between two
    /// writes.
    pub fn filled(&self) -> (u64, Duration, Duration) {
        let mut state = self.state.lock().unwrap();
        state.doing = Doing::Other;
        let writing = state.first_write.map_or(Duration::ZERO, |first| state.last - first);
        (state.written_bytes, writing, state.longest_gap)
    }

    fn idle(&self, now: Instant) -> (Doing, Duration) {
        let state = self.state.lock().unwrap();
        (state.doing, now.saturating_duration_since(state.last))
    }
}

/// The Starts under way on this node, by Sandbox, with the `(epoch, generation)` of each.
#[derive(Default)]
pub struct Starts(Mutex<BTreeMap<Uuid, ((i64, i64), Arc<Progress>)>>);

impl Starts {
    /// A Start of `id` at `pair` begins; it is under way until the guard is dropped.
    pub fn begin(self: &Arc<Self>, id: Uuid, pair: (i64, i64)) -> UnderWay {
        let progress = Arc::new(Progress::new());
        self.0.lock().unwrap().insert(id, (pair, progress.clone()));
        UnderWay { starts: self.clone(), id, progress }
    }

    /// The progress of the Start of `id` under way, of any run.
    pub fn of(&self, id: Uuid) -> Option<Arc<Progress>> {
        self.0.lock().unwrap().get(&id).map(|(_, progress)| progress.clone())
    }

    /// How long ago the Start of `id` at `pair` last went forward, in milliseconds, if one is
    /// under way. One that waits for a turn to fill goes forward as the fills under way do; with
    /// none under way, its own wait counts.
    pub fn idle_ms(&self, id: Uuid, pair: (i64, i64)) -> Option<u64> {
        let now = Instant::now();
        let starts = self.0.lock().unwrap();
        let (_, progress) = starts.get(&id).filter(|(of, _)| *of == pair)?;
        let (doing, mut idle) = progress.idle(now);
        if doing == Doing::Queued {
            let filling = starts.values().map(|(_, other)| other.idle(now)).filter(|(doing, _)| *doing == Doing::Filling);
            if let Some(least) = filling.map(|(_, idle)| idle).min() {
                idle = idle.min(least);
            }
        }
        Some(u64::try_from(idle.as_millis()).unwrap_or(u64::MAX))
    }
}

/// A Start under way, until dropped.
pub struct UnderWay {
    starts: Arc<Starts>,
    id: Uuid,
    pub progress: Arc<Progress>,
}

impl Drop for UnderWay {
    fn drop(&mut self) {
        let mut starts = self.starts.0.lock().unwrap();
        if starts.get(&self.id).is_some_and(|(_, progress)| Arc::ptr_eq(progress, &self.progress)) {
            starts.remove(&self.id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: fn(u64) -> Duration = Duration::from_millis;

    #[test]
    fn a_start_reports_how_long_it_stood_still() {
        let starts = Arc::new(Starts::default());
        let id = Uuid::new_v4();
        let under_way = starts.begin(id, (1, 4));
        assert_eq!(starts.idle_ms(id, (1, 3)), None, "another run's Start");
        std::thread::sleep(MS(50));
        assert!(starts.idle_ms(id, (1, 4)).unwrap() >= 50);
        under_way.progress.step();
        assert!(starts.idle_ms(id, (1, 4)).unwrap() < 50);
        drop(under_way);
        assert_eq!(starts.idle_ms(id, (1, 4)), None);
    }

    #[test]
    fn a_start_that_waits_for_a_fill_goes_forward_as_the_fills_do() {
        let starts = Arc::new(Starts::default());
        let (filling, queued) = (Uuid::new_v4(), Uuid::new_v4());
        let fill = starts.begin(filling, (1, 1));
        let waits = starts.begin(queued, (1, 1));
        fill.progress.queued(false);
        waits.progress.queued(true);
        std::thread::sleep(MS(60));
        fill.progress.wrote(1 << 20);
        let idle = starts.idle_ms(queued, (1, 1)).unwrap();
        assert!(idle < 60, "{idle}");
        // A fill that stands still holds the one that waits still too.
        std::thread::sleep(MS(60));
        assert!(starts.idle_ms(queued, (1, 1)).unwrap() >= 60);
        // With no fill under way, its own wait counts.
        drop(fill);
        assert!(starts.idle_ms(queued, (1, 1)).unwrap() >= 120);
    }

    #[test]
    fn a_fill_says_what_it_wrote_and_its_longest_gap() {
        let starts = Arc::new(Starts::default());
        let under_way = starts.begin(Uuid::new_v4(), (1, 1));
        under_way.progress.queued(false);
        under_way.progress.wrote(1 << 20);
        std::thread::sleep(MS(40));
        under_way.progress.wrote(1 << 20);
        under_way.progress.wrote(1 << 20);
        let (written, writing, gap) = under_way.progress.filled();
        assert_eq!(written, 3 << 20);
        assert!(gap >= MS(40) && writing >= gap, "{gap:?} {writing:?}");
    }
}
