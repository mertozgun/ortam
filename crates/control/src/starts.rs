//! How long Control waits for a node's Start: while the node's reports show it going forward
//! (ADR 0027, "The two bounds").
//!
//! A Start that Control sent is watched from the moment it is sent until its node answers. The
//! node reports, in each heartbeat, how long ago the Start last went forward
//! (`NodeActivationReport::start_idle_ms`). Control stops waiting when the Start is silent: it has waited
//! at least `least`, and the last progress is older than `silent`; or it has waited `ceiling`.
//! The watch lives in Control's memory only: one Control serves a database, and what waits for a
//! Start ends with the process that waits.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;
use uuid::Uuid;

/// The bounds of a Start's wait.
#[derive(Debug, Clone, Copy)]
pub struct StartBounds {
    /// Waited for in any case: all a node that reports no progress gets.
    pub least: Duration,
    /// The longest a Start may go without progress once `least` is over.
    pub silent: Duration,
    /// The longest wait, whatever the progress.
    pub ceiling: Duration,
    /// How long after it was asked Control answers a Start, whatever came before the wait.
    pub answered_within: Duration,
    /// How often a wait looks at the progress.
    pub poll: Duration,
}

impl Default for StartBounds {
    fn default() -> Self {
        Self {
            least: Duration::from_secs(ortam_proto::START_WAIT_LEAST_SECS),
            silent: Duration::from_secs(ortam_proto::START_SILENT_SECS),
            ceiling: Duration::from_secs(ortam_proto::PROGRESS_CEILING_SECS),
            answered_within: Duration::from_secs(ortam_proto::START_ANSWERED_WITHIN_SECS),
            poll: Duration::from_secs(2),
        }
    }
}

/// One activation's Start: `(sandbox, epoch, generation)`.
pub type StartKey = (Uuid, i64, i64);

/// The Starts Control waits for, with when each was sent and last went forward.
#[derive(Default)]
pub struct StartWatch {
    bounds: StartBounds,
    watched: Mutex<HashMap<StartKey, Watched>>,
}

struct Watched {
    /// The node the Start was sent to: only its reports count.
    node: String,
    sent: Instant,
    progress: Instant,
    /// The ceiling: `ceiling` after it was sent, or earlier when its caller is to be answered
    /// by then.
    until: Instant,
    /// Once the wait is over it stays over, for every wait on it: a report that comes later
    /// does not start it again.
    over: Option<GaveUp>,
    /// Waits for this Start: its own and those of Executes.
    waiters: usize,
}

/// Why a wait for a Start ended without the node's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GaveUp {
    Silent(Duration),
    Ceiling,
}

impl std::fmt::Display for GaveUp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Silent(secs) => write!(f, "the node reported no progress of the Start for {} s", secs.as_secs()),
            Self::Ceiling => f.write_str("the Start went on for as long as Control waits for one"),
        }
    }
}

impl StartWatch {
    pub fn new(bounds: StartBounds) -> Self {
        Self { bounds, watched: Mutex::default() }
    }

    pub fn bounds(&self) -> StartBounds {
        self.bounds
    }

    /// Watches the Start of `key`, sent to `node` now, until the guard is dropped. Its caller is
    /// to be answered by `answer_by` at the latest.
    pub fn sent(self: &Arc<Self>, node: &str, key: StartKey, answer_by: Instant) -> Watching {
        let now = Instant::now();
        let until = (now + self.bounds.ceiling).min(answer_by);
        let mut watched = self.watched.lock().unwrap();
        let entry = watched.entry(key).or_insert_with(|| Watched { node: node.to_owned(), sent: now, progress: now, until, over: None, waiters: 0 });
        entry.waiters += 1;
        Watching { watch: self.clone(), key }
    }

    /// Another wait for a Start that is watched already (an Execute that waits for it); `None`
    /// when nobody waits for it here.
    pub fn join(self: &Arc<Self>, key: StartKey) -> Option<Watching> {
        let mut watched = self.watched.lock().unwrap();
        watched.get_mut(&key)?.waiters += 1;
        Some(Watching { watch: self.clone(), key })
    }

    /// `node`'s report that arrived at `received`: the Start of `key` went forward `idle` before.
    /// Only Starts that are watched, and only the reports of the node each was sent to, are noted.
    pub fn heard(&self, node: &str, key: StartKey, received: Instant, idle: Duration) {
        // Earlier than this clock goes back: older than any wait.
        if let Some(at) = received.checked_sub(idle) {
            self.heard_at(node, key, at);
        }
    }

    fn heard_at(&self, node: &str, key: StartKey, at: Instant) {
        if let Some(entry) = self.watched.lock().unwrap().get_mut(&key).filter(|entry| entry.node == node && entry.over.is_none()) {
            entry.progress = entry.progress.max(at);
        }
    }

    /// Whether the wait for `key` is over at `now`, and why. A Start that is not watched is over.
    fn over(&self, key: StartKey, now: Instant) -> Option<GaveUp> {
        let mut watched = self.watched.lock().unwrap();
        let Some(w) = watched.get_mut(&key) else {
            return Some(GaveUp::Silent(self.bounds.silent));
        };
        if w.over.is_none() {
            w.over = if now >= w.until {
                Some(GaveUp::Ceiling)
            } else {
                (now >= w.sent + self.bounds.least && now >= w.progress + self.bounds.silent).then_some(GaveUp::Silent(self.bounds.silent))
            };
        }
        w.over
    }
}

/// A wait for a watched Start; dropped, it no longer counts.
pub struct Watching {
    watch: Arc<StartWatch>,
    key: StartKey,
}

impl Watching {
    /// Ends when the Start is silent or reached the ceiling; never while it goes forward.
    pub async fn given_up(&self) -> GaveUp {
        loop {
            if let Some(why) = self.watch.over(self.key, Instant::now()) {
                return why;
            }
            tokio::time::sleep(self.watch.bounds.poll).await;
        }
    }

    /// Whether the Start is still waited for, as [`Self::given_up`] would decide now.
    pub fn going(&self) -> bool {
        self.watch.over(self.key, Instant::now()).is_none()
    }
}

impl Drop for Watching {
    fn drop(&mut self) {
        let mut watched = self.watch.watched.lock().unwrap();
        if let Some(entry) = watched.get_mut(&self.key) {
            entry.waiters -= 1;
            if entry.waiters == 0 {
                watched.remove(&self.key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: fn(u64) -> Duration = Duration::from_secs;

    /// An answer due later than any bound.
    fn far() -> Instant {
        Instant::now() + S(86_400)
    }

    fn watch() -> Arc<StartWatch> {
        Arc::new(StartWatch::new(StartBounds { least: S(300), silent: S(180), ceiling: S(3600), answered_within: S(4200), poll: S(2) }))
    }

    #[test]
    fn a_start_without_reports_gets_the_least_wait_and_no_more() {
        let watch = watch();
        let key = (Uuid::new_v4(), 1, 2);
        let _waiting = watch.sent("node-1", key, far());
        let sent = watch.watched.lock().unwrap()[&key].sent;
        assert_eq!(watch.over(key, sent + S(299)), None);
        assert_eq!(watch.over(key, sent + S(300)), Some(GaveUp::Silent(S(180))));
    }

    #[test]
    fn a_start_that_goes_forward_is_waited_for_until_it_stands_still_or_the_ceiling() {
        let watch = watch();
        let key = (Uuid::new_v4(), 1, 2);
        let _waiting = watch.sent("node-1", key, far());
        let sent = watch.watched.lock().unwrap()[&key].sent;
        // Progress at 1,000 s, and an older report after it: waited for until 1,180 s.
        watch.heard_at("node-1", key, sent + S(1000));
        watch.heard_at("node-1", key, sent + S(900));
        assert_eq!(watch.over(key, sent + S(1179)), None);
        assert_eq!(watch.over(key, sent + S(1180)), Some(GaveUp::Silent(S(180))));
        // Progress near the ceiling: the ceiling ends it.
        let long = (Uuid::new_v4(), 1, 4);
        let _waiting = watch.sent("node-1", long, far());
        let sent = watch.watched.lock().unwrap()[&long].sent;
        watch.heard_at("node-1", long, sent + S(3599));
        assert_eq!(watch.over(long, sent + S(3599)), None);
        assert_eq!(watch.over(long, sent + S(3600)), Some(GaveUp::Ceiling));
        // Progress early is no reason to give up before the least wait.
        let early = (Uuid::new_v4(), 1, 3);
        let _waiting = watch.sent("node-1", early, far());
        let sent = watch.watched.lock().unwrap()[&early].sent;
        watch.heard_at("node-1", early, sent + S(1));
        assert_eq!(watch.over(early, sent + S(299)), None);
        assert_eq!(watch.over(early, sent + S(300)), Some(GaveUp::Silent(S(180))));
    }

    #[test]
    fn only_watched_starts_and_their_own_node_count_and_the_last_wait_ends_the_watch() {
        let watch = watch();
        let key = (Uuid::new_v4(), 1, 2);
        // A report of a Start nobody waits for here is not kept, and nobody can join it.
        watch.heard("node-1", key, Instant::now(), Duration::ZERO);
        assert!(watch.watched.lock().unwrap().is_empty());
        assert!(watch.join(key).is_none());
        assert_eq!(watch.over(key, Instant::now()), Some(GaveUp::Silent(S(180))));

        let waiting = watch.sent("node-1", key, far());
        let sent = watch.watched.lock().unwrap()[&key].sent;
        assert!(waiting.going());
        // Another node's word about it does not count.
        watch.heard_at("node-2", key, sent + S(1000));
        assert_eq!(watch.over(key, sent + S(1000)), Some(GaveUp::Silent(S(180))));

        // An Execute's wait counts as long as the Start's own; the last one dropped ends the watch.
        let joined = watch.join(key).unwrap();
        drop(waiting);
        assert!(watch.watched.lock().unwrap().contains_key(&key));
        drop(joined);
        assert!(watch.watched.lock().unwrap().is_empty());
    }

    #[test]
    fn a_wait_that_is_over_stays_over_and_ends_when_its_caller_is_due() {
        let watch = watch();
        let key = (Uuid::new_v4(), 1, 2);
        let waiting = watch.sent("node-1", key, far());
        let joined = watch.join(key).unwrap();
        let sent = watch.watched.lock().unwrap()[&key].sent;
        assert_eq!(watch.over(key, sent + S(300)), Some(GaveUp::Silent(S(180))));
        // A report after that does not start the wait again, for any wait on it.
        watch.heard_at("node-1", key, sent + S(301));
        assert!(!joined.going());
        drop((waiting, joined));

        // A caller due before the ceiling ends the wait then, progress or not.
        let key = (Uuid::new_v4(), 1, 3);
        let _waiting = watch.sent("node-1", key, Instant::now() + S(1000));
        let sent = watch.watched.lock().unwrap()[&key].sent;
        watch.heard_at("node-1", key, sent + S(999));
        assert_eq!(watch.over(key, sent + S(998)), None);
        assert_eq!(watch.over(key, sent + S(1001)), Some(GaveUp::Ceiling));
    }
}
