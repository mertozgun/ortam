//! A planned shutdown of the server: before systemd stops the Sandboxes' VMs, the node has
//! Control stop each Sandbox as a Stop request would, so its guest syncs, its disk is saved and
//! it ends `Stopped`. A stop of the node alone (an upgrade, a restart) leaves the VMs running.
//!
//! systemd stops a VM's unit only after the node's (`deploy/systemd/ortam-vm-.service.d`), so the
//! VMs run, and the node serves Control, while it drains.

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;

/// How the drain goes.
#[derive(Clone, Copy)]
pub struct Pace {
    /// How long the Stops may save.
    pub save_window: Duration,
    /// Then how long Control has to record the Stops whose saves were given up.
    pub grace: Duration,
    /// How often Control is asked, and how long one ask may take.
    pub ask_every: Duration,
    pub ask_limit: Duration,
    /// How long a Control that does not answer is waited for while no Stop is under way here.
    pub unanswered: Duration,
}

/// `deploy/systemd/ortam-node.service`'s `TimeoutStopSec=` holds the save window, the grace, the
/// last guest syncs and a margin.
pub const PACE: Pace = Pace {
    save_window: Duration::from_secs(120),
    grace: Duration::from_secs(20),
    ask_every: Duration::from_secs(2),
    ask_limit: Duration::from_secs(5),
    unanswered: Duration::from_secs(15),
};

/// Where the node is in a shutdown of its server.
#[derive(Default)]
pub struct Shutdown {
    draining: AtomicBool,
    give_up: watch::Sender<bool>,
    /// Stops the node is carrying out.
    stops: AtomicUsize,
}

impl Shutdown {
    /// Whether the server shuts down: no Start begins, and no disk is evicted.
    pub fn draining(&self) -> bool {
        self.draining.load(Ordering::SeqCst)
    }

    /// The server shuts down: the drain begins.
    pub fn begin(&self) {
        self.draining.store(true, Ordering::SeqCst);
    }

    /// Ends, with an error, every save of a Stop under way and every one that begins from now on.
    pub fn give_up_saves(&self) {
        self.give_up.send_replace(true);
    }

    /// What a save of a Stop watches for the shutdown to give it up.
    pub fn saves_given_up(&self) -> watch::Receiver<bool> {
        self.give_up.subscribe()
    }

    /// Counts a Stop as under way while the guard lives.
    pub fn stop_under_way(self: &std::sync::Arc<Self>) -> StopUnderWay {
        self.stops.fetch_add(1, Ordering::SeqCst);
        StopUnderWay(self.clone())
    }

    fn stops_under_way(&self) -> usize {
        self.stops.load(Ordering::SeqCst)
    }
}

pub struct StopUnderWay(std::sync::Arc<Shutdown>);

impl Drop for StopUnderWay {
    fn drop(&mut self) {
        self.0.stops.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Whether systemd is shutting the server down (`systemctl is-system-running` says
/// `stopping`), and not only stopping the node. What cannot be read in time is no shutdown: the
/// node then exits as on a stop of its own and leaves the VMs as they are.
pub async fn server_shuts_down() -> bool {
    let asked = tokio::process::Command::new("systemctl").arg("is-system-running").kill_on_drop(true).output();
    match tokio::time::timeout(Duration::from_secs(5), asked).await {
        Ok(Ok(out)) => String::from_utf8_lossy(&out.stdout).trim() == "stopping",
        _ => false,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Drained {
    /// No Stop is under way here, and Control has none of the node's Sandboxes left to stop or to
    /// record; or Control cannot be asked and there was nothing to stop, or it has not answered for
    /// so long that it will not stop them. A VM that runs on is one Control does not stop: the node
    /// syncs its guest before it exits.
    Done,
    /// The time ran out with VMs or Stops left.
    OutOfTime,
}

/// Has the node's Sandboxes stopped through Control: `ask` asks Control to stop every one that
/// runs and answers how many of the node's Sandboxes it has not settled yet (`None`: no answer).
/// After the save window the saves of the Stops are given up, so that each Stop ends with its
/// disk on the server; then Control gets the grace to record them.
pub async fn drain<A, F>(
    shutdown: &Shutdown,
    pace: Pace,
    mut ask: A,
    vms_left: impl Fn() -> usize,
) -> Drained
where
    A: FnMut() -> F,
    F: Future<Output = Option<u64>>,
{
    shutdown.begin();
    let began = Instant::now();
    let give_up_at = began + pace.save_window;
    let end_at = give_up_at + pace.grace;
    let mut answered_at = began;
    // Whether anything was to stop: from then on Control may still be recording a Stop, and a
    // missed answer is waited for.
    let mut work_seen = false;
    loop {
        // The deadlines first: an ask that one would end at once is not begun.
        let now = Instant::now();
        if now >= end_at {
            return Drained::OutOfTime;
        }
        if now >= give_up_at {
            shutdown.give_up_saves();
        }
        // Work here is looked at before the ask too: a Stop may end while Control is asked.
        work_seen |= vms_left() > 0 || shutdown.stops_under_way() > 0;
        // A deadline is kept also while Control is being asked.
        let deadline = if *shutdown.give_up.borrow() { end_at } else { give_up_at };
        let unsettled = tokio::select! {
            answer = tokio::time::timeout(pace.ask_limit, ask()) => answer.ok().flatten(),
            _ = tokio::time::sleep_until(deadline) => None,
        };
        let now = Instant::now();
        let vms = vms_left();
        work_seen |= vms > 0 || shutdown.stops_under_way() > 0 || unsettled.is_some_and(|n| n > 0);
        let settled = match unsettled {
            Some(n) => {
                answered_at = now;
                n == 0
            }
            None => (!work_seen && vms == 0) || now - answered_at >= pace.unanswered,
        };
        if settled && shutdown.stops_under_way() == 0 {
            return Drained::Done;
        }
        if now >= end_at {
            return Drained::OutOfTime;
        }
        if now >= give_up_at {
            shutdown.give_up_saves();
        }
        let next = if now < give_up_at { give_up_at } else { end_at };
        tokio::time::sleep_until((now + pace.ask_every).min(next)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// The drain's pace in tenths: what lasts 2 s at the real pace lasts 20 ms here.
    const TEST: Pace = Pace {
        save_window: Duration::from_millis(1200),
        grace: Duration::from_millis(200),
        ask_every: Duration::from_millis(20),
        ask_limit: Duration::from_millis(50),
        unanswered: Duration::from_millis(400),
    };
    /// What the scheduler may add to a wait.
    const SLACK: Duration = Duration::from_millis(150);

    fn about(took: Duration, expected: Duration) -> bool {
        took >= expected && took < expected + SLACK
    }

    #[tokio::test]
    async fn a_node_with_nothing_running_is_drained_at_once() {
        let shutdown = Shutdown::default();
        let started = Instant::now();
        assert_eq!(drain(&shutdown, TEST, || async { Some(0) }, || 0).await, Drained::Done);
        assert!(about(started.elapsed(), Duration::ZERO));
        assert!(shutdown.draining());
        assert!(!*shutdown.saves_given_up().borrow());
    }

    #[tokio::test]
    async fn the_drain_asks_until_control_has_settled_every_sandbox() {
        let shutdown = Shutdown::default();
        // Control stops two Sandboxes; one is settled at the second ask, the other at the third.
        let answers = Arc::new(Mutex::new(vec![2, 1, 0]));
        let a = answers.clone();
        let ask = move || {
            let a = a.clone();
            async move { Some(a.lock().unwrap().remove(0)) }
        };
        let started = Instant::now();
        assert_eq!(drain(&shutdown, TEST, ask, || 2).await, Drained::Done);
        assert!(answers.lock().unwrap().is_empty(), "asked three times");
        assert!(about(started.elapsed(), 2 * TEST.ask_every));
        assert!(!*shutdown.saves_given_up().borrow());
    }

    #[tokio::test]
    async fn a_vm_that_control_does_not_stop_holds_up_no_drain() {
        let shutdown = Shutdown::default();
        assert_eq!(drain(&shutdown, TEST, || async { Some(0) }, || 1).await, Drained::Done);
        // Without Control's answer the VM is waited for, as long as Control may still answer.
        let started = Instant::now();
        assert_eq!(drain(&shutdown, TEST, || async { None }, || 1).await, Drained::Done);
        assert!(about(started.elapsed(), TEST.unanswered), "{:?}", started.elapsed());
        // Once Control answered, until it has not answered for as long again.
        let answers = Arc::new(Mutex::new(30usize));
        let a = answers.clone();
        let ask = move || {
            let a = a.clone();
            async move {
                let mut left = a.lock().unwrap();
                (*left > 0).then(|| {
                    *left -= 1;
                    1
                })
            }
        };
        let started = Instant::now();
        assert_eq!(drain(&shutdown, TEST, ask, || 1).await, Drained::Done);
        // The last answer is the thirtieth, at the 29th turn.
        let answering = 29 * TEST.ask_every;
        assert!(started.elapsed() >= answering + TEST.unanswered && started.elapsed() < answering + TEST.unanswered + 3 * SLACK, "{:?}", started.elapsed());
    }

    #[tokio::test]
    async fn a_missed_answer_after_there_was_work_is_waited_for() {
        let shutdown = Shutdown::default();
        // Control stopped the last VM; then it does not answer, while it may still record the Stop.
        let answers = Arc::new(Mutex::new(vec![Some(1)]));
        let a = answers.clone();
        let ask = move || {
            let a = a.clone();
            async move { a.lock().unwrap().pop().flatten() }
        };
        let started = Instant::now();
        assert_eq!(drain(&shutdown, TEST, ask, || 0).await, Drained::Done);
        assert!(about(started.elapsed(), TEST.unanswered), "{:?}", started.elapsed());
    }

    #[tokio::test]
    async fn a_stop_that_ends_while_control_is_asked_counts_as_work() {
        let shutdown = Arc::new(Shutdown::default());
        let stop = Mutex::new(Some(shutdown.stop_under_way()));
        // The Stop ends during the first ask, which Control does not answer.
        let ask = || {
            stop.lock().unwrap().take();
            async { None }
        };
        let started = Instant::now();
        assert_eq!(drain(&shutdown, TEST, ask, || 0).await, Drained::Done);
        assert!(about(started.elapsed(), TEST.unanswered), "{:?}", started.elapsed());
    }

    #[tokio::test]
    async fn a_stop_under_way_here_holds_the_drain_even_when_control_does_not_answer() {
        for answer in [None, Some(0)] {
            let shutdown = Arc::new(Shutdown::default());
            let stop = shutdown.stop_under_way();
            let s = shutdown.clone();
            let ended = tokio::spawn(async move { drain(&s, TEST, move || async move { answer }, || 0).await });
            // Past the time a Control that does not answer is waited for.
            tokio::time::sleep(TEST.unanswered + 2 * TEST.ask_every).await;
            assert!(!ended.is_finished(), "{answer:?}");
            drop(stop);
            let ended_at = Instant::now();
            assert_eq!(ended.await.unwrap(), Drained::Done);
            assert!(about(ended_at.elapsed(), Duration::ZERO), "{:?}", ended_at.elapsed());
        }
    }

    #[tokio::test]
    async fn an_ask_is_not_begun_once_a_deadline_is_reached() {
        let shutdown = Shutdown::default();
        let asks = Mutex::new(Vec::new());
        let started = Instant::now();
        let ask = || {
            asks.lock().unwrap().push(started.elapsed());
            async { Some(1) }
        };
        assert_eq!(drain(&shutdown, TEST, ask, || 1).await, Drained::OutOfTime);
        // None at or after the end.
        let asks = asks.into_inner().unwrap();
        assert!(asks.iter().all(|at| *at < TEST.save_window + TEST.grace), "{asks:?}");
        // The one at the save window is asked once the saves are given up.
        assert!(asks.iter().any(|at| about(*at, TEST.save_window)), "{asks:?}");
    }

    #[tokio::test]
    async fn saves_are_given_up_at_the_window_and_the_drain_ends_after_the_grace() {
        let shutdown = Shutdown::default();
        let mut given_up = shutdown.saves_given_up();
        let started = Instant::now();
        let watched = async {
            given_up.wait_for(|up| *up).await.unwrap();
            started.elapsed()
        };
        let (drained, given_up_after) = tokio::join!(drain(&shutdown, TEST, || async { Some(1) }, || 1), watched);
        assert_eq!(drained, Drained::OutOfTime);
        assert!(about(given_up_after, TEST.save_window), "{given_up_after:?}");
        assert!(about(started.elapsed(), TEST.save_window + TEST.grace));
    }

    #[tokio::test]
    async fn the_deadlines_are_kept_while_control_is_being_asked() {
        let shutdown = Arc::new(Shutdown::default());
        // A Stop is under way all along, and every ask takes as long as it may.
        let _stop = shutdown.stop_under_way();
        let slow = Pace { ask_limit: Duration::from_millis(500), ask_every: Duration::from_millis(500), ..TEST };
        let mut given_up = shutdown.saves_given_up();
        let started = Instant::now();
        let watched = async {
            given_up.wait_for(|up| *up).await.unwrap();
            started.elapsed()
        };
        let hangs = || std::future::pending::<Option<u64>>();
        let (drained, given_up_after) = tokio::join!(drain(&shutdown, slow, hangs, || 1), watched);
        assert_eq!(drained, Drained::OutOfTime);
        assert!(about(given_up_after, slow.save_window), "{given_up_after:?}");
        assert!(about(started.elapsed(), slow.save_window + slow.grace), "{:?}", started.elapsed());
    }

    #[tokio::test]
    async fn an_ask_that_hangs_is_no_answer_and_holds_up_nothing() {
        let shutdown = Shutdown::default();
        let started = Instant::now();
        let hangs = || std::future::pending::<Option<u64>>();
        assert_eq!(drain(&shutdown, TEST, hangs, || 0).await, Drained::Done);
        assert!(about(started.elapsed(), TEST.ask_limit));
    }
}
