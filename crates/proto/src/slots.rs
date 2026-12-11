//! Connection slots for a network listener (ADR 0014): a cap on the connections open at once,
//! and a smaller cap on those from one source, so one client cannot take every slot.
//!
//! A connection that has not logged in (SSH) or sent a valid credential (HTTP) is waiting. When
//! the listener is full, a newcomer takes the place of the connection waiting the longest of
//! the source with the most waiting connections, if that source has at least two more waiting
//! than the newcomer's (so it still has at least as many after); of that source's connections,
//! one that is not busy goes first. A few sources therefore cannot keep others out without
//! logging in, and a connection that has logged in is never closed for a newcomer.
//!
//! Per-source limits never apply to loopback peers. Behind a reverse proxy every client comes
//! from loopback, and limiting each of them is then the proxy's job. For taking places,
//! loopback counts as one source.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

/// At most one refusal report per listener in this long.
const REPORT_EVERY: Duration = Duration::from_secs(10);

/// What per-source limits count `peer` under: the IPv4 address, or the IPv6 `/64` (one
/// subscriber usually holds a whole `/64`). `None` for a loopback peer, which is not limited.
pub fn source(peer: IpAddr) -> Option<IpAddr> {
    let peer = peer.to_canonical();
    if peer.is_loopback() {
        return None;
    }
    Some(match peer {
        IpAddr::V4(_) => peer,
        IpAddr::V6(v6) => {
            let mut bytes = v6.octets();
            bytes[8..].fill(0);
            IpAddr::from(bytes)
        }
    })
}

/// The slots of one listener.
pub struct Slots {
    max: usize,
    max_per_source: usize,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    open: usize,
    /// Every source with an open connection; loopback is `None`.
    sources: HashMap<Option<IpAddr>, Counts>,
    conns: HashMap<u64, Conn>,
    next_id: u64,
    refused: u64,
    reported: Option<Instant>,
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
struct Counts {
    open: usize,
    waiting: usize,
}

struct Conn {
    source: Option<IpAddr>,
    logged_in: bool,
    /// Doing something for its client: taken over only when its source has nothing else.
    busy: bool,
    /// When it last started waiting.
    since: Instant,
    taken_over: Arc<Notify>,
}

/// One open connection's slot, given back when dropped.
pub struct Slot {
    slots: Arc<Slots>,
    id: u64,
    taken_over: Arc<Notify>,
}

/// Why a connection got no slot.
#[derive(Debug, PartialEq, Eq)]
pub struct Refused {
    /// `listener_full` or `source_full`.
    pub reason: &'static str,
    /// When this refusal is the one to log: how many connections were refused since the last
    /// one that was. A flood of refusals is logged as one line every few seconds.
    pub report: Option<u64>,
}

impl Slots {
    pub fn new(max: usize, max_per_source: usize) -> Arc<Self> {
        Arc::new(Self { max, max_per_source, state: Mutex::new(State::default()) })
    }

    /// A slot for a connection from `peer`, waiting until [`Slot::logged_in`], held until the
    /// returned value is dropped. Taking it can take the place of a waiting connection: that
    /// connection's [`Slot::taken_over`] resolves, and its owner must close it.
    pub fn take(self: &Arc<Self>, peer: IpAddr) -> Result<Slot, Refused> {
        self.admit(peer, false)
    }

    /// [`Slots::take`] for a slot that is logged in from the start, so never taken over.
    pub fn take_logged_in(self: &Arc<Self>, peer: IpAddr) -> Result<Slot, Refused> {
        self.admit(peer, true)
    }

    fn admit(self: &Arc<Self>, peer: IpAddr, logged_in: bool) -> Result<Slot, Refused> {
        let source = source(peer);
        let mut state = self.state.lock().unwrap();
        let own = state.sources.get(&source).copied().unwrap_or_default();
        let source_full = source.is_some() && own.open >= self.max_per_source;
        let refused = if source_full {
            Some("source_full")
        } else if state.open >= self.max {
            match state.longest_waiting(own.waiting + 2) {
                Some(id) => {
                    state.take_over(id);
                    None
                }
                None => Some("listener_full"),
            }
        } else {
            None
        };
        if let Some(reason) = refused {
            state.refused += 1;
            let due = state.reported.is_none_or(|at| at.elapsed() >= REPORT_EVERY);
            let report = due.then(|| {
                state.reported = Some(Instant::now());
                std::mem::take(&mut state.refused)
            });
            return Err(Refused { reason, report });
        }
        let id = state.next_id;
        state.next_id += 1;
        let taken_over = Arc::new(Notify::new());
        let conn = Conn { source, logged_in, busy: false, since: Instant::now(), taken_over: taken_over.clone() };
        state.conns.insert(id, conn);
        state.open += 1;
        let counts = state.sources.entry(source).or_default();
        counts.open += 1;
        counts.waiting += usize::from(!logged_in);
        Ok(Slot { slots: self.clone(), id, taken_over })
    }
}

impl State {
    /// Of the source with the most waiting connections, if it has at least `at_least`: the
    /// connection waiting the longest, one that is not busy if there is one.
    fn longest_waiting(&self, at_least: usize) -> Option<u64> {
        self.conns
            .iter()
            .filter(|(_, conn)| !conn.logged_in)
            .map(|(&id, conn)| (id, conn, self.sources[&conn.source].waiting))
            .filter(|&(_, _, waiting)| waiting >= at_least)
            .max_by(|(a_id, a, a_waiting), (b_id, b, b_waiting)| {
                (a_waiting.cmp(b_waiting))
                    .then(b.busy.cmp(&a.busy))
                    .then(b.since.cmp(&a.since))
                    .then(b_id.cmp(a_id))
            })
            .map(|(id, _, _)| id)
    }

    /// Takes waiting connection `id`'s place: its slot is free at once.
    fn take_over(&mut self, id: u64) {
        let conn = self.release(id).expect("an open connection");
        conn.taken_over.notify_one();
    }

    fn release(&mut self, id: u64) -> Option<Conn> {
        let conn = self.conns.remove(&id)?;
        self.open -= 1;
        let counts = self.sources.get_mut(&conn.source).expect("a counted source");
        counts.open -= 1;
        counts.waiting -= usize::from(!conn.logged_in);
        if counts.open == 0 {
            self.sources.remove(&conn.source);
        }
        Some(conn)
    }
}

impl Slot {
    /// Marks the connection logged in: it is never taken over from now on. False when it was
    /// taken over already, and must be closed.
    pub fn logged_in(&self) -> bool {
        let mut state = self.slots.state.lock().unwrap();
        let state = &mut *state;
        let Some(conn) = state.conns.get_mut(&self.id) else {
            return false;
        };
        if !conn.logged_in {
            conn.logged_in = true;
            state.sources.get_mut(&conn.source).expect("a counted source").waiting -= 1;
        }
        true
    }

    /// Marks the connection waiting again, as from now: it showed no credential, or one that
    /// is no longer valid.
    pub fn logged_out(&self) {
        let mut state = self.slots.state.lock().unwrap();
        let state = &mut *state;
        if let Some(conn) = state.conns.get_mut(&self.id).filter(|conn| conn.logged_in) {
            conn.logged_in = false;
            conn.since = Instant::now();
            state.sources.get_mut(&conn.source).expect("a counted source").waiting += 1;
        }
    }

    /// Marks a waiting connection busy (a request being served, a key being checked) or not:
    /// a busy one is taken over only when its source has no other waiting connection.
    pub fn busy(&self, busy: bool) {
        if let Some(conn) = self.slots.state.lock().unwrap().conns.get_mut(&self.id) {
            conn.busy = busy;
        }
    }

    /// Resolves once a newcomer has taken this connection's place (also when that happened
    /// before the call). Its slot is no longer counted: the connection must be closed.
    pub async fn taken_over(&self) {
        self.taken_over.notified().await;
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.slots.state.lock().unwrap().release(self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn addr(i: u8) -> IpAddr {
        IpAddr::from([203, 0, 113, i])
    }

    fn open(slots: &Arc<Slots>, slot: &Slot) -> bool {
        slots.state.lock().unwrap().conns.contains_key(&slot.id)
    }

    /// The counts agree with the connections: what every rule is decided on.
    fn consistent(slots: &Arc<Slots>) {
        let state = slots.state.lock().unwrap();
        assert_eq!(state.open, state.conns.len());
        let mut by_source: HashMap<Option<IpAddr>, Counts> = HashMap::new();
        for conn in state.conns.values() {
            let counts = by_source.entry(conn.source).or_default();
            counts.open += 1;
            counts.waiting += usize::from(!conn.logged_in);
        }
        assert_eq!(by_source, state.sources);
    }

    fn logged_in(slot: Slot) -> Slot {
        assert!(slot.logged_in());
        slot
    }

    #[test]
    fn sources_are_ipv4_addresses_and_ipv6_64s_and_loopback_is_none() {
        assert_eq!(source(ip("203.0.113.7")), Some(ip("203.0.113.7")));
        assert_eq!(source(ip("::ffff:203.0.113.7")), Some(ip("203.0.113.7")));
        assert_eq!(
            source(ip("2001:db8:1:2:3:4:5:6")),
            Some(ip("2001:db8:1:2::"))
        );
        assert_eq!(
            source(ip("2001:db8:1:2::9")),
            source(ip("2001:db8:1:2:ffff::1"))
        );
        assert_ne!(source(ip("2001:db8:1:2::9")), source(ip("2001:db8:1:3::9")));
        for loopback in ["127.0.0.1", "127.8.9.10", "::1", "::ffff:127.0.0.1"] {
            assert_eq!(source(ip(loopback)), None, "{loopback}");
        }
    }

    #[test]
    fn a_listener_and_each_source_have_a_cap_and_a_dropped_slot_is_free_again() {
        let slots = Slots::new(4, 2);
        let (a, b, c) = (addr(1), addr(2), addr(3));
        let a1 = logged_in(slots.take(a).unwrap());
        let _a2 = logged_in(slots.take(a).unwrap());
        let refused = slots.take(a).err().unwrap();
        assert_eq!((refused.reason, refused.report), ("source_full", Some(1)));
        // Another source is not affected, and a freed slot can be taken again.
        let _b1 = logged_in(slots.take(b).unwrap());
        drop(a1);
        let _a3 = logged_in(slots.take(a).unwrap());
        let _b2 = slots.take_logged_in(b).unwrap();
        // The listener's cap counts every source. Refusals shortly after a reported one are
        // counted, not reported.
        let refused = slots.take(c).err().unwrap();
        assert_eq!((refused.reason, refused.report), ("listener_full", None));
        slots.state.lock().unwrap().reported = Instant::now().checked_sub(REPORT_EVERY);
        assert_eq!(slots.take(c).err().unwrap().report, Some(2));
        consistent(&slots);
    }

    #[test]
    fn a_full_listener_takes_the_place_of_the_source_with_the_most_waiting_while_it_has_two_more() {
        let slots = Slots::new(8, 8);
        let a_conns: Vec<Slot> = (0..4).map(|_| slots.take(addr(1)).unwrap()).collect();
        let b_conns: Vec<Slot> = (0..2).map(|_| slots.take(addr(2)).unwrap()).collect();
        let c_conns: Vec<Slot> = (0..2).map(|_| logged_in(slots.take(addr(3)).unwrap())).collect();
        let e1 = slots.take(addr(5)).unwrap();
        assert!(!open(&slots, &a_conns[0]) && a_conns[1..].iter().all(|s| open(&slots, s)));
        let _e2 = slots.take(addr(5)).unwrap();
        assert!(!open(&slots, &a_conns[1]) && open(&slots, &e1));
        // a, b and e have 2 waiting each: a third from e would leave it with more than the
        // source it took from.
        assert_eq!(slots.take(addr(5)).err().unwrap().reason, "listener_full");
        // A new source takes the place of the one waiting the longest among them: a's third.
        // c has 2 open but none waiting.
        let _f1 = slots.take(addr(6)).unwrap();
        assert!(!open(&slots, &a_conns[2]) && open(&slots, &a_conns[3]));
        assert!(b_conns.iter().chain(&c_conns).all(|s| open(&slots, s)));
        consistent(&slots);
    }

    #[tokio::test]
    async fn a_connection_taken_over_is_told_even_later_and_its_slot_counts_no_more() {
        let slots = Slots::new(2, 2);
        let a1 = slots.take(addr(1)).unwrap();
        let _a2 = slots.take(addr(1)).unwrap();
        let _b1 = slots.take(addr(2)).unwrap();
        tokio::time::timeout(Duration::from_secs(5), a1.taken_over()).await.unwrap();
        // Logging in after that is refused, and dropping it frees nothing twice.
        assert!(!a1.logged_in());
        drop(a1);
        assert_eq!(slots.state.lock().unwrap().open, 2);
        consistent(&slots);
    }

    #[test]
    fn connections_logged_in_are_never_taken_over() {
        let slots = Slots::new(4, 4);
        let held: Vec<Slot> = (0..4).map(|_| logged_in(slots.take(addr(1)).unwrap())).collect();
        assert_eq!(slots.take(addr(2)).err().unwrap().reason, "listener_full");
        assert!(held.iter().all(|s| open(&slots, s)));
        consistent(&slots);
    }

    #[test]
    fn a_busy_connection_goes_last_and_one_logged_out_waits_again_from_then() {
        let slots = Slots::new(4, 4);
        let a1 = logged_in(slots.take(addr(1)).unwrap());
        let a2 = slots.take(addr(1)).unwrap();
        let a3 = slots.take(addr(1)).unwrap();
        // Waits start apart even on a coarse clock.
        std::thread::sleep(Duration::from_millis(2));
        let _b1 = logged_in(slots.take(addr(2)).unwrap());
        a2.busy(true);
        // a2 waits the longest, but is busy.
        let c1 = logged_in(slots.take(addr(3)).unwrap());
        assert!(open(&slots, &a2) && !open(&slots, &a3));
        // a1, the oldest, logs out: it waits from now, after a2.
        a2.busy(false);
        std::thread::sleep(Duration::from_millis(2));
        a1.logged_out();
        let _d1 = slots.take(addr(4)).unwrap();
        assert!(!open(&slots, &a2) && open(&slots, &a1) && open(&slots, &c1));
        consistent(&slots);
    }

    #[test]
    fn a_source_at_its_cap_takes_no_place() {
        let slots = Slots::new(6, 2);
        let local: Vec<Slot> = (0..4).map(|_| slots.take(ip("127.0.0.1")).unwrap()).collect();
        let _a: Vec<Slot> = (0..2).map(|_| slots.take(addr(1)).unwrap()).collect();
        // Loopback has two more waiting than a, but a has all it may have.
        assert_eq!(slots.take(addr(1)).err().unwrap().reason, "source_full");
        assert!(local.iter().all(|s| open(&slots, s)));
        consistent(&slots);
    }

    #[test]
    fn waiting_connections_of_a_few_sources_never_keep_a_newcomer_out() {
        let slots = Slots::new(256, 64);
        let attackers: Vec<Slot> = (1..=4).flat_map(|i| (0..64).map(move |_| addr(i))).map(|a| slots.take(a).unwrap()).collect();
        // Attackers reconnecting take no place: each has all it may have.
        for i in 1..=4 {
            assert_eq!(slots.take(addr(i)).err().unwrap().reason, "source_full");
        }
        // A newcomer from each of 200 other addresses gets in, and logs in.
        let newcomers: Vec<Slot> = (10..210).map(|i| logged_in(slots.take(addr(i)).unwrap())).collect();
        assert_eq!(attackers.iter().filter(|s| open(&slots, s)).count(), 56);
        assert!(newcomers.iter().all(|s| open(&slots, s)));
        consistent(&slots);
    }

    #[test]
    fn loopback_peers_share_only_the_listener_cap_and_make_way_as_one_source() {
        let slots = Slots::new(3, 1);
        let held: Vec<Slot> = (0..3)
            .map(|_| slots.take(ip("127.0.0.1")).unwrap())
            .collect();
        assert_eq!(slots.take(ip("::1")).err().unwrap().reason, "listener_full");
        let other = slots.take(addr(1)).unwrap();
        assert_eq!(held.iter().filter(|s| open(&slots, s)).count(), 2);
        drop((held, other));
        assert!(slots.state.lock().unwrap().sources.is_empty());
        assert_eq!(slots.state.lock().unwrap().open, 0);
    }

    #[test]
    fn counts_stay_consistent_through_any_order_of_takes_logins_and_drops() {
        let slots = Slots::new(16, 6);
        let mut held: Vec<Slot> = Vec::new();
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        for _ in 0..20_000 {
            let peer = ["203.0.113.1", "203.0.113.2", "203.0.113.3", "127.0.0.1", "2001:db8::1"][next(5)];
            match next(5) {
                0 | 1 => held.extend(slots.take(ip(peer))),
                2 => held.extend(slots.take_logged_in(ip(peer))),
                3 if !held.is_empty() => {
                    let i = next(held.len());
                    match next(3) {
                        0 => drop(held[i].logged_in()),
                        1 => held[i].logged_out(),
                        _ => held[i].busy(next(2) == 0),
                    }
                }
                4 if !held.is_empty() => {
                    held.swap_remove(next(held.len()));
                }
                _ => {}
            }
            consistent(&slots);
            let state = slots.state.lock().unwrap();
            assert!(state.open <= 16);
            for (source, counts) in &state.sources {
                assert!(source.is_none() || counts.open <= 6);
            }
        }
        drop(held);
        assert_eq!(slots.state.lock().unwrap().open, 0);
    }
}
