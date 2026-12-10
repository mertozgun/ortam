//! Connection slots for a network listener (ADR 0014): a cap on the connections open at once,
//! and a smaller cap on those from one source, so one client cannot take every slot.
//!
//! Per-source limits never apply to loopback peers. Behind a reverse proxy every client comes
//! from loopback, and limiting each of them is then the proxy's job.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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

struct State {
    open: usize,
    by_source: HashMap<IpAddr, usize>,
    refused: u64,
    reported: Option<Instant>,
}

/// One open connection's slot, given back when dropped.
pub struct Slot {
    slots: Arc<Slots>,
    source: Option<IpAddr>,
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
        Arc::new(Self {
            max,
            max_per_source,
            state: Mutex::new(State {
                open: 0,
                by_source: HashMap::new(),
                refused: 0,
                reported: None,
            }),
        })
    }

    /// A slot for a connection from `peer`, held until the returned value is dropped.
    pub fn take(self: &Arc<Self>, peer: IpAddr) -> Result<Slot, Refused> {
        let source = source(peer);
        let mut state = self.state.lock().unwrap();
        let from_source = source
            .and_then(|s| state.by_source.get(&s).copied())
            .unwrap_or(0);
        let reason = if state.open >= self.max {
            "listener_full"
        } else if from_source >= self.max_per_source {
            "source_full"
        } else {
            state.open += 1;
            if let Some(source) = source {
                state.by_source.insert(source, from_source + 1);
            }
            return Ok(Slot {
                slots: self.clone(),
                source,
            });
        };
        state.refused += 1;
        let due = state.reported.is_none_or(|at| at.elapsed() >= REPORT_EVERY);
        let report = due.then(|| {
            state.reported = Some(Instant::now());
            std::mem::take(&mut state.refused)
        });
        Err(Refused { reason, report })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut state = self.slots.state.lock().unwrap();
        state.open -= 1;
        if let Some(source) = self.source {
            match state.by_source.get_mut(&source) {
                Some(open) if *open > 1 => *open -= 1,
                _ => {
                    state.by_source.remove(&source);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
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
        let (a, b, c) = (ip("203.0.113.1"), ip("203.0.113.2"), ip("203.0.113.3"));
        let a1 = slots.take(a).unwrap();
        let _a2 = slots.take(a).unwrap();
        let refused = slots.take(a).err().unwrap();
        assert_eq!((refused.reason, refused.report), ("source_full", Some(1)));
        // Another source is not affected, and a freed slot can be taken again.
        let _b1 = slots.take(b).unwrap();
        drop(a1);
        let _a3 = slots.take(a).unwrap();
        let _b2 = slots.take(b).unwrap();
        // The listener's cap counts every source. Refusals shortly after a reported one are
        // counted, not reported.
        let refused = slots.take(c).err().unwrap();
        assert_eq!((refused.reason, refused.report), ("listener_full", None));
        slots.state.lock().unwrap().reported = Instant::now().checked_sub(REPORT_EVERY);
        assert_eq!(slots.take(c).err().unwrap().report, Some(2));
        assert!(slots.state.lock().unwrap().by_source.len() <= 2);
    }

    #[test]
    fn loopback_peers_share_only_the_listener_cap() {
        let slots = Slots::new(3, 1);
        let held: Vec<Slot> = (0..3)
            .map(|_| slots.take(ip("127.0.0.1")).unwrap())
            .collect();
        assert_eq!(slots.take(ip("::1")).err().unwrap().reason, "listener_full");
        drop(held);
        assert!(slots.state.lock().unwrap().by_source.is_empty());
        assert_eq!(slots.state.lock().unwrap().open, 0);
    }
}
