//! What a running VM did in the last minute, seen from the host: CPU time of its systemd unit,
//! bytes on its network interface, and bytes read from and written to its disk. The node reports
//! the sums with every heartbeat and decides nothing; Control compares them with what an unused
//! Sandbox does and keeps a busy one from being stopped as idle (ADR 0019). An idle Stop is
//! checked once more against a reading taken right before it (`Window::usage_at`).

use ortam_proto::VmUsage;
use std::collections::VecDeque;
use std::path::Path;
use std::time::{Duration, Instant};

/// The span the reported sums cover.
pub const WINDOW: Duration = Duration::from_secs(60);

/// The oldest the heartbeats' last reading may be for an idle Stop's reading to be compared
/// with theirs (`Window::usage_at`): ten heartbeats.
const MAX_GAP: Duration = Duration::from_secs(30);

/// Counters that only grow while one VM runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counters {
    pub cpu_usec: u64,
    pub net_bytes: u64,
    pub disk_read_bytes: u64,
    pub disk_written_bytes: u64,
}

impl Counters {
    fn below(&self, earlier: &Counters) -> bool {
        self.cpu_usec < earlier.cpu_usec
            || self.net_bytes < earlier.net_bytes
            || self.disk_read_bytes < earlier.disk_read_bytes
            || self.disk_written_bytes < earlier.disk_written_bytes
    }

    fn since(&self, then: &Counters) -> VmUsage {
        VmUsage {
            cpu_ms: (self.cpu_usec - then.cpu_usec) / 1000,
            net_bytes: self.net_bytes - then.net_bytes,
            disk_read_bytes: self.disk_read_bytes - then.disk_read_bytes,
            disk_written_bytes: self.disk_written_bytes - then.disk_written_bytes,
        }
    }
}

/// The counter readings of one VM over the last minute.
#[derive(Default)]
pub struct Window {
    /// `(cluster_epoch, generation)` of the VM the readings are of.
    run: (i64, i64),
    readings: VecDeque<(Instant, Counters)>,
}

impl Window {
    /// Adds a reading of the VM at `run` and returns what it did in the minute before `at`.
    /// `None` until readings of this run span a minute: nothing is known yet. A reading
    /// that is lower than the one before (the counters were reset) starts over as well. A gap
    /// between two readings (a heartbeat held up) does not: the counters only grow, so what
    /// the VM did in the gap is in the next reading.
    pub fn add(&mut self, run: (i64, i64), at: Instant, now: Counters) -> Option<VmUsage> {
        let went_back = self.readings.back().is_some_and(|(_, last)| now.below(last));
        if run != self.run || went_back {
            self.run = run;
            self.readings.clear();
        }
        self.readings.push_back((at, now));
        // The newest reading that is a minute old or older is what `now` is compared with;
        // older ones are of no use.
        while self.readings.len() > 1 && at.duration_since(self.readings[1].0) >= WINDOW {
            self.readings.pop_front();
        }
        let (since, then) = self.readings[0];
        let span = at.duration_since(since);
        if span < WINDOW {
            return None;
        }
        // Readings come with the heartbeats, so the span is a minute plus at most one gap. All
        // of it is reported as the last minute: too much rather than too little.
        Some(now.since(&then))
    }

    /// What the VM did in the minute before `at`, from a reading `now` that is not kept: the
    /// readings stay the heartbeats' alone, in the order they were taken. `None` whenever
    /// `add` would not know either, and when the heartbeats' last reading is older than
    /// `MAX_GAP`: the Stop then waits for a heartbeat.
    pub fn usage_at(&self, run: (i64, i64), at: Instant, now: Counters) -> Option<VmUsage> {
        let (last_at, last) = self.readings.back()?;
        if run != self.run || now.below(last) || at.saturating_duration_since(*last_at) > MAX_GAP {
            return None;
        }
        let (_, then) = self.readings.iter().rev().find(|(taken, _)| at.saturating_duration_since(*taken) >= WINDOW)?;
        Some(now.since(then))
    }
}

/// `usage_usec` from a cgroup's `cpu.stat`.
pub fn parse_cpu_usec(cpu_stat: &str) -> Option<u64> {
    cpu_stat.lines().find_map(|line| line.strip_prefix("usage_usec ")?.trim().parse().ok())
}

/// CPU time of the cgroup `control_group` (a unit's `ControlGroup` property), in microseconds.
pub fn cpu_usec(control_group: &str) -> Option<u64> {
    let stat = Path::new("/sys/fs/cgroup").join(control_group.trim_start_matches('/')).join("cpu.stat");
    parse_cpu_usec(&std::fs::read_to_string(stat).ok()?)
}

/// Bytes a VM received and sent on its interface `tap`, both directions together. An isolated
/// Sandbox has no interface and moves nothing; any other VM's interface that cannot be read
/// is not known to be quiet.
pub fn net_bytes(isolated: bool, tap: &str) -> Option<u64> {
    if isolated {
        return Some(0);
    }
    let read = |counter: &str| -> Option<u64> {
        let path = Path::new("/sys/class/net").join(tap).join("statistics").join(counter);
        std::fs::read_to_string(path).ok()?.trim().parse().ok()
    };
    Some(read("rx_bytes")? + read("tx_bytes")?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_interface_that_cannot_be_read_is_unknown_and_an_isolated_vm_has_none() {
        assert_eq!(net_bytes(false, "no-such-interface"), None);
        assert_eq!(net_bytes(true, "no-such-interface"), Some(0));
    }

    fn counters(cpu_usec: u64, net_bytes: u64) -> Counters {
        Counters { cpu_usec, net_bytes, disk_read_bytes: 0, disk_written_bytes: 0 }
    }

    #[test]
    fn usage_is_known_once_readings_span_a_minute_and_covers_the_last_one() {
        let (mut window, t0) = (Window::default(), Instant::now());
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        assert_eq!(window.add((1, 1), at(0), counters(1_000_000, 100)), None);
        assert_eq!(window.add((1, 1), at(30), counters(4_000_000, 100)), None);
        assert_eq!(window.add((1, 1), at(57), counters(4_500_000, 100)), None);
        // 60 s after the first reading: everything since then.
        let usage = window.add((1, 1), at(60), counters(7_000_000, 700)).unwrap();
        assert_eq!(usage, VmUsage { cpu_ms: 6000, net_bytes: 600, disk_read_bytes: 0, disk_written_bytes: 0 });
        // 90 s: the reading at 30 s is the newest one a minute old. What happened before it
        // no longer counts.
        let usage = window.add((1, 1), at(90), counters(7_000_000, 700)).unwrap();
        assert_eq!(usage, VmUsage { cpu_ms: 3000, net_bytes: 600, disk_read_bytes: 0, disk_written_bytes: 0 });
        // Quiet from then on: nothing.
        window.add((1, 1), at(120), counters(7_000_000, 700));
        let usage = window.add((1, 1), at(150), counters(7_000_000, 700)).unwrap();
        assert_eq!(usage, VmUsage { cpu_ms: 0, net_bytes: 0, disk_read_bytes: 0, disk_written_bytes: 0 });
        // Readings up to 30 s apart: everything since the newest reading a minute old counts,
        // here 89 s. Work is never thinned out over a longer span.
        window.add((1, 1), at(180), counters(7_000_000, 700));
        window.add((1, 1), at(209), counters(7_000_000, 700));
        let usage = window.add((1, 1), at(239), counters(11_000_000, 1000)).unwrap();
        assert_eq!(usage, VmUsage { cpu_ms: 4000, net_bytes: 300, disk_read_bytes: 0, disk_written_bytes: 0 });
    }

    /// A heartbeat held up (by the group's lock, while another Sandbox starts or stops) leaves
    /// a gap between two readings. The counters cover it: a VM that was quiet throughout is
    /// known quiet, one that worked in the gap shows it.
    #[test]
    fn a_gap_in_the_readings_is_covered_by_the_counters() {
        let (mut window, t0) = (Window::default(), Instant::now());
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let limits = ortam_proto::BusyAbove { cpu_ms_per_min: 3000, net_bytes_per_min: 256, disk_read_bytes_per_min: 4 << 20, disk_written_bytes_per_min: 1 << 20 };
        let mut cpu = 0;
        for secs in (0..=120).step_by(3) {
            cpu += 15_000;
            window.add((1, 1), at(secs), counters(cpu, 0));
        }
        // 45 s without a reading, as in exp33, quiet throughout: known, and quiet.
        let quiet = window.add((1, 1), at(165), counters(cpu + 225_000, 0)).unwrap();
        assert!(!quiet.shows_use(limits), "{quiet:?}");
        assert_eq!(quiet.cpu_ms, 300, "the minute before the gap's end and no more");
        // Another 45 s gap, with a build in it: use.
        let busy = window.add((1, 1), at(210), counters(cpu + 225_000 + 60_000_000, 0)).unwrap();
        assert!(busy.shows_use(limits), "{busy:?}");
        // A gap longer than a minute: all of it counts as the last minute, too much rather
        // than too little.
        let long = window.add((1, 1), at(300), counters(cpu + 225_000 + 60_000_000 + 3_000_000, 0)).unwrap();
        assert_eq!(long.cpu_ms, 3000);
    }

    #[test]
    fn another_run_or_counters_that_went_back_start_over() {
        let (mut window, t0) = (Window::default(), Instant::now());
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        window.add((1, 1), at(0), counters(0, 0));
        window.add((1, 1), at(30), counters(5, 5));
        assert!(window.add((1, 1), at(60), counters(5, 5)).is_some());
        // The Sandbox was restarted: a new VM, nothing known about its last minute.
        assert_eq!(window.add((1, 2), at(63), counters(900, 900)), None);
        assert_eq!(window.add((1, 2), at(93), counters(1000, 900)), None);
        assert!(window.add((1, 2), at(123), counters(1000, 900)).is_some());
        // Counters that went back are not compared with the earlier ones.
        assert_eq!(window.add((1, 2), at(126), counters(10, 900)), None);
    }

    #[test]
    fn disk_io_counts_like_the_other_counters_and_a_disk_counter_that_went_back_starts_over() {
        let (mut window, t0) = (Window::default(), Instant::now());
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let disk = |bytes| Counters { cpu_usec: 0, net_bytes: 0, disk_read_bytes: bytes, disk_written_bytes: bytes };
        window.add((1, 1), at(0), disk(4096));
        window.add((1, 1), at(30), disk(8192));
        let usage = window.add((1, 1), at(60), disk(3 << 20)).unwrap();
        assert_eq!((usage.disk_read_bytes, usage.disk_written_bytes), ((3 << 20) - 4096, (3 << 20) - 4096));
        assert_eq!(window.add((1, 1), at(63), disk(4096)), None);
    }

    /// An idle Stop reads the VM once more, between two heartbeats. Whatever the VM did after
    /// the last heartbeat is in the minute that reading reports, and the reading leaves the
    /// heartbeats' own readings as they were.
    #[test]
    fn a_reading_between_heartbeats_covers_what_the_vm_did_since_the_last_one_and_is_not_kept() {
        let (mut window, t0) = (Window::default(), Instant::now());
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let limits = ortam_proto::BusyAbove { cpu_ms_per_min: 3000, net_bytes_per_min: 256, disk_read_bytes_per_min: 4 << 20, disk_written_bytes_per_min: 1 << 20 };
        let mut cpu = 0;
        for secs in (0..=120).step_by(3) {
            cpu += 15_000;
            let quiet = window.add((1, 1), at(secs), counters(cpu, 0));
            assert!(secs < 60 || !quiet.unwrap().shows_use(limits));
        }
        // Unused until the Stop reads at 122 s.
        assert!(!window.usage_at((1, 1), at(122), counters(cpu + 10_000, 0)).unwrap().shows_use(limits));
        // A build on both vCPUs starts right after the heartbeat at 120 s: the Stop's reading
        // sees it.
        let at_stop = window.usage_at((1, 1), at(122), counters(cpu + 4_000_000, 0)).unwrap();
        assert!(at_stop.shows_use(limits), "{at_stop:?}");
        // Another run, counters that went back, or no heartbeat for longer than a gap: unknown.
        assert_eq!(window.usage_at((1, 2), at(122), counters(cpu, 0)), None);
        assert_eq!(window.usage_at((1, 1), at(122), counters(cpu - 1, 0)), None);
        assert_eq!(window.usage_at((1, 1), at(151), counters(cpu, 0)), None);
        // The next heartbeat's reading is compared with the heartbeats' readings only.
        let next = window.add((1, 1), at(123), counters(cpu + 15_000, 0)).unwrap();
        assert_eq!(next.cpu_ms, 300);
    }

    #[test]
    fn cpu_time_is_read_from_cpu_stat() {
        assert_eq!(parse_cpu_usec("usage_usec 4711\nuser_usec 4000\nsystem_usec 711\n"), Some(4711));
        assert_eq!(parse_cpu_usec("user_usec 4000\n"), None);
    }
}
