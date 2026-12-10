//! Ends a guest's memory thrash. Without swap the kernel kills a process only once nothing
//! can be reclaimed; until then it evicts program text and page cache, reads them back and
//! evicts them again, for as long as an hour (exp33). This watches for that instead: when
//! memory stays low (`memory_low`) for `LOW_FOR`, the user process with the highest
//! `oom_score` gets SIGTERM, and SIGKILL once memory is that low again `KILL_AFTER` or more
//! after it (until `PICK_EVERY` after it). At most one process gets SIGTERM per `PICK_EVERY`,
//! and none while the last one picked is still being followed. Only processes of the user's work are picked: SSH sessions and Executions (the
//! cgroups `ortam-guest` makes) and Docker's containers. Every step goes to the journal (this
//! program's output); a Sandbox has no event log, but an Execution that loses a process this
//! way ends as `resource_exhausted` (`ended_below`).

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// The least bound on MemAvailable.
const FLOOR_KIB: u64 = 100 * 1024;
/// The most bound on MemAvailable: a large Sandbox's healthy work can run with little left
/// (exp37's traces: all but 330 MiB of an 8 GiB guest's memory held, 19 MiB available, nothing
/// stalled).
const CAP_KIB: u64 = 256 * 1024;
/// Tasks stalled on memory over this share of the time (`/proc/pressure/memory`, `some avg10`,
/// %): in exp37's traces VS Code answered go-to-definition within 1 s with at most 13.6 %, and
/// took 11 s or more, or gave up, after 32.7 % or more; its thrashes stalled 30 to 60 %.
const STALLED_PERCENT: f64 = 25.0;
/// File pages read back after eviction faster than this, over 2 s: exp37's thrash loads re-read
/// 150 to 210 MiB/s with little stall; in the traces, healthy work under the bound re-read at most
/// 38.3 MiB/s before a quick go-to-definition.
const REFAULT_MIB_S: f64 = 100.0;

/// The bound on MemAvailable: `min(max(5 % of MemTotal, 100 MiB), 256 MiB)`. exp33's heaviest
/// build that was fine dipped to 10.4 % of a 4 GiB guest.
pub fn limit_kib(total_kib: u64) -> u64 {
    (total_kib / 20).clamp(FLOOR_KIB, CAP_KIB)
}

/// Whether memory is low: MemAvailable at or below `limit_kib`, and the guest suffering for it,
/// with tasks stalled on memory over `STALLED_PERCENT` of the time or file pages read back over
/// `REFAULT_MIB_S`. Little memory left alone is not thrashing (exp37).
pub fn memory_low(total_kib: u64, available_kib: u64, stalled_percent: f64, refault_mib_s: f64) -> bool {
    available_kib <= limit_kib(total_kib) && (stalled_percent > STALLED_PERCENT || refault_mib_s > REFAULT_MIB_S)
}

/// `some avg10` of `/proc/pressure/memory`: the share of the last 10 s that some task waited for
/// memory, in %.
pub fn parse_stalled(text: &str) -> Option<f64> {
    text.lines()
        .find_map(|line| line.strip_prefix("some ")?.split_whitespace().find_map(|f| f.strip_prefix("avg10=")?.parse().ok()))
}

/// `workingset_refault_file` of `/proc/vmstat`: file pages read back after eviction, ever.
pub fn parse_refaults(text: &str) -> Option<u64> {
    text.lines().find_map(|line| line.strip_prefix("workingset_refault_file ")?.trim().parse().ok())
}

/// The time over which the refault rate is taken.
const REFAULT_OVER: Duration = Duration::from_secs(2);

/// The refault counter's readings of about the last `REFAULT_OVER`, for a rate.
pub struct Refaults {
    window: VecDeque<(Instant, u64)>,
}

impl Refaults {
    pub const fn new() -> Self {
        Self { window: VecDeque::new() }
    }

    /// Takes the counter's reading at `now` and gives the rate, in MiB/s, since the newest reading
    /// at least `REFAULT_OVER` old: over 2 s, or over the gap and what followed it when the watch
    /// did not run (a thrash slows it, and what was read back in the gap still counts). 0 until
    /// there is such a reading: at the start and after the counter went back.
    pub fn rate(&mut self, now: Instant, pages: u64, page_bytes: u64) -> f64 {
        if let Some(&(_, before)) = self.window.back()
            && pages < before
        {
            self.window.clear();
        }
        self.window.push_back((now, pages));
        while self.window.len() > 2 && now.duration_since(self.window[1].0) >= REFAULT_OVER {
            self.window.pop_front();
        }
        let (then, before) = self.window[0];
        let seconds = now.duration_since(then).as_secs_f64();
        if now.duration_since(then) < REFAULT_OVER {
            return 0.0;
        }
        (pages - before) as f64 * page_bytes as f64 / (1u64 << 20) as f64 / seconds
    }
}

impl Default for Refaults {
    fn default() -> Self {
        Self::new()
    }
}

/// `(MemTotal, MemAvailable)` in KiB from `/proc/meminfo`.
pub fn parse_meminfo(text: &str) -> Option<(u64, u64)> {
    let field = |name: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(':')?.split_whitespace().next()?.parse::<u64>().ok())
    };
    Some((field("MemTotal")?, field("MemAvailable")?))
}

/// When the process started (field 22 of `/proc/<pid>/stat`, in clock ticks since boot): with
/// the pid, what tells one process from a later one that got the same pid.
pub fn parse_stat_start(stat: &str) -> Option<u64> {
    // The name in parentheses can hold spaces and parentheses itself: count from the last ')'.
    stat.rsplit_once(')')?.1.split_whitespace().nth(19)?.parse().ok()
}

/// A process that may be picked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub pid: i32,
    pub start: u64,
    pub oom_score: i64,
    /// Its cgroup, relative to the cgroup mount, as `/proc/<pid>/cgroup` says (`0::/...`).
    pub cgroup: String,
    pub comm: String,
}

fn under(cgroup: &str, root: &str) -> bool {
    cgroup.trim_start_matches('/').strip_prefix(root).is_some_and(|rest| rest.starts_with('/'))
}

/// Whether a process in `cgroup` is the user's work: below `ortam-ssh` or `ortam-exec`, or in
/// one of Docker's container scopes. Nothing else is: not this program, not systemd or its
/// services (journald, Docker's daemon), not what PID 1 started outside those.
pub fn users_cgroup(cgroup: &str) -> bool {
    if under(cgroup, crate::SSH_CGROUP_DIR) || under(cgroup, crate::EXEC_CGROUP_DIR) {
        return true;
    }
    cgroup
        .trim_start_matches('/')
        .strip_prefix("system.slice/")
        .and_then(|rest| rest.split('/').next())
        .is_some_and(|scope| scope.starts_with("docker-") && scope.ends_with(".scope"))
}

/// The process to end: the user's one with the highest `oom_score` (the kernel's own choice,
/// which follows memory use and `oom_score_adj`), the youngest on a tie. Never PID 1,
/// `own_pid`, one in `skip` (`(pid, start)` of processes that outlived SIGKILL), or one with a
/// score of 0 or less (`oom_score_adj` -1000 opts out).
/// `who` gives each item's process.
pub fn pick<T>(items: impl IntoIterator<Item = T>, who: impl Fn(&T) -> &Candidate, own_pid: i32, skip: &[(i32, u64)]) -> Option<T> {
    items.into_iter().fold(None, |best, item| {
        let c = who(&item);
        if eligible(c, own_pid, skip) && best.as_ref().is_none_or(|b| better(c, who(b))) { Some(item) } else { best }
    })
}

/// Whether `c` may be picked at all (see `pick`).
fn eligible(c: &Candidate, own_pid: i32, skip: &[(i32, u64)]) -> bool {
    c.pid > 1 && c.pid != own_pid && c.oom_score > 0 && users_cgroup(&c.cgroup) && !skip.contains(&(c.pid, c.start))
}

/// Whether `a` is picked before `b`: a higher `oom_score`, or the same and younger (started
/// later; then the higher pid). Of equal programs, the one started last has done the least work.
fn better(a: &Candidate, b: &Candidate) -> bool {
    a.oom_score.cmp(&b.oom_score).then(a.start.cmp(&b.start)).then(a.pid.cmp(&b.pid)).is_gt()
}

/// The Execution a process in `cgroup` belongs to: its cgroup `ortam-exec/<exec>`.
fn execution_of(cgroup: &str) -> Option<&str> {
    let cg = cgroup.trim_matches('/');
    let rest = cg.strip_prefix(crate::EXEC_CGROUP_DIR)?.strip_prefix('/')?;
    let exec = rest.split('/').next().filter(|e| !e.is_empty())?;
    Some(&cg[..crate::EXEC_CGROUP_DIR.len() + 1 + exec.len()])
}

/// The processes of Executions that were signalled for memory, until their Execution reports
/// its end. `V` tells whether the process is gone (a pidfd).
pub struct Ended<V> {
    next_id: u64,
    entries: Vec<Note<V>>,
    /// Executions being cancelled or timed out, until they report: what ends in them is not
    /// ended for memory.
    ending: Vec<String>,
    /// Executions that have reported but whose cgroup is still there (a process they left
    /// behind): nobody asks about them again, so they take no note.
    reported: Vec<String>,
}

/// A process of an Execution signalled for memory.
struct Note<V> {
    id: u64,
    /// The Execution's cgroup.
    exec: String,
    /// `None` once the process is known to be gone, so its pidfd is closed.
    victim: Option<V>,
    /// Still there when its Execution began to be cancelled or timed out: if it ends now, that
    /// is what ended it (unless the cancel is taken back).
    by_cancel: bool,
}

impl<V> Ended<V> {
    pub const fn new() -> Self {
        Self { next_id: 0, entries: Vec::new(), ending: Vec::new(), reported: Vec::new() }
    }

    /// Notes a process of `cgroup` about to be signalled, if it is an Execution's: only an
    /// Execution has a place to report it. Notes of Executions whose cgroup no longer `exists`
    /// go first, and the pidfds of processes already gone are closed. An Execution that already
    /// lost a process needs no second note.
    pub fn note(&mut self, cgroup: &str, victim: V, gone: impl Fn(&V) -> bool, exists: impl Fn(&str) -> bool) -> Option<u64> {
        self.entries.retain(|n| exists(&n.exec));
        self.ending.retain(|exec| exists(exec));
        self.reported.retain(|exec| exists(exec));
        for n in &mut self.entries {
            if n.victim.as_ref().is_some_and(&gone) {
                n.victim = None;
            }
        }
        let exec = execution_of(cgroup)?;
        if self.ending.iter().chain(&self.reported).any(|e| e == exec)
            || self.entries.iter().any(|n| n.exec == exec && n.victim.is_none() && !n.by_cancel)
        {
            return None;
        }
        self.next_id += 1;
        self.entries.push(Note { id: self.next_id, exec: exec.to_owned(), victim: Some(victim), by_cancel: false });
        Some(self.next_id)
    }

    /// Sets aside the notes of processes still there in the Execution whose cgroup is `cgroup`,
    /// and takes no new ones until it reports: it is being ended for another reason (cancelled,
    /// timed out), which is what ends them now.
    /// What it set aside is returned, for `undo`.
    pub fn ending(&mut self, cgroup: &str, gone: impl Fn(&V) -> bool) -> Option<Undo> {
        let exec = execution_of(cgroup)?;
        let mut set_aside = Vec::new();
        for n in self.entries.iter_mut().filter(|n| n.exec == exec && !n.by_cancel) {
            if n.victim.as_ref().is_some_and(|v| !gone(v)) {
                n.by_cancel = true;
                set_aside.push(n.id);
            }
        }
        let marked = !self.ending.iter().any(|e| e == exec);
        if marked {
            self.ending.push(exec.to_owned());
        }
        Some(Undo { exec: exec.to_owned(), marked, set_aside })
    }

    /// Takes back what one `ending` did: its cancel found nothing to kill or could not kill.
    /// What another cancel or a timeout did stays.
    pub fn undo(&mut self, undo: Undo) {
        if undo.marked {
            self.ending.retain(|e| *e != undo.exec);
        }
        for n in self.entries.iter_mut().filter(|n| undo.set_aside.contains(&n.id)) {
            n.by_cancel = false;
        }
    }

    /// Forgets a note whose signal was not sent.
    pub fn forget(&mut self, id: u64) {
        self.entries.retain(|n| n.id != id);
    }

    /// Whether a process of the Execution whose cgroup is `cgroup` (relative to the cgroup
    /// mount) was signalled for memory and is gone. Every note of that Execution is forgotten:
    /// it reports now, and takes no note while its cgroup is still there (a process it left
    /// behind). Marks of Executions whose cgroup no longer `exists` go.
    pub fn ended_below(&mut self, cgroup: &str, gone: impl Fn(&V) -> bool, exists: impl Fn(&str) -> bool) -> bool {
        let Some(exec) = execution_of(cgroup) else {
            return false;
        };
        self.ending.retain(|e| e != exec && exists(e));
        self.reported.retain(|e| exists(e));
        self.reported.push(exec.to_owned());
        let mut ended = false;
        self.entries.retain(|n| {
            let mine = n.exec == exec;
            if mine && !n.by_cancel && n.victim.as_ref().is_none_or(&gone) {
                ended = true;
            }
            !mine
        });
        ended
    }
}

/// What one `Ended::ending` did.
pub struct Undo {
    exec: String,
    marked: bool,
    set_aside: Vec<u64>,
}

impl<V> Default for Ended<V> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_os = "linux")]
pub use run::{ended_below, killing, watch};

/// Whether this ended a process of the Execution whose cgroup is `cgroup`. Only Linux has the
/// watch.
#[cfg(not(target_os = "linux"))]
pub fn ended_below(_cgroup: &str) -> bool {
    false
}

/// Runs `kill`. Only Linux has the watch.
#[cfg(not(target_os = "linux"))]
pub fn killing<T>(_cgroup: &str, kill: impl FnOnce() -> T, _sent: impl Fn(&T) -> bool) -> T {
    kill()
}

#[cfg(target_os = "linux")]
mod run {
    use super::{Candidate, Ended, Refaults, execution_of, limit_kib, memory_low, parse_meminfo, parse_refaults, parse_stalled, parse_stat_start, pick, users_cgroup};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use tracing::{info, warn};

    /// How long memory must stay low before a process is picked.
    const LOW_FOR: Duration = Duration::from_secs(2);
    /// How long a process has after SIGTERM before SIGKILL, if memory is low then (or later,
    /// until `PICK_EVERY` after SIGTERM: one sample not low does not spare it).
    const KILL_AFTER: Duration = Duration::from_secs(5);
    /// The least time between two SIGTERMs, and how long a process may outlive SIGKILL before
    /// it is passed over.
    const PICK_EVERY: Duration = Duration::from_secs(10);
    /// How often memory is read.
    const POLL: Duration = Duration::from_millis(250);
    /// How often the processes are looked through while memory is low and none was picked.
    const LOOK_EVERY: Duration = Duration::from_secs(1);

    static ENDED: Mutex<Ended<Arc<OwnedFd>>> = Mutex::new(Ended::new());

    /// A process looked at, held by a pidfd opened before it was read: what was read is that
    /// process's, and a pid used again later is never signalled.
    struct Held {
        who: Candidate,
        pidfd: OwnedFd,
    }

    /// Whether this ended a process of the Execution whose cgroup is `cgroup` (relative to the
    /// cgroup mount); asked once, when the Execution ends.
    pub fn ended_below(cgroup: &str) -> bool {
        ENDED.lock().unwrap().ended_below(cgroup, |pidfd| gone(pidfd), |exec| Path::new(crate::CGROUP_MOUNT).join(exec).exists())
    }

    /// Runs `kill`, which cancels or times out the Execution whose cgroup is `cgroup` (relative
    /// to the cgroup mount): a process of it that got SIGTERM and is still there is ended by
    /// that, not for memory. If `kill` was not `sent`, nothing changes. One step for the watch.
    pub fn killing<T>(cgroup: &str, kill: impl FnOnce() -> T, sent: impl Fn(&T) -> bool) -> T {
        let mut ended = ENDED.lock().unwrap();
        let undo = ended.ending(cgroup, |pidfd| gone(pidfd));
        let result = kill();
        if !sent(&result) && let Some(undo) = undo {
            ended.undo(undo);
        }
        result
    }

    /// The process of the user's cgroups below `cgroup_mount` to end (`pick`), held. Only the
    /// best one so far stays open while the others are looked at.
    fn best(cgroup_mount: &Path, own_pid: i32, skip: &[(i32, u64)]) -> Option<Held> {
        let mut pids = Vec::new();
        let mut roots = vec![cgroup_mount.join(crate::SSH_CGROUP_DIR), cgroup_mount.join(crate::EXEC_CGROUP_DIR)];
        if let Ok(entries) = std::fs::read_dir(cgroup_mount.join("system.slice")) {
            roots.extend(entries.flatten().map(|e| e.path()).filter(|p| {
                p.file_name().map(|n| n.to_string_lossy()).is_some_and(|n| n.starts_with("docker-") && n.ends_with(".scope"))
            }));
        }
        for root in roots {
            collect_pids(&root, &mut pids);
        }
        pick(pids.into_iter().filter_map(look), |h| &h.who, own_pid, skip)
    }

    fn collect_pids(dir: &Path, pids: &mut Vec<i32>) {
        if let Ok(procs) = std::fs::read_to_string(dir.join("cgroup.procs")) {
            pids.extend(procs.lines().filter_map(|l| l.trim().parse::<i32>().ok()));
        }
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    collect_pids(&entry.path(), pids);
                }
            }
        }
    }

    fn read_lossy(path: &Path) -> Option<String> {
        std::fs::read(path).ok().map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
    }

    /// What memory looks like now.
    #[derive(Clone, Copy)]
    struct Reading {
        available: u64,
        limit: u64,
        stalled: f64,
        refault_mib_s: f64,
        low: bool,
    }

    /// Reads memory, its pressure and its refaults.
    struct Gauge {
        refaults: Refaults,
        page_bytes: u64,
        last_unreadable: Option<Instant>,
    }

    impl Gauge {
        fn new() -> Self {
            let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            Self { refaults: Refaults::new(), page_bytes: if page > 0 { page as u64 } else { 4096 }, last_unreadable: None }
        }

        /// The reading now; `None`, said in the journal at most once a minute, when a file the
        /// watch needs cannot be read (a kernel without memory pressure, say): the watch then
        /// does nothing.
        fn read(&mut self) -> Option<Reading> {
            let read = || -> Option<(u64, u64, f64, u64)> {
                let (total, available) = parse_meminfo(&read_lossy(Path::new("/proc/meminfo"))?)?;
                let stalled = parse_stalled(&read_lossy(Path::new("/proc/pressure/memory"))?)?;
                let refaults = parse_refaults(&read_lossy(Path::new("/proc/vmstat"))?)?;
                Some((total, available, stalled, refaults))
            };
            let Some((total, available, stalled, refaults)) = read() else {
                if self.last_unreadable.is_none_or(|at| at.elapsed() >= Duration::from_secs(60)) {
                    warn!(event = "memory_unreadable", "cannot read /proc/meminfo, /proc/pressure/memory or workingset_refault_file of /proc/vmstat: the memory watch does nothing");
                    self.last_unreadable = Some(Instant::now());
                }
                return None;
            };
            let refault_mib_s = self.refaults.rate(Instant::now(), refaults, self.page_bytes);
            Some(Reading { available, limit: limit_kib(total), stalled, refault_mib_s, low: memory_low(total, available, stalled, refault_mib_s) })
        }

        /// The reading now, if memory is low.
        fn low(&mut self) -> Option<Reading> {
            self.read().filter(|r| r.low)
        }
    }

    /// Opens the process `pid` and reads it. If it is still there after the read, what was
    /// read is the pidfd's process: its pid cannot have been used again while it lives.
    fn look(pid: i32) -> Option<Held> {
        let pidfd = pidfd_open(pid)?;
        let who = read(pid)?;
        (!gone(&pidfd)).then_some(Held { who, pidfd })
    }

    fn read(pid: i32) -> Option<Candidate> {
        let proc_dir = PathBuf::from(format!("/proc/{pid}"));
        let oom_score = read_lossy(&proc_dir.join("oom_score"))?.trim().parse().ok()?;
        let start = parse_stat_start(&read_lossy(&proc_dir.join("stat"))?)?;
        let cgroup = read_lossy(&proc_dir.join("cgroup"))?.lines().find_map(|l| l.strip_prefix("0::").map(str::to_owned))?;
        let comm = read_lossy(&proc_dir.join("comm"))?.trim().to_owned();
        Some(Candidate { pid, start, oom_score, cgroup, comm })
    }

    fn pidfd_open(pid: i32) -> Option<OwnedFd> {
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::c_long, 0 as libc::c_long) };
        (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd as i32) })
    }

    fn pidfd_signal(pidfd: &OwnedFd, signal: i32) -> bool {
        let sent = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd.as_raw_fd() as libc::c_long,
                signal as libc::c_long,
                std::ptr::null::<libc::siginfo_t>(),
                0 as libc::c_long,
            )
        };
        sent == 0
    }

    /// Whether the process of `pidfd` has ended (its pidfd is readable then).
    fn gone(pidfd: &OwnedFd) -> bool {
        let mut fds = libc::pollfd { fd: pidfd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        unsafe { libc::poll(&mut fds, 1, 0) > 0 }
    }

    /// The held process as it is now, if it may still be signalled: still there, still in the
    /// user's cgroups and not opted out with `oom_score_adj` -1000 (it may have moved or opted
    /// out since). Its `oom_score` may be 0 for a moment (while it exits, or in `vfork`).
    fn still_eligible(pidfd: &OwnedFd, who: &Candidate) -> Option<Candidate> {
        let opted_out = read_lossy(&PathBuf::from(format!("/proc/{}/oom_score_adj", who.pid))).is_none_or(|adj| adj.trim() == "-1000");
        read(who.pid).filter(|now| now.start == who.start && !opted_out && users_cgroup(&now.cgroup) && !gone(pidfd))
    }

    /// What became of a process due for SIGKILL.
    enum Kill {
        /// With the reading that allowed it.
        Sent(Reading),
        Ended,
        /// Past `PICK_EVERY` after SIGTERM, out of the user's cgroups or opted out: its note is
        /// taken back.
        Spared,
        NotLow,
    }

    struct Picked {
        pidfd: Arc<OwnedFd>,
        who: Candidate,
        /// Its note for its Execution, taken back if the process is spared.
        note: Option<u64>,
        termed_at: Instant,
        killed_at: Option<Instant>,
    }

    /// Stops following a process that got SIGTERM and was spared SIGKILL: if it ends later,
    /// its Execution did not lose it for memory.
    /// One that ended by then counts as ended: decided under the lock, so an Execution asking
    /// at that moment sees one or the other.
    /// Whether it was spared (it had not ended).
    fn spare(p: &Picked) -> bool {
        let mut ended = ENDED.lock().unwrap();
        if gone(&p.pidfd) {
            return false;
        }
        if let Some(id) = p.note {
            ended.forget(id);
        }
        true
    }

    /// Watches memory for as long as the program runs. `cgroup_mount` is `/sys/fs/cgroup`.
    pub fn watch(cgroup_mount: PathBuf) {
        let own_pid = std::process::id() as i32;
        let mut gauge = Gauge::new();
        let mut low_since: Option<Instant> = None;
        let mut last_term: Option<Instant> = None;
        let mut last_none_warned: Option<Instant> = None;
        let mut last_look: Option<Instant> = None;
        let mut picked: Option<Picked> = None;
        // Processes that outlived SIGKILL (stuck in the kernel), until they are gone.
        let mut outlived_kill: Vec<(Candidate, Arc<OwnedFd>)> = Vec::new();
        loop {
            std::thread::sleep(POLL);
            let Some(reading) = gauge.read() else {
                // Memory unknown: low again only after `LOW_FOR` of readings.
                low_since = None;
                continue;
            };
            let (available, low) = (reading.available, reading.low);
            let now = Instant::now();
            // Readings far apart (this thread did not run, as in a thrash) still make a stretch:
            // starting `LOW_FOR` again at each could keep the watch from ever acting in one.
            if !low {
                low_since = None;
            } else if low_since.is_none() {
                low_since = Some(now);
            }

            outlived_kill.retain(|(_, pidfd)| !gone(pidfd));
            if let Some(p) = &mut picked {
                if gone(&p.pidfd) {
                    info!(event = "memory_low_ended", pid = p.who.pid, comm = %p.who.comm, "the process picked for memory has ended");
                    picked = None;
                    // What it held is freed: memory must be low for `LOW_FOR` again before the next.
                    low_since = None;
                } else if let Some(killed_at) = p.killed_at {
                    if now.duration_since(killed_at) >= PICK_EVERY {
                        warn!(event = "memory_low_outlived", pid = p.who.pid, comm = %p.who.comm, "the process picked outlived SIGKILL; it is passed over while it is there");
                        if let Some(p) = picked.take() {
                            outlived_kill.push((p.who, p.pidfd));
                        }
                    }
                } else if now.duration_since(p.termed_at) >= PICK_EVERY {
                    if spare(p) {
                        info!(pid = p.who.pid, available_kib = available, "no SIGKILL within {PICK_EVERY:?} of SIGTERM: the process is spared");
                    } else {
                        info!(event = "memory_low_ended", pid = p.who.pid, comm = %p.who.comm, "the process picked for memory has ended");
                        low_since = None;
                    }
                    picked = None;
                } else if now.duration_since(p.termed_at) >= KILL_AFTER && low {
                    // Decided and done under the lock, as for SIGTERM. The reads above take time:
                    // the process, the deadline and memory are checked again here. A process that
                    // moved to another Execution is noted for that one.
                    let step = {
                        let mut ended = ENDED.lock().unwrap();
                        let take_back = |p: &mut Picked, ended: &mut Ended<Arc<OwnedFd>>| {
                            if let Some(id) = p.note.take() {
                                ended.forget(id);
                            }
                            Kill::Spared
                        };
                        match still_eligible(&p.pidfd, &p.who) {
                            _ if gone(&p.pidfd) => Kill::Ended,
                            None => take_back(p, &mut ended),
                            Some(_) if Instant::now().duration_since(p.termed_at) >= PICK_EVERY => take_back(p, &mut ended),
                            Some(now_who) => match gauge.low() {
                                None => Kill::NotLow,
                                Some(now_low) => {
                                    if execution_of(&now_who.cgroup) != execution_of(&p.who.cgroup) {
                                        if let Some(id) = p.note.take() {
                                            ended.forget(id);
                                        }
                                        p.note = ended.note(&now_who.cgroup, p.pidfd.clone(), |f| gone(f), |exec| cgroup_mount.join(exec).exists());
                                    }
                                    p.who = now_who;
                                    if gone(&p.pidfd) {
                                        Kill::Ended
                                    } else if Instant::now().duration_since(p.termed_at) >= PICK_EVERY {
                                        // The work above took it past its window, right at the signal.
                                        take_back(p, &mut ended)
                                    } else if pidfd_signal(&p.pidfd, libc::SIGKILL) {
                                        Kill::Sent(now_low)
                                    } else {
                                        Kill::Ended
                                    }
                                }
                            },
                        }
                    };
                    match step {
                        // The next low sample within the window decides; a pick after this one waits
                        // `LOW_FOR` again.
                        Kill::NotLow => low_since = None,
                        Kill::Sent(at) => {
                            warn!(event = "memory_low_kill", pid = p.who.pid, comm = %p.who.comm, cgroup = %p.who.cgroup, available_kib = at.available, limit_kib = at.limit,
                                stalled_percent = at.stalled, refault_mib_s = at.refault_mib_s, "memory low {KILL_AFTER:?} or more after SIGTERM: SIGKILL");
                            p.killed_at = Some(Instant::now());
                        }
                        Kill::Ended => {
                            info!(event = "memory_low_ended", pid = p.who.pid, comm = %p.who.comm, "the process picked for memory ended before SIGKILL");
                            picked = None;
                            low_since = None;
                        }
                        Kill::Spared => {
                            info!(pid = p.who.pid, "no SIGKILL within {PICK_EVERY:?} of SIGTERM, or it left the user's cgroups or opted out: the process is spared");
                            picked = None;
                        }
                    }
                }
            }

            let due = picked.is_none()
                && low_since.is_some_and(|since| now.duration_since(since) >= LOW_FOR)
                && last_term.is_none_or(|at| now.duration_since(at) >= PICK_EVERY)
                && last_look.is_none_or(|at| now.duration_since(at) >= LOOK_EVERY);
            if !due {
                continue;
            }
            last_look = Some(now);
            let skip: Vec<(i32, u64)> = outlived_kill.iter().map(|(c, _)| (c.pid, c.start)).collect();
            let Some(Held { who, pidfd }) = best(&cgroup_mount, own_pid, &skip) else {
                if last_none_warned.is_none_or(|at| now.duration_since(at) >= PICK_EVERY) {
                    warn!(event = "memory_low", available_kib = available, limit_kib = reading.limit, stalled_percent = reading.stalled, refault_mib_s = reading.refault_mib_s,
                        "memory low and no process of the user's to end");
                    last_none_warned = Some(now);
                }
                continue;
            };
            // One that changed since it was read is not picked: the next look picks again. One
            // that moved to another Execution is noted for that one.
            let Some(who) = still_eligible(&pidfd, &who).filter(|now| now.oom_score > 0) else {
                continue;
            };
            // Memory freed while the processes were read (the kernel's own OOM killer, a program
            // that ended) ends nothing.
            if gauge.low().is_none() {
                low_since = None;
                continue;
            }
            let pidfd = Arc::new(pidfd);
            // The note, the signal and taking the note back are one step for an Execution that
            // asks at that moment. A process that got SIGTERM and has ended counts as ended for
            // memory, whatever its exit.
            let (sent, note, who, reading) = {
                let mut ended = ENDED.lock().unwrap();
                // A cancel may have held the lock and freed memory, or the process may have changed
                // meanwhile: both are checked again.
                let Some(reading) = gauge.low() else {
                    low_since = None;
                    continue;
                };
                let Some(who) = still_eligible(&pidfd, &who).filter(|now| now.oom_score > 0) else {
                    continue;
                };
                let note = ended.note(&who.cgroup, pidfd.clone(), |p| gone(p), |exec| cgroup_mount.join(exec).exists());
                // One that ended (a zombie can still be signalled) since it was checked is not.
                let sent = !gone(&pidfd) && pidfd_signal(&pidfd, libc::SIGTERM);
                if !sent && let Some(id) = note {
                    ended.forget(id);
                }
                // As it is now: SIGKILL compares its cgroup with this one.
                (sent, note, who, reading)
            };
            if sent {
                let termed_at = Instant::now();
                warn!(event = "memory_low_term", pid = who.pid, comm = %who.comm, cgroup = %who.cgroup, oom_score = who.oom_score, available_kib = reading.available, limit_kib = reading.limit,
                    stalled_percent = reading.stalled, refault_mib_s = reading.refault_mib_s, "memory low for {LOW_FOR:?}: SIGTERM to the user process with the highest oom_score");
                last_term = Some(termed_at);
                picked = Some(Picked { pidfd, who, note, termed_at, killed_at: None });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(pid: i32, oom_score: i64, cgroup: &str) -> Candidate {
        Candidate { pid, start: 1000 + pid as u64, oom_score, cgroup: cgroup.into(), comm: format!("p{pid}") }
    }

    #[test]
    fn memory_is_low_when_little_is_left_and_the_guest_stalls_or_reads_back() {
        assert_eq!(limit_kib(2_014_980), 102_400, "2 GiB: 5 % is under 100 MiB");
        assert_eq!(limit_kib(4_009_984), 200_499);
        assert_eq!(limit_kib(8_132_612), 262_144, "8 GiB: 5 % is over 256 MiB");
        let (total, little) = (4_009_984, 20 * 1024);
        assert!(!memory_low(total, little, 13.6, 38.0), "little left, healthy");
        assert!(memory_low(total, little, 29.0, 0.0), "stalled");
        assert!(memory_low(total, little, 8.0, 150.0), "reading back");
        assert!(!memory_low(total, little, 25.0, 100.0), "at the bounds is not over them");
        assert!(memory_low(total, 200_499, 60.0, 0.0), "at the limit");
        assert!(!memory_low(total, 200_500, 60.0, 500.0), "over the limit, however it stalls");
    }

    #[test]
    fn the_refault_rate_is_over_the_last_two_seconds() {
        let (mut r, t0, page) = (Refaults::new(), Instant::now(), 4096);
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        assert_eq!(r.rate(at(0), 1_000, page), 0.0, "one reading: no rate");
        assert_eq!(r.rate(at(250), 1_000 + 6_400, page), 0.0, "under 2 s of readings: no rate");
        for k in 2..8u64 {
            r.rate(at(250 * k), 1_000 + 6_400 * k, page);
        }
        // 25,600 pages of 4 KiB a second is 100 MiB/s.
        assert!((r.rate(at(2_000), 1_000 + 6_400 * 8, page) - 100.0).abs() < 1e-9);
        for k in 9..=12u64 {
            r.rate(at(250 * k), 1_000 + 6_400 * k, page);
        }
        assert!(r.window.len() <= 10, "only about 2 s is kept: {}", r.window.len());
        assert!(now_seconds(&r, at(3_000)) >= 2.0 && now_seconds(&r, at(3_000)) < 2.3);
        // A gap stretches the window rather than emptying it: what was read back in it counts.
        assert!((r.rate(at(5_500), 1_000 + 6_400 * 22, page) - 100.0).abs() < 1e-9, "over 2.5 s");
        assert!(r.rate(at(6_000), 1_000 + 6_400 * 24, page) > 0.0, "still over the reading before the gap");
        let mut slowed = Refaults::new();
        for k in 0..=8u64 {
            slowed.rate(at(250 * k), 6_400 * k, page);
        }
        assert!((slowed.rate(at(6_000), 6_400 * 24, page) - 100.0).abs() < 1e-9, "100 MiB/s through a 4 s gap");
        // Nothing read back in a long gap: 0; a burst after it is spread over it until 2 s of
        // readings follow, never taken over a moment.
        assert_eq!(r.rate(at(20_000), 1_000 + 6_400 * 24, page), 0.0);
        assert_eq!(r.window.len(), 2);
        let spread = r.rate(at(20_250), 1_000 + 6_400 * 25, page);
        assert!((spread - 25.0 / 14.25).abs() < 1e-9, "25 MiB over 14.25 s: {spread}");
        for k in 2..8u64 {
            r.rate(at(20_000 + 250 * k), 1_000 + 6_400 * (24 + k), page);
        }
        assert!((r.rate(at(22_000), 1_000 + 6_400 * 32, page) - 100.0).abs() < 1e-9, "2 s after the pause");
        // A counter that went back reads as 0, and only the readings after it count.
        assert_eq!(r.rate(at(22_250), 5, page), 0.0);
        assert_eq!(r.window.len(), 1);
        // Other page sizes count as such.
        let mut big = Refaults::new();
        big.rate(at(0), 0, 65_536);
        assert!((big.rate(at(2_000), 3_200, 65_536) - 100.0).abs() < 1e-9);
    }

    fn now_seconds(r: &Refaults, now: Instant) -> f64 {
        now.duration_since(r.window[0].0).as_secs_f64()
    }

    #[test]
    fn pressure_and_refaults_are_read_from_the_kernel_files() {
        let pressure = "some avg10=29.05 avg60=12.00 avg300=3.10 total=123456\nfull avg10=20.00 avg60=9.00 avg300=2.00 total=99999\n";
        assert_eq!(parse_stalled(pressure), Some(29.05));
        assert_eq!(parse_stalled("full avg10=20.00 avg60=9.00 avg300=2.00 total=1\n"), None);
        let vmstat = "workingset_refault_anon 7\nworkingset_refault_file 5343742\nworkingset_activate_file 1\n";
        assert_eq!(parse_refaults(vmstat), Some(5_343_742));
        assert_eq!(parse_refaults("pgmajfault 3\n"), None);
    }

    #[test]
    fn meminfo_gives_total_and_available_and_stat_the_start() {
        let text = "MemTotal:        2014980 kB\nMemFree:         1762904 kB\nMemAvailable:    1792264 kB\nBuffers: 1 kB\n";
        assert_eq!(parse_meminfo(text), Some((2_014_980, 1_792_264)));
        assert_eq!(parse_meminfo("MemTotal: 1 kB\n"), None);
        let stat = "4242 (a (b) c) S 1 4242 4242 0 -1 4194560 120 0 0 0 1 2 0 0 20 0 1 0 987654 1234 56 18446744073709551615";
        assert_eq!(parse_stat_start(stat), Some(987_654));
        assert_eq!(parse_stat_start("4242 (x) S 1"), None);
    }

    #[test]
    fn only_the_users_cgroups_are_eligible() {
        for yes in ["/ortam-ssh/conn-7", "/ortam-exec/exec-exe_1", "/ortam-ssh/conn-7/inner", "/system.slice/docker-0123abcd.scope"] {
            assert!(users_cgroup(yes), "{yes}");
        }
        for no in [
            "/system.slice/ortam-guest.service",
            "/system.slice/systemd-journald.service",
            "/system.slice/ssh.service",
            "/system.slice/docker.service",
            "/init.scope",
            "/user.slice/user-1000.slice/session-1.scope",
            "/ortam-ssh",
            "/ortam-sshd/x",
            "/",
        ] {
            assert!(!users_cgroup(no), "{no}");
        }
    }

    #[test]
    fn the_highest_oom_score_among_the_users_processes_is_picked() {
        let all = [
            c(1, 900, "/ortam-ssh/conn-1"),
            c(40, 990, "/system.slice/ortam-guest.service"),
            c(41, 980, "/system.slice/systemd-journald.service"),
            c(50, 300, "/ortam-ssh/conn-1"),
            c(51, 700, "/ortam-exec/exec-exe_2"),
            c(52, 650, "/system.slice/docker-ab.scope"),
            c(53, 0, "/ortam-exec/exec-exe_3"),
        ];
        assert_eq!(pick(&all, |c| *c, 40, &[]).map(|c| c.pid), Some(51));
        // One that outlived SIGKILL is passed over, by pid and start: a later process with its
        // pid is not.
        assert_eq!(pick(&all, |c| *c, 40, &[(51, 1051)]).map(|c| c.pid), Some(52));
        assert_eq!(pick(&all, |c| *c, 40, &[(51, 7)]).map(|c| c.pid), Some(51));
        // Its own pid is never picked, wherever it is.
        assert_eq!(pick(&[c(60, 999, "/ortam-ssh/conn-1"), c(61, 10, "/ortam-ssh/conn-1")], |c| *c, 60, &[]).map(|c| c.pid), Some(61));
        // A tie goes to the youngest: the later start, then the higher pid.
        assert_eq!(pick(&[c(71, 500, "/ortam-exec/a"), c(70, 500, "/ortam-ssh/b")], |c| *c, 1, &[]).map(|c| c.pid), Some(71));
        let older_high_pid = Candidate { start: 5, ..c(90, 500, "/ortam-ssh/b") };
        let younger_low_pid = Candidate { start: 9, ..c(30, 500, "/ortam-ssh/b") };
        assert_eq!(pick(&[older_high_pid.clone(), younger_low_pid.clone()], |c| c, 1, &[]).map(|c| c.pid), Some(30));
        let same_start = Candidate { start: 9, ..c(31, 500, "/ortam-ssh/b") };
        assert_eq!(pick(&[same_start.clone(), younger_low_pid.clone()], |c| c, 1, &[]).map(|c| c.pid), Some(31));
        assert_eq!(pick(&[younger_low_pid, same_start], |c| c, 1, &[]).map(|c| c.pid), Some(31), "whatever the order");
        // Nothing of the user's, or only processes that opted out: nothing.
        assert_eq!(pick(&[c(40, 990, "/system.slice/ortam-guest.service"), c(53, 0, "/ortam-exec/x")], |c| *c, 40, &[]), None);
    }

    #[test]
    fn an_execution_learns_once_that_a_process_of_its_own_was_ended() {
        let mut ended = Ended::new();
        let gone = |victim: &bool| *victim;
        let all_exist = |_: &str| true;
        assert!(ended.note("/ortam-ssh/conn-3", true, gone, all_exist).is_none(), "a session has nowhere to report it");
        assert!(ended.note("/ortam-exec", true, gone, all_exist).is_none());
        ended.note("/ortam-exec/exec-exe_90", true, gone, all_exist).unwrap();
        assert!(!ended.ended_below("ortam-exec/exec-exe_", gone, all_exist), "another Execution whose id starts the same");
        ended.note("/ortam-exec/exec-exe_9/sub", true, gone, all_exist).unwrap();
        assert!(ended.ended_below("ortam-exec/exec-exe_9", gone, all_exist), "a process below the Execution's cgroup");
        assert!(ended.ended_below("/ortam-exec/exec-exe_90/", gone, all_exist), "not taken by exe_9");
        assert!(!ended.ended_below("ortam-exec/exec-exe_9", gone, all_exist), "asked once");
        // A process signalled that is still there ended nothing, and is forgotten all the same.
        ended.note("/ortam-exec/exec-exe_8", false, gone, all_exist).unwrap();
        assert!(!ended.ended_below("ortam-exec/exec-exe_8", gone, all_exist));
        assert!(ended.entries.is_empty());
        // A signal that was not sent is forgotten.
        let id = ended.note("/ortam-exec/exec-exe_7", true, gone, all_exist).unwrap();
        ended.forget(id);
        assert!(!ended.ended_below("ortam-exec/exec-exe_7", gone, all_exist));
        // An Execution that lost a process needs no second note; one whose process is still
        // there may lose another.
        ended.note("/ortam-exec/exec-a", true, gone, all_exist).unwrap();
        assert!(ended.note("/ortam-exec/exec-a/x", true, gone, all_exist).is_none());
        ended.note("/ortam-exec/exec-b", false, gone, all_exist).unwrap();
        ended.note("/ortam-exec/exec-b", true, gone, all_exist).unwrap();
        assert_eq!(ended.entries.len(), 3);
        // An Execution cancelled or timed out forgets the processes still there, not those gone.
        ended.note("/ortam-exec/exec-d", false, gone, all_exist).unwrap();
        ended.ending("ortam-exec/exec-d", gone).unwrap();
        assert!(!ended.ended_below("ortam-exec/exec-d", |_| true, all_exist), "ended by the cancel");
        ended.note("/ortam-exec/exec-e", true, gone, all_exist).unwrap();
        ended.ending("ortam-exec/exec-e", gone).unwrap();
        assert!(ended.ended_below("ortam-exec/exec-e", gone, all_exist), "ended for memory before the cancel");
        // While it is being cancelled, an Execution takes no new note; once it has reported, it
        // takes none while its cgroup is there (a process it left behind).
        ended.ending("ortam-exec/exec-f", gone).unwrap();
        assert!(ended.note("/ortam-exec/exec-f", true, gone, all_exist).is_none());
        assert!(!ended.ended_below("ortam-exec/exec-f", gone, all_exist));
        assert!(!ended.ending.iter().any(|e| e == "ortam-exec/exec-f"), "its cancel is over");
        assert!(ended.note("/ortam-exec/exec-f/x", true, gone, all_exist).is_none());
        // Its mark goes with its cgroup.
        ended.ended_below("ortam-exec/exec-other", gone, |exec| exec != "ortam-exec/exec-f");
        assert!(!ended.reported.iter().any(|e| e == "ortam-exec/exec-f"));
        ended.ending("ortam-exec/exec-m", gone).unwrap();
        ended.ended_below("ortam-exec/exec-n", gone, |exec| exec != "ortam-exec/exec-m");
        assert!(!ended.ending.iter().any(|e| e == "ortam-exec/exec-m"), "its cgroup is gone");
        ended.ended_below("ortam-exec/exec-k", gone, all_exist);
        assert!(ended.note("/ortam-exec/exec-k", true, gone, |exec| exec != "ortam-exec/exec-k").is_some(), "its cgroup is gone");
        // A cancel that killed nothing takes its mark back, and the note it set aside counts again.
        let undo = ended.ending("ortam-exec/exec-g", gone).unwrap();
        ended.undo(undo);
        ended.note("/ortam-exec/exec-g", true, gone, all_exist).unwrap();
        assert!(ended.ended_below("ortam-exec/exec-g", gone, all_exist));
        let alive = std::cell::Cell::new(true);
        let gone_h = |_: &bool| !alive.get();
        ended.note("/ortam-exec/exec-h", true, gone_h, all_exist).unwrap();
        let undo = ended.ending("ortam-exec/exec-h", gone_h).unwrap();
        ended.undo(undo);
        alive.set(false);
        assert!(ended.ended_below("ortam-exec/exec-h", gone_h, all_exist), "the cancel failed: memory ended it");
        // Taking back one cancel keeps what an earlier one (or a timeout) did.
        alive.set(true);
        ended.note("/ortam-exec/exec-i", true, gone_h, all_exist).unwrap();
        ended.ending("ortam-exec/exec-i", gone_h).unwrap();
        let undo = ended.ending("ortam-exec/exec-i", gone_h).unwrap();
        ended.undo(undo);
        assert!(ended.note("/ortam-exec/exec-i", true, gone_h, all_exist).is_none(), "still being cancelled");
        alive.set(false);
        assert!(!ended.ended_below("ortam-exec/exec-i", gone_h, all_exist), "the first cancel ended it");
        // Notes of an Execution whose cgroup is gone go; the others stay, however many.
        ended.note("/ortam-exec/exec-c", true, gone, |exec| exec != "ortam-exec/exec-a").unwrap();
        assert!(!ended.ended_below("ortam-exec/exec-a", gone, all_exist));
        assert!(ended.ended_below("ortam-exec/exec-b", gone, all_exist));
        assert!(ended.ended_below("ortam-exec/exec-c", gone, all_exist));
    }
}
