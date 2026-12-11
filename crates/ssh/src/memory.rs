//! The memory guard. The kernel holds data for a connection outside every SSH window: what its
//! client sent and `ortam-ssh` has not read yet, and what was sent to the client and not yet
//! acknowledged. A client that sends faster than it is read, or withholds its acknowledgements,
//! can make the kernel hold several MiB per connection that way, and its channels' output can be
//! queued without room while it opens another channel. All of it is charged to the service's
//! memory cap (`MemoryMax`), and at the cap the kernel would end the whole service.
//!
//! So the guard watches the service's own cgroup. Once its memory reaches [`SHED_AT`] of the
//! cap, it ends the connections that hold the most, from the client address that holds the
//! most, until what they held brings it back to [`SHED_TO`]: such a client loses its own
//! connections, and everyone else's go on. Half the cap is far above what honest use reaches
//! (a few MiB per busy connection), and leaves a quarter of the cap between [`SHED_NOW`], the
//! most memory may reach while the guard waits for what it shed to go, and the cap: at the
//! 1.3 GB/s measured with clients on the same host, a quarter of 1 GiB is about 200 ms of
//! growth, twenty times [`GUARD_INTERVAL`].

use crate::ActiveConnections;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tracing::warn;

/// How often the guard reads the service's memory.
pub const GUARD_INTERVAL: Duration = Duration::from_millis(10);
/// How often it reads the cap again.
const CAP_INTERVAL: Duration = Duration::from_secs(1);
/// The guard sheds once memory reaches this share of the cap (a half)...
pub const SHED_AT: (u64, u64) = (1, 2);
/// ...down to this share (three eighths).
pub const SHED_TO: (u64, u64) = (3, 8);
/// After shedding, the guard waits [`SHED_SETTLE`] for what it shed to be freed before it sheds
/// more, unless memory reaches this share of the cap (three quarters) meanwhile.
pub const SHED_NOW: (u64, u64) = (3, 4);
const SHED_SETTLE: Duration = Duration::from_millis(250);
/// A connection that holds less is never shed: an idle or interactive connection holds a few
/// KiB in the kernel and nothing queued.
pub const SHED_MIN_BYTES: u64 = 256 * 1024;

/// A cgroup (v2) directory: its memory now, and its cap.
#[derive(Clone, Debug)]
pub struct Cgroup {
    dir: PathBuf,
}

impl Cgroup {
    /// The cgroup this process runs in, if it is under cgroup v2.
    pub fn own() -> Option<Self> {
        let text = std::fs::read_to_string("/proc/self/cgroup").ok()?;
        let path = text.lines().find_map(|line| line.strip_prefix("0::"))?;
        let dir = Path::new("/sys/fs/cgroup").join(path.trim_start_matches('/'));
        dir.join("memory.current").exists().then_some(Self { dir })
    }

    /// The cgroup in `dir`.
    pub fn at(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn read(&self, name: &str) -> Option<String> {
        std::fs::read_to_string(self.dir.join(name)).ok()
    }

    /// Bytes charged to the cgroup now.
    pub fn current(&self) -> Option<u64> {
        self.read("memory.current")?.trim().parse().ok()
    }

    /// The cgroup's cap, `None` when it has none.
    pub fn max(&self) -> Option<u64> {
        self.read("memory.max")?.trim().parse().ok()
    }
}

/// What one connection holds, for the guard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Holding {
    pub conn_id: String,
    pub peer: SocketAddr,
    /// Its client address as connection slots count it; `None` for a loopback client, whose
    /// connections are each their own.
    pub source: Option<IpAddr>,
    /// What the kernel holds for its TCP socket.
    pub kernel: u64,
    /// What `ortam-ssh` holds for it: output queued for its client, input and requests on their
    /// way to the guest, environment of channels not started.
    pub user: u64,
}

impl Holding {
    fn bytes(&self) -> u64 {
        self.kernel + self.user
    }
}

/// Which connections to shed to free `excess` bytes: of the connections that hold at least
/// [`SHED_MIN_BYTES`], the largest of the source that holds the most, then again, until what
/// they hold covers `excess` or none is left. Indices into `holdings`, in shedding order.
pub(crate) fn plan_shed(holdings: &[Holding], excess: u64) -> Vec<usize> {
    #[derive(Hash, PartialEq, Eq)]
    enum Owner<'a> {
        Source(IpAddr),
        Conn(&'a str),
    }
    let mut by_owner: HashMap<Owner, Vec<usize>> = HashMap::new();
    for (i, holding) in holdings.iter().enumerate() {
        if holding.bytes() < SHED_MIN_BYTES {
            continue;
        }
        let owner = holding.source.map_or(Owner::Conn(&holding.conn_id), Owner::Source);
        by_owner.entry(owner).or_default().push(i);
    }
    let mut owners: Vec<(u64, Vec<usize>)> = by_owner
        .into_values()
        .map(|mut conns| {
            conns.sort_by_key(|&i| (std::cmp::Reverse(holdings[i].bytes()), i));
            (conns.iter().map(|&i| holdings[i].bytes()).sum(), conns)
        })
        .collect();
    let mut shed = Vec::new();
    let mut freed = 0;
    while freed < excess {
        // Ties go to the larger connection, then to the one listed first, so the order never
        // depends on how the map was laid out.
        let top = owners
            .iter_mut()
            .filter(|(_, conns)| !conns.is_empty())
            .max_by_key(|(held, conns)| (*held, holdings[conns[0]].bytes(), std::cmp::Reverse(conns[0])));
        let Some(top) = top else {
            break;
        };
        let i = top.1.remove(0);
        top.0 -= holdings[i].bytes();
        freed += holdings[i].bytes();
        shed.push(i);
    }
    shed
}

/// The kernel's account of the socket `fd` (`SO_MEMINFO`).
fn meminfo(fd: &impl std::os::fd::AsRawFd) -> std::io::Result<[u32; 9]> {
    const SO_MEMINFO: libc::c_int = 55;
    let mut info = [0u32; 9];
    let mut len = std::mem::size_of_val(&info) as libc::socklen_t;
    // SAFETY: getsockopt into a buffer of the size given, on a descriptor the caller holds.
    let got = unsafe { libc::getsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, SO_MEMINFO, info.as_mut_ptr().cast(), &raw mut len) };
    if got == 0 { Ok(info) } else { Err(std::io::Error::last_os_error()) }
}

/// What the kernel charges for the socket `fd`: its receive queue, its write and retransmit
/// queues, and what it has reserved ahead (a signed count, which may dip below zero).
pub(crate) fn socket_memory(fd: &impl std::os::fd::AsRawFd) -> std::io::Result<u64> {
    let info = meminfo(fd)?;
    let at = |i: libc::c_int| i64::from(info[i as usize] as i32);
    let charged = at(libc::SK_MEMINFO_RMEM_ALLOC) + at(libc::SK_MEMINFO_WMEM_QUEUED) + at(libc::SK_MEMINFO_FWD_ALLOC);
    Ok(charged.max(0) as u64)
}

/// What was sent on the socket `fd`, or is queued to be, and its peer has not acknowledged.
pub(crate) fn unacknowledged(fd: &impl std::os::fd::AsRawFd) -> std::io::Result<u64> {
    Ok(u64::from(meminfo(fd)?[libc::SK_MEMINFO_WMEM_QUEUED as usize]))
}

/// Drops the TCP connection of `fd` at once, for every descriptor of the socket: the kernel
/// resets it and frees its queues, also while another descriptor of it stays open.
pub(crate) fn disconnect(fd: &impl std::os::fd::AsRawFd) -> std::io::Result<()> {
    // SAFETY: a zeroed sockaddr with family AF_UNSPEC, of its own size.
    let unspec: libc::sockaddr = unsafe { std::mem::zeroed() };
    // SAFETY: connect on a descriptor the caller holds, with the address above.
    let done = unsafe { libc::connect(fd.as_raw_fd(), &raw const unspec, std::mem::size_of_val(&unspec) as libc::socklen_t) };
    if done == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

/// Gives memory `ortam-ssh` has freed back to the system, so that it leaves the cgroup.
fn release_freed_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: malloc_trim takes no pointer and may be called at any time.
    unsafe {
        libc::malloc_trim(0);
    }
}

fn share(of: u64, (num, den): (u64, u64)) -> u64 {
    of / den * num
}

/// The guard's state between two reads of the cgroup.
struct Guard {
    active: Arc<ActiveConnections>,
    cgroup: Cgroup,
    max: Option<u64>,
    max_read: Instant,
    last_shed: Option<Instant>,
    /// When nothing could be shed, and at what memory: the guard looks again after
    /// [`SHED_SETTLE`], or at once if memory has grown by [`SHED_MIN_BYTES`] since.
    found_nothing: Option<(Instant, u64)>,
    unexplained_said: bool,
}

impl Guard {
    fn new(active: Arc<ActiveConnections>, cgroup: Cgroup) -> Self {
        let max = cgroup.max();
        Self { active, cgroup, max, max_read: Instant::now(), last_shed: None, found_nothing: None, unexplained_said: false }
    }

    /// One look at the cgroup, and what to shed.
    fn check(&mut self) {
        if self.max_read.elapsed() >= CAP_INTERVAL {
            self.max = self.cgroup.max();
            self.max_read = Instant::now();
        }
        let (Some(max), Some(current)) = (self.max, self.cgroup.current()) else {
            return;
        };
        if current < share(max, SHED_AT) {
            self.unexplained_said = false;
            self.found_nothing = None;
            return;
        }
        // Right after a shed, what it freed may still be on its way out: only memory near the
        // cap is reason to shed again.
        let trigger = if self.last_shed.is_some_and(|at| at.elapsed() < SHED_SETTLE) { share(max, SHED_NOW) } else { share(max, SHED_AT) };
        if current < trigger {
            return;
        }
        if self.found_nothing.is_some_and(|(at, then)| at.elapsed() < SHED_SETTLE && current < then.saturating_add(SHED_MIN_BYTES)) {
            return;
        }
        // Memory `ortam-ssh` has freed but the allocator kept is given back first: it is no
        // reason to end a connection.
        release_freed_memory();
        let Some(current) = self.cgroup.current().filter(|&current| current >= trigger) else {
            return;
        };
        let shed = self.active.shed(current.saturating_sub(share(max, SHED_TO)));
        if shed.is_empty() {
            self.found_nothing = Some((Instant::now(), current));
            if !self.unexplained_said {
                warn!(event = "ssh_memory_unexplained", memory_current = current, memory_max = max, "no connection holds enough to shed");
                self.unexplained_said = true;
            }
            return;
        }
        for holding in &shed {
            warn!(
                event = "ssh_memory_shed",
                conn_id = %holding.conn_id,
                peer = %holding.peer,
                kernel_bytes = holding.kernel,
                user_bytes = holding.user,
                memory_current = current,
                memory_max = max,
            );
        }
        self.last_shed = Some(Instant::now());
        self.found_nothing = None;
    }
}

/// Runs the guard for the connections of `active` against the cap of `cgroup` on a thread of
/// its own, so that busy connection tasks cannot hold it up; it stops when the returned handle
/// is dropped.
pub fn start_guard(active: Arc<ActiveConnections>, cgroup: Cgroup) -> std::io::Result<GuardThread> {
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();
    std::thread::Builder::new().name("memory-guard".into()).spawn(move || {
        let mut guard = Guard::new(active, cgroup);
        while !stopped.load(Ordering::SeqCst) {
            guard.check();
            std::thread::sleep(GUARD_INTERVAL);
        }
    })?;
    Ok(GuardThread(stop))
}

/// Starts the guard for `active` when this process runs under cgroup v2 ([`start_guard`]).
pub fn spawn_guard(active: Arc<ActiveConnections>) -> Option<GuardThread> {
    start_guard(active, Cgroup::own()?).ok()
}

/// The running guard; dropping it stops it.
pub struct GuardThread(Arc<AtomicBool>);

impl Drop for GuardThread {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;

    fn holding(conn: &str, source: Option<&str>, kernel: u64, user: u64) -> Holding {
        let peer = SocketAddr::new(source.unwrap_or("127.0.0.1").parse().unwrap(), 40000);
        Holding { conn_id: conn.into(), peer, source: source.map(|s| s.parse().unwrap()), kernel, user }
    }

    #[test]
    fn the_largest_connections_of_the_source_that_holds_the_most_go_first() {
        let holdings = [
            holding("honest-bulk", Some("198.51.100.9"), 4 * MIB, 0),
            holding("a1", Some("203.0.113.7"), 9 * MIB, MIB),
            holding("a2", Some("203.0.113.7"), 6 * MIB, 0),
            holding("a3", Some("203.0.113.7"), 2 * MIB, 0),
            holding("idle", Some("192.0.2.1"), 200 * 1024, 0),
            holding("b1", Some("2001:db8::1"), 8 * MIB, 0),
        ];
        let conns = |plan: Vec<usize>| plan.into_iter().map(|i| holdings[i].conn_id.clone()).collect::<Vec<_>>();
        // The excess is covered by the greedy source's largest connection.
        assert_eq!(conns(plan_shed(&holdings, 5 * MIB)), ["a1"]);
        // More: the source left holding 8 MiB with the larger connection, then the greedy one
        // again.
        assert_eq!(conns(plan_shed(&holdings, 20 * MIB)), ["a1", "b1", "a2"]);
        // Everything sheddable: the idle connection, under the least, is never shed.
        assert_eq!(conns(plan_shed(&holdings, 1000 * MIB)), ["a1", "b1", "a2", "honest-bulk", "a3"]);
        assert!(plan_shed(&holdings, 0).is_empty());
    }

    #[test]
    fn loopback_connections_are_each_their_own_source() {
        let holdings = [
            holding("l1", None, 3 * MIB, 0),
            holding("l2", None, 3 * MIB, 0),
            holding("r1", Some("203.0.113.7"), 2 * MIB, 0),
            holding("r2", Some("203.0.113.7"), 2 * MIB, 0),
        ];
        // The address holds 4 MiB together, more than either loopback connection.
        assert_eq!(plan_shed(&holdings, MIB), [2]);
    }

    #[test]
    fn a_cgroup_reports_its_memory_and_cap() {
        let dir = tempfile::tempdir().unwrap();
        let cgroup = Cgroup::at(dir.path());
        assert_eq!((cgroup.current(), cgroup.max()), (None, None));
        std::fs::write(dir.path().join("memory.current"), "123\n").unwrap();
        std::fs::write(dir.path().join("memory.max"), "max\n").unwrap();
        assert_eq!((cgroup.current(), cgroup.max()), (Some(123), None));
        std::fs::write(dir.path().join("memory.max"), "1073741824\n").unwrap();
        assert_eq!(cgroup.max(), Some(1 << 30));
    }
}
