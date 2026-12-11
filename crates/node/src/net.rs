//! Sandbox networking, owned by the node: the network slots, the TAP of a running VM, the
//! nftables table that confines every Sandbox interface, and the two host firewall allowances
//! (UFW, Docker) that let Sandbox traffic through a forward policy of `drop`.
//!
//! The table depends only on the node's slots and on the host's interfaces, never on which VMs
//! run: a slot's interface, address and MAC are fixed, and the interface exists only while its VM
//! does. Starting or stopping a VM therefore changes no rule. A Sandbox created `isolated` gets no
//! network interface at all.

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fmt::{self, Write as _};
use std::fs::File;
use std::io::{Read, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader, Lines};
use tracing::{info, warn};

/// Every Sandbox address on every node comes from this network, four addresses per slot.
const GUEST_POOL: Cidr = Cidr::new(Ipv4Addr::new(10, 200, 0, 0), 16);
const POOL_SLOTS: u32 = 1 << (32 - GUEST_POOL.len - 2);
const TAP_PREFIX: &str = "otap";
/// Where the nodes of one host record the slots they hold.
pub const SLOT_CLAIMS_DIR: &str = "/run/ortam/slots";
/// Where the nodes of one host record what they changed on the host, to put it back when the
/// last of them is removed. It is under `/run` and not in a node's state directory: two nodes on
/// one host have different state directories, and after a reboot the kernel's own setting is
/// back, so a record must not outlive a reboot.
const HOST_RECORD_DIR: &str = "/run/ortam/network";
/// How often the node checks its table, the forwarding switches and the firewall allowances
/// when nothing told it that the host's ruleset changed.
const CHECK_INTERVAL: Duration = Duration::from_secs(10);
/// The least time between two checks, however fast the host's ruleset changes.
const CHECK_PAUSE: Duration = Duration::from_secs(1);
const CONNECTIONS_CEILING: u64 = 4096;
/// The smallest share. It leaves room for one new connection per second and gives a burst
/// above 5, which `nft` before 1.0.9 does not print because it is its default.
const CONNECTIONS_FLOOR: u64 = 64;
/// How long one sweep of all the node's running slots may take. One that takes longer has
/// failed.
const SWEEP_BUDGET: Duration = Duration::from_secs(10);
/// The longest a Sandbox's closed TCP connection stays in the host's connection tracking
/// table: sweeps begin `CHECK_INTERVAL` apart, on a thread of their own that waits for nothing
/// else, and each ends within `SWEEP_BUDGET`. A connection that closed right after its slot
/// was swept is deleted by the end of the next sweep.
const SWEPT_WITHIN_SECS: u64 = 20;

/// The states of a TCP connection in the kernel's connection tracking
/// (`nf_conntrack_proto_tcp.c`), by the names `conntrack --state` takes, and whether `ct count`
/// counts a connection in that state. `ct count` (`nf_conncount`, `already_closed`) leaves out
/// exactly `TIME_WAIT` and `CLOSE`: both ends are done, the entry only waits for late packets.
/// Those are the entries nothing limits, so they are what the sweep deletes. Every other
/// state is counted and therefore already inside a Sandbox's open-connection limit, also the
/// half-closed ones (`FIN_WAIT`, `CLOSE_WAIT`, `LAST_ACK`); deleting those would cut
/// connections that may still carry data.
const TCP_STATES: [(&str, bool); 9] = [
    ("SYN_SENT", true),
    ("SYN_RECV", true),
    ("ESTABLISHED", true),
    ("FIN_WAIT", true),
    ("CLOSE_WAIT", true),
    ("LAST_ACK", true),
    ("TIME_WAIT", false),
    ("CLOSE", false),
    ("SYN_SENT2", true),
];

fn swept_states() -> impl Iterator<Item = &'static str> {
    TCP_STATES.iter().filter(|(_, counted)| !counted).map(|(state, _)| *state)
}

/// The `conntrack` arguments that delete the Sandboxes' connections in one closed state. A
/// Sandbox only ever opens connections, so its address is the source of the entry.
///
/// One call covers the whole Sandbox address pool, not one slot: every call reads the host's
/// whole table. Measured on the lab host (conntrack 1.4.8) with the table filled as 60
/// Sandboxes at their limits fill it (129,900 entries, 64,380 of them closed): one call per
/// slot and state, 120 calls, took 55.7 s; one call per state over the pool took 1.6 s. The
/// pool belongs to Sandboxes, so the calls also take the closed connections of another node's
/// Sandboxes on the same host, which that node deletes the same way.
fn sweep_command(state: &str) -> Vec<String> {
    ["-D", "-s", &GUEST_POOL.to_string(), "-p", "tcp", "--state", state].map(str::to_string).to_vec()
}

/// `conntrack -D` exits non-zero also when it found nothing to delete, so its exit status
/// says nothing. It always ends with a line like `0 flow entries have been deleted.`; without
/// it, the tool did not get as far as looking.
fn swept(conntrack_stderr: &str) -> bool {
    conntrack_stderr.contains("flow entries have been deleted")
}

/// Deletes the closed TCP connections of all Sandboxes. Every packet on a closed connection
/// starts its timeout again, so a Sandbox can keep such entries for as long as it likes;
/// only deleting them bounds how many it has. Stops at the first state that fails.
fn sweep_closed(mut conntrack: impl FnMut(&[String]) -> Result<String>) -> Result<()> {
    for state in swept_states() {
        let said = conntrack(&sweep_command(state))
            .with_context(|| format!("delete the Sandboxes' connections in state {state}"))?;
        if !swept(&said) {
            bail!("conntrack did not delete the Sandboxes' connections in state {state}: {}", said.trim());
        }
    }
    Ok(())
}

/// What is left of a sweep's time for its next command.
fn time_left(budget: Duration, spent: Duration) -> Result<Duration> {
    budget
        .checked_sub(spent)
        .filter(|left| !left.is_zero())
        .with_context(|| format!("the sweep did not finish within {} s", budget.as_secs()))
}

/// One sweep, within `SWEEP_BUDGET`.
fn sweep_pool() -> Result<()> {
    let began = Instant::now();
    sweep_closed(|args| {
        let left = time_left(SWEEP_BUDGET, began.elapsed())?;
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        Ok(finish_within(left.min(COMMAND_DEADLINE), "conntrack", &args, None)?.stderr)
    })
}

/// Why the interfaces are down after a sweep that failed.
fn sweep_failure(why: &str) -> String {
    format!("closed connections could not be deleted from the connection tracking table: {why}")
}

/// Notes how a sweep ended where the checks read it. For one that failed, also puts the
/// fault where the heartbeat reads it, and says that the interfaces have to go down now.
fn record_sweep(swept: Result<()>, failed: &Mutex<Option<String>>, fault: &Mutex<Option<String>>) -> bool {
    let why = swept.err().map(|e| format!("{e:#}"));
    *failed.lock().unwrap() = why.clone();
    let Some(why) = why else {
        return false;
    };
    let now = Some(Fault::LinksDown(sweep_failure(&why)).render());
    let mut reported = fault.lock().unwrap();
    if *reported != now {
        warn!("Sandbox network fault: {}", now.as_deref().unwrap_or_default());
        *reported = now;
    }
    true
}

/// One sweep and what follows from it. The interfaces go down right here when it failed, not
/// at the next check: until then nothing would bound the closed connections. That takes one
/// `ip` call per running VM, as everywhere the node takes interfaces down. They come up again
/// at the first check after a sweep that worked.
fn sweep_once(range: SlotRange, failed: &Mutex<Option<String>>, fault: &Mutex<Option<String>>) {
    if record_sweep(sweep_pool(), failed, fault)
        && let Err(e) = set_links(range.slots(), "down")
    {
        warn!("{e:#}");
    }
}

/// Sweeps for as long as the node runs, on a thread of its own: a check that waits for a slow
/// `nft`, or a node that is busy starting, must not make a sweep late. `began` is when the
/// last sweep did.
fn sweep_forever(mut began: Instant, range: SlotRange, failed: Arc<Mutex<Option<String>>>, fault: Arc<Mutex<Option<String>>>) {
    loop {
        std::thread::sleep(CHECK_INTERVAL.saturating_sub(began.elapsed()));
        began = Instant::now();
        sweep_once(range, &failed, &fault);
    }
}

/// Addresses a Sandbox never reaches: everything that is not the public IPv4 internet.
const NON_PUBLIC: [Cidr; 11] = [
    Cidr::new(Ipv4Addr::new(0, 0, 0, 0), 8),
    Cidr::new(Ipv4Addr::new(10, 0, 0, 0), 8),
    Cidr::new(Ipv4Addr::new(100, 64, 0, 0), 10),
    Cidr::new(Ipv4Addr::new(127, 0, 0, 0), 8),
    Cidr::new(Ipv4Addr::new(169, 254, 0, 0), 16),
    Cidr::new(Ipv4Addr::new(172, 16, 0, 0), 12),
    Cidr::new(Ipv4Addr::new(192, 0, 0, 0), 24),
    Cidr::new(Ipv4Addr::new(192, 168, 0, 0), 16),
    Cidr::new(Ipv4Addr::new(198, 18, 0, 0), 15),
    Cidr::new(Ipv4Addr::new(224, 0, 0, 0), 4),
    Cidr::new(Ipv4Addr::new(240, 0, 0, 0), 4),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cidr {
    addr: Ipv4Addr,
    len: u8,
}

impl Cidr {
    const fn new(addr: Ipv4Addr, len: u8) -> Self {
        Self { addr, len }
    }

    fn first(&self) -> u32 {
        u32::from(self.addr)
    }

    fn last(&self) -> u32 {
        self.first() | (u32::MAX.checked_shr(self.len.into()).unwrap_or(0))
    }

    fn contains(&self, other: &Cidr) -> bool {
        self.first() <= other.first() && other.last() <= self.last()
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

/// A route destination as `ip -j route` prints it: `192.0.2.0/24`, or one address.
impl std::str::FromStr for Cidr {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let (addr, len) = s.split_once('/').unwrap_or((s, "32"));
        let len: u8 = len.parse().ok().filter(|len| *len <= 32).with_context(|| format!("prefix length in {s}"))?;
        Ok(Self::new(addr.parse().with_context(|| format!("address in {s}"))?, len))
    }
}

/// One VM's place on the host: its interface, the `/30` it shares with the host, its MAC and its
/// vsock CID. Each exists once per host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot {
    pub idx: u32,
    pub tap: String,
    pub host_ip: Ipv4Addr,
    pub guest_ip: Ipv4Addr,
    pub mac: String,
    pub cid: u32,
}

/// What attaches a VM to its slot's interface: the address `ortam-guest network` reads from the kernel
/// command line, and the VM's network device.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Attachment {
    pub kernel_args: Vec<String>,
    pub device: Option<NetDevice>,
}

/// A VM's network device: the host's end is the slot's TAP interface.
#[derive(Debug, PartialEq, Eq)]
pub struct NetDevice {
    pub tap: String,
    pub mac: String,
}

impl NetDevice {
    /// Opens the TAP interface, as root. The node hands this descriptor to Cloud Hypervisor,
    /// which runs in a network namespace of its own with no capability: it gets this one
    /// interface and can neither open another nor create one.
    pub fn open(&self) -> Result<OwnedFd> {
        // From `linux/if_tun.h`: a TAP interface, a frame per read with no packet information
        // in front of it, and the virtio-net header Cloud Hypervisor expects.
        const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
        const IFF_TAP: libc::c_short = 0x0002;
        const IFF_NO_PI: libc::c_short = 0x1000;
        const IFF_VNET_HDR: libc::c_short = 0x4000;
        let tun = std::fs::OpenOptions::new().read(true).write(true).open("/dev/net/tun").context("open /dev/net/tun")?;
        // SAFETY: an all-zero `ifreq` is valid.
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
        if self.tap.len() >= request.ifr_name.len() {
            bail!("interface name {} is too long", self.tap);
        }
        for (to, from) in request.ifr_name.iter_mut().zip(self.tap.bytes()) {
            *to = from as libc::c_char;
        }
        request.ifr_ifru.ifru_flags = IFF_TAP | IFF_NO_PI | IFF_VNET_HDR;
        // SAFETY: `TUNSETIFF` reads the `ifreq` it is given, which outlives the call.
        if unsafe { libc::ioctl(tun.as_raw_fd(), TUNSETIFF as _, &request) } != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| format!("attach to interface {}", self.tap));
        }
        Ok(tun.into())
    }
}

impl Slot {
    pub fn at(idx: u32) -> Self {
        let net = GUEST_POOL.first() + idx * 4;
        Self {
            idx,
            tap: tap_name(idx),
            host_ip: Ipv4Addr::from(net + 1),
            guest_ip: Ipv4Addr::from(net + 2),
            mac: format!("02:4f:52:00:{:02x}:{:02x}", (idx >> 8) & 0xff, idx & 0xff),
            cid: 200 + idx,
        }
    }

    /// A Sandbox created `isolated` gets no network device: nothing it sends can leave the VM,
    /// while Executions and SSH still reach it over vsock.
    pub fn attachment(&self, isolated: bool) -> Attachment {
        if isolated {
            return Attachment::default();
        }
        Attachment {
            kernel_args: vec![format!("ortam_ip={}/30", self.guest_ip), format!("ortam_gw={}", self.host_ip)],
            device: Some(NetDevice { tap: self.tap.clone(), mac: self.mac.clone() }),
        }
    }
}

fn tap_name(idx: u32) -> String {
    format!("{TAP_PREFIX}{idx}")
}

/// The slot whose interface is called `tap`.
pub fn slot_of_tap(tap: &str) -> Option<u32> {
    tap.strip_prefix(TAP_PREFIX)?.parse().ok()
}

/// A node's VM slots: `count` of them from `--tap-base-idx` on. A slot is a VM's identity
/// (interface, addresses, MAC, vsock CID, user), and a node keeps as many as vCPU admission can
/// ever place there (`ortam_proto::sizing::vm_slots_for`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotRange {
    pub base: u32,
    pub count: u32,
}

impl SlotRange {
    pub fn new(base: u32, count: u32) -> Result<Self> {
        if count == 0 {
            bail!("a node needs at least one VM slot");
        }
        let fits = base.checked_add(count).is_some_and(|end| end <= POOL_SLOTS);
        if !fits {
            bail!(
                "--tap-base-idx {base} leaves no room for {count} slots in {GUEST_POOL}: the highest base is {}",
                POOL_SLOTS.saturating_sub(count)
            );
        }
        Ok(Self { base, count })
    }

    /// The slots of a node at `base` on a host with `cpus` hardware threads.
    pub fn for_cpus(base: u32, cpus: u32) -> Result<Self> {
        Self::new(base, ortam_proto::sizing::vm_slots_for(cpus))
    }

    pub fn indices(&self) -> std::ops::Range<u32> {
        self.base..self.base + self.count
    }

    pub fn slots(&self) -> impl Iterator<Item = Slot> + use<> {
        self.indices().map(Slot::at)
    }

    fn overlaps(&self, other: &SlotRange) -> bool {
        self.base < other.base + other.count && other.base < self.base + self.count
    }

    /// The addresses the slots cover, first to last.
    fn addresses(&self) -> (Ipv4Addr, Ipv4Addr) {
        let end = self.base + self.count;
        (Ipv4Addr::from(GUEST_POOL.first() + self.base * 4), Ipv4Addr::from(GUEST_POOL.first() + end * 4 - 1))
    }
}

impl fmt::Display for SlotRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} to {}", self.base, self.base + self.count - 1)
    }
}

/// The host's online hardware threads: what vCPU admission counts, and what the node keeps VM
/// slots for. VMs run in a slice of their own, not under the node's cgroup, so the node's own
/// CPU affinity or quota says nothing about them.
pub fn online_cpus() -> Result<u32> {
    // SAFETY: `sysconf` has no preconditions.
    let cpus = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
    u32::try_from(cpus).ok().filter(|cpus| *cpus > 0).with_context(|| format!("the host's online CPUs could not be read (sysconf said {cpus})"))
}

/// The priority of the node's routing rules: after the kernel's `local` table (0), so the
/// host's own addresses stay its own, and before `main` (32766) and the rules other software
/// adds for tables of its own (tailscaled's are 5210 to 5270). A table consulted before `main`
/// with a route that covers the Sandbox addresses (tailscaled with `--accept-routes` and a peer
/// that advertises `10.0.0.0/8`) would otherwise send the replies to Sandboxes elsewhere. Not
/// 1000, where the kernel puts the rule of a VRF.
const ROUTING_PRIORITY: &str = "500";
/// The protocol number the node's routing rules carry (no name in iproute2's `rt_protos`).
/// `ip rule del` treats a selector it is not given as matching anything, so without it the node
/// could delete another program's rule of the same priority and destination (one with a
/// `fwmark`, measured) instead of its own.
const ROUTING_PROTOCOL: &str = "200";

/// The fewest networks that hold exactly the addresses `first` to `last`.
fn networks_of(first: Ipv4Addr, last: Ipv4Addr) -> Vec<Cidr> {
    let (mut at, last) = (u64::from(u32::from(first)), u64::from(u32::from(last)));
    let mut networks = Vec::new();
    while at <= last {
        let mut size = if at == 0 { 1u64 << 32 } else { 1u64 << at.trailing_zeros() };
        while at + size - 1 > last {
            size /= 2;
        }
        networks.push(Cidr::new(Ipv4Addr::from(at as u32), 32 - size.trailing_zeros() as u8));
        at += size;
    }
    networks
}

/// The networks of a node's Sandbox addresses, each routed by a rule of the node's own:
/// `ip rule add priority 500 to <network> lookup main`. Two nodes on one host have rules for
/// different addresses.
fn routed_networks(range: SlotRange) -> Vec<Cidr> {
    let (first, last) = range.addresses();
    networks_of(first, last)
}

/// Which of `wanted` have the node's routing rule, from `ip -j -4 rule show`. A rule counts
/// only when it is exactly the node's: its priority, the network as destination, table
/// `main`, and no other selector.
fn routing_rules_in(ip_rule_json: &str, wanted: &[Cidr]) -> Result<BTreeSet<Cidr>> {
    node_routing_rules(ip_rule_json, |net| wanted.contains(net))
}

/// The node's routing rules for networks inside `range`'s addresses, whatever their size: also
/// those of the node's smaller range earlier in this boot, from `ip -j -4 rule show`.
fn routing_rules_within(ip_rule_json: &str, range: SlotRange) -> Result<BTreeSet<Cidr>> {
    let (first, last) = range.addresses();
    node_routing_rules(ip_rule_json, |net| u32::from(first) <= net.first() && net.last() <= u32::from(last))
}

/// The rules exactly the node's (priority, table, protocol, no other selector) whose network
/// `keep` accepts.
fn node_routing_rules(ip_rule_json: &str, keep: impl Fn(&Cidr) -> bool) -> Result<BTreeSet<Cidr>> {
    #[derive(Deserialize)]
    struct IpRule {
        priority: u32,
        src: Option<String>,
        dst: Option<String>,
        dstlen: Option<u8>,
        table: Option<String>,
        protocol: Option<String>,
        #[serde(flatten)]
        other: serde_json::Map<String, serde_json::Value>,
    }
    let rules: Vec<IpRule> = serde_json::from_str(ip_rule_json).context("parse `ip -j -4 rule show`")?;
    let priority: u32 = ROUTING_PRIORITY.parse().expect("a number");
    Ok(rules
        .into_iter()
        .filter(|r| {
            r.priority == priority
                && r.table.as_deref() == Some("main")
                && r.src.as_deref() == Some("all")
                && r.protocol.as_deref() == Some(ROUTING_PROTOCOL)
                && r.other.is_empty()
        })
        .filter_map(|r| Some(Cidr::new(r.dst?.parse().ok()?, r.dstlen.unwrap_or(32))))
        .filter(|net| keep(net))
        .collect())
}

fn routing_rule(action: &'static str, net: &Cidr) -> [String; 10] {
    ["rule", action, "priority", ROUTING_PRIORITY, "to", &net.to_string(), "lookup", "main", "proto", ROUTING_PROTOCOL]
        .map(str::to_string)
}

/// Where the host routes, for a Sandbox, a reply from the internet (`1.1.1.1` stands for it)
/// and the Sandbox's own traffic to it: one `ip route get` each, in one `ip -batch`.
fn route_queries(egress: &str, slots: &[Slot]) -> String {
    slots
        .iter()
        .map(|s| {
            format!(
                "route get {guest} from {PROBE_PEER} iif {egress}\nroute get {PROBE_PEER} from {guest} iif {tap}\n",
                guest = s.guest_ip,
                tap = s.tap
            )
        })
        .collect()
}

/// The address that stands for the internet in `route_queries`: one of the two resolvers every
/// Sandbox uses.
const PROBE_PEER: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

/// What is wrong with the routes `route_queries` asked for, one line per slot, from what
/// `ip -force -j -batch` printed: one JSON array per route it found. A query it found no
/// route for printed nothing.
fn misrouted(answers: &str, egress: &str, slots: &[Slot]) -> Result<Vec<(u32, String)>> {
    #[derive(Deserialize)]
    struct Answer {
        dst: String,
        from: Option<String>,
        iif: Option<String>,
        dev: Option<String>,
    }
    let mut found = Vec::new();
    for line in answers.lines().filter(|line| !line.trim().is_empty()) {
        let answers: Vec<Answer> = serde_json::from_str(line).with_context(|| format!("parse `ip route get`: {line}"))?;
        found.extend(answers);
    }
    let dev_of = |dst: String, from: String, iif: &str| {
        found.iter().find(|a| a.dst == dst && a.from.as_ref() == Some(&from) && a.iif.as_deref() == Some(iif)).map(|a| a.dev.clone().unwrap_or_default())
    };
    let mut wrong = Vec::new();
    for slot in slots {
        let replies = dev_of(slot.guest_ip.to_string(), PROBE_PEER.to_string(), egress);
        let traffic = dev_of(PROBE_PEER.to_string(), slot.guest_ip.to_string(), &slot.tap);
        let what = match (replies.as_deref(), traffic.as_deref()) {
            (Some(r), Some(t)) if r == slot.tap && t == egress => continue,
            (None, _) => format!("the host has no route for replies to {}", slot.guest_ip),
            (Some(r), _) if r != slot.tap => format!("replies to {} are routed to {r}, not {}", slot.guest_ip, slot.tap),
            (_, None) => format!("the host has no route for the traffic of {}", slot.guest_ip),
            (_, Some(t)) => format!("the traffic of {} is routed to {t}, not {egress}", slot.guest_ip),
        };
        wrong.push((slot.idx, what));
    }
    Ok(wrong)
}

/// The text of a routing fault, which names at most three Sandboxes.
fn routing_fault(wrong: &[(u32, String)]) -> String {
    let mut text = wrong.iter().take(3).map(|(_, what)| what.as_str()).collect::<Vec<_>>().join("; ");
    if wrong.len() > 3 {
        let _ = write!(text, "; and {} more Sandboxes", wrong.len() - 3);
    }
    text
}

/// Which of the node's slots are in use. Rebuilt from the surviving VMs when the node starts, so
/// a restart never hands a running VM's slot to another.
#[derive(Debug)]
pub struct SlotAllocator {
    range: SlotRange,
    occupied: BTreeSet<u32>,
}

impl SlotAllocator {
    pub fn new(range: SlotRange) -> Self {
        Self {
            range,
            occupied: BTreeSet::new(),
        }
    }

    pub fn range(&self) -> SlotRange {
        self.range
    }

    /// Records the slot of a VM that survived a node restart. A slot outside the node's own is
    /// refused: the node's table would not confine that VM.
    pub fn mark_occupied(&mut self, idx: u32) -> Result<()> {
        if !self.range.indices().contains(&idx) {
            bail!(
                "a running VM uses network slot {idx}, outside this node's slots {}: start the node with the --tap-base-idx it had when the VM started",
                self.range
            );
        }
        self.occupied.insert(idx);
        Ok(())
    }

    pub fn release(&mut self, idx: u32) {
        self.occupied.remove(&idx);
    }

    /// The slots without a VM this node knows.
    pub fn free(&self) -> impl Iterator<Item = u32> + '_ {
        self.range.indices().filter(|idx| !self.occupied.contains(idx))
    }

    /// The lowest free slot.
    pub fn allocate(&mut self) -> Result<Slot> {
        let Some(idx) = self.range.indices().find(|idx| !self.occupied.contains(idx)) else {
            bail!("all {} VM slots of this node are in use", self.range.count);
        };
        self.occupied.insert(idx);
        Ok(Slot::at(idx))
    }

    /// Takes the lowest free slot for a Start, before its VM exists.
    pub fn hold(slots: &Arc<Mutex<Self>>) -> Result<HeldSlot> {
        let slot = slots.lock().unwrap().allocate()?;
        Ok(HeldSlot { slots: slots.clone(), slot: Some(slot) })
    }

    /// Refuses to go on when a VM this node does not know has one of its free slots' interfaces
    /// open: starting a VM there would take that VM's interface away. `held` are the
    /// interfaces some process holds open (`interfaces_held_open`).
    pub fn refuse_slots_in_use_by_others(&self, held: &BTreeSet<String>) -> Result<()> {
        for idx in self.free() {
            let tap = tap_name(idx);
            if held.contains(&tap) {
                bail!(
                    "interface {tap} is held open by a VM this node does not know: another ortam-node's VMs (another --state-dir) use these slots; start that node, or stop its VMs, or choose another --tap-base-idx"
                );
            }
        }
        Ok(())
    }
}

/// A slot a Start took. It goes back when dropped, unless the Start keeps it for its VM.
pub struct HeldSlot {
    slots: Arc<Mutex<SlotAllocator>>,
    slot: Option<Slot>,
}

impl HeldSlot {
    pub fn keep(mut self) -> Slot {
        self.slot.take().expect("a held slot is kept once")
    }
}

impl Drop for HeldSlot {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            self.slots.lock().unwrap().release(slot.idx);
        }
    }
}

/// The TUN/TAP interfaces some process holds open, also while their link is down. Every open
/// descriptor of an interface says so in `/proc/<pid>/fdinfo/<fd>` (`iff:\totap170`).
///
/// `ip -d tuntap show` would say the same, but only for descriptors whose path still reads
/// `/dev/net/tun`. One that a node opened in its own mount namespace and handed to a VM reads
/// `/net/tun` once that node process is gone, and those are the ones a starting node must see.
pub fn interfaces_held_open() -> Result<BTreeSet<String>> {
    held_open(Path::new("/proc"))
}

fn held_open(proc: &Path) -> Result<BTreeSet<String>> {
    let mut held = BTreeSet::new();
    for process in std::fs::read_dir(proc).with_context(|| format!("list {}", proc.display()))? {
        let process = process?;
        if !process.file_name().to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        // A process can end while it is looked at; what is gone holds nothing.
        let Ok(descriptors) = std::fs::read_dir(process.path().join("fdinfo")) else {
            continue;
        };
        for descriptor in descriptors.flatten() {
            let Ok(info) = std::fs::read_to_string(descriptor.path()) else {
                continue;
            };
            held.extend(info.lines().find_map(|line| line.strip_prefix("iff:")).map(|name| name.trim().to_owned()));
        }
    }
    Ok(held)
}

/// This node's hold on its slots while it runs. Two nodes on one host need slots that do not
/// overlap.
pub struct SlotClaim {
    dir: PathBuf,
    /// The claim file, locked while the node runs. `None` only while the claim is dropped.
    lock: Option<Locked>,
    /// The count was derived by this start and is the boot's record only once the node's
    /// network is set up (`commit`): a start refused before that leaves no record behind.
    provisional: bool,
}

impl SlotClaim {
    /// The node's network is set up for these slots: they are this boot's record now.
    pub fn commit(&mut self) {
        self.provisional = false;
    }
}

impl Drop for SlotClaim {
    fn drop(&mut self) {
        let Some(lock) = self.lock.take().filter(|_| self.provisional) else {
            return;
        };
        // Nobody sees the claim both held and empty: whoever looks at claims holds the
        // directory, and the claim is let go of before the directory is.
        match hold_dir(&self.dir) {
            Ok(_scan) => {
                if let Err(e) = lock.0.set_len(0) {
                    warn!("emptying a slot claim no node ran with: {e}");
                }
                drop(lock);
            }
            Err(e) => warn!("a slot claim no node ran with is left as it is: {e:#}"),
        }
    }
}

/// A file this process has the lock of, until this is dropped. Closing the file is not enough
/// to let the lock go: a child that another thread is starting has a copy of the descriptor,
/// and the lock with it, until its `exec`.
struct Locked(File);

impl Locked {
    /// With `LOCK_NB`, an error when somebody else has the lock.
    fn take(file: File, how: libc::c_int) -> std::io::Result<Self> {
        // SAFETY: `file` is an open descriptor for the whole call.
        match unsafe { libc::flock(file.as_raw_fd(), how) } {
            0 => Ok(Self(file)),
            _ => Err(std::io::Error::last_os_error()),
        }
    }
}

impl Drop for Locked {
    fn drop(&mut self) {
        // SAFETY: as above.
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// Creates `dir` if needed and waits until this process is the only one holding it. The hold
/// ends when the returned lock is dropped.
fn hold_dir(dir: &Path) -> Result<Locked> {
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let held = File::open(dir).with_context(|| format!("open {}", dir.display()))?;
    Locked::take(held, libc::LOCK_EX).with_context(|| format!("lock {}", dir.display()))
}

/// The slots of the node that runs on this host with `base`, from the claim it holds: it
/// wrote its slot count there. `None` when no node holds that claim.
fn held_claim(dir: &Path, base: u32) -> Result<Option<SlotRange>> {
    let path = dir.join(base.to_string());
    let claim = match File::open(&path) {
        Ok(claim) => claim,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("open the slot claim {}", path.display())),
    };
    if Locked::take(claim, libc::LOCK_EX | libc::LOCK_NB).is_ok() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&path).with_context(|| format!("read the slot claim {}", path.display()))?;
    let count = text
        .trim()
        .parse::<u32>()
        .with_context(|| format!("the slot claim {} of a running node does not say how many slots it has: {text:?}", path.display()))?;
    SlotRange::new(base, count).map(Some)
}

/// The claims named like a base in `dir`, other than `base` itself.
fn other_claims(dir: &Path, base: u32) -> Result<Vec<u32>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("list the slot claims in {}", dir.display())),
    };
    let mut bases = Vec::new();
    for entry in entries {
        if let Some(other) = entry?.file_name().to_str().and_then(|n| n.parse::<u32>().ok())
            && other != base
        {
            bases.push(other);
        }
    }
    Ok(bases)
}

/// The slots of a node running on this host that overlap `range`, its own base included.
fn running_over(dir: &Path, range: SlotRange) -> Result<Option<SlotRange>> {
    if let Some(own) = held_claim(dir, range.base)? {
        return Ok(Some(own));
    }
    for other in other_claims(dir, range.base)? {
        if let Some(theirs) = held_claim(dir, other)?
            && range.overlaps(&theirs)
        {
            return Ok(Some(theirs));
        }
    }
    Ok(None)
}

/// Claims the slots from `base` in `dir`, one lock file per running node on this host, which
/// holds the node's slot count while it runs. `choose` says how many, under the same hold on
/// `dir` that `network remove` takes, so the node's table cannot go away in between.
pub fn claim_slots(dir: &Path, base: u32, choose: impl FnOnce() -> Result<Slots>) -> Result<(SlotClaim, SlotRange)> {
    // One node at a time looks at the claims, so probing another node's file never collides
    // with that node taking it.
    let _scan = hold_dir(dir)?;
    let Slots { range, recorded } = choose()?;
    if range.base != base {
        bail!("the slots chosen for --tap-base-idx {base} start at {}", range.base);
    }
    let path = dir.join(range.base.to_string());
    // Opened without truncating: the file may be the claim of a node that runs.
    let own = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .with_context(|| format!("create the slot claim {}", path.display()))?;
    let Ok(own) = Locked::take(own, libc::LOCK_EX | libc::LOCK_NB) else {
        bail!("another ortam-node on this host already runs with --tap-base-idx {}", range.base);
    };
    for other in other_claims(dir, range.base)? {
        // A claim nobody holds is left over from a node that stopped.
        if let Some(theirs) = held_claim(dir, other)?
            && range.overlaps(&theirs)
        {
            bail!(
                "slots {range} (--tap-base-idx {}) overlap those of the ortam-node running on this host with --tap-base-idx {other} (slots {theirs})",
                range.base
            );
        }
    }
    // Written over the old record, which is never longer (a recorded count never shrinks) and
    // never empty in between: a node killed here leaves one of the two.
    let record = format!("{}\n", range.count);
    own.0
        .write_all_at(record.as_bytes(), 0)
        .and_then(|()| own.0.set_len(record.len() as u64))
        .with_context(|| format!("write the slot claim {}", path.display()))?;
    Ok((SlotClaim { dir: dir.to_path_buf(), lock: Some(own), provisional: !recorded }, range))
}

/// The slots a starting node runs with, and whether this boot recorded them before (its table
/// or its claim) or they are derived now.
pub struct Slots {
    pub range: SlotRange,
    pub recorded: bool,
}

/// The slots of a node starting with `base`. One count per node per boot: the most its table on
/// the host and its last claim name (VMs that outlived the node process may run in any of
/// those, also after a table was cut short or flushed), and only without either as many as
/// vCPU admission can place on this host's threads. A table whose slots cannot be read leaves
/// the claim to say them, and without one the node does not start.
pub fn slots_to_run(base: u32, in_table: Result<Option<SlotRange>>, claims: &Path) -> Result<Slots> {
    match recorded_count(base, in_table, claims)? {
        Some(count) => Ok(Slots { range: SlotRange::new(base, count)?, recorded: true }),
        None => Ok(Slots { range: SlotRange::for_cpus(base, online_cpus()?)?, recorded: false }),
    }
}

/// The slots this boot recorded for `base`: the most its table (`in_table`, from `table_range`)
/// and its claim name. A table whose slots cannot be read counts only with a claim to go by;
/// without one it is an error.
fn recorded_count(base: u32, in_table: Result<Option<SlotRange>>, claims: &Path) -> Result<Option<u32>> {
    let claimed = claimed_count(claims, base)?;
    let in_table = match in_table {
        Ok(range) => range.map(|range| range.count),
        Err(e) if claimed.is_some() => {
            warn!("{e:#}; taking the slots the claim of --tap-base-idx {base} named");
            None
        }
        Err(e) => return Err(e.context(format!("the slots of --tap-base-idx {base} cannot be told: its table is unreadable and it has no claim"))),
    };
    Ok(in_table.into_iter().chain(claimed).max())
}

/// The slots another node's table on this host covers, `in_table` (`table_range`): the most it
/// and that node's claim name. `None` when the table is gone. A table that cannot be read may
/// cover any interface, whatever the claim says, so it is an error.
fn retained_range(base: u32, in_table: Result<Option<SlotRange>>, claims: &Path) -> Result<Option<SlotRange>> {
    let Some(range) = in_table? else {
        return Ok(None);
    };
    recorded_count(base, Ok(Some(range)), claims)?.map(|count| SlotRange::new(base, count)).transpose()
}

/// The slot count the claim of `base` names, held or left by a node that stopped this boot.
/// `None` without one, or with an empty one (a start refused before it wrote its count).
fn claimed_count(claims: &Path, base: u32) -> Result<Option<u32>> {
    let claim = claims.join(base.to_string());
    match std::fs::read_to_string(&claim) {
        Ok(text) if text.trim().is_empty() => Ok(None),
        Ok(text) => text.trim().parse::<u32>().map(Some).with_context(|| format!("the slot claim {} says {text:?}", claim.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("read the slot claim {}", claim.display())),
    }
}

/// The slots a node's main table names in its `taps` set, from `nft -j list set`.
fn range_of_taps(base: u32, nft_json: &str) -> Result<SlotRange> {
    let listing: serde_json::Value = serde_json::from_str(nft_json).context("parse nft's JSON listing of the set taps")?;
    let elems = listing["nftables"]
        .as_array()
        .and_then(|items| items.iter().find_map(|item| item["set"]["elem"].as_array()))
        .context("nft's listing of the set taps has no elements")?;
    let mut slots: Vec<u32> = elems
        .iter()
        .map(|e| {
            e.as_str()
                .or_else(|| e["elem"]["val"].as_str())
                .and_then(slot_of_tap)
                .context("an element of the set taps is not a Sandbox interface")
        })
        .collect::<Result<_>>()?;
    slots.sort_unstable();
    let count = u32::try_from(slots.len()).context("too many interfaces in the set taps")?;
    let range = SlotRange::new(base, count)?;
    if !slots.iter().copied().eq(range.indices()) {
        bail!("the set taps of table inet ortam_{base} is not the slots {range}");
    }
    Ok(range)
}

/// `nft -j list` of `what` in the node's inet table `table`, `None` when the host has no such
/// table.
fn list_json(table: &str, what: &[&str]) -> Result<Option<String>> {
    let args: Vec<&str> = ["-j", "list"].iter().chain(what).copied().collect();
    let nft = finish("nft", &args, None)?;
    if !nft.status.success() {
        // Absent only when the host's list of tables does not have it.
        let tables = run("nft", &["list", "tables"], None)?;
        if !tables.lines().any(|line| line.trim() == format!("table inet {table}")) {
            return Ok(None);
        }
        bail!("nft said {}", nft.stderr.trim());
    }
    Ok(Some(nft.stdout))
}

/// The slots of the node whose main table is on this host with `base`, `None` without one.
/// A table that is there but does not say which slots it confines is an error.
pub fn table_range(base: u32) -> Result<Option<SlotRange>> {
    let table = format!("ortam_{base}");
    list_json(&table, &["set", "inet", &table, "taps"])
        .with_context(|| format!("list the slots of table inet {table}"))?
        .map(|listing| range_of_taps(base, &listing))
        .transpose()
}

/// The cluster's endpoints that the node's table `table` keeps Sandboxes from, as the kernel
/// holds them: none without the table, or in a table without the set.
fn cluster_in_kernel(table: &str) -> Result<BTreeSet<SocketAddrV4>> {
    list_json(table, &["table", "inet", table])
        .with_context(|| format!("list the table inet {table}"))?
        .map_or(Ok(BTreeSet::new()), |listing| cluster_of_listing(&listing))
}

/// The elements of the set `cluster` in nft's JSON listing of a table. An element of a
/// concatenated set is `{"concat": [address, port]}`, or that under `{"elem": {"val": ...}}`
/// when it carries attributes. A port is a number, or the number as text.
fn cluster_of_listing(nft_json: &str) -> Result<BTreeSet<SocketAddrV4>> {
    let listing: serde_json::Value = serde_json::from_str(nft_json).context("parse nft's JSON listing of the node's table")?;
    let items = listing["nftables"].as_array().context("nft's JSON listing of the node's table has no list of items")?;
    // A table without the set, and an empty set, which has no elements to print, hold none.
    let Some(elems) = items.iter().map(|item| &item["set"]).find(|set| set["name"] == "cluster").and_then(|set| set.get("elem")) else {
        return Ok(BTreeSet::new());
    };
    let elems = elems.as_array().context("the elements of the set cluster are not a list")?;
    elems
        .iter()
        .map(|e| {
            let concat = e["concat"].as_array().or_else(|| e["elem"]["val"]["concat"].as_array());
            let pair = concat.and_then(|pair| match pair.as_slice() {
                [ip, port] => {
                    let port = port.as_u64().and_then(|port| u16::try_from(port).ok()).or_else(|| port.as_str()?.parse().ok())?;
                    Some(SocketAddrV4::new(ip.as_str()?.parse().ok()?, port))
                }
                _ => None,
            });
            pair.with_context(|| format!("an element of the set cluster is not an address and a port: {e}"))
        })
        .collect()
}

/// A node's table stays when the node stops. One whose slots overlap this node's would go on
/// filtering this node's interfaces by its own, older settings. `nft_tables` is the output of
/// `nft list tables`; `range_of` reads a table's slots (`table_range`).
fn refuse_retained_tables(range: SlotRange, nft_tables: &str, range_of: impl Fn(u32) -> Result<Option<SlotRange>>) -> Result<()> {
    for other in nft_tables.lines().filter_map(|line| line.strip_prefix("table inet ortam_")?.parse::<u32>().ok()) {
        if other == range.base {
            continue;
        }
        // `None`: removed since it was listed.
        if let Some(theirs) = range_of(other)?
            && range.overlaps(&theirs)
        {
            bail!(
                "the table inet ortam_{other} of a node that ran here with --tap-base-idx {other} covers slots of --tap-base-idx {} ({theirs} and {range}): when no VM of that node runs any more, remove it with `ortam-node network remove --tap-base-idx {other}`",
                range.base
            );
        }
    }
    Ok(())
}

/// What the ruleset needs to know about the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostNet {
    /// The interface Sandbox traffic leaves through.
    pub egress: String,
    /// The networks and gateways the host reaches without a gateway, as (interface, network).
    pub on_link: Vec<(String, Cidr)>,
    /// Whether the host forwards on its own account (`net.ipv4.ip_forward`), as a Docker host
    /// or a router does.
    pub forwards: bool,
}

/// One Sandbox's share S of the host's connection tracking table. All of a node's Sandboxes
/// together get half of the table (above `CONNECTIONS_FLOOR` per Sandbox), and no Sandbox more
/// than `CONNECTIONS_CEILING`.
fn connections_per_sandbox(conntrack_max: Option<u64>, slots: u32) -> u64 {
    conntrack_max.map_or(CONNECTIONS_CEILING, |max| {
        (max / 2 / u64::from(slots.max(1))).clamp(CONNECTIONS_FLOOR, CONNECTIONS_CEILING)
    })
}

/// `connections_per_sandbox`, refused when the host's table is too small to give every slot
/// the smallest share within half of it.
fn share_for(conntrack_max: Option<u64>, slots: u32) -> Result<u64> {
    if let Some(max) = conntrack_max
        && max / 2 / u64::from(slots.max(1)) < CONNECTIONS_FLOOR
    {
        bail!(
            "nf_conntrack_max is {max}: too small for {slots} Sandboxes of {CONNECTIONS_FLOOR} connections each within half of it; set it to at least {}",
            2 * CONNECTIONS_FLOOR * u64::from(slots)
        );
    }
    Ok(connections_per_sandbox(conntrack_max, slots))
}

/// How a share S is spent so that one Sandbox never occupies more than S entries.
///
/// `ct count` counts open connections only. A closed TCP connection stays in the table without
/// being counted until the node's sweep deletes it, at most `SWEPT_WITHIN_SECS` (T = 20 s)
/// later. A Sandbox that opens and closes connections in a loop would fill the table with
/// those, so new connections are also limited in rate. With C open connections, a burst of B
/// and R new connections per second, the closed ones are those of the last T seconds, at most
/// B + T R. In all:
///
///   C + B + T R <= S, with C = S/2, B = S/8, R = (S - C - B) / T
///
/// At the default `nf_conntrack_max` of 262144 with 60 slots, S = 2184: C = 1092, B = 273, R = 40 per second,
/// and 1092 + 273 + 800 = 2165.
///
/// The kernel's own timeouts play no part: a closed connection would stay 120 s, and for as
/// long as the Sandbox keeps sending on it.
#[derive(Debug, PartialEq, Eq)]
struct ConnectionLimits {
    /// C: open connections at one time.
    open: u64,
    /// B: new connections at once, on top of the rate.
    burst: u64,
    /// R: new connections per second.
    per_second: u64,
}

impl ConnectionLimits {
    fn of_share(share: u64) -> Self {
        let (open, burst) = (share / 2, share / 8);
        Self { open, burst, per_second: (share - open - burst) / SWEPT_WITHIN_SECS }
    }
}

/// One next hop of a route: a gateway, or none for a destination on the link of `dev`.
/// An IPv6 gateway of an IPv4 route is printed as `via`, not here, and such a route is never of
/// scope `link`.
#[derive(Deserialize, Clone)]
struct Hop {
    gateway: Option<IpAddr>,
    /// Absent on a route with several next hops.
    dev: Option<String>,
}

#[derive(Deserialize)]
struct IpRoute {
    dst: String,
    #[serde(flatten)]
    hop: Hop,
    /// The next hops of a route with several.
    #[serde(default)]
    nexthops: Vec<Hop>,
    /// The nexthop object the route goes through (`ip nexthop`). With
    /// `net.ipv4.nexthop_compat_mode` at 0 the kernel prints only this id.
    nhid: Option<u32>,
    #[serde(default)]
    metric: u32,
    /// Absent on an ordinary route; `broadcast` and `local` in the kernel's own table.
    #[serde(rename = "type")]
    kind: Option<String>,
    /// Absent for scope global.
    scope: Option<String>,
}

/// A nexthop object as `ip -j nexthop show` prints it: one hop, or a group of other objects.
#[derive(Deserialize)]
struct NexthopObject {
    id: u32,
    #[serde(flatten)]
    hop: Hop,
    #[serde(default)]
    group: Vec<GroupMember>,
}

#[derive(Deserialize)]
struct GroupMember {
    id: u32,
}

impl IpRoute {
    fn hops(&self, objects: &[NexthopObject]) -> Result<Vec<Hop>> {
        let object = |id: u32| {
            objects.iter().find(|o| o.id == id).with_context(|| format!("the route to {} names nexthop object {id}, which `ip nexthop show` does not list", self.dst))
        };
        if !self.nexthops.is_empty() {
            return Ok(self.nexthops.clone());
        }
        // A route printed with its hop needs no object: one made after the objects were listed
        // is not refused.
        let Some(id) = self.nhid.filter(|_| self.hop.dev.is_none() && self.hop.gateway.is_none()) else {
            return Ok(vec![self.hop.clone()]);
        };
        let found = object(id)?;
        if found.group.is_empty() {
            return Ok(vec![found.hop.clone()]);
        }
        found.group.iter().map(|member| object(member.id).map(|o| o.hop.clone())).collect()
    }
}

/// An object of `ip -j` output with the first of each repeated key: iproute2 prints a
/// lightweight tunnel's fields (`encap ip id 42 dst 198.51.100.1`) into the route's or nexthop
/// object's own, after its `dst` and `id`.
struct FirstKeys(serde_json::Map<String, serde_json::Value>);

impl<'de> Deserialize<'de> for FirstKeys {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Keys;
        impl<'de> serde::de::Visitor<'de> for Keys {
            type Value = FirstKeys;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> std::result::Result<FirstKeys, A::Error> {
                let mut keys = serde_json::Map::new();
                while let Some((key, value)) = map.next_entry::<String, serde_json::Value>()? {
                    keys.entry(key).or_insert(value);
                }
                Ok(FirstKeys(keys))
            }
        }
        deserializer.deserialize_map(Keys)
    }
}

fn parse_ip_json<T: serde::de::DeserializeOwned>(json: &str, command: &str) -> Result<Vec<T>> {
    let objects: Vec<FirstKeys> = serde_json::from_str(json).with_context(|| format!("parse `{command}`"))?;
    objects
        .into_iter()
        .map(|FirstKeys(keys)| serde_json::from_value(keys.into()).with_context(|| format!("parse `{command}`")))
        .collect()
}

fn parse_routes(ip_route_json: &str) -> Result<Vec<IpRoute>> {
    parse_ip_json(ip_route_json, "ip -j -4 route show")
}

/// What the host reaches without a gateway, as (interface, network), in every table: each
/// gateway, and the destination of each route of scope `link` without one. A gateway need not
/// be inside one of those networks: `default via 203.0.113.1 onlink` with a /32 address names
/// none. Routes of scope global without a gateway, as a VPN's (tailscaled's) or an IPsec
/// policy's, are left out, so that one over the Sandbox addresses does not stop the node.
fn parse_on_link(ip_route_json: &str, ip_nexthop_json: &str) -> Result<Vec<(String, Cidr)>> {
    let objects: Vec<NexthopObject> = parse_ip_json(ip_nexthop_json, "ip -j nexthop show")?;
    let mut on_link = Vec::new();
    for route in parse_routes(ip_route_json)? {
        if route.kind.as_deref().is_some_and(|kind| kind != "unicast") {
            continue;
        }
        for hop in route.hops(&objects)? {
            let dev = hop.dev.clone().unwrap_or_default();
            match hop.gateway {
                Some(IpAddr::V4(gateway)) => on_link.push((dev, Cidr::new(gateway, 32))),
                // Sandboxes have no IPv6.
                Some(IpAddr::V6(_)) => {}
                None if route.dst == "default" => {}
                None if route.scope.as_deref() == Some("link") => on_link.push((dev, route.dst.parse()?)),
                None => {}
            }
        }
    }
    Ok(on_link)
}

/// The interface of the default route with the lowest metric, when that route has one interface.
fn parse_default_route(ip_route_json: &str) -> Result<Option<String>> {
    Ok(parse_routes(ip_route_json)?.into_iter().min_by_key(|r| r.metric).and_then(|r| r.hop.dev))
}

fn default_route_interface() -> Result<Option<String>> {
    parse_default_route(&run("ip", &["-j", "-4", "route", "show", "default"], None)?)
}

impl HostNet {
    fn detect(egress_interface: Option<&str>) -> Result<Self> {
        let egress = match egress_interface {
            Some(name) => name.to_string(),
            None => default_route_interface()?
                .context("the host has no IPv4 default route through one interface to send Sandbox traffic through; pass --egress-interface")?,
        };
        if !Path::new("/sys/class/net").join(&egress).join("ifindex").exists() {
            bail!("the host has no interface {egress} to send Sandbox traffic through");
        }
        Self::with_egress(egress)
    }

    fn with_egress(egress: String) -> Result<Self> {
        // Every table: policy routing can keep a network out of the main one. Every family of
        // nexthop objects: a group has none.
        let nexthops = run("ip", &["-j", "nexthop", "show"], None)?;
        let on_link = parse_on_link(&run("ip", &["-j", "-4", "route", "show", "table", "all"], None)?, &nexthops)?;
        Ok(Self {
            egress,
            on_link,
            forwards: proc_number("/proc/sys/net/ipv4/ip_forward").ok().flatten() != Some(0),
        })
    }
}

/// The number in the file `path`, `None` when there is no such file.
fn proc_number(path: &str) -> Result<Option<u64>> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("read {path}")),
    };
    text.trim().parse().map(Some).with_context(|| format!("{path} holds {text:?}"))
}

/// The size of the host's connection tracking table, `None` before its kernel module is loaded.
fn conntrack_max() -> Result<Option<u64>> {
    proc_number("/proc/sys/net/netfilter/nf_conntrack_max")
}

/// The interface-name prefix, and the chain, that holds the connection caps of slot `idx`: its
/// name without the last digit, so that a packet passes a rule per ten slots and the rules of
/// ten slots, not those of every slot. (A slot below 10 has its own whole name, which is the
/// prefix of ten others too.) A prefix may also match other slots' longer names: their packets
/// find no rule of theirs in that chain and return.
fn caps_prefix(idx: u32) -> String {
    let digits = if idx < 10 { idx } else { idx / 10 };
    format!("{TAP_PREFIX}{digits}")
}

/// The node's nftables table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ruleset {
    range: SlotRange,
    egress: String,
    /// The host's own networks outside `NON_PUBLIC`, such as a public LAN it shares with others.
    host_networks: Vec<Cidr>,
    host_forwards: bool,
    connections_per_sandbox: u64,
    /// Control's and every server's listeners. A Sandbox's connection there would come from
    /// this server's address (`guest_nat`) and take what that listener allows the server.
    cluster: BTreeSet<SocketAddrV4>,
}

impl Ruleset {
    /// Refuses a host that uses the node's Sandbox addresses for something else.
    pub fn plan(range: SlotRange, host: &HostNet, connections_per_sandbox: u64, cluster: BTreeSet<SocketAddrV4>) -> Result<Self> {
        let (first, last) = range.addresses();
        let mut host_networks: Vec<Cidr> = Vec::new();
        for (ifname, net) in &host.on_link {
            if ifname.starts_with(TAP_PREFIX) {
                continue;
            }
            if net.first() <= u32::from(last) && u32::from(first) <= net.last() {
                bail!(
                    "the host network {net} on {ifname} overlaps this node's Sandbox addresses {first} to {last}; choose a --tap-base-idx whose addresses are free"
                );
            }
            host_networks.push(*net);
        }
        host_networks.sort();
        host_networks.dedup();
        let covered = |net: &Cidr| {
            NON_PUBLIC.iter().any(|block| block.contains(net))
                || host_networks.iter().any(|other| other != net && other.contains(net))
        };
        let host_networks = host_networks.iter().filter(|net| !covered(net)).copied().collect();
        Ok(Self {
            range,
            egress: host.egress.clone(),
            host_networks,
            host_forwards: host.forwards,
            connections_per_sandbox,
            cluster,
        })
    }

    pub fn table(&self) -> String {
        format!("ortam_{}", self.range.base)
    }

    fn slots(&self) -> impl Iterator<Item = Slot> {
        self.range.slots()
    }

    /// The table that holds the connection caps, written exactly as the kernel prints it. It is
    /// a table of its own because a `ct count` keeps its count in the rule: replacing the rule
    /// forgets the connections a Sandbox already holds. So this table is loaded only when the
    /// kernel does not hold exactly this text, and survives node restarts and reloads of the
    /// other table. Two rules per slot (in the chain of its `caps_prefix`), for the first packet of a connection only (see
    /// `ConnectionLimits`): the rate, then the count. A `ct count` counts what passed its own
    /// rule.
    pub fn render_caps(&self) -> String {
        let ConnectionLimits { open, burst, per_second } = ConnectionLimits::of_share(self.connections_per_sandbox);
        let mut caps_by_prefix: Vec<(String, String)> = Vec::new();
        for s in self.slots() {
            let prefix = caps_prefix(s.idx);
            if !caps_by_prefix.iter().any(|(known, _)| *known == prefix) {
                caps_by_prefix.push((prefix.clone(), String::new()));
            }
            let (_, caps) = caps_by_prefix.iter_mut().find(|(known, _)| *known == prefix).expect("just added");
            caps.push_str(&format!(
                "\t\tiifname \"{tap}\" limit rate over {per_second}/second burst {burst} packets counter drop\n\t\tiifname \"{tap}\" ct count over {open} counter drop\n",
                tap = s.tap
            ));
        }
        let chains: String = caps_by_prefix.iter().map(|(prefix, caps)| format!("\tchain {prefix} {{\n{caps}\t}}\n\n")).collect();
        let jumps: String = caps_by_prefix.iter().map(|(prefix, _)| format!("\t\tiifname \"{prefix}*\" jump {prefix}\n")).collect();
        format!(
            "table inet {}_caps {{\n{chains}\tchain connection_caps {{\n\t\ttype filter hook forward priority filter - 9; policy accept;\n\t\tiifname != \"{TAP_PREFIX}*\" accept\n\t\tct state != new accept\n{jumps}\t}}\n}}\n",
            self.table()
        )
    }

    /// An `nft -f` script that replaces the node's table, and nothing else, in one transaction.
    /// The table exists in two families under one name: `inet` for IP packets and `arp`, because
    /// an `inet` table never sees ARP. Without the second, a VM could fill the host's neighbour
    /// table with senders it made up.
    ///
    /// `from_guest` runs at priority -450: before the kernel reassembles fragments (-400), which
    /// it does in one queue for all interfaces, before connection tracking and before the host's
    /// own NAT. A fragment with another Sandbox's source address never meets that Sandbox's own.
    ///
    /// The cluster's endpoints are dropped in `guest_forward` instead, after any `DNAT` rule of the
    /// host's own, like the blocked ranges the second time. Only those pairs of address and TCP
    /// port: a Sandbox reaches anything else at those addresses.
    pub fn render(&self) -> String {
        let table = self.table();
        let egress = &self.egress;
        let (first, last) = self.range.addresses();
        // The node turns forwarding on for the egress interface so that replies reach the VMs.
        // On a host that does not forward on its own account, that must not make it a router
        // for whatever else arrives there.
        let not_a_router = if self.host_forwards {
            String::new()
        } else {
            format!("\t\tmeta nfproto ipv4 iifname \"{egress}\" oifname != \"{TAP_PREFIX}*\" counter drop comment \"this host forwards for Sandboxes only\"\n")
        };
        let taps = elements(self.slots().map(|s| format!("\"{}\"", s.tap)));
        let slots = elements(self.slots().map(|s| format!("\"{}\" . {} . {}", s.tap, s.guest_ip, s.mac)));
        let blocked = elements(
            NON_PUBLIC.iter().chain(&self.host_networks).map(|net| net.to_string()),
        );
        let guests = elements(self.slots().map(|s| s.guest_ip.to_string()));
        let homes = elements(self.slots().map(|s| format!("{} . \"{}\"", s.guest_ip, s.tap)));
        // Some versions of nft refuse a set with an empty list of elements.
        let cluster = match self.cluster.is_empty() {
            true => String::new(),
            false => format!(
                "\t\telements = {{{}}}\n",
                elements(self.cluster.iter().map(|endpoint| format!("{} . {}", endpoint.ip(), endpoint.port())))
            ),
        };
        // A set belongs to one table, so both tables carry the node's interfaces and slots.
        let slot_sets = format!(
            r#"	set taps {{
		type ifname
		elements = {{{taps}}}
	}}

	set slots {{
		type ifname . ipv4_addr . ether_addr
		elements = {{{slots}}}
	}}
"#
        );
        format!(
            r#"table inet {table}
delete table inet {table}
table arp {table}
delete table arp {table}
table inet {table} {{
{slot_sets}
	set blocked {{
		type ipv4_addr
		flags interval
		auto-merge
		elements = {{{blocked}}}
	}}

	set guests {{
		type ipv4_addr
		elements = {{{guests}}}
	}}

	set homes {{
		type ipv4_addr . ifname
		elements = {{{homes}}}
	}}

	set cluster {{
		type ipv4_addr . inet_service
{cluster}	}}

	chain from_guest {{
		type filter hook prerouting priority -450; policy accept;
		iifname != @taps accept
		meta nfproto != ipv4 counter drop comment "no IPv6"
		iifname . ip saddr . ether saddr != @slots counter drop comment "not this Sandbox's own address and MAC"
		ip frag-off & 0x3fff != 0 counter drop comment "IP fragments, which the host would hold in one reassembly pool for all"
		fib daddr type != unicast counter drop comment "the host's own addresses, broadcast, multicast"
		ip daddr @blocked counter drop comment "private, link-local, metadata and host networks"
	}}

	chain guest_input {{
		type filter hook input priority -10; policy accept;
		iifname @taps counter drop comment "nothing from a Sandbox is for the host"
	}}

	chain guest_forward {{
		type filter hook forward priority -10; policy accept;
		iifname @taps oifname != "{egress}" counter drop comment "Sandbox traffic leaves through {egress} only"
		iifname @taps ip daddr @blocked counter drop comment "blocked ranges again, after the host's own NAT"
		iifname @taps ip daddr . tcp dport @cluster counter drop comment "the cluster's own endpoints"
		iifname @taps ct state != {{ established, new, related }} counter drop comment "invalid or untracked: no connection to NAT it by"
		iifname @taps ct state related ct original ip saddr . iifname != @homes counter drop comment "an ICMP error about a connection that is not this Sandbox's"
		ip daddr {first}-{last} oifname != @taps counter drop comment "nothing for a Sandbox address leaves the host"
{not_a_router}	}}

	chain to_guest {{
		type filter hook postrouting priority filter; policy accept;
		ip daddr @guests ip daddr . oifname != @homes counter drop comment "a Sandbox address is reached through its own interface only"
		oifname @taps ct state != {{ established, related }} counter drop comment "only replies reach a Sandbox"
	}}

	chain guest_nat {{
		type nat hook postrouting priority srcnat; policy accept;
		iifname @taps oifname "{egress}" masquerade
	}}

	chain guest_egress {{
		type filter hook postrouting priority srcnat + 10; policy accept;
		oifname "{egress}" ip saddr {first}-{last} counter drop comment "a Sandbox address after NAT: a connection the table did not see begin"
	}}
}}
table arp {table} {{
{slot_sets}
	chain from_guest {{
		type filter hook input priority filter; policy accept;
		iifname != @taps accept
		iifname . arp saddr ip . arp saddr ether != @slots counter drop comment "ARP that names another sender than this Sandbox"
	}}
}}
"#
        )
    }
}

fn elements(items: impl Iterator<Item = String>) -> String {
    let mut out = String::new();
    for item in items {
        let _ = write!(out, "\n\t\t\t{item},");
    }
    out.push_str("\n\t\t");
    out
}

/// What the kernel held for the node's table when the node looked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableState {
    /// The table the node loaded, rule for rule.
    InPlace,
    Missing,
    /// A table of that name with other content: rules removed, or loaded by an older node.
    Changed,
}

fn table_state(found: Option<&str>, loaded: &str) -> TableState {
    match found {
        None => TableState::Missing,
        Some(found) if found == loaded => TableState::InPlace,
        Some(_) => TableState::Changed,
    }
}

/// The kernel's own printing of one table without packet counts, or `None` when `nft` has no
/// such table to print. Two printings are equal exactly when the tables are.
fn list(family: &str, table: &str) -> Result<Option<String>> {
    let nft = finish("nft", &["-s", "list", "table", family, table], None)?;
    Ok(nft.status.success().then_some(nft.stdout))
}

/// The node's table in both families.
fn list_table(table: &str) -> Result<Option<String>> {
    let (Some(inet), Some(arp)) = (list("inet", table)?, list("arp", table)?) else {
        return Ok(None);
    };
    Ok(Some(inet + &arp))
}

/// One step of putting the connection caps table in place.
#[derive(Debug, PartialEq, Eq)]
enum CapsStep {
    LinksDown,
    ForgetConnections(Cidr),
    Load,
    ReadBack,
}

/// What it takes to have the caps in place, in order. A table that is loaded starts counting
/// from nothing, so a Sandbox that held its share would get a second one on top. The Sandboxes
/// therefore lose the connections they hold first, with their interfaces down so that none is
/// made in between: those its addresses opened in the node's whole range, `networks`, two
/// calls per network whatever the number of slots. Also when no VM runs: stopped VMs leave
/// their connections behind until their slot's next VM, and a smaller table (a lower
/// `nf_conntrack_max`) must not start out holding them.
fn caps_steps(in_place: bool, networks: &[Cidr]) -> Vec<CapsStep> {
    if in_place {
        return Vec::new();
    }
    let mut steps = vec![CapsStep::LinksDown];
    steps.extend(networks.iter().map(|net| CapsStep::ForgetConnections(*net)));
    steps.extend([CapsStep::Load, CapsStep::ReadBack]);
    steps
}

/// The first line in which the kernel's printing of a table is not what the node wrote.
fn first_difference(wrote: &str, printed: &str) -> Option<String> {
    let (mut wrote, mut printed) = (wrote.lines(), printed.lines());
    (1..).find_map(|line| match (wrote.next(), printed.next()) {
        (None, None) => Some(None),
        (wrote, printed) if wrote == printed => None,
        (wrote, printed) => Some(Some(format!(
            "line {line} is {:?}, the node wrote {:?}",
            printed.unwrap_or("missing"),
            wrote.unwrap_or("nothing")
        ))),
    })?
}

/// Loads the connection caps unless the kernel holds exactly them (see `render_caps`). The
/// interfaces stay down afterwards; the caller sets them to what both tables allow.
fn keep_caps(ruleset: &Ruleset, replacing: impl FnOnce()) -> Result<()> {
    let mut replacing = Some(replacing);
    let table = format!("{}_caps", ruleset.table());
    let wanted = ruleset.render_caps();
    let in_place = list("inet", &table)?.as_deref() == Some(wanted.as_str());
    for step in caps_steps(in_place, &routed_networks(ruleset.range)) {
        match step {
            CapsStep::LinksDown => {
                if let Some(replacing) = replacing.take() {
                    replacing();
                }
                set_links(ruleset.slots(), "down")?
            }
            CapsStep::ForgetConnections(net) => forget_sent_from(&net)?,
            CapsStep::Load => {
                let script = format!("table inet {table}\ndelete table inet {table}\n{wanted}");
                run("nft", &["-f", "-"], Some(&script))
                    .with_context(|| format!("load the connection caps table {table}"))?;
            }
            // If this nft printed the table in another way than it is written here, every
            // check would load it again. Better to say so, and where.
            CapsStep::ReadBack => {
                if let Some(difference) = first_difference(&wanted, &list("inet", &table)?.unwrap_or_default()) {
                    bail!("the connection caps table {table} does not read back as it was loaded: {difference}");
                }
            }
        }
    }
    Ok(())
}

fn load(ruleset: &Ruleset) -> Result<()> {
    run("nft", &["-f", "-"], Some(&ruleset.render()))
        .map(drop)
        .with_context(|| format!("nft did not load the table {}", ruleset.table()))
}

/// How long one external command may take. A call that hangs counts as failed, so the VMs'
/// interfaces go down instead of staying up behind a table nobody could check.
const COMMAND_DEADLINE: Duration = Duration::from_secs(10);

/// A command that ended by itself in time.
struct Finished {
    status: ExitStatus,
    stdout: String,
    stderr: String,
}

/// Runs a command and returns what it printed. Every command this module runs (`nft`, `ip`,
/// `conntrack`, `iptables`, `ufw`) goes through here, so none can hold the node longer than
/// `COMMAND_DEADLINE`.
fn run(prog: &str, args: &[&str], stdin: Option<&str>) -> Result<String> {
    let done = finish(prog, args, stdin)?;
    if !done.status.success() {
        bail!("{prog} {args:?} failed ({}): {}", done.status, done.stderr.trim());
    }
    Ok(done.stdout)
}

/// For a command whose exit status is an answer. Fails only when the command could not be
/// started or did not finish in time.
fn finish(prog: &str, args: &[&str], stdin: Option<&str>) -> Result<Finished> {
    finish_within(COMMAND_DEADLINE, prog, args, stdin)
}

fn drain(pipe: Option<impl Read + Send + 'static>) -> mpsc::Receiver<Vec<u8>> {
    let (done, read) = mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(mut pipe) = pipe {
            let _ = pipe.read_to_end(&mut bytes);
        }
        let _ = done.send(bytes);
    });
    read
}

/// A command that was killed at its deadline.
#[derive(Debug)]
struct TimedOut(String);

impl fmt::Display for TimedOut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TimedOut {}

fn timed_out(e: &anyhow::Error) -> bool {
    e.downcast_ref::<TimedOut>().is_some()
}

/// Whether a child has ended. It is left unreaped, so its process id, which is also the id of
/// its process group, stays its own until `wait`.
fn has_ended(pid: libc::pid_t) -> bool {
    // SAFETY: `info` is a valid place for the answer and is zero when there is none yet.
    unsafe {
        let mut info: libc::siginfo_t = std::mem::zeroed();
        let asked = libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, libc::WEXITED | libc::WNOHANG | libc::WNOWAIT);
        asked != 0 || info.si_signo != 0
    }
}

/// Input is written and both outputs are read on threads of their own while this one waits. A
/// command that prints more than a pipe holds (64 KiB) is therefore never stuck on a full pipe,
/// and one that does not read its input cannot hold the caller. The command runs in a process
/// group of its own. When it has ended, or at the deadline, the whole group is killed, so
/// nothing it started stays behind, and the command is reaped.
fn finish_within(deadline: Duration, prog: &str, args: &[&str], stdin: Option<&str>) -> Result<Finished> {
    use std::os::unix::process::CommandExt as _;
    let until = Instant::now() + deadline;
    let mut child = Command::new(prog)
        .args(args)
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .with_context(|| format!("spawn {prog} {args:?}"))?;
    if let (Some(mut pipe), Some(text)) = (child.stdin.take(), stdin) {
        let text = text.to_owned();
        // Ends when the command has read everything, or with the command's process group.
        std::thread::spawn(move || {
            let _ = pipe.write_all(text.as_bytes());
        });
    }
    let (stdout, stderr) = (drain(child.stdout.take()), drain(child.stderr.take()));
    let pid = child.id() as libc::pid_t;
    let left = || until.saturating_duration_since(Instant::now());
    let mut ended = has_ended(pid);
    while !ended && !left().is_zero() {
        std::thread::sleep(Duration::from_millis(2));
        ended = has_ended(pid);
    }
    // Something the command started may still hold its outputs open.
    let outputs = match ended {
        true => stdout.recv_timeout(left()).ok().zip(stderr.recv_timeout(left()).ok()),
        false => None,
    };
    // SAFETY: plain system call. The group is the command's own: the command is not reaped yet.
    unsafe { libc::kill(-pid, libc::SIGKILL) };
    let status = child.wait().with_context(|| format!("wait for {prog} {args:?}"))?;
    let Some((stdout, stderr)) = outputs else {
        return Err(TimedOut(format!("{prog} {args:?} did not finish within {} ms", deadline.as_millis())).into());
    };
    let text = |bytes: Vec<u8>| String::from_utf8_lossy(&bytes).into_owned();
    Ok(Finished { status, stdout: text(stdout), stderr: text(stderr) })
}

/// The state of the VMs' interfaces that goes with the table: up while it is in place, down
/// while it is not.
fn links_for(table_in_place: bool) -> &'static str {
    if table_in_place { "up" } else { "down" }
}

/// Whether an interface is administratively up, from `/sys/class/net/<name>/flags`.
fn flags_say_up(flags: &str) -> Option<bool> {
    let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).ok()?;
    Some(flags & libc::IFF_UP as u32 != 0)
}

/// Where the kernel shows a slot's interface while a VM has one.
fn interface_path(slot: &Slot) -> PathBuf {
    Path::new("/sys/class/net").join(&slot.tap)
}

/// Whether a VM has the slot's interface and it is up.
fn link_is_up(slot: &Slot) -> bool {
    std::fs::read_to_string(interface_path(slot).join("flags")).ok().as_deref().and_then(flags_say_up) == Some(true)
}

/// Sets the interface of every VM that has one up or down, touching only those that differ.
/// Tries every interface, then fails if one could not be set.
fn set_links(slots: impl Iterator<Item = Slot>, state: &str) -> Result<()> {
    let mut failed = Vec::new();
    for slot in slots {
        let flags = std::fs::read_to_string(interface_path(&slot).join("flags"));
        let Some(up) = flags.ok().as_deref().and_then(flags_say_up) else {
            continue;
        };
        if up != (state == "up")
            && let Err(e) = run("ip", &["link", "set", &slot.tap, state], None)
        {
            failed.push(format!("{}: {e:#}", slot.tap));
        }
    }
    if !failed.is_empty() {
        bail!("cannot set Sandbox interfaces {state}: {}", failed.join("; "));
    }
    Ok(())
}

fn write_sysctl(path: impl AsRef<Path>, value: &str) -> Result<()> {
    let path = path.as_ref();
    std::fs::write(path, value).with_context(|| format!("write {value} to {}", path.display()))
}

/// The switch for IPv4 forwarding of packets that arrive on one interface.
fn forwarding_switch(ifname: &str) -> PathBuf {
    PathBuf::from(format!("/proc/sys/net/ipv4/conf/{ifname}/forwarding"))
}

/// IPv4 forwarding for packets that arrive on one interface, without the host-wide switch.
fn enable_forwarding(ifname: &str) -> Result<()> {
    write_sysctl(forwarding_switch(ifname), "1")
}

fn forwarding_record(dir: &Path, ifname: &str) -> PathBuf {
    dir.join(format!("{ifname}.forwarding"))
}

/// Turns forwarding on for the egress interface. The first time a node on this host changes
/// the switch, the value it found goes into `record_dir`, once: `network remove` puts it back
/// when the last node's table goes. A later node, or a later check that finds the switch reset,
/// leaves the record as it is.
fn enable_egress_forwarding(switch: &Path, record_dir: &Path, ifname: &str) -> Result<()> {
    let found = std::fs::read_to_string(switch).with_context(|| format!("read {}", switch.display()))?;
    if found.trim() == "1" {
        return Ok(());
    }
    {
        let _one_node_at_a_time = hold_dir(record_dir)?;
        let record = forwarding_record(record_dir, ifname);
        if !record.exists() {
            // Written whole or not at all.
            let unfinished = record.with_extension("unfinished");
            std::fs::write(&unfinished, found.trim()).with_context(|| format!("write {}", unfinished.display()))?;
            std::fs::rename(&unfinished, &record).with_context(|| format!("create {}", record.display()))?;
        }
    }
    write_sysctl(switch, "1")
}

/// The recorded forwarding values, as (interface, value).
fn recorded_forwarding(dir: &Path) -> Result<Vec<(String, String)>> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(Vec::new());
    };
    let mut recorded = Vec::new();
    for entry in entries {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "forwarding")
            && let Some(ifname) = path.file_stem().and_then(|name| name.to_str())
        {
            let value = std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
            recorded.push((ifname.to_string(), value.trim().to_string()));
        }
    }
    recorded.sort();
    Ok(recorded)
}

/// Runs a command on the host and says how it ended; the firewall steps take one, so that a
/// test can stand in for the host.
type Host<'a> = &'a mut dyn FnMut(&str, &[&str]) -> Result<Finished>;

fn on_host(prog: &str, args: &[&str]) -> Result<Finished> {
    finish(prog, args, None)
}

/// `run` through a `Host`.
fn run_on(host: Host, prog: &str, args: &[&str]) -> Result<String> {
    let done = host(prog, args)?;
    if !done.status.success() {
        bail!("{prog} {args:?} failed ({}): {}", done.status, done.stderr.trim());
    }
    Ok(done.stdout)
}

/// The chains of the host's `ip filter` table, the one `iptables` works on, by name. `nft` is
/// asked for the chains only, never for their rules: other programs put rules there that
/// `iptables` cannot print (tailscaled in its nftables mode does, and `iptables -S` of the
/// whole table then fails), and the node reads no rule of anybody else's. A host without that
/// table has none of the chains.
fn filter_chains(host: Host) -> Result<BTreeSet<String>> {
    parse_filter_chains(&run_on(host, "nft", &["-j", "list", "chains", "ip"])?)
}

fn parse_filter_chains(nft_json: &str) -> Result<BTreeSet<String>> {
    #[derive(Deserialize)]
    struct Listing {
        nftables: Vec<serde_json::Value>,
    }
    #[derive(Deserialize)]
    struct Chain {
        family: String,
        table: String,
        name: String,
    }
    let listing: Listing = serde_json::from_str(nft_json).context("parse `nft -j list chains ip`")?;
    let mut chains = BTreeSet::new();
    for chain in listing.nftables.into_iter().filter_map(|mut item| item.get_mut("chain").map(serde_json::Value::take)) {
        let chain: Chain = serde_json::from_value(chain).context("parse a chain of `nft -j list chains ip`")?;
        if chain.family == "ip" && chain.table == "filter" {
            chains.insert(chain.name);
        }
    }
    Ok(chains)
}

/// Whether one rule is in one chain, by `iptables -C`, which reads that chain alone. It exits 1
/// for a rule that is not there; any other failure is a failure, not an answer.
fn has_rule(host: Host, chain: &str, rule: &[String]) -> Result<bool> {
    let mut args = vec!["-w", "-C", chain];
    args.extend(rule.iter().map(String::as_str));
    let done = host("iptables", &args)?;
    match done.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => bail!("iptables {args:?} failed ({}): {}", done.status, done.stderr.trim()),
    }
}

fn not_installed(e: &anyhow::Error) -> bool {
    e.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

/// The rules that let Sandbox traffic through Docker's forward chain, as `iptables` arguments.
fn docker_user_rules(egress: &str) -> [Vec<String>; 2] {
    let tap = format!("{TAP_PREFIX}+");
    let args = |parts: &[&str]| parts.iter().map(|p| p.to_string()).collect::<Vec<_>>();
    [
        args(&["-i", &tap, "-o", egress, "-j", "ACCEPT"]),
        args(&[
            "-i", egress, "-o", &tap, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT",
        ]),
    ]
}

/// A host firewall with a forward policy of `drop` drops Sandbox traffic that the node's table
/// let pass. UFW and Docker each have a place for the administrator's own forward rules; the node
/// adds its allowance there and changes nothing else of theirs. The allowance covers only packets
/// between a Sandbox interface and the egress interface, which the node's table has already
/// filtered.
fn allow_through_host_firewalls(egress: &str) -> Result<()> {
    // Two nodes on one host would both find a rule missing and both add it.
    let _one_node_at_a_time = hold_dir(Path::new(SLOT_CLAIMS_DIR))?;
    add_allowances(&mut on_host, egress, ufw_enabled(Path::new("/etc/ufw/ufw.conf")))
}

/// Whether UFW is enabled, from its configuration file (`ENABLED=yes`), which is what UFW
/// itself reads at boot.
fn ufw_enabled(conf: &Path) -> bool {
    std::fs::read_to_string(conf).is_ok_and(|text| text.lines().any(|line| line.trim() == "ENABLED=yes"))
}

/// `ufw_enabled`: a disabled UFW keeps its empty chains, filters nothing, and would only write
/// its configuration. The node adds its rule once UFW is enabled again, at the next check.
fn add_allowances(host: Host, egress: &str, ufw_enabled: bool) -> Result<()> {
    let chains = filter_chains(host)?;
    if chains.contains("DOCKER-USER") {
        for rule in docker_user_rules(egress) {
            if !has_rule(host, "DOCKER-USER", &rule)? {
                let mut args = vec!["-w", "-I", "DOCKER-USER"];
                args.extend(rule.iter().map(String::as_str));
                run_on(host, "iptables", &args)?;
            }
        }
    }
    if ufw_enabled && chains.contains("ufw-user-forward") {
        let rule = ufw_rule(egress);
        if !has_rule(host, "ufw-user-forward", &rule)? {
            run_on(host, "ufw", &["route", "allow", "in", "on", &format!("{TAP_PREFIX}+"), "out", "on", egress])?;
            // UFW skips a rule its configuration already has, also when its chain lost it.
            if !has_rule(host, "ufw-user-forward", &rule)? {
                bail!("`ufw route allow in on {TAP_PREFIX}+ out on {egress}` did not put its rule into ufw-user-forward");
            }
        }
    }
    Ok(())
}

/// What `ufw route allow in on otap+ out on <egress>` puts into `ufw-user-forward`.
fn ufw_rule(egress: &str) -> Vec<String> {
    ["-i", &format!("{TAP_PREFIX}+"), "-o", egress, "-j", "ACCEPT"].map(str::to_string).to_vec()
}

/// What it means for a check that the host's settings could not be read. Only a command that
/// did not answer fails the check; any other failure leaves the table as planned.
fn host_not_read(e: anyhow::Error) -> Result<()> {
    if timed_out(&e) {
        return Err(e.context("read the host's networks"));
    }
    warn!("cannot read the host's settings; the Sandbox network table stays as planned: {e:#}");
    Ok(())
}

/// What is wrong with the node's Sandbox network, as the heartbeat reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Fault {
    /// The node cannot enforce what confines its Sandboxes (the table, the connection limits,
    /// the sweep). Their interfaces are down until it can.
    LinksDown(String),
    /// The table is in place and the interfaces are up, but something a Sandbox's network
    /// needs failed: an interface that would not come up, the host's forwarding switch, the
    /// host firewall's allowance.
    Degraded(String),
}

impl Fault {
    /// The text of `network_fault`.
    fn render(&self) -> String {
        match self {
            Self::LinksDown(why) => format!("Sandbox interfaces are down: {why}"),
            Self::Degraded(why) => format!("Sandbox interfaces are up, but: {why}"),
        }
    }
}

/// What the last checks found, each in the words of what failed.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Health {
    not_enforced: Option<String>,
    links_not_up: Option<String>,
    host: Option<String>,
    routing: Option<String>,
}

impl Health {
    /// `sweep_failed` is the sweeping thread's latest word. It may be newer than what the
    /// last check saw, and it means interfaces down whatever that check found.
    fn fault(&self, sweep_failed: Option<&str>) -> Option<Fault> {
        if let Some(why) = &self.not_enforced {
            return Some(Fault::LinksDown(why.clone()));
        }
        if let Some(why) = sweep_failed {
            return Some(Fault::LinksDown(sweep_failure(why)));
        }
        let degraded: Vec<&str> =
            [&self.links_not_up, &self.host, &self.routing].into_iter().flatten().map(String::as_str).collect();
        (!degraded.is_empty()).then(|| Fault::Degraded(degraded.join("; ")))
    }
}

/// The table counts as enforced only while the sweep works: without it nothing bounds the
/// closed connections a Sandbox keeps. At the rate limit, 60 Sandboxes add 2400 entries a
/// second to a default table of 262144, which is full in under two minutes. So a sweep that
/// failed takes the interfaces down, like a table that could not be loaded, until one works.
fn enforced(kept: Result<TableState>, sweep_failed: Option<&str>) -> Result<TableState> {
    let state = kept?;
    match sweep_failed {
        Some(why) => bail!("{}", sweep_failure(why)),
        None => Ok(state),
    }
}

/// The cluster's endpoints the table is to hold, as the node last resolved what Control named.
/// A cell of its own, like `Network::fault`: the node's resolver writes it without waiting for
/// a check, and a change wakes `watch`.
#[derive(Clone, Default)]
pub struct Cluster {
    /// `None` until this process has resolved what Control named. Until then the table holds
    /// what it found in the kernel and Control's own address.
    wanted: Arc<Mutex<Option<BTreeSet<SocketAddrV4>>>>,
    /// Whether a Sandbox with a network may start: once this process has told the endpoints
    /// Control names. Before, the table may not hold a server that joined while it was down.
    ready: Arc<AtomicBool>,
    changed: Arc<tokio::sync::Notify>,
}

impl Cluster {
    pub fn tell(&self, endpoints: BTreeSet<SocketAddrV4>) {
        let mut wanted = self.wanted.lock().unwrap();
        if wanted.as_ref() != Some(&endpoints) {
            *wanted = Some(endpoints);
            self.changed.notify_one();
        }
        self.ready.store(true, Ordering::SeqCst);
    }

    pub fn ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
    }

    /// What the node was told last, `None` before it was told.
    pub fn endpoints(&self) -> Option<BTreeSet<SocketAddrV4>> {
        self.wanted.lock().unwrap().clone()
    }
}

/// The node's table and host settings. The egress interface is read once, when the node starts:
/// a default route that moves later does not take Sandbox traffic with it. The host's networks
/// are read again on the timer.
pub struct Network {
    ruleset: Ruleset,
    follows_default_route: bool,
    /// The kernel's printing of the table right after the node's last load.
    loaded: Option<String>,
    cluster: Cluster,
    /// The cluster's endpoints in the table a node left in the kernel when this one started.
    carried: BTreeSet<SocketAddrV4>,
    /// The ruleset took other endpoints from `cluster` since the last load.
    cluster_moved: bool,
    /// The interface of a moved default route the node has already warned about.
    warned_default_route: Option<String>,
    /// The node has had its routing rules in place once: one missing from then on was removed.
    routing_rules_seen: bool,
    /// Why the last sweep failed, until one works. Written by the sweeping thread.
    sweep_failed: Arc<Mutex<Option<String>>>,
    health: Health,
    /// `health` as the heartbeat reports it (see `Fault`). A cell of its own: the heartbeat
    /// reads it without waiting for a check to finish.
    fault: Arc<Mutex<Option<String>>>,
}

impl Network {
    pub fn new(ruleset: Ruleset, follows_default_route: bool) -> Self {
        Self {
            ruleset,
            follows_default_route,
            loaded: None,
            cluster: Cluster::default(),
            carried: BTreeSet::new(),
            cluster_moved: false,
            warned_default_route: None,
            routing_rules_seen: false,
            sweep_failed: Arc::default(),
            health: Health::default(),
            fault: Arc::default(),
        }
    }

    /// What is wrong with the node's Sandbox network right now, if anything. The text says
    /// whether the Sandboxes' interfaces are down or up.
    pub fn fault(&self) -> Arc<Mutex<Option<String>>> {
        self.fault.clone()
    }

    /// Where the node tells the table the cluster's endpoints.
    pub fn cluster(&self) -> Cluster {
        self.cluster.clone()
    }

    /// The cluster's endpoints the table carried over from the kernel. The node tells them on,
    /// unattributed, until a lookup has answered every endpoint Control names.
    pub fn carried(&self) -> BTreeSet<SocketAddrV4> {
        self.carried.clone()
    }

    /// Takes the endpoints the node last resolved into the ruleset when they differ. The whole
    /// table is then loaded again, in one transaction.
    fn take_cluster(&mut self) {
        if let Some(endpoints) = self.cluster.endpoints()
            && endpoints != self.ruleset.cluster
        {
            info!(?endpoints, "loading the Sandbox network table for the cluster's endpoints");
            self.ruleset.cluster = endpoints;
            self.cluster_moved = true;
        }
    }

    /// Puts `health` where the heartbeat reads it, and in the log when it changed.
    fn report(&self) {
        // The sweeping thread notes a failure first and writes its fault second. Reading its
        // note while holding the cell means a failure is either seen here or written after.
        let mut reported = self.fault.lock().unwrap();
        let sweep_failed = self.sweep_failed.lock().unwrap().clone();
        let now = self.health.fault(sweep_failed.as_deref()).map(|fault| fault.render());
        if *reported != now {
            match &now {
                Some(fault) => warn!("Sandbox network fault: {fault}"),
                None => warn!("Sandbox network is in order again"),
            }
            *reported = now;
        }
    }

    /// Sets the host up for the node's Sandboxes and reports the state the table was found in.
    /// `control` is where this node reaches Control: the first table holds it.
    pub fn install(range: SlotRange, egress_interface: Option<&str>, control: BTreeSet<SocketAddrV4>) -> Result<(Self, TableState)> {
        run("conntrack", &["--version"], None)
            .context("the `conntrack` tool is needed to clear a slot's connections before its next VM")?;
        let claims = Path::new(SLOT_CLAIMS_DIR);
        {
            // No claim is written and no node's network removed while the tables are judged.
            let _scan = hold_dir(claims)?;
            refuse_retained_tables(range, &run("nft", &["list", "tables"], None)?, |other| {
                retained_range(other, table_range(other), claims)
            })?;
        }
        let share = share_for(conntrack_max()?, range.count)?;
        // VMs that outlived the last node process stay kept from the endpoints its table held
        // until each endpoint Control names has resolved (see `carried`). A set the node cannot
        // read is an error: loading the table would open those endpoints to them.
        let carried = cluster_in_kernel(&format!("ortam_{}", range.base))?;
        let ruleset = Ruleset::plan(range, &HostNet::detect(egress_interface)?, share, &carried | &control)?;
        // Only protection: a carried set does not make the node ready. It may be no more than
        // Control's own address, left by a node that stopped before Control's first answer; a
        // Start waits for that answer (seconds) and is asked for again.
        let mut network = Self::new(ruleset, egress_interface.is_none());
        network.carried = carried;
        // Before the first check sets any interface up: VMs that outlived the last node
        // process have been without a sweep since it stopped. From here on the sweeps go on by
        // themselves, whatever else the node does while it starts.
        let began = Instant::now();
        sweep_once(range, &network.sweep_failed, &network.fault);
        let (failed, fault) = (network.sweep_failed.clone(), network.fault.clone());
        std::thread::spawn(move || sweep_forever(began, range, failed, fault));
        // What confines the Sandboxes has to be in place before the node goes on. What only
        // carries their traffic (forwarding, the firewall allowances, routing) is a fault the
        // node reports and repairs while it runs, as at any later check.
        let found = network.keep_table()?;
        network.keep_host_and_report();
        Ok((network, found))
    }

    /// For a node that cannot set its network up and exits: VMs that survived it must not stay
    /// on the network without anyone keeping their table.
    pub fn links_down(range: SlotRange) {
        if let Err(e) = set_links(range.slots(), "down") {
            warn!("{e:#}");
        }
    }

    /// Keeps the table in place, or the VMs off the network: a Sandbox is never left with an
    /// interface and no table. Taking a link down needs no nftables. Executions and SSH go over
    /// vsock and are not affected.
    fn keep_table(&mut self) -> Result<TableState> {
        let fault = self.fault.clone();
        // Replacing the connection limits takes the interfaces down for as long as it takes.
        let replacing = || {
            let now = Fault::LinksDown("the connection limits are being loaded again".into()).render();
            warn!("Sandbox network fault: {now}");
            *fault.lock().unwrap() = Some(now);
        };
        self.take_cluster();
        let table = self
            .follow_host()
            .and_then(|()| self.load_if_changed())
            .and_then(|state| keep_caps(&self.ruleset, replacing).map(|()| state));
        let sweep_failed = || self.sweep_failed.lock().unwrap().clone();
        let mut kept = enforced(table, sweep_failed().as_deref());
        // Every check sets the links to what the table allows, also those an earlier node
        // process took down, and those that would not come up at the last check.
        let mut links = set_links(self.ruleset.slots(), links_for(kept.is_ok()));
        // A sweep may have failed in the meantime and taken the links down just before this
        // set them up. Its failure was noted before it touched them, so it shows here.
        if kept.is_ok()
            && let Some(why) = sweep_failed()
        {
            kept = enforced(kept, Some(&why));
            links = set_links(self.ruleset.slots(), "down");
        }
        self.health.not_enforced = kept.as_ref().err().map(|e| format!("{e:#}"));
        // An interface that stays up against the node's will is logged; the fault already
        // says that the interfaces should be down.
        self.health.links_not_up = match links {
            Err(e) if kept.is_ok() => Some(format!("{e:#}")),
            Err(e) => {
                warn!("{e:#}");
                None
            }
            Ok(()) => None,
        };
        self.report();
        kept
    }

    /// Loads the table unless the kernel holds exactly what the node loaded last and the
    /// cluster's endpoints are those it held. Loading is one nftables transaction: packets see
    /// the old table or the new one, never none. A table loaded for other endpoints was in place.
    fn load_if_changed(&mut self) -> Result<TableState> {
        let table = self.ruleset.table();
        let found = list_table(&table)?;
        let in_place = self.loaded.is_some() && found == self.loaded;
        if in_place && !self.cluster_moved {
            return Ok(TableState::InPlace);
        }
        // What the kernel prints after a load becomes what the node compares against from then
        // on. Two loads have to print the same, so a table that something else emptied right
        // after one load is never taken for the node's own.
        let mut printed = [None, None];
        for printed in &mut printed {
            load(&self.ruleset)?;
            *printed = list_table(&table)?;
        }
        let [Some(first), Some(second)] = printed else {
            bail!("table {table} is gone right after loading it");
        };
        if first != second {
            bail!("table {table} was changed by something else while the node loaded it");
        }
        let state = if in_place { TableState::InPlace } else { table_state(found.as_deref(), &second) };
        self.loaded = Some(second);
        self.cluster_moved = false;
        Ok(state)
    }

    /// Checks the table and creates the interface of a VM that has one. A VM gets its interface
    /// only once the node has seen its table in place.
    pub fn attach(&mut self, slot: &Slot, isolated: bool) -> Result<Attachment> {
        if !isolated {
            let found = self.keep_table()?;
            if found != TableState::InPlace {
                warn!(table_was = ?found, "Sandbox network table was not in place at Start; loaded it again");
            }
            create_tap(slot)?;
            // A sweep may have failed since the check and taken the other interfaces down
            // before this one existed.
            if let Some(why) = self.sweep_failed.lock().unwrap().clone() {
                delete_tap(&slot.tap);
                bail!("{}", sweep_failure(&why));
            }
        }
        Ok(slot.attachment(isolated))
    }

    /// Takes up what changed on the host since the table was planned: its networks, whether it
    /// forwards on its own account, the size of its connection table. A failure leaves the
    /// table as planned: the node can always put back what it loaded last. Only a command that
    /// does not answer is an error: the table is then not known to block the host's networks.
    /// The connection table's size is read once, first and by itself, so no such failure hides a
    /// table that became smaller: the connection limits follow it, and one too small, or of a size
    /// that cannot be read, is an error.
    fn follow_host(&mut self) -> Result<()> {
        self.follow(conntrack_max(), HostNet::with_egress(self.ruleset.egress.clone()))
    }

    fn follow(&mut self, conntrack_max: Result<Option<u64>>, host: Result<HostNet>) -> Result<()> {
        let range = self.ruleset.range;
        let share = share_for(conntrack_max?, range.count)?;
        self.ruleset.connections_per_sandbox = share;
        let planned = host.and_then(|host| Ruleset::plan(range, &host, share, self.ruleset.cluster.clone()));
        match planned {
            Ok(ruleset) if ruleset != self.ruleset => {
                warn!(now = ?ruleset, "the host changed; loading the Sandbox network table for it");
                self.ruleset = ruleset;
                self.loaded = None;
            }
            Ok(_) => {}
            Err(e) => host_not_read(e)?,
        }
        Ok(())
    }

    /// The periodic check: the table, and whatever else the node's Sandboxes need and the
    /// host lost (see `keep_host_and_report`). A failure of those leaves the interfaces
    /// up, because the table is in place; it is reported as a fault that names what failed
    /// (and logged when it changes), and tried again at the next check. Only the table fails
    /// the check.
    pub fn keep(&mut self) -> Result<TableState> {
        let found = self.keep_table()?;
        self.keep_host_and_report();
        Ok(found)
    }

    /// Forwarding first, which the routing check needs; then the routing, which needs only
    /// `ip`, already used by the table's own check; the firewalls last, so a command of theirs
    /// that hangs (`iptables`, `ufw`) cannot keep the routing from being kept.
    fn keep_host_and_report(&mut self) {
        let forwarding = self.keep_forwarding();
        self.health.routing = self.keep_routing().err().map(|e| format!("{e:#}"));
        self.health.host = forwarding.and_then(|()| self.keep_firewalls()).err().map(|e| format!("{e:#}"));
        self.report();
    }

    /// Puts the node's routing rules back when they are gone, then asks the kernel where it
    /// routes the replies to each Sandbox whose interface is up, and the Sandbox's own traffic.
    /// A route elsewhere is a fault, not something the node changes: the rules are the node's,
    /// the host's other routes are not. Whatever the routes, the table drops anything for a
    /// Sandbox address that would leave through another interface than the Sandbox's own.
    fn keep_routing(&mut self) -> Result<()> {
        let wanted = routed_networks(self.ruleset.range);
        let rules = run("ip", &["-j", "-4", "rule", "show"], None)?;
        let present = routing_rules_in(&rules, &wanted)?;
        for net in wanted.iter().filter(|net| !present.contains(net)) {
            if self.routing_rules_seen {
                warn!("the routing rule for the Sandbox addresses {net} was gone; adding it again");
            }
            let args = routing_rule("add", net);
            run("ip", &args.each_ref().map(String::as_str), None).context("add a routing rule for the Sandbox addresses")?;
        }
        // Then the rules of a smaller range this node had earlier in this boot, which the new
        // ones cover.
        for net in routing_rules_within(&rules, self.ruleset.range)?.iter().filter(|net| !wanted.contains(net)) {
            let args = routing_rule("del", net);
            run("ip", &args.each_ref().map(String::as_str), None).context("delete a routing rule of the node's earlier slots")?;
        }
        self.routing_rules_seen = true;
        let up: Vec<Slot> = self.ruleset.slots().filter(link_is_up).collect();
        if up.is_empty() {
            return Ok(());
        }
        let egress = self.ruleset.egress.clone();
        let answers = finish("ip", &["-force", "-j", "-batch", "-"], Some(&route_queries(&egress, &up)))?;
        // A VM that stopped meanwhile took its interface and its route with it.
        let wrong: Vec<(u32, String)> =
            misrouted(&answers.stdout, &egress, &up)?.into_iter().filter(|(idx, _)| link_is_up(&Slot::at(*idx))).collect();
        if !wrong.is_empty() {
            bail!("Sandboxes cannot reach the internet: {}", routing_fault(&wrong));
        }
        Ok(())
    }

    /// Forwarding on the egress interface and on running VMs' interfaces (writing the
    /// host-wide `net.ipv4.ip_forward` resets every interface).
    fn keep_forwarding(&self) -> Result<()> {
        let egress = &self.ruleset.egress;
        enable_egress_forwarding(&forwarding_switch(egress), Path::new(HOST_RECORD_DIR), egress)
            .with_context(|| format!("turn on forwarding for {egress}"))?;
        for slot in self.ruleset.slots() {
            let path = forwarding_switch(&slot.tap);
            if std::fs::read_to_string(&path).is_ok_and(|v| v.trim() != "1") {
                write_sysctl(&path, "1").with_context(|| format!("turn on forwarding for {}", slot.tap))?;
            }
        }
        Ok(())
    }

    /// The firewall allowances, and a warning when the default route moved.
    fn keep_firewalls(&mut self) -> Result<()> {
        let egress = &self.ruleset.egress;
        allow_through_host_firewalls(egress).context("allow Sandbox traffic through the host firewall (iptables, ufw)")?;
        if self.follows_default_route
            && let Ok(Some(now)) = default_route_interface()
        {
            if now != *egress && self.warned_default_route.as_ref() != Some(&now) {
                warn!("the default route now leaves through {now}; Sandbox traffic still leaves through {egress} until the node restarts");
            }
            self.warned_default_route = Some(now);
        }
        Ok(())
    }
}

#[derive(clap::Subcommand, Clone)]
pub enum NetworkCommand {
    /// Removes what a node that no longer runs left on this host: its nftables tables. With
    /// the last node's tables go the UFW and Docker allowances, and forwarding on the egress
    /// interface is set back to what the first node found.
    Remove {
        /// The `--tap-base-idx` the node ran with.
        #[arg(long)]
        tap_base_idx: u32,
    },
}

pub fn command(command: NetworkCommand) -> Result<()> {
    match command {
        NetworkCommand::Remove { tap_base_idx } => remove(tap_base_idx),
    }
}

/// What `network remove` looks at before it changes anything.
#[derive(Debug, Default)]
struct HostFound {
    /// The output of `nft list tables`.
    nft_tables: String,
    /// See `recorded_forwarding`.
    recorded: Vec<(String, String)>,
    /// The egress interface named in the main table of the base to remove.
    egress: Option<String>,
    /// The egress interface of every other node whose main table is on this host; `None` for
    /// a table that does not name one.
    others_egress: Vec<Option<String>>,
    /// `net.ipv4.ip_forward` is on: forwarding is the host's own business.
    host_forwards: bool,
    /// The networks of the base to remove that still have the node's routing rule.
    routing_rules: Vec<Cidr>,
    /// The networks of the base to remove whose addresses still have tracked connections.
    tracked: Vec<Cidr>,
}

#[derive(Debug, PartialEq, Eq)]
enum RemovalStep {
    RestoreForwarding { ifname: String, value: String },
    ForgetRecord(String),
    RemoveAllowances(String),
    ForgetConnections(Cidr),
    DeleteRoutingRule(Cidr),
    DeleteTable { family: &'static str, table: String },
}

/// The bases of other nodes whose main table is on this host.
fn other_nodes(base_idx: u32, nft_tables: &str) -> Vec<u32> {
    nft_tables
        .lines()
        .filter_map(|line| line.strip_prefix("table inet ortam_")?.parse::<u32>().ok())
        .filter(|other| *other != base_idx)
        .collect()
}

/// What removing a node's network takes, in order. The main table goes last: it holds the rule
/// that keeps the host from routing for others while forwarding is on for the egress
/// interface, so forwarding is put back before it. Forwarding and the firewall allowances
/// belong to an egress interface, which the nodes of a host may share: they stay while
/// another node's table names the interface, or names none that can be read. The interfaces
/// looked at are this node's and every recorded one, so what an earlier, unfinished removal
/// left is taken along.
fn removal_steps(base_idx: u32, found: &HostFound) -> Vec<RemovalStep> {
    let recorded = found.recorded.iter().map(|(ifname, _)| ifname);
    let in_use: Option<BTreeSet<&String>> = found.others_egress.iter().map(Option::as_ref).collect();
    let no_node_left: BTreeSet<&String> = match in_use {
        Some(in_use) => found.egress.iter().chain(recorded).filter(|ifname| !in_use.contains(*ifname)).collect(),
        None => BTreeSet::new(),
    };
    let records = || found.recorded.iter().filter(|(ifname, _)| no_node_left.contains(ifname));
    let mut steps = Vec::new();
    for (ifname, value) in records().filter(|_| !found.host_forwards) {
        steps.push(RemovalStep::RestoreForwarding { ifname: ifname.clone(), value: value.clone() });
    }
    steps.extend(no_node_left.iter().map(|ifname| RemovalStep::RemoveAllowances((*ifname).clone())));
    // A record names an egress interface. It stays until that interface's allowances are
    // gone, so a run that failed there finds the name again.
    steps.extend(records().map(|(ifname, _)| RemovalStep::ForgetRecord(ifname.clone())));
    // While the table is there, it drops what the host would send for these addresses through
    // another interface than a Sandbox's. Without it, a connection of a stopped Sandbox the
    // host still tracks could take replies to wherever the routes point.
    steps.extend(found.tracked.iter().map(|net| RemovalStep::ForgetConnections(*net)));
    // Before the tables: the main table is what makes a node with overlapping slots refuse to
    // start, so the rules of these addresses are gone before another node can take them.
    steps.extend(found.routing_rules.iter().map(|net| RemovalStep::DeleteRoutingRule(*net)));
    let table = format!("ortam_{base_idx}");
    for (family, table) in [("inet", format!("{table}_caps")), ("arp", table.clone()), ("inet", table)] {
        if found.nft_tables.lines().any(|line| line == format!("table {family} {table}")) {
            steps.push(RemovalStep::DeleteTable { family, table });
        }
    }
    steps
}

/// The egress interface a node's main table names.
fn egress_of(table_listing: &str) -> Option<String> {
    let rule = table_listing.lines().find_map(|line| line.trim().strip_prefix("iifname @taps oifname \"")?.strip_suffix("\" masquerade"))?;
    Some(rule.to_string())
}

/// A node's tables confine its VMs also while the node is stopped, so they stay for as long
/// as one of its VMs has an interface.
/// `running` is the base of a node that runs on this host with slots that overlap these, if
/// any: its routing rules can be the same as these.
fn refuse_removal(range: SlotRange, running: Option<SlotRange>, held: &BTreeSet<String>) -> Result<()> {
    if let Some(other) = running {
        bail!("an ortam-node runs on this host with --tap-base-idx {}, whose slots overlap these: stop it first", other.base);
    }
    if let Some(tap) = range.indices().map(tap_name).find(|tap| held.contains(tap)) {
        bail!("a VM of the node with --tap-base-idx {} still runs (it holds {tap}): stop the node's VMs first", range.base);
    }
    Ok(())
}

fn remove_allowances(host: Host, egress: &str) -> Result<()> {
    if filter_chains(host)?.contains("DOCKER-USER") {
        for rule in docker_user_rules(egress) {
            if has_rule(host, "DOCKER-USER", &rule)? {
                let mut args = vec!["-w", "-D", "DOCKER-USER"];
                args.extend(rule.iter().map(String::as_str));
                run_on(host, "iptables", &args)?;
                println!("removed from DOCKER-USER: {}", rule.join(" "));
            }
        }
    }
    let allowance = format!("route allow in on {TAP_PREFIX}+ out on {egress}");
    // A host without UFW has no rule of it. One whose UFW cannot say is not taken for that.
    let added = match run_on(host, "ufw", &["show", "added"]) {
        Ok(shown) => shown,
        Err(e) if not_installed(&e) => String::new(),
        Err(e) => return Err(e),
    };
    if added.lines().any(|line| line.trim() == format!("ufw {allowance}")) {
        run_on(host, "ufw", &["route", "delete", "allow", "in", "on", &format!("{TAP_PREFIX}+"), "out", "on", egress])?;
        println!("removed the UFW rule: {allowance}");
    }
    Ok(())
}

/// The slots of the node with `base` whose network `network remove` takes away: the most its
/// table and its last claim on this host name, else those a node there would have now. Without a table or a claim, nothing of the node outlived the host's last boot.
fn removal_range(base: u32, in_table: Result<Option<SlotRange>>, claims: &Path) -> Result<SlotRange> {
    match recorded_count(base, in_table, claims)? {
        Some(count) => SlotRange::new(base, count),
        None => SlotRange::for_cpus(base, online_cpus()?),
    }
}

/// `ortam-node network remove`. Running it again after a failure goes on where it stopped.
fn remove(base_idx: u32) -> Result<()> {
    // No node starts, and none changes the allowances or the record, while this runs.
    let _no_node_starts = hold_dir(Path::new(SLOT_CLAIMS_DIR))?;
    let _no_node_records = hold_dir(Path::new(HOST_RECORD_DIR))?;
    let range = removal_range(base_idx, table_range(base_idx), Path::new(SLOT_CLAIMS_DIR))?;
    refuse_removal(range, running_over(Path::new(SLOT_CLAIMS_DIR), range)?, &interfaces_held_open()?)?;
    let egress_in = |base: u32| Ok::<_, anyhow::Error>(list("inet", &format!("ortam_{base}"))?.as_deref().and_then(egress_of));
    let nft_tables = run("nft", &["list", "tables"], None)?;
    // Another node's table over these slots: its routing rules and connections are not these.
    let claims = Path::new(SLOT_CLAIMS_DIR);
    refuse_retained_tables(range, &nft_tables, |other| retained_range(other, table_range(other), claims))?;
    let others = other_nodes(base_idx, &nft_tables);
    let found = HostFound {
        recorded: recorded_forwarding(Path::new(HOST_RECORD_DIR))?,
        egress: egress_in(base_idx)?,
        others_egress: others.iter().map(|other| egress_in(*other)).collect::<Result<_>>()?,
        host_forwards: std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward").is_ok_and(|v| v.trim() != "0"),
        routing_rules: routing_rules_within(&run("ip", &["-j", "-4", "rule", "show"], None)?, range)?.into_iter().collect(),
        tracked: routed_networks(range)
            .into_iter()
            .map(|net| Ok((net, !run("conntrack", &["-L", "-s", &net.to_string()], None)?.trim().is_empty())))
            .filter_map(|tracked| tracked.map(|(net, any)| any.then_some(net)).transpose())
            .collect::<Result<_>>()?,
        nft_tables,
    };
    if !others.is_empty() {
        println!("tables of other nodes are on this host (--tap-base-idx {others:?}): what they share with this one stays");
    }
    if found.host_forwards && !found.recorded.is_empty() {
        println!("net.ipv4.ip_forward is on: forwarding on the egress interface is left to the host");
    }
    let steps = removal_steps(base_idx, &found);
    if steps.is_empty() {
        println!("nothing of --tap-base-idx {base_idx} is on this host");
    }
    for step in steps {
        match step {
            RemovalStep::RestoreForwarding { ifname, value } => {
                let switch = forwarding_switch(&ifname);
                if switch.exists() {
                    write_sysctl(&switch, &value)?;
                    println!("set net.ipv4.conf.{ifname}.forwarding back to {value}");
                }
            }
            RemovalStep::ForgetRecord(ifname) => {
                let record = forwarding_record(Path::new(HOST_RECORD_DIR), &ifname);
                std::fs::remove_file(&record).with_context(|| format!("remove {}", record.display()))?;
            }
            RemovalStep::RemoveAllowances(egress) => remove_allowances(&mut on_host, &egress)?,
            RemovalStep::ForgetConnections(net) => {
                forget_sent_from(&net)?;
                println!("deleted the tracked connections of {net}");
            }
            RemovalStep::DeleteRoutingRule(net) => {
                let args = routing_rule("del", &net);
                run("ip", &args.each_ref().map(String::as_str), None)?;
                println!("deleted the routing rule for {net}");
            }
            RemovalStep::DeleteTable { family, table } => {
                run("nft", &["delete", "table", family, &table], None)?;
                println!("deleted table {family} {table}");
            }
        }
    }
    // Last: the claim names the slots for a run that failed before this point.
    let claim = Path::new(SLOT_CLAIMS_DIR).join(base_idx.to_string());
    match std::fs::remove_file(&claim) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e).with_context(|| format!("remove {}", claim.display())),
        _ => Ok(()),
    }
}

/// Lines of `nft monitor`: one for every change anything makes to the host's ruleset.
struct RulesetEvents {
    lines: Option<Lines<BufReader<tokio::process::ChildStdout>>>,
    _monitor: Option<tokio::process::Child>,
}

impl RulesetEvents {
    fn start() -> Self {
        let monitor = tokio::process::Command::new("nft")
            .arg("monitor")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn();
        match monitor {
            Ok(mut child) => Self {
                lines: child.stdout.take().map(|out| BufReader::new(out).lines()),
                _monitor: Some(child),
            },
            Err(e) => {
                warn!("cannot run `nft monitor`; the Sandbox network is checked on a timer only: {e}");
                Self { lines: None, _monitor: None }
            }
        }
    }

    fn running(&self) -> bool {
        self.lines.is_some()
    }

    /// Returns when the host's ruleset changed, or when the monitor ended. One transaction is
    /// many lines; they are taken together.
    async fn changed(&mut self) {
        let Some(lines) = self.lines.as_mut() else {
            return std::future::pending().await;
        };
        if !matches!(lines.next_line().await, Ok(Some(_))) {
            warn!("`nft monitor` ended; the Sandbox network is checked on a timer until it runs again");
            self.lines = None;
            return;
        }
        while let Ok(Ok(Some(_))) = tokio::time::timeout(Duration::from_millis(20), lines.next_line()).await {}
    }
}

/// Keeps the node's network in place for as long as the node runs: the table at once when
/// anything changes the host's ruleset (`nft flush ruleset` removes it with everything else),
/// and everything on a timer.
pub async fn watch(network: Arc<Mutex<Network>>, cluster: Cluster) {
    let mut events = RulesetEvents::start();
    let mut full_check_due = tokio::time::Instant::now() + CHECK_INTERVAL;
    loop {
        // Ruleset events and other endpoints of the cluster do not push the full check back,
        // however often they come.
        let woken = async {
            tokio::select! {
                () = events.changed() => {}
                () = cluster.changed.notified() => {}
            }
        };
        let _ = tokio::time::timeout_at(full_check_due, woken).await;
        let on_timer = tokio::time::Instant::now() >= full_check_due;
        if on_timer && !events.running() {
            events = RulesetEvents::start();
        }
        let network = network.clone();
        let check = move || {
            let mut network = network.lock().unwrap();
            if on_timer { network.keep() } else { network.keep_table() }
        };
        let checked = tokio::task::spawn_blocking(check).await;
        // Counted from the end of the check: one that waited for a command's deadline is not
        // followed by the next one a second later.
        if on_timer {
            full_check_due = tokio::time::Instant::now() + CHECK_INTERVAL;
        }
        match checked {
            Ok(Ok(TableState::InPlace)) => {}
            Ok(Ok(found)) => warn!(table_was = ?found, "Sandbox network table was not in place; loaded it again"),
            Ok(Err(e)) => {
                warn!("Sandbox network check failed: {e:#}");
                full_check_due = tokio::time::Instant::now();
            }
            Err(e) => warn!("Sandbox network check did not run: {e}"),
        }
        tokio::time::sleep(CHECK_PAUSE).await;
    }
}

/// Deletes the tracked connections that Sandbox addresses in `net` opened: all a Sandbox ever
/// opens, and all a connection cap counts.
fn forget_sent_from(net: &Cidr) -> Result<()> {
    // Exits non-zero also when there was nothing left to delete.
    finish("conntrack", &["-D", "-s", &net.to_string()], None)?;
    if !run("conntrack", &["-L", "-s", &net.to_string()], None)?.trim().is_empty() {
        bail!("connections of {net} are still tracked after conntrack -D -s {net}");
    }
    Ok(())
}

/// Connection tracking outlives a VM: without this, whoever the slot's last VM talked to could
/// keep sending to the address, and the next VM in the slot would receive it.
fn forget_connections(guest_ip: Ipv4Addr) -> Result<()> {
    let ip = guest_ip.to_string();
    for direction in ["-s", "-d"] {
        // `conntrack -D` also exits non-zero when there was nothing to delete; what counts is
        // that nothing is left.
        finish("conntrack", &["-D", direction, &ip], None)?;
        let left = run("conntrack", &["-L", direction, &ip], None)?;
        if !left.trim().is_empty() {
            bail!("connection tracking entries of {ip} are still there after conntrack -D {direction} {ip}");
        }
    }
    Ok(())
}

fn create_tap(slot: &Slot) -> Result<()> {
    let tap = slot.tap.as_str();
    let _ = run("ip", &["link", "del", tap], None);
    forget_connections(slot.guest_ip)?;
    run("ip", &["tuntap", "add", "dev", tap, "mode", "tap"], None)?;
    let ipv6_off = format!("/proc/sys/net/ipv6/conf/{tap}/disable_ipv6");
    if Path::new(&ipv6_off).exists() {
        write_sysctl(&ipv6_off, "1")?;
    }
    // The host answers ARP on this interface for the interface's own address only, so a VM
    // cannot ask which other addresses the host has.
    write_sysctl(&format!("/proc/sys/net/ipv4/conf/{tap}/arp_ignore"), "1")?;
    enable_forwarding(tap)?;
    run("ip", &["addr", "add", &format!("{}/30", slot.host_ip), "dev", tap], None)?;
    run("ip", &["link", "set", tap, "up"], None)?;
    Ok(())
}

pub fn delete_tap(tap_name: &str) {
    let _ = run("ip", &["link", "del", tap_name], None);
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The slot count the golden files and most tests are written for.
    const SLOTS: u32 = 60;

    fn range(base: u32) -> SlotRange {
        SlotRange::new(base, SLOTS).unwrap()
    }

    fn claim(dir: &Path, range: SlotRange) -> Result<SlotClaim> {
        claim_slots(dir, range.base, || Ok(Slots { range, recorded: true })).map(|(claim, _)| claim)
    }

    fn host(on_link: &[(&str, &str)]) -> HostNet {
        HostNet {
            egress: "eth0".into(),
            on_link: on_link.iter().map(|(ifname, net)| (ifname.to_string(), net.parse().unwrap())).collect(),
            forwards: false,
        }
    }

    /// Tests that give a process a short time to do something, and the tests of this crate that
    /// keep a host busy starting processes, run one at a time.
    static SHORT_DEADLINES: Mutex<()> = Mutex::new(());

    pub(crate) fn one_at_a_time() -> std::sync::MutexGuard<'static, ()> {
        SHORT_DEADLINES.lock().unwrap_or_else(|failed_test| failed_test.into_inner())
    }

    fn sh(deadline_ms: u64, script: &str, stdin: Option<&str>) -> Result<Finished> {
        finish_within(Duration::from_millis(deadline_ms), "sh", &["-c", script], stdin)
    }

    fn process_is_gone(pid: &str) -> bool {
        let pid: libc::pid_t = pid.trim().parse().unwrap();
        // SAFETY: signal 0 only asks whether the process exists.
        unsafe { libc::kill(pid, 0) == -1 }
    }

    #[test]
    fn a_command_that_prints_more_than_a_pipe_holds_returns_all_of_it() {
        let _alone = one_at_a_time();
        let both = "head -c 200000 /dev/zero | tr '\\0' x; head -c 100000 /dev/zero | tr '\\0' e >&2";
        let done = sh(5000, both, None).unwrap();
        assert!(done.status.success());
        assert_eq!((done.stdout.len(), done.stderr.len()), (200_000, 100_000));
        assert!(done.stdout.bytes().all(|b| b == b'x') && done.stderr.bytes().all(|b| b == b'e'));
    }

    #[test]
    fn a_command_that_hangs_fails_at_the_deadline_and_leaves_no_process() {
        let _alone = one_at_a_time();
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid");
        let started = Instant::now();
        let err = sh(200, &format!("echo $$ > {}; exec sleep 30", pid_file.display()), None).err().unwrap();
        assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());
        assert!(err.to_string().contains("did not finish within 200 ms"), "{err:#}");
        // Killed and reaped: a process that was only killed would still be there as a zombie.
        assert!(process_is_gone(&std::fs::read_to_string(&pid_file).unwrap()));

        // The command ends at once and leaves something behind that holds its output open.
        let started = Instant::now();
        let left_behind = format!("sleep 30 & echo $! > {}", pid_file.display());
        assert!(sh(200, &left_behind, None).is_err());
        assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());
        let pid = std::fs::read_to_string(&pid_file).unwrap();
        wait_until_gone(&pid);

        // The command ends well and leaves something behind that holds nothing open: the
        // answer is the command's, and what it started still goes.
        let quiet = format!("sleep 30 > /dev/null 2>&1 & echo $! > {}; echo done", pid_file.display());
        let done = sh(5000, &quiet, None).unwrap();
        assert!(done.status.success() && done.stdout == "done\n");
        wait_until_gone(&std::fs::read_to_string(&pid_file).unwrap());
    }

    /// Whoever inherits a killed process reaps it; that is not this process.
    fn wait_until_gone(pid: &str) {
        let gone_by = Instant::now() + Duration::from_secs(5);
        while !process_is_gone(pid) {
            assert!(Instant::now() < gone_by, "what the command started is still running");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn a_command_gets_all_of_a_large_input_while_its_output_is_read() {
        let _alone = one_at_a_time();
        let input = "y".repeat(300_000);
        assert_eq!(sh(5000, "cat", Some(&input)).unwrap().stdout, input);
        assert_eq!(sh(5000, "wc -c", Some(&input)).unwrap().stdout.trim(), "300000");
        // A command that never reads its input holds the caller no longer than one that hangs.
        let started = Instant::now();
        assert!(sh(200, "exec sleep 30", Some(&input)).is_err());
        assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());
    }

    #[test]
    fn a_failed_command_says_why_and_a_missing_one_is_told_apart() {
        let _alone = one_at_a_time();
        let err = run("sh", &["-c", "echo no such table >&2; exit 3"], None).unwrap_err().to_string();
        assert!(err.contains("no such table") && err.contains("sh"), "{err}");
        assert!(!finish("sh", &["-c", "exit 3"], None).unwrap().status.success());
        assert_eq!(run("sh", &["-c", "echo fine"], None).unwrap(), "fine\n");
        // A path, not a name: looked up in a PATH that holds a directory this user may not
        // search, a name that is nowhere fails with EACCES, not ENOENT.
        let missing = finish("/nonexistent/ortam-no-such-command", &[], None).err().unwrap();
        let late = sh(50, "exec sleep 30", None).err().unwrap().context("read the host's networks");
        assert!(not_installed(&missing) && !timed_out(&missing));
        assert!(timed_out(&late) && !not_installed(&late));
        assert!(!timed_out(&run("sh", &["-c", "exit 3"], None).unwrap_err()));
        // A host that does not answer fails the check; a host without the command, or with a
        // network the plan refuses, keeps the table it has.
        let err = host_not_read(late).unwrap_err();
        assert!(format!("{err:#}").contains("read the host's networks") && format!("{err:#}").contains("did not finish"), "{err:#}");
        host_not_read(missing).unwrap();
        host_not_read(plan(170, &[("eth1", "10.200.3.0/24")]).unwrap_err()).unwrap();
    }

    /// The connection table's size counts whatever else on the host cannot be read or is
    /// refused: the limits follow a smaller table, and one too small fails the check.
    #[test]
    fn no_other_host_failure_hides_a_smaller_connection_table() {
        let failures: [fn() -> Result<HostNet>; 2] =
            [|| Ok(host(&[("wg0", "10.200.0.0/16")])), || Err(anyhow::anyhow!("ip route show: no such table"))];
        for failure in failures {
            let mut network = Network::new(plan(170, &LAB_HOST).unwrap(), false);
            network.follow(Ok(Some(262144)), failure()).unwrap();
            assert_eq!(network.ruleset.connections_per_sandbox, 2184);
            network.follow(Ok(Some(65536)), failure()).unwrap();
            assert_eq!(network.ruleset.connections_per_sandbox, 546);
            assert_eq!(network.ruleset.host_networks, plan(170, &LAB_HOST).unwrap().host_networks);
            let err = network.follow(Ok(Some(4096)), failure()).unwrap_err().to_string();
            assert!(err.contains("set it to at least 7680"), "{err}");
        }
        // A size that cannot be read fails the check, whatever the rest of the host answers.
        let mut network = Network::new(plan(170, &LAB_HOST).unwrap(), false);
        assert!(network.follow(Err(anyhow::anyhow!("read nf_conntrack_max")), Ok(host(&LAB_HOST))).is_err());
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("number");
        let number = || proc_number(file.to_str().unwrap());
        assert_eq!(number().unwrap(), None);
        std::fs::write(&file, "262144\n").unwrap();
        assert_eq!(number().unwrap(), Some(262144));
        std::fs::write(&file, "\n").unwrap();
        assert!(number().is_err());
        assert!(proc_number(dir.path().to_str().unwrap()).is_err());
    }

    #[test]
    fn a_sandbox_gets_its_share_of_half_the_hosts_connection_table() {
        assert_eq!(connections_per_sandbox(Some(262144), SLOTS), 2184);
        assert_eq!(connections_per_sandbox(Some(65536), SLOTS), 546);
        assert_eq!(connections_per_sandbox(Some(4_000_000), SLOTS), 4096);
        assert_eq!(connections_per_sandbox(Some(60), SLOTS), 64);
        assert_eq!(connections_per_sandbox(None, SLOTS), 4096);
        // A table too small to give every slot the smallest share within half of it is refused.
        assert_eq!(share_for(Some(262144), 2048).unwrap(), 64);
        let err = share_for(Some(8192), 144).unwrap_err().to_string();
        assert!(err.contains("set it to at least 18432"), "{err}");
        // The share follows the node's slots: 16, 48 and 96 threads at the default table.
        assert_eq!(connections_per_sandbox(Some(262144), 24), 4096);
        assert_eq!(connections_per_sandbox(Some(262144), 72), 1820);
        assert_eq!(connections_per_sandbox(Some(262144), 144), 910);
        let host = host(&LAB_HOST);
        let caps_144 = Ruleset::plan(SlotRange::new(170, 144).unwrap(), &host, 910, BTreeSet::new()).unwrap().render_caps();
        assert!(caps_144.contains("iifname \"otap313\" ct count over 455 counter drop"), "{caps_144}");
        assert!(!caps_144.contains("otap314"));
        let rendered = plan(170, &LAB_HOST).unwrap().render_caps();
        let caps: Vec<&str> = rendered.lines().filter(|line| line.contains("counter drop")).collect();
        assert_eq!(caps.len(), 2 * SLOTS as usize);
        // The rate before the count, and both only for new connections.
        assert_eq!(caps[0], "\t\tiifname \"otap170\" limit rate over 40/second burst 273 packets counter drop");
        assert_eq!(caps[1], "\t\tiifname \"otap170\" ct count over 1092 counter drop");
        assert_eq!(caps[118], "\t\tiifname \"otap229\" limit rate over 40/second burst 273 packets counter drop");
        assert_eq!(caps[119], "\t\tiifname \"otap229\" ct count over 1092 counter drop");
        assert!(rendered.contains("\t\tiifname != \"otap*\" accept\n\t\tct state != new accept\n\t\tiifname \"otap17*\" jump otap17\n"));
    }

    /// Every slot's packets reach its own two rules whatever its number's length, and no packet
    /// passes more than a rule per prefix and the rules of eleven slots.
    #[test]
    fn a_new_connection_passes_only_the_caps_of_its_interfaces_prefix() {
        for (base, count) in [(0, 60), (1, 192), (170, 24), (170, 192), (995, 192), (170, 1600)] {
            let range = SlotRange::new(base, count).unwrap();
            let text = Ruleset::plan(range, &host(&[]), 2184, BTreeSet::new()).unwrap().render_caps();
            let (chains, dispatch) = text.split_once("\tchain connection_caps {").unwrap();
            let chain = |name: &str| {
                let (_, rest) = chains.split_once(&format!("\tchain {name} {{\n")).unwrap();
                rest.split_once("\t}\n").unwrap().0.lines().collect::<Vec<_>>()
            };
            let jumps: Vec<(&str, &str)> = dispatch
                .lines()
                .filter_map(|l| l.trim().strip_prefix("iifname \"")?.split_once("*\" jump "))
                .collect();
            assert!(jumps.len() <= count as usize / 10 + 11, "{base} {count}: {}", jumps.len());
            for slot in range.slots() {
                let own: Vec<&str> = jumps
                    .iter()
                    .filter(|(prefix, _)| slot.tap.starts_with(prefix))
                    .flat_map(|(_, name)| chain(name))
                    .filter(|l| l.contains(&format!("iifname \"{}\" ", slot.tap)))
                    .collect();
                assert_eq!(own.len(), 2, "{}: {own:?}", slot.tap);
                assert!(own[0].contains("limit rate over") && own[1].contains("ct count over"), "{own:?}");
            }
            for (_, name) in &jumps {
                assert!(chain(name).len() <= 22, "{name}");
            }
        }
    }

    #[test]
    fn open_closed_and_new_connections_of_a_sandbox_stay_within_its_share() {
        let limits = |open, burst, per_second| ConnectionLimits { open, burst, per_second };
        assert_eq!(ConnectionLimits::of_share(2184), limits(1092, 273, 40));
        assert_eq!(ConnectionLimits::of_share(4096), limits(2048, 512, 76));
        assert_eq!(ConnectionLimits::of_share(CONNECTIONS_FLOOR), limits(32, 8, 1));
        for share in CONNECTIONS_FLOOR..=CONNECTIONS_CEILING {
            let ConnectionLimits { open, burst, per_second } = ConnectionLimits::of_share(share);
            // Open ones, plus the closed ones not yet swept: a burst and what the rate let
            // through between the start of one sweep and the end of the next.
            let most = open + burst + per_second * SWEPT_WITHIN_SECS;
            assert!(most <= share && per_second >= 1, "share {share}: {most}");
            // `nft` before 1.0.9 does not print a burst of 5.
            assert!(burst > 5, "share {share}: burst {burst}");
            // The split wastes less than one second's worth of the rate.
            assert!(share - most < SWEPT_WITHIN_SECS, "share {share}: {most}");
        }
        // What the bound assumes about the sweep is what the sweeping thread gives it.
        assert_eq!(SWEPT_WITHIN_SECS, (CHECK_INTERVAL + SWEEP_BUDGET).as_secs());
        assert!(SWEEP_BUDGET <= CHECK_INTERVAL);
    }

    #[test]
    fn the_sweep_deletes_exactly_the_connections_the_count_leaves_out() {
        assert_eq!(swept_states().collect::<Vec<_>>(), ["TIME_WAIT", "CLOSE"]);
        // Every state of the kernel's TCP tracking is either counted or swept, and the
        // half-closed ones are counted.
        let counted: Vec<&str> = TCP_STATES.iter().filter(|(_, counted)| *counted).map(|(state, _)| *state).collect();
        assert_eq!(counted, ["SYN_SENT", "SYN_RECV", "ESTABLISHED", "FIN_WAIT", "CLOSE_WAIT", "LAST_ACK", "SYN_SENT2"]);
        assert_eq!(sweep_command("TIME_WAIT").join(" "), "-D -s 10.200.0.0/16 -p tcp --state TIME_WAIT");
        // The pool the sweep covers is the one every slot's address comes from.
        assert!(GUEST_POOL.contains(&Cidr::new(Slot::at(0).guest_ip, 32)) && GUEST_POOL.contains(&Cidr::new(Slot::at(16383).guest_ip, 32)));
        // The node's table needs no timeouts of its own for the bound.
        let ruleset = plan(170, &LAB_HOST).unwrap();
        assert!(!ruleset.render().contains("ct timeout") && !ruleset.render_caps().contains("ct timeout"));
    }

    #[test]
    fn both_closed_states_are_swept_and_one_that_fails_stops_the_sweep() {
        let deleted = "conntrack v1.4.8 (conntrack-tools): 0 flow entries have been deleted.\n";
        let mut ran = Vec::new();
        sweep_closed(|args| {
            ran.push(args.join(" "));
            Ok(deleted.to_string())
        })
        .unwrap();
        assert_eq!(ran, ["-D -s 10.200.0.0/16 -p tcp --state TIME_WAIT", "-D -s 10.200.0.0/16 -p tcp --state CLOSE"]);
        // conntrack did not answer, or did not get as far as deleting.
        let mut calls = 0;
        let err = sweep_closed(|_| {
            calls += 1;
            bail!("conntrack did not finish within 10000 ms")
        })
        .unwrap_err();
        assert_eq!(calls, 1);
        assert_eq!(format!("{err:#}"), "delete the Sandboxes' connections in state TIME_WAIT: conntrack did not finish within 10000 ms");
        let mut calls = 0;
        let err = sweep_closed(|_| {
            calls += 1;
            Ok(if calls == 2 { "conntrack v1.4.8 (conntrack-tools): Operation failed: Operation not permitted\n".into() } else { deleted.to_string() })
        })
        .unwrap_err();
        assert!(err.to_string().contains("did not delete the Sandboxes' connections in state CLOSE: conntrack v1.4.8") && err.to_string().contains("not permitted"), "{err}");
        assert!(swept("conntrack v1.4.8 (conntrack-tools): 32160 flow entries have been deleted.\n") && !swept(""));
    }

    #[test]
    fn a_sweep_that_failed_or_ran_out_of_time_takes_the_links_down() {
        assert_eq!(enforced(Ok(TableState::InPlace), None).unwrap(), TableState::InPlace);
        let err = enforced(Ok(TableState::InPlace), Some("conntrack did not finish")).unwrap_err().to_string();
        assert_eq!(err, "closed connections could not be deleted from the connection tracking table: conntrack did not finish");
        // A table that is not in place is the reason given, whatever the sweep did.
        assert_eq!(enforced(Err(anyhow::anyhow!("nft failed")), Some("sweep")).unwrap_err().to_string(), "nft failed");
        assert_eq!(links_for(enforced(Ok(TableState::Missing), Some("x")).is_ok()), "down");

        // A sweep has ten seconds for all of its commands.
        let secs = Duration::from_secs;
        assert_eq!(time_left(SWEEP_BUDGET, secs(0)).unwrap(), secs(10));
        assert_eq!(time_left(SWEEP_BUDGET, secs(7)).unwrap(), secs(3));
        for spent in [secs(10), secs(11)] {
            assert_eq!(time_left(SWEEP_BUDGET, spent).unwrap_err().to_string(), "the sweep did not finish within 10 s");
        }

        // A failed sweep is noted for the checks and shows in the heartbeat at once; one that
        // worked is noted too, and leaves the heartbeat's text to the next check.
        let (failed, fault) = (Mutex::new(None), Mutex::new(None));
        assert!(record_sweep(Err(anyhow::anyhow!("the sweep did not finish within 10 s")), &failed, &fault));
        assert_eq!(failed.lock().unwrap().as_deref(), Some("the sweep did not finish within 10 s"));
        let text = "Sandbox interfaces are down: closed connections could not be deleted from the connection tracking table: the sweep did not finish within 10 s";
        assert_eq!(fault.lock().unwrap().as_deref(), Some(text));
        assert!(!record_sweep(Ok(()), &failed, &fault));
        assert_eq!(*failed.lock().unwrap(), None);
        assert_eq!(fault.lock().unwrap().as_deref(), Some(text));

    }

    #[test]
    fn the_fault_says_whether_the_interfaces_are_down_and_names_what_failed() {
        let some = |why: &str| Some(why.to_string());
        assert_eq!(Health::default().fault(None), None);
        // Not enforced: interfaces down, whatever else is wrong.
        let down = Health { not_enforced: some("nft did not load the table ortam_170"), host: some("iptables"), ..Health::default() };
        assert_eq!(down.fault(Some("sweep")), Some(Fault::LinksDown("nft did not load the table ortam_170".into())));
        assert_eq!(down.fault(None).unwrap().render(), "Sandbox interfaces are down: nft did not load the table ortam_170");
        // An interface that would not come up: a Sandbox without network is never silent.
        let link = Health { links_not_up: some("cannot set Sandbox interfaces up: otap171: ip failed"), ..Health::default() };
        assert_eq!(link.fault(None).unwrap().render(), "Sandbox interfaces are up, but: cannot set Sandbox interfaces up: otap171: ip failed");
        // The host firewall did not answer: the table is in place, the interfaces stay up.
        let firewall = "allow Sandbox traffic through the host firewall (iptables, ufw): iptables [\"-w\", \"-S\", \"DOCKER-USER\"] did not finish within 10000 ms";
        let host = Health { host: some(firewall), ..Health::default() };
        assert_eq!(host.fault(None), Some(Fault::Degraded(firewall.into())));
        let both = Health { links_not_up: some("a"), host: some("c"), ..Health::default() };
        assert_eq!(both.fault(None).unwrap().render(), "Sandbox interfaces are up, but: a; c");
        // A sweep that failed after the last check: interfaces down, whatever the check found.
        let swept = "Sandbox interfaces are down: closed connections could not be deleted from the connection tracking table: conntrack did not finish";
        assert_eq!(both.fault(Some("conntrack did not finish")).unwrap().render(), swept);
        assert_eq!(Health::default().fault(Some("conntrack did not finish")).unwrap().render(), swept);
        // The heartbeat's text follows the health, and is empty again once all is well.
        let mut network = Network::new(plan(170, &LAB_HOST).unwrap(), false);
        let reported = network.fault();
        network.health = host;
        network.report();
        assert_eq!(reported.lock().unwrap().as_deref(), Some(format!("Sandbox interfaces are up, but: {firewall}").as_str()));
        // The sweeping thread's failure shows at the next report although the check that
        // reports was healthy, and goes when a sweep has worked.
        network.health = Health::default();
        *network.sweep_failed.lock().unwrap() = Some("conntrack did not finish".into());
        network.report();
        assert_eq!(reported.lock().unwrap().as_deref(), Some(swept));
        *network.sweep_failed.lock().unwrap() = None;
        network.report();
        assert_eq!(*reported.lock().unwrap(), None);
    }

    #[test]
    fn a_caps_table_that_reads_back_differently_says_where() {
        let wrote = "table inet t {\n\tchain c {\n\t\tlimit rate over 81/second burst 273 packets counter drop\n\t}\n}\n";
        assert_eq!(first_difference(wrote, wrote), None);
        let printed = wrote.replace(" burst 273 packets", "");
        assert_eq!(
            first_difference(wrote, &printed).unwrap(),
            "line 3 is \"\\t\\tlimit rate over 81/second counter drop\", the node wrote \"\\t\\tlimit rate over 81/second burst 273 packets counter drop\""
        );
        assert_eq!(first_difference(wrote, "").unwrap(), "line 1 is \"missing\", the node wrote \"table inet t {\"");
        assert!(first_difference("a\n", "a\nb\n").unwrap().starts_with("line 2 is \"b\", the node wrote \"nothing\""));
    }

    #[test]
    fn sandbox_links_are_down_exactly_while_the_table_is_not_in_place() {
        assert_eq!((links_for(false), links_for(true)), ("down", "up"));
        assert_eq!(flags_say_up("0x1003\n"), Some(true));
        assert_eq!(flags_say_up("0x1002\n"), Some(false));
        assert_eq!(flags_say_up(""), None);
    }

    #[test]
    fn replacing_the_caps_table_first_takes_the_links_down_and_ends_the_sandboxes_connections() {
        use CapsStep::*;
        let networks = routed_networks(range(170));
        assert_eq!(caps_steps(true, &networks), []);
        let mut replaced = vec![LinksDown];
        replaced.extend(networks.iter().map(|net| ForgetConnections(*net)));
        replaced.extend([Load, ReadBack]);
        assert_eq!(caps_steps(false, &networks), replaced);
        assert_eq!(networks.len(), 6, "{networks:?}");
    }

    #[test]
    fn the_connection_caps_are_a_table_of_their_own_that_matches_its_golden_file() {
        let ruleset = plan(170, &LAB_HOST).unwrap();
        assert_eq!(ruleset.render_caps(), include_str!("../tests/golden/ortam_170_caps.nft"));
        assert!(!ruleset.render().contains("ct count"), "a reload of the main table must not reset the counts");
    }

    #[test]
    fn only_a_host_that_does_not_forward_itself_gets_the_not_a_router_rule() {
        let rule = "\t\tmeta nfproto ipv4 iifname \"eth0\" oifname != \"otap*\" counter drop comment \"this host forwards for Sandboxes only\"\n";
        let mut host = host(&LAB_HOST);
        assert!(Ruleset::plan(range(170), &host, 2184, BTreeSet::new()).unwrap().render().contains(rule));
        host.forwards = true;
        assert!(!Ruleset::plan(range(170), &host, 2184, BTreeSet::new()).unwrap().render().contains("forwards for Sandboxes only"));
    }

    fn plan(base_idx: u32, on_link: &[(&str, &str)]) -> Result<Ruleset> {
        Ruleset::plan(SlotRange::new(base_idx, SLOTS)?, &host(on_link), 2184, BTreeSet::new())
    }

    const LAB_HOST: [(&str, &str); 4] = [
        ("eth0", "192.0.2.0/24"),
        ("eth0", "192.0.2.1"),
        ("docker0", "172.17.0.0/16"),
        ("otap170", "10.200.2.168/30"),
    ];

    #[test]
    fn a_slot_fixes_interface_addresses_mac_and_cid() {
        assert_eq!(
            Slot::at(170),
            Slot {
                idx: 170,
                tap: "otap170".into(),
                host_ip: "10.200.2.169".parse().unwrap(),
                guest_ip: "10.200.2.170".parse().unwrap(),
                mac: "02:4f:52:00:00:aa".into(),
                cid: 370,
            }
        );
        assert_eq!(Slot::at(0).host_ip, Ipv4Addr::new(10, 200, 0, 1));
        assert_eq!(Slot::at(16383).guest_ip, Ipv4Addr::new(10, 200, 255, 254));
    }

    #[test]
    fn an_isolated_sandbox_gets_no_network_device() {
        let slot = Slot::at(170);
        assert_eq!(slot.attachment(true), Attachment { kernel_args: vec![], device: None });
        assert_eq!(
            slot.attachment(false),
            Attachment {
                kernel_args: vec!["ortam_ip=10.200.2.170/30".into(), "ortam_gw=10.200.2.169".into()],
                device: Some(NetDevice { tap: "otap170".into(), mac: "02:4f:52:00:00:aa".into() }),
            }
        );
    }

    #[test]
    fn the_allocator_hands_out_the_lowest_free_slot_of_the_node() {
        let mut slots = SlotAllocator::new(range(170));
        slots.mark_occupied(170).unwrap();
        assert_eq!(slots.allocate().unwrap(), Slot::at(171));
        slots.release(170);
        assert_eq!(slots.allocate().unwrap().idx, 170);
        for _ in 2..SLOTS {
            slots.allocate().unwrap();
        }
        assert!(slots.allocate().is_err());
    }

    #[test]
    fn a_held_slot_goes_back_when_dropped_and_stays_taken_when_kept() {
        let slots = Arc::new(Mutex::new(SlotAllocator::new(range(170))));
        let dropped = SlotAllocator::hold(&slots).unwrap();
        drop(dropped);
        let kept = SlotAllocator::hold(&slots).unwrap().keep();
        assert_eq!(kept.idx, 170);
        let held: Vec<HeldSlot> = (1..SLOTS).map(|_| SlotAllocator::hold(&slots).unwrap()).collect();
        assert!(SlotAllocator::hold(&slots).is_err());
        drop(held);
        assert_eq!(slots.lock().unwrap().free().count(), SLOTS as usize - 1);
    }

    #[test]
    fn a_surviving_vm_outside_the_nodes_slots_is_refused() {
        let mut slots = SlotAllocator::new(range(230));
        slots.mark_occupied(230).unwrap();
        slots.mark_occupied(289).unwrap();
        for idx in [170, 229, 290] {
            let err = slots.mark_occupied(idx).unwrap_err().to_string();
            assert!(err.contains(&format!("slot {idx}, outside this node's slots 230 to 289")), "{err}");
        }
    }

    fn held(taps: &[&str]) -> BTreeSet<String> {
        taps.iter().map(|tap| tap.to_string()).collect()
    }

    #[test]
    fn interfaces_held_open_are_read_from_each_process_descriptors() {
        let proc = tempfile::tempdir().unwrap();
        let descriptor = |pid: &str, fd: &str, info: &str| {
            std::fs::create_dir_all(proc.path().join(pid).join("fdinfo")).unwrap();
            std::fs::write(proc.path().join(pid).join("fdinfo").join(fd), info).unwrap();
        };
        // A VM holds its interface through several descriptors; the path they were opened
        // by is not looked at.
        descriptor("4711", "28", "pos:\t0\nflags:\t02004002\nmnt_id:\t27\nino:\t96\niff:\totap170\n");
        descriptor("4711", "73", "pos:\t0\nflags:\t02004002\nmnt_id:\t27\nino:\t96\niff:\totap170\n");
        descriptor("4711", "3", "pos:\t0\nflags:\t02\nmnt_id:\t27\nino:\t5\n");
        descriptor("4712", "9", "pos:\t0\nflags:\t02004002\nmnt_id:\t310\nino:\t96\niff:\totap230\n");
        // A process without descriptors to read (it ended), and what is no process.
        std::fs::create_dir(proc.path().join("4713")).unwrap();
        descriptor("self", "4", "iff:\totap999\n");
        std::fs::write(proc.path().join("uptime"), "1 1\n").unwrap();
        assert_eq!(held_open(proc.path()).unwrap(), held(&["otap170", "otap230"]));
        assert!(held_open(&proc.path().join("missing")).is_err());
    }

    #[test]
    fn a_free_slot_whose_interface_a_vm_holds_open_is_refused() {
        let mut slots = SlotAllocator::new(range(170));
        slots.mark_occupied(170).unwrap();
        // Held open: the interface of the node's own running VM, and of another node's VM.
        // An interface a crash left behind, held by nobody, is not among them.
        slots.refuse_slots_in_use_by_others(&held(&["otap170", "otap230"])).unwrap();
        // Held by a VM this node does not know. Its link may be down: that changes nothing.
        let err = slots.refuse_slots_in_use_by_others(&held(&["otap170", "otap230", "otap172"])).unwrap_err().to_string();
        assert!(err.contains("interface otap172 is held open by a VM this node does not know"), "{err}");
    }

    fn endpoints(pairs: &[&str]) -> BTreeSet<SocketAddrV4> {
        pairs.iter().map(|pair| pair.parse().unwrap()).collect()
    }

    fn with_cluster(pairs: &[&str]) -> Ruleset {
        Ruleset::plan(range(170), &host(&LAB_HOST), 2184, endpoints(pairs)).unwrap()
    }

    /// The text of one chain of the rendered table.
    fn chain<'a>(rendered: &'a str, name: &str) -> &'a str {
        let start = rendered.find(&format!("\tchain {name} {{\n")).unwrap();
        &rendered[start..start + rendered[start..].find("\n\t}\n").unwrap()]
    }

    #[test]
    fn a_sandbox_is_kept_from_the_clusters_endpoints_in_the_forward_hook() {
        let rendered = with_cluster(&["203.0.113.10:8081", "198.51.100.7:7443"]).render();
        let set = "\tset cluster {\n\t\ttype ipv4_addr . inet_service\n\t\telements = {\n\t\t\t198.51.100.7 . 7443,\n\t\t\t203.0.113.10 . 8081,\n\t\t}\n\t}\n";
        assert!(rendered.contains(set), "rendered:\n{rendered}");
        let rule = "iifname @taps ip daddr . tcp dport @cluster counter drop comment \"the cluster's own endpoints\"";
        assert!(chain(&rendered, "guest_forward").contains(rule), "rendered:\n{rendered}");
        // Not before reassembly, where a fragment need not hold the port.
        assert!(!chain(&rendered, "from_guest").contains("@cluster"));
    }

    #[test]
    fn a_sandboxs_fragments_are_dropped_before_the_host_reassembles_them() {
        let rendered = with_cluster(&[]).render();
        let from_guest = chain(&rendered, "from_guest");
        // The kernel reassembles at priority -400, in one pool for the whole host.
        assert!(from_guest.contains("type filter hook prerouting priority -450;"), "{from_guest}");
        let spoofed = from_guest.find("!= @slots counter drop").unwrap();
        let fragment = from_guest.find("ip frag-off & 0x3fff != 0 counter drop").expect(from_guest);
        // A fragment with a sibling's address still counts as spoofed.
        assert!(spoofed < fragment, "{from_guest}");
    }

    #[test]
    fn a_sandbox_forwards_only_its_own_connections() {
        let rendered = with_cluster(&[]).render();
        let forward = chain(&rendered, "guest_forward");
        // Masquerading needs a connection: an invalid or untracked packet would leave with the
        // Sandbox's own address.
        assert!(forward.contains("iifname @taps ct state != { established, new, related } counter drop"), "{forward}");
        // An ICMP error is related to the connection it names, which may be a sibling's or the host's.
        assert!(forward.contains("iifname @taps ct state related ct original ip saddr . iifname != @homes counter drop"), "{forward}");
    }

    #[test]
    fn no_sandbox_address_leaves_through_the_egress_interface_after_nat() {
        let rendered = with_cluster(&[]).render();
        // A connection that began while the table was missing was never NATed, and the kernel
        // never NATs a connection it already tracks.
        let egress = chain(&rendered, "guest_egress");
        assert!(egress.contains("type filter hook postrouting priority srcnat + 10;"), "{egress}");
        assert!(egress.contains("oifname \"eth0\" ip saddr 10.200.2.168-10.200.3.151 counter drop"), "{egress}");
    }

    #[test]
    fn no_endpoints_render_a_set_without_elements() {
        let rendered = with_cluster(&[]).render();
        assert!(rendered.contains("\tset cluster {\n\t\ttype ipv4_addr . inet_service\n\t}\n"), "rendered:\n{rendered}");
    }

    #[test]
    fn other_endpoints_load_the_table_again_and_the_same_ones_do_not() {
        // What the table carried over from the kernel stays until the node is told.
        let mut network = Network::new(with_cluster(&["203.0.113.10:8081"]), false);
        network.take_cluster();
        assert!(!network.cluster_moved);
        network.cluster.tell(endpoints(&["203.0.113.10:8081"]));
        network.take_cluster();
        assert!(!network.cluster_moved);
        // What the node is told replaces what the table held.
        network.cluster.tell(endpoints(&["203.0.113.11:8081"]));
        network.take_cluster();
        assert!(network.cluster_moved);
        assert_eq!(network.ruleset, with_cluster(&["203.0.113.11:8081"]));
        network.cluster_moved = false;
        network.cluster.tell(BTreeSet::new());
        network.take_cluster();
        assert!(network.cluster_moved && network.ruleset.cluster.is_empty());
    }

    #[test]
    fn the_cluster_is_ready_once_told_and_a_change_wakes_the_check() {
        let cluster = Cluster::default();
        assert!(!cluster.ready());
        cluster.tell(endpoints(&["203.0.113.10:8081"]));
        assert!(cluster.ready());
        let woken = || futures_util::FutureExt::now_or_never(cluster.changed.notified()).is_some();
        assert!(woken(), "the change left a wakeup for `watch`");
        cluster.tell(endpoints(&["203.0.113.10:8081"]));
        assert!(!woken(), "the same endpoints wake nothing");
    }

    #[test]
    fn a_replan_for_the_host_keeps_the_clusters_endpoints() {
        let mut network = Network::new(with_cluster(&["203.0.113.10:8081"]), false);
        network.loaded = Some("the table as loaded".into());
        network.follow(Ok(Some(262144)), Ok(host(&LAB_HOST))).unwrap();
        assert!(network.loaded.is_some(), "the same host is no change");
        network.follow(Ok(Some(262144)), Ok(host(&[("eth1", "198.51.100.0/24")]))).unwrap();
        assert_eq!(network.loaded, None);
        assert_eq!(network.ruleset.cluster, endpoints(&["203.0.113.10:8081"]));
    }

    #[test]
    fn the_clusters_endpoints_are_read_back_from_the_kernels_listing() {
        let listing = |sets: &str| {
            format!(r#"{{"nftables": [{{"metainfo": {{"version": "1.0.9", "json_schema_version": 1}}}}, {{"table": {{"family": "inet", "name": "ortam_170", "handle": 7}}}}, {{"set": {{"family": "inet", "name": "taps", "table": "ortam_170", "type": "ifname", "handle": 1, "elem": ["otap170"]}}}}{sets}, {{"chain": {{"family": "inet", "table": "ortam_170", "name": "guest_forward", "handle": 9}}}}]}}"#)
        };
        let cluster = |elems: &str| {
            listing(&format!(r#", {{"set": {{"family": "inet", "name": "cluster", "table": "ortam_170", "type": ["ipv4_addr", "inet_service"], "handle": 5{elems}}}}}"#))
        };
        let two = cluster(r#", "elem": [{"concat": ["203.0.113.10", 8081]}, {"elem": {"val": {"concat": ["198.51.100.7", 7443]}, "comment": "x"}}]"#);
        assert_eq!(cluster_of_listing(&two).unwrap(), endpoints(&["203.0.113.10:8081", "198.51.100.7:7443"]));
        // An empty set prints no elements; a table without the set holds none.
        assert_eq!(cluster_of_listing(&cluster("")).unwrap(), BTreeSet::new());
        assert_eq!(cluster_of_listing(&listing("")).unwrap(), BTreeSet::new());
        assert!(cluster_of_listing(&cluster(r#", "elem": [{"concat": ["203.0.113.10"]}]"#)).is_err());
        assert!(cluster_of_listing(&cluster(r#", "elem": [{"concat": ["203.0.113.10", 70000]}]"#)).is_err());
        let as_text = cluster(r#", "elem": [{"concat": ["203.0.113.10", "8081"]}]"#);
        assert_eq!(cluster_of_listing(&as_text).unwrap(), endpoints(&["203.0.113.10:8081"]));
        assert!(cluster_of_listing("not json").is_err());
        // Anything else than a listing, or elements that are not a list, are no empty set.
        assert!(cluster_of_listing(r#"{"error": "no such table"}"#).is_err());
        assert!(cluster_of_listing(&cluster(r#", "elem": {"concat": ["203.0.113.10", 8081]}"#)).is_err());
        // As nft 1.0 on a lab host printed it.
        let printed = r#"{"nftables": [{"set": {"family": "inet", "name": "cluster", "table": "ortam_170", "type": ["ipv4_addr", "inet_service"], "handle": 11, "elem": [{"concat": ["192.0.2.2", 9101]}, {"concat": ["192.0.2.1", 8081]}]}}]}"#;
        assert_eq!(cluster_of_listing(printed).unwrap(), endpoints(&["192.0.2.2:9101", "192.0.2.1:8081"]));
    }

    #[test]
    fn the_rendered_table_matches_the_golden_file() {
        let rendered = plan(170, &LAB_HOST).unwrap().render();
        let golden = include_str!("../tests/golden/ortam_170.nft");
        assert_eq!(rendered, golden, "rendered:\n{rendered}");
    }

    #[test]
    fn two_nodes_on_one_host_share_no_table_interface_or_address() {
        let (a, b) = (plan(170, &LAB_HOST).unwrap(), plan(230, &LAB_HOST).unwrap());
        assert_eq!((a.table().as_str(), b.table().as_str()), ("ortam_170", "ortam_230"));
        let taken: BTreeSet<_> = a.slots().flat_map(|s| [s.tap, s.guest_ip.to_string(), s.host_ip.to_string(), s.cid.to_string()]).collect();
        assert_eq!(taken.len(), 4 * SLOTS as usize);
        assert!(b.slots().all(|s| [s.tap, s.guest_ip.to_string(), s.host_ip.to_string(), s.cid.to_string()].iter().all(|v| !taken.contains(v))));
        assert!(!b.render().contains("otap229") && b.render().contains("\"otap230\" . 10.200.3.154 . 02:4f:52:00:00:e6"));
    }

    #[test]
    fn the_hosts_own_public_networks_are_blocked_too() {
        let nets = |on_link: &[(&str, &str)]| {
            plan(170, on_link).unwrap().host_networks.iter().map(Cidr::to_string).collect::<Vec<_>>()
        };
        // The gateway's own route is inside the LAN; Docker's bridge is inside a fixed range.
        assert_eq!(nets(&LAB_HOST), ["192.0.2.0/24"]);
        // An address without a network (a /32 with an on-link gateway) still blocks the gateway.
        assert_eq!(nets(&[("eth0", "203.0.113.1")]), ["203.0.113.1/32"]);
        assert_eq!(nets(&[("eth0", "192.168.1.0/24"), ("wg0", "100.64.0.0/10")]), [] as [&str; 0]);
        assert_eq!(nets(&[("eth1", "198.51.100.0/24"), ("eth0", "192.0.2.0/24")]), ["192.0.2.0/24", "198.51.100.0/24"]);
    }

    #[test]
    fn the_table_is_in_place_only_when_the_kernel_prints_what_was_loaded() {
        let loaded = "table inet ortam_170 {\n\tchain from_guest {\n\t\tcounter drop\n\t}\n}\n";
        assert_eq!(table_state(Some(loaded), loaded), TableState::InPlace);
        assert_eq!(table_state(None, loaded), TableState::Missing);
        // Flushed: the table and its chain are still there, the rule is not.
        let flushed = "table inet ortam_170 {\n\tchain from_guest {\n\t}\n}\n";
        assert_eq!(table_state(Some(flushed), loaded), TableState::Changed);
    }

    #[test]
    fn a_host_network_inside_the_nodes_addresses_is_refused() {
        // Slots 170..229 cover 10.200.2.168 to 10.200.3.151.
        for net in ["10.200.3.0/24", "10.200.0.0/16", "10.0.0.0/8", "10.200.2.168/30", "10.200.3.151"] {
            let err = plan(170, &[("eth1", net)]).unwrap_err().to_string();
            assert!(err.contains("overlaps this node's Sandbox addresses 10.200.2.168 to 10.200.3.151"), "{err}");
        }
        // Next to the range is fine, and so is a Sandbox interface of this or another node.
        plan(170, &[("eth1", "10.200.2.164/30"), ("eth2", "10.200.3.152/30"), ("eth3", "10.199.0.0/16")]).unwrap();
        plan(170, &[("otap171", "10.200.2.172/30"), ("otap230", "10.200.3.152/30")]).unwrap();
    }

    #[test]
    fn a_base_index_must_leave_room_for_every_slot() {
        assert!(SlotRange::new(16324, 60).is_ok());
        let err = SlotRange::new(16325, 60).unwrap_err().to_string();
        assert!(err.contains("the highest base is 16324"), "{err}");
        assert!(SlotRange::new(u32::MAX, 60).is_err());
        assert!(SlotRange::new(170, 0).is_err());
        assert!(SlotRange::new(0, POOL_SLOTS).is_ok());
        assert!(SlotRange::new(1, POOL_SLOTS).is_err());
    }

    #[test]
    fn a_nodes_slots_follow_its_threads() {
        assert_eq!(SlotRange::for_cpus(170, 16).unwrap(), SlotRange { base: 170, count: 24 });
        assert_eq!(SlotRange::for_cpus(170, 96).unwrap().to_string(), "170 to 313");
    }

    #[test]
    fn slot_ranges_overlap_when_they_share_a_slot() {
        let (a, b) = (SlotRange::new(170, 24).unwrap(), SlotRange::new(194, 72).unwrap());
        assert!(!a.overlaps(&b) && !b.overlaps(&a));
        let c = SlotRange::new(193, 1).unwrap();
        assert!(a.overlaps(&c) && c.overlaps(&a) && !b.overlaps(&c));
        // A short range inside a long one.
        let d = SlotRange::new(200, 2).unwrap();
        assert!(b.overlaps(&d) && d.overlaps(&b));
        assert!(range(170).overlaps(&range(170)) && range(170).overlaps(&range(229)) && !range(170).overlaps(&range(230)));
    }

    #[test]
    fn a_second_node_cannot_claim_overlapping_slots_while_the_first_runs() {
        let dir = tempfile::tempdir().unwrap();
        let first = claim(dir.path(), range(170)).unwrap();
        assert_eq!(std::fs::read_to_string(dir.path().join("170")).unwrap(), "60\n");
        let same = claim(dir.path(), SlotRange::new(170, 24).unwrap()).err().unwrap().to_string();
        assert!(same.contains("already runs with --tap-base-idx 170"), "{same}");
        // The refused claim of the same base left the running node's record as it was.
        assert_eq!(std::fs::read_to_string(dir.path().join("170")).unwrap(), "60\n");
        // The slots the running node wrote count, not the newcomer's.
        let overlapping = claim(dir.path(), SlotRange::new(200, 24).unwrap()).err().unwrap().to_string();
        assert!(
            overlapping.contains("overlap those of the ortam-node running on this host with --tap-base-idx 170 (slots 170 to 229)"),
            "{overlapping}"
        );
        let below = claim(dir.path(), SlotRange::new(100, 71).unwrap()).err().unwrap().to_string();
        assert!(below.contains("--tap-base-idx 170"), "{below}");
        let _second = claim(dir.path(), range(230)).unwrap();
        // A stopped node's claim holds nothing.
        drop(first);
        claim(dir.path(), range(200)).err().expect("230 still runs");
        let _third = claim(dir.path(), SlotRange::new(100, 130).unwrap()).unwrap();
        assert_eq!(std::fs::read_to_string(dir.path().join("100")).unwrap(), "130\n");
        assert_eq!(running_over(dir.path(), SlotRange::new(220, 1).unwrap()).unwrap(), Some(SlotRange::new(100, 130).unwrap()));
        assert_eq!(running_over(dir.path(), SlotRange::new(290, 10).unwrap()).unwrap(), None);
    }

    /// A start that derived its count and is refused before its network is set up leaves no
    /// record of it; a committed start does.
    #[test]
    fn only_a_start_that_set_up_its_network_leaves_its_slot_count() {
        let dir = tempfile::tempdir().unwrap();
        let derived = |range| Ok(Slots { range, recorded: false });
        let (refused, _) = claim_slots(dir.path(), 170, || derived(range(170))).unwrap();
        assert_eq!(std::fs::read_to_string(dir.path().join("170")).unwrap(), "60\n");
        drop(refused);
        assert_eq!(std::fs::read_to_string(dir.path().join("170")).unwrap(), "");
        let (mut running, _) = claim_slots(dir.path(), 170, || derived(range(170))).unwrap();
        running.commit();
        drop(running);
        assert_eq!(std::fs::read_to_string(dir.path().join("170")).unwrap(), "60\n");
    }

    /// Another node's table is judged by what it names and what its claim recorded, and one that
    /// cannot be read is refused also with a claim: it may cover any interface.
    #[test]
    fn another_nodes_table_covers_the_most_it_and_its_claim_name() {
        let dir = tempfile::tempdir().unwrap();
        let judged = |in_table| retained_range(170, in_table, dir.path());
        let table = |n| Ok(Some(SlotRange::new(170, n).unwrap()));
        std::fs::write(dir.path().join("170"), "24\n").unwrap();
        assert_eq!(judged(table(23)).unwrap(), SlotRange::new(170, 24).ok());
        assert_eq!(judged(table(60)).unwrap(), SlotRange::new(170, 60).ok());
        assert_eq!(judged(Ok(None)).unwrap(), None);
        assert!(judged(Err(anyhow::anyhow!("the set taps is cut"))).is_err());
    }

    #[test]
    fn a_claim_replaced_by_a_larger_count_names_that_count_alone() {
        for (recorded, count) in [("24\n", 144), ("144\n", 144), ("", 24), ("24\n\n\n", 24)] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("170"), recorded).unwrap();
            let range = SlotRange::new(170, count).unwrap();
            let (_claim, _) = claim_slots(dir.path(), 170, || Ok(Slots { range, recorded: true })).unwrap();
            assert_eq!(std::fs::read_to_string(dir.path().join("170")).unwrap(), format!("{count}\n"));
        }
    }

    #[test]
    fn a_running_nodes_claim_that_names_no_slot_count_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let held = Locked::take(File::create(dir.path().join("170")).unwrap(), libc::LOCK_EX | libc::LOCK_NB).unwrap();
        let err = claim(dir.path(), range(300)).err().unwrap().to_string();
        assert!(err.contains("does not say how many slots it has"), "{err}");
        assert!(running_over(dir.path(), range(300)).is_err());
        drop(held);
        // Nobody holds it now: left over, and not read.
        claim(dir.path(), range(300)).unwrap();
    }

    /// A child that is being started has a copy of every descriptor until its `exec`.
    #[test]
    fn a_lock_is_let_go_at_once_also_while_other_threads_start_processes() {
        let _alone = one_at_a_time();
        let dir = tempfile::tempdir().unwrap();
        ortam_testkit::while_processes_start(|| {
            for _ in 0..300 {
                // A claim that is looked at, one that is refused (170 runs), and one that ends.
                std::fs::write(dir.path().join("300"), "24\n").unwrap();
                assert_eq!(held_claim(dir.path(), 300).unwrap(), None);
                assert_eq!(held_claim(dir.path(), 300).unwrap(), None, "looking at a claim nobody holds left it held");
                let first = claim(dir.path(), range(170)).unwrap();
                assert!(claim(dir.path(), range(200)).is_err());
                let _second = claim(dir.path(), range(230)).expect("a refused claim is not held");
                drop(first);
                assert_eq!(held_claim(dir.path(), 170).unwrap(), None, "a claim that ended is held");
            }
        });
    }

    #[test]
    fn a_retained_table_over_the_nodes_slots_is_refused() {
        let tables = "table ip nat\ntable inet ortam_170\ntable inet ortam_230\ntable inet ortam_other\n";
        let retained = |base: u32| Ok(Some(SlotRange::new(base, if base == 170 { 24 } else { 60 }).unwrap()));
        refuse_retained_tables(range(170), tables, retained).unwrap();
        refuse_retained_tables(range(290), tables, retained).unwrap();
        // 170 holds 24 slots: 194 is free, 193 is not.
        refuse_retained_tables(SlotRange::new(194, 36).unwrap(), tables, retained).unwrap();
        let err = refuse_retained_tables(SlotRange::new(193, 1).unwrap(), tables, retained).unwrap_err().to_string();
        assert!(err.contains("table inet ortam_170") && err.contains("`ortam-node network remove --tap-base-idx 170`"), "{err}");
        let err = refuse_retained_tables(SlotRange::new(289, 1).unwrap(), tables, retained).unwrap_err().to_string();
        assert!(err.contains("`ortam-node network remove --tap-base-idx 230`"), "{err}");
        // A table whose slots cannot be read refuses the start; one removed since it was listed
        // does not.
        assert!(refuse_retained_tables(range(400), tables, |_| anyhow::bail!("unreadable")).is_err());
        refuse_retained_tables(range(171), tables, |_| Ok(None)).unwrap();
    }

    #[test]
    fn a_tables_slots_are_read_from_its_taps_set() {
        let listing = |elems: &str| {
            format!(r#"{{"nftables": [{{"metainfo": {{"version": "1.0.9"}}}}, {{"set": {{"family": "inet", "name": "taps", "table": "ortam_170", "type": "ifname", "handle": 1, "elem": [{elems}]}}}}]}}"#)
        };
        assert_eq!(range_of_taps(170, &listing(r#""otap171", "otap170", "otap172""#)).unwrap(), SlotRange::new(170, 3).unwrap());
        assert!(range_of_taps(170, &listing(r#""otap170", "otap172""#)).is_err());
        assert!(range_of_taps(170, &listing(r#""otap171", "otap172""#)).is_err());
        assert!(range_of_taps(170, &listing(r#""eth0""#)).is_err());
        assert!(range_of_taps(170, r#"{"nftables": []}"#).is_err());
        // An element with attributes comes as an object.
        let with_attributes = listing(r#"{"elem": {"val": "otap170", "comment": "x"}}, "otap171""#);
        assert_eq!(range_of_taps(170, &with_attributes).unwrap(), SlotRange::new(170, 2).unwrap());
    }

    /// A node starting again keeps at least the slots it had earlier in this boot.
    #[test]
    fn a_node_never_starts_with_fewer_slots_than_its_last_claim_named() {
        let dir = tempfile::tempdir().unwrap();
        let derived = ortam_proto::sizing::vm_slots_for(online_cpus().unwrap());
        let count = |in_table: Result<Option<SlotRange>>| slots_to_run(9000, in_table, dir.path()).map(|s| (s.range.count, s.recorded));
        let table = |n| Ok(Some(SlotRange::new(9000, n).unwrap()));
        let unreadable = || Err(anyhow::anyhow!("the set taps is cut"));
        // Nothing recorded this boot: the threads decide, and the count is not a record yet.
        assert_eq!(count(Ok(None)).unwrap(), (derived, false));
        assert_eq!(count(table(5)).unwrap(), (5, true));
        // An unreadable table without a claim to go by is refused.
        assert!(count(unreadable()).is_err());
        // The claim of this boot decides, more or fewer than the threads give now, and is not
        // hidden by a table cut short.
        std::fs::write(dir.path().join("9000"), format!("{}\n", derived + 48)).unwrap();
        assert_eq!(count(Ok(None)).unwrap(), (derived + 48, true));
        assert_eq!(count(unreadable()).unwrap(), (derived + 48, true));
        std::fs::write(dir.path().join("9000"), "3\n").unwrap();
        assert_eq!(count(Ok(None)).unwrap(), (3, true));
        assert_eq!(count(table(2)).unwrap(), (3, true));
        std::fs::write(dir.path().join("9000"), "\n").unwrap();
        assert_eq!(count(Ok(None)).unwrap(), (derived, false));
        std::fs::write(dir.path().join("9000"), "lots\n").unwrap();
        assert!(count(Ok(None)).is_err());
    }

    #[test]
    fn removal_takes_the_slots_a_stopped_nodes_claim_named() {
        let dir = tempfile::tempdir().unwrap();
        let in_table = SlotRange::new(170, 24).unwrap();
        let unreadable = || Err(anyhow::anyhow!("the set taps is cut"));
        assert_eq!(removal_range(170, Ok(Some(in_table)), dir.path()).unwrap(), in_table);
        // A table without a claim to check it against cannot be removed when it is unreadable.
        assert!(removal_range(170, unreadable(), dir.path()).is_err());
        std::fs::write(dir.path().join("170"), "25\n").unwrap();
        // A table cut short does not hide the slots the claim recorded.
        assert_eq!(removal_range(170, Ok(Some(in_table)), dir.path()).unwrap(), SlotRange::new(170, 25).unwrap());
        assert_eq!(removal_range(170, unreadable(), dir.path()).unwrap(), SlotRange::new(170, 25).unwrap());
        assert_eq!(removal_range(170, Ok(None), dir.path()).unwrap(), SlotRange::new(170, 25).unwrap());
        std::fs::write(dir.path().join("170"), "many\n").unwrap();
        assert!(removal_range(170, Ok(None), dir.path()).is_err());
    }

    #[test]
    fn the_first_node_records_the_forwarding_value_it_found_once() {
        let dir = tempfile::tempdir().unwrap();
        let (switch, records) = (dir.path().join("forwarding"), dir.path().join("network"));
        let read = |path: &Path| std::fs::read_to_string(path).unwrap();
        std::fs::write(&switch, "0\n").unwrap();
        enable_egress_forwarding(&switch, &records, "eth0").unwrap();
        assert_eq!((read(&switch).as_str(), read(&records.join("eth0.forwarding")).as_str()), ("1", "0"));
        assert_eq!(recorded_forwarding(&records).unwrap(), [("eth0".to_string(), "0".to_string())]);
        // A second node, and every later check, finds it on and records nothing.
        enable_egress_forwarding(&switch, &records, "eth0").unwrap();
        assert_eq!(read(&records.join("eth0.forwarding")), "0");
        // Something reset the switch (writing `ip_forward` does): on again, the record stays.
        std::fs::write(&switch, "0\n").unwrap();
        std::fs::write(records.join("eth0.forwarding"), "first").unwrap();
        enable_egress_forwarding(&switch, &records, "eth0").unwrap();
        assert_eq!((read(&switch).as_str(), read(&records.join("eth0.forwarding")).as_str()), ("1", "first"));
        // A host that already forwards on the interface: nothing was changed, nothing to put back.
        std::fs::write(&switch, "1\n").unwrap();
        enable_egress_forwarding(&switch, &records, "eth1").unwrap();
        assert!(!records.join("eth1.forwarding").exists());
        assert_eq!(recorded_forwarding(&dir.path().join("none")).unwrap(), []);
    }

    fn found(nft_tables: &str, recorded: &[(&str, &str)]) -> HostFound {
        HostFound {
            nft_tables: nft_tables.into(),
            recorded: recorded.iter().map(|(ifname, value)| (ifname.to_string(), value.to_string())).collect(),
            egress: Some("eth0".into()),
            others_egress: other_nodes(170, nft_tables).iter().map(|_| Some("eth0".to_string())).collect(),
            host_forwards: false,
            routing_rules: Vec::new(),
            tracked: Vec::new(),
        }
    }

    fn delete(family: &'static str, table: &str) -> RemovalStep {
        RemovalStep::DeleteTable { family, table: table.into() }
    }

    const BOTH_NODES: &str = "table ip nat\ntable inet ortam_170\ntable arp ortam_170\ntable inet ortam_170_caps\ntable inet ortam_230\ntable arp ortam_230\ntable inet ortam_230_caps\n";
    const ONE_NODE: &str = "table inet ortam_170\ntable arp ortam_170\ntable inet ortam_170_caps\ntable ip nat\n";

    #[test]
    fn removing_the_last_node_puts_forwarding_back_before_its_main_table_goes() {
        use RemovalStep::*;
        assert_eq!(
            removal_steps(170, &found(ONE_NODE, &[("eth0", "0")])),
            [
                RestoreForwarding { ifname: "eth0".into(), value: "0".into() },
                RemoveAllowances("eth0".into()),
                ForgetRecord("eth0".into()),
                delete("inet", "ortam_170_caps"),
                delete("arp", "ortam_170"),
                delete("inet", "ortam_170"),
            ]
        );
        // No record: the node found forwarding on and changed nothing.
        assert_eq!(
            removal_steps(170, &found(ONE_NODE, &[])),
            [RemoveAllowances("eth0".into()), delete("inet", "ortam_170_caps"), delete("arp", "ortam_170"), delete("inet", "ortam_170")]
        );
        // The host forwards on its own account by now: the switch is its business.
        let host_forwards = HostFound { host_forwards: true, ..found(ONE_NODE, &[("eth0", "0")]) };
        assert_eq!(removal_steps(170, &host_forwards)[..2], [RemoveAllowances("eth0".into()), ForgetRecord("eth0".into())]);
        // Run again after the tables went, or the main table was lost: what is left is done.
        let rerun = HostFound { egress: None, ..found("table ip nat\ntable arp ortam_170\n", &[("eth0", "0"), ("eth1", "0")]) };
        assert_eq!(
            removal_steps(170, &rerun),
            [
                RestoreForwarding { ifname: "eth0".into(), value: "0".into() },
                RestoreForwarding { ifname: "eth1".into(), value: "0".into() },
                RemoveAllowances("eth0".into()),
                RemoveAllowances("eth1".into()),
                ForgetRecord("eth0".into()),
                ForgetRecord("eth1".into()),
                delete("arp", "ortam_170"),
            ]
        );
        assert_eq!(removal_steps(170, &HostFound::default()), []);
    }

    #[test]
    fn removing_one_of_two_nodes_leaves_forwarding_and_the_allowances() {
        let steps = removal_steps(170, &found(BOTH_NODES, &[("eth0", "0")]));
        assert_eq!(steps, [delete("inet", "ortam_170_caps"), delete("arp", "ortam_170"), delete("inet", "ortam_170")]);
        assert_eq!(other_nodes(170, BOTH_NODES), [230]);
        assert_eq!(other_nodes(230, BOTH_NODES), [170]);
        assert_eq!(other_nodes(170, ONE_NODE), [] as [u32; 0]);

        // The other node leaves through another interface: nobody is left on this node's, so
        // its forwarding and allowances go with this node, and only its.
        use RemovalStep::*;
        let other_egress = HostFound { others_egress: vec![Some("eth1".into())], ..found(BOTH_NODES, &[("eth0", "0"), ("eth1", "0")]) };
        assert_eq!(
            removal_steps(170, &other_egress),
            [
                RestoreForwarding { ifname: "eth0".into(), value: "0".into() },
                RemoveAllowances("eth0".into()),
                ForgetRecord("eth0".into()),
                delete("inet", "ortam_170_caps"),
                delete("arp", "ortam_170"),
                delete("inet", "ortam_170"),
            ]
        );
        // This node's main table is already gone, and its interface is known from the record.
        let table_gone = HostFound { egress: None, nft_tables: "table inet ortam_230\n".into(), ..other_egress };
        assert_eq!(
            removal_steps(170, &table_gone),
            [RestoreForwarding { ifname: "eth0".into(), value: "0".into() }, RemoveAllowances("eth0".into()), ForgetRecord("eth0".into())]
        );
        // The other node's table does not say which interface it uses: everything stays.
        let unreadable = HostFound { others_egress: vec![None], ..found(BOTH_NODES, &[("eth0", "0")]) };
        assert_eq!(removal_steps(170, &unreadable), steps);
    }

    #[test]
    fn a_nodes_network_is_not_removed_while_the_node_or_one_of_its_vms_runs() {
        // Held open: the last interface below this node's slots, and the first of the next
        // node's. This node's own interface of slot 170 exists and nobody holds it.
        let no_vm = held(&["otap169", "otap230"]);
        refuse_removal(range(170), None, &no_vm).unwrap();
        let err = refuse_removal(range(170), Some(range(170)), &no_vm).unwrap_err().to_string();
        assert!(err.contains("an ortam-node runs on this host with --tap-base-idx 170"), "{err}");
        let err = refuse_removal(range(230), None, &no_vm).unwrap_err().to_string();
        assert!(err.contains("it holds otap230"), "{err}");
        assert!(refuse_removal(range(170), None, &held(&["otap229"])).is_err());
        // A running node holds its claim; a stopped node's claim file is still there.
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(held_claim(dir.path(), 170).unwrap(), None);
        assert_eq!(running_over(&dir.path().join("none"), range(170)).unwrap(), None);
        let claim = claim(dir.path(), range(170)).unwrap();
        assert_eq!(held_claim(dir.path(), 170).unwrap(), Some(range(170)));
        assert_eq!(held_claim(dir.path(), 230).unwrap(), None);
        // A node running on slots that overlap a retired base's shares routing rules with it
        // (base 171's networks include 170's from 10.200.2.176/28 on).
        assert_eq!(running_over(dir.path(), range(170)).unwrap(), Some(range(170)));
        assert_eq!(running_over(dir.path(), range(171)).unwrap(), Some(range(170)));
        assert_eq!(running_over(dir.path(), range(230)).unwrap(), None);
        drop(claim);
        assert_eq!(held_claim(dir.path(), 170).unwrap(), None);
        assert_eq!(running_over(dir.path(), range(171)).unwrap(), None);
    }

    #[test]
    fn the_egress_interface_is_read_from_the_nodes_table() {
        assert_eq!(egress_of(&plan(170, &LAB_HOST).unwrap().render()).as_deref(), Some("eth0"));
        assert_eq!(egress_of("table inet ortam_170 {\n}\n"), None);
    }

    #[test]
    fn a_host_network_around_a_fixed_range_still_renders_both() {
        let ruleset = plan(170, &[("eth1", "172.0.0.0/8")]).unwrap();
        assert_eq!(ruleset.host_networks, ["172.0.0.0/8".parse().unwrap()]);
        let rendered = ruleset.render();
        assert!(rendered.contains("\t\tauto-merge\n") && rendered.contains("172.16.0.0/12,") && rendered.contains("172.0.0.0/8,"));
    }

    #[test]
    fn host_facts_are_read_from_ip_json() {
        let on_link = r#"[{"dst":"192.0.2.0/24","dev":"enp65s0f0","protocol":"kernel","scope":"link","prefsrc":"192.0.2.205","metric":100,"flags":[]},
            {"dst":"192.0.2.1","dev":"enp65s0f0","protocol":"dhcp","scope":"link","metric":100,"flags":[]},
            {"dst":"172.17.0.0/16","dev":"docker0","protocol":"kernel","scope":"link","flags":["linkdown"]}]"#;
        assert_eq!(
            parse_on_link(on_link, "[]").unwrap(),
            [
                ("enp65s0f0".to_string(), Cidr::new(Ipv4Addr::new(192, 0, 2, 0), 24)),
                ("enp65s0f0".to_string(), Cidr::new(Ipv4Addr::new(192, 0, 2, 1), 32)),
                ("docker0".to_string(), Cidr::new(Ipv4Addr::new(172, 17, 0, 0), 16)),
            ]
        );
        assert!(parse_on_link(r#"[{"dst":"10.0.0.0/33","dev":"eth0","scope":"link"}]"#, "[]").is_err());
        // The kernel's own table lists broadcast addresses; a policy table lists networks.
        let all_tables = r#"[{"type":"broadcast","dst":"192.0.2.255","dev":"eth0","table":"local"},
            {"dst":"203.0.113.0/24","dev":"eth0","table":"100","scope":"link"}]"#;
        assert_eq!(parse_on_link(all_tables, "[]").unwrap(), [("eth0".to_string(), "203.0.113.0/24".parse().unwrap())]);
        // A default route without a gateway (a tunnel) names no network.
        assert_eq!(parse_on_link(r#"[{"dst":"default","dev":"ppp0","scope":"link"}]"#, "[]").unwrap(), []);
        let routes = r#"[{"dst":"default","gateway":"10.0.0.1","dev":"wlan0","metric":600},
            {"dst":"default","gateway":"192.0.2.1","dev":"enp65s0f0","protocol":"dhcp","metric":100}]"#;
        assert_eq!(parse_default_route(routes).unwrap().as_deref(), Some("enp65s0f0"));
        assert_eq!(parse_default_route("[]").unwrap(), None);
        let multipath = r#"[{"dst":"default","flags":[],"nexthops":[{"gateway":"10.0.0.1","dev":"eth0","weight":1,"flags":[]}]}]"#;
        assert_eq!(parse_default_route(multipath).unwrap(), None);
    }

    /// `ip -j -4 route show table all` on a Hetzner dedicated server (addresses replaced):
    /// a /32 address and a default route through a gateway marked `onlink`, with no route to the
    /// gateway itself.
    const ONLINK_GATEWAY_HOST: &str = r#"[{"dst":"default","gateway":"203.0.113.1","dev":"enp9s0","protocol":"static","flags":["onlink"]},{"type":"local","dst":"203.0.113.2","dev":"enp9s0","table":"local","protocol":"kernel","scope":"host","prefsrc":"203.0.113.2","flags":[]},{"type":"local","dst":"127.0.0.0/8","dev":"lo","table":"local","protocol":"kernel","scope":"host","prefsrc":"127.0.0.1","flags":[]},{"type":"local","dst":"127.0.0.1","dev":"lo","table":"local","protocol":"kernel","scope":"host","prefsrc":"127.0.0.1","flags":[]},{"type":"broadcast","dst":"127.255.255.255","dev":"lo","table":"local","protocol":"kernel","scope":"link","prefsrc":"127.0.0.1","flags":[]}]"#;

    #[test]
    fn a_gateway_reached_through_an_onlink_route_is_blocked() {
        let on_link = parse_on_link(ONLINK_GATEWAY_HOST, "[]").unwrap();
        assert_eq!(on_link, [("enp9s0".to_string(), "203.0.113.1".parse().unwrap())]);
        let host = HostNet { on_link, ..host(&[]) };
        let ruleset = Ruleset::plan(range(170), &host, 2184, BTreeSet::new()).unwrap();
        assert_eq!(ruleset.host_networks, ["203.0.113.1".parse().unwrap()]);
        assert!(ruleset.render().contains("\n\t\t\t203.0.113.1/32,"));
    }

    /// Every way a route names what the host reaches on a link, as `ip -j` printed it in a
    /// network namespace with Linux 6.8, with `net.ipv4.nexthop_compat_mode` at 1 and at 0: an
    /// onlink gateway in a policy table and as the default, several next hops, nexthop objects
    /// (one hop, a link without a gateway, a group), IPv6 gateways of one and of several next
    /// hops, and links of scope global, of one and of several next hops, which are left out.
    #[test]
    fn every_gateway_and_link_of_every_route_shape_is_found() {
        let compat = r#"[{"dst":"192.0.2.0/24","gateway":"198.51.100.1","dev":"d1","table":"100","flags":["onlink"]},{"dst":"default","gateway":"203.0.113.1","dev":"d0","flags":["onlink"]},{"dst":"100.100.0.0/16","flags":[],"nexthops":[{"gateway":"203.0.113.7","dev":"d0","weight":1,"flags":["onlink"]},{"gateway":"198.51.100.8","dev":"d1","weight":1,"flags":["onlink"]}]},{"dst":"100.101.0.0/16","nhid":1,"gateway":"203.0.113.9","dev":"d0","flags":["onlink"]},{"dst":"100.102.0.0/16","nhid":10,"flags":[],"nexthops":[{"gateway":"203.0.113.9","dev":"d0","weight":1,"flags":["onlink"]},{"gateway":"198.51.100.10","dev":"d1","weight":1,"flags":["onlink"]}]},{"dst":"100.103.0.0/16","via":{"family":"inet6","host":"fe80::1"},"dev":"d0","flags":[]},{"dst":"198.51.100.64/26","dev":"d1","flags":[]},{"dst":"100.104.0.0/16","flags":[],"nexthops":[{"via":{"family":"inet6","host":"fe80::1"},"dev":"d1","weight":1,"flags":[]},{"via":{"family":"inet6","host":"fe80::2"},"dev":"d1","weight":1,"flags":[]}]},{"dst":"198.51.100.192/26","flags":[],"nexthops":[{"dev":"d0","weight":1,"flags":[]},{"dev":"d1","weight":1,"flags":[]}]},{"dst":"198.51.100.128/26","nhid":2,"dev":"d1","flags":[]},{"type":"local","dst":"198.51.100.2","dev":"d1","table":"local","protocol":"kernel","scope":"host","prefsrc":"198.51.100.2","flags":[]},{"type":"local","dst":"203.0.113.2","dev":"d0","table":"local","protocol":"kernel","scope":"host","prefsrc":"203.0.113.2","flags":[]}]"#;
        let no_compat = r#"[{"dst":"192.0.2.0/24","gateway":"198.51.100.1","dev":"d1","table":"100","flags":["onlink"]},{"dst":"default","gateway":"203.0.113.1","dev":"d0","flags":["onlink"]},{"dst":"100.100.0.0/16","flags":[],"nexthops":[{"gateway":"203.0.113.7","dev":"d0","weight":1,"flags":["onlink"]},{"gateway":"198.51.100.8","dev":"d1","weight":1,"flags":["onlink"]}]},{"dst":"100.101.0.0/16","nhid":1,"flags":[]},{"dst":"100.102.0.0/16","nhid":10,"flags":[]},{"dst":"100.103.0.0/16","via":{"family":"inet6","host":"fe80::1"},"dev":"d0","flags":[]},{"dst":"198.51.100.64/26","dev":"d1","flags":[]},{"dst":"100.104.0.0/16","flags":[],"nexthops":[{"via":{"family":"inet6","host":"fe80::1"},"dev":"d1","weight":1,"flags":[]},{"via":{"family":"inet6","host":"fe80::2"},"dev":"d1","weight":1,"flags":[]}]},{"dst":"198.51.100.192/26","flags":[],"nexthops":[{"dev":"d0","weight":1,"flags":[]},{"dev":"d1","weight":1,"flags":[]}]},{"dst":"198.51.100.128/26","nhid":2,"flags":[]},{"type":"local","dst":"198.51.100.2","dev":"d1","table":"local","protocol":"kernel","scope":"host","prefsrc":"198.51.100.2","flags":[]},{"type":"local","dst":"203.0.113.2","dev":"d0","table":"local","protocol":"kernel","scope":"host","prefsrc":"203.0.113.2","flags":[]}]"#;
        let objects = r#"[{"id":1,"gateway":"203.0.113.9","dev":"d0","scope":"link","flags":["onlink"]},{"id":2,"dev":"d1","scope":"host","flags":[]},{"id":3,"gateway":"198.51.100.10","dev":"d1","scope":"link","flags":["onlink"]},{"id":10,"group":[{"id":1},{"id":3}],"flags":[]},{"id":20,"gateway":"fe80::1","dev":"d0","scope":"link","flags":[]}]"#;
        let expected: BTreeSet<(String, Cidr)> = [
            ("d1", "198.51.100.1"),
            ("d0", "203.0.113.1"),
            ("d0", "203.0.113.7"),
            ("d1", "198.51.100.8"),
            ("d0", "203.0.113.9"),
            ("d1", "198.51.100.10"),
        ]
        .iter()
        .map(|(dev, net)| (dev.to_string(), net.parse().unwrap()))
        .collect();
        for routes in [compat, no_compat] {
            assert_eq!(parse_on_link(routes, objects).unwrap().into_iter().collect::<BTreeSet<_>>(), expected);
        }
        // tailscaled's route for an accepted 10.0.0.0/8 (scope global, its own table) leaves the
        // node running, as exp20 measured.
        let vpn = r#"[{"dst":"10.0.0.0/8","dev":"tailscale0","table":"52","flags":[]}]"#;
        assert_eq!(parse_on_link(vpn, "[]").unwrap(), []);
        // A lightweight tunnel's fields repeat `dst` and `id` in the same object (Linux 6.8,
        // iproute2 6.1): the first is the route's or the object's own.
        let encap = r#"[{"dst":"100.110.0.0/24","encap":"ip","id":42,"src":"0.0.0.0","dst":"198.51.100.1","ttl":0,"tos":0,"dev":"vx0","scope":"link","flags":[]},{"dst":"100.111.0.0/24","encap":"mpls","dst":"100","gateway":"203.0.113.1","dev":"d0","flags":["onlink"]},{"dst":"100.112.0.0/24","nhid":52,"flags":[]}]"#;
        let encap_object = r#"[{"id":52,"encap":"ip","id":43,"src":"0.0.0.0","dst":"198.51.100.1","ttl":0,"tos":0,"gateway":"203.0.113.3","dev":"d0","scope":"link","flags":["onlink"]}]"#;
        let found: BTreeSet<_> = parse_on_link(encap, encap_object).unwrap().into_iter().collect();
        let wanted: BTreeSet<(String, Cidr)> = [("vx0", "100.110.0.0/24"), ("d0", "203.0.113.1"), ("d0", "203.0.113.3")]
            .iter()
            .map(|(dev, net)| (dev.to_string(), net.parse().unwrap()))
            .collect();
        assert_eq!(found, wanted);
        // A route whose nexthop object is gone by the time the objects are listed is not skipped.
        let err = parse_on_link(no_compat, r#"[{"id":1,"gateway":"203.0.113.9","dev":"d0"}]"#).unwrap_err().to_string();
        assert!(err.contains("nexthop object 10"), "{err}");
        // A route printed with its hops needs no object listed.
        assert_eq!(parse_on_link(compat, "[]").unwrap().into_iter().collect::<BTreeSet<_>>(), expected);
    }

    fn ended(code: i32, stdout: &str, stderr: &str) -> Result<Finished> {
        use std::os::unix::process::ExitStatusExt as _;
        Ok(Finished { status: ExitStatus::from_raw(code << 8), stdout: stdout.into(), stderr: stderr.into() })
    }

    /// `nft -j list chains ip` of a host with Docker's and UFW's chains and tailscaled's (in its
    /// nftables mode), as nftables 1.0.9 prints it.
    const CHAINS_WITH_TAILSCALE: &str = r#"{"nftables": [{"metainfo": {"version": "1.0.9", "release_name": "Old Doc Yak #3", "json_schema_version": 1}}, {"chain": {"family": "ip", "table": "filter", "name": "FORWARD", "handle": 2, "type": "filter", "hook": "forward", "prio": 0, "policy": "drop"}}, {"chain": {"family": "ip", "table": "filter", "name": "DOCKER-USER", "handle": 9}}, {"chain": {"family": "ip", "table": "filter", "name": "ufw-user-forward", "handle": 30}}, {"chain": {"family": "ip", "table": "filter", "name": "ts-forward", "handle": 41}}, {"chain": {"family": "ip", "table": "nat", "name": "DOCKER-USER", "handle": 3}}]}"#;

    /// A host with Docker's and UFW's chains, on which iptables cannot print the whole filter
    /// table (tailscaled in nftables mode put a rule there that iptables 1.8.10 does not know).
    /// It keeps the rules of DOCKER-USER and ufw-user-forward as "<chain> <rule>" in `rules`,
    /// and every command it ran in `ran`.
    #[derive(Default)]
    struct FakeHost {
        rules: BTreeSet<String>,
        ran: Vec<String>,
        /// What `iptables -C` exits with, instead of answering.
        check_fails_with: Option<i32>,
        /// `ufw route allow` only writes its configuration, as when it already holds the rule.
        ufw_skips: bool,
    }

    impl FakeHost {
        fn run(&mut self, prog: &str, args: &[&str]) -> Result<Finished> {
            let line = format!("{prog} {}", args.join(" "));
            self.ran.push(line.clone());
            match (prog, args) {
                ("iptables", ["-w", "-S"]) => ended(3, "", "Error: meta sreg is not an immediate\niptables v1.8.10 (nf_tables): Parsing nftables rule failed\nPerhaps iptables or your kernel needs to be upgraded.\n"),
                ("nft", ["-j", "list", "chains", "ip"]) => ended(0, CHAINS_WITH_TAILSCALE, ""),
                ("iptables", ["-w", action, chain, rule @ ..]) => {
                    let rule = format!("{chain} {}", rule.join(" "));
                    match *action {
                        "-C" if self.check_fails_with.is_some() => ended(self.check_fails_with.unwrap(), "", "iptables v1.8.10 (nf_tables): Parsing nftables rule failed\n"),
                        "-C" if self.rules.contains(&rule) => ended(0, "", ""),
                        "-C" => ended(1, "", "iptables: Bad rule (does a matching rule exist in that chain?).\n"),
                        "-I" => {
                            self.rules.insert(rule);
                            ended(0, "", "")
                        }
                        "-D" => {
                            self.rules.remove(&rule);
                            ended(0, "", "")
                        }
                        _ => panic!("unexpected command {line}"),
                    }
                }
                ("ufw", ["route", "allow", "in", "on", "otap+", "out", "on", egress]) => {
                    if !self.ufw_skips {
                        self.rules.insert(format!("ufw-user-forward -i otap+ -o {egress} -j ACCEPT"));
                    }
                    ended(0, "Rules updated\n", "")
                }
                ("ufw", ["route", "delete", ..]) => ended(0, "", ""),
                ("ufw", ["show", "added"]) => ended(0, "Added user rules (see 'ufw status' for running firewall):\nufw route allow in on otap+ out on eth0\n", ""),
                _ => panic!("unexpected command {line}"),
            }
        }
    }

    #[test]
    fn the_allowances_do_not_depend_on_iptables_printing_other_programs_rules() {
        let mut host = FakeHost::default();
        add_allowances(&mut |prog: &str, args: &[&str]| host.run(prog, args), "eth0", true).unwrap();
        assert!(host.ran.iter().all(|line| line != "iptables -w -S"), "{:#?}", host.ran);
        assert_eq!(
            host.rules.iter().collect::<Vec<_>>(),
            [
                "DOCKER-USER -i eth0 -o otap+ -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
                "DOCKER-USER -i otap+ -o eth0 -j ACCEPT",
                "ufw-user-forward -i otap+ -o eth0 -j ACCEPT",
            ]
        );
        // A second check finds everything in place and changes nothing.
        host.ran.clear();
        add_allowances(&mut |prog: &str, args: &[&str]| host.run(prog, args), "eth0", true).unwrap();
        assert!(host.ran.iter().all(|line| line.starts_with("nft -j list") || line.starts_with("iptables -w -C")), "{:#?}", host.ran);
        remove_allowances(&mut |prog: &str, args: &[&str]| host.run(prog, args), "eth0").unwrap();
        assert!(host.ran.iter().all(|line| line != "iptables -w -S"), "{:#?}", host.ran);
        assert_eq!(host.rules.iter().collect::<Vec<_>>(), ["ufw-user-forward -i otap+ -o eth0 -j ACCEPT"]);
        assert!(host.ran.contains(&"ufw route delete allow in on otap+ out on eth0".to_string()), "{:#?}", host.ran);
    }

    #[test]
    fn a_rule_check_that_fails_is_not_taken_for_a_missing_rule() {
        // iptables cannot read DOCKER-USER itself: nothing is inserted, and removal stops.
        let mut host = FakeHost { check_fails_with: Some(3), ..FakeHost::default() };
        let err = add_allowances(&mut |prog: &str, args: &[&str]| host.run(prog, args), "eth0", true).unwrap_err().to_string();
        assert!(err.contains("Parsing nftables rule failed") && err.contains("exit status: 3"), "{err}");
        let err = remove_allowances(&mut |prog: &str, args: &[&str]| host.run(prog, args), "eth0").unwrap_err().to_string();
        assert!(err.contains("exit status: 3"), "{err}");
        assert!(host.ran.iter().all(|line| !line.contains(" -I ") && !line.contains(" -D ")), "{:#?}", host.ran);
        // UFW says it added the rule, but its chain still lacks it.
        let mut host = FakeHost { ufw_skips: true, ..FakeHost::default() };
        let err = add_allowances(&mut |prog: &str, args: &[&str]| host.run(prog, args), "eth0", true).unwrap_err().to_string();
        assert!(err.contains("did not put its rule into ufw-user-forward"), "{err}");
        // A disabled UFW keeps its empty chain and filters nothing: no fault, and its
        // configuration is left alone.
        let mut host = FakeHost { ufw_skips: true, ..FakeHost::default() };
        add_allowances(&mut |prog: &str, args: &[&str]| host.run(prog, args), "eth0", false).unwrap();
        assert!(host.ran.iter().all(|line| !line.starts_with("ufw") && !line.contains("ufw-user-forward")), "{:#?}", host.ran);
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("ufw.conf");
        assert!(!ufw_enabled(&conf));
        std::fs::write(&conf, "# comment\nENABLED=no\nLOGLEVEL=low\n").unwrap();
        assert!(!ufw_enabled(&conf));
        std::fs::write(&conf, "# comment\nENABLED=yes\nLOGLEVEL=low\n").unwrap();
        assert!(ufw_enabled(&conf));
    }

    #[test]
    fn the_filter_chains_are_read_by_name_from_nft() {
        let chains = parse_filter_chains(CHAINS_WITH_TAILSCALE).unwrap();
        assert_eq!(chains.into_iter().collect::<Vec<_>>(), ["DOCKER-USER", "FORWARD", "ts-forward", "ufw-user-forward"]);
        // A host without any ip table.
        let none = r#"{"nftables": [{"metainfo": {"version": "1.0.9", "release_name": "Old Doc Yak #3", "json_schema_version": 1}}]}"#;
        assert!(parse_filter_chains(none).unwrap().is_empty());
        assert!(parse_filter_chains("Error: something").is_err());
    }

    #[test]
    fn a_nodes_routing_rules_cover_exactly_its_sandbox_addresses() {
        let nets = |base| routed_networks(range(base)).iter().map(Cidr::to_string).collect::<Vec<_>>();
        assert_eq!(
            nets(170),
            ["10.200.2.168/29", "10.200.2.176/28", "10.200.2.192/26", "10.200.3.0/25", "10.200.3.128/28", "10.200.3.144/29"]
        );
        assert_eq!(nets(0), ["10.200.0.0/25", "10.200.0.128/26", "10.200.0.192/27", "10.200.0.224/28"]);
        for (base, count) in [(0, 60), (1, 60), (7, 60), (170, 60), (230, 60), (4095, 60), (16324, 60), (170, 24), (170, 144), (171, 192), (16000, 384)] {
            let slots = SlotRange::new(base, count).unwrap();
            let (first, last) = slots.addresses();
            let networks = routed_networks(slots);
            // Next to each other, in order, from the first address to the last, each aligned.
            let mut at = u32::from(first);
            for net in &networks {
                assert_eq!(net.first(), at, "base {base}: {networks:?}");
                assert_eq!(net.first() & !(u32::MAX.checked_shr(net.len.into()).unwrap_or(0)), net.first());
                at = net.last().wrapping_add(1);
            }
            assert_eq!(at, u32::from(last) + 1, "base {base}");
            // At most two networks per bit of the range's size.
            assert!(networks.len() <= 2 * (32 - (count * 4).leading_zeros() as usize), "base {base}, {count} slots: {}", networks.len());
        }
        assert_eq!(networks_of(Ipv4Addr::new(0, 0, 0, 0), Ipv4Addr::new(255, 255, 255, 255)), [Cidr::new(Ipv4Addr::new(0, 0, 0, 0), 0)]);
        assert_eq!(networks_of(Ipv4Addr::new(10, 0, 0, 5), Ipv4Addr::new(10, 0, 0, 5)), [Cidr::new(Ipv4Addr::new(10, 0, 0, 5), 32)]);
    }

    /// `ip -j -4 rule show` (iproute2 6.1, as measured) with tailscaled's rules, two of the node's six and
    /// rules that look like the node's but are not.
    const IP_RULES: &str = r#"[{"priority":0,"src":"all","table":"local"},
        {"priority":500,"src":"all","dst":"10.200.2.168","dstlen":29,"table":"main","protocol":"200"},
        {"priority":500,"src":"all","dst":"10.200.3.144","dstlen":29,"table":"main","protocol":"200"},
        {"priority":500,"src":"all","dst":"10.200.2.176","dstlen":28,"table":"52","protocol":"200"},
        {"priority":500,"src":"all","fwmark":"0x80000","fwmask":"0xff0000","dst":"10.200.2.192","dstlen":26,"table":"main","protocol":"200"},
        {"priority":500,"src":"all","dst":"10.200.3.128","dstlen":28,"table":"main"},
        {"priority":999,"src":"all","dst":"10.200.3.0","dstlen":25,"table":"main","protocol":"200"},
        {"priority":5210,"src":"all","fwmark":"0x80000","fwmask":"0xff0000","table":"main"},
        {"priority":5250,"src":"all","fwmark":"0x80000","fwmask":"0xff0000","action":"unreachable"},
        {"priority":5270,"src":"all","table":"52"},
        {"priority":32766,"src":"all","table":"main"},{"priority":32767,"src":"all","table":"default"}]"#;

    #[test]
    fn only_the_nodes_own_routing_rules_count_as_in_place() {
        let wanted = routed_networks(range(170));
        let present = routing_rules_in(IP_RULES, &wanted).unwrap();
        assert_eq!(present.iter().map(Cidr::to_string).collect::<Vec<_>>(), ["10.200.2.168/29", "10.200.3.144/29"]);
        // Another node's addresses are not this one's.
        assert!(routing_rules_in(IP_RULES, &routed_networks(range(230))).unwrap().is_empty());
        assert_eq!(routing_rule("add", &wanted[0]).join(" "), "rule add priority 500 to 10.200.2.168/29 lookup main proto 200");
        assert!(routing_rules_in("not json", &wanted).is_err());
        // The rules within a range are the node's whatever networks they name: with 24 slots
        // from 170, 10.200.2.168/29 is its own and 10.200.3.144/29 is beyond its addresses; with
        // 144, both are, including ones a range of another size would not name.
        let within = |count| {
            routing_rules_within(IP_RULES, SlotRange::new(170, count).unwrap()).unwrap().iter().map(Cidr::to_string).collect::<Vec<_>>()
        };
        assert_eq!(within(24), ["10.200.2.168/29"]);
        assert_eq!(within(144), ["10.200.2.168/29", "10.200.3.144/29"]);
        assert!(!routed_networks(SlotRange::new(170, 144).unwrap()).contains(&"10.200.3.144/29".parse().unwrap()));
    }

    #[test]
    fn a_route_elsewhere_for_a_sandbox_is_named() {
        let (a, b) = (Slot::at(170), Slot::at(171));
        assert_eq!(
            route_queries("eth0", &[a.clone()]),
            "route get 10.200.2.170 from 1.1.1.1 iif eth0\nroute get 1.1.1.1 from 10.200.2.170 iif otap170\n"
        );
        let answer = |dst: &str, from: &str, iif: &str, dev: &str| {
            format!(r#"[{{"dst":"{dst}","from":"{from}","gateway":"192.0.2.1","dev":"{dev}","flags":[],"cache":[],"iif":"{iif}"}}]"#)
        };
        let healthy = [
            answer("10.200.2.170", "1.1.1.1", "eth0", "otap170"),
            answer("1.1.1.1", "10.200.2.170", "otap170", "eth0"),
            answer("10.200.2.174", "1.1.1.1", "eth0", "otap171"),
            answer("1.1.1.1", "10.200.2.174", "otap171", "eth0"),
        ]
        .join("\n");
        assert_eq!(misrouted(&healthy, "eth0", &[a.clone(), b.clone()]).unwrap(), []);
        // As measured with tailscaled's table 52 holding 10.0.0.0/8 ahead of main: the reply
        // goes to tailscale0. And an exit node would take the Sandbox's own traffic.
        let tailnet = [
            answer("10.200.2.170", "1.1.1.1", "eth0", "tailscale0"),
            answer("1.1.1.1", "10.200.2.170", "otap170", "eth0"),
            answer("10.200.2.174", "1.1.1.1", "eth0", "otap171"),
            answer("1.1.1.1", "10.200.2.174", "otap171", "tailscale0"),
        ]
        .join("\n");
        let wrong = misrouted(&tailnet, "eth0", &[a.clone(), b.clone()]).unwrap();
        assert_eq!(
            wrong,
            [
                (170, "replies to 10.200.2.170 are routed to tailscale0, not otap170".to_string()),
                (171, "the traffic of 10.200.2.174 is routed to tailscale0, not eth0".to_string()),
            ]
        );
        // `ip -force -batch` prints nothing for a query it found no route for.
        let unreachable = answer("1.1.1.1", "10.200.2.170", "otap170", "eth0");
        assert_eq!(misrouted(&unreachable, "eth0", &[a.clone()]).unwrap(), [(170, "the host has no route for replies to 10.200.2.170".to_string())]);
        assert_eq!(routing_fault(&wrong), "replies to 10.200.2.170 are routed to tailscale0, not otap170; the traffic of 10.200.2.174 is routed to tailscale0, not eth0");
        let many: Vec<(u32, String)> = (0..5).map(|i| (i, format!("w{i}"))).collect();
        assert_eq!(routing_fault(&many), "w0; w1; w2; and 2 more Sandboxes");
        // A routing fault leaves the interfaces up and says so.
        let health = Health { routing: Some("Sandboxes cannot reach the internet: x".into()), ..Health::default() };
        assert_eq!(health.fault(None).unwrap().render(), "Sandbox interfaces are up, but: Sandboxes cannot reach the internet: x");
    }

    #[test]
    fn removing_a_node_ends_its_connections_and_deletes_its_routing_rules_before_its_tables() {
        use RemovalStep::*;
        let nets = routed_networks(range(170));
        let with_rules = HostFound { routing_rules: nets[..2].to_vec(), tracked: vec![nets[3]], ..found(BOTH_NODES, &[("eth0", "0")]) };
        assert_eq!(
            removal_steps(170, &with_rules),
            [
                ForgetConnections(nets[3]),
                DeleteRoutingRule(nets[0]),
                DeleteRoutingRule(nets[1]),
                delete("inet", "ortam_170_caps"),
                delete("arp", "ortam_170"),
                delete("inet", "ortam_170"),
            ]
        );
    }

    #[test]
    fn the_docker_allowance_names_only_sandbox_interfaces_and_the_egress() {
        let [out, back] = docker_user_rules("eth0");
        assert_eq!(out.join(" "), "-i otap+ -o eth0 -j ACCEPT");
        assert_eq!(back.join(" "), "-i eth0 -o otap+ -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT");
    }

    fn ms(d: Duration) -> u64 {
        d.as_millis() as u64
    }

    /// A measured node's network, removed also when a step panics.
    struct Installed(u32);
    impl Drop for Installed {
        fn drop(&mut self) {
            if let Err(e) = remove(self.0) {
                eprintln!("network remove --tap-base-idx {}: {e:#}", self.0);
            }
        }
    }

    /// Measures the node's network at `SLOTS` slots on a real host, as root, with
    /// nothing else of Ortam on it: loading the tables, the periodic check with every slot's
    /// interface up, and replacing the connection caps with every interface present.
    /// `spike/exp25_slot_count.sh` runs it at several slot counts, with the connection
    /// table filled as the Sandboxes at their limits fill it. Prints one JSON line.
    #[test]
    #[ignore = "changes the host's network; run by spike/exp25_slot_count.sh"]
    fn measure_the_network_at_this_slot_count() {
        let base = 170;
        let count = std::env::var("EXP25_SLOTS").map_or(60, |n| n.parse().unwrap());
        let t = Instant::now();
        let (mut network, _) = Network::install(SlotRange::new(base, count).unwrap(), None, BTreeSet::new()).unwrap();
        let _installed = Installed(base);
        let install_ms = ms(t.elapsed());
        let table = network.ruleset.table();
        let (main_bytes, caps_bytes) = (network.ruleset.render().len(), network.ruleset.render_caps().len());
        let slots: Vec<Slot> = network.ruleset.slots().collect();
        // Loading the caps table and creating a tap forget the range's connections: the table
        // is filled again, by the command in EXP25_REFILL, before each step a full table slows.
        let refill = || {
            if let Ok(cmd) = std::env::var("EXP25_REFILL") {
                Command::new("sh").args(["-c", &cmd]).status().unwrap();
            }
            run("conntrack", &["-C"], None).unwrap().trim().parse::<u64>().unwrap()
        };
        let entries_for_taps = refill();
        let t = Instant::now();
        let mut create_tap_ms = Vec::new();
        for slot in &slots {
            let one = Instant::now();
            create_tap(slot).unwrap();
            create_tap_ms.push(ms(one.elapsed()));
        }
        let taps_ms = ms(t.elapsed());
        let entries_for_checks = refill();
        let mut checks_ok = true;
        let checks_ms: Vec<u64> = (0..5)
            .map(|_| {
                let t = Instant::now();
                checks_ok &= network.keep().is_ok();
                ms(t.elapsed())
            })
            .collect();
        let entries_for_per_slot_forget = refill();
        let t = Instant::now();
        for slot in &slots {
            forget_connections(slot.guest_ip).unwrap();
        }
        let forget_per_slot_ms = ms(t.elapsed());
        let entries_for_caps_replace = refill();
        let t = Instant::now();
        list_table(&table).unwrap();
        let list_main_ms = ms(t.elapsed());
        let t = Instant::now();
        let caps_text = list("inet", &format!("{table}_caps")).unwrap().unwrap();
        let list_caps_ms = ms(t.elapsed());
        run("nft", &["delete", "table", "inet", &format!("{table}_caps")], None).unwrap();
        let t = Instant::now();
        let replaced = network.keep();
        let caps_replace_ms = ms(t.elapsed());
        for slot in &slots {
            delete_tap(&slot.tap);
        }
        create_tap_ms.sort_unstable();
        println!(
            "{}",
            serde_json::json!({
                "slots": count,
                "conntrack_max": conntrack_max().unwrap(),
                "connections_per_sandbox": network.ruleset.connections_per_sandbox,
                "main_table_bytes": main_bytes,
                "caps_table_bytes": caps_bytes,
                "caps_rules": caps_text.lines().filter(|l| l.contains("counter drop")).count(),
                "install_ms": install_ms,
                "create_all_taps_ms": taps_ms,
                "create_tap_ms_p50_max": [create_tap_ms[create_tap_ms.len() / 2], create_tap_ms[create_tap_ms.len() - 1]],
                "check_ms": checks_ms,
                "checks_ok": checks_ok,
                "table_entries_for_taps": entries_for_taps,
                "table_entries_for_checks": entries_for_checks,
                "table_entries_for_per_slot_forget": entries_for_per_slot_forget,
                "forget_per_slot_ms": forget_per_slot_ms,
                "table_entries_for_caps_replace": entries_for_caps_replace,
                "forget_networks": routed_networks(network.ruleset.range).len(),
                "list_main_table_ms": list_main_ms,
                "list_caps_table_ms": list_caps_ms,
                "caps_replace_with_all_interfaces_ms": caps_replace_ms,
                "caps_replace_ok": replaced.is_ok(),
            })
        );
    }

    /// What the caps chain costs the first packet of a connection, as root on a real host: a
    /// network namespace stands in for a VM on the first, the last and the last slot with a full chain of `EXP25_SLOTS` slots
    /// (a veth named as the slot's interface, with the slot's address and MAC), and sends UDP
    /// packets, each to another port so that each starts a connection, to a documentation
    /// address that leaves through the egress interface. Past the burst, the slot's rate rule
    /// drops them, so few leave the host: the first slot's packet is dropped at the chain's
    /// first rules, the last slot's after every jump and its chain's rules, and the slot with
    /// the longest way after most of both. One sender pinned to one CPU; the kernel handles a
    /// veth packet in the sender's own context, so its time per packet includes the whole path.
    /// Prints one JSON line.
    #[test]
    #[ignore = "changes the host's network; run by spike/exp25_slot_count.sh"]
    fn measure_the_caps_chain_per_new_connection() {
        let count = std::env::var("EXP25_SLOTS").map_or(60, |n| n.parse().unwrap());
        let packets: u64 = std::env::var("EXP25_PACKETS").map_or(200_000, |n| n.parse().unwrap());
        let cpu = std::env::var("EXP25_CPU").unwrap_or_else(|_| "3".into());
        let slots = SlotRange::new(170, count).unwrap();
        let (network, _) = Network::install(slots, None, BTreeSet::new()).unwrap();
        let _installed = Installed(slots.base);
        let sender = "import socket, sys, time\n\
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n\
            n = int(sys.argv[1])\n\
            t = time.perf_counter_ns()\n\
            for i in range(n):\n    s.sendto(b'x', ('203.0.113.1', 1024 + i % 60000))\n\
            print((time.perf_counter_ns() - t) / n)\n";
        let mut per_packet_ns = serde_json::Map::new();
        /// The stand-in VM's namespace and interface, gone also when a step panics.
        struct StandIn(String, String);
        impl Drop for StandIn {
            fn drop(&mut self) {
                let _ = run("ip", &["netns", "del", &self.0], None);
                delete_tap(&self.1);
            }
        }
        let last = slots.base + count - 1;
        // The last slot whose name ends in 9 is the last of a full chain, if there is one.
        for idx in std::collections::BTreeSet::from([slots.base, last, (last - (last + 1) % 10).max(slots.base)]) {
            let slot = Slot::at(idx);
            let ns = format!("exp25-{}", slot.idx);
            let ip = |args: &[&str]| run("ip", args, None).unwrap();
            let _ = run("ip", &["netns", "del", &ns], None);
            ip(&["netns", "add", &ns]);
            let _stand_in = StandIn(ns.clone(), slot.tap.clone());
            ip(&["link", "add", &slot.tap, "type", "veth", "peer", "name", "vm0", "netns", &ns]);
            ip(&["-n", &ns, "link", "set", "vm0", "address", &slot.mac]);
            ip(&["-n", &ns, "addr", "add", &format!("{}/30", slot.guest_ip), "dev", "vm0"]);
            ip(&["-n", &ns, "link", "set", "vm0", "up"]);
            ip(&["-n", &ns, "link", "set", "lo", "up"]);
            ip(&["-n", &ns, "route", "add", "default", "via", &slot.host_ip.to_string()]);
            ip(&["addr", "add", &format!("{}/30", slot.host_ip), "dev", &slot.tap]);
            ip(&["link", "set", &slot.tap, "up"]);
            enable_forwarding(&slot.tap).unwrap();
            let runs: Vec<f64> = (0..3)
                .map(|_| {
                    forget_connections(slot.guest_ip).unwrap();
                    // No command deadline: the sender runs as long as its packets take.
                    let out = Command::new("taskset")
                        .args(["-c", &cpu, "ip", "netns", "exec", &ns, "python3", "-c", sender, &packets.to_string()])
                        .output()
                        .unwrap();
                    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
                    String::from_utf8_lossy(&out.stdout).trim().parse().unwrap()
                })
                .collect();
            let drops = nft_rule_packets(&format!("{}_caps", network.ruleset.table()), &slot.tap);
            per_packet_ns.insert(slot.idx.to_string(), serde_json::json!({"ns_per_packet": runs, "caps_rate_drops": drops}));
        }
        println!(
            "{}",
            serde_json::json!({"slots": count, "caps_rules": 2 * count, "packets_per_run": packets, "cpu": cpu, "by_slot": per_packet_ns})
        );
    }

    /// The packets the caps chain's rate rule of `tap` dropped, from its counter.
    fn nft_rule_packets(table: &str, tap: &str) -> u64 {
        let listing = run("nft", &["list", "table", "inet", table], None).unwrap();
        listing
            .lines()
            .find(|line| line.contains(&format!("iifname \"{tap}\" limit rate")))
            .and_then(|line| line.split("counter packets ").nth(1)?.split_whitespace().next()?.parse().ok())
            .unwrap_or(0)
    }

    /// Times two sweeps of the host's connection table as it is, as root. Prints one JSON line.
    #[test]
    #[ignore = "deletes the Sandbox pool's closed connections; run by spike/exp25_slot_count.sh"]
    fn measure_one_sweep() {
        let t = Instant::now();
        let swept = sweep_pool();
        let first_ms = ms(t.elapsed());
        let t = Instant::now();
        let again = sweep_pool();
        let again_ms = ms(t.elapsed());
        println!(
            "{}",
            serde_json::json!({"sweep_ms": first_ms, "sweep_ok": swept.is_ok(), "sweep_again_ms": again_ms, "sweep_again_ok": again.is_ok()})
        );
    }
}
