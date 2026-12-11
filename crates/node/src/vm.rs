//! VM metadata, systemd-based rehydration, and Cloud Hypervisor API.

use crate::cmd::run as run_cmd;
use crate::net::{NetDevice, SlotAllocator};
use anyhow::{Context, Result, bail};
use ortam_proto::{disks, local};
use ortam_proto::vsock::connect_guest_endpoint;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{ErrorKind, Write as _};
use std::os::fd::{AsFd as _, BorrowedFd};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::net::UnixStream;
use tracing::{info, warn};
use uuid::Uuid;

/// Makes `dir`, and its parents, so that they stay after a power cut.
pub fn create_dir_durably(dir: &Path) -> Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        create_dir_durably(parent)?;
        std::fs::create_dir(dir).or_else(|e| if e.kind() == ErrorKind::AlreadyExists { Ok(()) } else { Err(e) }).with_context(|| format!("create {}", dir.display()))?;
        std::fs::File::open(parent)?.sync_all().with_context(|| format!("fsync {}", parent.display()))?;
    }
    Ok(())
}

/// Atomically writes JSON to `path` via temp file + `fsync(file)` + `rename` + `fsync(parent_dir)`.
pub fn write_json_atomic_fsync<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let parent = path
        .parent()
        .context("atomic JSON path has no parent directory")?;
    create_dir_durably(parent)?;
    let tmp = path.with_extension(format!("json.{}.tmp", Uuid::new_v4()));
    let bytes = serde_json::to_vec_pretty(value)?;
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    std::fs::File::open(parent)
        .with_context(|| format!("open parent dir {} for fsync", parent.display()))?
        .sync_all()
        .with_context(|| format!("fsync parent dir {}", parent.display()))?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JournalPhase {
    Starting,
    Running,
    Stopping,
    Idle,
}

impl JournalPhase {
    pub fn as_report_str(&self) -> Option<&'static str> {
        match self {
            Self::Starting => Some("Starting"),
            Self::Running => Some("Running"),
            Self::Stopping => Some("Stopping"),
            Self::Idle => None,
        }
    }
}

fn default_epoch() -> i64 {
    1
}

/// Per-sandbox fsynced durable journal persisted at `<state_dir>/journals/<sandbox_id>.json`.
/// Enforces monotonic `(epoch, generation)` pair fencing (ADR 0011 Decision 2), idempotent
/// Start/Stop retries across `ortam-node` crashes and restarts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxJournal {
    pub sandbox_id: Uuid,
    #[serde(default = "default_epoch")]
    pub highest_epoch: i64,
    pub highest_generation: i64,
    /// Highest `(epoch, generation)` pair definitively terminated (Stopped, Deleted, or failed Start).
    /// Any Start with `(epoch, generation) <= (ended_epoch, ended_generation)` is strictly rejected.
    #[serde(default)]
    pub ended_epoch: i64,
    #[serde(default)]
    pub ended_generation: i64,
    pub active_phase: JournalPhase,
    #[serde(default)]
    pub active_epoch: Option<i64>,
    pub active_generation: Option<i64>,
    pub active_op_id: Option<Uuid>,
    #[serde(default)]
    pub vsock_socket: Option<String>,
}

impl SandboxJournal {
    pub fn idle_at(sandbox_id: Uuid, highest_epoch: i64, highest_generation: i64) -> Self {
        Self {
            sandbox_id,
            highest_epoch,
            highest_generation,
            ended_epoch: highest_epoch,
            ended_generation: highest_generation,
            active_phase: JournalPhase::Idle,
            active_epoch: None,
            active_generation: None,
            active_op_id: None,
            vsock_socket: None,
        }
    }

    pub fn highest_pair(&self) -> (i64, i64) {
        (self.highest_epoch, self.highest_generation)
    }

    pub fn active_pair(&self) -> Option<(i64, i64)> {
        self.active_generation
            .map(|g| (self.active_epoch.unwrap_or(self.highest_epoch), g))
    }

    /// Effective ended `(epoch, generation)` pair; handles `Idle` journals safely.
    pub fn effective_ended_pair(&self) -> (i64, i64) {
        if self.active_phase == JournalPhase::Idle
            && self.ended_epoch == 0
            && self.ended_generation == 0
            && self.highest_generation > 0
        {
            (self.highest_epoch, self.highest_generation)
        } else {
            (self.ended_epoch, self.ended_generation)
        }
    }
}

/// Fail-closed journal reader: returns `Ok(None)` ONLY when the journal file does not exist
/// (`ErrorKind::NotFound`). Unreadable or corrupt journal files return `Err` so the node
/// NEVER silently resets monotonic generation fencing!
pub fn read_sandbox_journal(journals_dir: &Path, sandbox_id: Uuid) -> Result<Option<SandboxJournal>> {
    let p = journals_dir.join(format!("{sandbox_id}.json"));
    let raw = match std::fs::read_to_string(&p) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("read sandbox journal {}", p.display())),
    };
    let j: SandboxJournal = serde_json::from_str(&raw)
        .with_context(|| format!("corrupt sandbox journal {}", p.display()))?;
    Ok(Some(j))
}

pub fn write_sandbox_journal(journals_dir: &Path, j: &SandboxJournal) -> Result<()> {
    let p = journals_dir.join(format!("{}.json", j.sandbox_id));
    write_json_atomic_fsync(&p, j)
}

/// Fail-closed journal enumeration: returns `Err` if ANY `.json` journal file in `journals_dir`
/// is unreadable or corrupt, ensuring a node never sends an incomplete heartbeat that could
/// clear a post-restore barrier with missing generation fences!
pub fn list_sandbox_journals_strict(journals_dir: &Path) -> Result<Vec<SandboxJournal>> {
    let mut out = Vec::new();
    let entries = match std::fs::read_dir(journals_dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e).with_context(|| format!("read_dir {}", journals_dir.display())),
    };
    for ent in entries {
        let ent = ent.with_context(|| format!("read entry in {}", journals_dir.display()))?;
        let p = ent.path();
        if p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let raw = std::fs::read_to_string(&p)
            .with_context(|| format!("read sandbox journal {}", p.display()))?;
        let j: SandboxJournal = serde_json::from_str(&raw)
            .with_context(|| format!("corrupt sandbox journal {}", p.display()))?;
        out.push(j);
    }
    Ok(out)
}

pub fn list_sandbox_journals(journals_dir: &Path) -> Vec<SandboxJournal> {
    list_sandbox_journals_strict(journals_dir).unwrap_or_default()
}

/// What one VM may do on its disks, all of them together; zero means no limit. The contract's
/// defaults are 150 MiB/s and 3,000 I/O operations per second (`docs/contract.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskLimits {
    pub mib_per_sec: u64,
    pub iops: u64,
}

/// The one rate limit group of a VM, shared by all its disks.
const DISK_RATE_GROUP: &str = "disks";

impl DiskLimits {
    /// Cloud Hypervisor's rate limit group for all of a VM's disks together, so the limit is
    /// the VM's and not each disk's; `None` without a limit. Each bucket holds one second of
    /// its rate and refills continuously: a VM that was quiet for a second may use up to twice
    /// the rate during the next one and the plain rate from then on. There is no further burst
    /// allowance.
    fn rate_limit_group(&self) -> Option<serde_json::Value> {
        let buckets: serde_json::Map<String, serde_json::Value> =
            [("bandwidth", self.mib_per_sec * 1024 * 1024), ("ops", self.iops)]
                .into_iter()
                .filter(|(_, per_sec)| *per_sec > 0)
                .map(|(kind, per_sec)| (kind.to_owned(), serde_json::json!({ "size": per_sec, "refill_time": 1000 })))
                .collect();
        (!buckets.is_empty()).then(|| serde_json::json!({ "id": DISK_RATE_GROUP, "rate_limiter_config": buckets }))
    }
}

/// What a VM is made of, as the node asks Cloud Hypervisor for it.
pub struct VmSpec<'a> {
    pub vcpus: i32,
    pub ram_mib: i32,
    pub kernel: &'a str,
    pub cmdline: &'a str,
    /// The Sandbox's disk, a block device.
    pub disk: &'a str,
    /// The read-only image of the kernel's modules.
    pub modules_img: &'a str,
    /// The read-only image of the guest program (`guest::GuestImage`).
    pub guest_img: &'a str,
    pub disk_limits: DiskLimits,
    pub cid: u32,
    pub vsock_socket: &'a str,
}

impl VmSpec<'_> {
    /// The body of Cloud Hypervisor's `vm.create`. The network device is not part of it: it
    /// is added afterwards, with its interface as an open descriptor (`ch_create_and_boot`).
    pub fn ch_config(&self) -> serde_json::Value {
        let group = self.disk_limits.rate_limit_group();
        let disk = |mut disk: serde_json::Value| {
            disk["image_type"] = "Raw".into();
            if group.is_some() {
                disk["rate_limit_group"] = DISK_RATE_GROUP.into();
            }
            disk
        };
        let mut config = serde_json::json!({
            "cpus": { "boot_vcpus": self.vcpus, "max_vcpus": self.vcpus },
            "memory": { "size": self.ram_mib as u64 * 1024 * 1024 },
            "payload": { "kernel": self.kernel, "cmdline": self.cmdline },
            "disks": [
                // The Sandbox's disk is the first: `root=/dev/vda`. The others have serials.
                // Not sparse: the guest is not offered discard. (The pool ignores discards
                // whoever sends them, `LvmThin::require_discards_ignored`; this keeps a guest
                // from believing that `fstrim` frees anything.)
                disk(serde_json::json!({ "path": self.disk, "direct": true, "sparse": false })),
                disk(serde_json::json!({ "path": self.modules_img, "readonly": true, "serial": disks::KERNEL })),
                disk(serde_json::json!({ "path": self.guest_img, "readonly": true, "serial": disks::GUEST })),
            ],
            "vsock": { "cid": self.cid, "socket": self.vsock_socket },
            "serial": { "mode": "Null" },
            "console": { "mode": "Off" },
        });
        if let Some(group) = group {
            config["rate_limit_groups"] = serde_json::json!([group]);
        }
        config
    }
}

/// The kernel command line of a VM: its root disk, the network the node set up for it
/// (`net::Attachment::kernel_args`) and its machine id, which is the Sandbox's id. systemd takes
/// it over whatever `/etc/machine-id` holds and writes it there (`systemd.machine_id=`). So a
/// Sandbox created from a Snapshot has an id of its own from its first boot on, however its
/// disk came back (restored, promoted from quarantine, recovered), and no Start changes it.
/// `net.ifnames=0` keeps udev from renaming the network interface: it is `eth0` from the
/// moment the kernel finds it, so no command and no container sees a name that goes away.
pub fn kernel_cmdline(network_args: &[String], sandbox_id: Uuid) -> String {
    let machine_id = format!("systemd.machine_id={}", sandbox_id.simple());
    ["console=ttyS0", "root=/dev/vda", "rw", "net.ifnames=0"]
        .into_iter()
        .chain(network_args.iter().map(String::as_str))
        .chain([machine_id.as_str(), "systemd.show_status=false", "quiet"])
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedVm {
    pub sandbox_id: Uuid,
    #[serde(default = "default_epoch")]
    pub cluster_epoch: i64,
    pub generation: i64,
    pub unit_name: String,
    pub api_socket: String,
    pub vsock_socket: String,
    pub tap_name: String,
    /// Started without a network device: `tap_name` then names an interface that does not exist.
    pub isolated: bool,
    pub tap_idx: u32,
    pub cid: u32,
    /// The user the VM's Cloud Hypervisor runs as (`jail::vm_uid`).
    pub uid: u32,
    pub vcpus: i32,
    pub ram_mib: i32,
    pub disk_gib: i32,
    pub base_version: String,
}

/// One of a VM's two Unix sockets, with the user its Cloud Hypervisor runs as. That user owns
/// the directory the socket is in and can put anything there, also a link to another VM's
/// socket. So the node talks only to a socket this user listens on (`local::connect`).
#[derive(Debug, Clone, Copy)]
pub struct VmSocket<'a> {
    pub path: &'a str,
    pub uid: u32,
}

impl PersistedVm {
    /// Cloud Hypervisor's API socket.
    pub fn api(&self) -> VmSocket<'_> {
        VmSocket { path: &self.api_socket, uid: self.uid }
    }

    /// The socket that leads to the guest's vsock ports.
    pub fn vsock(&self) -> VmSocket<'_> {
        VmSocket { path: &self.vsock_socket, uid: self.uid }
    }
}

/// The vsock port `ortam-guest` listens on.
const GUEST_AGENT_PORT: u32 = 500;

impl VmSocket<'_> {
    /// A connection to the guest agent, on a VM's vsock socket.
    pub async fn connect_guest(&self) -> Result<UnixStream> {
        connect_guest_endpoint(self.path, self.uid, GUEST_AGENT_PORT).await
    }
}

/// Parsed host-authoritative systemd unit properties from `systemctl show`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemdUnitStatus {
    pub active_state: String,
    pub sub_state: String,
    pub main_pid: u32,
}

impl SystemdUnitStatus {
    pub fn parse(output: &str) -> Result<Self> {
        let mut active_state: Option<String> = None;
        let mut sub_state: Option<String> = None;
        let mut main_pid: Option<u32> = None;
        for line in output.lines() {
            if let Some(v) = line.strip_prefix("ActiveState=") {
                active_state = Some(v.trim().to_owned());
            } else if let Some(v) = line.strip_prefix("SubState=") {
                sub_state = Some(v.trim().to_owned());
            } else if let Some(v) = line.strip_prefix("MainPID=") {
                main_pid = Some(
                    v.trim()
                        .parse::<u32>()
                        .with_context(|| format!("invalid MainPID in systemctl show: {v}"))?,
                );
            }
        }
        Ok(Self {
            active_state: active_state.context("missing ActiveState in systemctl show output")?,
            sub_state: sub_state.context("missing SubState in systemctl show output")?,
            main_pid: main_pid.context("missing MainPID in systemctl show output")?,
        })
    }

    /// Returns true ONLY when systemd POSITIVELY confirms the VMM process has fully exited.
    /// `deactivating`, `reloading`, `activating`, or non-zero `MainPID` are NEVER treated as exited!
    pub fn is_confirmed_exited(&self) -> bool {
        matches!(self.active_state.as_str(), "inactive" | "failed")
            && matches!(self.sub_state.as_str(), "dead" | "failed")
            && self.main_pid == 0
    }
}

pub fn query_systemd_unit(unit_name: &str) -> Result<SystemdUnitStatus> {
    let out = Command::new("systemctl")
        .args([
            "show",
            "--no-pager",
            "-p",
            "ActiveState",
            "-p",
            "SubState",
            "-p",
            "MainPID",
            unit_name,
        ])
        .output()
        .with_context(|| format!("failed to run systemctl show {unit_name}"))?;
    if !out.status.success() {
        bail!(
            "systemctl show {} failed ({}): {}",
            unit_name,
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    SystemdUnitStatus::parse(&String::from_utf8_lossy(&out.stdout))
}

/// Checks whether a transient systemd VM unit is still alive (host-authoritative & FAIL-CLOSED!).
/// Returns `false` ONLY when `systemctl show` succeeds AND confirms `inactive|failed`,
/// `dead|failed`, and `MainPID=0`. D-Bus errors or `deactivating` states return `true` so
/// Stop/Delete NEVER snapshot or remove an LV while a VMM may still hold it open (#4).
pub fn is_systemd_unit_active(unit_name: &str) -> bool {
    match query_systemd_unit(unit_name) {
        Ok(st) => !st.is_confirmed_exited(),
        Err(_) => true,
    }
}

pub fn stop_systemd_unit(unit_name: &str) -> Result<()> {
    if let Ok(st) = query_systemd_unit(unit_name) {
        if st.is_confirmed_exited() {
            return Ok(());
        }
    }
    // A signal, as a stop's first step under KillMode=mixed, and no stop job: at a shutdown the
    // VM's stop job waits for the node's (`deploy/systemd/ortam-vm-.service.d`), and a `systemctl stop`
    // from the node would wait for it until the node's time ran out. A unit that ended meanwhile
    // has no process to signal; what systemd shows next decides.
    let _ = run_cmd("systemctl", &["kill", "--kill-whom=main", "--signal=SIGTERM", unit_name]);
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(st) = query_systemd_unit(unit_name) {
            if st.is_confirmed_exited() {
                return Ok(());
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    // Escalate with SIGKILL if unit is still deactivating or holding MainPID
    let _ = run_cmd("systemctl", &["kill", "-s", "SIGKILL", unit_name]);
    let kill_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < kill_deadline {
        if let Ok(st) = query_systemd_unit(unit_name) {
            if st.is_confirmed_exited() {
                return Ok(());
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let final_st = query_systemd_unit(unit_name);
    bail!(
        "systemd unit {} did not reach confirmed exited state after stop+SIGKILL: {:?}",
        unit_name,
        final_st
    )
}

/// Rehydrates surviving VMs from `vms_dir` using host-authoritative `is_unit_active` predicate
/// (in production: strict `systemctl show` — NEVER guest Ping!).
/// Fails closed on unreadable/corrupt `vms/*.json` files so startup NEVER collides with a live VM's
/// TAP/CID slot (Regression R3 P2-1).
pub fn rehydrate_surviving_vms_with<F>(
    vms_dir: &Path,
    allocator: &mut SlotAllocator,
    is_alive: F,
) -> Result<BTreeMap<Uuid, PersistedVm>>
where
    F: Fn(&PersistedVm) -> bool,
{
    let mut restored = BTreeMap::new();
    let entries = match std::fs::read_dir(vms_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(restored),
        Err(e) => return Err(e).with_context(|| format!("read vms dir {}", vms_dir.display())),
    };
    for ent in entries {
        let ent = ent.with_context(|| format!("read vms dir entry in {}", vms_dir.display()))?;
        let p = ent.path();
        if p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let raw = std::fs::read_to_string(&p)
            .with_context(|| format!("read persisted VM metadata {}", p.display()))?;
        let vm: PersistedVm = serde_json::from_str(&raw)
            .with_context(|| {
                format!(
                    "the VM record {} is damaged or was written by a release of ortam-node that this one \
                     does not read: start the release that wrote it, stop this server's Sandboxes \
                     with it, then switch (docs/operations/upgrade.md)",
                    p.display()
                )
            })?;
        if is_alive(&vm) {
            info!(
                sandbox_id = %vm.sandbox_id,
                unit = %vm.unit_name,
                tap = %vm.tap_name,
                cid = vm.cid,
                "rehydrated surviving VM across ortam-node restart"
            );
            allocator
                .mark_occupied(vm.tap_idx)
                .with_context(|| format!("Sandbox {} in {}", vm.sandbox_id, p.display()))?;
            restored.insert(vm.sandbox_id, vm);
        } else {
            warn!(
                sandbox_id = %vm.sandbox_id,
                unit = %vm.unit_name,
                "removing stale VM metadata for non-running unit"
            );
            let _ = std::fs::remove_file(&p);
        }
    }
    Ok(restored)
}

pub fn rehydrate_surviving_vms(
    vms_dir: &Path,
    allocator: &mut SlotAllocator,
) -> Result<BTreeMap<Uuid, PersistedVm>> {
    // Host-authoritative ONLY: a stale api.sock file left by a crashed VMM never counts as alive!
    rehydrate_surviving_vms_with(vms_dir, allocator, |vm| is_systemd_unit_active(&vm.unit_name))
}

/// How long each of the requests that create and boot a VM may take. `vm.boot` opens the
/// disks and loads the kernel; with many VMs starting at once that takes a while.
const CH_BOOT_TIMEOUT: Duration = Duration::from_secs(30);
/// How long Cloud Hypervisor may take from its start until its API socket answers.
const CH_API_UP_TIMEOUT: Duration = Duration::from_secs(5);

/// One request to Cloud Hypervisor's API; `fd` travels with it. Returns the answer's body.
/// The body is read by its `Content-Length`: Cloud Hypervisor v55.0 keeps the connection open
/// even when asked to close it, so reading to the end would never return.
async fn ch_api(
    api: VmSocket<'_>,
    method: &str,
    path: &str,
    body: Option<&serde_json::Value>,
    fd: Option<BorrowedFd<'_>>,
    limit: Duration,
) -> Result<Vec<u8>> {
    tokio::time::timeout(limit, async {
        let mut stream = local::connect(api.path, api.uid).await.context("connect CH api")?;
        let body = body.map(serde_json::to_vec).transpose()?.unwrap_or_default();
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        request.extend(body);
        local::send_with_fd(&stream, &request, fd).await?;

        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if buf.len() > 64 * 1024 {
                bail!("CH API {path}: answer headers exceeded 64 KiB");
            }
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                bail!("CH API {path}: EOF before the end of the answer's headers");
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let headers = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let content_len = headers
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?
            })
            .unwrap_or(0);
        if content_len > 1024 * 1024 {
            bail!("CH API {path}: Content-Length {content_len} exceeds 1 MiB");
        }
        while buf.len() < header_end + content_len {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                bail!("CH API {path}: truncated answer body");
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let body = buf[header_end..header_end + content_len].to_vec();
        if !headers.starts_with("HTTP/1.1 204") && !headers.starts_with("HTTP/1.1 200") {
            bail!(
                "CH API {path} failed: {} {}",
                headers.lines().next().unwrap_or_default(),
                String::from_utf8_lossy(&body)
            );
        }
        Ok(body)
    })
    .await
    .with_context(|| format!("CH API {path} timed out after {limit:?}"))?
}

/// Creates and boots a VM in a Cloud Hypervisor that was started with nothing but its API
/// socket. The VM's network device comes over that socket, as an open descriptor of its TAP
/// interface: the process itself is in an empty network namespace and has no capability, so it
/// could not open the interface, and after this it holds exactly that one.
pub async fn ch_create_and_boot(api: VmSocket<'_>, spec: &VmSpec<'_>, device: Option<&NetDevice>) -> Result<()> {
    let started = Instant::now();
    loop {
        match local::connect(api.path, api.uid).await {
            Ok(_) => break,
            // Not there yet, or there and not yet listening.
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {
                if started.elapsed() > CH_API_UP_TIMEOUT {
                    bail!("Cloud Hypervisor's API socket {} did not come up in {CH_API_UP_TIMEOUT:?}", api.path);
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            Err(e) => return Err(e).context("connect CH api"),
        }
    }
    ch_api(api, "PUT", "/api/v1/vm.create", Some(&spec.ch_config()), None, CH_BOOT_TIMEOUT).await?;
    if let Some(device) = device {
        let tap = device.open()?;
        let net = serde_json::json!({ "mac": device.mac });
        ch_api(api, "PUT", "/api/v1/vm.add-net", Some(&net), Some(tap.as_fd()), CH_BOOT_TIMEOUT).await?;
    }
    ch_api(api, "PUT", "/api/v1/vm.boot", None, None, CH_BOOT_TIMEOUT).await.map(drop)
}

/// Reads host RAM total & available in MiB from `/proc/meminfo` (fallback 0 on non-Linux).
pub fn host_ram_mib() -> (i64, i64) {
    let Ok(text) = std::fs::read_to_string("/proc/meminfo") else {
        return (0, 0);
    };
    let mut total_kib: i64 = 0;
    let mut avail_kib: i64 = 0;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kib = rest.split_whitespace().next().and_then(|v| v.parse().ok()).unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kib = rest.split_whitespace().next().and_then(|v| v.parse().ok()).unwrap_or(0);
        }
    }
    (total_kib / 1024, avail_kib / 1024)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt as _;

    fn spec(disk_limits: DiskLimits) -> serde_json::Value {
        VmSpec {
            vcpus: 2,
            ram_mib: 2048,
            kernel: "/var/lib/ortam/platform/vmlinuz",
            cmdline: "console=ttyS0 root=/dev/vda rw quiet",
            disk: "/dev/ortam_vg/n1_sbx_0123456789ab",
            modules_img: "/var/lib/ortam/platform/modules-6.8.0-146-generic.ext4",
            guest_img: "/var/lib/ortam/node/guest/ortam-guest.img",
            disk_limits,
            cid: 370,
            vsock_socket: "/var/lib/ortam/node/runs/0123456789ab/vsock.e1.g2.sock",
        }
        .ch_config()
    }

    #[test]
    fn the_vm_cloud_hypervisor_is_asked_for() {
        let config = spec(DiskLimits { mib_per_sec: 150, iops: 3000 });
        let expected = serde_json::json!({
            "cpus": { "boot_vcpus": 2, "max_vcpus": 2 },
            "memory": { "size": 2147483648u64 },
            "payload": { "kernel": "/var/lib/ortam/platform/vmlinuz", "cmdline": "console=ttyS0 root=/dev/vda rw quiet" },
            "rate_limit_groups": [{
                "id": "disks",
                "rate_limiter_config": {
                    "bandwidth": { "size": 157286400, "refill_time": 1000 },
                    "ops": { "size": 3000, "refill_time": 1000 },
                },
            }],
            "disks": [
                { "path": "/dev/ortam_vg/n1_sbx_0123456789ab", "direct": true, "sparse": false, "image_type": "Raw", "rate_limit_group": "disks" },
                {
                    "path": "/var/lib/ortam/platform/modules-6.8.0-146-generic.ext4",
                    "readonly": true,
                    "serial": "ortam-kernel",
                    "image_type": "Raw",
                    "rate_limit_group": "disks",
                },
                {
                    "path": "/var/lib/ortam/node/guest/ortam-guest.img",
                    "readonly": true,
                    "serial": "ortam-guest",
                    "image_type": "Raw",
                    "rate_limit_group": "disks",
                },
            ],
            "vsock": { "cid": 370, "socket": "/var/lib/ortam/node/runs/0123456789ab/vsock.e1.g2.sock" },
            "serial": { "mode": "Null" },
            "console": { "mode": "Off" },
        });
        assert_eq!(config, expected);
        // No network device: it is added over the API socket, as a descriptor.
        assert!(config.get("net").is_none());
    }

    /// Base images that exist find their disks by these names.
    #[test]
    fn every_disk_but_the_first_has_a_serial_of_its_own() {
        let config = spec(DiskLimits { mib_per_sec: 0, iops: 0 });
        let serials: Vec<_> = config["disks"].as_array().unwrap().iter().map(|disk| disk["serial"].as_str()).collect();
        assert_eq!(serials, [None, Some("ortam-kernel"), Some("ortam-guest")]);
        assert!(serials.iter().flatten().all(|serial| serial.len() <= disks::MAX_SERIAL_BYTES));
    }

    #[test]
    fn the_kernel_command_line_gives_the_sandbox_id_as_machine_id_and_keeps_the_interfaces_name() {
        let sandbox = Uuid::parse_str("0123abcd-4567-4890-abcd-ef0123456789").unwrap();
        let network = ["ortam_ip=10.0.0.2/30".to_owned(), "ortam_gw=10.0.0.1".to_owned()];
        assert_eq!(
            kernel_cmdline(&network, sandbox),
            "console=ttyS0 root=/dev/vda rw net.ifnames=0 ortam_ip=10.0.0.2/30 ortam_gw=10.0.0.1 \
             systemd.machine_id=0123abcd45674890abcdef0123456789 systemd.show_status=false quiet"
        );
        // An isolated Sandbox: no network, the same machine id. Another Sandbox, another id.
        assert_eq!(
            kernel_cmdline(&[], sandbox),
            "console=ttyS0 root=/dev/vda rw net.ifnames=0 systemd.machine_id=0123abcd45674890abcdef0123456789 systemd.show_status=false quiet"
        );
        assert!(!kernel_cmdline(&[], Uuid::new_v4()).contains("0123abcd45674890abcdef0123456789"));
    }

    #[test]
    fn every_disk_of_a_vm_shares_one_rate_limit() {
        let groups = |limits| spec(limits)["rate_limit_groups"].clone();
        let of_disks = |limits| -> Vec<serde_json::Value> {
            spec(limits)["disks"].as_array().unwrap().iter().map(|disk| disk["rate_limit_group"].clone()).collect()
        };
        let both = DiskLimits { mib_per_sec: 150, iops: 3000 };
        assert_eq!(of_disks(both), ["disks", "disks", "disks"]);
        let bytes_only = DiskLimits { mib_per_sec: 10, iops: 0 };
        assert_eq!(
            groups(bytes_only),
            serde_json::json!([{ "id": "disks", "rate_limiter_config": { "bandwidth": { "size": 10485760, "refill_time": 1000 } } }])
        );
        assert_eq!(of_disks(bytes_only), ["disks", "disks", "disks"]);
        let ops_only = DiskLimits { mib_per_sec: 0, iops: 500 };
        assert_eq!(
            groups(ops_only),
            serde_json::json!([{ "id": "disks", "rate_limiter_config": { "ops": { "size": 500, "refill_time": 1000 } } }])
        );
        // No limit at all: the disks as they are, and no group.
        let unlimited = DiskLimits { mib_per_sec: 0, iops: 0 };
        assert!(groups(unlimited).is_null());
        assert_eq!(of_disks(unlimited), [serde_json::Value::Null, serde_json::Value::Null, serde_json::Value::Null]);
    }

    #[test]
    fn systemd_unit_status_is_strictly_fail_closed() {
        // Confirmed exited: inactive/dead/0 or failed/failed/0
        let dead = SystemdUnitStatus::parse("ActiveState=inactive\nSubState=dead\nMainPID=0\n").unwrap();
        assert!(dead.is_confirmed_exited());
        let failed = SystemdUnitStatus::parse("ActiveState=failed\nSubState=failed\nMainPID=0\n").unwrap();
        assert!(failed.is_confirmed_exited());

        // MUST NOT treat deactivating or non-zero MainPID as exited!
        let deact = SystemdUnitStatus::parse("ActiveState=deactivating\nSubState=stop-sigterm\nMainPID=4242\n").unwrap();
        assert!(!deact.is_confirmed_exited());
        let deact_zero = SystemdUnitStatus::parse("ActiveState=deactivating\nSubState=dead\nMainPID=0\n").unwrap();
        assert!(!deact_zero.is_confirmed_exited());
        let lingering_pid = SystemdUnitStatus::parse("ActiveState=inactive\nSubState=dead\nMainPID=1234\n").unwrap();
        assert!(!lingering_pid.is_confirmed_exited());
        let running = SystemdUnitStatus::parse("ActiveState=active\nSubState=running\nMainPID=999\n").unwrap();
        assert!(!running.is_confirmed_exited());

        // Missing or malformed fields must error (fail-closed)
        assert!(SystemdUnitStatus::parse("").is_err());
        assert!(SystemdUnitStatus::parse("ActiveState=inactive\nSubState=dead\n").is_err());
        assert!(SystemdUnitStatus::parse("ActiveState=inactive\nSubState=dead\nMainPID=abc\n").is_err());
    }

    #[test]
    fn sandbox_journal_persists_atomically_with_fsync_and_fails_closed_on_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let sbx = Uuid::new_v4();
        let op = Uuid::new_v4();
        // Absent journal -> Ok(None)
        assert!(read_sandbox_journal(dir.path(), sbx).unwrap().is_none());

        let j = SandboxJournal {
            sandbox_id: sbx,
            highest_epoch: 2,
            highest_generation: 7,
            ended_epoch: 2,
            ended_generation: 6,
            active_phase: JournalPhase::Stopping,
            active_epoch: Some(2),
            active_generation: Some(7),
            active_op_id: Some(op),
            vsock_socket: Some("/tmp/vsock.g7.sock".into()),
        };
        write_sandbox_journal(dir.path(), &j).unwrap();
        let got = read_sandbox_journal(dir.path(), sbx).unwrap().unwrap();
        assert_eq!(got.highest_pair(), (2, 7));
        assert_eq!(got.effective_ended_pair(), (2, 6));
        assert_eq!(got.active_phase, JournalPhase::Stopping);
        assert_eq!(got.active_op_id, Some(op));
        assert_eq!(list_sandbox_journals(dir.path()).len(), 1);

        // Corrupt journal MUST fail closed (Err), never Ok(None)!
        let bad_sbx = Uuid::new_v4();
        std::fs::write(dir.path().join(format!("{bad_sbx}.json")), b"{corrupt").unwrap();
        assert!(read_sandbox_journal(dir.path(), bad_sbx).is_err());
    }

    #[test]
    fn slot_allocator_reconstructs_on_restart_and_never_collides() {
        let dir = tempfile::tempdir().unwrap();
        let vm1 = PersistedVm {
            sandbox_id: Uuid::new_v4(),
            cluster_epoch: 1,
            generation: 2,
            unit_name: "ortam-vm-n1-aaa.service".into(),
            api_socket: "/tmp/nonexistent-api.sock".into(),
            vsock_socket: "/tmp/nonexistent-vsock.sock".into(),
            tap_name: "otap170".into(),
            isolated: false,
            tap_idx: 170,
            cid: 370,
            uid: 70170,
            vcpus: 2,
            ram_mib: 2048,
            disk_gib: 20,
            base_version: "ubuntu-24.04-0123456789ab".into(),
        };
        std::fs::write(
            dir.path().join(format!("{}.json", vm1.sandbox_id)),
            serde_json::to_vec(&vm1).unwrap(),
        )
        .unwrap();

        // Simulate restart where systemd unit is STILL active (even if guest Ping would fail!)
        let mut alloc = SlotAllocator::new(crate::net::SlotRange::new(170, 60).unwrap());
        let rehydrated = rehydrate_surviving_vms_with(dir.path(), &mut alloc, |_| true).unwrap();
        assert_eq!(rehydrated.len(), 1);

        // Next VM MUST get slot 171 (NOT 170 — zero TAP destruction / CID collision!)
        let next = alloc.allocate().unwrap();
        assert_eq!((next.idx, next.cid), (171, 371));

        // A VM that survived on a slot this node does not own stops the node from starting.
        let mut other_node = SlotAllocator::new(crate::net::SlotRange::new(230, 60).unwrap());
        let err = rehydrate_surviving_vms_with(dir.path(), &mut other_node, |_| true).unwrap_err();
        assert!(format!("{err:#}").contains("slot 170, outside this node's slots 230 to 289"), "{err:#}");
    }

    #[tokio::test]
    async fn an_answer_is_read_by_its_length_on_a_connection_kept_open() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("ch-keepalive.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 512];
            let _ = s.read(&mut req_buf).await;
            let body = r#"{"state":"Paused"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            s.write_all(resp.as_bytes()).await.unwrap();
            // Intentionally keep socket open (simulating Cloud Hypervisor v55.0 keep-alive!)
            tokio::time::sleep(Duration::from_secs(10)).await;
        });

        let t0 = Instant::now();
        // SAFETY: `geteuid` has no preconditions.
        let me = unsafe { libc::geteuid() };
        let api = VmSocket { path: sock.to_str().unwrap(), uid: me };
        let body = ch_api(api, "GET", "/api/v1/vm.info", None, None, Duration::from_secs(5)).await.unwrap();
        assert_eq!(body, br#"{"state":"Paused"}"#);
        assert!(t0.elapsed() < Duration::from_secs(1), "must not hang on keep-alive socket!");
        server.abort();
    }
}
