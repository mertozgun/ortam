//! `ortam-node`: Bare-metal KVM host daemon managing Cloud Hypervisor VMs in independent systemd units,
//! each Sandbox's disk a volume of its own (ADR 0025), saves to object storage, and detached async
//! Executions.

mod activity;
mod autosave;
mod base;
mod cmd;
mod disks;
mod exec;
mod fill;
mod guest;
mod identity;
mod jail;
mod kernel;
mod net;
mod progress;
mod record;
mod save;
mod save_clock;
mod saved;
mod shutdown;
mod spool;
mod turns;
mod udev;
mod vm;
mod volumes;

use anyhow::{Context, Result, bail};
use axum::{
    Json, Router,
    extract::{Path as AxumPath, Query, Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
};
use autosave::{AutosaveSlots, UploadStopped};
use base::{Bases, VolumeBases};
use base64::Engine as _;
use chrono::Utc;
use clap::Parser;
use identity::{ControlClient, NodeIdentity};
use exec::{
    ExecLaunchError, ExecMap, flush_pending_completions, read_slice, spawn_exec_background,
};
use cmd::run as run_cmd;
use net::{SlotAllocator, delete_tap};
use std::os::fd::OwnedFd;
use record::{DiskRecord, Records};
use saved::{doomed_disk_removable, evictable_at_rest, stopped_disk_at_rest, warm_disk_usable};
use volumes::{Kind, Volumes};
use ortam_proto::local;
use ortam_proto::vsock::{Frame, GuestReq, GuestResp, read_frame, write_frame};
use ortam_proto::{
    BaseLinkReq, BaseLinkResp, EvictableDisk, ManifestRef,
    NodeActivationReport, NodeDeleteSandboxReq, NodeDeleteSandboxResp, NodeDiscardQuarantineReq,
    MAX_EVICTIONS_PER_REQUEST, NodeDiscardQuarantineResp, NodeEvictDisksReq, NodeEvictDisksResp, NodeExecCancelReq,
    NodeExecReq, NodeExecStatusResp, NodeHeartbeatReq, NodeHeartbeatResp, NodePromoteQuarantineReq,
    NodePromoteQuarantineResp, NodeSnapshotReq, NodeSnapshotResp, NodeStartSandboxReq,
    NodeStartSandboxResp, NodeStopSandboxReq, NodeStopSandboxResp, PresignManifestPutReq,
    PresignManifestPutResp, PresignRestoreReq, PresignRestoreResp, PresignUploadBatchReq,
    PresignUploadBatchResp, PresignedUploadLink,
    RevokeSshReq, RevokeSshResp, SshAuthorizeResp,
    SshVerifySessionResp, UploadedManifestStats,
};
use ortam_storage::{
    Asked, BaseRef, DeltaRestorer, LinksFuture, PackUploader, PresignedHttpClient, RootManifest, SavePlan, SlotSource,
    SlotTarget, TargetHolds,
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddrV4;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use crate::save_clock::SaveClock;
use std::time::{Duration, Instant};
use tokio::sync::Mutex as AsyncMutex;
use tracing::{debug, info, warn};
use uuid::Uuid;
use vm::{
    JournalPhase, PersistedVm, SandboxJournal,
    host_ram_mib, is_systemd_unit_active,
    list_sandbox_journals, list_sandbox_journals_strict, read_sandbox_journal,
    rehydrate_surviving_vms, stop_systemd_unit, write_json_atomic_fsync,
    write_sandbox_journal,
};

/// The RPC listener. Only Control calls it, with a new connection for every request; anyone
/// else fails the TLS handshake, which requires a certificate from the cluster CA. Control
/// can have as many calls in flight as its `/v1` listener has connections (256), so that is
/// one source's share, and the listener has twice as many: one other machine that opens
/// connections and never finishes a handshake cannot keep Control out. A Start carries the keys
/// of up to 1,024 packs; a body is read only after Control's certificate was accepted.
const RPC_LIMITS: ortam_pki::Limits = ortam_pki::Limits {
    connections: 512,
    connections_per_source: 256,
    handshake: Duration::from_secs(10),
    header_read: Duration::from_secs(30),
    body_read: Duration::from_secs(30),
    body_bytes: 32 * 1024 * 1024,
};
const MAX_OUTPUT_READ_BYTES: usize = 1024 * 1024; // 1 MiB cap on single output read
/// A heartbeat reports the open SSH sessions it asked for, and what a VM did, at most this long
/// before it is sent.
const SSH_SESSIONS_MAX_AGE: Duration = Duration::from_secs(5);
/// How long a heartbeat counts a login handed to `ortam-ssh` as an open session, until
/// `ortam-ssh` lists it: two answers of `ortam-ssh` that may each be this old.
const LOGIN_SHOWN_AS_OPEN: Duration = Duration::from_secs(2 * SSH_SESSIONS_MAX_AGE.as_secs() + 5);

fn decode_key_hex(s: &str) -> Result<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("pack key must be exactly 64 ASCII hex chars");
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)?;
    }
    Ok(out)
}

#[derive(Debug)]
enum OpErr {
    Conflict(String),
    /// Definite pre-boot / confirmed-cleaned-up Start failure (HTTP 422): Control may safely
    /// close the Starting activation and revert to Stopped because NO VMM is running!
    StartRejected(anyhow::Error),
    /// A Start refused before boot and before any disk work because every VM slot is taken (HTTP 429).
    NoVmSlot(anyhow::Error),
    /// A Start refused before boot for what is not there yet (HTTP 503: why, as
    /// `ortam_proto::NodeTryLater` says it): it may be asked for again in about so many seconds.
    Later(&'static str, u64),
    /// Ambiguous / unexpected error (HTTP 500): e.g. failed `stop_systemd_unit` where VMM may
    /// still be running — Control MUST keep the activation open for heartbeat reconciliation!
    Other(anyhow::Error),
}

impl From<anyhow::Error> for OpErr {
    fn from(e: anyhow::Error) -> Self {
        Self::Other(e)
    }
}

impl From<std::io::Error> for OpErr {
    fn from(e: std::io::Error) -> Self {
        Self::Other(e.into())
    }
}

impl From<tokio::task::JoinError> for OpErr {
    fn from(e: tokio::task::JoinError) -> Self {
        Self::Other(e.into())
    }
}

/// The seconds to wait that an error carries if the room it lacks is being wiped.
fn clearing(e: &anyhow::Error) -> Option<u64> {
    e.chain().find_map(|cause| cause.downcast_ref::<volumes::SpaceBeingCleared>()).map(|clearing| clearing.0)
}

impl OpErr {
    fn into_http(self) -> (StatusCode, Json<serde_json::Value>) {
        match self {
            Self::Conflict(msg) => err_resp(StatusCode::CONFLICT, msg),
            Self::StartRejected(e) => err_resp(StatusCode::UNPROCESSABLE_ENTITY, format!("{e:#}")),
            Self::NoVmSlot(e) => err_resp(StatusCode::TOO_MANY_REQUESTS, format!("{e:#}")),
            Self::Later(why, retry_after_secs) => {
                let later = ortam_proto::NodeTryLater { error: why.into(), retry_after_secs };
                (StatusCode::SERVICE_UNAVAILABLE, Json(serde_json::to_value(later).expect("plain JSON")))
            }
            Self::Other(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")),
        }
    }
}

#[derive(clap::Subcommand, Clone)]
enum Command {
    /// Enrolls this server as a node, once, with a token from `ortam-control node-token`.
    /// Run it again with a new token when the certificate expired or the node was revoked.
    Join(identity::JoinArgs),
    /// Prints the address Control calls this node at, as enrolled (`node-token --rpc-addr`).
    Enrollment(identity::EnrollmentArgs),
    /// What a node set up on this host for its Sandboxes' network.
    #[command(subcommand)]
    Network(net::NetworkCommand),
}

#[derive(Parser)]
#[command(args_conflicts_with_subcommands = true)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    #[command(flatten)]
    serve: Option<Args>,
}

/// What the node needs to serve.
#[derive(clap::Args, Clone)]
struct Args {
    /// The id this server enrolled under.
    #[arg(long)]
    node_id: String,
    #[arg(long, default_value = "127.0.0.1:9101")]
    listen: String,
    /// Where `ortam-node join` stored this node's key and certificate.
    #[arg(long)]
    identity_dir: PathBuf,
    /// The Unix socket this node listens on for the local `ortam-ssh` (its `--node-socket`).
    #[arg(long, default_value = "/run/ortam/node.sock")]
    node_socket: PathBuf,
    /// The local `ortam-ssh`'s Unix socket (its `--admin-socket`).
    #[arg(long, default_value = "/run/ortam-ssh/ssh.sock")]
    ssh_socket: PathBuf,
    /// The user the local `ortam-ssh` runs as. Besides root, nobody else gets an answer on
    /// the node's socket.
    #[arg(long, default_value = "ortam-ssh")]
    ssh_user: String,
    #[arg(long)]
    ssh_host_pubkey_path: Option<PathBuf>,
    #[arg(long)]
    ssh_host_cert_path: Option<PathBuf>,
    /// Control's internal listener, `https://host:port`.
    #[arg(long, env = "ORTAM_CONTROL_URL")]
    control_url: String,
    /// The node's own volume group: lower-case letters, digits and `_`.
    #[arg(long, default_value = "ortam_vg")]
    vg: String,
    /// How many saves of running disks go on at once, each in a volume of its own (ADR 0025).
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u8).range(1..=4))]
    lanes: u8,
    /// The first of this node's VM slots (1.5 per online CPU). A slot gives a VM its interface
    /// (`otap<n>`), its address, its vsock CID and its user; two nodes on one host need bases at
    /// least one node's slots apart.
    #[arg(long, default_value_t = 170)]
    tap_base_idx: u32,
    /// The interface Sandbox traffic leaves through. Default: the one of the default route.
    #[arg(long)]
    egress_interface: Option<String>,
    #[arg(long)]
    state_dir: PathBuf,
    /// Where the node keeps the kernels it downloaded. A directory of this node alone: two
    /// nodes on one host must not share it. Default: `kernels` in the state directory.
    #[arg(long)]
    kernel_dir: Option<PathBuf>,
    #[arg(long, default_value = "/usr/local/bin/cloud-hypervisor")]
    ch_bin: PathBuf,
    /// The `ortam-guest` every VM this node starts runs. Default: `ortam-guest` next to this
    /// program.
    #[arg(long)]
    guest_bin: Option<PathBuf>,
    /// The most a VM reads and writes on its disks, in MiB per second. 0: no limit.
    #[arg(long, default_value_t = 150, value_parser = clap::value_parser!(u64).range(0..=1_000_000))]
    disk_mib_per_sec: u64,
    /// The most I/O operations a VM does on its disks per second. 0: no limit.
    #[arg(long, default_value_t = 3000, value_parser = clap::value_parser!(u64).range(0..=10_000_000))]
    disk_iops: u64,
}

impl Args {
    fn disk_limits(&self) -> vm::DiskLimits {
        vm::DiskLimits {
            mib_per_sec: self.disk_mib_per_sec,
            iops: self.disk_iops,
        }
    }
}

#[derive(Clone)]
struct NodeState {
    args: Args,
    /// The node's volume group (ADR 0025).
    volumes: Volumes,
    records: Records,
    volume_bases: Arc<VolumeBases>,
    /// Two disks are filled at a time.
    fills: Arc<tokio::sync::Semaphore>,
    /// One disk is read whole at a time, a Stop's first.
    compares: turns::Turns,
    /// The volumes compares are reading (`disks::Readers`).
    readers: Arc<disks::Readers>,
    bases: Bases,
    /// The kernels VMs boot (ADR 0017), fetched and verified like base images.
    kernels: Bases,
    kernel_dir: Arc<kernel::KernelDir>,
    /// The guest program every VM boots, from the node and not from the Sandbox's disk.
    guest: Arc<guest::GuestImage>,
    /// Credential-free HTTP client used exclusively with Control-signed short-lived presigned
    /// PUT/GET links (Decision 3: compute nodes hold ZERO S3 credentials!).
    presigned: PresignedHttpClient,
    identity: Arc<NodeIdentity>,
    control: ControlClient,
    /// HTTP over the local `ortam-ssh`'s Unix socket.
    ssh: reqwest::Client,
    running_vms: Arc<Mutex<BTreeMap<Uuid, PersistedVm>>>,
    slots: Arc<Mutex<SlotAllocator>>,
    network: Arc<Mutex<net::Network>>,
    /// Why the node cannot enforce its Sandbox network table, while it cannot.
    network_fault: Arc<Mutex<Option<String>>>,
    /// The cluster's endpoints the network table keeps Sandboxes from.
    cluster: net::Cluster,
    executions: ExecMap,
    spools: Arc<spool::Spools>,
    sandbox_locks: Arc<Mutex<BTreeMap<Uuid, Arc<AsyncMutex<()>>>>>,
    autosaves: AutosaveSlots,
    /// The marks of running disks and the lanes that save them (ADR 0025).
    saves: Arc<save::Saves>,
    /// When this node last handed an SSH login to each Sandbox's VM, noted before it looks
    /// whether a Stop has begun. An idle Stop looks here after it has journaled Stopping, so a
    /// login and an idle Stop never both go ahead.
    login_handoffs: Arc<Mutex<BTreeMap<Uuid, Instant>>>,
    /// How far each Start under way is, for the heartbeat.
    starts: Arc<progress::Starts>,
    /// Each running VM's counter readings of the last minute, and its cgroup. Memory only:
    /// after a node restart nothing is known for a minute.
    activity: Arc<Mutex<BTreeMap<Uuid, VmActivity>>>,
    /// Control's clock from its newest heartbeat answer, echoed with "unwritten" reports.
    control_time: Arc<Mutex<Option<chrono::DateTime<Utc>>>>,
    /// The same, with when the heartbeat it answered was sent: Control's clock now is at most
    /// that time plus what has passed since (`control_now_at_most`).
    control_clock: Arc<Mutex<Option<(chrono::DateTime<Utc>, Instant)>>>,
    acked_revocations: Arc<Mutex<Vec<Uuid>>>,
    /// Fsync-persisted monotonic `cluster_epoch` observed from Control heartbeats (Decision 2).
    observed_cluster_epoch: Arc<AtomicI64>,
    /// Fsync-persisted random `barrier_token` observed from Control (immediately fences old RPCs).
    observed_barrier_token: Arc<Mutex<Option<Uuid>>>,
    /// Fsync-persisted `barrier_token` acknowledged ONLY AFTER all VMs stopped for this fence!
    acked_barrier_token: Arc<Mutex<Option<Uuid>>>,
    /// A quarantine of the local disks may be due that the persisted fence does not show: from
    /// the start of an enrollment Control has not answered for (`NodeIdentity::trusted`) until an
    /// answer asks for none; from an answer that asks for the quarantine after a new enrollment
    /// until a pass has done it in full; from a restore fence the node could not persist until it
    /// is persisted.
    quarantine_due: Arc<AtomicBool>,
    /// Whether this enrollment's trust by Control is on the drive (`NodeIdentity::trust`).
    enrollment_trusted: Arc<AtomicBool>,
    /// The visits of the restore fence's passes under way (`FENCE_VISITS_OUTSTANDING`).
    fence_visits: Arc<tokio::sync::Semaphore>,
    /// A shutdown of the server, once one has begun.
    shutdown: Arc<shutdown::Shutdown>,
}

#[derive(Default)]
struct VmActivity {
    control_group: Option<String>,
    window: activity::Window,
}

#[derive(Debug, Clone, serde::Serialize, Deserialize)]
struct PersistedClusterEpoch {
    observed_cluster_epoch: i64,
    #[serde(default)]
    observed_barrier_token: Option<Uuid>,
    #[serde(default)]
    acked_barrier_token: Option<Uuid>,
}

impl NodeState {
    fn sandbox_lock(&self, id: Uuid) -> Arc<AsyncMutex<()>> {
        self.sandbox_locks
            .lock()
            .unwrap()
            .entry(id)
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    }

    fn vms_dir(&self) -> PathBuf {
        self.args.state_dir.join("vms")
    }
    fn journals_dir(&self) -> PathBuf {
        self.args.state_dir.join("journals")
    }
    fn runs_dir(&self) -> PathBuf {
        self.args.state_dir.join("runs")
    }
    #[cfg(test)]
    fn output_dir(&self) -> PathBuf {
        self.args.state_dir.join("output")
    }
    fn cluster_epoch_path(&self) -> PathBuf {
        self.args.state_dir.join("cluster_epoch.json")
    }

    fn persist_observed_cluster_state(
        &self,
        new_epoch: i64,
        new_token: Option<Uuid>,
        mark_acked: bool,
    ) -> Result<(i64, Option<Uuid>, Option<Uuid>)> {
        let mut tok_guard = self.observed_barrier_token.lock().unwrap();
        let mut ack_guard = self.acked_barrier_token.lock().unwrap();
        let cur_ep = self.observed_cluster_epoch.load(Ordering::SeqCst);
        // Blind R8 P2-2: Never let a stale lower `new_epoch` mark a higher epoch's token acked!
        if new_epoch < cur_ep {
            return Ok((cur_ep, *tok_guard, *ack_guard));
        }
        let eff_ep = cur_ep.max(new_epoch);
        let eff_tok = if new_epoch >= cur_ep && new_token.is_some() {
            new_token
        } else {
            *tok_guard
        };
        let eff_ack = if mark_acked { eff_tok } else { *ack_guard };
        if eff_ep == cur_ep && eff_tok == *tok_guard && eff_ack == *ack_guard {
            return Ok((cur_ep, *tok_guard, *ack_guard));
        }
        write_json_atomic_fsync(
            &self.cluster_epoch_path(),
            &PersistedClusterEpoch {
                observed_cluster_epoch: eff_ep,
                observed_barrier_token: eff_tok,
                acked_barrier_token: eff_ack,
            },
        )?;
        self.observed_cluster_epoch.store(eff_ep, Ordering::SeqCst);
        *tok_guard = eff_tok;
        *ack_guard = eff_ack;
        Ok((eff_ep, eff_tok, eff_ack))
    }

    fn verify_rpc_cluster_fence(
        &self,
        op: &str,
        sandbox_id: Uuid,
        req_epoch: i64,
        req_token: Option<Uuid>,
    ) -> std::result::Result<(), OpErr> {
        if req_epoch < 0 {
            return Err(OpErr::Conflict(format!(
                "invalid negative {op} cluster_epoch {req_epoch} for {sandbox_id}"
            )));
        }
        // Blind R6 P1-5: Read `(observed_barrier_token, observed_cluster_epoch)` atomically under
        // `observed_barrier_token`'s mutex (the same lock `persist_observed_cluster_state` holds
        // across both updates) so epoch transitions NEVER produce a torn `(new_epoch, old_tok)` pair!
        // Whether a quarantine is pending, from the same look.
        let (node_tok, node_epoch, pending) = {
            let tok_g = self.observed_barrier_token.lock().unwrap();
            let ack_g = self.acked_barrier_token.lock().unwrap();
            let ep = self.observed_cluster_epoch.load(Ordering::SeqCst);
            (*tok_g, ep, *tok_g != *ack_g || self.quarantine_due.load(Ordering::SeqCst))
        };
        if node_epoch > 0 && req_epoch < node_epoch {
            return Err(OpErr::Conflict(format!(
                "stale {op} cluster_epoch for {sandbox_id}: requested {req_epoch} < node observed_cluster_epoch {node_epoch}"
            )));
        }
        if let Some(expected_tok) = node_tok {
            if req_epoch == node_epoch && req_token != Some(expected_tok) {
                return Err(OpErr::Conflict(format!(
                    "stale {op} barrier_token for {sandbox_id} at epoch {node_epoch}: token mismatch"
                )));
            }
        }
        if pending {
            return Err(OpErr::Conflict(format!(
                "{op} for {sandbox_id} refused: this node has not yet moved every local disk into quarantine"
            )));
        }
        Ok(())
    }

    /// A quarantine of every local disk is under way and not finished: of a restore fence this
    /// node persisted and has not acked yet, or one `quarantine_due` says may be due. Until it is
    /// finished the node's fence refuses every request about a Sandbox, so nothing begins on a
    /// disk the quarantine is for and no save of one records.
    fn quarantine_pending(&self) -> bool {
        let observed = self.observed_barrier_token.lock().unwrap();
        let acked = self.acked_barrier_token.lock().unwrap();
        *observed != *acked || self.quarantine_due.load(Ordering::SeqCst)
    }

    fn short_id(id: Uuid) -> String {
        id.simple().to_string()[..12].to_owned()
    }
    fn unit_name(&self, id: Uuid) -> String {
        format!("ortam-vm-{}-{}.service", self.args.vg, Self::short_id(id))
    }

    fn read_journal(&self, id: Uuid) -> Result<Option<SandboxJournal>> {
        read_sandbox_journal(&self.journals_dir(), id)
    }

    fn write_journal(&self, j: &SandboxJournal) -> Result<()> {
        write_sandbox_journal(&self.journals_dir(), j)
    }

    fn write_vm_meta(&self, vm: &PersistedVm) -> Result<()> {
        let p = self.vms_dir().join(format!("{}.json", vm.sandbox_id));
        write_json_atomic_fsync(&p, vm)
    }

    fn remove_vm_meta(&self, id: Uuid) {
        let _ = std::fs::remove_file(self.vms_dir().join(format!("{id}.json")));
    }

    /// Downloads and authenticates an S3 manifest using Control's short-lived presigned GET link
    /// (Decision 3: ZERO S3 keys on compute nodes, and URLs are never logged!).
    /// What it downloads counts for `moved` (a save's clock: a manifest downloaded is progress).
    async fn fetch_and_open_manifest(
        &self,
        mref: &ManifestRef,
        base: &BaseRef,
        moved: &save_clock::Moved,
    ) -> Result<RootManifest> {
        let key = decode_key_hex(&mref.key_hex).context("invalid ManifestRef key_hex")?;
        let bytes = self
            .presigned
            .get_url(&mref.get_url)
            .await
            .with_context(|| format!("download presigned manifest {}", mref.s3_key))?;
        moved.add(bytes.len() as u64);
        ortam_storage::open_manifest(
            &bytes,
            &mref.sha256_hex,
            mref.manifest_id,
            base,
            &key,
            usize::try_from(mref.disk_bytes / ortam_proto::GRANULE_BYTES)?,
        )
    }

    /// Compresses and encrypts a new manifest, asks Control for a create-only PUT link
    /// (`If-None-Match: *`) signed for its exact size (Decision 3), and uploads it.
    async fn seal_and_upload_manifest(
        &self,
        op: Operation,
        manifest: &RootManifest,
        manifest_id: Uuid,
        target_key_hex: &str,
    ) -> Result<UploadedManifestStats> {
        let key = decode_key_hex(target_key_hex).context("invalid target_manifest_key_hex")?;
        let (sealed_bytes, stats) =
            ortam_storage::seal_manifest(manifest, manifest_id, &key)?;
        let req = PresignManifestPutReq {
            sandbox_id: op.sandbox_id,
            generation: op.generation,
            op_id: op.op_id,
            manifest_id,
            size_bytes: sealed_bytes.len() as u64,
        };
        let asked: Asked<PresignManifestPutResp> =
            self.ask_for_links(&op, "/internal/v1/uploads/presign-manifest", &req).await?;
        let length = sealed_bytes.len() as u64;
        self.put_manifest(&asked.links.link, asked.at, sealed_bytes).await?;
        if let Some(clock) = &op.clock {
            clock.moved().add(length);
        }
        Ok(stats)
    }

    /// Uploads a sealed manifest through `link`, asked for at `asked_at`. A failed attempt is
    /// retried only while the link is still fresh.
    async fn put_manifest(&self, link: &PresignedUploadLink, asked_at: Instant, sealed: bytes::Bytes) -> Result<()> {
        let fresh_until = link_fresh_until(link, asked_at, Instant::now());
        self.presigned
            .put_create_only_link_until(link, sealed, Some(fresh_until))
            .await
            .with_context(|| format!("upload sealed manifest {}", link.key))?;
        Ok(())
    }

    /// The files to boot kernel `version` from, downloaded and verified first if this node
    /// does not hold it. A copy recorded under a hash other than `registered_sha256` is refused.
    async fn ensure_kernel(&self, version: &str, registered_sha256: &str) -> Result<kernel::BootFiles> {
        self.kernels.ensure(version, Some(registered_sha256), || self.base_link(version.to_owned())).await?;
        Ok(self.kernel_dir.boot_files(version, &self.guest.path))
    }

    /// Asks Control where the archive of base image or kernel `version` is.
    async fn base_link(&self, version: String) -> Result<BaseLinkResp> {
        let resp = self.control.post("/internal/v1/bases/link").json(&BaseLinkReq { version }).send().await?;
        if !resp.status().is_success() {
            let status = resp.status();
            bail!("Control answered {status}: {}", resp.text().await.unwrap_or_default());
        }
        Ok(resp.json::<BaseLinkResp>().await?)
    }

    /// The local volume holding base image `version`, downloaded and verified first if this
    /// node does not hold it. A copy recorded under a hash other than `registered_sha256` is
    /// refused.
    async fn ensure_base(&self, version: &str, registered_sha256: Option<&str>) -> Result<()> {
        self.bases.ensure(version, registered_sha256, || self.base_link(version.to_owned())).await
    }

    /// Uploads `snap_lv` to S3 exclusively via Control-signed create-only presigned PUT links,
    /// asked for a batch of sealed objects at a time (`/internal/v1/uploads/presign-batch` —
    /// Decision 3). Safe to run WITHOUT holding `sandbox_lock` because `snap_lv` is immutable.
    #[allow(clippy::too_many_arguments)]
    async fn upload_snapshot_delta(
        &self,
        op: Operation,
        source: Arc<dyn SlotSource>,
        base: &BaseRef,
        plan: SavePlan,
        eff_prev: Option<&RootManifest>,
        target_pack_id: Uuid,
        target_pack_chunks_per_object: u32,
        target_pack_key_hex: &str,
    ) -> Result<ortam_storage::UploadResult> {
        let key = decode_key_hex(target_pack_key_hex)
            .context("invalid Control-assigned target_pack_key_hex")?;
        let st = self.clone();
        // Each object stored is progress of the save, also once it reads nothing more.
        let moved = op.clock.as_ref().map(|clock| clock.moved().clone()).unwrap_or_default();
        let uploaded_one: Arc<dyn Fn(u64) + Send + Sync> = Arc::new(move |bytes| moved.add(bytes));

        PackUploader::upload_telling(
            self.presigned.clone(),
            source,
            base,
            plan,
            eff_prev,
            target_pack_id,
            target_pack_chunks_per_object,
            key,
            uploaded_one,
            move |first_object_index, sizes| {
                let (st, op) = (st.clone(), op.clone());
                Box::pin(async move {
                    let req = PresignUploadBatchReq {
                        sandbox_id: op.sandbox_id,
                        generation: op.generation,
                        op_id: op.op_id,
                        pack_id: target_pack_id,
                        first_object_index,
                        sizes,
                    };
                    let path = "/internal/v1/uploads/presign-batch";
                    let asked: Asked<PresignUploadBatchResp> = st.ask_for_links(&op, path, &req).await?;
                    Ok(Asked { at: asked.at, links: asked.links.links })
                })
            },
        )
        .await
    }

    /// Writes what `manifest` stores onto the new disk of a Start, which reads zero, asking
    /// Control for links to the objects as it goes.
    async fn restore_disk(&self, req: &NodeStartSandboxReq, target: Arc<dyn SlotTarget>, manifest: &RootManifest) -> Result<()> {
        let restore_point_id = req.restore_point_id.context("a manifest to restore without a restore point")?;
        let op = Operation {
            name: "Start",
            sandbox_id: req.sandbox_id,
            generation: req.generation,
            op_id: restore_point_id,
            cluster_epoch: req.cluster_epoch,
            barrier_token: req.barrier_token,
            clock: None,
        };
        let st = self.clone();
        let ask = move |objects| {
            let (st, op) = (st.clone(), op.clone());
            let req = PresignRestoreReq {
                sandbox_id: op.sandbox_id,
                cluster_epoch: op.cluster_epoch,
                generation: op.generation,
                restore_point_id,
                objects,
            };
            let path = "/internal/v1/restores/presign-objects";
            Box::pin(async move { st.ask_for_links(&op, path, &req).await }) as LinksFuture<PresignRestoreResp>
        };
        let (client, holds) = (self.presigned.clone(), TargetHolds::Zeros);
        // Given up once the server begins to shut down (`disks::refused_or_stalled`).
        let shutdown = self.shutdown.clone();
        let ends = ortam_storage::Ends { stall: disks::RESTORE_STALL, given_up: Arc::new(move || shutdown.draining()) };
        DeltaRestorer::restore(client, target, holds, manifest, &req.pack_keys, ask, ends).await
    }

    /// Uploads a save: the slots of `plan` as the pack, then its manifest, which builds on
    /// `prev` or, without it, on the base image. The same for every kind of save, which gives up
    /// when its clock says so: dropped, the upload stops.
    async fn upload_capture(
        &self,
        op: Operation,
        source: Arc<dyn SlotSource>,
        plan: SavePlan,
        prev: Option<&RootManifest>,
        save: SaveTarget<'_>,
    ) -> Result<(ortam_storage::UploadResult, UploadedManifestStats)> {
        let clock = op.clock.clone().context("a save without a clock")?;
        let upload = async {
            let up = self.upload_snapshot_delta(op.clone(), source, save.base, plan, prev, save.pack_id, save.pack_chunks_per_object, save.pack_key_hex).await?;
            let m_stats = self.seal_and_upload_manifest(op, &up.manifest, save.restore_point_id, save.manifest_key_hex).await?;
            Ok((up, m_stats))
        };
        disks::give_up(&clock, upload, "the upload").await?
    }

    /// What Control allocated for a Snapshot or a save of a stopped disk.
    fn save_target<'a>(req: &'a NodeSnapshotReq, base: &'a BaseRef) -> SaveTarget<'a> {
        SaveTarget {
            base,
            prev: req.prev_manifest.as_ref(),
            pack_id: req.target_pack_id,
            pack_chunks_per_object: req.target_pack_chunks_per_object,
            pack_key_hex: &req.target_pack_key_hex,
            restore_point_id: req.target_restore_point_id,
            manifest_key_hex: &req.target_manifest_key_hex,
        }
    }

    /// Finds the cgroup of the VM's unit, which its CPU time is read from. Asked once: a VM's
    /// unit has the same name, and so the same cgroup, every run. Systemd can be slow to
    /// answer, so this is not part of a reading.
    fn find_control_group(&self, vm: &PersistedVm) {
        if self.activity.lock().unwrap().get(&vm.sandbox_id).is_some_and(|a| a.control_group.is_some()) {
            return;
        }
        let Ok(shown) = run_cmd("systemctl", &["show", "--property=ControlGroup", "--value", &vm.unit_name]) else {
            return;
        };
        let cgroup = Some(shown.trim().to_owned()).filter(|cgroup| !cgroup.is_empty());
        self.activity.lock().unwrap().entry(vm.sandbox_id).or_default().control_group = cgroup;
    }

    /// What the VM did in the last minute (`activity`), from a reading taken now. `None`
    /// until a minute of readings is there, and whenever a counter cannot be read, its
    /// cgroup among them (`find_control_group`). The heartbeat's own reading: it is kept, and
    /// the heartbeat takes one at a time.
    fn last_minute(&self, vm: &PersistedVm) -> Option<ortam_proto::VmUsage> {
        let now = self.vm_counters(vm)?;
        let at = Instant::now();
        let mut tracked = self.activity.lock().unwrap();
        tracked.entry(vm.sandbox_id).or_default().window.add((vm.cluster_epoch, vm.generation), at, now)
    }

    /// What the VM did in the minute up to now, for an idle Stop: like `last_minute`, but the
    /// reading is not kept, and a VM the heartbeat has not read yet is unknown.
    fn usage_now(&self, vm: &PersistedVm) -> Option<ortam_proto::VmUsage> {
        // Timed before the counters are read: the minute it is compared over is never shorter.
        let at = Instant::now();
        let now = self.vm_counters(vm)?;
        let tracked = self.activity.lock().unwrap();
        tracked.get(&vm.sandbox_id)?.window.usage_at((vm.cluster_epoch, vm.generation), at, now)
    }

    /// The VM's counters now, with the cgroup a heartbeat found for it.
    fn vm_counters(&self, vm: &PersistedVm) -> Option<activity::Counters> {
        let cgroup = self.activity.lock().unwrap().get(&vm.sandbox_id)?.control_group.clone()?;
        let dev = std::fs::canonicalize(self.disk_path(vm.sandbox_id)).ok()?;
        let (disk_read_bytes, disk_written_bytes) = saved::read_block_io_bytes(&Path::new("/sys/block").join(dev.file_name()?))?;
        Some(activity::Counters {
            cpu_usec: activity::cpu_usec(&cgroup)?,
            net_bytes: activity::net_bytes(vm.isolated, &vm.tap_name)?,
            disk_read_bytes,
            disk_written_bytes,
        })
    }

    /// Whether this node handed an SSH login to the Sandbox's VM in the last minute.
    fn login_handed_over_lately(&self, sandbox_id: Uuid) -> bool {
        self.login_handed_over_within(sandbox_id, activity::WINDOW)
    }

    /// Whether this node handed an SSH login to the Sandbox's VM less than `ago` ago.
    fn login_handed_over_within(&self, sandbox_id: Uuid, ago: Duration) -> bool {
        self.login_handoffs.lock().unwrap().get(&sandbox_id).is_some_and(|at| at.elapsed() < ago)
    }

    /// A restore fence's: every save of the Sandbox gives up, whatever its run. The caller holds the
    /// Sandbox's lock.
    fn stop_cancels_saves(&self, sandbox_id: Uuid) {
        self.autosaves.cancel(sandbox_id);
    }

    /// The disk's save is cancelled (one of a run at most `bound`; any, without one) and lets go
    /// of the disk: `true` once its slot is free and its marks are let go of, which this waits for
    /// at most `patience` in all; from then on nothing reads the disk for a save of it. `false`: a
    /// save of a newer run is in flight, or a copy or read of the save is still under way (a drive
    /// that does not answer), and the disk must not be given up yet. The caller holds the
    /// Sandbox's lock, so no save claims the slot meanwhile.
    pub(crate) async fn let_go_of_marks(&self, sandbox_id: Uuid, bound: Option<(i64, i64)>, patience: Duration) -> Result<bool> {
        let until = tokio::time::Instant::now() + patience;
        if let Some(bound) = bound {
            if self.autosaves.in_flight(sandbox_id).is_some_and(|(_, of, cancelled)| of > bound && !cancelled) {
                return Ok(false);
            }
            self.autosaves.cancel_at_most(sandbox_id, bound);
        } else {
            self.autosaves.cancel(sandbox_id);
        }
        // With no patience (a reaped VM's), its marks are let go of if nothing holds them now.
        if !patience.is_zero() && !self.autosaves.wait_free(sandbox_id, until).await {
            return Ok(false);
        }
        let (saves, left) = (self.saves.clone(), until.saturating_duration_since(tokio::time::Instant::now()));
        tokio::task::spawn_blocking(move || saves.forget(sandbox_id, left)).await?
    }

    /// The Sandboxes with an open SSH session, as `ortam-ssh` says. `None` when it did not
    /// answer: nothing is known then.
    async fn ssh_sessions(&self) -> Option<Vec<Uuid>> {
        let answer = self.ssh.get(local::url(local::SSH_ACTIVE)).send().await.ok()?;
        if !answer.status().is_success() {
            return None;
        }
        let body = answer.json::<serde_json::Value>().await.ok()?;
        serde_json::from_value(body["connected_sandboxes"].clone()).ok()
    }
}

/// The one gate in front of the node's RPC listener: the caller must hold Control's
/// certificate. The TLS layer already required some certificate from the cluster CA; another
/// node's certificate is one too, and is refused here.
async fn require_control(req: Request, next: Next) -> Result<Response, (StatusCode, Json<serde_json::Value>)> {
    let caller = req
        .extensions()
        .get::<ortam_pki::Peer>()
        .and_then(|peer| peer.cert.as_deref())
        // The handshake checked the dates once; a connection can outlive them.
        .filter(|cert| !cert.expired())
        .map(|cert| cert.name.as_str());
    if caller != Some(ortam_pki::CONTROL_NAME) {
        warn!(
            event = "internal_auth_failure",
            reason = "not_control",
            caller = caller.unwrap_or(""),
            path = req.uri().path(),
        );
        return Err(err_resp(StatusCode::FORBIDDEN, "only Control may call a node"));
    }
    // A Control this node does not work with may send requests it does not understand.
    let protocol = ortam_pki::sender_protocol(req.headers())
        .and_then(|control| ortam_proto::protocol::control_and_node_work_together(control, ortam_proto::protocol::PROTOCOL));
    if let Err(refusal) = protocol {
        warn!(event = "control_protocol_refused", path = req.uri().path(), "{refusal}");
        return Err(err_resp(StatusCode::PRECONDITION_FAILED, refusal));
    }
    Ok(next.run(req).await)
}

/// Asks Control, under the node's certificate, what the local `ortam-ssh` wants to know.
/// An answer that is not a success is an error, never "allowed".
async fn ask_control_for_ssh<Resp: serde::de::DeserializeOwned>(request: identity::ControlRequest) -> Result<Resp, String> {
    let resp = request.send().await.map_err(|e| format!("Control is unreachable: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("Control answered {status}"));
    }
    resp.json().await.map_err(|e| format!("unreadable answer from Control: {e}"))
}

/// How long connecting an allowed SSH key to its Sandbox's guest agent may take.
const SSH_GUEST_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Answers the local `ortam-ssh` (`local::NodeRequest`). Whether a key may connect is
/// Control's decision. For an allowed key the node opens the connection to the Sandbox's guest
/// agent and hands it over with the answer: `ortam-ssh` gets into the Sandboxes Control
/// allowed it into, one connection per login, and has no way into any other.
async fn answer_ssh(st: &NodeState, request: local::NodeRequest) -> local::NodeAnswer {
    fn to_json(value: impl serde::Serialize) -> Result<serde_json::Value, String> {
        serde_json::to_value(value).map_err(|e| e.to_string())
    }
    match request {
        // The checks of open sessions are short and many. They have turns of their own, so
        // that they never wait behind logins that wait for a Start.
        local::NodeRequest::SshVerify(req) => {
            let ask = st.control.for_ssh_checks().post("/internal/v1/ssh/verify").json(&req);
            let answer: SshVerifySessionResp = ask_control_for_ssh(ask).await?;
            Ok((to_json(answer)?, None))
        }
        // A key offered at a login takes a login turn, like the login itself: clients that
        // never log in wait behind each other, not in front of the checks of open sessions.
        local::NodeRequest::SshCheckKey(req) => {
            let ask = st.control.for_ssh_logins().post("/internal/v1/ssh/verify").json(&req);
            let answer: SshVerifySessionResp = ask_control_for_ssh(ask).await?;
            Ok((to_json(answer)?, None))
        }
        // A login to a Stopped Sandbox makes Control start it, and Control answers when the
        // Start is done: the question may take as long as a Start may. A login to a Sandbox
        // that runs here is answered at once, and never waits behind those.
        local::NodeRequest::SshAuthorize(req) => {
            let ask = |control: identity::ControlClient| control.post("/internal/v1/ssh/authorize").json(&req);
            let runs_here = st.running_vms.lock().unwrap().contains_key(&req.sandbox_id);
            let answer: SshAuthorizeResp = if runs_here {
                // If the Sandbox stopped meanwhile and Control starts it, the login fails
                // after the usual few seconds and its turn is free again; the Start goes on.
                ask_control_for_ssh(ask(st.control.for_ssh_logins())).await?
            } else {
                let refuse = |reason: &str| {
                    let refused = local::SshAuthorized { allowed: false, reason: Some(reason.into()), restored_from_backup_at: None };
                    Ok((to_json(refused)?, None))
                };
                // One limit for both questions to Control, inside the time `ortam-ssh` waits
                // (`local::SSH_AUTHORIZE_LIMIT`).
                let limit = Duration::from_secs(ortam_proto::START_ANSWERED_WITHIN_SECS + 15);
                let until = tokio::time::Instant::now() + limit;
                let late = || format!("Control did not answer the login within {limit:?}");
                // Anyone can present some key. Only a key Control lets into a Sandbox of this
                // node takes one of the few turns a Start may hold; the check is short.
                let check = ortam_proto::SshVerifySessionReq { sandbox_id: req.sandbox_id, key_fingerprint: req.key_fingerprint.clone() };
                let checking = ask_control_for_ssh(st.control.for_ssh_logins().post("/internal/v1/ssh/verify").json(&check));
                let checked: SshVerifySessionResp = tokio::time::timeout_at(until, checking).await.map_err(|_| late())??;
                if !checked.valid {
                    return refuse("unauthorized key, or the Sandbox is not on this server");
                }
                // No turn free: refused at once.
                let left = until.saturating_duration_since(tokio::time::Instant::now());
                let sent = tokio::time::timeout_at(until, ask(st.control.for_ssh_starts()).timeout(left).send())
                    .await
                    .map_err(|_| late())?;
                let resp = match sent {
                    Err(e) if e.is::<identity::NoTurnFree>() => return refuse(identity::SSH_STARTS_BUSY),
                    sent => sent.map_err(|e| format!("Control is unreachable: {e}"))?,
                };
                if !resp.status().is_success() {
                    return Err(format!("Control answered {}", resp.status()));
                }
                resp.json().await.map_err(|e| format!("unreadable answer from Control: {e}"))?
            };
            let mut authorized = local::SshAuthorized {
                allowed: answer.allowed,
                reason: answer.reason,
                restored_from_backup_at: answer.restored_from_backup_at,
            };
            if !authorized.allowed {
                return Ok((to_json(authorized)?, None));
            }
            // The VM the login is for is the one this node runs for the Sandbox, and the one
            // Control means: Control names the socket of the activation it allowed the login
            // into. With another activation here (a Stop and Start in between), nothing is
            // handed over.
            let running = st.running_vms.lock().unwrap().get(&req.sandbox_id).cloned();
            let vm = match running {
                Some(vm) if answer.vsock_socket.as_deref() == Some(vm.vsock_socket.as_str()) => vm,
                found => {
                    authorized.allowed = false;
                    authorized.reason = Some(
                        match found {
                            Some(_) => "the Sandbox's VM on this node is not the one Control allowed the login into",
                            None => "the Sandbox is not running on this node",
                        }
                        .into(),
                    );
                    return Ok((to_json(authorized)?, None));
                }
            };
            // Noted first, then the journal read: an idle Stop journals Stopping first, then
            // reads this. Either it sees this login, or this login sees its Stopping.
            st.login_handoffs.lock().unwrap().insert(req.sandbox_id, Instant::now());
            let stopping = st.read_journal(req.sandbox_id).map_or(true, |j| j.is_some_and(|j| j.active_phase == JournalPhase::Stopping));
            if stopping {
                authorized.allowed = false;
                authorized.reason = Some("the Sandbox is being stopped".into());
                return Ok((to_json(authorized)?, None));
            }
            let guest = tokio::time::timeout(SSH_GUEST_CONNECT_TIMEOUT, vm.vsock().connect_guest())
                .await
                .map_err(|_| format!("connecting to the guest timed out after {SSH_GUEST_CONNECT_TIMEOUT:?}"))?
                .map_err(|e| format!("connecting to the guest failed: {e:#}"))?;
            let guest = OwnedFd::from(guest.into_std().map_err(|e| e.to_string())?);
            // Noted again as it goes to `ortam-ssh`: the heartbeat counts the session as open
            // until `ortam-ssh` lists it.
            st.login_handoffs.lock().unwrap().insert(req.sandbox_id, Instant::now());
            Ok((to_json(authorized)?, Some(guest)))
        }
    }
}

/// Serves the node's socket for the local `ortam-ssh`: one request per connection.
async fn serve_ssh(st: NodeState, listener: local::Listener) {
    // A bound on what a misbehaving `ortam-ssh` can make the node hold open at once; it
    // serves at most 256 SSH connections itself.
    let turns = Arc::new(tokio::sync::Semaphore::new(512));
    loop {
        let Ok(turn) = turns.clone().acquire_owned().await else {
            return;
        };
        match listener.accept().await {
            Ok(stream) => {
                let st = st.clone();
                tokio::spawn(async move {
                    if let Err(e) = local::answer(stream, |request| answer_ssh(&st, request)).await {
                        debug!("a request of ortam-ssh was not answered: {e}");
                    }
                    drop(turn);
                });
            }
            Err(e) => {
                warn!("accepting on the node socket failed: {e}");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

/// Control revokes an SSH key: hand it to the local `ortam-ssh`, which closes the sessions.
async fn api_revoke_ssh(
    State(st): State<NodeState>,
    Json(req): Json<RevokeSshReq>,
) -> Result<Json<RevokeSshResp>, (StatusCode, Json<serde_json::Value>)> {
    let unreachable = |e: reqwest::Error| err_resp(StatusCode::BAD_GATEWAY, format!("ortam-ssh is unreachable: {e}"));
    let resp = st
        .ssh
        .post(local::url(local::SSH_REVOKE))
        .json(&req)
        .send()
        .await
        .map_err(unreachable)?
        .error_for_status()
        .map_err(unreachable)?;
    Ok(Json(resp.json().await.map_err(unreachable)?))
}

/// Gives back what the host holds for a VM that is gone: its interface, and its user's hold
/// on the disk. No process runs as that user from here until the slot's next VM starts.
fn free_slot(tap: &str) {
    delete_tap(tap);
    let taken_back = match net::slot_of_tap(tap) {
        Some(slot_idx) => jail::take_back_disks(jail::vm_uid(slot_idx)),
        None => Err(anyhow::anyhow!("{tap} is not the interface of a slot")),
    };
    if let Err(e) = taken_back {
        warn!(tap, "a stopped VM's user may still own a disk; it is taken back before the slot's next VM starts: {e:#}");
    }
}

/// How long a VM that was just launched has until its guest agent answers.
const GUEST_READY_WITHIN: Duration = Duration::from_secs(45);

/// Waits until the guest agent of a VM that was just launched answers a ping, at most `limit`,
/// and checks that this node serves the agent's protocol.
async fn wait_for_guest(vsock: vm::VmSocket<'_>, limit: Duration) -> Result<()> {
    let deadline = Instant::now() + limit;
    let mut last_error = anyhow::anyhow!("no attempt");
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            bail!("the guest agent did not answer within {} ms: {last_error:#}", limit.as_millis());
        }
        match guest_answer(vsock, &GuestReq::Ping, left.min(Duration::from_secs(2))).await {
            // An answer this node cannot read does not get better by asking again.
            Ok(frame) => match frame.decode_control::<GuestResp>() {
                Ok(GuestResp::Pong { protocol, .. }) => {
                    return ortam_proto::protocol::node_serves_guest(protocol).map_err(anyhow::Error::msg);
                }
                Ok(other) => bail!("the guest agent answered a ping with {other:?}"),
                Err(e) => bail!(
                    "the guest agent answered a ping in a form this node does not read, so it speaks a \
                     protocol this node does not serve: {e:#}"
                ),
            },
            Err(e) => {
                last_error = e;
                tokio::time::sleep(Duration::from_millis(100).min(left)).await;
            }
        }
    }
}

/// Sends `req` to the guest agent on a connection of its own and returns its first frame.
async fn guest_answer(vsock: vm::VmSocket<'_>, req: &GuestReq, timeout: Duration) -> Result<Frame> {
    tokio::time::timeout(timeout, async {
        let mut s = vsock.connect_guest().await?;
        write_frame(&mut s, &Frame::control(1, req)?).await?;
        read_frame(&mut s).await?.context("guest closed stream before replying")
    })
    .await
    .context("guest RPC timed out")?
}

async fn guest_simple_rpc(vsock: vm::VmSocket<'_>, req: &GuestReq, timeout: Duration) -> Result<GuestResp> {
    guest_answer(vsock, req, timeout).await?.decode_control()
}

fn err_resp(code: StatusCode, e: impl std::fmt::Display) -> (StatusCode, Json<serde_json::Value>) {
    (code, Json(serde_json::json!({ "error": format!("{e}") })))
}

async fn api_start_sandbox(
    State(st): State<NodeState>,
    Json(req): Json<NodeStartSandboxReq>,
) -> Result<Json<NodeStartSandboxResp>, (StatusCode, Json<serde_json::Value>)> {
    // Run inside a detached task so client HTTP timeouts cannot cancel mid-boot and orphan a VM!
    let st_task = st.clone();
    let res = tokio::spawn(async move {
        // A save of the stopped disk holds the lock only to begin and to record: the Start cancels
        // it under the lock, once it goes ahead (`start_sandbox_inner`).
        let lock = st_task.sandbox_lock(req.sandbox_id);
        let _guard = lock.lock().await;
        start_sandbox_inner(&st_task, req).await
    })
    .await
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    match res {
        Ok(r) => Ok(Json(r)),
        Err(e) => Err(e.into_http()),
    }
}

/// Refuses a Start whose size makes no sense, or that would restore a disk onto a smaller one:
/// what Control asks for is admitted, and reserved, as it is.
fn check_start_size(req: &NodeStartSandboxReq) -> Result<()> {
    if req.vcpus < 1 || req.ram_mib < 1 || !(1..=ortam_proto::sizing::MOST_DISK_GIB).contains(&req.disk_gib) {
        bail!("no Sandbox has {} vCPUs, {} MiB and a disk of {} GiB", req.vcpus, req.ram_mib, req.disk_gib);
    }
    // The manifest is opened as one of a disk of at most this size (`fetch_and_open_manifest`).
    if let Some(saved) = req.restore_manifest.as_ref().filter(|saved| saved.disk_bytes > u64::from(req.disk_gib.unsigned_abs()) << 30) {
        bail!("the saved disk has {} bytes, more than the {} GiB it is to have; a disk never shrinks", saved.disk_bytes, req.disk_gib);
    }
    Ok(())
}

async fn start_sandbox_inner(
    st: &NodeState,
    req: NodeStartSandboxReq,
) -> std::result::Result<NodeStartSandboxResp, OpErr> {
    // The server shuts down: no VM begins that the shutdown would have to stop.
    if st.shutdown.draining() {
        return Err(OpErr::Later(ortam_proto::SERVER_SHUTTING_DOWN, SHUTTING_DOWN_RETRY_SECS));
    }
    // Decision 5: Fsync-persisted (cluster_epoch, barrier_token) fence rejects ANY delayed or
    // omitted-epoch pre-restore Start RPC (even across repeated restores of the same backup!).
    st.verify_rpc_cluster_fence("Start", req.sandbox_id, req.cluster_epoch, req.barrier_token)?;

    // ADR 0011 Decision 2: Fsync-backed monotonic `(epoch, generation)` pair fence (fail-closed!)
    // rejects stale & ended replays while allowing Control after `mark-restored` at `(new_epoch, 1)` cleanly!
    let req_epoch = req.cluster_epoch.max(1);
    let req_pair = (req_epoch, req.generation);
    let prev_journal = st.read_journal(req.sandbox_id)?;
    if let Some(ref j) = prev_journal {
        let ended = j.effective_ended_pair();
        if req_pair < j.highest_pair() || req_pair <= ended {
            return Err(OpErr::Conflict(format!(
                "stale Start for {}: requested {:?} (highest={:?}, ended={:?})",
                req.sandbox_id,
                req_pair,
                j.highest_pair(),
                ended
            )));
        }
        if j.active_phase == JournalPhase::Stopping && j.active_pair() == Some(req_pair) {
            // Its VM is still here, being stopped: not a Start that did not happen.
            if st.running_vms.lock().unwrap().contains_key(&req.sandbox_id) {
                return Err(OpErr::Other(anyhow::anyhow!("sandbox {} has a VM at {req_pair:?} that is being stopped", req.sandbox_id)));
            }
            return Err(OpErr::Conflict(format!(
                "refusing Start for {}: {:?} is currently Stopping",
                req.sandbox_id, req_pair
            )));
        }
    }

    if let Some(existing) = st.running_vms.lock().unwrap().get(&req.sandbox_id).cloned() {
        if (existing.cluster_epoch, existing.generation) != req_pair {
            return Err(OpErr::Conflict(format!(
                "sandbox {} already running at {:?} != requested {:?}",
                req.sandbox_id,
                (existing.cluster_epoch, existing.generation),
                req_pair
            )));
        }
        // The same Start again, of a VM that is up. One that a failed Start left (journaled
        // `Starting` or `Stopping`, stopped by the heartbeat) is not up: no definite answer.
        if prev_journal.as_ref().is_none_or(|j| j.active_phase != JournalPhase::Running || j.active_pair() != Some(req_pair)) {
            return Err(OpErr::Other(anyhow::anyhow!(
                "sandbox {} has a VM at {:?} that a Start left and that is being stopped",
                req.sandbox_id,
                req_pair
            )));
        }
        // With another size it is not the same Start, and not one that did not happen either.
        if (existing.vcpus, existing.ram_mib, existing.disk_gib) != (req.vcpus, req.ram_mib, req.disk_gib) {
            return Err(OpErr::Other(anyhow::anyhow!(
                "sandbox {} runs at {:?} with {} vCPUs, {} MiB and a disk of {} GiB, not with what was asked for",
                req.sandbox_id,
                req_pair,
                existing.vcpus,
                existing.ram_mib,
                existing.disk_gib
            )));
        }
        return Ok(NodeStartSandboxResp {
            ok: true,
            restored_from_s3: false,
            restore_ms: 0,
            boot_ms: 0,
            vsock_socket: existing.vsock_socket,
        });
    }
    // Before anything is done for it.
    check_start_size(&req).map_err(OpErr::StartRejected)?;
    if !req.isolated && !cluster_known(&st.cluster).await {
        return Err(OpErr::Later(ortam_proto::CLUSTER_ENDPOINTS_NOT_KNOWN, CLUSTER_KNOWN_WITHIN.as_secs()));
    }

    let (highest_epoch, highest_gen) = prev_journal
        .as_ref()
        .map(|j| j.highest_pair().max(req_pair))
        .unwrap_or(req_pair);
    let (prev_ended_epoch, prev_ended_gen) = prev_journal
        .as_ref()
        .map(|j| j.effective_ended_pair())
        .unwrap_or((0, 0));

    // A save of a newer run of the disk is not this Start's to end: it is stale.
    if st.autosaves.in_flight(req.sandbox_id).is_some_and(|(_, of, _)| of > req_pair) {
        return Err(OpErr::Conflict(format!("stale Start for {}: a save of a newer run of its disk is in flight", req.sandbox_id)));
    }

    // Prepare activation-unique socket paths (#2) & persist `Starting` journal BEFORE ANY blocking
    // LVM/S3 call (`lv_exists`, `thin_snapshot`, cold restore) so heartbeats IMMEDIATELY report
    // `Starting(sandbox_id, epoch, generation)` and late stale RPCs are fenced!
    let run_dir = st.runs_dir().join(NodeState::short_id(req.sandbox_id));
    let api_sock = run_dir
        .join(format!("api.e{req_epoch}.g{}.sock", req.generation))
        .to_string_lossy()
        .into_owned();
    let vsock_sock = run_dir
        .join(format!("vsock.e{req_epoch}.g{}.sock", req.generation))
        .to_string_lossy()
        .into_owned();

    // Reported with the journal's `Starting` from its first heartbeat until this Start ends.
    let under_way = st.starts.begin(req.sandbox_id, req_pair);
    let progress = under_way.progress.clone();
    if let Err(e) = st.write_journal(&SandboxJournal {
        sandbox_id: req.sandbox_id,
        highest_epoch,
        highest_generation: highest_gen,
        ended_epoch: prev_ended_epoch,
        ended_generation: prev_ended_gen,
        active_phase: JournalPhase::Starting,
        active_epoch: Some(req_epoch),
        active_generation: Some(req.generation),
        active_op_id: None,
        vsock_socket: Some(vsock_sock.clone()),
    }) {
        // The journal may be in place all the same (renamed, not synced): a save of the stopped
        // disk can no longer record, so it gives up.
        st.autosaves.cancel_at_most(req.sandbox_id, req_pair);
        return Err(e.into());
    }

    let reset_journal_idle = || {
        let _ = st.write_journal(&SandboxJournal::idle_at(
            req.sandbox_id,
            highest_epoch,
            highest_gen,
        ));
    };

    // Re-check cluster fence AFTER writing `JournalPhase::Starting` to close any race with a
    // concurrent `stop_all_vms_for_restore_fence` that observed an earlier epoch!
    if let Err(e) = st.verify_rpc_cluster_fence(
        "Start",
        req.sandbox_id,
        req.cluster_epoch,
        req.barrier_token,
    ) {
        reset_journal_idle();
        return Err(e);
    }

    // The `Starting` journal raised the journal's highest pair: a save of the stopped disk can no
    // longer record. It gives up, and the Start waits (briefly) until it no longer reads the disk;
    // else it is asked again, the disk kept as it is.
    st.autosaves.cancel_at_most(req.sandbox_id, req_pair);
    if !st.autosaves.wait_free(req.sandbox_id, tokio::time::Instant::now() + MARKS_PATIENCE).await {
        reset_journal_idle();
        return Err(OpErr::Later(ortam_proto::DISK_BEING_SETTLED, MARKS_PATIENCE.as_secs().max(1)));
    }

    let lv_dev = st.disk_path(req.sandbox_id);
    let (st_here, sandbox_id) = (st.clone(), req.sandbox_id);
    let here = tokio::task::spawn_blocking(move || st_here.disk_here(sandbox_id)).await.map_err(anyhow::Error::from).and_then(|r| r);
    let record = match here {
        Ok(here) => here.map(|(record, _)| record),
        Err(e) => {
            reset_journal_idle();
            return Err(OpErr::StartRejected(e));
        }
    };

    // The local disk is booted only when it is the disk Control means (`warm_disk_usable`):
    // the newest copy there is (`must_use_local_cache`), or exactly the restore point this
    // Start would otherwise restore. A disk from before a database restore never is.
    let warm_hit = record.as_ref().is_some_and(|record| {
        warm_disk_usable(record, req_epoch, req.expected_cache_generation, req.generation, req.must_use_local_cache, req.restore_point_id)
    });

    if req.must_use_local_cache && !warm_hit {
        reset_journal_idle();
        return Err(OpErr::Conflict(format!(
            "refusing destructive cold S3 restore for {}: authoritative dirty local disk (expected gen {:?}) is missing",
            req.sandbox_id, req.expected_cache_generation
        )));
    }

    let mut restored_from_s3 = false;
    let mut restore_ms: u64 = 0;

    // A saved disk this Start boots from (not one that is the newest copy there is).
    let saved_disk = record.as_ref().filter(|_| warm_hit && !req.must_use_local_cache);
    // A Start that is refused before its VM exists leaves the saved disk and its record as they
    // are: the disk is still the unwritten copy of its restore point, warm for the next Start
    // whatever this one's generation (`warm_disk_usable`).
    // The VM's slot is taken before any disk work, so a node with none free refuses the Start like
    // any other refusal before boot: the generation is fenced and a saved disk stays warm.
    // Control counts slots too, but a VM whose activation it ended (a Delete, an orphan) keeps
    // its slot until the node has stopped it.
    let held_slot = match SlotAllocator::hold(&st.slots) {
        Ok(held) => held,
        Err(e) => {
            reset_journal_idle();
            return Err(OpErr::NoVmSlot(e));
        }
    };
    // Nothing of the Sandbox's disk is touched yet: a Start refused for its manifest or its
    // kernel leaves the disk as it is. The manifest first: its link lives shorter than a kernel
    // and a base image can take to fetch.
    // The manifest is the first part of the restore, and bounded like the rest of it.
    let opened = async {
        let Some(mref) = req.restore_manifest.as_ref().filter(|_| !warm_hit) else {
            return Ok(None);
        };
        let base = BaseRef::new(&req.base_version, &req.base_sha256)?;
        let opened = st
            .unless_draining(tokio::time::timeout(disks::RESTORE_STALL, st.fetch_and_open_manifest(mref, &base, &save_clock::Moved::default())))
            .await?
            .map_err(|_| ortam_storage::RestoreStalled(disks::RESTORE_STALL))
            .context("download the restore manifest")?;
        anyhow::Ok(Some(opened.context("download & open pinned S3 restore manifest")?))
    };
    let manifest = match opened.await {
        Ok(manifest) => manifest,
        Err(e) => {
            reset_journal_idle();
            return Err(disks::refused_or_stalled(e));
        }
    };
    progress.step();
    let kernel = match st.ensure_kernel(&req.kernel_version, &req.kernel_sha256).await {
        Ok(kernel) => kernel,
        Err(e) => {
            reset_journal_idle();
            return Err(OpErr::StartRejected(e));
        }
    };
    progress.step();
    // Set once the booting record is written: from then on a refusal puts back the record of a
    // disk ahead of storage.
    let booting_written = std::sync::atomic::AtomicBool::new(false);
    // Set once the VM is launched on a saved disk: from then on the disk counts as written.
    let saved_disk_in_use = std::sync::atomic::AtomicBool::new(false);
    // Set once the Running journal is written, also if that failed after it was renamed into
    // place: a heartbeat may have reported the run and Control taken it for running.
    let running_told = std::sync::atomic::AtomicBool::new(false);

    // The disk, made and filled (steps 1 to 5 of ADR 0025's Start), or the one that is here.
    // Its place among the disks that start or run here is held until the VM runs or the Start
    // has failed.
    let (_starting, disk) = if warm_hit {
        // The disk needs no base image to boot, so none is fetched. But a copy of its base
        // that this node knows to be the wrong image refuses this Start like any other.
        if let Err(e) = st.bases.held_is_right(&req.base_version, Some(&req.base_sha256)).await {
            reset_journal_idle();
            return Err(OpErr::StartRejected(e));
        }
        match st.take_disk(req.sandbox_id, req.disk_gib, req_pair).await {
            Ok(taken) => taken,
            Err(e) => {
                reset_journal_idle();
                return Err(e);
            }
        }
    } else {
        let t_rest = Instant::now();
        // Nothing of the Sandbox's disk is touched yet: a Start refused for its base leaves
        // the old disk with its record, so it stays known (reported, or removed if doomed).
        if let Err(e) = st.ensure_base(&req.base_version, Some(&req.base_sha256)).await {
            reset_journal_idle();
            return Err(match clearing(&e) {
                Some(secs) => OpErr::Later(ortam_proto::SPACE_BEING_CLEARED, secs),
                None => OpErr::StartRejected(e),
            });
        }
        progress.step();
        let built = st.build_disk(&req, manifest.as_ref()).await;
        restored_from_s3 = manifest.is_some();
        restore_ms = t_rest.elapsed().as_millis() as u64;
        match built {
            Ok(built) => built,
            Err(e) => {
                reset_journal_idle();
                return Err(e);
            }
        }
    };
    // The guest cannot discard: a reload of the table, or a reboot, gives the device its
    // discards back.
    let (st_d, sandbox_id) = (st.clone(), req.sandbox_id);
    if let Err(e) = tokio::task::spawn_blocking(move || st_d.no_discards(sandbox_id)).await.map_err(anyhow::Error::from).and_then(|r| r) {
        reset_journal_idle();
        return Err(OpErr::StartRejected(e));
    }
    // The disk's marks, cleared at rest, relative to what the disk is known to equal.
    let known = match (warm_hit, saved_disk.and_then(|r| r.saved_as), &manifest, req.restore_point_id) {
        (true, Some(saved_as), _, _) => save::Start::RestorePoint(saved_as),
        (true, None, _, _) => save::Start::Dirty,
        (false, _, Some(_), Some(rp)) => save::Start::RestorePoint(rp),
        (false, _, _, _) => save::Start::Base,
    };
    let st_m = st.clone();
    if let Err(e) = tokio::task::spawn_blocking(move || st_m.saves.begin(sandbox_id, known)).await.map_err(anyhow::Error::from).and_then(|r| r) {
        reset_journal_idle();
        return Err(OpErr::StartRejected(e));
    }
    // Until the VM runs, a way out lets go of the marks.
    let mut marks = MarksOfStart(Some((st.saves.clone(), sandbox_id)));
    // What the disk's record says while its VM runs: written, the activation's.
    let running_record = DiskRecord {
        sandbox_id: req.sandbox_id,
        lvm_uuid: disk.lvm_uuid.clone(),
        cluster_epoch: req_epoch,
        generation: req.generation,
        base_version: req.base_version.clone(),
        saved_as: None,
        doomed: false,
    };
    // Until the VM is up: doomed, unless it is ahead of storage.
    let booting_record = DiskRecord { doomed: !req.must_use_local_cache, ..running_record.clone() };

    // From here on, every way out before the VM runs gives the slot back itself.
    let slot = held_slot.keep();
    let (tap_idx, cid, tap_name) = (slot.idx, slot.cid, slot.tap.clone());

    let unit_name = st.unit_name(req.sandbox_id);
    let vm = PersistedVm {
        sandbox_id: req.sandbox_id,
        cluster_epoch: req_epoch,
        generation: req.generation,
        unit_name: unit_name.clone(),
        api_socket: api_sock.clone(),
        vsock_socket: vsock_sock.clone(),
        tap_name: tap_name.clone(),
        isolated: req.isolated,
        tap_idx,
        cid,
        uid: jail::vm_uid(tap_idx),
        vcpus: req.vcpus,
        ram_mib: req.ram_mib,
        disk_gib: req.disk_gib,
        base_version: req.base_version.clone(),
    };

    // Durably persist VM metadata BEFORE launching the systemd unit so even a node crash
    // immediately after `systemd-run` can rehydrate and track the running VMM cleanly!
    if let Err(e) = st.write_vm_meta(&vm) {
        st.slots.lock().unwrap().release(tap_idx);
        reset_journal_idle();
        // Nothing was launched: Control undoes the Start.
        return Err(OpErr::StartRejected(e));
    }

    // Blind R4 P1-6: Re-verify the cluster fence immediately BEFORE launching Cloud Hypervisor
    // so an in-flight pre-restore Start whose cold restore overlapped a restore barrier NEVER
    // boots a stale-epoch VM or writes a spurious `local_dirty = true` sidecar!
    if let Err(e) = st.verify_rpc_cluster_fence(
        "Start",
        req.sandbox_id,
        req.cluster_epoch,
        req.barrier_token,
    ) {
        st.remove_vm_meta(req.sandbox_id);
        st.slots.lock().unwrap().release(tap_idx);
        reset_journal_idle();
        return Err(e);
    }
    // A shutdown that began while the disk was got ready: no VM boots that it would have to stop.
    if st.shutdown.draining() {
        st.remove_vm_meta(req.sandbox_id);
        st.slots.lock().unwrap().release(tap_idx);
        reset_journal_idle();
        return Err(OpErr::Later(ortam_proto::SERVER_SHUTTING_DOWN, SHUTTING_DOWN_RETRY_SECS));
    }

    progress.step();
    let t_boot = Instant::now();
    let boot_res: Result<()> = async {
        let network = st.network.clone();
        let isolated = req.isolated;
        let attachment =
            tokio::task::spawn_blocking(move || network.lock().unwrap().attach(&slot, isolated)).await??;
        let cmdline = vm::kernel_cmdline(&attachment.kernel_args, req.sandbox_id);
        let kernel_image = kernel.kernel.to_string_lossy();
        let modules_img = kernel.modules_img.to_string_lossy();
        let guest_img = kernel.guest_img.to_string_lossy();
        let spec = vm::VmSpec {
            vcpus: req.vcpus,
            ram_mib: req.ram_mib,
            kernel: &kernel_image,
            cmdline: &cmdline,
            disk: &lv_dev,
            modules_img: &modules_img,
            guest_img: &guest_img,
            disk_limits: st.args.disk_limits(),
            cid,
            vsock_socket: &vsock_sock,
        };
        let u_c = unit_name.clone();
        let api_c = api_sock.clone();
        let launch_st = st.clone();
        let launch_run_dir = run_dir.clone();
        let launch_disk = lv_dev.clone();
        let launch_boot = kernel.clone();
        let (uid, vcpus, ram_mib) = (vm.uid, req.vcpus as u32, req.ram_mib as u64);

        // The VM is about to write to the disk. The record says so first, at this Start's
        // generation, and that the disk is doomed unless the VM comes up (or it is ahead of
        // storage): no record ever calls a disk a VM wrote to unwritten, and a boot that fails
        // needs no further write to have its disk removed.
        // A write that fails may have replaced the record all the same (after its rename).
        booting_written.store(true, Ordering::SeqCst);
        st.records.write_disk(&booting_record)?;

        // Cloud Hypervisor starts jailed and with nothing but its API socket (`jail`); the VM,
        // and its network device as an open descriptor, come over that socket.
        tokio::task::spawn_blocking(move || -> Result<()> {
            let _ = stop_systemd_unit(&u_c);
            let _ = run_cmd("systemctl", &["reset-failed", &u_c]);
            let unit = jail::VmUnit {
                uid,
                vcpus,
                ram_mib,
                run_dir: &launch_run_dir,
                ch_bin: &launch_st.args.ch_bin,
                boot: &launch_boot,
                disk: &launch_disk,
            };
            unit.start(&u_c, &api_c)
        })
        .await??;
        // From here on the guest may write to the disk.
        saved_disk_in_use.store(saved_disk.is_some(), Ordering::SeqCst);
        vm::ch_create_and_boot(vm.api(), &spec, attachment.device.as_ref()).await?;

        wait_for_guest(vm.vsock(), GUEST_READY_WITHIN)
            .await
            .with_context(|| format!("VM {}", req.sandbox_id))?;

        // The record without `doomed` ONLY AFTER the VM is booted & Ping-ready. If it or
        // `write_journal` fails, either may be in place (renamed, not synced), and the run taken
        // for running.
        running_told.store(true, Ordering::SeqCst);
        st.records.write_disk(&running_record)?;
        if let Err(e) = st.write_journal(&SandboxJournal {
            sandbox_id: req.sandbox_id,
            highest_epoch,
            highest_generation: highest_gen,
            ended_epoch: prev_ended_epoch,
            ended_generation: prev_ended_gen,
            active_phase: JournalPhase::Running,
            active_epoch: Some(req_epoch),
            active_generation: Some(req.generation),
            active_op_id: None,
            vsock_socket: Some(vsock_sock.clone()),
        }) {
            return Err(e);
        }
        Ok(())
    }
    .await;

    if let Err(e) = boot_res {
        // Error cleanup: ONLY drop vm_meta, release slot, and reset journal to Idle if
        // `stop_systemd_unit` POSITIVELY confirms VMM exited! Otherwise retain ownership in
        // `running_vms` so heartbeat/Delete still tracks and fences the live VMM!
        let u_rm = unit_name.clone();
        let t_rm = tap_name.clone();
        let stopped = tokio::task::spawn_blocking(move || {
            let ok = stop_systemd_unit(&u_rm).is_ok();
            if ok {
                free_slot(&t_rm);
            }
            ok
        })
        .await
        .unwrap_or(false);
        if stopped {
            st.remove_vm_meta(req.sandbox_id);
            st.slots.lock().unwrap().release(tap_idx);
            if booting_written.load(Ordering::SeqCst) && !saved_disk_in_use.load(Ordering::SeqCst) {
                // The booting record went in place of the saved one: it is put back as it was.
                if let Some(saved) = saved_disk
                    && let Err(put_back) = st.records.write_disk(saved)
                {
                    warn!(sandbox_id = %req.sandbox_id, "putting back the record of the saved disk failed: {put_back:#}");
                }
            }
            // The run may have been taken for running: its disk is what it left, at its
            // generation and not doomed (as Control finds it then: a disk ahead of storage), and
            // the refusal is no definite one; the heartbeats settle it.
            if running_told.load(Ordering::SeqCst) {
                if let Err(record) = st.records.write_disk(&running_record) {
                    warn!(sandbox_id = %req.sandbox_id, "the record of the disk of a run that may have been taken for running: {record:#}");
                }
                reset_journal_idle();
                return Err(OpErr::Other(e));
            }
            // A disk ahead of storage stays the newest copy (`ahead_put_back`). If its record
            // cannot be put back, the refusal is no definite one: Control keeps the activation and
            // the heartbeats settle it.
            if let Some(ahead) = record.as_ref().filter(|_| req.must_use_local_cache && booting_written.load(Ordering::SeqCst))
                && let Err(put_back) = st.records.write_disk(&ahead_put_back(ahead, req.generation))
            {
                reset_journal_idle();
                return Err(OpErr::Other(e.context(format!("putting back the record of the disk ahead of storage failed: {put_back:#}"))));
            }
            reset_journal_idle();
            // A VM that failed wrote to its disk: the disk is doomed (its record says so since
            // the launch), unless it is ahead of storage. It is removed after the next heartbeat
            // answer (`remove_doomed_disks`), once the node knows that no database restore sends
            // it to quarantine; a Start that comes first fills it again.
            // Definite confirmed-stopped Start failure -> 422 so Control safely reverts Starting!
            return Err(OpErr::StartRejected(e));
        } else {
            warn!(
                sandbox_id = %req.sandbox_id,
                unit = %unit_name,
                "stop_systemd_unit failed during Start error cleanup; retaining VM tracking and disk"
            );
            // Its marks stay: the VM may still write.
            marks.0 = None;
            // The VM may be alive. It is tracked and journaled `Stopping` (whatever a failed
            // write of `Running` left): the heartbeat stops it once this Start is over
            // (`settle_running_journal`), and it never counts as running, so its disk stays
            // doomed unless it is ahead of storage, or unless its run may have been taken for
            // running already (`running_told`): then the disk is that run's. If even the
            // journal's write fails, `Starting` is stopped the same way.
            if running_told.load(Ordering::SeqCst)
                && let Err(record) = st.records.write_disk(&running_record)
            {
                warn!(sandbox_id = %req.sandbox_id, "the record of the disk of a run that may have been taken for running: {record:#}");
            }
            let _ = st.write_journal(&SandboxJournal {
                sandbox_id: req.sandbox_id,
                highest_epoch,
                highest_generation: highest_gen,
                ended_epoch: prev_ended_epoch,
                ended_generation: prev_ended_gen,
                active_phase: JournalPhase::Stopping,
                active_epoch: Some(req_epoch),
                active_generation: Some(req.generation),
                active_op_id: None,
                vsock_socket: Some(vm.vsock_socket.clone()),
            });
            st.running_vms.lock().unwrap().insert(req.sandbox_id, vm);
            // Ambiguous: VMM may STILL be alive -> 500 so Control retains activation for reconciliation!
            return Err(OpErr::Other(e));
        }
    }

    let boot_ms = t_boot.elapsed().as_millis() as u64;
    st.running_vms.lock().unwrap().insert(req.sandbox_id, vm);
    marks.0 = None;

    Ok(NodeStartSandboxResp {
        ok: true,
        restored_from_s3,
        restore_ms,
        boot_ms,
        vsock_socket: vsock_sock,
    })
}

/// How long a Snapshot waits for the autosave it cancelled to end.
const AUTOSAVE_ENDS_WITHIN: Duration = Duration::from_secs(10);

/// How long the end of a disk waits for its cancelled save to let go of it.
const MARKS_PATIENCE: Duration = Duration::from_secs(5);

/// The marks of a Start's disk, let go of if the Start ends before its VM runs.
struct MarksOfStart(Option<(Arc<save::Saves>, Uuid)>);

/// The record of a disk ahead of storage whose Start failed once its VM may have run: at the
/// Start's generation, which Control may have adopted from a heartbeat or not (if not, it still
/// knows the disk at a lower one, and takes it there: `saved::ahead_since`), naming no restore
/// point, as what the VM may have written is part of it.
fn ahead_put_back(ahead: &DiskRecord, generation: i64) -> DiskRecord {
    DiskRecord { saved_as: None, doomed: false, generation, ..ahead.clone() }
}

impl Drop for MarksOfStart {
    fn drop(&mut self) {
        if let Some((saves, id)) = self.0.take() {
            // Nothing saves a disk whose Start has not answered, and its holds were retired
            // when it began: only the entry goes, without LVM or the helper.
            saves.drop_unstarted(id);
        }
    }
}

async fn api_stop_sandbox(
    State(st): State<NodeState>,
    Json(req): Json<NodeStopSandboxReq>,
) -> Result<Json<NodeStopSandboxResp>, (StatusCode, Json<serde_json::Value>)> {
    let st_task = st.clone();
    let (waiting, asked) = SaveAsked::now(st.shutdown.saves_given_up());
    // A shutdown of the server waits for it.
    let under_way = st.shutdown.stop_under_way();
    let res = tokio::spawn(async move {
        let _under_way = under_way;
        // A running save holds the lock only until it holds the disk's marks: the Stop cancels it
        // under the lock, once it goes ahead (`stop_sandbox_inner`).
        let lock = st_task.sandbox_lock(req.sandbox_id);
        let guard = asked.lock(&lock, req.sandbox_id).await?;
        let stopped = stop_sandbox_inner(&st_task, req, asked).await;
        drop(guard);
        stopped
    })
    .await
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    drop(waiting);

    match res {
        Ok(r) => Ok(Json(r)),
        Err(e) => Err(e.into_http()),
    }
}

/// The latest time Control's clock can show at `now`, from its time in a heartbeat answer and
/// when that heartbeat was sent: Control read its clock after the heartbeat left. `None` before
/// the first answer.
fn control_now_at_most(control_clock: Option<(chrono::DateTime<Utc>, Instant)>, now: Instant) -> Option<chrono::DateTime<Utc>> {
    let (at, sent) = control_clock?;
    Some(at + chrono::Duration::from_std(now.saturating_duration_since(sent)).ok()?)
}

/// Whether an idle Stop comes too late to be checked: so long after its report that the
/// node's one-minute reading no longer holds all that happened since, or so long after the
/// decision that Control may have put the Sandbox back to `Running` and let someone in.
fn idle_stop_too_late(idle: &ortam_proto::IdleStop, control_now: Option<chrono::DateTime<Utc>>) -> bool {
    // Control's clock bounded from above can never lie before the decision, except by a little
    // drift: if it does, Control's clock stepped and the bound says nothing.
    const DRIFT_MS: i64 = 1_000;
    control_now.is_none_or(|now| {
        let (since_report, since_decision) =
            ((now - idle.report_at).num_milliseconds(), (now - idle.decided_at).num_milliseconds());
        !(-DRIFT_MS..=ortam_proto::IDLE_STOP_MAX_REPORT_AGE_MS).contains(&since_report)
            || !(-DRIFT_MS..=ortam_proto::IDLE_STOP_MAX_DECISION_AGE_MS).contains(&since_decision)
    })
}

/// Why an idle Stop must not stop the running `vm`, or `None` when it is still unused (ADR
/// 0019): an Execution runs, an SSH session is open or the sessions are not known, the guest
/// did not sync, the minute up to now shows use or cannot be read, or all this came too late
/// (`idle_stop_too_late`, judged last, after the slow steps). The caller holds the Sandbox
/// lock; it journals Stopping and looks once more, syncing the guest again last, then stops
/// the VM.
async fn idle_stop_refusal(st: &NodeState, idle: ortam_proto::IdleStop, vm: &PersistedVm) -> Option<&'static str> {
    let running_execution =
        st.executions.lock().unwrap().values().any(|e| e.sandbox_id == vm.sandbox_id && !e.finished);
    if running_execution {
        return Some("an Execution runs");
    }
    if st.login_handed_over_lately(vm.sandbox_id) {
        return Some("an SSH login was handed over in the last minute");
    }
    // Not the 10 s of a heartbeat's question: this holds the Sandbox lock.
    match tokio::time::timeout(Duration::from_secs(2), st.ssh_sessions()).await.ok().flatten() {
        None => return Some("the open SSH sessions are not known"),
        Some(open) if open.contains(&vm.sandbox_id) => return Some("an SSH session is open"),
        Some(_) => {}
    }
    // What the guest wrote but holds in its memory reaches the disk counters first.
    if guest_simple_rpc(vm.vsock(), &GuestReq::Sync, Duration::from_secs(2)).await.is_err() {
        return Some("the guest did not sync");
    }
    let (st_read, vm_read) = (st.clone(), vm.clone());
    match tokio::task::spawn_blocking(move || st_read.usage_now(&vm_read)).await.ok().flatten() {
        None => return Some("its use cannot be read"),
        Some(did) if did.shows_use(idle.busy_above) => return Some("it did more than an unused Sandbox in the last minute"),
        Some(_) => {}
    }
    let control_now = control_now_at_most(*st.control_clock.lock().unwrap(), Instant::now());
    idle_stop_too_late(&idle, control_now).then_some("the Stop came too late after the decision")
}

/// The answer to an idle Stop of `vm` the node did not carry out; nothing was stopped or saved.
/// A VM that ended meanwhile is not in use.
async fn idle_stop_refused<F>(vm: Option<&PersistedVm>, why: &str, is_alive: F) -> NodeStopSandboxResp
where
    F: Fn(&str) -> bool + Send + 'static,
{
    let unit = vm.map(|vm| vm.unit_name.clone());
    let runs = tokio::task::spawn_blocking(move || unit.is_some_and(|unit| is_alive(&unit)))
        .await
        .unwrap_or(vm.is_some());
    let (refusal, error) = if runs {
        (ortam_proto::IdleStopRefusal::InUse, format!("the Sandbox is in use: {why}"))
    } else {
        (ortam_proto::IdleStopRefusal::NoVm, "no VM of the Sandbox runs here".to_owned())
    };
    NodeStopSandboxResp {
        ok: false,
        idle_refusal: Some(refusal),
        sync_ok: false,
        final_uploaded: false,
        captured_at: None,
        new_manifest_stats: None,
        new_pack_stats: None,
        error: Some(error),
    }
}

/// When a Stop or Promote came in, whether the Control that asked still waits for the answer, and
/// whether a shutdown of the server gave up its save.
struct SaveAsked {
    control_waits: tokio::sync::oneshot::Receiver<()>,
    given_up: tokio::sync::watch::Receiver<bool>,
    /// The save's clock, from when the request came.
    clock: Arc<SaveClock>,
}

impl SaveAsked {
    /// The handler keeps the sender: it goes with the handler when Control closes the connection.
    /// `given_up` is the shutdown's (`shutdown::Shutdown::saves_given_up`).
    fn now(given_up: tokio::sync::watch::Receiver<bool>) -> (tokio::sync::oneshot::Sender<()>, Self) {
        let (waiting, control_waits) = tokio::sync::oneshot::channel();
        (waiting, Self { control_waits, given_up, clock: clock_of_save(Instant::now()) })
    }

    /// Whether a shutdown of the server has given up the saves: nothing of one begins.
    fn given_up(&self) -> bool {
        *self.given_up.borrow()
    }

    /// The Sandbox's lock, waited for as long as the save's clock lets it: one held so long is a
    /// stall of this save.
    async fn lock<'a>(&self, lock: &'a Arc<AsyncMutex<()>>, id: Uuid) -> std::result::Result<tokio::sync::MutexGuard<'a, ()>, OpErr> {
        tokio::select! {
            biased;
            expired = self.clock.expired() => Err(OpErr::Other(anyhow::anyhow!("the save of {id} gave up waiting for the Sandbox: {}", self.clock.why(expired)))),
            guard = lock.lock() => Ok(guard),
        }
    }

    /// Only the Control that asked commits the save, so an upload it no longer waits for fails at
    /// once: the Sandbox's lock is held no longer, and a Stop does not call it "last saved". One
    /// that a shutdown gave up fails too: the disk stays on the server, saved once it is back.
    async fn while_waited_for<T>(&mut self, upload: impl Future<Output = Result<T>>) -> Result<T> {
        let mut given_up = self.given_up.clone();
        let shutdown = async move {
            // A shutdown that is gone gives up nothing.
            if given_up.wait_for(|up| *up).await.is_err() {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            biased;
            _ = &mut self.control_waits => bail!("the Control that asked does not wait for the save any more"),
            _ = shutdown => bail!("the server shuts down: the disk stays on it and is saved once it is back"),
            uploaded = upload => uploaded,
        }
    }
}

/// Whether the Control that asked for an autosave, a Snapshot or the save of a stopped disk still
/// waits for it. Only the Control that waits commits a save, so one it no longer waits for (it
/// closed the connection: it restarted, or gave up) is cancelled: it would hold its slot and lane
/// for nothing, up to its hour, while the Control after it asks for saves of that Sandbox.
struct ControlWaits(tokio::sync::oneshot::Receiver<()>);

impl ControlWaits {
    /// The handler keeps the sender and sends once the save has answered; dropped unsent, with the
    /// handler, Control no longer waits.
    fn now() -> (tokio::sync::oneshot::Sender<()>, Self) {
        let (answered, waits) = tokio::sync::oneshot::channel();
        (answered, Self(waits))
    }

    /// Cancels the save in `slot` once Control no longer waits, while it is in flight.
    fn cancel_when_gone(self, st: &NodeState, id: Uuid, slot: &autosave::AutosaveSlot) {
        let (save, slots) = (slot.cancel_handle(), st.autosaves.clone());
        tokio::spawn(async move {
            tokio::select! {
                answered = self.0 => if answered.is_err() {
                    info!(sandbox_id = %id, "the Control that asked for a save does not wait for it any more: it is cancelled");
                    slots.cancel_this(id, &save);
                },
                () = save.cancelled() => {}
            }
        });
    }
}

async fn stop_sandbox_inner(
    st: &NodeState,
    req: NodeStopSandboxReq,
    mut asked: SaveAsked,
) -> std::result::Result<NodeStopSandboxResp, OpErr> {
    // Decision 5: Reject any delayed Stop RPC from a superseded cluster_epoch / barrier_token!
    st.verify_rpc_cluster_fence("Stop", req.sandbox_id, req.cluster_epoch, req.barrier_token)?;

    let vm_opt = st.running_vms.lock().unwrap().get(&req.sandbox_id).cloned();
    if req.only_if_idle.is_some() && vm_opt.is_none() {
        let refused = idle_stop_refused(None, "", is_systemd_unit_active).await;
        info!(sandbox_id = %req.sandbox_id, "idle Stop refused: no VM of it runs here");
        return Ok(refused);
    }

    // ADR 0011 Decision 2: Validate monotonic `(epoch, generation)` pair journal & local disk!
    let req_epoch = req.cluster_epoch.max(1);
    let req_pair = (req_epoch, req.generation);
    let prev_journal = st.read_journal(req.sandbox_id)?;
    if let Some(ref j) = prev_journal {
        let ended = j.effective_ended_pair();
        if req_pair < j.highest_pair() || req_pair <= ended {
            return Err(OpErr::Conflict(format!(
                "stale Stop for {}: requested {:?} (highest={:?}, ended={:?})",
                req.sandbox_id,
                req_pair,
                j.highest_pair(),
                ended
            )));
        }
        if j.active_phase == JournalPhase::Stopping
            && j.active_op_id.is_some_and(|op| op != req.op_id)
        {
            return Err(OpErr::Conflict(format!(
                "conflicting Stop op_id for {}: requested {} != active {:?}",
                req.sandbox_id, req.op_id, j.active_op_id
            )));
        }
    }
    if let Some(ref vm) = vm_opt {
        if (vm.cluster_epoch, vm.generation) != req_pair {
            return Err(OpErr::Conflict(format!(
                "refusing Stop for {}: running {:?} != requested {:?}",
                req.sandbox_id,
                (vm.cluster_epoch, vm.generation),
                req_pair
            )));
        }
    }
    let (st_here, sandbox_id) = (st.clone(), req.sandbox_id);
    let here = tokio::task::spawn_blocking(move || st_here.disk_here(sandbox_id)).await??;
    let (record, disk) = here.with_context(|| format!("refusing Stop upload for {}: no local disk", req.sandbox_id))?;
    if record.pair() != req_pair {
        return Err(OpErr::Conflict(format!(
            "refusing Stop upload for {}: the local disk is {:?}, not the requested {:?}",
            req.sandbox_id,
            record.pair(),
            req_pair
        )));
    }

    let (highest_epoch, highest_gen) = prev_journal
        .as_ref()
        .map(|j| j.highest_pair().max(req_pair))
        .unwrap_or(req_pair);
    let (prev_ended_epoch, prev_ended_gen) = prev_journal
        .as_ref()
        .map(|j| j.effective_ended_pair())
        .unwrap_or((0, 0));
    // The disk counts among those in use until it is saved, also once its VM has ended.
    let _stopping = st.volumes.stopping(req.sandbox_id, disk.bytes);

    if let (Some(idle), Some(vm)) = (req.only_if_idle, vm_opt.as_ref()) {
        if let Some(why) = idle_stop_refusal(st, idle, vm).await {
            info!(sandbox_id = %req.sandbox_id, "idle Stop refused: {why}");
            return Ok(idle_stop_refused(Some(vm), why, is_systemd_unit_active).await);
        }
    }

    // Durably persist `Stopping(epoch, gen, op_id)` BEFORE cutting VMM power so heartbeats report `Stopping`!
    let stopping = SandboxJournal {
        sandbox_id: req.sandbox_id,
        highest_epoch,
        highest_generation: highest_gen,
        ended_epoch: prev_ended_epoch,
        ended_generation: prev_ended_gen,
        active_phase: JournalPhase::Stopping,
        active_epoch: Some(req_epoch),
        active_generation: Some(req.generation),
        active_op_id: Some(req.op_id),
        vsock_socket: vm_opt.as_ref().map(|v| v.vsock_socket.clone()),
    };
    // A Stop that goes ahead ends the saves of its run first, before the journal (whose write may
    // fail after it took effect); an idle one only once it is sure to go ahead.
    if req.only_if_idle.is_none() {
        st.autosaves.cancel_at_most(req.sandbox_id, req_pair);
    }
    if let Err(e) = st.write_journal(&stopping) {
        // `Stopping` may be in place all the same (renamed, not synced): an idle Stop's saves end too.
        st.autosaves.cancel_at_most(req.sandbox_id, req_pair);
        return Err(e.into());
    }

    if let (Some(idle), Some(vm)) = (req.only_if_idle, vm_opt.as_ref()) {
        // Writing the journal can stall, and the check took its time. Look once more: the
        // logins handed over in the last minute and the open sessions (none is handed over once
        // the journal says Stopping, `answer_ssh`), a guest sync (what it wrote since reaches
        // the disk counters, and nothing is left for after), the VM's last minute, and the
        // time. If any says no, the journal is put back as it was.
        let session = st.login_handed_over_lately(vm.sandbox_id)
            || tokio::time::timeout(Duration::from_secs(2), st.ssh_sessions())
                .await
                .ok()
                .flatten()
                .is_none_or(|open| open.contains(&vm.sandbox_id));
        let unsynced = session || guest_simple_rpc(vm.vsock(), &GuestReq::Sync, Duration::from_secs(2)).await.is_err();
        let (st_read, vm_read) = (st.clone(), vm.clone());
        let busy = unsynced || !tokio::task::spawn_blocking(move || st_read.usage_now(&vm_read))
            .await
            .ok()
            .flatten()
            .is_some_and(|did| !did.shows_use(idle.busy_above));
        let late = idle_stop_too_late(&idle, control_now_at_most(*st.control_clock.lock().unwrap(), Instant::now()));
        if busy || late {
            let put_back = match &prev_journal {
                Some(was) => st.write_journal(was),
                None => st.write_journal(&SandboxJournal { active_phase: JournalPhase::Running, active_op_id: None, ..stopping }),
            };
            if let Err(e) = put_back {
                // `Stopping` may still be in place: the saves of its run end.
                st.autosaves.cancel_at_most(req.sandbox_id, req_pair);
                return Err(e.into());
            }
            info!(sandbox_id = %req.sandbox_id, busy, late, "idle Stop refused once journaled");
            let why = "it was used, or the Stop came too late, while the node journaled it";
            return Ok(idle_stop_refused(Some(vm), why, is_systemd_unit_active).await);
        }
        st.autosaves.cancel_at_most(req.sandbox_id, req_pair);
    }

    let mut sync_ok = false;
    if let Some(vm) = vm_opt {
        // An idle Stop synced the guest in its checks, right before this.
        if req.only_if_idle.is_some()
            || guest_simple_rpc(vm.vsock(), &GuestReq::Sync, Duration::from_secs(2))
                .await
                .is_ok()
        {
            sync_ok = true;
        }
        let u = vm.unit_name.clone();
        let tap = vm.tap_name.clone();
        let tap_idx = vm.tap_idx;
        // Keep VM in `running_vms` until `stop_systemd_unit` POSITIVELY confirms VMM exited (#4)!
        let stop_res = tokio::task::spawn_blocking(move || -> Result<()> {
            stop_systemd_unit(&u)?;
            free_slot(&tap);
            Ok(())
        })
        .await;
        match stop_res {
            Ok(Ok(())) => {
                st.running_vms.lock().unwrap().remove(&req.sandbox_id);
                // Again once the VM stopped: a save of its run that a bump or a retry gave a fresh
                // lane cancel to meanwhile ends too.
                st.autosaves.cancel_at_most(req.sandbox_id, req_pair);
                st.slots.lock().unwrap().release(tap_idx);
                st.remove_vm_meta(req.sandbox_id);
            }
            Ok(Err(e)) => {
                // The journal stays `Stopping`: the heartbeat stops the VM again once the Stop
                // is over (`settle_running_journal`). One systemd shows exited after all is let go
                // of now, as the reaper does, so that no report shows it.
                reap_dead_vm_locked(st, &vm, is_systemd_unit_active).await;
                return Err(OpErr::Other(e));
            }
            // Nothing is known of the unit: the journal stays `Stopping`, as above.
            Err(e) => return Err(OpErr::Other(e.into())),
        }
    }

    let captured_at = Utc::now();

    // If the save or the S3 upload fails, return HTTP 200 with `final_uploaded: false` so
    // Control records `Stopped` + `local_ahead_of_s3 = true` + `save_status = 'failed'` (NEVER
    // stuck Running!): the VM is down and its disk is here, saved again in the background.
    let op = Operation {
        name: "Stop",
        sandbox_id: req.sandbox_id,
        generation: req.generation,
        op_id: req.op_id,
        cluster_epoch: req.cluster_epoch,
        barrier_token: req.barrier_token,
        clock: Some(asked.clock.clone()),
    };
    let upload_res: Result<(UploadedManifestStats, Option<ortam_proto::UploadedPackStats>)> = async {
        // Not even its waits for the disk's marks, which take seconds.
        anyhow::ensure!(!asked.given_up(), "the server shuts down: the disk stays on it and is saved once it is back");
        let base = BaseRef::new(&req.base_version, &req.base_sha256)?;
        let save = SaveTarget {
            base: &base,
            prev: req.prev_manifest.as_ref(),
            pack_id: req.target_pack_id,
            pack_chunks_per_object: req.target_pack_chunks_per_object,
            pack_key_hex: &req.target_pack_key_hex,
            restore_point_id: req.target_restore_point_id,
            manifest_key_hex: &req.target_manifest_key_hex,
        };
        // The Final's reservation of the disk: once the saves it cancelled let go of it, and kept
        // until its last reading ended (also one a Final that gave up left in a drive).
        let id = req.sandbox_id;
        anyhow::ensure!(st.autosaves.wait_free(id, tokio::time::Instant::now() + MARKS_PATIENCE).await, "a save of the disk of {id} is still under way");
        // A fence that closed while the VM stopped: no save of the disk begins.
        st.verify_rpc_cluster_fence("Stop", id, req.cluster_epoch, req.barrier_token).map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let _reservation = HeldWhileRead::new(st, st.autosaves.begin(id, autosave::SaveKind::Final, req_pair).context("a save of the disk is in flight")?, id);
        // The marks of the disk end here: the slots written since what Control names.
        let (st_m, named) = (st.clone(), req.prev_restore_point_id);
        let candidates = tokio::task::spawn_blocking(move || st_m.saves.at_rest(id, named, MARKS_PATIENCE)).await.ok().flatten();
        if candidates.is_none() {
            // Compared whole: once no save holds the disk and `ortam-resume` let go of it. Else
            // the Final is retried as a save of the stopped disk.
            let st_f = st.clone();
            let let_go = tokio::task::spawn_blocking(move || st_f.saves.forget(id, MARKS_PATIENCE)).await??;
            anyhow::ensure!(let_go, "a save or the resume helper still holds the disk of {id}");
        }
        let saving = until_fenced(st, op.clone(), st.save_at_rest(op, Kind::Disk(req.sandbox_id), save, req.prev_restore_point_id, candidates, true, false));
        let saved = asked.while_waited_for(saving).await;
        let (longest_still_ms, node_ms) = (asked.clock.longest_still().as_millis() as u64, asked.clock.received().elapsed().as_millis() as u64);
        info!(sandbox_id = %id, longest_still_ms, node_ms, moved_bytes = asked.clock.moved().bytes(), ok = saved.is_ok(), "a Stop's save ended");
        let saved = saved?;
        let (up, m_stats) = saved.uploaded.context("a Stop's save uploads its manifest")?;
        // Under the Stop's lock, right before the record: a fence that closed meanwhile is seen here.
        let (st_note, target) = (st.clone(), req.target_restore_point_id);
        tokio::task::spawn_blocking(move || -> Result<()> {
            st_note.verify_rpc_cluster_fence("Stop", id, req.cluster_epoch, req.barrier_token).map_err(|e| anyhow::anyhow!("{e:?}"))?;
            st_note.note_saved(req.sandbox_id, req_pair, req_pair.1, target, &saved.digests)
        })
        .await??;
        Ok((m_stats, up.uploaded_pack))
    }
    .await;

    match upload_res {
        Ok((m_stats, uploaded_pack)) => {
            st.write_journal(&SandboxJournal::idle_at(
                req.sandbox_id,
                highest_epoch,
                highest_gen,
            ))?;
            Ok(NodeStopSandboxResp {
                idle_refusal: None,
                ok: true,
                sync_ok,
                final_uploaded: true,
                captured_at: Some(captured_at),
                new_manifest_stats: Some(m_stats),
                new_pack_stats: uploaded_pack,
                error: None,
            })
        }
        Err(e) => {
            // The disk is what it was: written since its last save, or saved as before.
            warn!(sandbox_id = %req.sandbox_id, "Final S3 upload failed after VM stop: {e:#}");
            st.write_journal(&SandboxJournal::idle_at(
                req.sandbox_id,
                highest_epoch,
                highest_gen,
            ))?;
            Ok(NodeStopSandboxResp {
                idle_refusal: None,
                ok: true,
                sync_ok,
                final_uploaded: false,
                captured_at: Some(captured_at),
                new_manifest_stats: None,
                new_pack_stats: None,
                error: Some(format!("{e:#}")),
            })
        }
    }
}

async fn api_snapshot_sandbox(
    State(st): State<NodeState>,
    Json(req): Json<NodeSnapshotReq>,
) -> Result<Json<NodeSnapshotResp>, (StatusCode, Json<serde_json::Value>)> {
    let rpc_received_at = Instant::now();
    let st_task = st.clone();
    let (answered, control) = ControlWaits::now();
    let res = tokio::spawn(async move {
        let lock = st_task.sandbox_lock(req.sandbox_id);
        snapshot_sandbox_inner(&st_task, lock, req, rpc_received_at, control).await
    })
    .await
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let _ = answered.send(());

    match res {
        Ok(r) => Ok(Json(r)),
        Err(e) => Err(e.into_http()),
    }
}

async fn snapshot_sandbox_inner(
    st: &NodeState,
    lock: Arc<AsyncMutex<()>>,
    req: NodeSnapshotReq,
    rpc_received_at: Instant,
    control: ControlWaits,
) -> std::result::Result<NodeSnapshotResp, OpErr> {
    let id = req.sandbox_id;
    let req_pair = (req.cluster_epoch.max(1), req.generation);
    // Checked under the Sandbox's lock before the save claims its slot or cancels an autosave:
    // a save of anything but the running VM's current run claims and cancels nothing.
    let eligible = || {
        let (st, req) = (st.clone(), req.clone());
        async move { tokio::task::spawn_blocking(move || running_save_eligible(&st, &req)).await.map_err(|e| OpErr::Other(e.into()))? }
    };
    // One save per Sandbox. A user Snapshot cancels the Sandbox's autosave of its run and waits
    // for its end; it does not cancel another Snapshot, nor a save of a stopped disk.
    let slot = match req.autosave {
        true => {
            let Ok(_guard) = lock.clone().try_lock_owned() else {
                return Err(OpErr::Conflict(format!("the Sandbox {id} is busy")));
            };
            if st.autosaves.in_flight(id).is_some() {
                return Err(OpErr::Conflict(format!("a save is already in flight for {id}")));
            }
            eligible().await?;
            st.autosaves.begin(id, autosave::SaveKind::Autosave, req_pair).ok_or_else(|| OpErr::Conflict(format!("a save is already in flight for {id}")))?
        }
        false => {
            // A cancelled autosave ends between two copies; one stuck in a drive does not.
            let until = tokio::time::Instant::from_std(rpc_received_at + AUTOSAVE_ENDS_WITHIN);
            loop {
                let Ok(guard) = tokio::time::timeout_at(until, lock.clone().lock_owned()).await else {
                    return Err(OpErr::Conflict(format!("the Sandbox {id} is busy")));
                };
                eligible().await?;
                if let Some(slot) = st.autosaves.begin(id, autosave::SaveKind::Snapshot, req_pair) {
                    break slot;
                }
                if st.autosaves.cancel_autosave_of(id, req_pair) == Some(false) {
                    return Err(OpErr::Conflict(format!("a Snapshot of {id}, or the save of its stopped disk, is in flight")));
                }
                drop(guard);
                if tokio::time::Instant::now() >= until {
                    return Err(OpErr::Conflict(format!("the cancelled autosave of {id} has not ended")));
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    };
    control.cancel_when_gone(st, id, &slot);
    save::save_running(st, lock, req, rpc_received_at, slot).await
}

/// A save of a running disk is of the VM's current run: the fence holds, the journal is Running at
/// its run, that VM runs, and the disk is of the base image it names.
fn running_save_eligible(st: &NodeState, req: &NodeSnapshotReq) -> std::result::Result<(), OpErr> {
    let id = req.sandbox_id;
    let req_pair = (req.cluster_epoch.max(1), req.generation);
    st.verify_rpc_cluster_fence("Snapshot", id, req.cluster_epoch, req.barrier_token)?;
    match st.read_journal(id)? {
        Some(j) if j.active_phase == JournalPhase::Running && j.active_pair() == Some(req_pair) => {}
        j => {
            return Err(OpErr::Conflict(format!(
                "stale Snapshot for {id}: requested {req_pair:?}, the journal is {:?}",
                j.map(|j| (j.active_phase, j.highest_pair(), j.effective_ended_pair()))
            )));
        }
    }
    let what = if req.autosave { "autosave" } else { "Snapshot" };
    match st.running_vms.lock().unwrap().get(&id).map(|vm| (vm.cluster_epoch.max(1), vm.generation)) {
        Some(pair) if pair != req_pair => return Err(OpErr::Conflict(format!("the VM of {id} runs {pair:?}, not {req_pair:?}"))),
        Some(_) => {}
        None => return Err(OpErr::Conflict(format!("refusing {what} for {id}: VM is not running"))),
    }
    // What the request names of the disk is what it is: a save against another base image would
    // store the wrong slots.
    if st.records.disk(id)?.is_none_or(|record| record.base_version != req.base_version) {
        return Err(OpErr::Conflict(format!("the running disk of {id} is not of base image '{}'", req.base_version)));
    }
    // And what it names to store is well formed: a request the save would refuse anyway cancels nothing.
    BaseRef::new(&req.base_version, &req.base_sha256)?;
    decode_key_hex(&req.target_manifest_key_hex).context("invalid target_manifest_key_hex")?;
    decode_key_hex(&req.target_pack_key_hex).context("invalid Control-assigned target_pack_key_hex")?;
    if !ortam_proto::valid_chunks_per_object(req.target_pack_chunks_per_object) {
        return Err(OpErr::Other(anyhow::anyhow!(
            "objects of {} chunks, must be 1 to {}",
            req.target_pack_chunks_per_object,
            ortam_proto::MAX_CHUNKS_PER_OBJECT
        )));
    }
    if let Some(prev) = &req.prev_manifest {
        decode_key_hex(&prev.key_hex).context("invalid ManifestRef key_hex")?;
        decode_key_hex(&prev.sha256_hex).context("invalid ManifestRef sha256_hex")?;
    }
    Ok(())
}

/// Saves the disk of a stopped Sandbox whose Final upload failed (ADR 0015). The request and
/// the answer are a Snapshot's (`autosave` is not read): the node compares the disk with what
/// it was last saved as, uploads what differs, and records the disk as that save. Like an
/// autosave it runs one at a time per Sandbox, and is cancelled by a Start, Stop or Delete,
/// which leaves the disk as it was.
async fn api_save_stopped(
    State(st): State<NodeState>,
    Json(req): Json<NodeSnapshotReq>,
) -> Result<Json<NodeSnapshotResp>, (StatusCode, Json<serde_json::Value>)> {
    let rpc_received_at = Instant::now();
    let st_task = st.clone();
    let (answered, control) = ControlWaits::now();
    let res = tokio::spawn(async move { save_disk_at_rest(&st_task, req, rpc_received_at, "SaveStopped", Some(control)).await })
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let _ = answered.send(());

    match res {
        Ok(r) => Ok(Json(r)),
        Err(e) => Err(e.into_http()),
    }
}

/// A save's slot, freed once nothing reads the disk any more: when this is dropped, the slot is
/// handed to a task that waits for the disk's readings to end.
struct HeldWhileRead(Option<(autosave::AutosaveSlot, Arc<disks::Readers>, Uuid)>);

impl HeldWhileRead {
    fn new(st: &NodeState, slot: autosave::AutosaveSlot, id: Uuid) -> Self {
        Self(Some((slot, st.readers.clone(), id)))
    }

    fn slot(&self) -> &autosave::AutosaveSlot {
        &self.0.as_ref().expect("held until dropped").0
    }
}

impl Drop for HeldWhileRead {
    fn drop(&mut self) {
        if let Some((slot, readers, id)) = self.0.take() {
            // Nothing reads it (the usual end): free now; else once the last reading ends.
            if readers.any_of(&Kind::Disk(id)) {
                slot.hold_until(async move { readers.none_of(&Kind::Disk(id)).await });
            }
        }
    }
}

/// What a save at rest found its disk to be, under the Sandbox's lock: the disk's pair, its
/// volume, and the journal's highest pair (a Start raises it). It must be the same when the save
/// records, under the lock again.
#[derive(Debug, PartialEq, Eq)]
struct AtRest {
    pair: (i64, i64),
    volume: Option<String>,
    highest: Option<(i64, i64)>,
}

/// Saves a disk no VM writes to, from the volume itself (ADR 0025, point 7: at rest). Under the
/// Sandbox's lock it checks the disk and claims the Sandbox's slot (the disk's reservation); it
/// compares and uploads without the lock, so a Start, Stop or Delete never waits for its upload:
/// under the lock they cancel the slot and wait for it to be free. It records the save only under
/// the lock again, and only if it was not cancelled and the disk is the one it read.
async fn save_disk_at_rest(st: &NodeState, req: NodeSnapshotReq, rpc_received_at: Instant, name: &'static str, control: Option<ControlWaits>) -> std::result::Result<NodeSnapshotResp, OpErr> {
    let id = req.sandbox_id;
    let clock = clock_of_save(rpc_received_at);
    let late = |expired| OpErr::Other(anyhow::anyhow!("the save of the stopped disk of {id} gave up: {}", clock.why(expired)));
    let lock = st.sandbox_lock(id);
    // No slot is held while it waits: nothing needs to cancel a save that has not begun. A lock
    // held so long that the save moves nothing is a stall of it.
    let guard = tokio::select! {
        biased;
        expired = clock.expired() => return Err(late(expired)),
        guard = lock.clone().lock_owned() => guard,
    };
    let found = disk_at_rest(st, &req, name).await?;
    // A fence that closed while LVM was asked: no save of the disk begins.
    st.verify_rpc_cluster_fence(name, id, req.cluster_epoch, req.barrier_token)?;
    let slot = st.autosaves.begin(id, autosave::SaveKind::AtRest, found.pair).ok_or_else(|| OpErr::Conflict(format!("a save is already in flight for {id}")))?;
    if let Some(control) = control {
        control.cancel_when_gone(st, id, &slot);
    }
    // The reservation stays until no reading of this save is left (one stuck in a drive keeps it).
    let held = HeldWhileRead::new(st, slot, id);
    save_claimed(st, guard, &lock, held.slot(), req, clock, name, found).await
}

/// The disk of a stopped Sandbox as a save at rest needs it: the fence, the base, the generation,
/// no VM and an Idle journal. Off the async workers: it asks LVM.
async fn disk_at_rest(st: &NodeState, req: &NodeSnapshotReq, step: &'static str) -> std::result::Result<AtRest, OpErr> {
    let (st, req) = (st.clone(), req.clone());
    tokio::task::spawn_blocking(move || {
        let req_pair = (req.cluster_epoch.max(1), req.generation);
        st.verify_rpc_cluster_fence(step, req.sandbox_id, req.cluster_epoch, req.barrier_token)?;
        let here = st.disk_here(req.sandbox_id)?;
        let record = here.as_ref().map(|(record, _)| record.clone());
        // The save is a delta against the base the disk was filled from; a request naming
        // another base would produce a manifest that restores onto the wrong image.
        if let Some(record) = record.as_ref().filter(|r| r.base_version != req.base_version) {
            return Err(OpErr::Conflict(format!(
                "not saving the stopped disk of {}: it was filled from base image '{}', the request names '{}'",
                req.sandbox_id, record.base_version, req.base_version
            )));
        }
        if req.authoritative_generation < req.generation {
            return Err(OpErr::Conflict(format!("not saving the stopped disk of {}: Control's generation {} is below the disk's {}", req.sandbox_id, req.authoritative_generation, req.generation)));
        }
        // A save whose answer was lost, or a failed Start, may have recorded the disk above the
        // generation it ran as, up to Control's now (`ahead_since`). It is the same disk.
        let wanted = saved::stopped_disk_wanted(record.as_ref(), req_pair.0, req.generation, req.authoritative_generation);
        let journal = st.read_journal(req.sandbox_id)?;
        stopped_disk_at_rest(
            wanted,
            st.running_vms.lock().unwrap().contains_key(&req.sandbox_id),
            journal.as_ref().map(|j| j.active_phase),
            record.filter(|r| !r.doomed).map(|r| r.pair()),
        )
        .map_err(|why| OpErr::Conflict(format!("not saving the stopped disk of {}: {why}", req.sandbox_id)))?;
        Ok(AtRest { pair: wanted, volume: here.map(|(_, volume)| volume.lvm_uuid), highest: journal.map(|j| j.highest_pair()) })
    })
    .await
    .map_err(|e| OpErr::Other(e.into()))?
}

/// A save at rest once it holds its slot and the Sandbox's lock: it lets go of the lock while it
/// reads and uploads, and takes it again to record.
#[allow(clippy::too_many_arguments)]
async fn save_claimed(
    st: &NodeState,
    guard: tokio::sync::OwnedMutexGuard<()>,
    lock: &Arc<AsyncMutex<()>>,
    slot: &autosave::AutosaveSlot,
    req: NodeSnapshotReq,
    clock: Arc<SaveClock>,
    name: &'static str,
    found: AtRest,
) -> std::result::Result<NodeSnapshotResp, OpErr> {
    let id = req.sandbox_id;
    let cancelled = || OpErr::Conflict(format!("the save of the stopped disk of {id} was cancelled (a Start, Stop or Delete, or its Control no longer waits)"));
    let late = |expired| OpErr::Other(anyhow::anyhow!("the save of the stopped disk of {id} gave up: {}", clock.why(expired)));
    let st_f = st.clone();
    // Still held: busy (409). Not known: LVM or device-mapper failed (5xx).
    match tokio::task::spawn_blocking(move || st_f.saves.forget(id, MARKS_PATIENCE)).await {
        Ok(Ok(true)) => {}
        Ok(Ok(false)) => return Err(OpErr::Conflict(format!("a save or the resume helper still holds the disk of {id}"))),
        Ok(Err(e)) => return Err(OpErr::Other(e)),
        Err(e) => return Err(OpErr::Other(e.into())),
    }
    drop(guard);
    let captured_at = Utc::now();
    let op = Operation {
        name,
        sandbox_id: id,
        generation: req.generation,
        op_id: req.snapshot_id,
        cluster_epoch: req.cluster_epoch,
        barrier_token: req.barrier_token,
        clock: Some(clock.clone()),
    };
    let base = BaseRef::new(&req.base_version, &req.base_sha256)?;
    // A cancel ends the wait at once and the read at its next slot.
    let stopped = Arc::new(AtomicBool::new(false));
    let disk = Kind::Disk(id);
    let target = NodeState::save_target(&req, &base);
    let prev = st.prev_of_save(&op, &disk, req.prev_restore_point_id, &target);
    let prev = compare_while_wanted(async { Ok(prev.await) }, slot, &stopped, id).await?;
    let compare = st.compare_at_rest(&disk, &req.base_version, req.prev_restore_point_id, req.prev_manifest.is_some(), false, None, &clock, stopped.clone());
    let compared = compare_while_wanted(compare, slot, &stopped, id).await?;
    let upload_started = Instant::now();
    let saving = st.upload_compared(op, compared, target, prev, true);
    // A cancel is a refusal (Control does not count it as a failed save), not an error.
    let saved = match slot.run(&clock, saving).await {
        Ok(saved) => saved?,
        Err(UploadStopped::Cancelled) => return Err(cancelled()),
        Err(UploadStopped::GaveUp(expired)) => return Err(late(expired)),
    };
    // Nothing of this save reads the disk any more. The lock again, or the cancel of whoever
    // holds it and waits for this slot, or its clock (whoever holds the lock cancels this save).
    let _guard = tokio::select! {
        biased;
        () = slot.cancelled() => return Err(cancelled()),
        expired = clock.expired() => return Err(late(expired)),
        guard = lock.clone().lock_owned() => guard,
    };
    info!(sandbox_id = %id, longest_still_ms = clock.longest_still().as_millis() as u64, moved_bytes = clock.moved().bytes(), "a save of a stopped disk has its data uploaded");
    // Every cancel that changes the disk (a Start, Stop or Delete) takes this lock: none comes
    // between this look and the record. One of a Control that left (`ControlWaits`) may, as an
    // answer lost on the way may: the save is recorded, and nobody commits it.
    if slot.is_cancelled() {
        return Err(cancelled());
    }
    // Under the clock too: a look at LVM that hangs here ends the save before it records.
    let now = tokio::select! {
        biased;
        expired = clock.expired() => return Err(late(expired)),
        now = disk_at_rest(st, &req, name) => now?,
    };
    if now != found {
        return Err(OpErr::Conflict(format!("not saving the stopped disk of {id}: it changed while it was read ({found:?}, now {now:?})")));
    }
    // What the disk equals from now on: the save, or the restore point Control names, which
    // it was compared with; at Control's generation, which a refused Start may have raised.
    let equals = if saved.uploaded.is_some() { req.target_restore_point_id } else { req.prev_restore_point_id.context("an unchanged disk of no restore point")? };
    let (st_note, generation, (epoch, token)) = (st.clone(), req.authoritative_generation, (req.cluster_epoch, req.barrier_token));
    let digests = saved.digests;
    // The fence once more right before the record: one that closed while this held the lock.
    tokio::task::spawn_blocking(move || -> std::result::Result<(), OpErr> {
        st_note.verify_rpc_cluster_fence(name, id, epoch, token)?;
        Ok(st_note.note_saved(id, now.pair, generation, equals, &digests)?)
    })
    .await
    .map_err(|e| OpErr::Other(e.into()))??;
    let (manifest_stats, new_pack_stats) = match saved.uploaded {
        Some((up, m_stats)) => (Some(m_stats), up.uploaded_pack),
        None => (None, None),
    };
    Ok(NodeSnapshotResp {
        ok: true,
        pause_ms: 0,
        rounds: 0,
        staged_bytes: 0,
        queued_ms: 0,
        compared: saved.compared,
        captured_at,
        unchanged: manifest_stats.is_none(),
        manifest_stats,
        new_pack_stats,
        incremental: saved.incremental,
        changed_bytes: saved.changed_bytes,
        upload_ms: upload_started.elapsed().as_millis() as u64,
        node_ms: clock.received().elapsed().as_millis() as u64,
    })
}

async fn api_delete_sandbox(
    State(st): State<NodeState>,
    Json(req): Json<NodeDeleteSandboxReq>,
) -> Result<Json<NodeDeleteSandboxResp>, (StatusCode, Json<serde_json::Value>)> {
    let st_task = st.clone();
    let res = tokio::spawn(async move {
        // A save holds the lock only to begin and to record: the Delete cancels it under the lock,
        // once it goes ahead (`delete_sandbox_inner`).
        let lock = st_task.sandbox_lock(req.sandbox_id);
        let _guard = lock.lock().await;
        st_task.verify_rpc_cluster_fence(
            "Delete",
            req.sandbox_id,
            req.cluster_epoch,
            req.barrier_token,
        )?;
        // Without a bound, every run of its epoch (a Delete that passed its fence is about it).
        let max_pair = Some(
            req.max_generation
                .map_or((req.cluster_epoch.max(1), i64::MAX), |mg| (req.max_epoch.unwrap_or(req.cluster_epoch.max(1)), mg)),
        );
        let tomb_pair = req
            .tombstone_generation
            .map(|tg| (req.tombstone_epoch.unwrap_or(req.cluster_epoch.max(1)), tg));
        delete_sandbox_inner(
            &st_task,
            req.sandbox_id,
            max_pair,
            tomb_pair,
            false,
            req.purge_dirty,
        )
        .await
        .map_err(OpErr::Other)
    })
    .await
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    match res {
        Ok(r) => Ok(Json(r)),
        Err(e) => Err(e.into_http()),
    }
}

async fn delete_sandbox_inner(
    st: &NodeState,
    sandbox_id: Uuid,
    max_pair: Option<(i64, i64)>,
    tombstone_pair: Option<(i64, i64)>,
    stop_vm_only: bool,
    purge_dirty: bool,
) -> Result<NodeDeleteSandboxResp> {
    let vm_opt = st.running_vms.lock().unwrap().get(&sandbox_id).cloned();
    // Blind R7 P2-2: Fail closed on corrupt/unreadable records when `!purge_dirty`!
    let sidecar_opt = match st.records.disk(sandbox_id) {
        Ok(s) => s,
        Err(e) if purge_dirty => {
            warn!(%sandbox_id, "corrupt disk record during purge_dirty delete; proceeding with purge: {e:#}");
            None
        }
        Err(e) => return Err(e),
    };
    let journal_opt = match st.read_journal(sandbox_id) {
        Ok(j) => j,
        Err(e) if purge_dirty => {
            warn!(%sandbox_id, "corrupt journal during purge_dirty delete; proceeding with purge: {e:#}");
            None
        }
        Err(e) => return Err(e),
    };

    // ADR 0011 Decision 2: `(epoch, generation)` pair-qualified fencing: NEVER delete a newer activation!
    if let Some(mp) = max_pair {
        if vm_opt
            .as_ref()
            .is_some_and(|v| (v.cluster_epoch, v.generation) > mp)
            // A journal raised by a Start that was refused and is idle again holds no disk.
            || journal_opt.as_ref().is_some_and(|j| j.active_phase != JournalPhase::Idle && j.highest_pair() > mp)
            || (!stop_vm_only
                && sidecar_opt
                    .as_ref()
                    .is_some_and(|s| (s.cluster_epoch, s.generation) > mp))
        {
            return Ok(NodeDeleteSandboxResp {
                ok: true,
                vm_stopped: false,
                lv_removed: false,
            });
        }
    }

    // Without `purge_dirty`, a disk goes only when its own record says it is saved, or doomed:
    // one without a record, or with the record of another volume, may be ahead of storage. A
    // stop alone does not ask LVM before it stops the VM.
    let disk_may_be_ahead = !stop_vm_only && {
        let volumes = st.volumes.clone();
        let disk = tokio::task::spawn_blocking(move || volumes.find(&Kind::Disk(sandbox_id))).await??;
        disk.filter(|v| !v.incomplete).is_some_and(|volume| {
            let record = sidecar_opt.as_ref().filter(|r| r.lvm_uuid == volume.lvm_uuid);
            record.is_none_or(|r| r.local_dirty() && !r.doomed)
        })
    };
    let effective_stop_vm_only = stop_vm_only || (!purge_dirty && disk_may_be_ahead);
    if effective_stop_vm_only && !stop_vm_only {
        warn!(
            %sandbox_id,
            ?max_pair,
            "refusing to purge local_dirty LV without purge_dirty=true"
        );
        if vm_opt.is_none() {
            return Ok(NodeDeleteSandboxResp {
                ok: true,
                vm_stopped: false,
                lv_removed: false,
            });
        }
    }
    // It goes ahead: before it stops the VM or writes anything, a save of a run at most its bound
    // gives up (without a bound, any: a Delete that passed its fence is about the node's epoch).
    match max_pair {
        Some(bound) => st.autosaves.cancel_at_most(sandbox_id, bound),
        None => st.autosaves.cancel(sandbox_id),
    }

    let unit = vm_opt
        .as_ref()
        .map(|v| v.unit_name.clone())
        .unwrap_or_else(|| st.unit_name(sandbox_id));
    let tap = vm_opt.as_ref().map(|v| v.tap_name.clone());
    let tap_idx = vm_opt.as_ref().map(|v| v.tap_idx);

    let vm_stopped = tokio::task::spawn_blocking(move || -> bool {
        let vm_ok = stop_systemd_unit(&unit).is_ok();
        if vm_ok {
            if let Some(t) = tap {
                free_slot(&t);
            }
        }
        vm_ok
    })
    .await?;

    if vm_stopped {
        st.running_vms.lock().unwrap().remove(&sandbox_id);
        if let Some(idx) = tap_idx {
            st.slots.lock().unwrap().release(idx);
        }
        st.remove_vm_meta(sandbox_id);
        // Write a pair tombstone journal so late Starts <= (epoch, gen) are fenced (filtering out
        // sentinel `i64::MAX`). Blind R9 P2-4: propagate journal write errors (fail-closed)!
        let is_real_pair = |&(ep, g): &(i64, i64)| ep < i64::MAX - 1 && g < i64::MAX - 1;
        let fence_pair = journal_opt
            .as_ref()
            .map(|j| j.highest_pair())
            .into_iter()
            .chain(vm_opt.as_ref().map(|v| (v.cluster_epoch, v.generation)))
            .chain(sidecar_opt.as_ref().map(|s| (s.cluster_epoch, s.generation)))
            .chain(max_pair.filter(is_real_pair))
            .chain(tombstone_pair.filter(is_real_pair))
            .max();
        if let Some((fe, fg)) = fence_pair {
            st.write_journal(&SandboxJournal::idle_at(sandbox_id, fe, fg))
                .with_context(|| format!("persist tombstone journal for {sandbox_id}"))?;
        }
    }

    if vm_stopped && effective_stop_vm_only {
        // The disk stays, its marks end: the next Start clears them again.
        anyhow::ensure!(st.let_go_of_marks(sandbox_id, max_pair, MARKS_PATIENCE).await?, "a copy of the save of {sandbox_id} is still under way");
    }
    let lv_removed = !effective_stop_vm_only && vm_stopped && st.remove_local_disk(sandbox_id, None, max_pair).await?;

    if !vm_stopped || (!effective_stop_vm_only && !lv_removed) {
        bail!(
            "sandbox {} cleanup incomplete (vm_stopped={vm_stopped}, lv_removed={lv_removed})",
            sandbox_id
        );
    }

    Ok(NodeDeleteSandboxResp {
        ok: true,
        vm_stopped,
        lv_removed,
    })
}

/// Makes room in the volume group on Control's request: deletes the named stopped disks, in the
/// order given, until the group has the free space asked for. Control
/// alone decides which disks are only a cache; this node deletes one only if its own record
/// agrees (`evict_disk_locked`).
///
/// Whether an eviction pass goes on to its next disk. Room is asked for until the group has
/// it; a caller that has no use for less (`all_or_nothing`: a Start, the background target)
/// gets no disk deleted for room once the disks still to come, `still_evictable_mib` at most,
/// could not make it: they keep their Sandboxes' next Starts fast.
fn evict_more(req: &NodeEvictDisksReq, room_mib: i64, still_evictable_mib: i64) -> bool {
    let cannot_make_room = req.all_or_nothing && room_mib.saturating_add(still_evictable_mib) < req.want_free_mib;
    room_mib < req.want_free_mib && !cannot_make_room
}

async fn api_evict_disks(
    State(st): State<NodeState>,
    Json(req): Json<NodeEvictDisksReq>,
) -> Result<Json<NodeEvictDisksResp>, (StatusCode, Json<serde_json::Value>)> {
    // Detached, so that a caller that goes away cannot leave a disk half given up.
    tokio::spawn(async move {
        let space = |st: &NodeState| {
            let volumes = st.volumes.clone();
            async move { tokio::task::spawn_blocking(move || volumes.space()).await? }
        };
        // What giving up a disk frees at most: the disk. Nothing for a disk that has been
        // started since Control named it: it will not be given up.
        let st_list = st.clone();
        let disks = tokio::task::spawn_blocking(move || st_list.volumes.list()).await??;
        let frees_at_most = |disk: &EvictableDisk, in_use: &BTreeMap<Uuid, u64>| -> i64 {
            if in_use.contains_key(&disk.sandbox_id) {
                return 0;
            }
            disks.iter().filter(|v| v.kind == Kind::Disk(disk.sandbox_id)).map(|v| (v.bytes >> 20) as i64).sum()
        };
        info!(want_free_mib = req.want_free_mib, all_or_nothing = req.all_or_nothing, disks = req.disks.len(), "asked to make room");
        let mut evicted = Vec::new();
        for (nth, disk) in req.disks.iter().enumerate() {
            // Room being wiped is room to come.
            let now = space(&st).await?;
            let in_use = st.volumes.in_use();
            let still_evictable_mib: i64 = req.disks[nth..].iter().map(|d| frees_at_most(d, &in_use)).sum();
            if evicted.len() == MAX_EVICTIONS_PER_REQUEST || !evict_more(&req, now.free_mib + now.wipe_debt_mib, still_evictable_mib) {
                break;
            }
            // The server shuts down: its disks stay, for their Sandboxes' first Starts once it is back.
            if st.shutdown.draining() {
                info!("not evicting local disks: the server shuts down");
                break;
            }
            // A Sandbox whose lock is held is being started, stopped, saved or deleted: its
            // disk is in use, and waiting for it would hold up the caller for as long.
            let lock = st.sandbox_lock(disk.sandbox_id);
            let Ok(_guard) = lock.try_lock() else {
                info!(sandbox_id = %disk.sandbox_id, "not evicting the local disk: the Sandbox is busy");
                continue;
            };
            match evict_disk_locked(&st, req.cluster_epoch, req.barrier_token, disk).await {
                Ok(()) => {
                    info!(sandbox_id = %disk.sandbox_id, generation = disk.generation, "evicted a saved stopped disk to make room");
                    evicted.push(disk.sandbox_id);
                }
                Err(why) => info!(sandbox_id = %disk.sandbox_id, "not evicting the local disk: {why:#}"),
            }
        }
        let after = space(&st).await?;
        anyhow::Ok(NodeEvictDisksResp {
            evicted,
            total_disk_mib: after.total_mib,
            free_disk_mib: after.free_mib,
            lane_mib: after.lane_mib,
            wipe_debt_mib: after.wipe_debt_mib,
            space_stamp: after.stamp,
        })
    })
    .await
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?
    .map(Json)
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")))
}

/// Deletes one stopped disk Control named as evictable. MUST be called under `sandbox_lock`.
/// Refused unless the request is from the current cluster epoch, no save of the disk is in
/// flight, and the disk is at rest at exactly the generation and restore point Control named
/// (`evictable_at_rest`): a Start, a Stop or a save that got here first keeps its disk.
async fn evict_disk_locked(
    st: &NodeState,
    cluster_epoch: i64,
    barrier_token: Option<Uuid>,
    disk: &EvictableDisk,
) -> Result<()> {
    let id = disk.sandbox_id;
    if let Err(e) = st.verify_rpc_cluster_fence("Evict", id, cluster_epoch, barrier_token) {
        bail!("{e:?}");
    }
    // A disk being saved is not evicted. Every save claims its slot under the Sandbox's lock, which
    // the caller holds: none begins while the disk is removed.
    if st.autosaves.in_flight(id).is_some() {
        bail!("a save of the disk is in flight");
    }
    let st_here = st.clone();
    let here = tokio::task::spawn_blocking(move || st_here.disk_here(id)).await??;
    let record = here.as_ref().map(|(record, _)| record.clone());
    evictable_at_rest(
        disk,
        st.running_vms.lock().unwrap().contains_key(&id),
        st.read_journal(id)?.map(|j| j.active_phase),
        record.as_ref(),
    )
    .map_err(anyhow::Error::msg)?;

    if !st.remove_local_disk(id, here.as_ref().map(|(_, volume)| volume.lvm_uuid.as_str()), Some((disk.cluster_epoch, disk.generation))).await? {
        bail!("the disk could not be given up");
    }
    Ok(())
}

/// Tries again to remove every doomed disk (`DiskRecord::doomed`), each under its Sandbox's
/// lock and only while `doomed_disk_removable`. A Sandbox that is busy waits for the next time.
async fn remove_doomed_disks(st: &NodeState) {
    let Ok(records) = st.records.disks() else {
        return;
    };
    for sandbox_id in records.iter().filter(|r| r.doomed).map(|r| r.sandbox_id) {
        let lock = st.sandbox_lock(sandbox_id);
        let Ok(_guard) = lock.try_lock() else {
            continue;
        };
        // While a quarantine is pending every disk, doomed ones too, is for the quarantine.
        if st.quarantine_pending() {
            return;
        }
        // Read again under the lock: a Start may have replaced the disk meanwhile.
        let (Ok(Some(sc)), Ok(journal)) = (st.records.disk(sandbox_id), st.read_journal(sandbox_id)) else {
            continue;
        };
        let removable = doomed_disk_removable(
            &sc,
            st.running_vms.lock().unwrap().contains_key(&sandbox_id),
            journal.map(|j| j.active_phase),
            st.observed_cluster_epoch.load(Ordering::SeqCst),
        );
        if removable {
            if let Err(e) = st.remove_local_disk(sandbox_id, Some(&sc.lvm_uuid), Some(sc.pair())).await {
                warn!(%sandbox_id, "removing the disk of a failed Start failed, will try again: {e:#}");
            }
        }
    }
}

/// Reaps a dead VMM under `sandbox_lock` ONLY IF the current `running_vms` entry STILL matches
/// the observed dead generation AND is STILL inactive (prevents removing a newer activation!).
async fn reap_dead_vm_locked<F>(st: &NodeState, observed: &PersistedVm, is_alive: F) -> bool
where
    F: Fn(&str) -> bool + Send + 'static,
{
    let current = st.running_vms.lock().unwrap().get(&observed.sandbox_id).cloned();
    let Some(cur) = current else {
        return false;
    };
    if (cur.cluster_epoch, cur.generation) != (observed.cluster_epoch, observed.generation) {
        return false;
    }
    let unit = cur.unit_name.clone();
    let still_alive = tokio::task::spawn_blocking(move || is_alive(&unit))
        .await
        .unwrap_or(true);
    if still_alive {
        return false;
    }
    let removed = {
        let mut guard = st.running_vms.lock().unwrap();
        if guard.get(&observed.sandbox_id).is_some_and(|v| {
            (v.cluster_epoch, v.generation) == (observed.cluster_epoch, observed.generation)
        }) {
            guard.remove(&observed.sandbox_id)
        } else {
            None
        }
    };
    if let Some(vm) = removed {
        // An autosave of the VM that is gone is of no use, and would keep the disk's save
        // (`save-stopped`) from starting.
        // Not waited for: the heartbeat goes on while a copy of the disk is stuck in its drive.
        if let Err(e) = st.let_go_of_marks(vm.sandbox_id, Some((vm.cluster_epoch.max(1), vm.generation)), Duration::ZERO).await {
            warn!(sandbox_id = %vm.sandbox_id, "the marks of a dead VM's disk: {e:#}");
        }
        let tap = vm.tap_name.clone();
        let _ = tokio::task::spawn_blocking(move || free_slot(&tap)).await;
        st.slots.lock().unwrap().release(vm.tap_idx);
        st.remove_vm_meta(vm.sandbox_id);
        if let Ok(Some(j)) = st.read_journal(vm.sandbox_id) {
            if j.active_pair() == Some((vm.cluster_epoch, vm.generation)) {
                let _ = st.write_journal(&SandboxJournal::idle_at(
                    vm.sandbox_id,
                    j.highest_epoch,
                    j.highest_generation,
                ));
            }
        }
        true
    } else {
        false
    }
}

/// ADR 0011 Decision 1: Operator Promote handler: saves a quarantined disk (`quar_<id>`) as a new
/// restore point, compared with its base image, through Control's create-only PUT links. The
/// disk itself is only read.
async fn api_promote_quarantine(
    State(st): State<NodeState>,
    Json(req): Json<NodePromoteQuarantineReq>,
) -> Result<Json<NodePromoteQuarantineResp>, (StatusCode, Json<serde_json::Value>)> {
    let (waiting, mut asked) = SaveAsked::now(st.shutdown.saves_given_up());
    let st_task = st.clone();
    let res = tokio::spawn(async move {
        let lock = st_task.sandbox_lock(req.sandbox_id);
        let _guard = asked.lock(&lock, req.sandbox_id).await?;
        st_task.verify_rpc_cluster_fence(
            "PromoteQuarantine",
            req.sandbox_id,
            req.cluster_epoch,
            req.barrier_token,
        )?;
        let st_list = st_task.clone();
        let reports = tokio::task::spawn_blocking(move || st_list.quarantined_disks()).await.map_err(|e| OpErr::Other(e.into()))?.map_err(OpErr::Other)?;
        let disk = reports.into_iter().find(|q| q.quarantine_id == req.quarantine_id).ok_or_else(|| {
            OpErr::Conflict(format!("quarantined disk {} not found on node", req.quarantine_id))
        })?;
        if disk.sandbox_id != req.sandbox_id {
            return Err(OpErr::Conflict(format!(
                "quarantined disk {} belongs to sandbox {} != {}",
                req.quarantine_id, disk.sandbox_id, req.sandbox_id
            )));
        }
        if disk.base_version != req.base_version {
            return Err(OpErr::Conflict(format!(
                "quarantined disk {} was filled from base image '{}', the request names '{}'",
                req.quarantine_id, disk.base_version, req.base_version
            )));
        }
        let captured_at = Utc::now();
        let base = BaseRef::new(&req.base_version, &req.base_sha256).map_err(OpErr::Other)?;
        let clock = asked.clock.clone();
        let op = Operation {
            name: "PromoteQuarantine",
            sandbox_id: req.sandbox_id,
            generation: req.generation,
            op_id: req.op_id,
            cluster_epoch: req.cluster_epoch,
            barrier_token: req.barrier_token,
            clock: Some(clock.clone()),
        };
        // The base image's download tells no progress and is shared with Starts: a plain wait,
        // which only the save's ceiling or the fence ends. It runs on its own, so that one this
        // promote stops waiting for still ends as a download does, its staging volume settled.
        let ensuring = {
            let (st, version, sha256) = (st_task.clone(), req.base_version.clone(), req.base_sha256.clone());
            tokio::spawn(async move { st.ensure_base(&version, Some(&sha256)).await })
        };
        let waiting = clock.waiting();
        let based = asked
            .while_waited_for(until_fenced(&st_task, op.clone(), async {
                disks::give_up(&clock, ensuring, "the download of the base image").await?.map_err(anyhow::Error::from)?
            }))
            .await;
        drop(waiting);
        based.map_err(|e| {
            match clearing(&e) {
                Some(secs) => OpErr::Later(ortam_proto::SPACE_BEING_CLEARED, secs),
                None => OpErr::Other(e),
            }
        })?;
        let save = SaveTarget {
            base: &base,
            prev: None,
            pack_id: req.target_pack_id,
            pack_chunks_per_object: req.target_pack_chunks_per_object,
            pack_key_hex: &req.target_pack_key_hex,
            restore_point_id: req.target_restore_point_id,
            manifest_key_hex: &req.target_manifest_key_hex,
        };
        let saving = until_fenced(&st_task, op.clone(), st_task.save_at_rest(op, Kind::Quarantined(req.quarantine_id), save, None, None, false, false));
        let saved = asked.while_waited_for(saving).await;
        info!(sandbox_id = %req.sandbox_id, longest_still_ms = asked.clock.longest_still().as_millis() as u64, moved_bytes = asked.clock.moved().bytes(), ok = saved.is_ok(), "a promote's save ended");
        let saved = saved.map_err(OpErr::Other)?;
        let (up, m_stats) = saved.uploaded.ok_or_else(|| OpErr::Other(anyhow::anyhow!("a promote uploads its manifest")))?;
        Ok::<NodePromoteQuarantineResp, OpErr>(NodePromoteQuarantineResp {
            ok: true,
            captured_at,
            manifest_stats: Some(m_stats),
            new_pack_stats: up.uploaded_pack,
            error: None,
        })
    })
    .await
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    drop(waiting);

    match res {
        Ok(r) => Ok(Json(r)),
        Err(e) => Err(e.into_http()),
    }
}

async fn discard_quarantine_inner(st: &NodeState, quarantine_id: Uuid) -> Result<bool> {
    let record = st.records.quarantined(quarantine_id)?;
    let volumes = st.volumes.clone();
    let volume = tokio::task::spawn_blocking(move || volumes.find(&Kind::Quarantined(quarantine_id))).await??;
    let lock_key = record.as_ref().map(|r| r.sandbox_id).or(volume.as_ref().and_then(|v| v.sandbox)).unwrap_or(quarantine_id);
    // Blind R10 P1-4: under the Sandbox's lock, so that a discard never races a promote of the
    // same disk.
    let lock = st.sandbox_lock(lock_key);
    let _guard = lock.lock().await;
    st.readers.none_of(&Kind::Quarantined(quarantine_id)).await;
    let st_q = st.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        st_q.volumes.release(&Kind::Quarantined(quarantine_id), None)?;
        st_q.records.remove_quarantined(quarantine_id)
    })
    .await??;
    // Reg R10 P2-2: an idempotent retry answers `true` once volume and record are gone.
    Ok(true)
}

async fn api_discard_quarantine(
    State(st): State<NodeState>,
    Json(req): Json<NodeDiscardQuarantineReq>,
) -> Result<Json<NodeDiscardQuarantineResp>, (StatusCode, Json<serde_json::Value>)> {
    let st_task = st.clone();
    let res = tokio::spawn(async move {
        st_task.verify_rpc_cluster_fence(
            "DiscardQuarantine",
            req.quarantine_id,
            req.cluster_epoch,
            req.barrier_token,
        )?;
        let removed = discard_quarantine_inner(&st_task, req.quarantine_id)
            .await
            .map_err(OpErr::Other)?;
        Ok::<NodeDiscardQuarantineResp, OpErr>(NodeDiscardQuarantineResp { ok: true, removed })
    })
    .await
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    match res {
        Ok(r) => Ok(Json(r)),
        Err(e) => Err(e.into_http()),
    }
}

async fn api_run_exec(
    State(st): State<NodeState>,
    Json(req): Json<NodeExecReq>,
) -> Result<Json<NodeExecStatusResp>, (StatusCode, Json<serde_json::Value>)> {
    // Detached: a caller that goes away does not end a launch half way.
    tokio::spawn(run_exec(st, req)).await.map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?
}

async fn run_exec(
    st: NodeState,
    req: NodeExecReq,
) -> Result<Json<NodeExecStatusResp>, (StatusCode, Json<serde_json::Value>)> {
    // #2: Acquire per-sandbox lifecycle lock across cluster fence, `(epoch, generation)` check, AND
    // activation-unique vsock launch so Stop/Start/Restore can NEVER race an in-flight Exec!
    let lock = st.sandbox_lock(req.sandbox_id);
    let _guard = lock.lock().await;

    // Reg R10 P2-3 + R11 P0-1: Enforce BOTH `cluster_epoch` AND `barrier_token` on Exec!
    st.verify_rpc_cluster_fence("Exec", req.sandbox_id, req.cluster_epoch, req.barrier_token)
        .map_err(OpErr::into_http)?;

    let vm = st
        .running_vms
        .lock()
        .unwrap()
        .get(&req.sandbox_id)
        .cloned()
        .ok_or_else(|| err_resp(StatusCode::CONFLICT, "sandbox not running on this node"))?;
    let req_pair = (req.cluster_epoch.max(1), req.generation);
    if (vm.cluster_epoch, vm.generation) != req_pair {
        return Err(err_resp(
            StatusCode::CONFLICT,
            format!(
                "sandbox (epoch, generation) mismatch: running {:?} != requested {:?}",
                (vm.cluster_epoch, vm.generation),
                req_pair
            ),
        ));
    }

    let status = spawn_exec_background(
        st.executions.clone(),
        st.spools.clone(),
        vm.vsock(),
        req,
        st.control.clone(),
    )
    .await
    .map_err(|e| match e {
        ExecLaunchError::PreLaunch(_) => err_resp(StatusCode::CONFLICT, e),
        ExecLaunchError::Ambiguous(_) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    })?;

    Ok(Json(status))
}

/// Kills a running Execution's cgroup in the guest, the way its timeout would. The outcome is
/// reported by the Execution's own stream when the command ends (`exec::exit_outcome`).
async fn api_cancel_exec(
    State(st): State<NodeState>,
    AxumPath(exec_id): AxumPath<Uuid>,
    Json(req): Json<NodeExecCancelReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    st.verify_rpc_cluster_fence("ExecCancel", req.sandbox_id, req.cluster_epoch, req.barrier_token)
        .map_err(OpErr::into_http)?;
    let vm = st
        .running_vms
        .lock()
        .unwrap()
        .get(&req.sandbox_id)
        .cloned()
        .filter(|vm| (vm.cluster_epoch, vm.generation) == (req.cluster_epoch.max(1), req.generation))
        .ok_or_else(|| err_resp(StatusCode::CONFLICT, "that activation is not running on this node"))?;

    // Set before the kill: the stream reads it when the kill ends the command.
    if let Some(rec) = st.executions.lock().unwrap().get_mut(&exec_id) {
        if rec.sandbox_id != req.sandbox_id {
            return Err(err_resp(StatusCode::CONFLICT, "that Execution runs in another Sandbox"));
        }
        rec.cancel_requested = true;
    }
    let cancel = GuestReq::ExecCancel { exec_id: exec_id.to_string() };
    match guest_simple_rpc(vm.vsock(), &cancel, Duration::from_secs(5)).await {
        Ok(GuestResp::Ok { .. }) => Ok(Json(serde_json::json!({ "ok": true }))),
        Ok(other) => Err(err_resp(StatusCode::BAD_GATEWAY, format!("guest refused the cancel: {other:?}"))),
        Err(e) => Err(err_resp(StatusCode::BAD_GATEWAY, format!("cancel did not reach the guest: {e:#}"))),
    }
}

#[derive(Deserialize)]
struct OutputQuery {
    #[serde(default)]
    stdout_offset: u64,
    #[serde(default)]
    stderr_offset: u64,
    #[serde(default = "default_limit")]
    limit: usize,
    #[serde(default)]
    wait_ms: u64,
}
fn default_limit() -> usize {
    65536
}

/// The longest an output read waits for news, whatever the request asks for.
const MAX_OUTPUT_WAIT: Duration = Duration::from_secs(30);

/// The output of an Execution from the given offsets: at most `limit` bytes of each stream,
/// once, as base64. With `wait_ms`, a read that finds nothing new waits until there is output,
/// the Execution ends, or the time is over, and then answers with what there is. A waiting
/// read holds no lock and nothing but its connection.
async fn api_read_exec_output(
    State(st): State<NodeState>,
    AxumPath(exec_id): AxumPath<Uuid>,
    Query(q): Query<OutputQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let limit = q.limit.min(MAX_OUTPUT_READ_BYTES);
    let give_up = tokio::time::Instant::now() + Duration::from_millis(q.wait_ms).min(MAX_OUTPUT_WAIT);
    loop {
        let record = |st: &NodeState| st.executions.lock().unwrap().get(&exec_id).map(|rec| (rec.finished, rec.changed.clone()));
        // Listening starts before the look at the Execution and its spool, so neither its end
        // nor anything written in between is missed.
        let changed = record(&st).map(|(_, changed)| changed);
        let mut news = std::pin::pin!(changed.as_deref().map(tokio::sync::Notify::notified));
        if let Some(news) = news.as_mut().as_pin_mut() {
            news.enable();
        }
        // Whether it has ended is read before the output: everything was written by then, so
        // an answer that says `finished` and carries no bytes is at the end of both streams.
        // An Execution this process has no record of has ended if its spool says so.
        let running = record(&st).map(|(finished, _)| !finished);
        let failed = |e: anyhow::Error| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}"));
        // Both streams are opened before either is read, so that a spool removed meanwhile is
        // either read whole or not at all. A stream that is not there: this node has nothing of
        // the Execution, any more (the spool was removed) or yet (it is made at launch). Said
        // with `410`, which Control reads as exactly that, so that it does not take it for an
        // Execution without output, nor for a failed read. A stream or an end that cannot be
        // looked at is a failed read.
        let spools = st.spools.clone();
        let read = tokio::task::spawn_blocking(move || {
            let finished = match running {
                Some(running) => Ok(!running),
                None => spools.finished(exec_id),
            };
            let read = spools.with_streams(exec_id, |stdout, stderr| {
                Ok((read_slice(stdout, q.stdout_offset, limit)?, read_slice(stderr, q.stderr_offset, limit)?))
            })?;
            read.map(|read| Ok((finished?, read))).transpose()
        });
        let read = read.await.map_err(anyhow::Error::from).flatten().map_err(failed)?;
        let Some((finished, ((stdout, stdout_total), (stderr, stderr_total)))) = read else {
            return Err(err_resp(StatusCode::GONE, format!("this node has no output of Execution {exec_id}")));
        };
        // Only a running Execution has news to wait for.
        let waited = match news.as_pin_mut() {
            Some(news) if running == Some(true) && stdout.is_empty() && stderr.is_empty() => {
                tokio::time::timeout_at(give_up, news).await.is_ok()
            }
            _ => false,
        };
        if waited {
            continue;
        }
        let b64 = base64::engine::general_purpose::STANDARD;
        return Ok(Json(serde_json::json!({
            "stdout_b64": b64.encode(&stdout),
            "stderr_b64": b64.encode(&stderr),
            "stdout_next_offset": q.stdout_offset + stdout.len() as u64,
            "stderr_next_offset": q.stderr_offset + stderr.len() as u64,
            "stdout_total_bytes": stdout_total,
            "stderr_total_bytes": stderr_total,
            "finished": finished,
        })));
    }
}

async fn api_health() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "ok": true }))
}

/// Keeps the VMs that survived a restart of the node whose journal says they run (or are being
/// stopped) at their activation; every other one is mid-boot or unknown and is stopped. Only a
/// stop that is positively confirmed drops a VM's tracking, its slot and its record of the VM;
/// one that cannot be stopped stays tracked, journaled `Stopping` (`normalize_journals`) for the
/// heartbeat to stop, and its disk stays doomed if it was booting.
/// A stopped VM wrote to its disk: one that is not doomed loses its record before the VM's, so
/// that the start of the volumes, now or after a crash, quarantines it (nobody knows what it is).
fn reconcile_rehydrated_vms_with<FStop, FTap>(
    survived: BTreeMap<Uuid, PersistedVm>,
    vms_dir: &Path,
    journals_dir: &Path,
    records: &Records,
    slots: &mut SlotAllocator,
    stop_unit: FStop,
    del_tap: FTap,
) -> Result<BTreeMap<Uuid, PersistedVm>>
where
    FStop: Fn(&str) -> bool,
    FTap: Fn(&str),
{
    let mut valid = BTreeMap::new();
    for (sbx_id, vm) in survived {
        let pair = (vm.cluster_epoch, vm.generation);
        let journal = read_sandbox_journal(journals_dir, sbx_id).with_context(|| format!("fail-closed startup: corrupt journal for {sbx_id}"))?;
        let up = journal.is_some_and(|j| j.active_pair() == Some(pair) && matches!(j.active_phase, JournalPhase::Running | JournalPhase::Stopping));
        if up {
            valid.insert(sbx_id, vm);
            continue;
        }
        warn!(sandbox_id = %sbx_id, vm_generation = vm.generation, unit = %vm.unit_name, "stopping a VM found at startup that never came up");
        if stop_unit(&vm.unit_name) {
            if records.disk(sbx_id)?.is_some_and(|r| !r.doomed) {
                records.remove_disk(sbx_id)?;
            }
            del_tap(&vm.tap_name);
            let _ = std::fs::remove_file(vms_dir.join(format!("{sbx_id}.json")));
            slots.release(vm.tap_idx);
            continue;
        }
        warn!(sandbox_id = %sbx_id, unit = %vm.unit_name, "failed to stop a VM that never came up; retaining VM tracking and slot");
        // The VM may be running and is tracked from here on, journaled `Stopping`
        // (`normalize_journals`): the heartbeat stops it. It never counts as running, so its
        // disk stays doomed if it was booting.
        valid.insert(sbx_id, vm);
    }
    Ok(valid)
}

/// The journal of `vm` running, after `before`: what a Start or Stop that is over left
/// unfinished is dropped, nothing it counted is.
fn journal_of_running_vm(vm: &PersistedVm, before: Option<&SandboxJournal>) -> SandboxJournal {
    let pair = (vm.cluster_epoch, vm.generation);
    let (highest_epoch, highest_generation) = before.map_or(pair, |j| j.highest_pair().max(pair));
    let (ended_epoch, ended_generation) = before.map_or((0, 0), |j| j.effective_ended_pair());
    SandboxJournal {
        sandbox_id: vm.sandbox_id,
        highest_epoch,
        highest_generation,
        ended_epoch,
        ended_generation,
        active_phase: JournalPhase::Running,
        active_epoch: Some(vm.cluster_epoch),
        active_generation: Some(vm.generation),
        active_op_id: None,
        vsock_socket: Some(vm.vsock_socket.clone()),
    }
}

/// The journals of the VMs that survived a restart say they run, and those of no VM say nothing
/// is under way. A surviving VM that was being stopped, by a Stop of the process before or by
/// this start (one that never came up and could not be stopped,
/// `reconcile_rehydrated_vms_with`), is journaled `Stopping`: the heartbeat stops it and then
/// lets go of it (`settle_running_journal`). Fails closed on a corrupt journal.
fn normalize_journals(survived: &BTreeMap<Uuid, PersistedVm>, journals_dir: &Path) -> Result<()> {
    for (sbx_id, vm) in survived {
        let prev_j = read_sandbox_journal(journals_dir, *sbx_id).with_context(|| format!("fail-closed startup: corrupt journal for {sbx_id}"))?;
        let ran = prev_j.as_ref().is_some_and(|j| j.active_pair() == Some((vm.cluster_epoch, vm.generation)) && j.active_phase == JournalPhase::Running);
        let running = journal_of_running_vm(vm, prev_j.as_ref());
        let journal = if ran { running } else { SandboxJournal { active_phase: JournalPhase::Stopping, ..running } };
        write_sandbox_journal(journals_dir, &journal)?;
    }
    for j in list_sandbox_journals_strict(journals_dir)? {
        if !survived.contains_key(&j.sandbox_id) && j.active_phase != JournalPhase::Idle {
            write_sandbox_journal(journals_dir, &SandboxJournal::idle_at(j.sandbox_id, j.highest_epoch, j.highest_generation))?;
        }
    }
    Ok(())
}

/// `save` until it ends, or until the node's fence refuses its operation (a restore fence, or a
/// quarantine that became due), looked at every second: a Stop's Final and a promote hold the
/// Sandbox's lock for their whole save, and the fence pass, which never waits for that lock,
/// takes the Sandbox only once they let go of it. Their link asks see the fence too; their
/// compare does not.
async fn until_fenced<T>(st: &NodeState, op: Operation, save: impl std::future::Future<Output = Result<T>>) -> Result<T> {
    let fenced = async {
        loop {
            tokio::time::sleep(FENCE_LOOK_EVERY).await;
            if let Err(e) = st.verify_rpc_cluster_fence(op.name, op.sandbox_id, op.cluster_epoch, op.barrier_token) {
                return anyhow::anyhow!("the save gave up for the node's fence: {e:?}");
            }
        }
    };
    tokio::select! {
        biased;
        fenced = fenced => Err(fenced),
        saved = save => saved,
    }
}

/// How often a save that holds the Sandbox's lock looks at the node's fence.
const FENCE_LOOK_EVERY: Duration = Duration::from_secs(1);

/// A stopped save's compare until it ends (when its clock gives up: `disks::give_up`) or the save is
/// cancelled (409): then nobody waits for it, its read stops at its next slot, and the caller lets
/// the Sandbox go.
async fn compare_while_wanted<T>(compare: impl std::future::Future<Output = Result<T>>, slot: &autosave::AutosaveSlot, stopped: &AtomicBool, id: Uuid) -> Result<T, OpErr> {
    tokio::select! {
        biased;
        () = slot.cancelled() => {
            stopped.store(true, Ordering::SeqCst);
            Err(OpErr::Conflict(format!("the save of the stopped disk of {id} was cancelled (a Start, Stop or Delete, or its Control no longer waits)")))
        }
        compared = compare => Ok(compared?),
    }
}

/// Whether a heartbeat's delete or quarantine may concern the Sandbox as it is here now: its VM
/// (else its disk) at most at the command's pair, and a cache purge only of a disk still saved as
/// the command names. A late command about an older run leaves a newer run's saves alone.
fn heartbeat_delete_concerns(st: &NodeState, cmd: &ortam_proto::SandboxDeleteCmd) -> bool {
    let record = st.records.disk(cmd.sandbox_id).ok().flatten();
    let vm = st.running_vms.lock().unwrap().get(&cmd.sandbox_id).map(|vm| (vm.cluster_epoch, vm.generation));
    let pair = vm.or(record.as_ref().map(DiskRecord::pair));
    pair.is_none_or(|pair| pair <= (cmd.max_epoch, cmd.max_generation)) && saved::purge_still_meant(cmd, record.as_ref())
}

/// A heartbeat command with `quarantine`: stops the Sandbox's VM and moves its disk into
/// quarantine, when they are at most the command's `(epoch, generation)`. The caller holds the
/// Sandbox's lock. What is not done now is asked for again with the next heartbeat.
async fn stop_and_quarantine_sandbox(st: &NodeState, cmd: &ortam_proto::SandboxDeleteCmd, cluster_epoch: i64) {
    let sandbox_id = cmd.sandbox_id;
    let at_most = (cmd.max_epoch, cmd.max_generation);
    let vm = st.running_vms.lock().unwrap().get(&sandbox_id).cloned();
    let record = match st.records.disk(sandbox_id) {
        Ok(record) => record,
        Err(e) => return warn!(%sandbox_id, "unreadable disk record; VM and disk are left alone: {e:#}"),
    };
    let pair = record.as_ref().map(DiskRecord::pair).or(vm.as_ref().map(|vm| (vm.cluster_epoch, vm.generation)));
    if pair.is_none_or(|pair| pair > at_most) {
        return;
    }
    // Nothing of a newer run either: not its VM, not a journal raised by one (as the stop part
    // below looks too), before anything is cancelled.
    let journal = match st.read_journal(sandbox_id) {
        Ok(journal) => journal,
        Err(e) => return warn!(%sandbox_id, "unreadable journal; VM and disk are left alone: {e:#}"),
    };
    if vm.as_ref().is_some_and(|vm| (vm.cluster_epoch, vm.generation) > at_most) || journal.is_some_and(|j| j.active_phase != JournalPhase::Idle && j.highest_pair() > at_most) {
        return;
    }
    st.autosaves.cancel_at_most(sandbox_id, at_most);
    if let Some(vm) = &vm {
        // As on a Stop: give the guest a moment to write out what it holds in memory.
        let _ = guest_simple_rpc(vm.vsock(), &GuestReq::Sync, Duration::from_secs(2)).await;
    }
    match delete_sandbox_inner(st, sandbox_id, Some(at_most), None, true, false).await {
        // Nothing was stopped: a newer run is there, its disk stays.
        Ok(stopped) if !stopped.vm_stopped => return,
        Ok(_) => {}
        Err(e) => return warn!(%sandbox_id, "stopping the VM before quarantine failed: {e:#}"),
    }
    if st.running_vms.lock().unwrap().contains_key(&sandbox_id) {
        return;
    }
    st.quarantine_disk(sandbox_id, cluster_epoch, record, Some(at_most)).await;
}

/// How long a pass goes on starting visits and waiting for them. A visit that takes longer (a
/// command that does not answer) goes on under its Sandbox's lock, and the pass answers that it
/// is not done.
const FENCE_PASS_PATIENCE: Duration = Duration::from_secs(20);

/// How many visits of a pass work at once, so that their blocking calls keep to a few threads.
const FENCE_VISITS_AT_ONCE: usize = 16;

/// How many visits may be under way on the node at once, those the passes stopped waiting for
/// too: a visit stuck in a command keeps a blocking thread, and these many leave the node's
/// threads to everything else.
const FENCE_VISITS_OUTSTANDING: usize = 64;

/// ADR 0011 Decisions 1 & 2, for a new restore fence or a new enrollment: every save is cancelled,
/// every VM stopped, every journal ended and every local disk moved into quarantine. The caller has
/// closed the fence first (`quarantine_pending`). The Sandboxes: every one with its lock held (an
/// operation that passed the fence before it closed), a VM, a save in flight, a journal that is
/// not Idle or a disk. Each is taken only if its lock is free now: its saves are cancelled at once,
/// then it is visited, a few at a time, each visit a task that holds the Sandbox's lock until it
/// ends. A Sandbox that is busy, not visited in time or not finished is named and makes the
/// answer `false`; the next heartbeat's pass takes it again. `true` only once every Sandbox was
/// visited in full.
async fn stop_and_quarantine_for_restore_fence(st: &NodeState, restore_epoch: i64) -> bool {
    fence_pass(st, restore_epoch, FENCE_PASS_PATIENCE).await
}

/// The pass, starting visits and waiting for them for `patience`.
async fn fence_pass(st: &NodeState, restore_epoch: i64, patience: Duration) -> bool {
    let mut done = true;
    let locks: Vec<_> = st.sandbox_locks.lock().unwrap().iter().map(|(id, lock)| (*id, lock.clone())).collect();
    let mut sandboxes: BTreeSet<Uuid> = locks.into_iter().filter(|(_, lock)| lock.try_lock().is_err()).map(|(id, _)| id).collect();
    sandboxes.extend(st.running_vms.lock().unwrap().keys());
    sandboxes.extend(st.autosaves.sandboxes());
    match list_sandbox_journals_strict(&st.journals_dir()) {
        Ok(journals) => sandboxes.extend(journals.iter().filter(|j| j.active_phase != JournalPhase::Idle).map(|j| j.sandbox_id)),
        Err(e) => {
            warn!("listing the journals for the quarantine failed: {e:#}");
            done = false;
        }
    }
    // Every save of before the fence gives up now, whatever its run, before any visit and before
    // LVM is asked for the disks.
    for sandbox_id in &sandboxes {
        if let Ok(_guard) = st.sandbox_lock(*sandbox_id).try_lock() {
            st.stop_cancels_saves(*sandbox_id);
        }
    }
    // Once every change of the group so far is flushed: a disk whose move into quarantine was
    // not flushed is still listed as a disk.
    let st_list = st.clone();
    match tokio::task::spawn_blocking(move || st_list.volumes.list_flushed()).await.map_err(anyhow::Error::from).and_then(|r| r) {
        Ok(volumes) => sandboxes.extend(volumes.into_iter().filter_map(|v| match v.kind {
            Kind::Disk(id) => Some(id),
            _ => None,
        })),
        Err(e) => {
            warn!("listing the disks for the quarantine failed: {e:#}");
            done = false;
        }
    }
    let until = tokio::time::Instant::now() + patience;
    let mut waiting = sandboxes.into_iter().peekable();
    let mut working = tokio::task::JoinSet::new();
    let mut whose = BTreeMap::new();
    loop {
        while working.len() < FENCE_VISITS_AT_ONCE && tokio::time::Instant::now() < until {
            let Some(&sandbox_id) = waiting.peek() else { break };
            // Both taken before the visit is a task: a visit the pass stops waiting for holds
            // them until it ends. No place now: the next visit that ends gives one back (with
            // none under way, the Sandboxes left are named below).
            let Ok(place) = st.fence_visits.clone().try_acquire_owned() else { break };
            waiting.next();
            let Ok(guard) = st.sandbox_lock(sandbox_id).try_lock_owned() else {
                warn!(%sandbox_id, "the Sandbox is busy: the quarantine takes it on the next heartbeat");
                done = false;
                continue;
            };
            let st = st.clone();
            let visit = working.spawn(async move {
                let _place = place;
                fence_sandbox(&st, sandbox_id, guard, restore_epoch).await
            });
            whose.insert(visit.id(), sandbox_id);
        }
        let Ok(next) = tokio::time::timeout_at(until, working.join_next_with_id()).await else {
            break;
        };
        match next {
            None => break,
            Some(Ok((visit, visited))) => {
                whose.remove(&visit);
                done &= visited;
            }
            Some(Err(e)) => {
                let sandbox_id = whose.remove(&e.id());
                warn!(?sandbox_id, "the quarantine's visit failed: {e}");
                done = false;
            }
        }
    }
    for sandbox_id in whose.values() {
        warn!(%sandbox_id, "the quarantine's visit goes on after the pass, under the Sandbox's lock");
    }
    for sandbox_id in waiting {
        warn!(%sandbox_id, "the quarantine did not reach the Sandbox in time, or too many of its visits are under way: it takes it on a later heartbeat");
        done = false;
    }
    // Never aborted halfway: the visits still working go on, each holding its Sandbox's lock.
    working.detach_all();
    done && whose.is_empty()
}

/// One Sandbox's part of `stop_and_quarantine_for_restore_fence`, under its lock (`_guard`).
/// Whether it is done: no save, VM or open journal of it left, and no disk of it outside
/// quarantine.
async fn fence_sandbox(st: &NodeState, sandbox_id: Uuid, _guard: tokio::sync::OwnedMutexGuard<()>, restore_epoch: i64) -> bool {
    // Everything of before the fence goes, whatever its run (also what began since the sweep).
    st.stop_cancels_saves(sandbox_id);
    let vm = st.running_vms.lock().unwrap().get(&sandbox_id).cloned();
    if let Some(vm) = vm {
        let _ = guest_simple_rpc(vm.vsock(), &GuestReq::Sync, Duration::from_secs(2)).await;
        // Whatever run it is of: a Start after the fence is refused by it.
        if let Err(e) = delete_sandbox_inner(st, sandbox_id, None, None, true, false).await {
            warn!(%sandbox_id, "stopping the VM for the quarantine failed: {e:#}");
            return false;
        }
    }
    if st.running_vms.lock().unwrap().contains_key(&sandbox_id) {
        warn!(%sandbox_id, "the VM still runs: its disk stays out of quarantine until it is stopped");
        return false;
    }
    match st.read_journal(sandbox_id) {
        Ok(Some(j)) if j.active_phase != JournalPhase::Idle => {
            if let Err(e) = st.write_journal(&SandboxJournal::idle_at(sandbox_id, j.highest_epoch, j.highest_generation)) {
                warn!(%sandbox_id, "ending the journal for the quarantine failed: {e:#}");
                return false;
            }
        }
        Ok(_) => {}
        Err(e) => {
            warn!(%sandbox_id, "unreadable journal: {e:#}");
            return false;
        }
    }
    // Looked for under the lock: a disk a Start made after the listing goes too.
    let record = match st.records.disk(sandbox_id) {
        Ok(record) => record,
        Err(e) => {
            warn!(%sandbox_id, "unreadable disk record: {e:#}");
            return false;
        }
    };
    st.quarantine_disk(sandbox_id, restore_epoch, record, None).await
}

/// What a heartbeat answer's fences ask of the node. A new restore fence is persisted first, which
/// closes the node's fence; one that cannot be persisted keeps it closed (`quarantine_due`) and
/// nothing else is done until a later answer. A quarantine after a new enrollment closes it too.
/// One pass does whatever is asked; once it is done in full the restore fence is acknowledged and
/// the enrollment's quarantine no longer closes the fence. An answer that asks for no such
/// quarantine opens it, and is recorded for this enrollment (`NodeIdentity::trust`). Whether the
/// answer tells of a restore fence not acknowledged before it, and `Some`: whether the
/// enrollment's quarantine Control asked for was done in full.
async fn act_on_fences(st: &NodeState, cluster_epoch: i64, barrier_token: Option<Uuid>, quarantine_local_disks: bool) -> (bool, Option<bool>) {
    // ADR 0011 Decisions 1 & 2 + Blind R9 P1-3: Stop VMs & quarantine local disks ONLY for an
    // unacknowledged `(cluster_epoch, barrier_token)` fence (NEVER on a delayed
    // `restore_barrier_active: true` for an already-acked fence!).
    let (prev_ep, prev_ack) = {
        let _tok_g = st.observed_barrier_token.lock().unwrap();
        let ack_g = st.acked_barrier_token.lock().unwrap();
        (st.observed_cluster_epoch.load(Ordering::SeqCst), *ack_g)
    };
    let needs_restore_stop = cluster_epoch > 1 && (cluster_epoch > prev_ep || (cluster_epoch == prev_ep && barrier_token != prev_ack));
    let restore_fenced = needs_restore_stop
        && match st.persist_observed_cluster_state(cluster_epoch, barrier_token, false) {
            Ok(_) => true,
            Err(e) => {
                warn!("failed to persist restore fence epoch={cluster_epoch} token={barrier_token:?}: {e:#}");
                false
            }
        };
    if needs_restore_stop && !restore_fenced {
        st.quarantine_due.store(true, Ordering::SeqCst);
        // And closed after a restart too, as far as the drive allows.
        st.enrollment_trusted.store(false, Ordering::SeqCst);
        if let Err(e) = st.identity.distrust() {
            warn!("forgetting that Control trusts this enrollment failed: {e:#}");
        }
        return (true, quarantine_local_disks.then_some(false));
    }
    if !needs_restore_stop {
        if let Err(e) = st.persist_observed_cluster_state(cluster_epoch, barrier_token, true) {
            warn!("failed to persist observed_cluster_state epoch={cluster_epoch} token={barrier_token:?}: {e:#}");
        }
    }
    if !quarantine_local_disks {
        st.quarantine_due.store(false, Ordering::SeqCst);
        if !st.enrollment_trusted.load(Ordering::SeqCst) {
            match st.identity.trust() {
                Ok(()) => st.enrollment_trusted.store(true, Ordering::SeqCst),
                Err(e) => warn!("recording that Control trusts this enrollment failed: {e:#}"),
            }
        }
    } else {
        // This node enrolled again after it was fenced or revoked: nothing it still holds is
        // trusted. Control asks again until the node's report is clean.
        st.quarantine_due.store(true, Ordering::SeqCst);
    }
    if !quarantine_local_disks && !restore_fenced {
        return (needs_restore_stop, None);
    }
    let done = stop_and_quarantine_for_restore_fence(st, cluster_epoch).await;
    if !done {
        warn!("the quarantine of the local disks is not complete yet; it is tried again on the next heartbeat");
    } else if restore_fenced {
        match st.persist_observed_cluster_state(cluster_epoch, barrier_token, true) {
            Ok(_) => info!(cluster_epoch, barrier_token = ?barrier_token, "stopped all VMs, quarantined local disks, and persisted restore fence ack"),
            Err(e) => warn!("failed to persist acked_barrier_token: {e:#}"),
        }
    }
    if done && quarantine_local_disks {
        st.quarantine_due.store(false, Ordering::SeqCst);
    }
    (needs_restore_stop, quarantine_local_disks.then_some(done))
}

/// Whether a journal may not be up to date: it says `Running` and no VM of the Sandbox is
/// tracked, or it says `Starting` or `Stopping`. That is normal while an operation has the
/// Sandbox's lock.
fn running_journal_is_stale(st: &NodeState, journal: &SandboxJournal) -> bool {
    let tracked = st.running_vms.lock().unwrap().contains_key(&journal.sandbox_id);
    match journal.active_phase {
        JournalPhase::Idle => false,
        JournalPhase::Running => !tracked,
        JournalPhase::Starting | JournalPhase::Stopping => true,
    }
}

/// The Sandbox's lock is held. A journal that says `Running` without a VM here is one of a VM
/// that ended, whose next write failed; one that says `Starting` or `Stopping` is of a Start or
/// Stop that is over (it held the lock) whose last write failed. Without a VM it is journaled as
/// ended, once no process of the VM is left either (`is_alive`, of its unit). A `Starting` or
/// `Stopping` whose VM is still tracked is of a Start that failed and could not stop its VM, or
/// of a stop that did not finish (a Stop that could not stop the VM, a VM a node start found and
/// could not stop): the VM is stopped again (`stop`, true once systemd shows it exited) and then
/// let go of as the reaper does; its disk, doomed if it was booting, then goes. Until then the
/// journal stays as it is, and the node reports it so.
async fn settle_running_journal<F, G>(st: &NodeState, sandbox_id: Uuid, is_alive: F, stop: G) -> Result<()>
where
    F: Fn(&str) -> bool + Send + 'static,
    G: Fn(&str) -> bool + Send + 'static,
{
    let Some(journal) = st.read_journal(sandbox_id)? else {
        return Ok(());
    };
    if journal.active_phase == JournalPhase::Idle {
        return Ok(());
    }
    let tracked = st.running_vms.lock().unwrap().get(&sandbox_id).cloned();
    if let Some(vm) = tracked {
        let unit = vm.unit_name.clone();
        if journal.active_phase != JournalPhase::Running && tokio::task::spawn_blocking(move || stop(&unit)).await? {
            reap_dead_vm_locked(st, &vm, |_| false).await;
        }
        return Ok(());
    }
    let unit = st.unit_name(sandbox_id);
    if tokio::task::spawn_blocking(move || is_alive(&unit)).await? {
        return Ok(());
    }
    let (epoch, generation) = journal.highest_pair();
    st.write_journal(&SandboxJournal::idle_at(sandbox_id, epoch, generation))
}

/// The activations whose VMs run here.
fn running_activations(vms: &BTreeMap<Uuid, PersistedVm>) -> BTreeMap<Uuid, spool::Activation> {
    vms.iter().map(|(id, vm)| (*id, (vm.cluster_epoch, vm.generation))).collect()
}

fn build_activation_reports(st: &NodeState) -> Vec<NodeActivationReport> {
    let mut map: BTreeMap<Uuid, NodeActivationReport> = BTreeMap::new();
    // Counted first and let go: reading the VMs' counters below must not hold up Executions.
    let mut unfinished: BTreeMap<Uuid, u32> = BTreeMap::new();
    for e in st.executions.lock().unwrap().values().filter(|e| !e.finished) {
        *unfinished.entry(e.sandbox_id).or_default() += 1;
    }
    let count_execs = |sid: Uuid| -> u32 { unfinished.get(&sid).copied().unwrap_or(0) };

    for j in list_sandbox_journals(&st.journals_dir()) {
        if let (Some(phase), Some(act_gen)) = (j.active_phase.as_report_str(), j.active_generation) {
            map.insert(
                j.sandbox_id,
                NodeActivationReport {
                    sandbox_id: j.sandbox_id,
                    cluster_epoch: j.active_epoch.unwrap_or(j.highest_epoch),
                    generation: act_gen,
                    phase: phase.to_owned(),
                    vsock_socket: j.vsock_socket,
                    active_executions: count_execs(j.sandbox_id),
                    ssh_connected: false,
                    unwritten_since: None,
                    unwritten_at: None,
                    last_minute: None,
                    // Put in right before the report is sent.
                    start_idle_ms: None,
                },
            );
        }
    }

    for vm in st.running_vms.lock().unwrap().values() {
        map.entry(vm.sandbox_id).or_insert_with(|| NodeActivationReport {
            sandbox_id: vm.sandbox_id,
            cluster_epoch: vm.cluster_epoch,
            generation: vm.generation,
            phase: "Running".to_owned(),
            vsock_socket: Some(vm.vsock_socket.clone()),
            active_executions: count_execs(vm.sandbox_id),
            ssh_connected: false,
            unwritten_since: None,
            unwritten_at: None,
            last_minute: None,
            start_idle_ms: None,
        });
    }

    // The newest time Control gave the node, read before anything below: on Control's clock
    // the report was put together after it. Control's idle rules and the end of a Stop that
    // did not happen read it; with `unwritten_since` `None` it says nothing about the disk.
    let control_time = *st.control_time.lock().unwrap();
    let running: Vec<PersistedVm> = st.running_vms.lock().unwrap().values().cloned().collect();
    st.activity.lock().unwrap().retain(|id, _| running.iter().any(|vm| vm.sandbox_id == *id));
    st.login_handoffs.lock().unwrap().retain(|_, at| at.elapsed() < activity::WINDOW);
    for vm in &running {
        if let Some(rep) = map.get_mut(&vm.sandbox_id).filter(|r| r.phase == "Running") {
            st.find_control_group(vm);
            rep.unwritten_since = st.saves.unwritten_since(vm.sandbox_id);
            rep.unwritten_at = control_time;
        }
    }

    map.into_values().collect()
}

/// What one VM did in its last minute (`NodeState::last_minute`), and when it was read.
type Reading = (Instant, Option<ortam_proto::VmUsage>);

/// Reads what each running VM of `reports` did in its last minute. The heartbeat does this
/// last, right before the report goes out: anything that held it up before (the group's lock,
/// which another Sandbox's Start, Stop or Delete can hold for tens of seconds) then leaves the
/// readings fresh. A VM that no longer runs as its report says is not read.
fn read_last_minutes(st: &NodeState, reports: &[(Uuid, i64, i64)]) -> BTreeMap<Uuid, Reading> {
    let mut read = BTreeMap::new();
    for &(sandbox_id, cluster_epoch, generation) in reports {
        let vm = st.running_vms.lock().unwrap().get(&sandbox_id).cloned();
        let Some(vm) = vm.filter(|vm| (vm.cluster_epoch, vm.generation) == (cluster_epoch, generation)) else {
            continue;
        };
        let at = Instant::now();
        read.insert(sandbox_id, (at, st.last_minute(&vm)));
    }
    read
}

/// Puts each VM's reading into its report, unless it was taken more than `max_age` before
/// `now`: then it says nothing about now. Only that VM's last minute is then unknown.
fn put_last_minutes(reports: &mut [NodeActivationReport], read: &BTreeMap<Uuid, Reading>, now: Instant, max_age: Duration) {
    for rep in reports {
        rep.last_minute = read
            .get(&rep.sandbox_id)
            .filter(|(at, _)| now.saturating_duration_since(*at) <= max_age)
            .and_then(|(_, did)| *did);
    }
}

/// How long one lookup of the cluster's endpoints may take.
const RESOLVE_WITHIN: Duration = Duration::from_secs(5);
/// How often the endpoints are looked up again while Control names the same ones.
const RESOLVE_AGAIN_EVERY: Duration = Duration::from_secs(300);
/// How soon they are looked up again while one has no address or did not resolve.
const RESOLVE_RETRY_AFTER: Duration = Duration::from_secs(10);
/// A Start of a Sandbox with a network waits until the node knows the cluster's endpoints:
/// after Control's first answer and one round of lookups. A node that just started knows them
/// within a heartbeat (3 s) and a round (at most 5 s); Control passes a refusal on to the caller
/// rather than asking again, so the Start waits that long first.
const CLUSTER_KNOWN_WAIT: Duration = Duration::from_secs(15);
/// When a Start refused for that may be asked for again.
const CLUSTER_KNOWN_WITHIN: Duration = Duration::from_secs(5);

/// Whether the node knows the cluster's endpoints, waiting up to `CLUSTER_KNOWN_WAIT` for them.
async fn cluster_known(cluster: &net::Cluster) -> bool {
    let deadline = Instant::now() + CLUSTER_KNOWN_WAIT;
    while !cluster.ready() {
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    true
}

/// The lookups of the cluster's endpoints that run, at most one per endpoint. A lookup cannot
/// be cancelled: one that takes longer than its round goes on, and its endpoint is not looked
/// up again until it has ended. So lookups never pile up, and none holds up another endpoint's.
/// At most `LOOKUPS_AT_ONCE` run, also of endpoints no longer named: each holds a thread of the
/// pool that the node's other blocking work shares.
#[derive(Default)]
struct Lookups {
    running: tokio::task::JoinSet<std::io::Result<Vec<std::net::SocketAddr>>>,
    of: BTreeMap<tokio::task::Id, String>,
    /// When each endpoint's last lookup started, counted in lookups.
    started: BTreeMap<String, u64>,
    count: u64,
}

/// Tokio's pool holds 512 threads.
const LOOKUPS_AT_ONCE: usize = 32;

impl Lookups {
    /// Whether a lookup of `endpoint` runs: started now, or still running from before. None
    /// starts while `LOOKUPS_AT_ONCE` run.
    fn start(&mut self, endpoint: &str) -> bool {
        if self.of.values().any(|running| running == endpoint) {
            return true;
        }
        if self.running.len() >= LOOKUPS_AT_ONCE {
            return false;
        }
        let name = endpoint.to_owned();
        let task = self.running.spawn_blocking(move || std::net::ToSocketAddrs::to_socket_addrs(name.as_str()).map(Iterator::collect));
        self.of.insert(task.id(), endpoint.to_owned());
        self.count += 1;
        self.started.insert(endpoint.to_owned(), self.count);
        true
    }

    /// `endpoints`, those whose lookup started longest ago, or never, first: past the bound,
    /// each endpoint gets its turn, however long the lookups take.
    fn in_turn<'a>(&mut self, endpoints: &'a BTreeSet<String>) -> Vec<&'a String> {
        self.started.retain(|endpoint, _| endpoints.contains(endpoint));
        let mut ordered: Vec<&String> = endpoints.iter().collect();
        ordered.sort_by_key(|endpoint| self.started.get(*endpoint).copied());
        ordered
    }

    /// The next lookup that ended and what it found, `None` when none runs.
    async fn next(&mut self) -> Option<(String, std::io::Result<Vec<std::net::SocketAddr>>)> {
        let (task, found) = match self.running.join_next_with_id().await? {
            Ok(done) => done,
            Err(e) => (e.id(), Err(std::io::Error::other(e.to_string()))),
        };
        Some((self.of.remove(&task).expect("every lookup is named"), found))
    }

    fn is_empty(&self) -> bool {
        self.running.is_empty()
    }
}

/// The IPv4 address and port of a looked-up address; an IPv4-mapped IPv6 one is IPv4.
/// Sandboxes have no IPv6.
fn ipv4_of(addr: std::net::SocketAddr) -> Option<SocketAddrV4> {
    match addr {
        std::net::SocketAddr::V4(v4) => Some(v4),
        std::net::SocketAddr::V6(v6) => v6.ip().to_ipv4_mapped().map(|ip| SocketAddrV4::new(ip, v6.port())),
    }
}

/// Puts what one lookup of `endpoint` found among `resolved`, as IPv4 addresses. Two lookups of
/// one endpoint add up, and a failed one takes nothing from one that found addresses.
fn record(resolved: &mut BTreeMap<String, Result<BTreeSet<SocketAddrV4>>>, endpoint: String, found: std::io::Result<Vec<std::net::SocketAddr>>) {
    let found = found.with_context(|| format!("look up {endpoint}")).map(|addrs| addrs.into_iter().filter_map(ipv4_of).collect());
    match resolved.entry(endpoint) {
        std::collections::btree_map::Entry::Occupied(mut held) => match (held.get_mut(), found) {
            (Ok(addrs), Ok(more)) => addrs.extend(more),
            (Ok(_), Err(_)) => {}
            (held, found) => *held = found,
        },
        std::collections::btree_map::Entry::Vacant(free) => {
            free.insert(found);
        }
    }
}

/// Every endpoint (`host:port`) looked up, within `RESOLVE_WITHIN`: at once, or, past
/// `LOOKUPS_AT_ONCE`, as soon as another lookup ends. One whose lookup of an earlier round still
/// runs gets what that one finds.
async fn resolve_round(endpoints: &BTreeSet<String>, lookups: &mut Lookups) -> BTreeMap<String, Result<BTreeSet<SocketAddrV4>>> {
    // An address needs no lookup, and never waits behind lookups that do not end.
    let mut resolved = BTreeMap::new();
    for endpoint in endpoints {
        if let Ok(addr) = endpoint.parse::<std::net::SocketAddr>() {
            record(&mut resolved, endpoint.clone(), Ok(vec![addr]));
        }
    }
    let names: BTreeSet<String> = endpoints.iter().filter(|endpoint| !resolved.contains_key(*endpoint)).cloned().collect();
    let mut waiting = lookups.in_turn(&names);
    waiting.retain(|endpoint| !lookups.start(endpoint));
    let deadline = tokio::time::Instant::now() + RESOLVE_WITHIN;
    // Not for an endpoint no longer named whose lookup does not end.
    while !endpoints.iter().all(|endpoint| resolved.contains_key(endpoint))
        && let Ok(Some((endpoint, found))) = tokio::time::timeout_at(deadline, lookups.next()).await
    {
        if endpoints.contains(&endpoint) {
            record(&mut resolved, endpoint, found);
        }
        waiting.retain(|endpoint| !lookups.start(endpoint));
    }
    for endpoint in endpoints {
        resolved.entry(endpoint.clone()).or_insert_with(|| match waiting.contains(&endpoint) {
            true => Err(anyhow::anyhow!("{LOOKUPS_AT_ONCE} lookups ran all round; {endpoint} is looked up at the next round")),
            false => Err(anyhow::anyhow!("{endpoint} was not looked up within {} s", RESOLVE_WITHIN.as_secs())),
        });
    }
    resolved
}

/// Each endpoint `named` with every address it had while named: what a round found is added,
/// and a failed or empty lookup takes nothing away. So a failing DNS opens no endpoint to
/// Sandboxes, and a round-robin answer does not load the table again. An endpoint no longer
/// named is gone.
fn merge_seen(
    seen: &BTreeMap<String, BTreeSet<SocketAddrV4>>,
    named: &BTreeSet<String>,
    mut resolved: BTreeMap<String, Result<BTreeSet<SocketAddrV4>>>,
) -> BTreeMap<String, BTreeSet<SocketAddrV4>> {
    named
        .iter()
        .map(|endpoint| {
            let mut addrs = seen.get(endpoint).cloned().unwrap_or_default();
            match resolved.remove(endpoint) {
                Some(Ok(found)) => addrs.extend(found),
                Some(Err(e)) => warn!("Sandboxes stay kept from the addresses the cluster's endpoint {endpoint} had: {e:#}"),
                None => {}
            }
            (endpoint.clone(), addrs)
        })
        .collect()
}

/// Tells the network table the addresses of the endpoints Control names (`named`, `None` before
/// its first answer) and of Control itself: after each change of what it names, and every
/// `RESOLVE_AGAIN_EVERY`. One round at a time, off the heartbeat. What a lookup that missed its
/// round finds is told when it comes.
async fn resolve_cluster(
    mut named: tokio::sync::watch::Receiver<Option<BTreeSet<String>>>,
    control: String,
    mut seen: BTreeMap<String, BTreeSet<SocketAddrV4>>,
    mut carried: BTreeSet<SocketAddrV4>,
    mut lookups: Lookups,
    cluster: net::Cluster,
) {
    let mut endpoints = BTreeSet::from([control.clone()]);
    // Until a round has looked up what Control named, the table holds what it carried over.
    let mut told = false;
    let mut failed = false;
    // The endpoints a lookup of these rounds has answered, with IPv4 addresses or none (an
    // IPv6 one). Not those of `seen`, whose lookups at the start may have failed.
    let mut answered: BTreeSet<String> = BTreeSet::new();
    loop {
        let listed = named.borrow_and_update().clone();
        if let Some(mut listed) = listed {
            listed.insert(control.clone());
            endpoints = listed;
            let resolved = resolve_round(&endpoints, &mut lookups).await;
            failed = resolved.values().any(Result::is_err);
            answered.extend(resolved.iter().filter(|(_, found)| found.is_ok()).map(|(endpoint, _)| endpoint.clone()));
            answered.retain(|endpoint| endpoints.contains(endpoint));
            seen = merge_seen(&seen, &endpoints, resolved);
            // A list Control changed during the round is not the one the round answered.
            let current = !named.has_changed().unwrap_or(true);
            cluster.tell(to_tell(&seen, &endpoints, &answered, current, &mut carried));
            told = true;
        }
        let next_round = tokio::time::Instant::now() + next_round_in(&answered, &endpoints, failed);
        loop {
            tokio::select! {
                changed = named.changed() => if changed.is_err() { return } else { break },
                () = tokio::time::sleep_until(next_round) => break,
                Some((endpoint, found)) = lookups.next(), if !lookups.is_empty() => {
                    let mut resolved = BTreeMap::new();
                    record(&mut resolved, endpoint, found);
                    answered.extend(resolved.iter().filter(|(endpoint, found)| found.is_ok() && endpoints.contains(*endpoint)).map(|(endpoint, _)| endpoint.clone()));
                    seen = merge_seen(&seen, &endpoints, resolved);
                    if told {
                        let current = !named.has_changed().unwrap_or(true);
                        cluster.tell(to_tell(&seen, &endpoints, &answered, current, &mut carried));
                    }
                }
            }
        }
    }
}

/// What the table is told: every address the named endpoints had, and those carried over from
/// the table a node left, until a lookup has answered each endpoint of Control's `current`
/// list. Until then a carried one may be the only one known of an endpoint that does not
/// resolve.
fn to_tell(
    seen: &BTreeMap<String, BTreeSet<SocketAddrV4>>,
    endpoints: &BTreeSet<String>,
    answered: &BTreeSet<String>,
    current: bool,
    carried: &mut BTreeSet<SocketAddrV4>,
) -> BTreeSet<SocketAddrV4> {
    if current && endpoints.is_subset(answered) {
        carried.clear();
    }
    seen.values().flatten().chain(carried.iter()).copied().collect()
}

/// How long until the next round: soon while a named endpoint was never answered or the last
/// round's lookup of one failed.
fn next_round_in(answered: &BTreeSet<String>, endpoints: &BTreeSet<String>, failed: bool) -> Duration {
    if failed || !endpoints.is_subset(answered) { RESOLVE_RETRY_AFTER } else { RESOLVE_AGAIN_EVERY }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "ortam_node=info".into()),
        )
        .init();
    let cli = Cli::parse();
    match cli.command {
        Some(Command::Join(join)) => return identity::join(join).await,
        Some(Command::Enrollment(args)) => return identity::enrollment(args).await,
        Some(Command::Network(command)) => return net::command(command),
        None => {}
    }
    let Some(args) = cli.serve else {
        bail!("nothing to do: pass the serving options (see --help) or run `ortam-node join`");
    };
    // Before anything else: a shutdown while the node starts finds the VMs that survived its restart.
    let early_term = early_term(args.state_dir.join("vms"))?;
    let phase = early_term.phase.clone();
    let served = serve(args, early_term).await;
    // A start that failed while an early SIGTERM syncs the guests does not end the node before it.
    if served.is_err() && phase.load(Ordering::SeqCst) == ENDING {
        warn!("the node did not start: {:#}", served.as_ref().err().unwrap());
        std::future::pending::<()>().await;
    }
    served
}

/// Starts the node and serves until a `SIGTERM`, which `early_term` takes until then.
async fn serve(args: Args, early_term: EarlyTerm) -> Result<()> {
    let identity = Arc::new(NodeIdentity::load(&args.identity_dir, &args.node_id)?);
    let control = ControlClient::new(&args.control_url, &identity)?;
    let listen: std::net::SocketAddr = args
        .listen
        .parse()
        .with_context(|| format!("invalid --listen '{}' (expected ip:port)", args.listen))?;

    // What the host must be to run VMs at all, before the group is touched: a node that refuses
    // to start for it takes no group.
    jail::require_ksm_off()?;
    jail::require_kvm_for_vms()?;
    // Its transfers to and from the object store trust the operating system's store.
    ortam_pki::os_tls()?;
    let (ssh_uid, ssh_gid) = local::user(&args.ssh_user)
        .with_context(|| format!("--ssh-user {}: deploy/host-prepare.sh creates the user ortam-ssh runs as", args.ssh_user))?;
    for (what, path) in [
        ("--state-dir", args.state_dir.clone()),
        ("--kernel-dir", args.kernel_dir.clone().unwrap_or_else(|| args.state_dir.join("kernels"))),
        ("--ch-bin", args.ch_bin.clone()),
    ] {
        jail::require_plain_path(what, &path)?;
    }

    // The group's lock, then whose group it is: in a group that is not this state directory's,
    // and with a state directory that is not the group's, nothing is changed.
    let group = Arc::new(volumes::lvm::LvmGroup::find(&args.vg)?);
    let running_vms: Arc<Mutex<BTreeMap<Uuid, PersistedVm>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let vg = args.vg.clone();
    let volumes = Volumes::open_resumed(group, &args.state_dir, volumes::lock_group(&args.vg)?, args.lanes, running_vms.clone(), &|| save::forget_earlier_cuts(&vg))?;
    for sub in ["vms", "cache", "journals", "runs"] {
        vm::create_dir_durably(&args.state_dir.join(sub))?;
    }
    let records = Records::new(&args.state_dir);

    jail::require_plain_path("the device path of --vg", &PathBuf::from(format!("/dev/{}", args.vg)))?;
    let claims = Path::new(net::SLOT_CLAIMS_DIR);
    let (mut slot_claim, slots) =
        net::claim_slots(claims, args.tap_base_idx, || net::slots_to_run(args.tap_base_idx, net::table_range(args.tap_base_idx), claims))?;

    let kernel_dir = args.kernel_dir.clone().unwrap_or_else(|| args.state_dir.join("kernels"));
    let kernel_dir = Arc::new(kernel::KernelDir::new(kernel_dir)?);
    let guest_bin = match &args.guest_bin {
        Some(path) => path.clone(),
        None => std::env::current_exe().context("find this program's path")?.with_file_name("ortam-guest"),
    };
    let guest = Arc::new(guest::GuestImage::build(&guest_bin, &args.state_dir.join("guest"))?);
    info!(program = %guest_bin.display(), sha256 = %guest.program_sha256, "the guest program VMs boot");
    // Decision 3: Nodes hold ZERO S3 credentials; all object reads/writes use Control-signed links!
    let presigned = PresignedHttpClient::new()?;
    let volume_bases = Arc::new(VolumeBases { volumes: volumes.clone(), records: records.clone(), digesting: Default::default() });
    let bases = Bases::new("base image", volume_bases.clone(), presigned.clone());

    let mut slot_alloc = SlotAllocator::new(slots);
    let raw_survived = rehydrate_surviving_vms(&args.state_dir.join("vms"), &mut slot_alloc)?;
    let survived = reconcile_rehydrated_vms_with(
        raw_survived,
        &args.state_dir.join("vms"),
        &args.state_dir.join("journals"),
        &records,
        &mut slot_alloc,
        |u| stop_systemd_unit(u).is_ok(),
        free_slot,
    )?;
    normalize_journals(&survived, &args.state_dir.join("journals"))?;
    // Every volume the node finds: a disk without its record goes to quarantine unless its VM
    // survived; what was not finished, or had ended, is wiped (ADR 0025, point 3).
    let running: BTreeMap<Uuid, (i64, i64)> = survived.iter().map(|(id, vm)| (*id, (vm.cluster_epoch, vm.generation))).collect();
    *running_vms.lock().unwrap() = survived.clone();
    volumes.reconcile(&records, &running)?;
    volumes.take_new_extents()?;
    volumes.note_absent()?;
    volumes.set_fault("udev", udev::fault(&args.vg));
    let discards = volumes.probe_discards().unwrap_or_else(|e| {
        warn!("the discard probe failed; volumes are wiped with zeros: {e:#}");
        false
    });
    info!(discards, fault = ?volumes.fault(), "the volume group is this node's");
    let saves = Arc::new(save::Saves::start(args.lanes, volumes.clone(), &args.vg)?);
    for id in survived.keys() {
        saves.adopt(*id);
    }

    slot_alloc.refuse_slots_in_use_by_others(&net::interfaces_held_open()?)?;
    jail::refuse_slot_users_in_use(slot_alloc.free())?;
    jail::bound_run_dirs(&args.state_dir.join("runs"), slots.count)?;
    jail::require_vm_users(slots.indices())?;
    // Control's address goes into the very first table; the heartbeat answers name the rest of
    // the cluster's endpoints.
    let control_endpoint = ortam_pki::authority_of(&args.control_url)?.to_owned();
    let mut lookups = Lookups::default();
    let only_control = BTreeSet::from([control_endpoint.clone()]);
    let control_seen = merge_seen(&BTreeMap::new(), &only_control, resolve_round(&only_control, &mut lookups).await);
    let (network, found) = net::Network::install(slots, args.egress_interface.as_deref(), control_seen.values().flatten().copied().collect())
        .inspect_err(|_| net::Network::links_down(slots))
        .context("cannot set up Sandbox networking on this host; the interfaces of running Sandboxes are down")?;
    slot_claim.commit();
    info!(table_was = ?found, "Sandbox network is set up");
    let network_fault = network.fault();
    let (cluster, carried) = (network.cluster(), network.carried());
    let network = Arc::new(Mutex::new(network));
    let (named_endpoints, named) = tokio::sync::watch::channel(None);
    tokio::spawn(resolve_cluster(named, control_endpoint, control_seen, carried, lookups, cluster.clone()));

    let spools = spool::Spools::open(
        args.state_dir.join("output"),
        spool::Limits::for_slots(slots.count),
        &running_activations(&running_vms.lock().unwrap()),
    )
    .context("reading the Execution output on the disk")?;
    // The node is set up: from here on it wipes what there is to wipe.
    let wiping = volumes.clone();
    std::thread::Builder::new().name("wipe".into()).spawn(move || wiping.wipe_for_ever(&volumes::wipe::Wiper::new(discards)))?;

    let (initial_cluster_epoch, initial_barrier_token, initial_acked_token): (
        i64,
        Option<Uuid>,
        Option<Uuid>,
    ) = {
        let ep_path = args.state_dir.join("cluster_epoch.json");
        if ep_path.exists() {
            let raw = std::fs::read_to_string(&ep_path)
                .with_context(|| format!("read persisted cluster_epoch {}", ep_path.display()))?;
            let parsed: PersistedClusterEpoch = serde_json::from_str(&raw)
                .with_context(|| format!("parse persisted cluster_epoch {}", ep_path.display()))?;
            (
                parsed.observed_cluster_epoch.max(0),
                parsed.observed_barrier_token,
                parsed.acked_barrier_token,
            )
        } else {
            (0, None, None)
        }
    };

    let enrollment_trusted = Arc::new(AtomicBool::new(identity.trusted()));
    let quarantine_due = Arc::new(AtomicBool::new(!enrollment_trusted.load(Ordering::SeqCst)));
    let st = NodeState {
        args: args.clone(),
        volumes,
        records,
        volume_bases,
        fills: Arc::new(tokio::sync::Semaphore::new(2)),
        compares: turns::Turns::default(),
        readers: Arc::default(),
        kernels: Bases::new("kernel", kernel_dir.clone(), presigned.clone()),
        kernel_dir,
        guest,
        bases,
        presigned,
        identity,
        control,
        ssh: reqwest::Client::builder()
            .unix_socket(args.ssh_socket.clone())
            .timeout(Duration::from_secs(10))
            .build()?,
        running_vms,
        slots: Arc::new(Mutex::new(slot_alloc)),
        network: network.clone(),
        network_fault,
        cluster: cluster.clone(),
        executions: Arc::new(Mutex::new(BTreeMap::new())),
        spools,
        sandbox_locks: Arc::new(Mutex::new(BTreeMap::new())),
        autosaves: AutosaveSlots::default(),
        saves,
        login_handoffs: Arc::default(),
        starts: Arc::default(),
        activity: Arc::default(),
        control_time: Arc::new(Mutex::new(None)),
        control_clock: Arc::new(Mutex::new(None)),
        acked_revocations: Arc::new(Mutex::new(Vec::new())),
        observed_cluster_epoch: Arc::new(AtomicI64::new(initial_cluster_epoch)),
        observed_barrier_token: Arc::new(Mutex::new(initial_barrier_token)),
        acked_barrier_token: Arc::new(Mutex::new(initial_acked_token)),
        quarantine_due,
        enrollment_trusted,
        fence_visits: Arc::new(tokio::sync::Semaphore::new(FENCE_VISITS_OUTSTANDING)),
        shutdown: Arc::default(),
    };

    tokio::spawn(net::watch(network, cluster));

    // Heartbeat loop (NEVER kills running VMs when Control is unreachable!)
    let hb_st = st.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(3));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Whether this process ran the quarantine Control asks for after a new enrollment, in
        // full. Asked again after a restart, it simply finds nothing left to move.
        let mut local_disks_quarantined = false;
        loop {
            interval.tick().await;
            // Fail closed: if ANY journal file on disk is corrupt/unreadable, refuse to send a
            // heartbeat rather than clearing a post-restore barrier with missing generation HWMs!
            let all_journals = match list_sandbox_journals_strict(&hb_st.journals_dir()) {
                Ok(js) => js,
                Err(e) => {
                    warn!("fail-closed heartbeat skip due to unreadable/corrupt journal: {e:#}");
                    continue;
                }
            };
            // Verify actual host VMM systemd-unit liveness before reporting activations!
            let snapshot_vms: Vec<PersistedVm> =
                hb_st.running_vms.lock().unwrap().values().cloned().collect();
            let dead_vms: Vec<PersistedVm> = tokio::task::spawn_blocking(move || {
                snapshot_vms
                    .into_iter()
                    .filter(|v| !is_systemd_unit_active(&v.unit_name))
                    .collect()
            })
            .await
            .unwrap_or_default();
            for dead in dead_vms {
                let lock = hb_st.sandbox_lock(dead.sandbox_id);
                if let Ok(_g) = lock.try_lock() {
                    if reap_dead_vm_locked(&hb_st, &dead, is_systemd_unit_active).await {
                        warn!(sandbox_id = %dead.sandbox_id, generation = dead.generation, unit = %dead.unit_name, "reaped crashed VMM unit during heartbeat");
                    }
                }
            }
            // A journal not brought up to date: of a VM that ended, or of a Start or Stop that is
            // over (`settle_running_journal`). After the reaping: a VM that is gone is no longer
            // tracked by then, and its lock is free.
            for j in &all_journals {
                if running_journal_is_stale(&hb_st, j) {
                    if let Ok(locked) = hb_st.sandbox_lock(j.sandbox_id).try_lock_owned() {
                        let (st, sandbox_id) = (hb_st.clone(), j.sandbox_id);
                        tokio::spawn(async move {
                            if let Err(e) = settle_running_journal(&st, sandbox_id, is_systemd_unit_active, |unit| stop_systemd_unit(unit).is_ok()).await {
                                warn!(%sandbox_id, "the journal could not be brought up to date: {e:#}");
                            }
                            drop(locked);
                        });
                    }
                }
            }

            // What runs is looked at before what is on disk: a report never shows the disk of a
            // Start without the Start itself.
            let mut activations = build_activation_reports(&hb_st);
            let pubkey = hb_st
                .args
                .ssh_host_pubkey_path
                .as_ref()
                .and_then(|p| std::fs::read_to_string(p).ok());
            let (total_ram_mib, free_ram_mib) = host_ram_mib();
            // R10 P2-1: a group that cannot be measured is reported as full and faulty, so that
            // Control places nothing here while its space is unknown.
            let volumes = hb_st.volumes.clone();
            let vg = hb_st.args.vg.clone();
            let Ok(space) = tokio::task::spawn_blocking(move || {
                let _ = volumes.note_absent();
                volumes.set_fault("udev", udev::fault(&vg));
                volumes.space()
            })
            .await
            else {
                continue;
            };
            let storage_fault = match &space {
                Ok(_) => hb_st.volumes.fault(),
                Err(e) => Some(format!("the volume group cannot be measured: {e:#}")),
            };
            let space = space.unwrap_or_else(|_| volumes::Space { stamp: hb_st.volumes.next_stamp(), ..Default::default() });
            // No more threads than the node's slots cover, so vCPU admission never places more
            // VMs than there are slots, also once CPUs came online after the slots were chosen.
            let vm_slots = hb_st.slots.lock().unwrap().range().count;
            let total_vcpus = match net::online_cpus() {
                Ok(cpus) => cpus.min(ortam_proto::sizing::cpus_covered_by(vm_slots)) as i32,
                Err(e) => {
                    warn!("fail-closed heartbeat skip: {e:#}");
                    continue;
                }
            };

            let journal_ended_pairs: BTreeMap<Uuid, (i64, i64)> =
                match list_sandbox_journals_strict(&hb_st.journals_dir()) {
                    Ok(js) => {
                        let mut ended = BTreeMap::new();
                        for j in js {
                            let ep = j.effective_ended_pair();
                            if ep > (0, 0) {
                                ended.insert(j.sandbox_id, ep);
                            }
                        }
                        ended
                    }
                    Err(e) => {
                        warn!("fail-closed heartbeat skip due to unreadable/corrupt journal: {e:#}");
                        continue;
                    }
                };

            hb_st.quarantine_strays().await;
            let inventory = hb_st.clone();
            let Ok((cached, quarantined)) = tokio::task::spawn_blocking(move || (inventory.cached_disks(), inventory.quarantined_disks())).await else {
                continue;
            };
            let cached_sandboxes = match cached {
                Ok(cs) => cs,
                Err(e) => {
                    warn!("fail-closed heartbeat skip due to incomplete cache/LVM inventory: {e:#}");
                    continue;
                }
            };

            let quarantined_disks = match quarantined {
                Ok(qs) => qs,
                Err(e) => {
                    warn!("fail-closed heartbeat skip due to incomplete quarantine inventory: {e:#}");
                    continue;
                }
            };

            let held_bases = hb_st.bases.held().await.unwrap_or_else(|e| {
                warn!("listing the held base images failed: {e:#}");
                Vec::new()
            });
            let held_kernels = hb_st.kernels.held().await.unwrap_or_else(|e| {
                warn!("listing the held kernels failed: {e:#}");
                Vec::new()
            });

            // Blind R6 P2-4: Drain `acked_revocations` only AFTER strict journal/sidecar/quarantine reads succeed!
            let acks_to_send: Vec<Uuid> = {
                let mut g = hb_st.acked_revocations.lock().unwrap();
                std::mem::take(&mut *g)
            };

            // Blind R6 P1-5: Read `(cur_obs_epoch, cur_acked_tok)` atomically under the same
            // lock order (`observed_barrier_token` -> `acked_barrier_token`) used by writers!
            let (cur_obs_epoch, cur_acked_tok) = {
                let tok_g = hb_st.observed_barrier_token.lock().unwrap();
                let ack_g = hb_st.acked_barrier_token.lock().unwrap();
                let ep = hb_st.observed_cluster_epoch.load(Ordering::SeqCst);
                let tok = if ep <= 1 { *tok_g } else { *ack_g };
                (ep, tok)
            };
            // What each VM did and the open SSH sessions are read last, right before the report
            // goes out, side by side, so that their times do not add up: Control stops idle
            // Sandboxes on what this says. `None` when `ortam-ssh` did not answer: then nothing
            // is known about open sessions, and Control must not take a Sandbox for unused.
            let running: Vec<(Uuid, i64, i64)> = activations
                .iter()
                .filter(|r| r.phase == "Running")
                .map(|r| (r.sandbox_id, r.cluster_epoch, r.generation))
                .collect();
            let reading = {
                let st = hb_st.clone();
                tokio::task::spawn_blocking(move || read_last_minutes(&st, &running))
            };
            let ssh_sessions_seen = Instant::now();
            let ssh_sessions = hb_st.ssh_sessions().await;
            // A read that failed leaves every VM's last minute unknown: in use.
            let read = reading.await.unwrap_or_else(|e| {
                warn!("reading what the VMs did failed: {e}");
                BTreeMap::new()
            });
            // An answer that took this long says nothing about now.
            let ssh_sessions_unknown = ssh_sessions.is_none() || ssh_sessions_seen.elapsed() > SSH_SESSIONS_MAX_AGE;
            let active_ssh_ids = ssh_sessions.unwrap_or_default();
            put_last_minutes(&mut activations, &read, Instant::now(), SSH_SESSIONS_MAX_AGE);
            // A login handed to `ortam-ssh` a moment ago may not be among its sessions yet: its
            // session counts as open.
            for report in &mut activations {
                report.ssh_connected = active_ssh_ids.contains(&report.sandbox_id)
                    || hb_st.login_handed_over_within(report.sandbox_id, LOGIN_SHOWN_AS_OPEN);
                // As late as can be: the work above can take tens of seconds, and Control counts
                // from when the report arrives.
                if report.phase == "Starting" {
                    report.start_idle_ms = hb_st.starts.idle_ms(report.sandbox_id, (report.cluster_epoch, report.generation));
                }
            }
            let req = NodeHeartbeatReq {
                network_fault: hb_st.network_fault.lock().unwrap().clone(),
                ssh_host_pubkey: pubkey,
                total_vcpus,
                vm_slots: vm_slots as i32,
                total_ram_mib,
                total_disk_mib: space.total_mib,
                free_ram_mib,
                free_disk_mib: space.free_mib,
                lane_mib: space.lane_mib,
                wipe_debt_mib: space.wipe_debt_mib,
                wipe_eta_secs: space.wipe_eta_secs,
                wipe_fault: space.wipe_fault,
                foreign_disk_mib: space.foreign_mib,
                storage_fault,
                saves: hb_st.saves.figures(),
                lab_group: hb_st.volumes.lab(),
                space_stamp: space.stamp,
                activations,
                cached_sandboxes,
                quarantined_disks,
                journal_ended_pairs,
                observed_cluster_epoch: cur_obs_epoch,
                observed_barrier_token: cur_acked_tok,
                acked_revocation_ids: acks_to_send.clone(),
                local_disks_quarantined,
                bases: held_bases.iter().chain(&held_kernels).cloned().collect(),
                ssh_sessions_unknown,
            };
            let heartbeat_sent = Instant::now();
            match hb_st
                .control
                .for_heartbeat_loop()
                .post("/internal/v1/nodes/heartbeat")
                .json(&req)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(ans) = resp.json::<NodeHeartbeatResp>().await {
                        *hb_st.control_time.lock().unwrap() = ans.control_time;
                        *hb_st.control_clock.lock().unwrap() = ans.control_time.map(|at| (at, heartbeat_sent));
                        // Looked up by `resolve_cluster`, when they changed.
                        let endpoints: BTreeSet<String> = ans.cluster_endpoints.iter().cloned().collect();
                        named_endpoints.send_if_modified(|named| {
                            let changed = named.as_ref() != Some(&endpoints);
                            *named = Some(endpoints);
                            changed
                        });
                        if let Some(cert) = &ans.node_certificate_pem {
                            if let Err(e) = hb_st.identity.install_renewed(cert) {
                                warn!(event = "node_certificate_error", "installing the renewed certificate failed: {e:#}");
                            }
                        }
                        let (needs_restore_stop, rejoin_done) = act_on_fences(&hb_st, ans.cluster_epoch, ans.barrier_token, ans.quarantine_local_disks).await;
                        // Reported only while Control asks for it: a later enrollment's quarantine is
                        // done again before it is reported.
                        local_disks_quarantined = rejoin_done.unwrap_or(false);
                        if let (Some(cert), Some(path)) =
                            (ans.signed_host_cert, &hb_st.args.ssh_host_cert_path)
                        {
                            // Crash-safe unique temp + fsync + rename + parent-dir fsync so power
                            // loss never leaves a 0-byte SSH host certificate!
                            let tmp = path.with_extension(format!("pub.{}.tmp", Uuid::new_v4()));
                            let write_res: Result<()> = (|| {
                                use std::io::Write as _;
                                use std::os::unix::fs::PermissionsExt as _;
                                let mut f = std::fs::File::create(&tmp)?;
                                // `ortam-ssh` reads it as another user, under any umask of
                                // the node; a certificate is public.
                                f.set_permissions(std::fs::Permissions::from_mode(0o644))?;
                                f.write_all(cert.as_bytes())?;
                                f.sync_all()?;
                                std::fs::rename(&tmp, path)?;
                                if let Some(parent) = path.parent() {
                                    let d = std::fs::File::open(parent)?;
                                    d.sync_all()?;
                                }
                                Ok(())
                            })();
                            if let Err(e) = write_res {
                                let _ = std::fs::remove_file(&tmp);
                                warn!(path = %path.display(), "failed to persist renewed SSH host cert: {e:#}");
                            }
                        }
                        for rev in ans.revoked_keys {
                            if let Ok(r) = hb_st
                                .ssh
                                .post(local::url(local::SSH_REVOKE))
                                .json(&RevokeSshReq {
                                    sandbox_id: rev.sandbox_id,
                                    key_fingerprint: Some(rev.key_fingerprint),
                                })
                                .send()
                                .await
                            {
                                if r.status().is_success() {
                                    if let Ok(ack) = r.json::<RevokeSshResp>().await {
                                        if ack.revocation_delivered {
                                            hb_st
                                                .acked_revocations
                                                .lock()
                                                .unwrap()
                                                .push(rev.revocation_id);
                                        }
                                    }
                                }
                            }
                        }
                        // Reconcile generation-qualified cleanup directives from Control, re-verifying
                        // `(cluster_epoch, barrier_token)` AFTER acquiring `sandbox_lock` so a queued
                        // pre-restore cleanup directive can NEVER erase a post-restore VM/disk!
                        let resp_epoch = ans.cluster_epoch;
                        let resp_token = ans.barrier_token;
                        if let Some(version) = ans.default_base.filter(|v| !held_bases.iter().any(|b| &b.version == v)) {
                            let st_base = hb_st.clone();
                            tokio::spawn(async move {
                                let fetched = st_base.bases.prefetch(&version, || st_base.base_link(version.clone())).await;
                                if let Err(e) = fetched {
                                    warn!(%version, "fetching the default base image ahead of use failed: {e:#}");
                                }
                            });
                        }
                        if let Some(version) = ans.default_kernel.filter(|v| !held_kernels.iter().any(|k| &k.version == v)) {
                            let st_kernel = hb_st.clone();
                            tokio::spawn(async move {
                                let fetched = st_kernel.kernels.prefetch(&version, || st_kernel.base_link(version.clone())).await;
                                if let Err(e) = fetched {
                                    warn!(%version, "fetching the default kernel ahead of use failed: {e:#}");
                                }
                            });
                        }
                        for version in ans.drop_bases {
                            let held_as_kernel = held_kernels.iter().any(|k| k.version == version);
                            let store = if held_as_kernel { &hb_st.kernels } else { &hb_st.bases };
                            match store.remove(&version).await {
                                Ok(()) => info!(%version, "removed a base image or kernel nothing can use any more"),
                                Err(e) => warn!(%version, "removing an unused base image or kernel failed: {e:#}"),
                            }
                        }
                        for cmd in ans.delete_sandboxes {
                            let st_del = hb_st.clone();
                            tokio::spawn(async move {
                                // Under the Sandbox's lock: a save holds it only to begin and to
                                // record, and whatever this command ends it ends under the lock.
                                let lock = st_del.sandbox_lock(cmd.sandbox_id);
                                let _g = lock.lock().await;
                                if let Err(e) = st_del.verify_rpc_cluster_fence(
                                    "HeartbeatDelete",
                                    cmd.sandbox_id,
                                    resp_epoch,
                                    resp_token,
                                ) {
                                    warn!(
                                        sandbox_id = %cmd.sandbox_id,
                                        resp_epoch,
                                        "dropped stale queued heartbeat cleanup directive: {e:?}"
                                    );
                                    return;
                                }
                                // A command whose pair stands for every run (`i64::MAX`) concerns
                                // the runs of this answer's epoch at most.
                                let cmd = match cmd.max_epoch > resp_epoch {
                                    true => ortam_proto::SandboxDeleteCmd { max_epoch: resp_epoch.max(1), max_generation: i64::MAX, ..cmd },
                                    false => cmd,
                                };
                                // Nothing of a newer run, nor of a disk saved as something else by
                                // now: it stays, and its save goes on. Off the async workers.
                                let concerns = {
                                    let (st, cmd) = (st_del.clone(), cmd.clone());
                                    tokio::task::spawn_blocking(move || heartbeat_delete_concerns(&st, &cmd)).await
                                };
                                match concerns {
                                    Ok(true) => {}
                                    Ok(false) => return,
                                    Err(e) => return warn!(sandbox_id = %cmd.sandbox_id, "the heartbeat cleanup directive is left for the next heartbeat: {e}"),
                                }
                                if cmd.quarantine {
                                    return stop_and_quarantine_sandbox(&st_del, &cmd, resp_epoch).await;
                                }
                                let _ = delete_sandbox_inner(
                                    &st_del,
                                    cmd.sandbox_id,
                                    Some((cmd.max_epoch, cmd.max_generation)),
                                    None,
                                    cmd.stop_vm_only,
                                    cmd.purge_dirty,
                                )
                                .await;
                            });
                        }
                        for qid in ans.discard_quarantine_ids {
                            let st_q = hb_st.clone();
                            tokio::spawn(async move {
                                if st_q
                                    .verify_rpc_cluster_fence(
                                        "HeartbeatDiscardQuarantine",
                                        qid,
                                        resp_epoch,
                                        resp_token,
                                    )
                                    .is_ok()
                                {
                                    let _ = discard_quarantine_inner(&st_q, qid).await;
                                }
                            });
                        }
                        // Replay any persisted Execution completions that failed during a Control outage!
                        let vms = hb_st.running_vms.clone();
                        let running = move || running_activations(&vms.lock().unwrap());
                        flush_pending_completions(&hb_st.spools, &hb_st.control.for_heartbeat_loop(), running).await;
                        // Only after Control has answered, and not in an answer that tells of
                        // a database restore or asks for the quarantine after re-enrollment:
                        // the node's doomed disks may be for the quarantine.
                        if !needs_restore_stop && !ans.quarantine_local_disks {
                            remove_doomed_disks(&hb_st).await;
                        }
                    }
                }
                Ok(resp) => {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    warn!(held_cluster_epoch = cur_obs_epoch, "heartbeat returned {status}: {body}");
                    hb_st.acked_revocations.lock().unwrap().extend(acks_to_send);
                }
                Err(_) => {
                    // Control unreachable: keep EVERY running VM and Execution alive untouched,
                    // and retain pending revocation ACKs for the next successful heartbeat!
                    hb_st.acked_revocations.lock().unwrap().extend(acks_to_send);
                }
            }
        }
    });

    let internal_routes = Router::new()
        .route("/internal/v1/sandboxes/start", post(api_start_sandbox))
        .route("/internal/v1/sandboxes/stop", post(api_stop_sandbox))
        .route("/internal/v1/sandboxes/snapshot", post(api_snapshot_sandbox))
        .route("/internal/v1/sandboxes/save-stopped", post(api_save_stopped))
        .route("/internal/v1/sandboxes/delete", post(api_delete_sandbox))
        .route("/internal/v1/disks/evict", post(api_evict_disks))
        .route("/internal/v1/quarantine/promote", post(api_promote_quarantine))
        .route("/internal/v1/quarantine/discard", post(api_discard_quarantine))
        .route("/internal/v1/executions/run", post(api_run_exec))
        .route("/internal/v1/executions/{id}/output", get(api_read_exec_output))
        .route("/internal/v1/executions/{id}/cancel", post(api_cancel_exec))
        .route("/internal/v1/ssh/revoke", post(api_revoke_ssh))
        .route("/health", get(api_health))
        .route_layer(middleware::from_fn(require_control))
        .with_state(st.clone());

    // The local `ortam-ssh` asks Control through this node, under the node's certificate. Its
    // user and root are the only ones the socket answers.
    let node_socket = local::bind(&args.node_socket, Some(ssh_gid), local::Peers::new([0, ssh_uid]))
        .with_context(|| format!("listen on {}", args.node_socket.display()))?;
    tokio::spawn(serve_ssh(st.clone(), node_socket));

    let tls = ortam_pki::server_config(
        st.identity.tls.clone(),
        &st.identity.ca_der,
        ortam_pki::ClientCerts::Required,
    )?;
    let listener = tokio::net::TcpListener::bind(listen).await?;
    info!("ortam-node ({}) listening on {}", args.node_id, args.listen);
    let mut terminated = terminated(early_term).await;
    let serving = tokio::spawn(ortam_pki::serve(listener, Some(tls), RPC_LIMITS, internal_routes));
    tokio::select! {
        served = serving => match served? {},
        _ = terminated.wait_for(|t| *t) => {}
    }
    // An exit, not a return: the runtime would wait for whatever runs off its workers.
    if !shutdown::server_shuts_down().await {
        info!("stopped; the Sandboxes' VMs run on");
        std::process::exit(0);
    }
    info!("the server shuts down: Control stops its Sandboxes");
    let vms_dir = st.vms_dir();
    let shutdown_id = Uuid::new_v4();
    let drained = shutdown::drain(
        &st.shutdown,
        shutdown::PACE,
        || ask_control_to_stop(&st, shutdown_id),
        || vms_launched(&st.running_vms.lock().unwrap(), &vms_dir).len(),
    )
    .await;
    let left = vms_launched(&st.running_vms.lock().unwrap(), &vms_dir);
    sync_guests(left).await;
    info!(?drained, "stopped for the shutdown");
    std::process::exit(0);
}

/// The node's `SIGTERM`s. One before it serves (`terminated`) ends it: at once, as before it
/// begins, and at a shutdown of the server once the guests of the VMs that survived its restart are
/// synced, since Control is not asked yet to stop them. The node then never serves.
struct EarlyTerm {
    /// `STARTING`, then `SERVING` or `ENDING`, whichever comes first.
    phase: Arc<std::sync::atomic::AtomicU8>,
    terminated: tokio::sync::watch::Receiver<bool>,
}

const STARTING: u8 = 0;
const SERVING: u8 = 1;
const ENDING: u8 = 2;

fn early_term(vms_dir: PathBuf) -> Result<EarlyTerm> {
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let phase = Arc::new(std::sync::atomic::AtomicU8::new(STARTING));
    let (tell, terminated) = tokio::sync::watch::channel(false);
    let ours = phase.clone();
    tokio::spawn(async move {
        sigterm.recv().await;
        if ours.compare_exchange(STARTING, ENDING, Ordering::SeqCst, Ordering::SeqCst).is_err() {
            tell.send_replace(true);
            return;
        }
        if shutdown::server_shuts_down().await {
            warn!("the server shuts down while the node starts: the guests are synced, and Control does not stop the Sandboxes");
            sync_guests(vms_launched(&BTreeMap::new(), &vms_dir)).await;
        }
        std::process::exit(0);
    });
    Ok(EarlyTerm { phase, terminated })
}

/// Right before the node serves: from now on a `SIGTERM` is the caller's to handle, and it is told
/// here. After one that came first, this never returns: that ends the node.
async fn terminated(early: EarlyTerm) -> tokio::sync::watch::Receiver<bool> {
    if early.phase.compare_exchange(STARTING, SERVING, Ordering::SeqCst, Ordering::SeqCst).is_err() {
        std::future::pending::<()>().await;
    }
    early.terminated
}

/// Asks Control to stop every Sandbox that runs here: how many of this node's Sandboxes it has not
/// settled yet, or `None` without an answer. A Control that refuses the request (one of the release
/// before does not know it) stops none: `0`, and the node syncs its guests and exits.
async fn ask_control_to_stop(st: &NodeState, shutdown_id: Uuid) -> Option<u64> {
    // On the heartbeat's own turn: the Stops' requests to Control do not hold it up.
    let req = ortam_proto::NodeShutdownReq { shutdown_id };
    let asked = st.control.for_heartbeat_loop().post("/internal/v1/nodes/shutdown").json(&req).send().await;
    match asked {
        Ok(answer) if answer.status().is_success() => answer.json::<ortam_proto::NodeShutdownResp>().await.ok().map(|a| a.unsettled),
        Ok(answer) if answer.status().is_client_error() => {
            let status = answer.status();
            warn!(%status, "Control refused to stop the Sandboxes of this server: {}", answer.text().await.unwrap_or_default());
            Some(0)
        }
        Ok(answer) => {
            let status = answer.status();
            warn!(%status, "Control did not take the shutdown: {}", answer.text().await.unwrap_or_default());
            None
        }
        Err(e) => {
            warn!("Control cannot be asked to stop the Sandboxes: {e:#}");
            None
        }
    }
}

/// Every VM the node launched and has not stopped: those it runs, and those whose Start is still
/// under way, whose record (in `vms_dir`) is written before the launch.
fn vms_launched(running: &BTreeMap<Uuid, PersistedVm>, vms_dir: &Path) -> Vec<PersistedVm> {
    let mut vms = running.clone();
    let records = std::fs::read_dir(vms_dir).into_iter().flatten().flatten();
    // Only records: a temporary file left by a write that did not finish is none.
    for entry in records.filter(|e| e.path().extension().is_some_and(|x| x == "json")) {
        let launched = std::fs::read_to_string(entry.path()).ok().and_then(|raw| serde_json::from_str::<PersistedVm>(&raw).ok());
        if let Some(vm) = launched {
            vms.entry(vm.sandbox_id).or_insert(vm);
        }
    }
    vms.into_values().collect()
}

/// Syncs the guests of VMs that run on into a shutdown, so that what each wrote is on its disk when
/// systemd ends it after the node: all at once, each once its guest answers (a VM still booting)
/// and within `SYNC_GUESTS_WITHIN`. Its Sandbox is `Lost` with its disk intact once the server is
/// back, as after a power cut, and saved then.
async fn sync_guests(vms: Vec<PersistedVm>) {
    let mut syncs = tokio::task::JoinSet::new();
    for vm in vms {
        syncs.spawn(async move {
            let ready = wait_for_guest(vm.vsock(), SYNC_GUESTS_WITHIN - Duration::from_secs(2)).await;
            let synced = ready.is_ok() && guest_simple_rpc(vm.vsock(), &GuestReq::Sync, Duration::from_secs(2)).await.is_ok();
            warn!(sandbox_id = %vm.sandbox_id, synced, "a VM runs on into the shutdown; systemd ends it after the node");
        });
    }
    syncs.join_all().await;
}

/// How long the guests of VMs that run on into a shutdown have to answer and sync.
const SYNC_GUESTS_WITHIN: Duration = Duration::from_secs(12);

/// How long a Start refused because the server shuts down says to wait: about a reboot.
const SHUTTING_DOWN_RETRY_SECS: u64 = 60;

/// How long a Start goes on asking Control for a batch of links while requests fail in transit or
/// with a 5xx: as long as Control waits for it. The restore that asks ends first, once it has
/// written nothing for `PROGRESS_STALL_SECS` (`restore_stalled`). A save asks until its clock
/// gives up ([`clock_of_save`]), or until the connection it was asked on closes (`ControlWaits`).
/// So a Control that has not answered or heard from this node for a moment fails neither; a refusal is final.
const START_ASKS_FOR: Duration = Duration::from_secs(ortam_proto::PROGRESS_CEILING_SECS);

/// The clock of a save that Control asked for at `received_at` (`save_clock`): it gives up once
/// it has moved nothing for `STALL`, or at `CEILING`, a minute before Control stops waiting for it
/// (`SAVE_RPC_TIMEOUT_SECS`).
fn clock_of_save(received_at: Instant) -> Arc<SaveClock> {
    SaveClock::new(tokio::time::Instant::from_std(received_at))
}

/// The longest wait between two requests; the first is a second and each is twice the last.
const MAX_ASK_WAIT: Duration = Duration::from_secs(10);

/// An operation on a Sandbox as Control asked for it.
#[derive(Clone)]
struct Operation {
    name: &'static str,
    sandbox_id: Uuid,
    generation: i64,
    op_id: Uuid,
    cluster_epoch: i64,
    barrier_token: Option<Uuid>,
    /// A save's clock: it gives up once it stalls or at its ceiling. A Start has none: it asks
    /// for [`START_ASKS_FOR`] per request.
    clock: Option<Arc<SaveClock>>,
}

/// What Control allocated for a save.
struct SaveTarget<'a> {
    base: &'a BaseRef,
    /// The manifest the save builds on.
    prev: Option<&'a ManifestRef>,
    pack_id: Uuid,
    /// The chunks each object of the pack holds, as Control chose it.
    pack_chunks_per_object: u32,
    pack_key_hex: &'a str,
    restore_point_id: Uuid,
    manifest_key_hex: &'a str,
}

impl NodeState {
    /// Asks Control for links for `op`, as long as the node's fence lets it go on: a restore fence
    /// that overtook it, or a quarantine that became due, ends it.
    async fn ask_for_links<Resp: serde::de::DeserializeOwned>(
        &self,
        op: &Operation,
        path: &'static str,
        req: &impl serde::Serialize,
    ) -> Result<Asked<Resp>> {
        let wanted = || {
            // A Start's restore ends once the server begins to shut down (a save's does not).
            if op.name == "Start" && self.shutdown.draining() {
                return Err(disks::ServerShuttingDown.into());
            }
            self.verify_rpc_cluster_fence(op.name, op.sandbox_id, op.cluster_epoch, op.barrier_token)
                .map_err(|e| anyhow::anyhow!("{e:?}"))
        };
        let give_up = op.clock.as_ref().map_or_else(|| tokio::time::Instant::now() + START_ASKS_FOR, |clock| clock.ceiling_at());
        ask_until(&self.control, path, req, wanted, give_up).await
    }
}

async fn ask_until<Resp: serde::de::DeserializeOwned>(
    control: &ControlClient,
    path: &'static str,
    req: &impl serde::Serialize,
    wanted: impl Fn() -> Result<()>,
    give_up: tokio::time::Instant,
) -> Result<Asked<Resp>> {
    let mut wait = Duration::from_secs(1);
    loop {
        wanted()?;
        let at = Instant::now();
        let asked = tokio::time::timeout_at(give_up, control.post(path).json(req).send()).await;
        let failed = match asked {
            Ok(Ok(resp)) if resp.status().is_success() => {
                let links = resp.json().await.with_context(|| format!("decode Control's answer to {path}"))?;
                return Ok(Asked { at, links });
            }
            Ok(Ok(resp)) => {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                let refused = anyhow::anyhow!("Control refused {path} ({status}): {body}");
                if !status.is_server_error() {
                    return Err(refused);
                }
                refused
            }
            Ok(Err(e)) => anyhow::Error::from(e).context(format!("ask Control: {path}")),
            Err(_) => bail!("Control did not answer {path} in time"),
        };
        // Near the end the waits get shorter again, so that all of the time is used.
        let left = give_up.saturating_duration_since(tokio::time::Instant::now());
        if left < Duration::from_secs(1) {
            return Err(failed);
        }
        tokio::time::sleep(wait.min(left / 2)).await;
        wait = (2 * wait).min(MAX_ASK_WAIT);
    }
}

/// How long before its expiry a link stops being used.
const LINK_EXPIRY_MARGIN: Duration = Duration::from_secs(30);

/// Until when a link that was asked for at `received_at` is used: its lifetime less the margin, on
/// this node's monotonic clock, so that Control's and the node's wall clocks need not agree.
/// A link without `ttl_secs` has only its wall-clock expiry to go by, counted from `now`: one
/// within the margin of its expiry, or past it, is fresh until `now` and no longer.
fn link_fresh_until(link: &PresignedUploadLink, received_at: Instant, now: Instant) -> Instant {
    if link.ttl_secs > 0 {
        return received_at + Duration::from_secs(link.ttl_secs).saturating_sub(LINK_EXPIRY_MARGIN);
    }
    let left = (link.expires_at - Utc::now()).to_std().unwrap_or_default();
    now + left.saturating_sub(LINK_EXPIRY_MARGIN)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stopped disk saved as the restore point Control names (an unchanged save, no upload),
    /// with that save's request.
    fn unchanged_stopped_disk(dir: &Path) -> (NodeState, Uuid, Uuid, NodeSnapshotReq, impl Sized) {
        let (st, group) = test_node_state_with(dir);
        let (id, named) = (Uuid::new_v4(), Uuid::new_v4());
        test_disk(&st, id, "base", None);
        let path = st.volumes.path(&Kind::Disk(id));
        std::fs::write(&path, [vec![7u8; 1 << 20], vec![0u8; 63 << 20]].concat()).unwrap();
        let digests = ortam_storage::Digests::of(&ortam_storage::BlockDeviceSource::open_readonly(&path).unwrap()).unwrap();
        st.records.write_digests(id, named, &digests, Some(named)).unwrap();
        let mut req = test_snapshot_req(id, 3, false);
        req.base_version = "base".into();
        req.prev_restore_point_id = Some(named);
        req.prev_manifest = Some(ManifestRef {
            manifest_id: named,
            s3_key: String::new(),
            get_url: "http://127.0.0.1:9/".into(),
            disk_bytes: 64 << 20,
            sha256_hex: String::new(),
            size_bytes: 1,
            key_hex: "00".repeat(32),
        });
        (st, id, named, req, group)
    }

    /// A save of a stopped disk, begun: it holds its slot, and the caller is next in line for the
    /// Sandbox's lock (queued while the save held it to claim its slot).
    async fn a_save_at_rest_under_way(st: &NodeState, id: Uuid, req: &NodeSnapshotReq) -> (tokio::task::JoinHandle<std::result::Result<NodeSnapshotResp, OpErr>>, tokio::sync::OwnedMutexGuard<()>) {
        let save = {
            let (st, req) = (st.clone(), req.clone());
            tokio::spawn(async move { save_disk_at_rest(&st, req, Instant::now(), "SaveStopped", None).await })
        };
        while st.autosaves.in_flight(id).is_none() {
            tokio::task::yield_now().await;
        }
        let guard = st.sandbox_lock(id).lock_owned().await;
        (save, guard)
    }

    /// A save of a stopped disk does not hold the Sandbox's lock while it reads and uploads: what
    /// takes the lock meanwhile (a Start, a Delete) cancels it there and has the disk to itself
    /// within moments, without waiting for an upload; the save answers that it was cancelled.
    #[tokio::test]
    async fn a_save_at_rest_ends_on_a_cancel_under_the_lock_it_does_not_hold() {
        let dir = tempfile::tempdir().unwrap();
        let (st, id, named, req, _group) = unchanged_stopped_disk(dir.path());
        let (save, guard) = a_save_at_rest_under_way(&st, id, &req).await;
        st.autosaves.cancel_at_most(id, (1, 3));
        assert!(st.autosaves.wait_free(id, tokio::time::Instant::now() + MARKS_PATIENCE).await, "the save kept its reservation");
        let refused = save.await.unwrap().err().unwrap();
        assert!(matches!(refused, OpErr::Conflict(_)), "{refused:?}");
        assert_ne!(st.records.disk(id).unwrap().unwrap().saved_as, Some(named));
        drop(guard);
    }

    /// The same once the save has read and waits for the lock to record: the cancel ends that
    /// wait, so whoever holds the lock and waits for the slot is not stuck behind it.
    #[tokio::test]
    async fn a_save_at_rest_waiting_to_record_ends_on_a_cancel() {
        let dir = tempfile::tempdir().unwrap();
        let (st, id, named, req, _group) = unchanged_stopped_disk(dir.path());
        let (save, guard) = a_save_at_rest_under_way(&st, id, &req).await;
        // It has read the disk (an unchanged save uploads nothing) and waits for the lock.
        st.readers.none_of(&Kind::Disk(id)).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!save.is_finished());
        st.autosaves.cancel_at_most(id, (1, 3));
        assert!(st.autosaves.wait_free(id, tokio::time::Instant::now() + MARKS_PATIENCE).await, "the save waited for the lock");
        let refused = save.await.unwrap().err().unwrap();
        assert!(matches!(refused, OpErr::Conflict(_)), "{refused:?}");
        assert_ne!(st.records.disk(id).unwrap().unwrap().saved_as, Some(named));
        drop(guard);
    }

    /// A VM booted on the disk while its stopped save read it (as by a Start that did not cancel
    /// it) is seen when the save comes to record, under the lock: the journal moved, and the save
    /// is refused.
    #[tokio::test]
    async fn a_save_at_rest_is_refused_at_its_record_when_the_disk_ran_meanwhile() {
        let dir = tempfile::tempdir().unwrap();
        let (st, id, named, req, _group) = unchanged_stopped_disk(dir.path());
        let (save, guard) = a_save_at_rest_under_way(&st, id, &req).await;
        st.write_journal(&SandboxJournal::idle_at(id, 1, 4)).unwrap();
        drop(guard);
        let refused = save.await.unwrap().err().unwrap();
        assert!(matches!(refused, OpErr::Conflict(_)), "{refused:?}");
        assert_ne!(st.records.disk(id).unwrap().unwrap().saved_as, Some(named));
    }

    /// A restore fence whose pass never reaches the Sandbox leaves its save of the stopped disk to
    /// be refused when it records (ADR 0025): the fence is checked again under the lock.
    #[tokio::test]
    async fn a_save_at_rest_is_refused_at_its_record_after_a_restore_fence() {
        let dir = tempfile::tempdir().unwrap();
        let (st, id, named, req, _group) = unchanged_stopped_disk(dir.path());
        let (save, guard) = a_save_at_rest_under_way(&st, id, &req).await;
        st.persist_observed_cluster_state(2, None, false).unwrap();
        drop(guard);
        let refused = save.await.unwrap().err().unwrap();
        assert!(format!("{refused:?}").contains("cluster_epoch"), "{refused:?}");
        assert_ne!(st.records.disk(id).unwrap().unwrap().saved_as, Some(named));
    }

    /// Whether the Sandbox's disk is in quarantine and no longer a disk.
    fn in_quarantine(st: &NodeState, id: Uuid) -> bool {
        st.volumes.find(&Kind::Disk(id)).unwrap().is_none() && st.quarantined_disks().unwrap().iter().any(|q| q.sandbox_id == id)
    }

    /// The restore fence pass does not wait for a Sandbox whose lock is held (as by a Stop's
    /// Final through its upload): it quarantines the others, answers that it is not done, and
    /// takes the busy one on a later pass.
    #[tokio::test]
    async fn a_fence_pass_does_not_wait_for_a_busy_sandbox() {
        let dir = tempfile::tempdir().unwrap();
        let (st, _group) = test_node_state_with(dir.path());
        let (busy, free) = (Uuid::new_v4(), Uuid::new_v4());
        test_disk(&st, busy, "base", None);
        test_disk(&st, free, "base", None);
        st.persist_observed_cluster_state(2, Some(Uuid::new_v4()), false).unwrap();
        let held = st.sandbox_lock(busy).lock_owned().await;
        let pass = tokio::time::timeout(Duration::from_secs(10), stop_and_quarantine_for_restore_fence(&st, 2)).await;
        assert_eq!(pass.ok(), Some(false), "the pass waited for the busy Sandbox, or claimed to be done");
        assert!(in_quarantine(&st, free));
        assert!(!in_quarantine(&st, busy));
        drop(held);
        assert!(stop_and_quarantine_for_restore_fence(&st, 2).await);
        assert!(in_quarantine(&st, busy));
    }

    /// A Stop's Final or a promote holds its Sandbox's lock for its whole save: once the node's
    /// fence closes, the save ends within a second or two, so the pass can take the Sandbox; it
    /// goes on while the fence stays open.
    #[tokio::test]
    async fn a_save_under_the_sandboxs_lock_ends_when_the_fence_closes() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_node_state(dir.path());
        let op = Operation { name: "Stop", sandbox_id: Uuid::new_v4(), generation: 1, op_id: Uuid::new_v4(), cluster_epoch: 1, barrier_token: None, clock: None };
        assert!(st.verify_rpc_cluster_fence(op.name, op.sandbox_id, op.cluster_epoch, op.barrier_token).is_ok(), "the fence is open");
        let open = tokio::time::timeout(Duration::from_secs(3), until_fenced(&st, op.clone(), std::future::pending::<Result<()>>())).await;
        assert!(open.is_err(), "the save goes on while the fence is open");
        let began = Instant::now();
        let fenced = async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            st.persist_observed_cluster_state(2, Some(Uuid::new_v4()), false).unwrap();
        };
        let (ended, ()) = tokio::join!(tokio::time::timeout(Duration::from_secs(10), until_fenced(&st, op, std::future::pending::<Result<()>>())), fenced);
        let err = ended.expect("it ends once the fence closes").unwrap_err();
        assert!(format!("{err:#}").contains("fence"), "{err:#}");
        assert!(began.elapsed() < Duration::from_secs(4), "{:?}", began.elapsed());
    }

    /// An operation that passed the fence before it closed and holds its Sandbox's lock (a Start
    /// before its journal, with no VM, disk or save yet) keeps the pass from being done.
    #[tokio::test]
    async fn a_fence_pass_is_not_done_while_an_admitted_operation_holds_its_lock() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_node_state(dir.path());
        let id = Uuid::new_v4();
        let held = st.sandbox_lock(id).lock_owned().await;
        st.persist_observed_cluster_state(2, Some(Uuid::new_v4()), false).unwrap();
        assert!(!stop_and_quarantine_for_restore_fence(&st, 2).await);
        drop(held);
        assert!(stop_and_quarantine_for_restore_fence(&st, 2).await);
    }

    /// A visit that does not end (here a reading of the disk that hangs) does not hold up the
    /// pass past its patience; it goes on under its Sandbox's lock, so nothing else takes the
    /// disk meanwhile, and the disk goes into quarantine once it ends.
    #[tokio::test]
    async fn a_fence_pass_does_not_wait_for_a_visit_that_hangs() {
        let dir = tempfile::tempdir().unwrap();
        let (st, _group) = test_node_state_with(dir.path());
        let (stuck, other) = (Uuid::new_v4(), Uuid::new_v4());
        test_disk(&st, stuck, "base", None);
        test_disk(&st, other, "base", None);
        let reading = st.readers.start(&Kind::Disk(stuck));
        st.persist_observed_cluster_state(2, Some(Uuid::new_v4()), false).unwrap();
        let pass = tokio::time::timeout(FENCE_PASS_PATIENCE + Duration::from_secs(10), stop_and_quarantine_for_restore_fence(&st, 2)).await;
        assert_eq!(pass.ok(), Some(false));
        assert!(in_quarantine(&st, other));
        assert!(st.sandbox_lock(stuck).try_lock().is_err(), "the visit let go of the Sandbox before it ended");
        drop(reading);
        let _ended = tokio::time::timeout(Duration::from_secs(10), st.sandbox_lock(stuck).lock_owned()).await.unwrap();
        assert!(in_quarantine(&st, stuck));
    }

    /// Visits that hang hold only their own Sandboxes: the next pass still visits the others. A
    /// save of a Sandbox the first pass never reached is cancelled by it all the same.
    #[tokio::test]
    async fn hung_visits_do_not_keep_a_later_pass_from_the_other_sandboxes() {
        let dir = tempfile::tempdir().unwrap();
        let (st, _group) = test_node_state_with(dir.path());
        // Visited in this order: the hung ones take every place of the first pass.
        let hung: Vec<Uuid> = (1..=FENCE_VISITS_AT_ONCE as u128).map(Uuid::from_u128).collect();
        let healthy = Uuid::from_u128(u128::MAX);
        let readings: Vec<_> = hung
            .iter()
            .map(|id| {
                test_disk(&st, *id, "base", None);
                st.readers.start(&Kind::Disk(*id))
            })
            .collect();
        test_disk(&st, healthy, "base", None);
        let save = st.autosaves.begin(healthy, autosave::SaveKind::AtRest, (1, 3)).unwrap();
        let cancel = save.cancel_handle();
        tokio::spawn(async move {
            save.cancelled().await;
            drop(save);
        });
        st.persist_observed_cluster_state(2, Some(Uuid::new_v4()), false).unwrap();
        assert!(!stop_and_quarantine_for_restore_fence(&st, 2).await);
        assert!(!in_quarantine(&st, healthy), "the first pass reached the healthy Sandbox after all");
        tokio::time::timeout(Duration::from_secs(1), cancel.cancelled()).await.expect("the first pass did not cancel the save it did not reach");
        let second = tokio::time::timeout(Duration::from_secs(10), stop_and_quarantine_for_restore_fence(&st, 2)).await;
        assert_eq!(second.ok(), Some(false), "the second pass waited for the hung visits, or claimed to be done");
        assert!(in_quarantine(&st, healthy));
        drop(readings);
    }

    /// One heartbeat answer that tells of a new restore fence and asks for the quarantine after a
    /// new enrollment: the fence is persisted, which closes the node's fence, and stays closed
    /// until a pass is done in full; then the fence is acknowledged and the node's fence opens.
    /// The answer that then asks for no quarantine records Control's trust in the enrollment.
    #[tokio::test]
    async fn an_answer_with_both_quarantines_closes_the_fence_until_one_full_pass() {
        let dir = tempfile::tempdir().unwrap();
        let (st, _group) = test_node_state_with(dir.path());
        let (busy, id, token) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        test_disk(&st, busy, "base", None);
        let held = st.sandbox_lock(busy).lock_owned().await;
        assert_eq!(act_on_fences(&st, 2, Some(token), true).await, (true, Some(false)));
        assert!(matches!(st.verify_rpc_cluster_fence("Start", id, 2, Some(token)), Err(OpErr::Conflict(_))));
        assert_ne!(*st.acked_barrier_token.lock().unwrap(), Some(token));
        drop(held);
        assert_eq!(act_on_fences(&st, 2, Some(token), true).await, (true, Some(true)));
        assert!(in_quarantine(&st, busy));
        assert_eq!(*st.acked_barrier_token.lock().unwrap(), Some(token));
        assert!(st.verify_rpc_cluster_fence("Start", id, 2, Some(token)).is_ok());
        // Control's next answer asks for no quarantine: the enrollment is trusted from now on.
        assert!(!st.identity.trusted());
        assert_eq!(act_on_fences(&st, 2, Some(token), false).await, (false, None));
        assert!(st.identity.trusted());
    }

    /// A node starts with its fence closed under an enrollment Control has not answered for. An
    /// answer that asks for no quarantine opens it and is recorded for the enrollment, so the
    /// next start of the same enrollment is open at once.
    #[tokio::test]
    async fn an_answer_without_a_rejoin_quarantine_opens_the_fence_and_trusts_the_enrollment() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_node_state(dir.path());
        assert!(!st.identity.trusted());
        st.quarantine_due.store(!st.identity.trusted(), Ordering::SeqCst);
        let (id, token) = (Uuid::new_v4(), Uuid::new_v4());
        assert!(st.verify_rpc_cluster_fence("Start", id, 1, Some(token)).is_err());
        assert_eq!(act_on_fences(&st, 1, Some(token), false).await, (false, None));
        assert!(st.verify_rpc_cluster_fence("Start", id, 1, Some(token)).is_ok());
        assert!(st.identity.trusted());
    }

    /// A new restore fence the node cannot persist keeps its fence closed, also after a restart
    /// (Control's trust in the enrollment is forgotten), and nothing else is done about the answer
    /// until a later one.
    #[tokio::test]
    async fn a_restore_fence_that_cannot_be_persisted_keeps_the_fence_closed() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_node_state(dir.path());
        st.identity.trust().unwrap();
        st.enrollment_trusted.store(true, Ordering::SeqCst);
        // Nothing can be renamed onto the record.
        std::fs::create_dir_all(st.cluster_epoch_path().join("in-the-way")).unwrap();
        let (id, token) = (Uuid::new_v4(), Uuid::new_v4());
        test_disk(&st, id, "base", None);
        assert!(st.verify_rpc_cluster_fence("Start", id, 1, None).is_ok());
        assert_eq!(act_on_fences(&st, 2, Some(token), false).await, (true, None));
        assert!(matches!(st.verify_rpc_cluster_fence("Start", id, 1, None), Err(OpErr::Conflict(_))));
        assert!(matches!(st.verify_rpc_cluster_fence("Start", id, 2, Some(token)), Err(OpErr::Conflict(_))));
        assert!(!st.identity.trusted(), "a restart would open the fence before the next answer");
        assert!(!in_quarantine(&st, id), "a pass ran for a fence that is not on the drive");
        std::fs::remove_dir_all(st.cluster_epoch_path()).unwrap();
        assert_eq!(act_on_fences(&st, 2, Some(token), false).await, (true, None));
        assert!(in_quarantine(&st, id));
        assert!(st.verify_rpc_cluster_fence("Start", id, 2, Some(token)).is_ok());
        assert!(st.identity.trusted());
    }

    /// A Sandbox the pass did not reach in time keeps it from being done, though no visit is
    /// left working.
    #[tokio::test]
    async fn a_pass_that_reaches_no_sandbox_in_time_is_not_done() {
        let dir = tempfile::tempdir().unwrap();
        let (st, _group) = test_node_state_with(dir.path());
        let id = Uuid::new_v4();
        test_disk(&st, id, "base", None);
        st.persist_observed_cluster_state(2, Some(Uuid::new_v4()), false).unwrap();
        assert!(!fence_pass(&st, 2, Duration::ZERO).await);
        assert!(!in_quarantine(&st, id));
        assert!(fence_pass(&st, 2, FENCE_PASS_PATIENCE).await);
    }

    /// A move into quarantine whose flush failed is not counted on: the next pass flushes it
    /// before it lists the disks, so a power cut after the pass answered done keeps it. Each
    /// step of the pass is killed in turn; every one that leaves the rename made and unflushed is
    /// checked.
    #[tokio::test]
    async fn a_pass_counts_a_move_into_quarantine_only_once_it_is_flushed() {
        let mut matched = 0;
        for step in 0..40 {
            let dir = tempfile::tempdir().unwrap();
            let (st, group) = test_node_state_with(dir.path());
            let id = Uuid::new_v4();
            test_disk(&st, id, "base", None);
            st.persist_observed_cluster_state(2, Some(Uuid::new_v4()), false).unwrap();
            group.kill_after(step, false);
            let first = stop_and_quarantine_for_restore_fence(&st, 2).await;
            group.revive();
            let renamed = st.volumes.find(&Kind::Disk(id)).unwrap().is_none();
            let flushed = group.with(|s| s.calls.iter().rev().take_while(|call| !call.starts_with("rename")).any(|call| call == "flush"));
            if !(renamed && !first && !flushed) {
                continue;
            }
            group.kill_after(0, false);
            assert!(!stop_and_quarantine_for_restore_fence(&st, 2).await, "a pass whose flush failed again answered done");
            group.revive();
            assert!(stop_and_quarantine_for_restore_fence(&st, 2).await);
            group.power_cut(false, false);
            assert!(st.volumes.find(&Kind::Disk(id)).unwrap().is_none(), "the disk came back after the pass answered done");
            matched += 1;
        }
        assert!(matched > 0, "no step left the rename made and its flush failed");
    }

    /// A move into quarantine whose flush failed (by a visit the pass stopped waiting for, or a
    /// Delete) does not make a later look under the lock conclude that the disk is gone: that
    /// look flushes it first, so a power cut after it answered keeps the move.
    #[tokio::test]
    async fn a_disk_is_gone_for_the_quarantine_only_once_its_move_is_flushed() {
        let mut matched = 0;
        for step in 0..40 {
            let dir = tempfile::tempdir().unwrap();
            let (st, group) = test_node_state_with(dir.path());
            let id = Uuid::new_v4();
            let record = test_disk(&st, id, "base", None);
            group.kill_after(step, false);
            let first = st.quarantine_disk(id, 2, Some(record), None).await;
            group.revive();
            let renamed = st.volumes.find(&Kind::Disk(id)).unwrap().is_none();
            let flushed = group.with(|s| s.calls.iter().rev().take_while(|call| !call.starts_with("rename")).any(|call| call == "flush"));
            if !(renamed && !first && !flushed) {
                continue;
            }
            let record = st.records.disk(id).unwrap();
            group.kill_after(0, false);
            assert!(!st.quarantine_disk(id, 2, record.clone(), None).await, "a look whose flush failed again answered done");
            group.revive();
            assert!(st.quarantine_disk(id, 2, record, None).await);
            group.power_cut(false, false);
            assert!(st.volumes.find(&Kind::Disk(id)).unwrap().is_none(), "the disk came back after its quarantine answered done");
            matched += 1;
        }
        assert!(matched > 0, "no step left the rename made and its flush failed");
    }

    /// A disk moved into quarantine without its record is of a run nobody can name, whatever the
    /// Sandbox's journal says: a Start that failed before it touched the disk raised the journal.
    /// Here the disk is of (1, 1), the Sandbox was saved at (1, 2) on another node, and a Start at
    /// (1, 3) failed here. The record says (0, 0), not (1, 3), so Control does not let the disk
    /// replace the restore point of (1, 2) without `force`.
    #[tokio::test]
    async fn a_disk_quarantined_without_its_record_is_of_an_unknown_run_whatever_its_journal_says() {
        let dir = tempfile::tempdir().unwrap();
        let (st, _group) = test_node_state_with(dir.path());
        let id = Uuid::new_v4();
        test_disk(&st, id, "base", None);
        st.records.remove_disk(id).unwrap();
        st.write_journal(&SandboxJournal::idle_at(id, 1, 3)).unwrap();
        assert!(st.quarantine_disk(id, 2, None, None).await);
        let reports = st.quarantined_disks().unwrap();
        let quarantined = reports.iter().find(|q| q.sandbox_id == id).unwrap();
        assert_eq!((quarantined.source_epoch, quarantined.source_generation), (0, 0));
    }

    /// While as many visits as the node allows are under way (stuck, from earlier passes), a pass
    /// starts none and is not done; it does not wait for a place. With one place left it still
    /// gets through every Sandbox, one at a time.
    #[tokio::test]
    async fn a_pass_starts_no_visit_beyond_those_the_node_allows() {
        let dir = tempfile::tempdir().unwrap();
        let (st, _group) = test_node_state_with(dir.path());
        let id = Uuid::new_v4();
        test_disk(&st, id, "base", None);
        st.persist_observed_cluster_state(2, Some(Uuid::new_v4()), false).unwrap();
        let stuck = st.fence_visits.clone().try_acquire_many_owned(FENCE_VISITS_OUTSTANDING as u32).unwrap();
        let pass = tokio::time::timeout(Duration::from_secs(10), stop_and_quarantine_for_restore_fence(&st, 2)).await;
        assert_eq!(pass.ok(), Some(false));
        assert!(!in_quarantine(&st, id));
        drop(stuck);
        assert!(stop_and_quarantine_for_restore_fence(&st, 2).await);
        assert!(in_quarantine(&st, id));
        // With one place left, the pass visits one Sandbox after another, every one of them.
        let more: Vec<Uuid> = (0..3).map(|_| Uuid::new_v4()).collect();
        for id in &more {
            test_disk(&st, *id, "base", None);
        }
        let _stuck = st.fence_visits.clone().try_acquire_many_owned(FENCE_VISITS_OUTSTANDING as u32 - 1).unwrap();
        assert!(stop_and_quarantine_for_restore_fence(&st, 2).await);
        assert!(more.iter().all(|id| in_quarantine(&st, *id)));
    }

    /// An operation admitted before the fence closed gives up no disk once it has: a Delete or an
    /// eviction (`remove_local_disk`) keeps it, and a cold Start does not replace it; both are
    /// for the quarantine.
    #[tokio::test]
    async fn no_disk_is_given_up_while_a_quarantine_is_pending() {
        let dir = tempfile::tempdir().unwrap();
        let (st, _group) = test_node_state_with(dir.path());
        let (deleted, replaced) = (Uuid::new_v4(), Uuid::new_v4());
        test_disk(&st, deleted, "base", Some(Uuid::new_v4()));
        let record = test_disk(&st, replaced, "base", None);
        st.records.write_disk(&DiskRecord { doomed: true, ..record.clone() }).unwrap();
        st.quarantine_due.store(true, Ordering::SeqCst);
        assert!(!st.remove_local_disk(deleted, None, None).await.unwrap());
        assert!(st.volumes.find(&Kind::Disk(deleted)).unwrap().is_some());
        let req = NodeStartSandboxReq {
            sandbox_id: replaced,
            generation: 4,
            cluster_epoch: 1,
            barrier_token: None,
            expected_cache_generation: None,
            must_use_local_cache: false,
            vcpus: 2,
            ram_mib: 2048,
            disk_gib: 1,
            base_version: "base".into(),
            base_sha256: String::new(),
            kernel_version: TEST_KERNEL.into(),
            kernel_sha256: test_kernel_sha256(),
            isolated: false,
            restore_manifest: None,
            pack_keys: vec![],
            restore_point_id: None,
            replaceable_saved_as: vec![],
        };
        assert!(matches!(st.build_disk(&req, None).await, Err(OpErr::Conflict(_))));
        assert_eq!(st.records.disk(replaced).unwrap().map(|r| r.lvm_uuid), Some(record.lvm_uuid));
        assert!(st.volumes.find(&Kind::Disk(replaced)).unwrap().is_some());
    }

    /// A VM the pass cannot stop keeps its disk out of quarantine, and does not keep the pass
    /// from the other Sandboxes.
    #[tokio::test]
    async fn a_fence_pass_keeps_a_live_vms_disk_and_goes_on_with_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let (st, _group) = test_node_state_with(dir.path());
        let (live, stopped) = (Uuid::new_v4(), Uuid::new_v4());
        test_disk(&st, live, "base", None);
        test_disk(&st, stopped, "base", None);
        // A unit systemd refuses to stop (and there is no systemd on macOS).
        let vsock = format!("unix://{}", dir.path().join("none.sock").display());
        st.running_vms.lock().unwrap().insert(live, PersistedVm { unit_name: String::new(), ..test_vm(live, vsock, test_uid()) });
        // A save of the stopped disk, which ends once it is cancelled.
        let save = st.autosaves.begin(stopped, autosave::SaveKind::AtRest, (1, 3)).unwrap();
        let cancel = save.cancel_handle();
        let ended = tokio::spawn(async move {
            save.cancelled().await;
            drop(save);
        });
        st.persist_observed_cluster_state(2, Some(Uuid::new_v4()), false).unwrap();
        assert!(!stop_and_quarantine_for_restore_fence(&st, 2).await);
        assert!(st.running_vms.lock().unwrap().contains_key(&live));
        assert!(!in_quarantine(&st, live), "the disk of a VM that still runs went into quarantine");
        tokio::time::timeout(Duration::from_secs(1), cancel.cancelled()).await.expect("the save was not cancelled");
        ended.await.unwrap();
        assert!(in_quarantine(&st, stopped));
    }

    /// A pass that cannot list the disks still cancels every save in flight, and a Sandbox it
    /// visits for another reason (here a Start's journal) has its disk looked for under its lock.
    #[tokio::test]
    async fn a_fence_pass_cancels_every_save_when_the_disks_cannot_be_listed() {
        let dir = tempfile::tempdir().unwrap();
        let (st, group) = test_node_state_with(dir.path());
        let (saved, started) = (Uuid::new_v4(), Uuid::new_v4());
        test_disk(&st, saved, "base", None);
        test_disk(&st, started, "base", None);
        st.write_journal(&SandboxJournal { active_phase: JournalPhase::Starting, active_epoch: Some(1), active_generation: Some(4), ..SandboxJournal::idle_at(started, 1, 4) }).unwrap();
        let save = st.autosaves.begin(saved, autosave::SaveKind::AtRest, (1, 3)).unwrap();
        st.persist_observed_cluster_state(2, Some(Uuid::new_v4()), false).unwrap();
        group.with(|s| s.refuse_reports = 1);
        assert!(!stop_and_quarantine_for_restore_fence(&st, 2).await);
        assert!(save.is_cancelled());
        assert!(in_quarantine(&st, started));
        assert_eq!(st.read_journal(started).unwrap().unwrap().active_phase, JournalPhase::Idle);
    }

    /// From a restore fence persisted until it is acked, and while Control asks for the
    /// quarantine after a new enrollment, the node's fence refuses every request, also one with
    /// the node's own epoch and token.
    #[tokio::test]
    async fn the_fence_refuses_everything_while_a_quarantine_is_pending() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_node_state(dir.path());
        let (id, token) = (Uuid::new_v4(), Uuid::new_v4());
        st.persist_observed_cluster_state(2, Some(token), false).unwrap();
        assert!(matches!(st.verify_rpc_cluster_fence("Start", id, 2, Some(token)), Err(OpErr::Conflict(_))));
        st.persist_observed_cluster_state(2, Some(token), true).unwrap();
        assert!(st.verify_rpc_cluster_fence("Start", id, 2, Some(token)).is_ok());
        st.quarantine_due.store(true, Ordering::SeqCst);
        assert!(matches!(st.verify_rpc_cluster_fence("Start", id, 2, Some(token)), Err(OpErr::Conflict(_))));
        st.quarantine_due.store(false, Ordering::SeqCst);
        assert!(st.verify_rpc_cluster_fence("Start", id, 2, Some(token)).is_ok());
    }

    /// A re-enrollment changes neither epoch nor token. While its quarantine is pending, a save of
    /// a stopped disk claims nothing, and one under way is refused when it records.
    #[tokio::test]
    async fn no_save_at_rest_begins_or_records_while_a_rejoin_quarantine_is_pending() {
        let dir = tempfile::tempdir().unwrap();
        let (st, id, named, req, _group) = unchanged_stopped_disk(dir.path());
        let (save, guard) = a_save_at_rest_under_way(&st, id, &req).await;
        st.quarantine_due.store(true, Ordering::SeqCst);
        drop(guard);
        assert!(matches!(save.await.unwrap(), Err(OpErr::Conflict(_))));
        assert_ne!(st.records.disk(id).unwrap().unwrap().saved_as, Some(named));
        while st.autosaves.in_flight(id).is_some() {
            tokio::task::yield_now().await;
        }
        let refused = save_disk_at_rest(&st, req, Instant::now(), "SaveStopped", None).await;
        assert!(matches!(refused, Err(OpErr::Conflict(_))), "{refused:?}");
        assert!(st.autosaves.in_flight(id).is_none());
        assert_ne!(st.records.disk(id).unwrap().unwrap().saved_as, Some(named));
    }

    /// The disk of a failed Start is not removed while a quarantine after a new enrollment is
    /// pending: it is for the quarantine.
    #[tokio::test]
    async fn a_doomed_disk_stays_while_a_rejoin_quarantine_is_pending() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_node_state(dir.path());
        let id = Uuid::new_v4();
        let record = test_disk(&st, id, "base", None);
        st.records.write_disk(&DiskRecord { doomed: true, ..record }).unwrap();
        st.quarantine_due.store(true, Ordering::SeqCst);
        remove_doomed_disks(&st).await;
        assert!(st.volumes.find(&Kind::Disk(id)).unwrap().is_some());
        st.quarantine_due.store(false, Ordering::SeqCst);
        remove_doomed_disks(&st).await;
        assert!(st.volumes.find(&Kind::Disk(id)).unwrap().is_none());
    }

    /// A Snapshot cancels its run's autosave only once nothing it could check refuses it: not one
    /// whose base reference or keys are malformed, nor one of another run; a well-formed one of
    /// the running VM's run does.
    #[tokio::test]
    async fn a_snapshot_cancels_its_runs_autosave_only_if_it_could_go_ahead() {
        let dir = tempfile::tempdir().unwrap();
        let (st, _group) = test_node_state_with(dir.path());
        let id = Uuid::new_v4();
        test_disk(&st, id, "base", None);
        st.write_journal(&SandboxJournal {
            sandbox_id: id,
            highest_epoch: 1,
            highest_generation: 5,
            ended_epoch: 1,
            ended_generation: 4,
            active_phase: JournalPhase::Running,
            active_epoch: Some(1),
            active_generation: Some(5),
            active_op_id: None,
            vsock_socket: None,
        })
        .unwrap();
        st.running_vms.lock().unwrap().insert(id, PersistedVm { generation: 5, ..test_vm(id, "unix:///run/v.sock".into(), test_uid()) });
        let autosave = st.autosaves.begin(id, autosave::SaveKind::Autosave, (1, 5)).unwrap();
        let snapshot = |f: fn(&mut NodeSnapshotReq)| {
            let mut req = NodeSnapshotReq { base_version: "base".into(), ..test_snapshot_req(id, 5, false) };
            f(&mut req);
            api_snapshot_sandbox(State(st.clone()), Json(req))
        };
        let _ = snapshot(|req| req.base_sha256 = "x".into()).await;
        let _ = snapshot(|req| req.target_pack_key_hex = "x".into()).await;
        let _ = snapshot(|req| req.target_pack_chunks_per_object = 0).await;
        let _ = snapshot(|req| req.target_pack_chunks_per_object = ortam_proto::MAX_CHUNKS_PER_OBJECT + 1).await;
        let _ = snapshot(|req| req.target_manifest_key_hex = "x".into()).await;
        let _ = snapshot(|req| {
            req.prev_manifest = Some(ManifestRef {
                manifest_id: Uuid::nil(),
                s3_key: String::new(),
                get_url: "http://127.0.0.1:9/".into(),
                disk_bytes: 64 << 20,
                sha256_hex: "00".repeat(32),
                size_bytes: 1,
                key_hex: "x".into(),
            })
        })
        .await;
        let _ = snapshot(|req| {
            req.prev_manifest = Some(ManifestRef {
                manifest_id: Uuid::nil(),
                s3_key: String::new(),
                get_url: "http://127.0.0.1:9/".into(),
                disk_bytes: 64 << 20,
                sha256_hex: "x".into(),
                size_bytes: 1,
                key_hex: "00".repeat(32),
            })
        })
        .await;
        let _ = snapshot(|req| req.generation = 4).await;
        assert!(!autosave.is_cancelled(), "a Snapshot that could not go ahead cancelled the autosave");
        let _ = snapshot(|_| {}).await;
        assert!(autosave.is_cancelled());
    }

    /// The same save, left alone, records: the disk is saved as what Control names.
    #[tokio::test]
    async fn a_save_at_rest_left_alone_records() {
        let dir = tempfile::tempdir().unwrap();
        let (st, id, named, req, _group) = unchanged_stopped_disk(dir.path());
        let (save, guard) = a_save_at_rest_under_way(&st, id, &req).await;
        drop(guard);
        assert!(save.await.unwrap().unwrap().unchanged);
        assert_eq!(st.records.disk(id).unwrap().unwrap().saved_as, Some(named));
        assert!(st.autosaves.wait_free(id, tokio::time::Instant::now() + MARKS_PATIENCE).await);
    }

    /// A Start or a base download whose room is being wiped is answered `503` with the node's
    /// estimate of how long that takes, which Control passes on as `Retry-After`.
    #[test]
    fn room_that_is_being_wiped_is_answered_503_with_the_estimate() {
        let refused = anyhow::Error::new(volumes::SpaceBeingCleared(42)).context("no room for base image b yet");
        assert_eq!(clearing(&refused), Some(42));
        assert_eq!(clearing(&anyhow::anyhow!("no room")), None);
        let (status, Json(body)) = OpErr::Later(ortam_proto::SPACE_BEING_CLEARED, 42).into_http();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let told: ortam_proto::NodeTryLater = serde_json::from_value(body).unwrap();
        assert_eq!((told.error.as_str(), told.retry_after_secs), (ortam_proto::SPACE_BEING_CLEARED, 42));
    }

    #[test]
    fn an_eviction_pass_stops_at_its_target_or_once_the_disks_left_cannot_reach_it() {
        let req = |want_free_mib, all_or_nothing| NodeEvictDisksReq { cluster_epoch: 1, barrier_token: None, disks: vec![], want_free_mib, all_or_nothing };
        // Room: until the group has it, with what is being wiped.
        assert!(evict_more(&req(100, false), 99, 0));
        assert!(!evict_more(&req(100, false), 100, 0));
        // All or nothing: not for a target the disks still to come cannot reach, which is
        // looked at again before every disk (one that was busy or would not go is no longer
        // among them).
        assert!(evict_more(&req(100, true), 60, 40));
        assert!(!evict_more(&req(100, true), 60, 39));
    }

    const TEST_KERNEL: &str = "linux-6.8.0-1-generic-0123456789ab";

    fn test_kernel_sha256() -> String {
        "0123456789ab".to_owned() + &"0".repeat(52)
    }
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    /// The user the tests run as. A test's VMs are this user's: it serves their sockets.
    fn test_uid() -> u32 {
        // SAFETY: `geteuid` has no preconditions.
        unsafe { libc::geteuid() }
    }

    /// A self-made CA and a certificate for `node-test`, as `ortam-node join` would store them.
    fn test_identity(dir: &Path) -> Arc<NodeIdentity> {
        use ortam_pki::PublicKeyData as _;
        let (ca, _) = ortam_pki::Ca::create().unwrap();
        let key = ortam_pki::generate_key().unwrap();
        let cert = ca
            .issue(&ortam_pki::node_name("node-test"), &key.subject_public_key_info(), Duration::from_secs(3600))
            .unwrap();
        let id_dir = dir.join("identity");
        std::fs::create_dir_all(&id_dir).unwrap();
        ortam_proto::secret_file::replace(&id_dir.join("ca.pem"), ca.cert_pem().as_bytes()).unwrap();
        let pem = format!("{}{}", key.serialize_pem(), cert.pem);
        ortam_proto::secret_file::replace(&id_dir.join("identity.pem"), pem.as_bytes()).unwrap();
        Arc::new(NodeIdentity::load(&id_dir, "node-test").unwrap())
    }

    fn test_node_state(dir: &Path) -> NodeState {
        test_node_state_with(dir).0
    }

    /// A node, and the fake group its volumes are in.
    fn test_node_state_with(dir: &Path) -> (NodeState, volumes::fake::FakeGroup) {
        for sub in ["vms", "cache", "journals", "runs", "output"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        let running_vms: Arc<Mutex<BTreeMap<Uuid, PersistedVm>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let args = Args {
            node_id: "node-test".into(),
            listen: "127.0.0.1:9101".into(),
            identity_dir: dir.join("identity"),
            node_socket: dir.join("node.sock"),
            ssh_socket: dir.join("ssh.sock"),
            ssh_user: "ortam-ssh".into(),
            ssh_host_pubkey_path: None,
            ssh_host_cert_path: None,
            control_url: "https://127.0.0.1:8081".into(),
            vg: "test_vg".into(),
            lanes: 2,
            tap_base_idx: 170,
            egress_interface: None,
            state_dir: dir.to_path_buf(),
            kernel_dir: None,
            ch_bin: dir.join("ch"),
            guest_bin: None,
            disk_mib_per_sec: 150,
            disk_iops: 3000,
        };
        std::fs::create_dir_all(dir.join("bases")).unwrap();
        // The node holds the kernel the tests' Starts name.
        let kernel_dir = Arc::new(kernel::tests::test_dir(dir.join("kernels")));
        if base::BaseVolumes::held(&*kernel_dir).unwrap().is_empty() {
            std::fs::write(base::BaseVolumes::create_staging(&*kernel_dir, TEST_KERNEL, 4).unwrap(), b"KERN").unwrap();
            base::BaseVolumes::commit(&*kernel_dir, TEST_KERNEL, &test_kernel_sha256()).unwrap();
        }
        // A group of 64 GiB whose volumes are files.
        let group = volumes::fake::FakeGroup::new(&[16384]);
        let files = dir.join("volumes");
        std::fs::create_dir_all(&files).unwrap();
        group.with(|s| s.files = Some(files));
        let process = std::fs::File::create(dir.join("group.lock")).unwrap();
        let volumes = Volumes::open(Arc::new(group.clone()), dir, process, 2, running_vms.clone()).unwrap();
        let records = Records::new(dir);
        volumes.reconcile(&records, &BTreeMap::new()).unwrap();
        volumes.take_new_extents().unwrap();
        let wiper = volumes::wipe::Wiper { write_per_sec: u64::MAX, read_per_sec: u64::MAX, ..volumes::wipe::Wiper::new(true) };
        while volumes.wipe_one(&wiper, &mut Vec::new()).unwrap() {}
        let volume_bases = Arc::new(VolumeBases { volumes: volumes.clone(), records: records.clone(), digesting: Default::default() });
        let saves = Arc::new(save::Saves::start(2, volumes.clone(), "test_vg").unwrap());
        let st = NodeState {
            args,
            volumes,
            records,
            bases: Bases::new("base image", volume_bases.clone(), PresignedHttpClient::new().unwrap()),
            volume_bases,
            fills: Arc::new(tokio::sync::Semaphore::new(2)),
            compares: turns::Turns::default(),
        readers: Arc::default(),
            kernels: Bases::new("kernel", kernel_dir.clone(), PresignedHttpClient::new().unwrap()),
            kernel_dir,
            guest: Arc::new(guest::GuestImage { path: dir.join("guest/ortam-guest.img"), program_sha256: "0".repeat(64) }),
            presigned: PresignedHttpClient::new().unwrap(),
            identity: test_identity(dir),
            control: ControlClient::plain("http://127.0.0.1:1"),
            ssh: reqwest::Client::new(),
            running_vms: running_vms.clone(),
            slots: Arc::new(Mutex::new(SlotAllocator::new(net::SlotRange::new(170, 60).unwrap()))),
            network_fault: Arc::default(),
            // As after the first heartbeat answer.
            cluster: {
                let told = net::Cluster::default();
                told.tell(BTreeSet::new());
                told
            },
            network: Arc::new(Mutex::new(net::Network::new(
                net::Ruleset::plan(
                    net::SlotRange::new(170, 60).unwrap(),
                    &net::HostNet { egress: "eth0".into(), on_link: Vec::new(), forwards: true },
                    4096,
                    BTreeSet::new(),
                )
                .unwrap(),
                true,
            ))),
            executions: Arc::new(Mutex::new(BTreeMap::new())),
            spools: spool::Spools::open(dir.join("output"), spool::Limits::for_slots(60), &BTreeMap::new()).unwrap(),
            sandbox_locks: Arc::new(Mutex::new(BTreeMap::new())),
            autosaves: AutosaveSlots::default(),
            saves,
            login_handoffs: Arc::default(),
            starts: Arc::default(),
            activity: Arc::default(),
            control_time: Arc::new(Mutex::new(None)),
            control_clock: Arc::new(Mutex::new(None)),
            acked_revocations: Arc::new(Mutex::new(Vec::new())),
            observed_cluster_epoch: Arc::new(AtomicI64::new(0)),
            observed_barrier_token: Arc::new(Mutex::new(None)),
            acked_barrier_token: Arc::new(Mutex::new(None)),
            quarantine_due: Arc::default(),
            enrollment_trusted: Arc::default(),
            fence_visits: Arc::new(tokio::sync::Semaphore::new(FENCE_VISITS_OUTSTANDING)),
            shutdown: Arc::default(),
        };
        (st, group)
    }

    /// A guest agent that answers every ping with `protocol`.
    fn serve_pongs(path: &Path, protocol: u32) {
        let listener = UnixListener::bind(path).unwrap();
        tokio::spawn(async move {
            loop {
                let (mut conn, _) = listener.accept().await.unwrap();
                let Ok(Some(ping)) = read_frame(&mut conn).await else { continue };
                let pong = GuestResp::Pong { version: "test".into(), protocol };
                let _ = write_frame(&mut conn, &Frame::control(ping.stream_id, &pong).unwrap()).await;
            }
        });
    }

    /// A node with every VM slot taken refuses a Start before any disk work, gives back no slot it
    /// does not hold, and fences the generation: the same Start sent again once a slot is free
    /// is refused too.
    #[tokio::test]
    async fn a_start_without_a_free_slot_is_refused_and_its_generation_fenced() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_node_state(dir.path());
        let count = st.slots.lock().unwrap().range().count;
        let held: Vec<net::HeldSlot> = (0..count).map(|_| SlotAllocator::hold(&st.slots).unwrap()).collect();
        let req = NodeStartSandboxReq {
            sandbox_id: Uuid::new_v4(),
            generation: 3,
            cluster_epoch: 1,
            barrier_token: None,
            expected_cache_generation: None,
            must_use_local_cache: false,
            vcpus: 2,
            ram_mib: 2048,
            disk_gib: 20,
            base_version: "base".into(),
            base_sha256: String::new(),
            kernel_version: TEST_KERNEL.into(),
            kernel_sha256: test_kernel_sha256(),
            isolated: false,
            restore_manifest: None,
            pack_keys: vec![],
            restore_point_id: None,
            replaceable_saved_as: vec![],
        };
        let refused = start_sandbox_inner(&st, req.clone()).await;
        assert!(matches!(refused, Err(OpErr::NoVmSlot(_))));
        assert_eq!(refused.err().unwrap().into_http().0, StatusCode::TOO_MANY_REQUESTS);
        let journal = st.read_journal(req.sandbox_id).unwrap().unwrap();
        assert_eq!((journal.active_phase, journal.effective_ended_pair()), (JournalPhase::Idle, (1, 3)));
        assert_eq!(st.slots.lock().unwrap().free().count(), 0);
        drop(held);
        assert!(matches!(start_sandbox_inner(&st, req.clone()).await, Err(OpErr::Conflict(_))));
        assert_eq!(st.slots.lock().unwrap().free().count(), count as usize);
        // A Start refused after it took its slot (here for a kernel the node does not have)
        // gives the slot back, and takes no place among the disks.
        let wrong_kernel = NodeStartSandboxReq { sandbox_id: Uuid::new_v4(), kernel_sha256: "0".repeat(64), ..req };
        let refused = start_sandbox_inner(&st, wrong_kernel).await;
        assert!(matches!(&refused, Err(OpErr::StartRejected(e)) if format!("{e:#}").contains("kernel")), "{:?}", refused.err());
        assert_eq!(st.slots.lock().unwrap().free().count(), count as usize);
        assert!(st.volumes.in_use().is_empty());
    }

    /// A Start that must use the disk ahead of storage takes the one a stopped save whose answer
    /// was lost recorded, saved, above the generation Control expects; when the Start fails once
    /// its VM may have run, the disk is put back at the generation Control expects, where the
    /// next Start and save of the stopped disk find it, naming no restore point. (The failure
    /// itself needs a VM and the host's network, which unit tests do not have.)
    #[test]
    fn a_failed_start_puts_the_disk_ahead_of_storage_back_at_the_generation_control_expects() {
        let ahead = DiskRecord {
            sandbox_id: Uuid::new_v4(),
            lvm_uuid: "u".into(),
            cluster_epoch: 1,
            generation: 4,
            base_version: "base".into(),
            saved_as: Some(Uuid::new_v4()),
            doomed: true,
        };
        // Start 5 failed; Control went back to 3 (its generation is 5 now) or adopted 5.
        let back = ahead_put_back(&ahead, 5);
        assert_eq!((back.pair(), back.saved_as, back.doomed), ((1, 5), None, false));
        for knows in [3, 5] {
            let next = NodeStartSandboxReq { must_use_local_cache: true, expected_cache_generation: Some(knows), ..start_of(ahead.sandbox_id, 6) };
            assert!(saved::warm_disk_usable(&back, 1, next.expected_cache_generation, next.generation, true, None), "{knows}");
            assert_eq!(saved::stopped_disk_wanted(Some(&back), 1, knows, 5), (1, 5), "{knows}");
        }
        // Not a disk recorded above Control's generation, nor of another epoch.
        assert_eq!(saved::stopped_disk_wanted(Some(&back), 1, 3, 4), (1, 3));
        assert_eq!(saved::stopped_disk_wanted(Some(&back), 2, 3, 5), (2, 3));
    }

    fn start_of(sandbox_id: Uuid, generation: i64) -> NodeStartSandboxReq {
        NodeStartSandboxReq {
            sandbox_id,
            generation,
            cluster_epoch: 1,
            barrier_token: None,
            expected_cache_generation: None,
            must_use_local_cache: false,
            vcpus: 2,
            ram_mib: 2048,
            disk_gib: 20,
            base_version: "base".into(),
            base_sha256: String::new(),
            kernel_version: TEST_KERNEL.into(),
            kernel_sha256: test_kernel_sha256(),
            isolated: false,
            restore_manifest: None,
            pack_keys: vec![],
            restore_point_id: None,
            replaceable_saved_as: vec![],
        }
    }

    /// A size that makes no sense, or a disk smaller than the one it would restore, is refused
    /// before anything is done for the Start: the volume group is not even changed.
    #[tokio::test]
    async fn a_start_of_a_size_that_cannot_be_is_refused_before_anything_is_done() {
        let dir = tempfile::tempdir().unwrap();
        let (st, group) = test_node_state_with(dir.path());
        group.with(|s| s.calls.clear());
        let id = Uuid::new_v4();
        let saved = |disk_bytes| {
            Some(ManifestRef {
                manifest_id: Uuid::new_v4(),
                s3_key: String::new(),
                get_url: "http://127.0.0.1:9/".into(),
                disk_bytes,
                sha256_hex: String::new(),
                size_bytes: 1,
                key_hex: "00".repeat(32),
            })
        };
        let req = start_of(id, 3);
        for refused in [
            NodeStartSandboxReq { disk_gib: 0, ..req.clone() },
            NodeStartSandboxReq { disk_gib: -20, ..req.clone() },
            NodeStartSandboxReq { disk_gib: 1025, ..req.clone() },
            NodeStartSandboxReq { vcpus: 0, ..req.clone() },
            NodeStartSandboxReq { vcpus: -2, ..req.clone() },
            NodeStartSandboxReq { ram_mib: 0, ..req.clone() },
            NodeStartSandboxReq { ram_mib: -2048, ..req.clone() },
            NodeStartSandboxReq { restore_manifest: saved((20 << 30) + 1), ..req.clone() },
            NodeStartSandboxReq { restore_manifest: saved(u64::MAX), ..req.clone() },
        ] {
            let answer = start_sandbox_inner(&st, refused).await;
            assert!(matches!(answer, Err(OpErr::StartRejected(_))), "{:?}", answer.err());
        }
        assert!(st.read_journal(id).unwrap().is_none() && group.with(|s| s.calls.is_empty()));
        // Nor does it end a save of the stopped disk, as any other Start does.
        let save = st.autosaves.begin(id, autosave::SaveKind::AtRest, (1, 3)).unwrap();
        let cancelled = || tokio::time::timeout(Duration::from_millis(50), save.cancelled());
        let nonsense = NodeStartSandboxReq { disk_gib: 0, ..req.clone() };
        assert_eq!(api_start_sandbox(State(st.clone()), Json(nonsense)).await.unwrap_err().0, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(cancelled().await.is_err());
        // Nor does a Start of an earlier run.
        let earlier = NodeStartSandboxReq { kernel_sha256: "0".repeat(64), ..start_of(id, 2) };
        assert!(api_start_sandbox(State(st.clone()), Json(earlier)).await.is_err());
        assert!(cancelled().await.is_err());
        let wrong_kernel = NodeStartSandboxReq { kernel_sha256: "0".repeat(64), ..req.clone() };
        assert!(api_start_sandbox(State(st.clone()), Json(wrong_kernel)).await.is_err());
        assert!(cancelled().await.is_ok());
        // A saved disk of the size asked for is not larger.
        for may_be in [req.clone(), NodeStartSandboxReq { disk_gib: 1024, ..req.clone() }] {
            check_start_size(&may_be).unwrap();
            check_start_size(&NodeStartSandboxReq { restore_manifest: saved((may_be.disk_gib as u64) << 30), ..may_be }).unwrap();
        }
    }

    /// The same Start again finds its VM running. One with another size is not the same Start,
    /// and is not answered as one that did not happen.
    #[tokio::test]
    async fn a_repeated_start_with_another_size_is_not_taken_for_the_one_that_runs() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_node_state(dir.path());
        let id = Uuid::new_v4();
        st.running_vms.lock().unwrap().insert(id, test_vm(id, "unix:///run/v.sock".into(), test_uid()));
        let req = start_of(id, 1);
        let journal = |active_phase| SandboxJournal { active_phase, active_epoch: Some(1), active_generation: Some(1), highest_generation: 1, ..SandboxJournal::idle_at(id, 1, 0) };
        // Left by a Start that failed and could not stop it, or being stopped: not the VM of a
        // Start that happened, and no Start that did not happen either.
        for left in [JournalPhase::Starting, JournalPhase::Stopping] {
            st.write_journal(&journal(left)).unwrap();
            let answer = start_sandbox_inner(&st, req.clone()).await;
            let Err(refused @ OpErr::Other(_)) = answer else { panic!("{left:?}: {:?}", answer.map(|a| a.ok)) };
            assert_eq!(refused.into_http().0, StatusCode::INTERNAL_SERVER_ERROR);
        }
        st.write_journal(&journal(JournalPhase::Running)).unwrap();
        assert_eq!(start_sandbox_inner(&st, req.clone()).await.unwrap().vsock_socket, "unix:///run/v.sock");
        for other in [
            NodeStartSandboxReq { vcpus: 4, ..req.clone() },
            NodeStartSandboxReq { ram_mib: 4096, ..req.clone() },
            NodeStartSandboxReq { disk_gib: 40, ..req.clone() },
            NodeStartSandboxReq { disk_gib: 0, ..req.clone() },
        ] {
            let answer = start_sandbox_inner(&st, other).await;
            let Err(refused @ OpErr::Other(_)) = answer else { panic!("{:?}", answer.err()) };
            assert_eq!(refused.into_http().0, StatusCode::INTERNAL_SERVER_ERROR);
        }
        assert!(st.running_vms.lock().unwrap().contains_key(&id));
    }

    /// A saved disk that is larger than Control says is not booted, and stays the saved disk it
    /// is (ADR 0027: a disk never shrinks).
    #[tokio::test]
    async fn a_local_disk_larger_than_control_says_is_kept_and_not_booted() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_node_state(dir.path());
        let (id, saved_as) = (Uuid::new_v4(), Uuid::new_v4());
        let volumes::Room::Made((starting, fresh)) = st.volumes.make_disk(id, 20 << 30, "base").unwrap() else { panic!("room") };
        let saved = DiskRecord {
            sandbox_id: id,
            lvm_uuid: fresh.0.lvm_uuid.clone(),
            cluster_epoch: 1,
            generation: 2,
            base_version: "base".into(),
            saved_as: Some(saved_as),
            doomed: false,
        };
        st.records.write_disk(&saved).unwrap();
        st.volumes.complete(fresh, None).unwrap();
        drop(starting);
        let req = NodeStartSandboxReq { expected_cache_generation: Some(2), restore_point_id: Some(saved_as), disk_gib: 10, ..start_of(id, 3) };
        let refused = start_sandbox_inner(&st, req).await;
        assert!(matches!(&refused, Err(OpErr::StartRejected(e)) if format!("{e:#}").contains("a disk never shrinks")), "{:?}", refused.err());
        let disk = st.volumes.find(&volumes::Kind::Disk(id)).unwrap().unwrap();
        assert_eq!((disk.bytes, disk.incomplete), (20 << 30, false));
        assert_eq!(st.records.disk(id).unwrap().unwrap(), saved, "the record as it was");
        assert!(st.volumes.in_use().is_empty());

        // The same disk, as large as Control says: the Start is refused later, once it took the
        // disk (here the VM's metadata cannot be written, for any user, before anything of the
        // host's network is touched). The disk was never booted: its record is as it was, warm
        // for the next Start.
        std::fs::remove_dir(dir.path().join("vms")).unwrap();
        std::fs::write(dir.path().join("vms"), "").unwrap();
        let req = NodeStartSandboxReq { restore_point_id: Some(saved_as), disk_gib: 20, ..start_of(id, 4) };
        let refused = start_sandbox_inner(&st, req).await;
        let at_metadata = |e: &anyhow::Error| {
            e.chain().any(|c| c.downcast_ref::<std::io::Error>().is_some_and(|io| io.kind() == std::io::ErrorKind::NotADirectory))
        };
        assert!(matches!(&refused, Err(OpErr::StartRejected(e)) if at_metadata(e)), "{:?}", refused.err());
        assert_eq!(st.records.disk(id).unwrap().unwrap(), saved, "the saved disk's record as it was");
        assert!(saved::warm_disk_usable(&saved, 1, None, 5, false, Some(saved_as)));
    }

    /// A Start waits for the guest agent's first answer, and goes on only with an agent whose
    /// protocol this node serves.
    #[tokio::test]
    async fn a_start_goes_on_only_with_a_guest_agent_this_node_serves() {
        use ortam_proto::protocol::{GUEST_PROTOCOL, OLDEST_GUEST_PROTOCOL};
        let dir = tempfile::tempdir().unwrap();
        // SAFETY: `geteuid` has no preconditions. The guest agents of this test are this user's.
        let uid = unsafe { libc::geteuid() };
        let endpoint = |name: &str| format!("unix://{}", dir.path().join(name).display());
        for (name, protocol) in [("own", GUEST_PROTOCOL), ("oldest", OLDEST_GUEST_PROTOCOL), ("newer", GUEST_PROTOCOL + 1)] {
            serve_pongs(&dir.path().join(name), protocol);
        }

        for served in ["own", "oldest"] {
            let path = endpoint(served);
            wait_for_guest(vm::VmSocket { path: &path, uid }, Duration::from_secs(5)).await.unwrap();
        }
        let path = endpoint("newer");
        let refused = wait_for_guest(vm::VmSocket { path: &path, uid }, Duration::from_secs(5)).await.unwrap_err();
        let refused = format!("{refused:#}");
        assert!(refused.contains(&format!("speaks protocol {}", GUEST_PROTOCOL + 1)), "{refused}");
        assert!(refused.contains("upgrade this node"), "{refused}");

        // An agent whose answer this node cannot read: refused at once, not after the limit.
        let unreadable = dir.path().join("unreadable");
        let listener = UnixListener::bind(&unreadable).unwrap();
        tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let ping = read_frame(&mut conn).await.unwrap().unwrap();
            let pong = Frame::control(ping.stream_id, &serde_json::json!({ "ev": "pong", "version": "old" })).unwrap();
            write_frame(&mut conn, &pong).await.unwrap();
        });
        let path = endpoint("unreadable");
        let started = Instant::now();
        let unread = wait_for_guest(vm::VmSocket { path: &path, uid }, Duration::from_secs(10)).await.unwrap_err();
        assert!(format!("{unread:#}").contains("does not read"), "{unread:#}");
        assert!(started.elapsed() < Duration::from_secs(3));

        // An agent that never answers: the Start gives up after the limit.
        let path = endpoint("absent");
        let started = Instant::now();
        let silent = wait_for_guest(vm::VmSocket { path: &path, uid }, Duration::from_millis(500)).await.unwrap_err();
        assert!(format!("{silent:#}").contains("did not answer"), "{silent:#}");
        assert!(format!("{silent:#}").contains("connect"), "the last attempt's error is named: {silent:#}");
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    /// The node's RPC gate over real TLS: Control's certificate passes, another node's
    /// certificate is refused, and no certificate does not finish the handshake.
    #[tokio::test]
    async fn the_rpc_listener_answers_only_control() {
        use ortam_pki::PublicKeyData as _;
        let (ca, _) = ortam_pki::Ca::create().unwrap();
        let identity = |name: &str| {
            let key = ortam_pki::generate_key().unwrap();
            let cert = ca.issue(name, &key.subject_public_key_info(), Duration::from_secs(3600)).unwrap();
            ortam_pki::Identity::new(vec![cert.der], &key).unwrap()
        };
        let node = ortam_pki::node_name("node-test");
        let tls = ortam_pki::server_config(identity(&node), ca.cert_der(), ortam_pki::ClientCerts::Required).unwrap();
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap().to_string();
        let app = Router::new()
            .route("/health", get(api_health))
            .route_layer(middleware::from_fn(require_control));
        tokio::spawn(ortam_pki::serve(tcp, Some(tls), RPC_LIMITS, app));

        let hosts = Arc::new(ortam_pki::Hosts::default());
        let url = hosts.url(&node, &addr, "/health").unwrap();
        let client = |name: &str| {
            ortam_pki::mtls_client(identity(name), ca.cert_der(), hosts.clone(), Duration::from_secs(5)).unwrap()
        };
        assert_eq!(client(ortam_pki::CONTROL_NAME).get(&url).send().await.unwrap().status(), 200);
        // Control names its protocol: this node works with its own and a Control one ahead.
        use ortam_proto::protocol::{PROTOCOL, PROTOCOL_HEADER};
        let control = client(ortam_pki::CONTROL_NAME);
        let with_protocol = |protocol: String| control.get(&url).header(PROTOCOL_HEADER, protocol).send();
        assert_eq!(with_protocol((PROTOCOL + 1).to_string()).await.unwrap().status(), 200);
        for (refused, says) in [
            ((PROTOCOL + 2).to_string(), "upgrade the node"),
            ((PROTOCOL - 1).to_string(), "upgrade Control first"),
            ("two".to_owned(), "names no protocol"),
        ] {
            let answer = with_protocol(refused.clone()).await.unwrap();
            assert_eq!(answer.status(), 412, "{refused}");
            let error = answer.json::<serde_json::Value>().await.unwrap()["error"].as_str().unwrap().to_owned();
            assert!(error.contains(says), "{refused}: {error}");
        }
        assert_eq!(client(&ortam_pki::node_name("node-2")).get(&url).send().await.unwrap().status(), 403);
        assert_eq!(client(&node).get(&url).send().await.unwrap().status(), 403, "not even itself");
        let anonymous = ortam_pki::pinned_client(ca.fingerprint(), hosts.clone(), Duration::from_secs(5)).unwrap();
        assert!(anonymous.get(&url).send().await.is_err());

        // A caller that keeps its connection open is refused once its certificate expired.
        let key = ortam_pki::generate_key().unwrap();
        let brief = ca
            .issue(ortam_pki::CONTROL_NAME, &key.subject_public_key_info(), Duration::from_secs(2))
            .unwrap();
        let lingering = ortam_pki::mtls_client_builder(
            ortam_pki::Identity::new(vec![brief.der], &key).unwrap(),
            ca.cert_der(),
            hosts.clone(),
        )
        .unwrap()
        .pool_max_idle_per_host(1)
        .build()
        .unwrap();
        assert_eq!(lingering.get(&url).send().await.unwrap().status(), 200);
        tokio::time::sleep(Duration::from_millis(3100)).await;
        assert_eq!(lingering.get(&url).send().await.unwrap().status(), 403);
    }

    /// The interface of a test's VM: a name `ip` refuses as an interface name or an alternative
    /// one (it has spaces), so the VM's end, which deletes its interface and takes its slot
    /// user's disks back, changes nothing on the host, also as root.
    const NO_INTERFACE: &str = "not an interface";

    fn test_vm(sandbox_id: Uuid, vsock_socket: String, uid: u32) -> PersistedVm {
        PersistedVm {
            sandbox_id,
            cluster_epoch: 1,
            generation: 1,
            unit_name: "ortam-vm-t1-test.service".into(),
            api_socket: "/nonexistent/api.sock".into(),
            vsock_socket,
            tap_name: NO_INTERFACE.into(),
            isolated: false,
            tap_idx: 170,
            cid: 370,
            uid,
            vcpus: 2,
            ram_mib: 2048,
            disk_gib: 20,
            base_version: "ubuntu-24.04-0123456789ab".into(),
        }
    }

    /// The two Unix sockets between `ortam-ssh` and its node. Authorization goes
    /// ssh -> node -> Control, and an allowed key gets its connection to the guest from the
    /// node; revocation goes Control -> node -> ssh.
    #[tokio::test]
    async fn ortam_ssh_reaches_control_and_a_guest_only_through_its_node() {
        use ortam_ssh::SshAuthorizer as _;
        let dir = tempfile::tempdir().unwrap();
        let (sandbox_id, elsewhere, taken_over) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());

        // The guest agent of the one Sandbox that runs here.
        let guest_path = dir.path().join("guest.sock");
        let guest_endpoint = format!("unix://{}", guest_path.display());
        // Control, as the node sees it: it answers for the one key it knows, and names the
        // socket of the activation it knows.
        let named_socket = guest_endpoint.clone();
        let control = Router::new()
            .route(
                "/internal/v1/ssh/authorize",
                post(move |Json(req): Json<ortam_proto::SshAuthorizeReq>| async move {
                    let allowed = req.key_fingerprint != "SHA256:other";
                    // For one key Control fails, with a body that would read as an allowance.
                    let status = if req.key_fingerprint == "SHA256:fails" { StatusCode::SERVICE_UNAVAILABLE } else { StatusCode::OK };
                    let answer = serde_json::json!({
                        "allowed": allowed,
                        "reason": (!allowed).then_some("unauthorized key"),
                        "vsock_socket": allowed.then_some(named_socket),
                        "restored_from_backup_at": null,
                    });
                    (status, Json(answer))
                }),
            )
            .route(
                "/internal/v1/ssh/verify",
                post(|Json(req): Json<ortam_proto::SshVerifySessionReq>| async move {
                    Json(serde_json::json!({ "valid": req.key_fingerprint == "SHA256:known" }))
                }),
            );
        let control_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let control_url = format!("http://{}", control_listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(control_listener, control).await;
        });

        // The guest agent greets whoever connects.
        let guest_listener = UnixListener::bind(&guest_path).unwrap();
        let guest_connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        tokio::spawn({
            let guest_connections = guest_connections.clone();
            async move {
                // Kept open, as a guest agent keeps a session's connection.
                let mut open = Vec::new();
                loop {
                    let (mut conn, _) = guest_listener.accept().await.unwrap();
                    guest_connections.fetch_add(1, Ordering::SeqCst);
                    let _ = conn.write_all(b"the guest of the Sandbox").await;
                    open.push(conn);
                }
            }
        });

        let mut st = test_node_state(dir.path());
        st.control = ControlClient::plain(&control_url);
        st.ssh = reqwest::Client::builder().unix_socket(st.args.ssh_socket.clone()).build().unwrap();
        let restarted = Uuid::new_v4();
        st.running_vms.lock().unwrap().extend([
            (sandbox_id, test_vm(sandbox_id, guest_endpoint.clone(), test_uid())),
            // A Sandbox whose socket somebody else listens on: its VM's user made its socket
            // path lead to another VM's socket.
            (taken_over, test_vm(taken_over, guest_endpoint.clone(), test_uid() + 1)),
            // A Sandbox that was stopped and started since Control looked: another socket.
            (restarted, test_vm(restarted, format!("{guest_endpoint}.e1.g2"), test_uid())),
        ]);

        // The node's socket, as `main` serves it; here `ortam-ssh` is this user.
        let node_socket = local::bind(&st.args.node_socket, None, local::Peers::new([test_uid()])).unwrap();
        tokio::spawn(serve_ssh(st.clone(), node_socket));
        let authorizer = ortam_ssh::NodeSocketAuthorizer::new(&st.args.node_socket, test_uid());

        let known = authorizer.authorize(sandbox_id, "SHA256:known", "ssh-ed25519 AAAA").await.unwrap();
        let ortam_ssh::AuthDecision::Allowed { mut guest, .. } = known else {
            panic!("the known key was refused: {known:?}");
        };
        let mut greeting = [0u8; 24];
        guest.read_exact(&mut greeting).await.unwrap();
        assert_eq!(&greeting, b"the guest of the Sandbox");
        assert!(st.login_handed_over_lately(sandbox_id), "the handoff is noted");
        assert!(st.login_handed_over_within(sandbox_id, LOGIN_SHOWN_AS_OPEN), "and its session counts as open");
        assert!(!st.login_handed_over_within(sandbox_id, Duration::ZERO));

        // Once a Stop has journaled Stopping, no login is handed over.
        st.write_journal(&SandboxJournal { active_phase: JournalPhase::Stopping, ..SandboxJournal::idle_at(sandbox_id, 1, 1) }).unwrap();
        let stopping = authorizer.authorize(sandbox_id, "SHA256:known", "ssh-ed25519 AAAA").await.unwrap();
        assert!(
            matches!(&stopping, ortam_ssh::AuthDecision::Refused { reason: Some(why) } if why == "the Sandbox is being stopped"),
            "{stopping:?}"
        );
        st.write_journal(&SandboxJournal::idle_at(sandbox_id, 1, 1)).unwrap();

        // A refused key gets no connection, and neither does an allowed key for a Sandbox
        // that does not run here.
        let unknown = authorizer.authorize(sandbox_id, "SHA256:other", "ssh-ed25519 BBBB").await.unwrap();
        assert!(
            matches!(&unknown, ortam_ssh::AuthDecision::Refused { reason: Some(why) } if why == "unauthorized key"),
            "{unknown:?}"
        );
        // An answer of Control that is not a success is an error, whatever its body says.
        let failed = authorizer.authorize(sandbox_id, "SHA256:fails", "ssh-ed25519 CCCC").await.unwrap_err();
        assert!(format!("{failed:#}").contains("Control answered 503"), "{failed:#}");
        let not_here = authorizer.authorize(elsewhere, "SHA256:known", "ssh-ed25519 AAAA").await.unwrap();
        assert!(
            matches!(&not_here, ortam_ssh::AuthDecision::Refused { reason: Some(why) } if why == "the Sandbox is not running on this node"),
            "{not_here:?}"
        );
        let another_vm = authorizer.authorize(restarted, "SHA256:known", "ssh-ed25519 AAAA").await.unwrap();
        assert!(
            matches!(&another_vm, ortam_ssh::AuthDecision::Refused { reason: Some(why) } if why.contains("not the one Control allowed")),
            "{another_vm:?}"
        );
        assert_eq!(guest_connections.load(Ordering::SeqCst), 1);
        // A socket that the VM's own user does not listen on is not handed on.
        let wrong_listener = authorizer.authorize(taken_over, "SHA256:known", "ssh-ed25519 AAAA").await.unwrap_err();
        assert!(format!("{wrong_listener:#}").contains("connecting to the guest failed"), "{wrong_listener:#}");

        assert!(authorizer.verify_session(sandbox_id, "SHA256:known").await.unwrap());
        assert!(!authorizer.verify_session(sandbox_id, "SHA256:other").await.unwrap());

        // `ortam-ssh` takes no answer from a socket that another user than the node's listens on.
        let wrong_node = ortam_ssh::NodeSocketAuthorizer::new(&st.args.node_socket, test_uid() + 1);
        assert!(wrong_node.authorize(sandbox_id, "SHA256:known", "ssh-ed25519 AAAA").await.is_err());

        // `ortam-ssh` is not up yet: the node says so, and the revocation stays queued upstream.
        let revoke = RevokeSshReq {
            sandbox_id,
            key_fingerprint: Some("SHA256:known".into()),
        };
        let down = api_revoke_ssh(State(st.clone()), Json(revoke.clone())).await;
        assert_eq!(down.err().map(|(status, _)| status), Some(StatusCode::BAD_GATEWAY));

        // `ortam-ssh`'s socket, as its `main` serves it. A revocation from Control reaches it
        // through the node well inside the five-second bound.
        let active = Arc::new(ortam_ssh::ActiveConnections::default());
        let ssh_socket = local::bind(&st.args.ssh_socket, None, local::Peers::new([test_uid()])).unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ortam_ssh::AdminListener(ssh_socket), ortam_ssh::admin_router(active)).await;
        });
        let started = Instant::now();
        let Json(delivered) = api_revoke_ssh(State(st.clone()), Json(revoke.clone())).await.unwrap();
        assert!(delivered.revocation_delivered);
        assert_eq!(delivered.revoked_connections, 0);
        assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());
        let connected: serde_json::Value = st
            .ssh
            .get(local::url(local::SSH_ACTIVE))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(connected, serde_json::json!({ "connected_sandboxes": [] }));

        // An admin socket that listens to another user than the node's does not take the
        // revocation: the node sees no answer.
        let other_dir = tempfile::tempdir().unwrap();
        let deaf_path = other_dir.path().join("ssh.sock");
        let deaf = local::bind(&deaf_path, None, local::Peers::new([test_uid() + 1])).unwrap();
        tokio::spawn(async move {
            let active = Arc::new(ortam_ssh::ActiveConnections::default());
            let _ = axum::serve(ortam_ssh::AdminListener(deaf), ortam_ssh::admin_router(active)).await;
        });
        let mut unheard = st.clone();
        unheard.ssh = reqwest::Client::builder().unix_socket(deaf_path).timeout(Duration::from_secs(2)).build().unwrap();
        let refused = api_revoke_ssh(State(unheard), Json(revoke)).await;
        assert_eq!(refused.err().map(|(status, _)| status), Some(StatusCode::BAD_GATEWAY));

        // Control down: the node answers `ortam-ssh` with an error, never with "allowed".
        let mut cut_off = st.clone();
        cut_off.control = ControlClient::plain("http://127.0.0.1:1");
        let request = local::NodeRequest::SshAuthorize(ortam_proto::SshAuthorizeReq {
            sandbox_id,
            key_fingerprint: "SHA256:known".into(),
            public_key: "ssh-ed25519 AAAA".into(),
        });
        let refused = answer_ssh(&cut_off, request).await.unwrap_err();
        assert!(refused.contains("Control is unreachable"), "{refused}");
        // Two connections in all: the allowed one, and the one the node dropped when it saw
        // who listened.
        assert_eq!(guest_connections.load(Ordering::SeqCst), 2);
    }

    /// Logins that wait for the Start of their Sandbox take at most `SSH_START_TURNS` turns:
    /// one more is refused at once, and a login to a Sandbox that runs here is answered while
    /// they wait.
    #[tokio::test]
    async fn logins_waiting_for_starts_hold_up_no_login_to_a_running_sandbox() {
        let dir = tempfile::tempdir().unwrap();
        let running = Uuid::new_v4();
        // Control answers a login to the running Sandbox at once and holds every other one,
        // as it does while it starts their Sandboxes, until `release` has permits.
        let held = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let control = Router::new()
            .route(
                "/internal/v1/ssh/authorize",
                post({
                    let (held, release) = (held.clone(), release.clone());
                    move |Json(req): Json<ortam_proto::SshAuthorizeReq>| async move {
                        let reason = if req.sandbox_id == running {
                            "answered"
                        } else {
                            held.fetch_add(1, Ordering::SeqCst);
                            release.acquire().await.unwrap().forget();
                            "started"
                        };
                        Json(serde_json::json!({ "allowed": false, "reason": reason, "vsock_socket": null, "restored_from_backup_at": null }))
                    }
                }),
            )
            // Every key is on the lists but one.
            .route(
                "/internal/v1/ssh/verify",
                post(|Json(req): Json<ortam_proto::SshVerifySessionReq>| async move {
                    Json(serde_json::json!({ "valid": req.key_fingerprint != "SHA256:unknown" }))
                }),
            );
        let control_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let control_url = format!("http://{}", control_listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(control_listener, control).await;
        });
        let mut st = test_node_state(dir.path());
        st.control = ControlClient::plain(&control_url);
        st.running_vms.lock().unwrap().insert(running, test_vm(running, "unix:///nonexistent".into(), test_uid()));
        let login_with = |sandbox_id, key_fingerprint: &'static str| {
            let st = st.clone();
            async move {
                let request = local::NodeRequest::SshAuthorize(ortam_proto::SshAuthorizeReq {
                    sandbox_id,
                    key_fingerprint: key_fingerprint.into(),
                    public_key: "ssh-ed25519 AAAA".into(),
                });
                let (answer, _) = answer_ssh(&st, request).await.unwrap();
                answer["reason"].as_str().unwrap().to_owned()
            }
        };
        let login = |sandbox_id| login_with(sandbox_id, "SHA256:known");

        // A key that is on no list is refused before it reaches Control's login question.
        let unknown = tokio::time::timeout(Duration::from_secs(3), login_with(Uuid::new_v4(), "SHA256:unknown")).await;
        assert_eq!(unknown.as_deref().ok(), Some("unauthorized key, or the Sandbox is not on this server"));
        assert_eq!(held.load(Ordering::SeqCst), 0);

        // Five logins to stopped Sandboxes at once: one user opening many sessions.
        let starting: Vec<_> = (0..5).map(|_| tokio::spawn(login(Uuid::new_v4()))).collect();
        let deadline = Instant::now() + Duration::from_secs(5);
        while held.load(Ordering::SeqCst) < identity::SSH_START_TURNS && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;

        let answered = tokio::time::timeout(Duration::from_secs(3), login(running)).await;
        assert_eq!(answered.as_deref().ok(), Some("answered"), "the login to the running Sandbox waited");
        assert_eq!(held.load(Ordering::SeqCst), identity::SSH_START_TURNS);
        let refused: Vec<_> = starting.iter().filter(|task| task.is_finished()).collect();
        assert_eq!(refused.len(), 5 - identity::SSH_START_TURNS);
        // A key that is on no list never takes one of those turns: anyone can present a key.
        let unknown = tokio::time::timeout(Duration::from_secs(3), login_with(Uuid::new_v4(), "SHA256:unknown")).await;
        assert_eq!(unknown.as_deref().ok(), Some("unauthorized key, or the Sandbox is not on this server"));
        assert_eq!(held.load(Ordering::SeqCst), identity::SSH_START_TURNS);

        release.add_permits(identity::SSH_START_TURNS);
        let mut reasons = Vec::new();
        for task in starting {
            reasons.push(tokio::time::timeout(Duration::from_secs(5), task).await.unwrap().unwrap());
        }
        reasons.sort();
        let mut expected = vec!["started".to_owned(); identity::SSH_START_TURNS];
        expected.extend(vec![identity::SSH_STARTS_BUSY.to_owned(); 5 - identity::SSH_START_TURNS]);
        expected.sort();
        assert_eq!(reasons, expected);
        // The turns are free again.
        let again = tokio::time::timeout(Duration::from_secs(3), login(Uuid::new_v4()));
        release.add_permits(1);
        assert_eq!(again.await.unwrap(), "started");
    }

    fn test_snapshot_req(sandbox_id: Uuid, generation: i64, autosave: bool) -> NodeSnapshotReq {
        NodeSnapshotReq {
            sandbox_id,
            snapshot_id: Uuid::new_v4(),
            autosave,
            generation,
            authoritative_generation: generation,
            cluster_epoch: 1,
            barrier_token: None,
            base_version: "base".into(),
            base_sha256: "00".repeat(32),
            prev_manifest: None,
            prev_restore_point_id: None,
            target_restore_point_id: Uuid::new_v4(),
            target_manifest_key_hex: "00".repeat(32),
            target_pack_id: Uuid::new_v4(),
            target_pack_key_hex: "00".repeat(32),
            target_pack_chunks_per_object: ortam_proto::DEFAULT_CHUNKS_PER_OBJECT,
            current_as_of: None,
        }
    }

    /// A stopped disk is saved as a delta against the base it was cloned from. A request that
    /// names another base is refused before anything is snapshotted or uploaded.
    #[tokio::test]
    async fn a_stopped_disk_is_not_saved_against_another_base_than_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_node_state(dir.path());
        let sbx_id = Uuid::new_v4();
        let disk = test_disk(&st, sbx_id, "ubuntu-24.04-aaaaaaaaaaaa", None);
        let mut req = test_snapshot_req(sbx_id, 3, false);
        req.base_version = "ubuntu-24.04-bbbbbbbbbbbb".into();
        let refused = save_disk_at_rest(&st, req, Instant::now(), "SaveStopped", None).await;
        let Err(OpErr::Conflict(why)) = refused else {
            panic!("a save against another base must be refused");
        };
        assert!(why.contains("ubuntu-24.04-aaaaaaaaaaaa") && why.contains("ubuntu-24.04-bbbbbbbbbbbb"), "{why}");
        assert_eq!(st.records.disk(sbx_id).unwrap().unwrap(), disk);
    }

    /// A disk of the Sandbox here, complete, with its record: at `(1, 3)`, saved as `saved_as`.
    fn test_disk(st: &NodeState, id: Uuid, base: &str, saved_as: Option<Uuid>) -> DiskRecord {
        let volumes::Room::Made((_starting, fresh)) = st.volumes.make_disk(id, 64 << 20, base).unwrap() else { panic!("room") };
        let record = DiskRecord {
            sandbox_id: id,
            lvm_uuid: fresh.0.lvm_uuid.clone(),
            cluster_epoch: 1,
            generation: 3,
            base_version: base.into(),
            saved_as,
            doomed: false,
        };
        st.records.write_disk(&record).unwrap();
        st.volumes.complete(fresh, None).unwrap();
        record
    }

    /// What removes or grows a volume waits for a compare that reads it: one whose caller went
    /// away reads on to its end.
    #[tokio::test]
    async fn a_volume_that_a_compare_reads_is_waited_for() {
        let readers = Arc::new(disks::Readers::default());
        let (disk, other) = (Kind::Disk(Uuid::from_u128(1)), Kind::Disk(Uuid::from_u128(2)));
        let reading = readers.start(&disk);
        readers.none_of(&other).await;
        let waiting = tokio::spawn({
            let (readers, disk) = (readers.clone(), disk.clone());
            async move { readers.none_of(&disk).await }
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!waiting.is_finished());
        drop(reading);
        tokio::time::timeout(Duration::from_secs(2), waiting).await.unwrap().unwrap();
    }

    /// A Delete without `purge_dirty` keeps a disk unless its own record says it is saved or
    /// doomed: one without a record, or with the record of another volume, may be ahead of
    /// storage. A disk without its record is moved into quarantine once nothing holds it.
    #[tokio::test]
    async fn a_disk_whose_record_is_lost_is_neither_deleted_nor_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_node_state(dir.path());
        let id = Uuid::new_v4();
        let disk = test_disk(&st, id, "base", Some(Uuid::new_v4()));
        st.records.remove_disk(id).unwrap();
        let kept = delete_sandbox_inner(&st, id, Some((1, 3)), None, false, false).await.unwrap();
        assert!(!kept.lv_removed && st.volumes.find(&Kind::Disk(id)).unwrap().is_some());
        st.records.write_disk(&DiskRecord { lvm_uuid: "another".into(), ..disk.clone() }).unwrap();
        let kept = delete_sandbox_inner(&st, id, Some((1, 3)), None, false, false).await.unwrap();
        assert!(!kept.lv_removed && st.volumes.find(&Kind::Disk(id)).unwrap().is_some());
        // Not reported as the Sandbox's disk, and not a reason to report nothing.
        assert!(st.cached_disks().unwrap().is_empty());
        st.quarantine_strays().await;
        let quarantined = st.quarantined_disks().unwrap();
        assert_eq!(quarantined.iter().map(|q| q.sandbox_id).collect::<Vec<_>>(), [id]);
        assert_eq!(quarantined[0].quarantine_id, volumes::start::quarantine_id(st.volumes.binding(), &disk.lvm_uuid));

        // A doomed record removes its own disk only: one of another volume loses that record.
        let other = Uuid::new_v4();
        let disk = test_disk(&st, other, "base", None);
        st.records.write_disk(&DiskRecord { lvm_uuid: "another".into(), doomed: true, ..disk.clone() }).unwrap();
        remove_doomed_disks(&st).await;
        assert!(st.volumes.find(&Kind::Disk(other)).unwrap().is_some_and(|v| v.lvm_uuid == disk.lvm_uuid));
        assert!(st.records.disk(other).unwrap().is_none());
        st.records.write_disk(&DiskRecord { doomed: true, ..disk }).unwrap();
        remove_doomed_disks(&st).await;
        assert!(st.volumes.find(&Kind::Disk(other)).unwrap().is_none(), "its own doomed disk goes");
    }

    /// A compare at rest is bounded by its save's clock through the code a Stop, a promote and a
    /// stopped save use (`compare_at_rest`): an earlier reader of the disk that does not end is a
    /// stall of it; the wait for another compare's turn goes on while that compare reads, and
    /// stalls once it stops.
    #[tokio::test]
    async fn a_compare_at_rest_stalls_behind_a_reader_and_waits_while_the_compare_ahead_reads() {
        let dir = tempfile::tempdir().unwrap();
        let (st, _group) = test_node_state_with(dir.path());
        let (id, named) = (Uuid::new_v4(), Uuid::new_v4());
        test_disk(&st, id, "base", None);
        // What the disk is compared with: the digests of a restore point Control names.
        st.records.write_digests(id, named, &ortam_storage::Digests::of_zeros(64), Some(named)).unwrap();
        let stall = Duration::from_millis(300);
        // A ceiling far enough that the compare is begun (`READ_AND_UPLOAD`).
        let clock = || save_clock::SaveClock::with(tokio::time::Instant::now(), stall, Duration::from_secs(600));

        let earlier = st.readers.start(&Kind::Disk(id));
        let began = Instant::now();
        let compared = tokio::time::timeout(Duration::from_secs(10), st.compare_at_rest(&Kind::Disk(id), "base", Some(named), true, false, None, &clock(), Arc::default())).await;
        let err = format!("{:#}", compared.expect("it ends").err().expect("it stalls"));
        assert!(err.contains("stalled") && began.elapsed() < stall * 3, "{err} after {:?}", began.elapsed());
        drop(earlier);

        // Another compare has the turn and reads for a while, then stops.
        let reads = save_clock::Moved::default();
        let turn = st.compares.turn(false, reads.clone()).await;
        let reading_for = Duration::from_millis(1200);
        let reader = std::thread::spawn(move || {
            let until = Instant::now() + reading_for;
            while Instant::now() < until {
                std::thread::sleep(Duration::from_millis(50));
                reads.add(1 << 20);
            }
        });
        let began = Instant::now();
        let compared = tokio::time::timeout(Duration::from_secs(10), st.compare_at_rest(&Kind::Disk(id), "base", Some(named), true, false, None, &clock(), Arc::default())).await;
        let took = began.elapsed();
        reader.join().unwrap();
        drop(turn);
        let err = format!("{:#}", compared.expect("it ends").err().expect("it stalls"));
        assert!(err.contains("stalled"), "{err}");
        assert!(took >= reading_for && took < reading_for + stall + Duration::from_millis(700), "{took:?}");
    }

    /// A compare whose read does not end (a read that hangs) is given up once its save stalls,
    /// the bound every caller of `compare_at_rest` has (a Stop, a promote, a stopped save): it
    /// answers so, and the read is dropped, which tells it to stop. A stopped save's cancel ends it
    /// sooner, as a refusal.
    #[tokio::test]
    async fn a_compare_whose_read_hangs_is_given_up_once_its_save_stalls() {
        struct Dropped(Arc<AtomicBool>);
        impl Drop for Dropped {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let (dropped, began) = (Arc::new(AtomicBool::new(false)), Instant::now());
        let read = {
            let guard = Dropped(dropped.clone());
            async move {
                let _guard = guard;
                std::future::pending::<()>().await
            }
        };
        let clock = save_clock::SaveClock::with(tokio::time::Instant::now(), Duration::from_millis(200), Duration::from_secs(3600));
        let answer = tokio::time::timeout(Duration::from_secs(10), disks::give_up(&clock, read, "the read of the disk")).await.expect("it ends when it stalls");
        assert!(format!("{:#}", answer.err().unwrap()).contains("stalled"));
        assert!(dropped.load(Ordering::SeqCst), "the read is dropped, so it stops");
        assert!(began.elapsed() >= Duration::from_millis(200));
        // A stopped save cancelled while it compares: a refusal at once, its read told to stop.
        let (slots, id) = (AutosaveSlots::default(), Uuid::new_v4());
        let (slot, stopped) = (slots.begin(id, autosave::SaveKind::AtRest, (1, 3)).unwrap(), AtomicBool::new(false));
        slots.cancel(id);
        let answer = compare_while_wanted(std::future::pending::<Result<()>>(), &slot, &stopped, id).await;
        assert!(matches!(answer, Err(OpErr::Conflict(_))) && stopped.load(Ordering::SeqCst));
    }

    /// A late heartbeat command about an older run, or about a disk saved as something else by
    /// now, cancels none of the Sandbox's saves; one about what is here does.
    #[tokio::test]
    async fn a_late_heartbeat_delete_cancels_no_save_of_a_newer_run() {
        let dir = tempfile::tempdir().unwrap();
        let (st, _group) = test_node_state_with(dir.path());
        let (id, saved, other) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        test_disk(&st, id, "base", Some(saved));
        let cmd = |max_generation, saved_as| ortam_proto::SandboxDeleteCmd {
            sandbox_id: id,
            max_epoch: 1,
            max_generation,
            stop_vm_only: false,
            purge_dirty: false,
            quarantine: false,
            saved_as,
        };
        assert!(!heartbeat_delete_concerns(&st, &cmd(2, Some(saved))), "the disk is of generation 3");
        assert!(!heartbeat_delete_concerns(&st, &cmd(3, Some(other))), "saved as another restore point");
        assert!(heartbeat_delete_concerns(&st, &cmd(3, Some(saved))));
        assert!(heartbeat_delete_concerns(&st, &ortam_proto::SandboxDeleteCmd::quarantine(id, 1, 3)));
        assert!(!heartbeat_delete_concerns(&st, &ortam_proto::SandboxDeleteCmd::quarantine(id, 1, 2)));
    }

    /// A stopped save that is cancelled answers `409` without reading the disk on, and a read
    /// that is told to stop ends at its next slot.
    #[tokio::test]
    async fn a_cancelled_stopped_save_reads_no_further() {
        let dir = tempfile::tempdir().unwrap();
        let (st, _group) = test_node_state_with(dir.path());
        let (id, named) = (Uuid::new_v4(), Uuid::new_v4());
        test_disk(&st, id, "base", None);
        let path = st.volumes.path(&Kind::Disk(id));
        std::fs::write(&path, vec![7u8; 64 << 20]).unwrap();
        let digests = ortam_storage::Digests::of(&ortam_storage::BlockDeviceSource::open_readonly(&path).unwrap()).unwrap();
        st.records.write_digests(id, named, &digests, Some(named)).unwrap();
        let req = NodeSnapshotReq { base_version: "base".into(), ..test_snapshot_req(id, 3, false) };
        let lock = st.sandbox_lock(id);
        let guard = lock.clone().lock_owned().await;
        let found = disk_at_rest(&st, &req, "SaveStopped").await.unwrap();
        let slot = st.autosaves.begin(id, autosave::SaveKind::AtRest, found.pair).unwrap();
        st.autosaves.cancel(id);
        let refused = save_claimed(&st, guard, &lock, &slot, req, clock_of_save(Instant::now()), "SaveStopped", found).await.err().unwrap();
        assert!(matches!(refused, OpErr::Conflict(_)));
        let stopped = Arc::new(AtomicBool::new(true));
        let read = st.compare_at_rest(&Kind::Disk(id), "base", Some(named), true, false, None, &clock_of_save(Instant::now()), stopped.clone()).await.err().unwrap();
        assert!(format!("{read:#}").contains("stopped"), "{read:#}");
        // The read of a Stop's marks as well.
        let read = st.compare_at_rest(&Kind::Disk(id), "base", Some(named), true, false, Some(vec![0, 1]), &clock_of_save(Instant::now()), stopped).await.err().unwrap();
        assert!(format!("{read:#}").contains("stopped"), "{read:#}");
        // A read an earlier save left behind is waited for: the device is not seen open.
        let left = st.readers.start(&Kind::Disk(id));
        let began = Instant::now();
        let ends = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            drop(left);
        });
        st.compare_at_rest(&Kind::Disk(id), "base", Some(named), true, false, None, &clock_of_save(Instant::now()), Arc::default()).await.unwrap();
        assert!(began.elapsed() >= Duration::from_millis(300));
        ends.await.unwrap();
        // A compare nobody waits for any more (dropped while it reads) stops its read.
        let stopped = Arc::new(AtomicBool::new(false));
        let _ = tokio::time::timeout(Duration::ZERO, st.compare_at_rest(&Kind::Disk(id), "base", Some(named), true, false, None, &clock_of_save(Instant::now()), stopped.clone())).await;
        assert!(stopped.load(Ordering::SeqCst));
    }

    /// A stopped disk that was compared with the restore point Control names, and does not
    /// differ, is saved as that restore point without an upload: a retry whose first answer was
    /// lost makes the disk a cache again.
    #[tokio::test]
    async fn an_unchanged_stopped_disk_is_recorded_as_what_control_names() {
        let dir = tempfile::tempdir().unwrap();
        let (st, group) = test_node_state_with(dir.path());
        let (id, named) = (Uuid::new_v4(), Uuid::new_v4());
        test_disk(&st, id, "base", None);
        let path = st.volumes.path(&Kind::Disk(id));
        std::fs::write(&path, [vec![7u8; 1 << 20], vec![0u8; 63 << 20]].concat()).unwrap();
        let digests = ortam_storage::Digests::of(&ortam_storage::BlockDeviceSource::open_readonly(&path).unwrap()).unwrap();
        st.records.write_digests(id, named, &digests, Some(named)).unwrap();
        let mut req = test_snapshot_req(id, 3, false);
        req.base_version = "base".into();
        req.prev_restore_point_id = Some(named);
        req.prev_manifest = Some(ManifestRef {
            manifest_id: named,
            s3_key: String::new(),
            get_url: "http://127.0.0.1:9/".into(),
            disk_bytes: 64 << 20,
            sha256_hex: String::new(),
            size_bytes: 1,
            key_hex: "00".repeat(32),
        });
        let answer = save_disk_at_rest(&st, req.clone(), Instant::now(), "SaveStopped", None).await.unwrap();
        assert!(answer.unchanged && answer.incremental && answer.manifest_stats.is_none());
        assert_eq!(st.records.disk(id).unwrap().unwrap().saved_as, Some(named));

        // Something wrote to it while it was compared: unchanged is no answer then.
        let clock = clock_of_save(Instant::now());
        let compared = st.compare_at_rest(&Kind::Disk(id), "base", Some(named), true, false, None, &clock, Arc::default()).await.unwrap();
        group.write(&Kind::Disk(id).name(), 9);
        let base = BaseRef::new(&req.base_version, &req.base_sha256).unwrap();
        let op = Operation {
            name: "SaveStopped",
            sandbox_id: id,
            generation: req.generation,
            op_id: req.snapshot_id,
            cluster_epoch: req.cluster_epoch,
            barrier_token: req.barrier_token,
            clock: Some(clock),
        };
        let saved = st.upload_compared(op, compared, NodeState::save_target(&req, &base), None, true).await;
        assert!(saved.err().is_some_and(|e| e.to_string().contains("written while it was saved")));

        // One slot written since: it is uploaded, and the record stays until the upload is done
        // (here, Control is not there).
        std::fs::write(&path, [vec![8u8; 1 << 20], vec![0u8; 63 << 20]].concat()).unwrap();
        st.records.write_disk(&DiskRecord { saved_as: None, ..st.records.disk(id).unwrap().unwrap() }).unwrap();
        assert!(save_disk_at_rest(&st, req, Instant::now(), "SaveStopped", None).await.is_err());
        assert_eq!(st.records.disk(id).unwrap().unwrap().saved_as, None);
    }

    /// A save of a stopped disk that the Control that asked no longer waits for is cancelled, and
    /// lets its slot go: one that waits for the compare turn when Control closes the connection.
    /// One whose Control waits goes on.
    #[tokio::test]
    async fn a_save_at_rest_its_control_no_longer_waits_for_is_cancelled() {
        let dir = tempfile::tempdir().unwrap();
        let (st, id, _named, req, _group) = unchanged_stopped_disk(dir.path());
        let path = st.volumes.path(&Kind::Disk(id));
        std::fs::write(&path, [vec![8u8; 1 << 20], vec![0u8; 63 << 20]].concat()).unwrap();
        let begin = |control| {
            let (st, req) = (st.clone(), req.clone());
            tokio::spawn(async move { save_disk_at_rest(&st, req, Instant::now(), "SaveStopped", Some(control)).await })
        };
        let in_flight = || async {
            tokio::time::timeout(Duration::from_secs(10), async {
                while st.autosaves.in_flight(id).is_none() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the save claims its slot");
        };
        let turn = st.compares.turn(true, save_clock::Moved::default()).await;
        // Control waits: the save waits for the turn and is not cancelled.
        let (answered, control) = ControlWaits::now();
        let waited_for = begin(control);
        in_flight().await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(st.autosaves.in_flight(id).map(|(_, _, cancelled)| cancelled), Some(false));
        drop(turn);
        let answer = waited_for.await.unwrap();
        assert!(!matches!(answer, Err(OpErr::Conflict(_))), "{answer:?}");
        let _ = answered.send(());
        assert!(st.autosaves.wait_free(id, tokio::time::Instant::now() + Duration::from_secs(10)).await);
        // Control closes the connection while the save waits: it is cancelled and lets go.
        let turn = st.compares.turn(true, save_clock::Moved::default()).await;
        let (answered, control) = ControlWaits::now();
        let gone = begin(control);
        in_flight().await;
        drop(answered);
        let answer = tokio::time::timeout(Duration::from_secs(10), gone).await.expect("it ends at once").unwrap();
        assert!(matches!(answer, Err(OpErr::Conflict(_))), "{answer:?}");
        assert!(st.autosaves.wait_free(id, tokio::time::Instant::now() + Duration::from_secs(10)).await, "its slot is free");
        drop(turn);
    }

    /// The same through the handler, on the listener nodes use: a Control that closes its
    /// connection while the save of a stopped disk waits for the compare turn cancels the save,
    /// which lets its slot go.
    #[tokio::test]
    async fn a_save_at_rest_ends_when_control_closes_its_connection() {
        let dir = tempfile::tempdir().unwrap();
        let (st, id, _named, req, _group) = unchanged_stopped_disk(dir.path());
        let path = st.volumes.path(&Kind::Disk(id));
        std::fs::write(&path, [vec![8u8; 1 << 20], vec![0u8; 63 << 20]].concat()).unwrap();
        let turn = st.compares.turn(true, save_clock::Moved::default()).await;
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let app = Router::new().route("/", axum::routing::post(api_save_stopped)).with_state(st.clone());
        tokio::spawn(ortam_pki::serve(tcp, None, RPC_LIMITS, app));
        let control = tokio::spawn(reqwest::Client::new().post(format!("http://{addr}/")).json(&req).send());
        tokio::time::timeout(Duration::from_secs(10), async {
            while st.autosaves.in_flight(id).is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the save claims its slot");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(st.autosaves.in_flight(id).map(|(_, _, cancelled)| cancelled), Some(false), "waited for");
        control.abort();
        assert!(st.autosaves.wait_free(id, tokio::time::Instant::now() + Duration::from_secs(10)).await, "the save let its slot go");
        drop(turn);
    }

    /// The Stop of a Sandbox whose disk is here (no VM runs): its journal is Running at the disk's
    /// run, and the request names what Control last saved it as.
    fn stop_of_stopped_disk(st: &NodeState, id: Uuid, saved: &NodeSnapshotReq) -> NodeStopSandboxReq {
        st.write_journal(&SandboxJournal { active_phase: JournalPhase::Running, active_epoch: Some(1), active_generation: Some(3), highest_generation: 3, ..SandboxJournal::idle_at(id, 1, 2) }).unwrap();
        NodeStopSandboxReq {
            sandbox_id: id,
            generation: 3,
            op_id: Uuid::new_v4(),
            cluster_epoch: 1,
            barrier_token: None,
            base_version: saved.base_version.clone(),
            base_sha256: saved.base_sha256.clone(),
            prev_manifest: saved.prev_manifest.clone(),
            prev_restore_point_id: saved.prev_restore_point_id,
            target_restore_point_id: Uuid::new_v4(),
            target_manifest_key_hex: "11".repeat(32),
            target_pack_id: Uuid::new_v4(),
            target_pack_key_hex: "22".repeat(32),
            target_pack_chunks_per_object: ortam_proto::DEFAULT_CHUNKS_PER_OBJECT,
            only_if_idle: None,
        }
    }

    /// A Stop's Final save, which holds the Sandbox's lock, ends within moments of the node's
    /// fence closing (here while it waits for the compare turn), so the fence pass gets the lock.
    #[tokio::test]
    async fn a_stops_save_ends_when_the_fence_closes() {
        let dir = tempfile::tempdir().unwrap();
        let (st, id, _named, saved, _group) = unchanged_stopped_disk(dir.path());
        let path = st.volumes.path(&Kind::Disk(id));
        std::fs::write(&path, [vec![8u8; 1 << 20], vec![0u8; 63 << 20]].concat()).unwrap();
        let req = stop_of_stopped_disk(&st, id, &saved);
        let turn = st.compares.turn(true, save_clock::Moved::default()).await;
        let stop = tokio::spawn({
            let st = st.clone();
            async move {
                let (_waiting, asked) = SaveAsked::now(st.shutdown.saves_given_up());
                stop_sandbox_inner(&st, req, asked).await
            }
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        if stop.is_finished() {
            panic!("the Stop's save did not wait for the compare turn: {:?}", stop.await.unwrap());
        }
        st.persist_observed_cluster_state(2, Some(Uuid::new_v4()), false).unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(5), stop).await.expect("it ends once the fence closes").unwrap();
        assert!(!matches!(answer, Ok(NodeStopSandboxResp { final_uploaded: true, .. })), "{answer:?}");
        drop(turn);
    }

    /// A Stop that waits for the Sandbox's lock does so as long as its save's clock lets it: one
    /// held longer than the stall bound ends it (here the bound of 150 s).
    #[tokio::test]
    async fn a_stop_gives_up_waiting_for_a_lock_held_past_its_stall_bound() {
        let dir = tempfile::tempdir().unwrap();
        let (st, id, _named, saved, _group) = unchanged_stopped_disk(dir.path());
        let req = stop_of_stopped_disk(&st, id, &saved);
        let held = st.sandbox_lock(id).lock_owned().await;
        let answer = tokio::time::timeout(save_clock::STALL + Duration::from_secs(30), api_stop_sandbox(State(st.clone()), Json(req))).await.expect("it gives up");
        let Err((_, Json(body))) = answer else { panic!("refused") };
        assert!(body.to_string().contains("gave up waiting for the Sandbox"), "{body}");
        drop(held);
    }

    /// What a save at rest reads counts for its clock, as `compare_at_rest` and `upload_compared`
    /// read: the whole disk its compare reads, then what its upload reads of what differs.
    #[tokio::test]
    async fn what_a_save_at_rest_reads_counts_for_its_clock() {
        let dir = tempfile::tempdir().unwrap();
        let (st, id, named, req, _group) = unchanged_stopped_disk(dir.path());
        let path = st.volumes.path(&Kind::Disk(id));
        std::fs::write(&path, [vec![8u8; 1 << 20], vec![0u8; 63 << 20]].concat()).unwrap();
        let clock = clock_of_save(Instant::now());
        let compared = st.compare_at_rest(&Kind::Disk(id), "base", Some(named), true, false, None, &clock, Arc::default()).await.unwrap();
        let read = clock.moved().bytes();
        assert!(read >= 64 << 20, "the compare read {read} bytes of 64 MiB");
        let base = BaseRef::new(&req.base_version, &req.base_sha256).unwrap();
        let op = Operation { name: "SaveStopped", sandbox_id: id, generation: req.generation, op_id: req.snapshot_id, cluster_epoch: req.cluster_epoch, barrier_token: req.barrier_token, clock: Some(clock.clone()) };
        let prev = RootManifest::next(&base, 64, None, None, &[]).unwrap();
        // Control is not there: the upload fails at its first link ask, after it read.
        let _ = st.upload_compared(op, compared, NodeState::save_target(&req, &base), Some(prev), true).await;
        assert!(clock.moved().bytes() >= read + (1 << 20), "the upload read {} bytes of the 1 MiB that differs", clock.moved().bytes() - read);
    }

    /// A link to `object` that answers until it is told it has expired, and how many GETs it had.
    async fn manifest_link(object: bytes::Bytes) -> (String, Arc<std::sync::atomic::AtomicUsize>, Arc<AtomicBool>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (addr, gets, expired) = (listener.local_addr().unwrap(), Arc::new(std::sync::atomic::AtomicUsize::new(0)), Arc::new(AtomicBool::new(false)));
        let (served, gone) = (gets.clone(), expired.clone());
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = listener.accept().await {
                let mut asked = Vec::new();
                let mut buf = [0u8; 1024];
                while !asked.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => asked.extend_from_slice(&buf[..n]),
                    }
                }
                served.fetch_add(1, Ordering::SeqCst);
                let answer = if gone.load(Ordering::SeqCst) {
                    b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec()
                } else {
                    [format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", object.len()).into_bytes(), object.to_vec()].concat()
                };
                let _ = conn.write_all(&answer).await;
            }
        });
        (format!("http://{addr}/manifest"), gets, expired)
    }

    /// A save at rest that waits for the compare turn may outlive the link Control signed for the
    /// manifest it builds on: it downloads that manifest when it comes, once, and builds on it
    /// once the link has expired. A download counts what it moved for the save's clock.
    #[tokio::test]
    async fn a_save_at_rest_downloads_the_manifest_it_builds_on_when_it_comes() {
        let dir = tempfile::tempdir().unwrap();
        let (st, id, named, mut req, _group) = unchanged_stopped_disk(dir.path());
        let path = st.volumes.path(&Kind::Disk(id));
        std::fs::write(&path, [vec![8u8; 1 << 20], vec![0u8; 63 << 20]].concat()).unwrap();
        let base = BaseRef::new(&req.base_version, &req.base_sha256).unwrap();
        let key = [0x22u8; 32];
        let manifest = RootManifest::next(&base, 64, None, None, &[]).unwrap();
        let (sealed, stats) = ortam_storage::seal_manifest(&manifest, named, &key).unwrap();
        let (url, gets, expired) = manifest_link(sealed.clone()).await;
        req.prev_manifest = Some(ManifestRef {
            manifest_id: named,
            s3_key: String::new(),
            get_url: url,
            disk_bytes: 64 << 20,
            sha256_hex: stats.sha256_hex,
            size_bytes: stats.size_bytes,
            key_hex: hex::encode(key),
        });
        // What a download moves counts for the save's clock (another link, so the save's sees
        // only the save).
        let (other, _, _) = manifest_link(sealed.clone()).await;
        let moved = save_clock::Moved::default();
        let elsewhere = ManifestRef { get_url: other, ..req.prev_manifest.clone().unwrap() };
        st.fetch_and_open_manifest(&elsewhere, &base, &moved).await.unwrap();
        assert_eq!(moved.bytes(), sealed.len() as u64);
        // The save waits for the compare turn another compare holds; meanwhile its link expires.
        let turn = st.compares.turn(true, save_clock::Moved::default()).await;
        let save = tokio::spawn({
            let st = st.clone();
            async move { save_disk_at_rest(&st, req, Instant::now(), "SaveStopped", None).await }
        });
        tokio::time::timeout(Duration::from_secs(10), async {
            while gets.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the manifest is downloaded when the save comes");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!save.is_finished(), "the save waits for the compare turn");
        expired.store(true, Ordering::SeqCst);
        drop(turn);
        // Control is not there: the upload fails at its first link ask, after the compare.
        let err = format!("{:?}", save.await.unwrap().expect_err("Control is not there"));
        assert_eq!(gets.load(Ordering::SeqCst), 1, "the manifest is downloaded once: {err}");
        assert!(!err.contains("download presigned manifest") && !err.contains("manifest it builds on"), "it downloaded the manifest again: {err}");
    }

    /// A Start of a disk ahead of storage that was refused raised Control's generation (4) above
    /// the disk's (3), and the node's journal with it. The stopped save records the disk at
    /// Control's generation: then it is the Sandbox's cache, and a heartbeat's purge at that
    /// generation removes it; one at the disk's old generation is below its record.
    #[tokio::test]
    async fn a_stopped_disk_saved_after_a_refused_start_is_recorded_at_controls_generation_and_can_be_purged() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_node_state(dir.path());
        let (id, named) = (Uuid::new_v4(), Uuid::new_v4());
        test_disk(&st, id, "base", None);
        st.write_journal(&SandboxJournal::idle_at(id, 1, 4)).unwrap();
        let path = st.volumes.path(&Kind::Disk(id));
        std::fs::write(&path, [vec![7u8; 1 << 20], vec![0u8; 63 << 20]].concat()).unwrap();
        let digests = ortam_storage::Digests::of(&ortam_storage::BlockDeviceSource::open_readonly(&path).unwrap()).unwrap();
        st.records.write_digests(id, named, &digests, Some(named)).unwrap();
        let mut req = test_snapshot_req(id, 3, false);
        req.prev_restore_point_id = Some(named);
        req.prev_manifest = Some(ManifestRef {
            manifest_id: named,
            s3_key: String::new(),
            get_url: "http://127.0.0.1:9/".into(),
            disk_bytes: 64 << 20,
            sha256_hex: String::new(),
            size_bytes: 1,
            key_hex: "00".repeat(32),
        });

        // Control's generation is never below the disk's.
        req.authoritative_generation = 2;
        assert!(save_disk_at_rest(&st, req.clone(), Instant::now(), "SaveStopped", None).await.is_err());
        assert_eq!(st.records.disk(id).unwrap().unwrap().pair(), (1, 3));

        req.authoritative_generation = 4;
        let answer = save_disk_at_rest(&st, req.clone(), Instant::now(), "SaveStopped", None).await.unwrap();
        assert!(answer.unchanged);
        let record = st.records.disk(id).unwrap().unwrap();
        assert_eq!((record.pair(), record.saved_as), ((1, 4), Some(named)));

        // That answer was lost, and another Start was refused: Control asks again for the disk
        // it ran as (3), at its generation now (5). The disk the lost answer recorded is it.
        st.write_journal(&SandboxJournal::idle_at(id, 1, 5)).unwrap();
        req.authoritative_generation = 5;
        save_disk_at_rest(&st, req.clone(), Instant::now(), "SaveStopped", None).await.unwrap();
        assert_eq!(st.records.disk(id).unwrap().unwrap().pair(), (1, 5));
        // Not a disk recorded above Control's generation.
        req.authoritative_generation = 4;
        assert!(save_disk_at_rest(&st, req.clone(), Instant::now(), "SaveStopped", None).await.is_err());

        let at_old = delete_sandbox_inner(&st, id, Some((1, 3)), None, false, false).await.unwrap();
        assert!(!at_old.lv_removed, "the record's (1, 5) is above a purge at (1, 3)");
        let purged = delete_sandbox_inner(&st, id, Some((1, 5)), None, false, false).await.unwrap();
        assert!(purged.lv_removed);
        assert!(st.volumes.find(&Kind::Disk(id)).unwrap().is_none() && st.records.disk(id).unwrap().is_none());
    }

    /// Starts refused after the journal took their generations leave it idle above the disk's
    /// record: a purge at the disk's own generation removes the disk. A journal still active above
    /// it, a VM of a later run, or a record above the purge refuses it.
    #[tokio::test]
    async fn a_journal_raised_by_refused_starts_keeps_no_disk_from_its_purge() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_node_state(dir.path());
        let id = Uuid::new_v4();
        test_disk(&st, id, "base", Some(Uuid::new_v4()));
        let mut starting = SandboxJournal::idle_at(id, 1, 5);
        starting.active_phase = JournalPhase::Starting;
        st.write_journal(&starting).unwrap();
        let refused = delete_sandbox_inner(&st, id, Some((1, 3)), None, false, false).await.unwrap();
        assert!(!refused.lv_removed, "a Start at (1, 5) is under way");
        st.write_journal(&SandboxJournal::idle_at(id, 1, 5)).unwrap();
        let purged = delete_sandbox_inner(&st, id, Some((1, 3)), None, false, false).await.unwrap();
        assert!(purged.lv_removed);
        assert!(st.volumes.find(&Kind::Disk(id)).unwrap().is_none() && st.records.disk(id).unwrap().is_none());
        assert!(st.read_journal(id).unwrap().unwrap().highest_pair() >= (1, 5), "the fence stays");
    }

    /// Control names the disk to evict; the node deletes it only if its own record says the
    /// same disk is at rest. Every refusal leaves the sidecar, and so the disk, in place.
    #[tokio::test]
    async fn a_disk_is_evicted_only_when_this_nodes_record_agrees_with_what_control_named() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_node_state(dir.path());
        let id = Uuid::new_v4();
        let saved_as = Uuid::new_v4();
        let named = EvictableDisk {
            sandbox_id: id,
            cluster_epoch: 1,
            generation: 3,
            restore_point_id: saved_as,
        };
        let refusal_without_a_disk = evict_disk_locked(&st, 1, None, &named).await.unwrap_err();
        assert!(format!("{refusal_without_a_disk:#}").contains("no local disk"));
        let disk = test_disk(&st, id, "ubuntu-24.04-aaaaaaaaaaaa", Some(saved_as));
        let sidecar = |generation: i64, local_dirty: bool| DiskRecord { generation, saved_as: (!local_dirty).then_some(saved_as), ..disk.clone() };
        let refusal = || async {
            let refused = evict_disk_locked(&st, 1, None, &named).await;
            format!("{:#}", refused.expect_err("the eviction must be refused"))
        };

        // Started again since Control looked: another generation, written.
        st.records.write_disk(&sidecar(4, true)).unwrap();
        assert!(refusal().await.contains("not the requested"));
        st.records.write_disk(&sidecar(3, true)).unwrap();
        assert!(refusal().await.contains("not exactly restore point"));
        st.records.write_disk(&sidecar(3, false)).unwrap();
        {
            let _save = st.autosaves.begin(id, autosave::SaveKind::AtRest, (1, 3)).unwrap();
            assert!(refusal().await.contains("a save of the disk is in flight"));
        }
        let mut starting = SandboxJournal::idle_at(id, 1, 4);
        starting.active_phase = JournalPhase::Starting;
        st.write_journal(&starting).unwrap();
        assert!(refusal().await.contains("Starting"));
        st.persist_observed_cluster_state(2, None, false).unwrap();
        st.write_journal(&SandboxJournal::idle_at(id, 1, 3)).unwrap();
        assert!(refusal().await.contains("stale Evict cluster_epoch"));
        assert_eq!(st.records.disk(id).unwrap().map(|r| r.generation), Some(3), "every refusal keeps the record");

        // A doomed disk is not reported, and is removed as soon as nothing is in the way: here
        // its output goes, and its volumes would where there is LVM. A disk that is not
        // doomed keeps its output whatever happens.
        let has_output = |st: &NodeState| st.spools.usage().1 > 0;
        let give_output = async |st: &NodeState| drop(st.spools.begin_sent(Uuid::new_v4(), id, (1, 1)).await);
        give_output(&st).await;
        st.records.write_disk(&sidecar(3, true)).unwrap();
        remove_doomed_disks(&st).await;
        assert!(has_output(&st), "a written disk that is not doomed is left alone");
        st.records.write_disk(&DiskRecord { doomed: true, ..sidecar(3, true) }).unwrap();
        assert!(st.cached_disks().unwrap().is_empty(), "a doomed disk is not reported to Control");
        st.write_journal(&starting).unwrap();
        remove_doomed_disks(&st).await;
        assert!(has_output(&st), "not while its Sandbox is being started");
        st.write_journal(&SandboxJournal::idle_at(id, 1, 3)).unwrap();
        st.observed_cluster_epoch.store(2, Ordering::SeqCst);
        remove_doomed_disks(&st).await;
        assert!(has_output(&st), "not across a database restore");
        st.observed_cluster_epoch.store(1, Ordering::SeqCst);
        *st.observed_barrier_token.lock().unwrap() = Some(Uuid::new_v4());
        remove_doomed_disks(&st).await;
        assert!(has_output(&st), "not while the node still has a restore to act on");
        *st.observed_barrier_token.lock().unwrap() = None;
        // Nor is it saved: for a save it is no disk.
        let mut save = test_snapshot_req(id, 3, false);
        save.base_version = "ubuntu-24.04-aaaaaaaaaaaa".into();
        let refused = save_disk_at_rest(&st, save, Instant::now(), "SaveStopped", None).await;
        assert!(matches!(&refused, Err(OpErr::Conflict(why)) if why.contains("no local disk")), "a doomed disk was saved");
        remove_doomed_disks(&st).await;
        assert!(!has_output(&st), "at rest it goes");
        assert!(st.records.disk(id).unwrap().is_none() && st.volumes.find(&Kind::Disk(id)).unwrap().is_none());
        let disk = test_disk(&st, id, "ubuntu-24.04-aaaaaaaaaaaa", Some(saved_as));
        st.observed_cluster_epoch.store(2, Ordering::SeqCst);

        // The disk Control named, at rest: it is given up, and its record goes.
        evict_disk_locked(&st, 2, None, &named).await.unwrap();
        assert!(st.records.disk(id).unwrap().is_none());
        assert!(st.volumes.list().unwrap().iter().any(|v| v.lvm_uuid == disk.lvm_uuid && v.kind == Kind::Trash), "renamed, to be wiped");
    }

    #[tokio::test]
    async fn autosave_is_fenced_single_per_sandbox_and_cancelled_only_by_current_requests() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_node_state(dir.path());
        let sbx_id = Uuid::new_v4();
        st.write_journal(&SandboxJournal {
            sandbox_id: sbx_id,
            highest_epoch: 1,
            highest_generation: 5,
            ended_epoch: 1,
            ended_generation: 4,
            active_phase: JournalPhase::Running,
            active_epoch: Some(1),
            active_generation: Some(5),
            active_op_id: None,
            vsock_socket: None,
        })
        .unwrap();
        let autosave = |generation: i64| {
            let st = st.clone();
            async move {
                let err = api_snapshot_sandbox(
                    State(st),
                    Json(test_snapshot_req(sbx_id, generation, true)),
                )
                .await
                .unwrap_err();
                (err.0, err.1.0["error"].as_str().unwrap_or("").to_owned())
            }
        };

        // An autosave from an ended generation is refused, and a refused autosave does not keep
        // the Sandbox's slot.
        let (code, msg) = autosave(4).await;
        assert_eq!(code, StatusCode::CONFLICT);
        assert!(msg.contains("stale Snapshot"), "{msg}");

        // A current-generation autosave needs a running VM (a Snapshot does not).
        let (code, msg) = autosave(5).await;
        assert_eq!(code, StatusCode::CONFLICT);
        assert!(msg.contains("VM is not running"), "{msg}");

        // One autosave per Sandbox: a second one is refused while the first is in flight.
        let inflight = st.autosaves.begin(sbx_id, autosave::SaveKind::Autosave, (1, 3)).expect("no autosave is in flight");
        let (code, msg) = autosave(5).await;
        assert_eq!(code, StatusCode::CONFLICT);
        assert!(msg.contains("already in flight"), "{msg}");

        // A stale Snapshot, Stop or Delete (of the run that ended, under a running one) cancels
        // nothing; a current Delete does.
        let not_cancelled = |what: &'static str| {
            let inflight = &inflight;
            async move {
                assert!(tokio::time::timeout(Duration::from_millis(100), inflight.cancelled()).await.is_err(), "a stale {what} cancelled the autosave");
            }
        };
        let _ = api_snapshot_sandbox(State(st.clone()), Json(test_snapshot_req(sbx_id, 4, false))).await;
        not_cancelled("Snapshot").await;
        let stop_req = test_snapshot_req(sbx_id, 4, false);
        let _ = api_stop_sandbox(
            State(st.clone()),
            Json(NodeStopSandboxReq {
                sandbox_id: sbx_id,
                generation: 4,
                op_id: Uuid::new_v4(),
                cluster_epoch: 1,
                barrier_token: None,
                base_version: stop_req.base_version,
                base_sha256: stop_req.base_sha256,
                prev_manifest: None,
                prev_restore_point_id: None,
                target_restore_point_id: stop_req.target_restore_point_id,
                target_manifest_key_hex: stop_req.target_manifest_key_hex,
                target_pack_id: stop_req.target_pack_id,
                target_pack_key_hex: stop_req.target_pack_key_hex,
                target_pack_chunks_per_object: stop_req.target_pack_chunks_per_object,
                only_if_idle: None,
            }),
        )
        .await;
        not_cancelled("Stop").await;
        let delete = |max_generation: i64| NodeDeleteSandboxReq {
            sandbox_id: sbx_id,
            max_epoch: Some(1),
            max_generation: Some(max_generation),
            tombstone_epoch: None,
            tombstone_generation: None,
            purge_dirty: false,
            cluster_epoch: 1,
            barrier_token: None,
        };
        let _ = api_delete_sandbox(State(st.clone()), Json(delete(4))).await;
        not_cancelled("Delete").await;
        let _ = api_delete_sandbox(State(st.clone()), Json(delete(5))).await;
        tokio::time::timeout(Duration::from_secs(2), inflight.cancelled()).await.expect("a current Delete cancels the autosave");
        drop(inflight);

        // An autosave from an older cluster epoch is refused.
        st.persist_observed_cluster_state(2, None, false).unwrap();
        let (code, msg) = autosave(5).await;
        assert_eq!(code, StatusCode::CONFLICT);
        assert!(msg.contains("cluster_epoch"), "{msg}");
    }

    #[tokio::test]
    async fn node_enforces_generation_fencing_and_lossless_output_b64() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_node_state(dir.path());
        let sbx_id = Uuid::new_v4();

        st.write_journal(&SandboxJournal {
            sandbox_id: sbx_id,
            highest_epoch: 1,
            highest_generation: 5,
            ended_epoch: 1,
            ended_generation: 4,
            active_phase: JournalPhase::Running,
            active_epoch: Some(1),
            active_generation: Some(5),
            active_op_id: None,
            vsock_socket: Some("/tmp/vsock.g5.sock".into()),
        })
        .unwrap();

        st.running_vms.lock().unwrap().insert(
            sbx_id,
            PersistedVm {
                sandbox_id: sbx_id,
                cluster_epoch: 1,
                generation: 5,
                unit_name: "ortam-vm-t1-test.service".into(),
                api_socket: "/tmp/api.g5.sock".into(),
                vsock_socket: "/tmp/vsock.g5.sock".into(),
                tap_name: NO_INTERFACE.into(),
                isolated: false,
                tap_idx: 170,
                cid: 370,
                uid: test_uid(),
                vcpus: 2,
                ram_mib: 2048,
                disk_gib: 20,
                base_version: "base".into(),
            },
        );

        // 1. Stale generation Exec MUST be rejected with 409 Conflict!
        let err = api_run_exec(
            State(st.clone()),
            Json(NodeExecReq {
                exec_id: Uuid::new_v4(),
                sandbox_id: sbx_id,
                cluster_epoch: 1,
                barrier_token: None,
                generation: 4,
                argv: vec!["/bin/true".into()],
                cwd: "/tmp".into(),
                env: BTreeMap::new(),
                stdin_b64: None,
                timeout_secs: None,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);

        // 1b. R11 P0-1: After persisting observed `(epoch=1, token=Some(t))` (first heartbeat),
        //     Exec with missing/mismatched `barrier_token` MUST be rejected with 409, while Exec
        //     with the matching `barrier_token` passes the cluster fence check!
        let init_tok = Uuid::new_v4();
        st.persist_observed_cluster_state(1, Some(init_tok), true)
            .unwrap();
        let err_no_tok = api_run_exec(
            State(st.clone()),
            Json(NodeExecReq {
                exec_id: Uuid::new_v4(),
                sandbox_id: sbx_id,
                cluster_epoch: 1,
                barrier_token: None,
                generation: 5,
                argv: vec!["/bin/true".into()],
                cwd: "/tmp".into(),
                env: BTreeMap::new(),
                stdin_b64: None,
                timeout_secs: None,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err_no_tok.0, StatusCode::CONFLICT);
        assert!(
            err_no_tok.1.0["error"]
                .as_str()
                .unwrap_or("")
                .contains("barrier_token")
        );
        // Matching token passes `verify_rpc_cluster_fence` (reaches vsock dial error, NOT barrier_token error!)
        let err_ok_tok = api_run_exec(
            State(st.clone()),
            Json(NodeExecReq {
                exec_id: Uuid::new_v4(),
                sandbox_id: sbx_id,
                cluster_epoch: 1,
                barrier_token: Some(init_tok),
                generation: 5,
                argv: vec!["/bin/true".into()],
                cwd: "/tmp".into(),
                env: BTreeMap::new(),
                stdin_b64: None,
                timeout_secs: None,
            }),
        )
        .await
        .unwrap_err();
        assert!(
            !err_ok_tok.1.0["error"]
                .as_str()
                .unwrap_or("")
                .contains("barrier_token"),
            "matching barrier_token must pass cluster fence check, got {:?}",
            err_ok_tok.1.0
        );

        // 2. Stale max_generation Delete MUST NOT remove generation 5 VM!
        let del = delete_sandbox_inner(&st, sbx_id, Some((1, 4)), None, false, true)
            .await
            .unwrap();
        assert!(!del.vm_stopped && !del.lv_removed);
        assert!(st.running_vms.lock().unwrap().contains_key(&sbx_id));

        // 2b. Dead-VMM reap using stale observation gen 4 MUST NOT remove newer running gen 5 VM!
        let stale_obs = PersistedVm {
            sandbox_id: sbx_id,
            cluster_epoch: 1,
            generation: 4,
            unit_name: "ortam-vm-t1-test.service".into(),
            api_socket: "/tmp/api.g5.sock".into(),
            vsock_socket: "/tmp/vsock.g5.sock".into(),
            tap_name: NO_INTERFACE.into(),
            isolated: false,
            tap_idx: 170,
            cid: 370,
            uid: test_uid(),
            vcpus: 2,
            ram_mib: 2048,
            disk_gib: 20,
            base_version: "base".into(),
        };
        assert!(
            !reap_dead_vm_locked(&st, &stale_obs, |_| false).await,
            "stale dead observation must not reap newer generation 5!"
        );
        assert!(st.running_vms.lock().unwrap().contains_key(&sbx_id));

        // 2c. Matching dead observation gen 5 DOES reap when unit is confirmed inactive AND resets journal to Idle!
        let matching_obs = PersistedVm {
            generation: 5,
            ..stale_obs
        };
        assert!(!reap_dead_vm_locked(&st, &matching_obs, |_| true).await);
        assert!(reap_dead_vm_locked(&st, &matching_obs, |_| false).await);
        assert!(!st.running_vms.lock().unwrap().contains_key(&sbx_id));
        let j_after_reap = st.read_journal(sbx_id).unwrap().unwrap();
        assert_eq!(j_after_reap.active_phase, JournalPhase::Idle);
        assert_eq!(j_after_reap.highest_generation, 5);
        assert_eq!(j_after_reap.ended_generation, 5);

        // 3. Stale AND equal-to-ended generation Start MUST be rejected with 409 Conflict!
        for bad_gen in [4, 5] {
            let start_err = start_sandbox_inner(
                &st,
                NodeStartSandboxReq {
                    sandbox_id: sbx_id,
                    generation: bad_gen,
                    cluster_epoch: 1,
                    barrier_token: None,
                    expected_cache_generation: None,
                    must_use_local_cache: false,
                    vcpus: 2,
                    ram_mib: 2048,
                    disk_gib: 20,
                    base_version: "base".into(),
                    base_sha256: String::new(),
                    kernel_version: TEST_KERNEL.into(),
                    kernel_sha256: test_kernel_sha256(),
                    isolated: false,
                    restore_manifest: None,
                    pack_keys: vec![],
                    restore_point_id: None,
                    replaceable_saved_as: vec![],
                },
            )
            .await;
            assert!(matches!(start_err, Err(OpErr::Conflict(_))));
        }

        // 3a. Stale/zero/negative cluster_epoch AND mismatched barrier_token Start/Delete MUST be rejected (409)!
        // The fence of epoch 3 is acked: its quarantine is over.
        let cur_tok = Uuid::new_v4();
        st.persist_observed_cluster_state(3, Some(cur_tok), true).unwrap();
        for bad_ep in [-1, 0, 2] {
            let ep_err = start_sandbox_inner(
                &st,
                NodeStartSandboxReq {
                    sandbox_id: Uuid::new_v4(),
                    generation: 1,
                    cluster_epoch: bad_ep,
                    barrier_token: Some(cur_tok),
                    expected_cache_generation: None,
                    must_use_local_cache: false,
                    vcpus: 2,
                    ram_mib: 2048,
                    disk_gib: 20,
                    base_version: "base".into(),
                    base_sha256: String::new(),
                    kernel_version: TEST_KERNEL.into(),
                    kernel_sha256: test_kernel_sha256(),
                    isolated: false,
                    restore_manifest: None,
                    pack_keys: vec![],
                    restore_point_id: None,
                    replaceable_saved_as: vec![],
                },
            )
            .await;
            assert!(matches!(ep_err, Err(OpErr::Conflict(_))));
        }
        // Same epoch=3 but WRONG barrier_token (repeated restore of same backup!) MUST be rejected!
        let bad_tok_err = start_sandbox_inner(
            &st,
            NodeStartSandboxReq {
                sandbox_id: Uuid::new_v4(),
                generation: 1,
                cluster_epoch: 3,
                barrier_token: Some(Uuid::new_v4()),
                expected_cache_generation: None,
                must_use_local_cache: false,
                vcpus: 2,
                ram_mib: 2048,
                disk_gib: 20,
                base_version: "base".into(),
                base_sha256: String::new(),
                    kernel_version: TEST_KERNEL.into(),
                    kernel_sha256: test_kernel_sha256(),
                isolated: false,
                restore_manifest: None,
                pack_keys: vec![],
                restore_point_id: None,
                replaceable_saved_as: vec![],
            },
        )
        .await;
        assert!(matches!(bad_tok_err, Err(OpErr::Conflict(_))));
        // Delayed Delete from old epoch/token MUST ALSO be rejected with 409!
        assert!(matches!(
            st.verify_rpc_cluster_fence("Delete", sbx_id, 2, Some(cur_tok)),
            Err(OpErr::Conflict(_))
        ));
        assert!(matches!(
            st.verify_rpc_cluster_fence("Delete", sbx_id, 3, Some(Uuid::new_v4())),
            Err(OpErr::Conflict(_))
        ));

        // 3b. A Start on a base image this node neither holds nor can get from Control is refused.
        let bv_err = start_sandbox_inner(
            &st,
            NodeStartSandboxReq {
                sandbox_id: sbx_id,
                generation: 6,
                cluster_epoch: 3,
                barrier_token: Some(cur_tok),
                expected_cache_generation: None,
                must_use_local_cache: false,
                vcpus: 2,
                ram_mib: 2048,
                disk_gib: 20,
                base_version: "ubuntu-24.04-000000000000".into(),
                base_sha256: String::new(),
                    kernel_version: TEST_KERNEL.into(),
                    kernel_sha256: test_kernel_sha256(),
                isolated: false,
                restore_manifest: None,
                pack_keys: vec![],
                restore_point_id: None,
                replaceable_saved_as: vec![],
            },
        )
        .await;
        assert!(matches!(bv_err, Err(OpErr::StartRejected(_))));
        assert!(st.bases.held().await.unwrap().is_empty());

        // 3a2. P0-1 defense in depth: delete with purge_dirty=false MUST NOT remove a dirty disk!
        let dirty_sbx = Uuid::new_v4();
        let dirty = test_disk(&st, dirty_sbx, "base", None);
        let del_dirty = delete_sandbox_inner(&st, dirty_sbx, Some((1, 3)), None, false, false)
            .await
            .unwrap();
        assert!(!del_dirty.lv_removed);
        assert_eq!(st.records.disk(dirty_sbx).unwrap(), Some(dirty));

        // 3b. Unified activations heartbeat reports journal phases accurately!
        let sbx_stopping = Uuid::new_v4();
        st.write_journal(&SandboxJournal {
            sandbox_id: sbx_stopping,
            highest_epoch: 1,
            highest_generation: 2,
            ended_epoch: 1,
            ended_generation: 1,
            active_phase: JournalPhase::Stopping,
            active_epoch: Some(1),
            active_generation: Some(2),
            active_op_id: Some(Uuid::new_v4()),
            vsock_socket: None,
        })
        .unwrap();
        let reps = build_activation_reports(&st);
        assert_eq!(reps.len(), 1);
        assert_eq!(reps[0].sandbox_id, sbx_stopping);
        assert_eq!(reps[0].generation, 2);
        assert_eq!(reps[0].phase, "Stopping");

        // 4. api_read_exec_output returns the raw bytes losslessly across arbitrary binary/UTF-8 boundaries.
        let exec_id = Uuid::new_v4();
        let out_dir = st.output_dir().join(exec_id.to_string());
        std::fs::create_dir_all(&out_dir).unwrap();
        let raw = vec![0xF0u8, 0x9F, 0x9A, 0x80, 0xFF, 0x00];
        std::fs::write(out_dir.join("stdout"), &raw).unwrap();
        std::fs::write(out_dir.join("stderr"), b"err").unwrap();

        let r1 = read_output(&st, exec_id, 0, 0, 2, 0).await;
        let r2 = read_output(&st, exec_id, 2, 2, 10, 0).await;
        assert_eq!((r1["stdout_next_offset"].as_u64(), r1["stdout_total_bytes"].as_u64()), (Some(2), Some(6)));
        assert_eq!([decoded(&r1, "stdout"), decoded(&r2, "stdout")].concat(), raw);
        assert_eq!([decoded(&r1, "stderr"), decoded(&r2, "stderr")].concat(), b"err");
        // The bytes are in the answer once.
        let fields: Vec<&String> = r1.as_object().unwrap().keys().collect();
        assert_eq!(
            fields,
            [
                "finished",
                "stderr_b64",
                "stderr_next_offset",
                "stderr_total_bytes",
                "stdout_b64",
                "stdout_next_offset",
                "stdout_total_bytes"
            ]
        );
    }

    /// Output this node does not have is answered as gone (`410`), not as empty: neither a
    /// record of the Execution nor a spool. A spool alone (after a node restart) is still read.
    /// A spool that is being removed is gone too, also while the record of its end is still
    /// there: never an end with no output.
    #[tokio::test]
    async fn output_of_an_execution_the_node_has_nothing_of_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_node_state(dir.path());
        let exec_id = Uuid::new_v4();
        let query = || Query(OutputQuery { stdout_offset: 0, stderr_offset: 0, limit: 1024, wait_ms: 0 });
        let gone = || async {
            let (status, body) = api_read_exec_output(State(st.clone()), AxumPath(exec_id), query()).await.unwrap_err();
            assert_eq!(status, StatusCode::GONE, "{}", body.0);
        };
        gone().await;

        let spool = st.output_dir().join(exec_id.to_string());
        std::fs::create_dir_all(&spool).unwrap();
        std::fs::write(spool.join("stdout"), b"kept").unwrap();
        std::fs::write(spool.join("stderr"), b"").unwrap();
        std::fs::write(spool.join("finished"), b"").unwrap();
        let answer = api_read_exec_output(State(st.clone()), AxumPath(exec_id), query()).await.unwrap().0;
        assert_eq!((decoded(&answer, "stdout"), answer["finished"].as_bool()), (b"kept".to_vec(), Some(true)));

        // An end that cannot be looked at: that read failed.
        std::fs::remove_file(spool.join("finished")).unwrap();
        std::os::unix::fs::symlink("finished", spool.join("finished")).unwrap();
        let (status, body) = api_read_exec_output(State(st.clone()), AxumPath(exec_id), query()).await.unwrap_err();
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{}", body.0);
        std::fs::remove_file(spool.join("finished")).unwrap();
        std::fs::write(spool.join("finished"), b"").unwrap();

        // Halfway through its removal: a stream is gone, the end marker is still there.
        std::fs::rename(spool.join("stdout"), dir.path().join("stdout")).unwrap();
        gone().await;
        // A stream it cannot open is a failed read, also while the other one is missing.
        std::fs::remove_file(spool.join("stderr")).unwrap();
        std::os::unix::fs::symlink("stderr", spool.join("stderr")).unwrap();
        let (status, body) = api_read_exec_output(State(st.clone()), AxumPath(exec_id), query()).await.unwrap_err();
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{}", body.0);
        std::fs::remove_file(spool.join("stderr")).unwrap();
        std::fs::rename(dir.path().join("stdout"), spool.join("stdout")).unwrap();
        gone().await;
        // The same with the record of its end still held.
        let ended = exec::ExecRecord {
            sandbox_id: Uuid::new_v4(),
            cancel_requested: false,
            finished: true,
            outcome: Some("exited".into()),
            exit_code: Some(0),
            stdout_bytes: 4,
            stderr_bytes: 0,
            stdout_truncated: false,
            stderr_truncated: false,
            changed: Arc::default(),
        };
        st.executions.lock().unwrap().insert(exec_id, ended);
        gone().await;
        st.executions.lock().unwrap().remove(&exec_id);

        // A spool that cannot be looked at may still be there: that read failed.
        std::fs::remove_dir_all(st.output_dir()).unwrap();
        std::fs::write(st.output_dir(), b"").unwrap();
        let (status, body) = api_read_exec_output(State(st.clone()), AxumPath(exec_id), query()).await.unwrap_err();
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{}", body.0);
    }

    async fn read_output(
        st: &NodeState,
        exec_id: Uuid,
        stdout_offset: u64,
        stderr_offset: u64,
        limit: usize,
        wait_ms: u64,
    ) -> serde_json::Value {
        let query = OutputQuery { stdout_offset, stderr_offset, limit, wait_ms };
        api_read_exec_output(State(st.clone()), AxumPath(exec_id), Query(query)).await.unwrap().0
    }

    fn decoded(answer: &serde_json::Value, stream: &str) -> Vec<u8> {
        base64::engine::general_purpose::STANDARD
            .decode(answer[format!("{stream}_b64")].as_str().unwrap())
            .unwrap()
    }

    /// A waiting output read answers as soon as there is output or the Execution has ended,
    /// and with nothing once its time is over.
    #[tokio::test]
    async fn an_output_read_waits_for_output_the_end_or_its_bound() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_node_state(dir.path());
        let exec_id = Uuid::new_v4();
        let out_dir = st.output_dir().join(exec_id.to_string());
        std::fs::create_dir_all(&out_dir).unwrap();
        std::fs::write(out_dir.join("stdout"), b"").unwrap();
        std::fs::write(out_dir.join("stderr"), b"").unwrap();
        let record = exec::ExecRecord {
            sandbox_id: Uuid::new_v4(),
            cancel_requested: false,
            finished: false,
            outcome: None,
            exit_code: None,
            stdout_bytes: 0,
            stderr_bytes: 0,
            stdout_truncated: false,
            stderr_truncated: false,
            changed: Arc::default(),
        };
        let changed = record.changed.clone();
        st.executions.lock().unwrap().insert(exec_id, record);
        let waiting = |stdout_offset, wait_ms| {
            let st = st.clone();
            tokio::spawn(async move {
                let started = Instant::now();
                let answer = read_output(&st, exec_id, stdout_offset, 0, 1024, wait_ms).await;
                (answer, started.elapsed())
            })
        };

        // Nothing new within the time asked for: an empty answer, after that time.
        let (answer, took) = waiting(0, 300).await.unwrap();
        assert_eq!((decoded(&answer, "stdout"), &answer["finished"]), (vec![], &serde_json::json!(false)));
        assert!(took >= Duration::from_millis(300) && took < Duration::from_secs(5), "{took:?}");
        // Without a wait the answer comes at once.
        let (_, took) = waiting(0, 0).await.unwrap();
        assert!(took < Duration::from_secs(2), "{took:?}");

        // Output ends the wait.
        let read = waiting(0, 30_000);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!read.is_finished(), "the read answered before there was anything");
        std::fs::write(out_dir.join("stdout"), b"hello").unwrap();
        changed.notify_waiters();
        let (answer, took) = read.await.unwrap();
        assert_eq!(decoded(&answer, "stdout"), b"hello");
        assert_eq!(answer["stdout_next_offset"], 5);
        assert!(took < Duration::from_secs(5), "{took:?}");
        // Output that is there already is not waited for.
        let (answer, took) = waiting(2, 30_000).await.unwrap();
        assert_eq!(decoded(&answer, "stdout"), b"llo");
        assert!(took < Duration::from_secs(2), "{took:?}");

        // The end of the Execution ends the wait, and is not waited for again.
        let read = waiting(5, 30_000);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!read.is_finished());
        st.executions.lock().unwrap().get_mut(&exec_id).unwrap().finished = true;
        changed.notify_waiters();
        let (answer, took) = read.await.unwrap();
        assert_eq!((decoded(&answer, "stdout"), &answer["finished"]), (vec![], &serde_json::json!(true)));
        assert!(took < Duration::from_secs(5), "{took:?}");
        let (answer, took) = waiting(5, 30_000).await.unwrap();
        assert_eq!(answer["finished"], true);
        assert!(took < Duration::from_secs(2), "{took:?}");

        // A wait is never longer than the node's own bound, whatever is asked for.
        assert_eq!(MAX_OUTPUT_WAIT, Duration::from_secs(30));
        // An Execution the node has no record of is not waited for: it ended if its spool says so.
        st.executions.lock().unwrap().remove(&exec_id);
        let (answer, took) = waiting(5, 30_000).await.unwrap();
        assert_eq!(answer["finished"], false);
        assert!(took < Duration::from_secs(2), "{took:?}");
        std::fs::write(out_dir.join("finished"), b"1").unwrap();
        assert_eq!(read_output(&st, exec_id, 5, 0, 1024, 30_000).await["finished"], true);
    }

    /// An idle Stop is checked against Control's clock, which the node only knows from its
    /// heartbeat answers: it takes the latest time that clock can show, and refuses a Stop that
    /// comes too long after its report or its decision, or before any answer.
    #[test]
    fn an_idle_stop_that_comes_too_late_or_before_any_heartbeat_answer_is_refused() {
        let sent = Instant::now();
        let answered_at = chrono::DateTime::parse_from_rfc3339("2026-12-03T10:00:00Z").unwrap().with_timezone(&Utc);
        let secs = |s: i64| chrono::Duration::seconds(s);
        // Control's clock read when the heartbeat sent 4 s ago got there: at most 4 s later now.
        let now = control_now_at_most(Some((answered_at, sent)), sent + Duration::from_secs(4)).unwrap();
        assert_eq!(now, answered_at + secs(4));
        let busy_above = ortam_proto::BusyAbove { cpu_ms_per_min: 3000, net_bytes_per_min: 256, disk_read_bytes_per_min: 4 << 20, disk_written_bytes_per_min: 1 << 20 };
        let stop = |report_ago: i64, decided_ago: i64| ortam_proto::IdleStop {
            busy_above,
            report_at: now - secs(report_ago),
            decided_at: now - secs(decided_ago),
        };
        assert!(!idle_stop_too_late(&stop(15, 0), Some(now)));
        assert!(!idle_stop_too_late(&stop(45, 10), Some(now)));
        assert!(idle_stop_too_late(&stop(46, 1), Some(now)), "the minute read now may miss what followed the report");
        assert!(idle_stop_too_late(&stop(20, 11), Some(now)), "a heartbeat may have put it back to Running");
        assert!(idle_stop_too_late(&stop(0, 0), None), "no heartbeat answer yet");
        assert!(!idle_stop_too_late(&stop(0, -1), Some(now)), "a little drift");
        assert!(idle_stop_too_late(&stop(-4, -5), Some(now)), "Control's clock stepped forward: the bound says nothing");
        assert_eq!(control_now_at_most(None, sent), None);
    }

    /// A VM of the Sandbox at `(1, 3)`.
    fn vm_of(st: &NodeState, sandbox_id: Uuid) -> PersistedVm {
        PersistedVm {
            sandbox_id,
            cluster_epoch: 1,
            generation: 3,
            unit_name: st.unit_name(sandbox_id),
            api_socket: "/tmp/none.sock".into(),
            vsock_socket: "/tmp/none.sock".into(),
            tap_name: NO_INTERFACE.into(),
            isolated: false,
            tap_idx: 170,
            cid: 370,
            uid: test_uid(),
            vcpus: 2,
            ram_mib: 2048,
            disk_gib: 20,
            base_version: "base".into(),
        }
    }

    /// What a VM did is read per VM, at the end of the heartbeat. A reading taken too long
    /// before the report goes out is dropped for that VM alone; a VM that no longer runs as its
    /// report says is not read.
    #[tokio::test]
    async fn a_stale_or_missing_reading_is_unknown_for_that_vm_alone() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_node_state(dir.path());
        let (slow, fresh, gone, restarted) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        for id in [slow, fresh, restarted] {
            st.running_vms.lock().unwrap().insert(id, vm_of(&st, id));
        }
        let read = read_last_minutes(&st, &[(slow, 1, 3), (fresh, 1, 3), (gone, 1, 3), (restarted, 1, 2)]);
        assert_eq!(read.keys().copied().collect::<std::collections::BTreeSet<_>>(), [slow, fresh].into());

        let report = |sandbox_id| NodeActivationReport {
            sandbox_id,
            cluster_epoch: 1,
            generation: 3,
            phase: "Running".into(),
            vsock_socket: None,
            active_executions: 0,
            ssh_connected: false,
            unwritten_since: None,
            unwritten_at: None,
            last_minute: None,
            start_idle_ms: None,
        };
        let mut reports = vec![report(slow), report(fresh), report(gone), report(restarted)];
        let quiet = Some(ortam_proto::VmUsage { cpu_ms: 300, net_bytes: 0, disk_read_bytes: 0, disk_written_bytes: 0 });
        let at = read[&fresh].0;
        // Put in at the age limit of `fresh`: `slow` was read a moment before it, `gone` not at all.
        let read = BTreeMap::from([(slow, (at - Duration::from_millis(1), quiet)), (fresh, (at, quiet))]);
        put_last_minutes(&mut reports, &read, at + SSH_SESSIONS_MAX_AGE, SSH_SESSIONS_MAX_AGE);
        let known: Vec<_> = reports.iter().map(|r| (r.sandbox_id, r.last_minute.is_some())).collect();
        assert_eq!(known, [(slow, false), (fresh, true), (gone, false), (restarted, false)]);
    }

    fn addrs(pairs: &[&str]) -> BTreeSet<SocketAddrV4> {
        pairs.iter().map(|pair| pair.parse().unwrap()).collect()
    }

    /// Each endpoint keeps every address it had while Control names it; one it no longer names
    /// is gone.
    #[test]
    fn an_endpoint_keeps_every_address_it_had_while_it_is_named() {
        let named = |names: &[&str]| names.iter().map(|name| name.to_string()).collect::<BTreeSet<String>>();
        let seen = BTreeMap::from([
            ("control.example.com:9443".to_string(), addrs(&["203.0.113.10:9443"])),
            ("node-1.example.com:9101".to_string(), addrs(&["203.0.113.21:9101"])),
            ("node-2.example.com:9101".to_string(), addrs(&["203.0.113.22:9101"])),
            ("node-4.example.com:9101".to_string(), addrs(&["203.0.113.24:9101"])),
        ]);
        let resolved = BTreeMap::from([
            ("control.example.com:9443".to_string(), Err(anyhow::anyhow!("no answer from the resolver"))),
            // Round-robin: another address of the same name.
            ("node-1.example.com:9101".to_string(), Ok(addrs(&["203.0.113.31:9101"]))),
            ("node-3.example.com:9101".to_string(), Err(anyhow::anyhow!("no such name"))),
            ("node-4.example.com:9101".to_string(), Ok(BTreeSet::new())),
        ]);
        let now = named(&["control.example.com:9443", "node-1.example.com:9101", "node-3.example.com:9101", "node-4.example.com:9101"]);
        assert_eq!(
            merge_seen(&seen, &now, resolved),
            BTreeMap::from([
                ("control.example.com:9443".to_string(), addrs(&["203.0.113.10:9443"])),
                ("node-1.example.com:9101".to_string(), addrs(&["203.0.113.21:9101", "203.0.113.31:9101"])),
                ("node-3.example.com:9101".to_string(), BTreeSet::new()),
                ("node-4.example.com:9101".to_string(), addrs(&["203.0.113.24:9101"])),
            ])
        );
    }

    /// A lookup that missed its round still counts: what it found is added, and a failed one
    /// takes nothing away.
    #[test]
    fn the_lookups_of_one_endpoint_add_up() {
        let found = |pairs: &[&str]| Ok(pairs.iter().map(|pair| pair.parse().unwrap()).collect::<Vec<std::net::SocketAddr>>());
        let (one, two) = ("node-1.example.com:9101", "node-2.example.com:9101");
        let mut resolved = BTreeMap::new();
        record(&mut resolved, one.into(), found(&["203.0.113.21:9101"]));
        record(&mut resolved, one.into(), Err(std::io::Error::other("timed out")));
        record(&mut resolved, one.into(), found(&["203.0.113.31:9101", "[::ffff:203.0.113.41]:9101"]));
        record(&mut resolved, two.into(), Err(std::io::Error::other("no such name")));
        record(&mut resolved, two.into(), found(&["203.0.113.22:9101"]));
        assert_eq!(resolved.remove(one).unwrap().unwrap(), addrs(&["203.0.113.21:9101", "203.0.113.31:9101", "203.0.113.41:9101"]));
        assert_eq!(resolved.remove(two).unwrap().unwrap(), addrs(&["203.0.113.22:9101"]));
    }

    /// Nothing is told until the round for Control's first answer has run, also when a lookup
    /// from the start ends as that answer comes; then Control's address and those Control names.
    /// The resolver wakes to both at once and takes either first, so the test runs eight times.
    #[tokio::test]
    async fn the_cluster_is_told_after_a_round_for_controls_answer() {
        // The node is a name, so the answer's round waits for its lookup (an address would
        // need none). Every lookup of the test is one of these, none a real one.
        let (control, node) = ("203.0.113.10:9443", "node.invalid:9101");
        let (control_at, node_at) = (control, "198.51.100.7:9101");
        let slow = |lookups: &mut Lookups, endpoint: &'static str, ms: u64| {
            let at = if endpoint == control { control_at } else { node_at };
            let task = lookups.running.spawn_blocking(move || {
                std::thread::sleep(Duration::from_millis(ms));
                Ok(vec![at.parse().unwrap()])
            });
            lookups.of.insert(task.id(), endpoint.to_string());
        };
        // The node's lookup, which ends only when the test lets it.
        let held = |lookups: &mut Lookups| {
            let (release, wait) = std::sync::mpsc::channel::<()>();
            let task = lookups.running.spawn_blocking(move || {
                let _ = wait.recv();
                Ok(vec![node_at.parse().unwrap()])
            });
            lookups.of.insert(task.id(), node.to_string());
            release
        };
        for _ in 0..8 {
            let cluster = net::Cluster::default();
            let (answer, named) = tokio::sync::watch::channel(None);
            let mut lookups = Lookups::default();
            slow(&mut lookups, control, 20);
            // Holds up the round for the answer: one lookup per endpoint at a time.
            let release = held(&mut lookups);
            lookups.start(node);
            assert_eq!(lookups.running.len(), 2);
            let resolving = tokio::spawn(resolve_cluster(named, control.into(), BTreeMap::new(), BTreeSet::new(), lookups, cluster.clone()));
            tokio::time::sleep(Duration::from_millis(10)).await;
            answer.send(Some(BTreeSet::from([node.to_string()]))).unwrap();
            // The runtime's one thread is held while Control's lookup ends.
            std::thread::sleep(Duration::from_millis(60));
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(!cluster.ready() && cluster.endpoints().is_none(), "told before the answer's round: {:?}", cluster.endpoints());
            release.send(()).unwrap();
            let told = async {
                while !cluster.ready() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(5), told).await.unwrap();
            assert_eq!(cluster.endpoints(), Some(addrs(&[control_at, node_at])));
            drop(answer);
            resolving.await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_lookup_that_does_not_end_holds_up_no_other_endpoint() {
        let mut lookups = Lookups::default();
        let stuck = lookups.running.spawn_blocking(|| {
            std::thread::sleep(Duration::from_millis(1500));
            Ok(Vec::new())
        });
        lookups.of.insert(stuck.id(), "gone.example.com:9101".into());
        let began = Instant::now();
        // A name (`localhost` comes from the hosts file), looked up beside the one that hangs.
        let mut resolved = resolve_round(&BTreeSet::from(["localhost:9443".to_string()]), &mut lookups).await;
        assert!(began.elapsed() < Duration::from_secs(1), "{:?}", began.elapsed());
        assert!(resolved.remove("localhost:9443").unwrap().unwrap().contains(&"127.0.0.1:9443".parse().unwrap()));
    }

    /// What a node carried over stays told until a lookup has answered every endpoint of
    /// Control's current list, and is gone from then on. An answer without an IPv4 address (an
    /// IPv6 endpoint) counts as one.
    #[test]
    fn the_carried_endpoints_stay_until_each_named_endpoint_resolved() {
        let named: BTreeSet<String> = ["control.example.com:9443", "node-1.example.com:9101"].map(String::from).into();
        let mut carried = addrs(&["203.0.113.21:9101", "203.0.113.99:9101"]);
        let mut seen = BTreeMap::from([
            ("control.example.com:9443".to_string(), addrs(&["203.0.113.10:9443"])),
            ("node-1.example.com:9101".to_string(), BTreeSet::new()),
        ]);
        let mut answered: BTreeSet<String> = ["control.example.com:9443".to_string()].into();
        let all = addrs(&["203.0.113.10:9443", "203.0.113.21:9101", "203.0.113.99:9101"]);
        assert_eq!(to_tell(&seen, &named, &answered, true, &mut carried), all);
        seen.insert("node-1.example.com:9101".into(), addrs(&["203.0.113.21:9101"]));
        answered.insert("node-1.example.com:9101".into());
        assert_eq!(to_tell(&seen, &named, &answered, false, &mut carried), all, "Control changed its list meanwhile");
        assert_eq!(to_tell(&seen, &named, &answered, true, &mut carried), addrs(&["203.0.113.10:9443", "203.0.113.21:9101"]));
        seen.insert("node-1.example.com:9101".into(), BTreeSet::new());
        assert_eq!(to_tell(&seen, &named, &answered, true, &mut carried), addrs(&["203.0.113.10:9443"]), "dropped for good");
        let more: BTreeSet<String> = named.iter().cloned().chain(["node-2.example.com:9101".to_string()]).collect();
        assert_eq!(to_tell(&seen, &more, &answered, false, &mut carried), addrs(&["203.0.113.10:9443"]), "not back on a new list");

        let mut carried = addrs(&["203.0.113.99:9101"]);
        let seen = BTreeMap::from([
            ("control.example.com:9443".to_string(), addrs(&["203.0.113.10:9443"])),
            ("[2001:db8::1]:9101".to_string(), BTreeSet::new()),
        ]);
        let named: BTreeSet<String> = seen.keys().cloned().collect();
        assert_eq!(to_tell(&seen, &named, &named, true, &mut carried), addrs(&["203.0.113.10:9443"]), "an IPv6 endpoint was answered");
    }

    /// Control's lookup failed at the start and fails again in the first round: the carried
    /// set stays, though every endpoint Control names was answered.
    #[tokio::test]
    async fn a_lookup_that_failed_at_the_start_is_no_answer() {
        let control = "control.invalid:9443";
        let mut lookups = Lookups::default();
        // Control's lookup does not end within the round, and fails when the test lets it.
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let stuck = lookups.running.spawn_blocking(move || {
            let _ = wait.recv();
            Err(std::io::Error::other("no such name"))
        });
        lookups.of.insert(stuck.id(), control.to_string());
        let cluster = net::Cluster::default();
        let (answer, named) = tokio::sync::watch::channel(Some(BTreeSet::from(["203.0.113.21:9101".to_string()])));
        let seen = BTreeMap::from([(control.to_string(), BTreeSet::new())]);
        let carried = addrs(&["203.0.113.10:9443"]);
        let resolving = tokio::spawn(resolve_cluster(named, control.into(), seen, carried, lookups, cluster.clone()));
        let told = async {
            while !cluster.ready() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), told).await.unwrap();
        assert_eq!(cluster.endpoints(), Some(addrs(&["203.0.113.10:9443", "203.0.113.21:9101"])), "Control's carried address stays");
        release.send(()).unwrap();
        drop(answer);
        resolving.await.unwrap();
    }

    #[test]
    fn an_endpoint_without_an_address_is_looked_up_again_soon() {
        let named: BTreeSet<String> = ["control.example.com:9443", "node-1.example.com:9101"].map(String::from).into();
        let mut answered: BTreeSet<String> = ["control.example.com:9443".to_string()].into();
        assert_eq!(next_round_in(&answered, &named, false), RESOLVE_RETRY_AFTER);
        answered.insert("node-1.example.com:9101".into());
        assert_eq!(next_round_in(&answered, &named, true), RESOLVE_RETRY_AFTER, "a lookup failed");
        assert_eq!(next_round_in(&answered, &named, false), RESOLVE_AGAIN_EVERY);
    }

    /// An endpoint given as an address is answered at once, also while every lookup is taken by
    /// one that does not end.
    #[tokio::test]
    async fn an_address_needs_no_lookup() {
        let mut lookups = Lookups::default();
        for n in 0..LOOKUPS_AT_ONCE {
            let stuck = lookups.running.spawn_blocking(|| {
                std::thread::sleep(Duration::from_millis(1500));
                Ok(Vec::new())
            });
            lookups.of.insert(stuck.id(), format!("stuck-{n}.example.com:9101"));
        }
        let endpoints: BTreeSet<String> = ["203.0.113.10:9443", "[::ffff:203.0.113.11]:9101"].map(String::from).into();
        let began = Instant::now();
        let mut resolved = resolve_round(&endpoints, &mut lookups).await;
        assert!(began.elapsed() < Duration::from_secs(1), "{:?}", began.elapsed());
        assert_eq!(resolved.remove("203.0.113.10:9443").unwrap().unwrap(), addrs(&["203.0.113.10:9443"]));
        assert_eq!(resolved.remove("[::ffff:203.0.113.11]:9101").unwrap().unwrap(), addrs(&["203.0.113.11:9101"]));
    }

    /// Lookups that always outlast their round never let the same endpoints go first again.
    #[tokio::test]
    async fn each_endpoint_gets_its_turn_past_the_bound() {
        let many: BTreeSet<String> = (10..10 + LOOKUPS_AT_ONCE + 8).map(|host| format!("203.0.113.{host}:9101")).collect();
        let mut lookups = Lookups::default();
        let first: Vec<String> = lookups.in_turn(&many).into_iter().take(LOOKUPS_AT_ONCE).cloned().collect();
        for endpoint in &first {
            assert!(lookups.start(endpoint));
        }
        let next: BTreeSet<&String> = lookups.in_turn(&many).into_iter().take(8).collect();
        assert_eq!(next, many.iter().filter(|endpoint| !first.contains(endpoint)).collect());
    }

    #[tokio::test]
    async fn no_more_lookups_run_than_the_bound() {
        let mut lookups = Lookups::default();
        for stuck in 0..LOOKUPS_AT_ONCE {
            let task = lookups.running.spawn_blocking(|| {
                std::thread::sleep(Duration::from_millis(300));
                Ok(Vec::new())
            });
            lookups.of.insert(task.id(), format!("gone-{stuck}.example.com:9101"));
        }
        // Names (`localhost` comes from the hosts file): an address takes no lookup.
        assert!(!lookups.start("localhost:9443"));
        assert_eq!(lookups.running.len(), LOOKUPS_AT_ONCE);
        // A round looks an endpoint up as soon as another lookup ends.
        let mut resolved = resolve_round(&BTreeSet::from(["localhost:9443".to_string()]), &mut lookups).await;
        assert!(resolved.remove("localhost:9443").unwrap().unwrap().contains(&"127.0.0.1:9443".parse().unwrap()));
        // More endpoints than the bound are all looked up, every round.
        let many: BTreeSet<String> = (1..=LOOKUPS_AT_ONCE as u16 + 8).map(|n| format!("localhost:{}", 9100 + n)).collect();
        let resolved = resolve_round(&many, &mut lookups).await;
        assert!(resolved.len() == many.len() && resolved.values().all(Result::is_ok), "{resolved:?}");
    }

    #[tokio::test]
    async fn the_cluster_endpoints_are_looked_up_as_ipv4_addresses() {
        assert_eq!(ipv4_of("[::ffff:203.0.113.11]:9101".parse().unwrap()), Some("203.0.113.11:9101".parse().unwrap()));
        assert_eq!(ipv4_of("[2001:db8::1]:9101".parse().unwrap()), None);
        let endpoints = ["203.0.113.10:9443", "[::ffff:203.0.113.11]:9101", "[2001:db8::1]:9101", "no port"].map(String::from);
        let mut resolved = resolve_round(&endpoints.iter().cloned().collect(), &mut Lookups::default()).await;
        assert_eq!(resolved.remove("203.0.113.10:9443").unwrap().unwrap(), addrs(&["203.0.113.10:9443"]));
        assert_eq!(resolved.remove("[::ffff:203.0.113.11]:9101").unwrap().unwrap(), addrs(&["203.0.113.11:9101"]));
        assert!(resolved.remove("[2001:db8::1]:9101").unwrap().unwrap().is_empty());
        assert!(resolved.remove("no port").unwrap().is_err());
    }

    /// Until the node knows the cluster's endpoints, a Start of a Sandbox with a network is
    /// refused before any work, to be asked for again.
    #[tokio::test]
    async fn a_start_with_a_network_waits_until_the_cluster_is_known() {
        let dir = tempfile::tempdir().unwrap();
        let st = NodeState { cluster: net::Cluster::default(), ..test_node_state(dir.path()) };
        // Every slot taken: a Start that goes on is refused for that.
        let count = st.slots.lock().unwrap().range().count;
        let _held: Vec<net::HeldSlot> = (0..count).map(|_| SlotAllocator::hold(&st.slots).unwrap()).collect();
        let req = NodeStartSandboxReq {
            sandbox_id: Uuid::new_v4(),
            generation: 3,
            cluster_epoch: 1,
            barrier_token: None,
            expected_cache_generation: None,
            must_use_local_cache: false,
            vcpus: 2,
            ram_mib: 2048,
            disk_gib: 20,
            base_version: "base".into(),
            base_sha256: String::new(),
            kernel_version: TEST_KERNEL.into(),
            kernel_sha256: test_kernel_sha256(),
            isolated: false,
            restore_manifest: None,
            pack_keys: vec![],
            restore_point_id: None,
            replaceable_saved_as: vec![],
        };
        let began = Instant::now();
        let refused = start_sandbox_inner(&st, req.clone()).await;
        assert!(began.elapsed() >= CLUSTER_KNOWN_WAIT, "refused after the wait, not at once");
        assert!(matches!(refused, Err(OpErr::Later(ortam_proto::CLUSTER_ENDPOINTS_NOT_KNOWN, _))));
        assert_eq!(refused.err().unwrap().into_http().0, StatusCode::SERVICE_UNAVAILABLE);
        assert!(st.read_journal(req.sandbox_id).unwrap().is_none(), "nothing was done for it");
        let isolated = NodeStartSandboxReq { isolated: true, ..req.clone() };
        assert!(matches!(start_sandbox_inner(&st, isolated).await, Err(OpErr::NoVmSlot(_))));
        // Told while it waits, as a node that just started is by its first heartbeat: it goes on.
        let cluster = st.cluster.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            cluster.tell(BTreeSet::new());
        });
        let other = NodeStartSandboxReq { sandbox_id: Uuid::new_v4(), ..req };
        assert!(matches!(start_sandbox_inner(&st, other).await, Err(OpErr::NoVmSlot(_))));
    }

    /// A VM ended and its journal could not be written: it still says `Running`. Once it can,
    /// the heartbeat's next look settles it: the VM is not reported any more and its disk can be
    /// saved. The journal of a VM that lives, tracked or not, is left alone.
    #[tokio::test]
    async fn a_running_journal_is_settled_only_when_no_vm_is_left() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_node_state(dir.path());
        let sandbox_id = Uuid::new_v4();
        let vm = vm_of(&st, sandbox_id);
        st.running_vms.lock().unwrap().insert(sandbox_id, vm.clone());
        st.write_journal(&SandboxJournal {
            active_phase: JournalPhase::Running,
            active_epoch: Some(1),
            active_generation: Some(3),
            ended_generation: 2,
            ..SandboxJournal::idle_at(sandbox_id, 1, 3)
        })
        .unwrap();
        let phase = || st.read_journal(sandbox_id).unwrap().unwrap().active_phase;
        // A running VM's report carries the newest time Control gave the node.
        let control_time = chrono::Utc::now();
        *st.control_time.lock().unwrap() = Some(control_time);
        let report = build_activation_reports(&st).into_iter().find(|r| r.sandbox_id == sandbox_id).unwrap();
        assert_eq!((report.phase.as_str(), report.unwritten_at, report.unwritten_since), ("Running", Some(control_time), None));
        let reported = || build_activation_reports(&st).iter().any(|r| r.sandbox_id == sandbox_id);
        let stale = || running_journal_is_stale(&st, &st.read_journal(sandbox_id).unwrap().unwrap());
        let at_rest = || saved::stopped_disk_at_rest((1, 3), false, Some(phase()), Some((1, 3)));

        // Tracked: whether it lives is for the reaper to say.
        assert!(!stale());
        settle_running_journal(&st, sandbox_id, |_| false, |_| false).await.unwrap();
        assert_eq!(phase(), JournalPhase::Running);

        // It ended while the journals' directory could not be used.
        let (journals, away) = (st.journals_dir(), dir.path().join("away"));
        std::fs::rename(&journals, &away).unwrap();
        std::fs::write(&journals, "").unwrap();
        assert!(reap_dead_vm_locked(&st, &vm, |_| false).await);
        assert!(settle_running_journal(&st, sandbox_id, |_| false, |_| false).await.is_err());
        std::fs::remove_file(&journals).unwrap();
        std::fs::rename(&away, &journals).unwrap();
        assert!(stale() && reported() && at_rest().is_err());

        // Not tracked, but a process of it lives.
        let unit = st.unit_name(sandbox_id);
        let lives = move |asked: &str| asked == unit;
        settle_running_journal(&st, sandbox_id, lives, |_| false).await.unwrap();
        assert_eq!(phase(), JournalPhase::Running);

        settle_running_journal(&st, sandbox_id, |_| false, |_| false).await.unwrap();
        let settled = st.read_journal(sandbox_id).unwrap().unwrap();
        assert_eq!((settled.active_phase, settled.effective_ended_pair()), (JournalPhase::Idle, (1, 3)));
        assert!(!stale() && !reported());
        assert_eq!(at_rest(), Ok(()));

        // A Start or Stop that is over and could not journal its end: `Starting` or `Stopping`
        // with no VM, settled the same way, its run ended.
        for (phase_left, generation) in [(JournalPhase::Starting, 4), (JournalPhase::Stopping, 5)] {
            let left = SandboxJournal { active_phase: phase_left, active_epoch: Some(1), active_generation: Some(generation), highest_generation: generation, ..SandboxJournal::idle_at(sandbox_id, 1, generation - 1) };
            st.write_journal(&left).unwrap();
            assert!(stale());
            settle_running_journal(&st, sandbox_id, |_| false, |_| false).await.unwrap();
            let settled = st.read_journal(sandbox_id).unwrap().unwrap();
            assert_eq!((settled.active_phase, settled.effective_ended_pair()), (JournalPhase::Idle, (1, generation)));
        }
    }

    /// A Stop whose VM it could not stop leaves `Stopping` with the VM tracked. Once the Stop is
    /// over (the heartbeat has the Sandbox's lock), the heartbeat stops the VM again: while that
    /// fails the node reports it `Stopping`; once systemd shows the unit exited the VM is let go of
    /// and its run ended, as the reaper does. Never a `Stopping` that lasts while the VM can be
    /// stopped. A VM a failed Start left `Starting` is stopped the same way.
    #[tokio::test]
    async fn a_stop_left_with_its_vm_running_is_carried_out_by_the_heartbeat() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_node_state(dir.path());
        let sandbox_id = Uuid::new_v4();
        let vm = vm_of(&st, sandbox_id);
        st.running_vms.lock().unwrap().insert(sandbox_id, vm.clone());
        let left_by = |phase_left| SandboxJournal {
            active_phase: phase_left,
            active_epoch: Some(1),
            active_generation: Some(3),
            active_op_id: Some(Uuid::new_v4()),
            vsock_socket: Some(vm.vsock_socket.clone()),
            ended_generation: 2,
            ..SandboxJournal::idle_at(sandbox_id, 1, 3)
        };
        let tracked = || st.running_vms.lock().unwrap().contains_key(&sandbox_id);
        let phase = || st.read_journal(sandbox_id).unwrap().unwrap().active_phase;
        let reported = || build_activation_reports(&st).into_iter().find(|r| r.sandbox_id == sandbox_id).map(|r| r.phase);
        for left in [JournalPhase::Stopping, JournalPhase::Starting, JournalPhase::Running] {
            assert_eq!(running_journal_is_stale(&st, &left_by(left)), left != JournalPhase::Running);
        }

        // Left by a failed Start: stopped as well, once it can be.
        st.write_journal(&left_by(JournalPhase::Starting)).unwrap();
        settle_running_journal(&st, sandbox_id, |_| true, |_| false).await.unwrap();
        assert_eq!((phase(), tracked(), reported().as_deref()), (JournalPhase::Starting, true, Some("Starting")));
        settle_running_journal(&st, sandbox_id, |_| true, |_| true).await.unwrap();
        assert_eq!((phase(), tracked()), (JournalPhase::Idle, false));
        st.running_vms.lock().unwrap().insert(sandbox_id, vm.clone());

        // A Stop's: stopped again; while that fails it stays as it is.
        st.write_journal(&left_by(JournalPhase::Stopping)).unwrap();
        let unit = vm.unit_name.clone();
        settle_running_journal(&st, sandbox_id, |_| true, move |asked| asked != unit).await.unwrap();
        assert_eq!((phase(), tracked(), reported().as_deref()), (JournalPhase::Stopping, true, Some("Stopping")));
        let unit = vm.unit_name.clone();
        settle_running_journal(&st, sandbox_id, |_| true, move |asked| asked == unit).await.unwrap();
        let settled = st.read_journal(sandbox_id).unwrap().unwrap();
        assert_eq!((settled.active_phase, settled.effective_ended_pair(), tracked(), reported()), (JournalPhase::Idle, (1, 3), false, None));
        assert!(!running_journal_is_stale(&st, &settled));
    }

    /// At a node start the journal of a VM that survived running says it runs. One a Stop of
    /// the process before left `Stopping`, or one that never came up and could not be stopped
    /// (left `Starting`), says `Stopping`: the heartbeat stops it (`settle_running_journal`). A
    /// journal of no surviving VM ends.
    #[tokio::test]
    async fn a_start_of_the_node_leaves_a_stopping_vm_to_the_heartbeat() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_node_state(dir.path());
        let (running, stopping, starting, gone) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let left = |sandbox_id, active_phase| SandboxJournal {
            active_phase,
            active_epoch: Some(1),
            active_generation: Some(3),
            ended_generation: 2,
            ..SandboxJournal::idle_at(sandbox_id, 1, 3)
        };
        st.write_journal(&left(running, JournalPhase::Running)).unwrap();
        st.write_journal(&left(stopping, JournalPhase::Stopping)).unwrap();
        st.write_journal(&left(starting, JournalPhase::Starting)).unwrap();
        st.write_journal(&left(gone, JournalPhase::Running)).unwrap();
        let survived: BTreeMap<Uuid, PersistedVm> = [running, stopping, starting].into_iter().map(|id| (id, vm_of(&st, id))).collect();
        normalize_journals(&survived, &st.journals_dir()).unwrap();
        let phase = |id| st.read_journal(id).unwrap().unwrap().active_phase;
        assert_eq!(
            (phase(running), phase(stopping), phase(starting), phase(gone)),
            (JournalPhase::Running, JournalPhase::Stopping, JournalPhase::Stopping, JournalPhase::Idle)
        );
        // The heartbeat then stops them.
        *st.running_vms.lock().unwrap() = survived.clone();
        for id in [stopping, starting] {
            settle_running_journal(&st, id, |_| true, |_| true).await.unwrap();
            assert_eq!((phase(id), st.running_vms.lock().unwrap().contains_key(&id)), (JournalPhase::Idle, false));
        }
        assert_eq!(phase(running), JournalPhase::Running);
    }

    /// "In use" is said of a VM that runs only.
    #[tokio::test]
    async fn an_idle_stop_of_a_sandbox_without_a_vm_says_so() {
        use ortam_proto::IdleStopRefusal;
        let dir = tempfile::tempdir().unwrap();
        let st = test_node_state(dir.path());
        let sandbox_id = Uuid::new_v4();
        st.write_journal(&SandboxJournal {
            active_phase: JournalPhase::Running,
            active_epoch: Some(1),
            active_generation: Some(3),
            ..SandboxJournal::idle_at(sandbox_id, 1, 3)
        })
        .unwrap();
        let now = Utc::now();
        let req = NodeStopSandboxReq {
            sandbox_id,
            generation: 3,
            op_id: Uuid::new_v4(),
            cluster_epoch: 1,
            barrier_token: None,
            base_version: "base".into(),
            base_sha256: "00".repeat(32),
            prev_manifest: None,
            prev_restore_point_id: None,
            target_restore_point_id: Uuid::new_v4(),
            target_manifest_key_hex: String::new(),
            target_pack_id: Uuid::new_v4(),
            target_pack_key_hex: String::new(),
            target_pack_chunks_per_object: ortam_proto::DEFAULT_CHUNKS_PER_OBJECT,
            only_if_idle: Some(ortam_proto::IdleStop {
                busy_above: ortam_proto::BusyAbove { cpu_ms_per_min: 0, net_bytes_per_min: 0, disk_read_bytes_per_min: 0, disk_written_bytes_per_min: 0 },
                report_at: now,
                decided_at: now,
            }),
        };
        let (_waiting, asked) = SaveAsked::now(st.shutdown.saves_given_up());
        let Ok(answer) = stop_sandbox_inner(&st, req, asked).await else { panic!("the idle Stop is answered") };
        assert!(!answer.ok);
        assert_eq!(answer.idle_refusal, Some(IdleStopRefusal::NoVm));
        assert_eq!(st.read_journal(sandbox_id).unwrap().unwrap().active_phase, JournalPhase::Running, "nothing was done");

        // A VM whose unit ended is gone too, though nothing has noticed yet.
        let vm = vm_of(&st, sandbox_id);
        let unit = st.unit_name(sandbox_id);
        let refused = |runs: bool| {
            let unit = unit.clone();
            idle_stop_refused(Some(&vm), "the guest did not sync", move |asked| asked == unit && runs)
        };
        assert_eq!(refused(false).await.idle_refusal, Some(IdleStopRefusal::NoVm));
        assert_eq!(refused(true).await.idle_refusal, Some(IdleStopRefusal::InUse));
    }
    /// A VM that survived a restart of the node is kept when its journal says it came up (or is
    /// being stopped); one that was still booting, or that nothing journaled, is stopped. One that
    /// cannot be stopped stays tracked for the heartbeat to stop, and its disk stays doomed.
    #[test]
    fn startup_rehydration_keeps_the_vms_that_came_up_and_stops_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let (vms_dir, journals_dir) = (dir.path().join("vms"), dir.path().join("journals"));
        std::fs::create_dir_all(&vms_dir).unwrap();
        let records = Records::new(dir.path());
        let vm = |id: Uuid, tap_idx: u32| PersistedVm {
            sandbox_id: id,
            cluster_epoch: 1,
            generation: 5,
            unit_name: format!("ortam-vm-test-{tap_idx}.service"),
            api_socket: String::new(),
            vsock_socket: String::new(),
            tap_name: format!("otap{tap_idx}"),
            isolated: false,
            tap_idx,
            cid: 200 + tap_idx,
            uid: test_uid(),
            vcpus: 2,
            ram_mib: 2048,
            disk_gib: 20,
            base_version: "base".into(),
        };
        let journal = |id: Uuid, phase: JournalPhase, generation: i64| SandboxJournal {
            active_phase: phase,
            active_epoch: Some(1),
            active_generation: Some(generation),
            ..SandboxJournal::idle_at(id, 1, generation)
        };
        let ids: Vec<Uuid> = (0..5).map(|_| Uuid::new_v4()).collect();
        let [up, stopping, booting, older, unjournaled] = ids[..] else { unreachable!() };
        write_sandbox_journal(&journals_dir, &journal(up, JournalPhase::Running, 5)).unwrap();
        write_sandbox_journal(&journals_dir, &journal(stopping, JournalPhase::Stopping, 5)).unwrap();
        write_sandbox_journal(&journals_dir, &journal(booting, JournalPhase::Starting, 5)).unwrap();
        write_sandbox_journal(&journals_dir, &journal(older, JournalPhase::Running, 4)).unwrap();
        let record = |id: Uuid| DiskRecord {
            sandbox_id: id,
            lvm_uuid: "u".into(),
            cluster_epoch: 1,
            generation: 5,
            base_version: "base".into(),
            saved_as: None,
            doomed: true,
        };
        records.write_disk(&record(booting)).unwrap();
        let run = |stops: bool| {
            let mut slots = SlotAllocator::new(net::SlotRange::new(170, 60).unwrap());
            let mut survived = BTreeMap::new();
            for (n, id) in ids.iter().enumerate() {
                let vm = vm(*id, 170 + n as u32);
                std::fs::write(vms_dir.join(format!("{id}.json")), serde_json::to_vec(&vm).unwrap()).unwrap();
                slots.mark_occupied(vm.tap_idx).unwrap();
                survived.insert(*id, vm);
            }
            let stopped = Arc::new(Mutex::new(Vec::<String>::new()));
            let noted = stopped.clone();
            let stop = move |unit: &str| {
                noted.lock().unwrap().push(unit.to_owned());
                stops
            };
            let kept = reconcile_rehydrated_vms_with(survived, &vms_dir, &journals_dir, &records, &mut slots, stop, |_| {}).unwrap();
            let stopped = stopped.lock().unwrap().len();
            (kept.into_keys().collect::<std::collections::BTreeSet<_>>(), stopped, slots.free().count())
        };
        // A VM with no journal wrote to a disk whose record does not doom it.
        records.write_disk(&DiskRecord { doomed: false, ..record(unjournaled) }).unwrap();
        let (kept, stopped, free) = run(true);
        assert_eq!(kept, [up, stopping].into());
        assert_eq!((stopped, free), (3, 60 - 2));
        assert!(records.disk(unjournaled).unwrap().is_none(), "its record goes: the volumes' start quarantines the disk");
        for id in [booting, older, unjournaled] {
            assert!(!vms_dir.join(format!("{id}.json")).exists());
        }
        // The disk of the failed boot stays doomed: it is removed once nothing is in the way.
        assert!(records.disk(booting).unwrap().unwrap().doomed);

        let (kept, _, _) = run(false);
        assert_eq!(kept.len(), 5, "what cannot be stopped is tracked");
        assert!(records.disk(booting).unwrap().unwrap().doomed, "and stopped later: its disk stays doomed");
    }

    #[tokio::test]
    async fn a_failed_manifest_upload_is_not_retried_once_its_link_is_no_longer_fresh() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Object storage that answers every request with a 500.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(AtomicUsize::new(0));
        let counted = requests.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let counted = counted.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 1 << 20];
                    let mut got = 0;
                    // Headers and the small sealed manifest arrive well within this.
                    while let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_millis(50), sock.read(&mut buf[got..])).await
                    {
                        if n == 0 {
                            break;
                        }
                        got += n;
                    }
                    counted.fetch_add(1, Ordering::SeqCst);
                    let _ = sock
                        .write_all(b"HTTP/1.1 500 X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                        .await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let st = test_node_state(dir.path());
        let disk_base = BaseRef::new("base", &"00".repeat(32)).unwrap();
        let manifest = RootManifest::next(&disk_base, 1, None, None, &[]).unwrap();
        let link = PresignedUploadLink {
            object_index: 0,
            key: "manifests/m".into(),
            put_url: format!("{base}/bucket/manifests/m"),
            required_headers: BTreeMap::new(),
            expires_at: Utc::now() + chrono::Duration::seconds(31),
            ttl_secs: 31,
        };
        // 31 s of life less the 30 s margin, 720 ms of it gone: fresh for 280 ms more. The
        // third attempt would come 300 ms after the first.
        let received_at = Instant::now() - Duration::from_millis(720);
        assert!(Instant::now() < link_fresh_until(&link, received_at, Instant::now()));
        let (sealed, _) = ortam_storage::seal_manifest(&manifest, Uuid::new_v4(), &[0x11; 32]).unwrap();
        let err = st.put_manifest(&link, received_at, sealed).await.unwrap_err();
        let sent = requests.load(Ordering::SeqCst);
        assert!((1..=2).contains(&sent), "{sent} attempts: {err:#}");
        assert!(format!("{err:#}").contains("no longer fresh"), "{err:#}");

        // A link without `ttl_secs` goes by its wall-clock expiry, less the same margin.
        let now = Instant::now();
        let by_wall_clock = PresignedUploadLink { ttl_secs: 0, ..link };
        let until = link_fresh_until(&by_wall_clock, received_at, now);
        assert!(until > now && until < now + Duration::from_secs(2));
        // Within the margin of its expiry, or past it, it is no longer fresh at once.
        for seconds in [10, -10] {
            let near = PresignedUploadLink {
                expires_at: Utc::now() + chrono::Duration::seconds(seconds),
                ..by_wall_clock.clone()
            };
            assert!(now >= link_fresh_until(&near, received_at, now), "{seconds} s");
        }
        // With `ttl_secs`, a lifetime shorter than the margin is used up on arrival.
        let short = PresignedUploadLink { ttl_secs: 20, ..by_wall_clock };
        assert!(now >= link_fresh_until(&short, now, now));
    }

    /// Asks `statuses.len()` times at most: answers the n-th request with the n-th status.
    async fn control_that_answers(statuses: &'static [u16]) -> (ControlClient, Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = asked.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let n = count.fetch_add(1, Ordering::SeqCst);
                let mut request = [0u8; 4096];
                let _ = socket.read(&mut request).await;
                let status = statuses[n.min(statuses.len() - 1)];
                let answer = if status == 0 {
                    // The connection breaks before an answer.
                    continue;
                } else {
                    format!("HTTP/1.1 {status} X\r\ncontent-length: 1\r\nconnection: close\r\n\r\n7")
                };
                let _ = socket.write_all(answer.as_bytes()).await;
            }
        });
        (ControlClient::plain(&base), asked)
    }

    #[tokio::test]
    async fn links_are_asked_for_again_when_control_did_not_answer_and_never_after_a_refusal() {
        let (control, asked) = control_that_answers(&[0, 503, 200]).await;
        let soon = || tokio::time::Instant::now() + Duration::from_secs(60);
        let before = Instant::now();
        let asked_for = ask_until::<u32>(&control, "/x", &(), || Ok(()), soon()).await.unwrap();
        assert_eq!(asked_for.links, 7);
        // When the request that was answered was sent: after the two that were not.
        assert!(asked_for.at >= before + Duration::from_secs(3));
        assert_eq!(asked.load(Ordering::SeqCst), 3);
        // An operation a fence has overtaken stops asking.
        let (control, asked) = control_that_answers(&[503]).await;
        let overtaken = || match asked.load(Ordering::SeqCst) {
            0 => Ok(()),
            _ => bail!("overtaken"),
        };
        let err = ask_until::<u32>(&control, "/x", &(), overtaken, soon()).await.err().unwrap();
        assert!(err.to_string().contains("overtaken") && asked.load(Ordering::SeqCst) == 1, "{err:#}");
        for refusal in [&[403u16][..], &[400], &[404]] {
            let (control, asked) = control_that_answers(refusal).await;
            let err = ask_until::<u32>(&control, "/x", &(), || Ok(()), soon()).await.err().unwrap();
            assert!(format!("{err:#}").contains("Control refused /x"), "{err:#}");
            assert_eq!(asked.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn a_control_that_never_answers_is_asked_for_so_long_in_all_and_no_longer() {
        let ask = async |control: &ControlClient| {
            let before = tokio::time::Instant::now();
            let give_up = before + Duration::from_secs(4);
            assert!(ask_until::<u32>(control, "/x", &(), || Ok(()), give_up).await.is_err());
            before.elapsed()
        };
        // Nothing listens: a request fails at once, and it is asked until the last second.
        let took = ask(&ControlClient::plain("http://127.0.0.1:1")).await;
        assert!((3..4).contains(&took.as_secs()), "{took:?}");
        // One that takes the request and never answers it: the time of a request counts too.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent = ControlClient::plain(&format!("http://{}", listener.local_addr().unwrap()));
        let took = ask(&silent).await;
        assert!((4..5).contains(&took.as_secs()), "{took:?}");
    }

    /// A Control that signs links of a `LocalDirStore` for one save, records what it was asked,
    /// and can go away and come back at the same address.
    struct FakeControl {
        addr: std::net::SocketAddr,
        store: Arc<ortam_storage::LocalDirStore>,
        asked: Arc<Mutex<Vec<String>>>,
        serving: tokio::task::JoinHandle<()>,
        /// Where its links lead, in place of the store.
        links_lead_to: Option<std::net::SocketAddr>,
    }

    impl FakeControl {
        /// It goes away as soon as it has answered `leaves_after`.
        async fn start(dir: &Path, leaves_after: &'static str, links_lead_to: Option<std::net::SocketAddr>) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut control = Self {
                addr: listener.local_addr().unwrap(),
                store: Arc::new(ortam_storage::LocalDirStore::new(dir.join("s3")).unwrap()),
                asked: Arc::default(),
                serving: tokio::spawn(async {}),
                links_lead_to,
            };
            control.serve(listener, leaves_after);
            control
        }

        fn serve(&mut self, listener: tokio::net::TcpListener, leaves_after: &'static str) {
            use ortam_storage::BlobStore;
            let (store, asked, links_lead_to) = (self.store.clone(), self.asked.clone(), self.links_lead_to);
            let (leaves, mut left) = tokio::sync::watch::channel(false);
            let answer = move |what: String| {
                if what == leaves_after {
                    leaves.send_replace(true);
                }
                asked.lock().unwrap().push(what);
                // No connection outlives its answer, so none reaches a Control that went away.
                [(axum::http::header::CONNECTION, "close")]
            };
            let sign = move |i: u32, key: &str, size: u64| {
                let mut link = store.presign_put_create_only(i, key, 300, size, None).unwrap();
                if let Some(to) = links_lead_to {
                    link.put_url = format!("http://{to}/");
                }
                link
            };
            let (sign_m, answer_m) = (sign.clone(), answer.clone());
            let app = axum::Router::new()
                .route(
                    "/internal/v1/uploads/presign-batch",
                    axum::routing::post(move |Json(req): Json<PresignUploadBatchReq>| async move {
                        let first = req.first_object_index;
                        let sign = |(i, size)| sign(i, &ortam_storage::object_key("packs/p", i), size);
                        let links = (first..).zip(req.sizes).map(sign).collect();
                        (answer(format!("objects from {first}")), Json(PresignUploadBatchResp { links }))
                    }),
                )
                .route(
                    "/internal/v1/uploads/presign-manifest",
                    axum::routing::post(move |Json(req): Json<PresignManifestPutReq>| async move {
                        let link = sign_m(0, "manifests/m", req.size_bytes);
                        (answer_m("the manifest".into()), Json(PresignManifestPutResp { link }))
                    }),
                );
            self.serving = tokio::spawn(async move {
                tokio::select! {
                    served = async { axum::serve(listener, app).await } => served.unwrap(),
                    _ = left.wait_for(|left| *left) => {}
                }
            });
        }

        async fn gone(&mut self) {
            (&mut self.serving).await.unwrap();
        }

        async fn come_back(&mut self) {
            let listener = tokio::net::TcpListener::bind(self.addr).await.unwrap();
            self.serve(listener, "");
        }

        fn asked(&self) -> Vec<String> {
            self.asked.lock().unwrap().clone()
        }
    }

    /// A save as a Snapshot, an autosave, a Stop and a Promote all make it, of a disk of one batch
    /// of pack objects and one more (two requests for links, then one for the manifest).
    struct FakeSave {
        st: NodeState,
        source: Arc<ortam_storage::BlockDeviceSource>,
        touched: Vec<u32>,
        base: BaseRef,
    }

    /// The fake save's objects: one batch of links and one object more, so two link requests. Its
    /// pack holds 12 chunks an object, not the default: the save follows what Control allocated.
    const SAVE_K: u32 = 12;
    const _: () = assert!(SAVE_K != ortam_proto::DEFAULT_CHUNKS_PER_OBJECT);
    const SAVE_LINKS_PER_REQUEST: usize = ortam_proto::objects_in_flight(SAVE_K);
    const SAVE_OBJECTS: u32 = SAVE_LINKS_PER_REQUEST as u32 + 1;
    const SAVE_SLOTS: u32 = SAVE_OBJECTS * SAVE_K;

    impl FakeSave {
        fn new(dir: &Path, control: &FakeControl) -> Self {
            let mut st = test_node_state(dir);
            st.control = ControlClient::plain(&format!("http://{}", control.addr));
            let path = dir.join("disk.img");
            std::fs::write(&path, vec![0x5Au8; (SAVE_SLOTS as usize) << 20]).unwrap();
            Self {
                st,
                source: Arc::new(ortam_storage::BlockDeviceSource::open_readonly(&path).unwrap()),
                touched: (0..SAVE_SLOTS).collect(),
                base: BaseRef::new("base", &"00".repeat(32)).unwrap(),
            }
        }

        /// An upload that stalls after `stall` without progress: its source here moves nothing
        /// for the clock, so that is `stall` after it begins or last moved (the waits for
        /// Control's links are no progress).
        async fn upload(
            &self,
            name: &'static str,
            stall: Duration,
        ) -> Result<(ortam_storage::UploadResult, UploadedManifestStats)> {
            let clock = save_clock::SaveClock::with(tokio::time::Instant::now(), stall, Duration::from_secs(3600));
            self.upload_from(name, clock, self.source.clone()).await
        }

        async fn upload_from(
            &self,
            name: &'static str,
            clock: Arc<save_clock::SaveClock>,
            source: Arc<dyn SlotSource>,
        ) -> Result<(ortam_storage::UploadResult, UploadedManifestStats)> {
            let op = Operation {
                name,
                sandbox_id: Uuid::nil(),
                generation: 1,
                op_id: Uuid::nil(),
                cluster_epoch: 1,
                barrier_token: None,
                clock: Some(clock),
            };
            let save = SaveTarget {
                base: &self.base,
                prev: None,
                pack_id: Uuid::nil(),
                pack_chunks_per_object: SAVE_K,
                pack_key_hex: &"11".repeat(32),
                restore_point_id: Uuid::nil(),
                manifest_key_hex: &"22".repeat(32),
            };
            self.st.upload_capture(op, source, SavePlan::of(None, &self.touched), None, save).await
        }
    }

    /// Control goes away while a save waits for it, for pack objects or for the manifest, and
    /// comes back: the save goes on where it was. It is the one path every kind of save takes.
    #[tokio::test]
    async fn a_save_outlasts_a_control_that_goes_away_and_returns() {
        // The fake Control is told when to leave by the name of a request, which it keeps.
        let second: &'static str = Box::leak(format!("objects from {SAVE_LINKS_PER_REQUEST}").into_boxed_str());
        for (name, leaves_after) in [
            ("Snapshot", "objects from 0"),
            ("Stop", "objects from 0"),
            ("Snapshot", second),
            ("Stop", second),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let mut control = FakeControl::start(dir.path(), leaves_after, None).await;
            let save = FakeSave::new(dir.path(), &control);
            let began = Instant::now();
            let upload = save.upload(name, Duration::from_secs(60));
            let restart = async {
                control.gone().await;
                tokio::time::sleep(Duration::from_secs(2)).await;
                control.come_back().await;
            };
            let (saved, ()) = tokio::join!(upload, restart);
            let (up, _) = saved.unwrap();
            assert!(began.elapsed() >= Duration::from_secs(2), "{name} {leaves_after}: it did not wait for Control");
            // Nothing was asked for twice.
            assert_eq!(control.asked(), ["objects from 0", second, "the manifest"], "{name} {leaves_after}");
            let stats = up.uploaded_pack.unwrap();
            assert_eq!((stats.chunk_count, stats.object_count), (SAVE_SLOTS, SAVE_OBJECTS));
            ortam_storage::verify_pack_objects(control.store.as_ref(), "packs/p", &stats, SAVE_K, false).await.unwrap();
        }
    }

    /// Control never comes back: the save fails once it stalls. Or it does come back, with a
    /// restore fence that overtook the save: it fails at the next try. Both without a manifest and
    /// with the capture closed. The upload leaves the node's record of the disk, of the last and of
    /// the pending save, and the write mark alone; its callers change them only once it succeeded.
    /// What was uploaded stays for Control's garbage collection.
    #[tokio::test]
    async fn a_save_fails_cleanly_when_control_never_returns_or_a_fence_overtook_it() {
        use ortam_storage::BlobStore;
        for (name, fenced) in [("Snapshot", false), ("Stop", false), ("Snapshot", true), ("Stop", true)] {
            let dir = tempfile::tempdir().unwrap();
            let mut control = FakeControl::start(dir.path(), "objects from 0", None).await;
            let save = FakeSave::new(dir.path(), &control);
            let saved = Uuid::new_v4();
            let disk = test_disk(&save.st, Uuid::nil(), "base", Some(saved));
            let record = save.st.records.disk(Uuid::nil()).unwrap();

            let began = Instant::now();
            let upload = save.upload(name, Duration::from_secs(if fenced { 60 } else { 4 }));
            let leave = async {
                control.gone().await;
                if fenced {
                    save.st.persist_observed_cluster_state(2, Some(Uuid::new_v4()), false).unwrap();
                }
            };
            let (failed, ()) = tokio::join!(upload, leave);
            let err = format!("{:#}", failed.err().unwrap());
            let expected = if fenced { "stale" } else { "the upload gave up: stalled: nothing moved for 4 s" };
            assert!(err.contains(expected), "{err}");
            let expected = if fenced { 0..5 } else { 3..6 };
            assert!(expected.contains(&began.elapsed().as_secs()), "{:?}", began.elapsed());
            assert_eq!(save.st.records.disk(Uuid::nil()).unwrap(), record);
            assert_eq!(record.map(|r| r.lvm_uuid), Some(disk.lvm_uuid));
            assert_eq!(Arc::strong_count(&save.source), 1, "the capture is still open");
            let uploaded = control.store.list_prefix("packs/p/").await.unwrap().len();
            // A fence ends the uploads under way as well.
            let first_batch = SAVE_LINKS_PER_REQUEST;
            assert!(if fenced { uploaded <= first_batch } else { uploaded == first_batch }, "{uploaded}");
            assert!(!control.store.exists("manifests/m").await.unwrap());
        }
    }

    /// The upload of a Stop or Promote ends when its Control closes the connection, on the listener
    /// and with the client the two use.
    #[tokio::test]
    async fn a_stop_is_waited_for_until_control_closes_its_connection() {
        use ortam_pki::PublicKeyData as _;
        let (began, mut stops) = tokio::sync::mpsc::unbounded_channel();
        let stop = axum::routing::post(move |Json(_): Json<serde_json::Value>| async move {
            let (_waiting, asked) = SaveAsked::now(shutdown::Shutdown::default().saves_given_up());
            began.send(asked).unwrap();
            std::future::pending::<()>().await;
        });
        let (ca, _) = ortam_pki::Ca::create().unwrap();
        let identity = |name: &str| {
            let key = ortam_pki::generate_key().unwrap();
            let cert = ca.issue(name, &key.subject_public_key_info(), Duration::from_secs(3600)).unwrap();
            ortam_pki::Identity::new(vec![cert.der], &key).unwrap()
        };
        let node = ortam_pki::node_name("node-test");
        let tls = ortam_pki::server_config(identity(&node), ca.cert_der(), ortam_pki::ClientCerts::Required).unwrap();
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap().to_string();
        tokio::spawn(ortam_pki::serve(tcp, Some(tls), RPC_LIMITS, Router::new().route("/", stop)));
        let hosts = Arc::new(ortam_pki::Hosts::default());
        let url = hosts.url(&node, &addr, "/").unwrap();
        let client = ortam_pki::mtls_client(
            identity(ortam_pki::CONTROL_NAME),
            ca.cert_der(),
            hosts.clone(),
            Duration::from_secs(60),
        );
        let req = serde_json::json!({ "a": "body" });
        let control = tokio::spawn(client.unwrap().post(url).json(&req).send());
        let mut asked = stops.recv().await.unwrap();
        asked.while_waited_for(async { Ok(()) }).await.unwrap();
        let mut never = Box::pin(asked.while_waited_for(std::future::pending::<Result<()>>()));
        assert!(tokio::time::timeout(Duration::from_millis(300), &mut never).await.is_err(), "still waited for");
        control.abort();
        let ended = tokio::time::timeout(Duration::from_secs(10), &mut never).await;
        assert!(ended.expect("the upload ends").is_err());
        drop(never);
        // One that ends at the same moment is not waited for either.
        let (waiting, mut asked) = SaveAsked::now(shutdown::Shutdown::default().saves_given_up());
        drop(waiting);
        assert!(asked.while_waited_for(async { Ok(()) }).await.is_err());
    }

    /// A shutdown of the server ends a Stop's upload under way, and every one asked for after: the
    /// Stop then answers that its disk was not saved (`final_uploaded: false`), and the disk stays.
    #[tokio::test]
    async fn a_shutdown_gives_up_the_uploads_of_stops() {
        let shutdown = shutdown::Shutdown::default();
        let (_waiting, mut asked) = SaveAsked::now(shutdown.saves_given_up());
        let mut upload = Box::pin(asked.while_waited_for(std::future::pending::<Result<()>>()));
        assert!(tokio::time::timeout(Duration::from_millis(100), &mut upload).await.is_err(), "still under way");
        shutdown.give_up_saves();
        let ended = tokio::time::timeout(Duration::from_secs(1), &mut upload).await.expect("the upload ends");
        assert!(format!("{:#}", ended.unwrap_err()).contains("the server shuts down"));
        drop(upload);
        let (_waiting, mut later) = SaveAsked::now(shutdown.saves_given_up());
        assert!(later.while_waited_for(async { Ok(()) }).await.is_err());
    }

    /// A Stop that comes after the shutdown gave up the saves stops its VM and answers at once that
    /// its disk was not saved: the disk stays as it is, for the save after the server is back.
    #[tokio::test]
    async fn a_stop_after_the_saves_were_given_up_keeps_its_disk_unsaved() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_node_state(dir.path());
        let sandbox_id = Uuid::new_v4();
        let disk = test_disk(&st, sandbox_id, "ubuntu-24.04-aaaaaaaaaaaa", None);
        st.write_journal(&SandboxJournal {
            active_phase: JournalPhase::Running,
            active_epoch: Some(1),
            active_generation: Some(3),
            ended_generation: 2,
            ..SandboxJournal::idle_at(sandbox_id, 1, 3)
        })
        .unwrap();
        let req = NodeStopSandboxReq {
            sandbox_id,
            generation: 3,
            op_id: Uuid::new_v4(),
            cluster_epoch: 1,
            barrier_token: None,
            base_version: "ubuntu-24.04-aaaaaaaaaaaa".into(),
            base_sha256: "00".repeat(32),
            prev_manifest: None,
            prev_restore_point_id: None,
            target_restore_point_id: Uuid::new_v4(),
            target_manifest_key_hex: String::new(),
            target_pack_id: Uuid::new_v4(),
            target_pack_key_hex: String::new(),
            target_pack_chunks_per_object: ortam_proto::DEFAULT_CHUNKS_PER_OBJECT,
            only_if_idle: None,
        };
        // A save of the run is under way, which a Stop otherwise waits for.
        let _in_flight = st.autosaves.begin(sandbox_id, autosave::SaveKind::Autosave, (1, 3)).unwrap();
        st.shutdown.give_up_saves();
        let began = Instant::now();
        let Json(answer) = api_stop_sandbox(State(st.clone()), Json(req)).await.unwrap_or_else(|e| panic!("{e:?}"));
        assert!(began.elapsed() < MARKS_PATIENCE, "no wait for the disk's marks");
        assert!(answer.ok && !answer.final_uploaded, "{answer:?}");
        assert!(answer.error.as_deref().is_some_and(|e| e.contains("the server shuts down")), "{answer:?}");
        assert_eq!(st.records.disk(sandbox_id).unwrap(), Some(disk), "the disk and its record stay as they were");
        assert_eq!(st.read_journal(sandbox_id).unwrap().unwrap().active_phase, JournalPhase::Idle);
    }

    /// A Start that gets its disk ready when the server begins to shut down gives up what it
    /// waits for (a turn to fill, a link to the next objects of its restore) at once, and is
    /// answered `server_shutting_down`, which Control takes to another server; a save's link
    /// requests go on.
    #[tokio::test]
    async fn a_start_under_way_gives_up_its_disk_work_when_the_server_shuts_down() {
        let dir = tempfile::tempdir().unwrap();
        let (st, _group) = test_node_state_with(dir.path());
        let gives_up = |e: &anyhow::Error| e.downcast_ref::<disks::ServerShuttingDown>().is_some();

        // Both turns to fill are taken; a third Start waits for one.
        let _turns = (st.fills.acquire().await.unwrap(), st.fills.acquire().await.unwrap());
        let waits = st.unless_draining(st.fills.acquire());
        let begins = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            st.shutdown.begin();
        };
        let (waited, ()) = tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(waits, begins) }).await.expect("the wait ended");
        assert!(waited.as_ref().is_err_and(gives_up), "{:?}", waited.map(|_| ()));

        // The restore's next request for links: refused at once, without asking Control.
        let op = |name| Operation {
            name,
            sandbox_id: Uuid::new_v4(),
            generation: 2,
            op_id: Uuid::new_v4(),
            cluster_epoch: 1,
            barrier_token: None,
            clock: Some(save_clock::SaveClock::with(tokio::time::Instant::now(), Duration::from_secs(2), Duration::from_secs(2))),
        };
        let path = "/internal/v1/restores/presign-objects";
        let asked = tokio::time::timeout(Duration::from_secs(5), st.ask_for_links::<serde_json::Value>(&op("Start"), path, &serde_json::json!({}))).await.expect("answered");
        assert!(asked.as_ref().is_err_and(gives_up), "{:?}", asked.map(|_| ()));
        // A Stop's save goes on asking (here Control is not there, and its ceiling ends it).
        let saved = tokio::time::timeout(Duration::from_secs(10), st.ask_for_links::<serde_json::Value>(&op("Stop"), path, &serde_json::json!({}))).await.expect("answered");
        assert!(saved.as_ref().is_err_and(|e| !gives_up(e)), "{:?}", saved.map(|_| ()));

        // Either answers the Start so.
        let refused = disks::refused_or_stalled(anyhow::Error::from(disks::ServerShuttingDown).context("fill the disk"));
        assert!(matches!(refused, OpErr::Later(ortam_proto::SERVER_SHUTTING_DOWN, SHUTTING_DOWN_RETRY_SECS)));
        // And so does a restore given up for the shutdown (`restore_disk`'s `Ends`).
        let refused = disks::refused_or_stalled(anyhow::Error::from(ortam_storage::RestoreGivenUp).context("fill the disk"));
        assert!(matches!(refused, OpErr::Later(ortam_proto::SERVER_SHUTTING_DOWN, SHUTTING_DOWN_RETRY_SECS)));
    }

    /// While the server shuts down, a Start is refused before anything is done, to be asked for
    /// again, and no disk is evicted: each stays for its Sandbox's first Start once the server is back.
    #[tokio::test]
    async fn a_server_that_shuts_down_starts_nothing_and_keeps_its_disks() {
        let dir = tempfile::tempdir().unwrap();
        let (st, group) = test_node_state_with(dir.path());
        let id = Uuid::new_v4();
        let saved_as = Uuid::new_v4();
        test_disk(&st, id, "ubuntu-24.04-aaaaaaaaaaaa", Some(saved_as));
        st.write_journal(&SandboxJournal::idle_at(id, 1, 3)).unwrap();
        group.with(|s| s.calls.clear());
        st.shutdown.begin();

        let other = Uuid::new_v4();
        let (status, Json(body)) = api_start_sandbox(State(st.clone()), Json(start_of(other, 3))).await.unwrap_err();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let later: ortam_proto::NodeTryLater = serde_json::from_value(body).unwrap();
        assert_eq!((later.error.as_str(), later.retry_after_secs), (ortam_proto::SERVER_SHUTTING_DOWN, SHUTTING_DOWN_RETRY_SECS));
        assert!(st.read_journal(other).unwrap().is_none() && group.with(|s| s.calls.is_empty()), "nothing was done");

        let evict = || NodeEvictDisksReq {
            cluster_epoch: 1,
            barrier_token: None,
            disks: vec![EvictableDisk { sandbox_id: id, cluster_epoch: 1, generation: 3, restore_point_id: saved_as }],
            want_free_mib: i64::MAX,
            all_or_nothing: false,
        };
        let Json(kept) = api_evict_disks(State(st.clone()), Json(evict())).await.unwrap();
        assert!(kept.evicted.is_empty() && st.records.disk(id).unwrap().is_some());
        // Without the shutdown the same request gives the disk up.
        let st = NodeState { shutdown: Arc::default(), ..st };
        let Json(given_up) = api_evict_disks(State(st.clone()), Json(evict())).await.unwrap();
        assert_eq!(given_up.evicted, [id]);
    }

    /// The VMs a shutdown syncs: those running and those whose record is written, never one of a
    /// temporary file a write left behind.
    #[test]
    fn the_vms_launched_are_those_running_and_those_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let (running_id, booting_id) = (Uuid::new_v4(), Uuid::new_v4());
        let running = BTreeMap::from([(running_id, test_vm(running_id, "/run/a.sock".into(), 70_170))]);
        let write = |name: String, vm: &PersistedVm| std::fs::write(dir.path().join(name), serde_json::to_vec(vm).unwrap()).unwrap();
        write(format!("{booting_id}.json"), &test_vm(booting_id, "/run/b.sock".into(), 70_171));
        // Writes that did not get renamed: of an earlier run of the same Sandbox, and of a VM gone.
        write(format!("{booting_id}.json.0123.tmp"), &test_vm(booting_id, "/run/earlier.sock".into(), 70_172));
        let gone = Uuid::new_v4();
        write(format!("{gone}.json.4567.tmp"), &test_vm(gone, "/run/gone.sock".into(), 70_173));
        write(format!("{running_id}.json"), &test_vm(running_id, "/run/a.sock".into(), 70_170));
        let mut launched: Vec<(Uuid, String)> = vms_launched(&running, dir.path()).into_iter().map(|vm| (vm.sandbox_id, vm.vsock_socket)).collect();
        launched.sort();
        let mut expected = vec![(running_id, "/run/a.sock".to_owned()), (booting_id, "/run/b.sock".to_owned())];
        expected.sort();
        assert_eq!(launched, expected);
    }

    /// Whichever of the node's start and a `SIGTERM` comes first wins: after the signal the node
    /// never serves, and once it serves a signal is the drain's to handle.
    #[tokio::test]
    async fn a_sigterm_before_the_node_serves_keeps_it_from_serving() {
        let early = |phase| {
            let (tell, terminated) = tokio::sync::watch::channel(false);
            (EarlyTerm { phase: Arc::new(std::sync::atomic::AtomicU8::new(phase)), terminated }, tell)
        };
        let (ended, _tell) = early(ENDING);
        assert!(tokio::time::timeout(Duration::from_millis(200), terminated(ended)).await.is_err(), "it never serves");
        let (starting, tell) = early(STARTING);
        let phase = starting.phase.clone();
        let mut told = terminated(starting).await;
        assert_eq!(phase.load(Ordering::SeqCst), SERVING);
        tell.send_replace(true);
        assert!(told.wait_for(|t| *t).await.is_ok());
    }

    /// The upload itself ends once it stalls too, not only the requests to Control.
    #[tokio::test]
    async fn an_upload_that_does_not_end_is_dropped_once_it_stalls() {
        let dir = tempfile::tempdir().unwrap();
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let control = FakeControl::start(dir.path(), "", Some(silent.local_addr().unwrap())).await;
        let save = FakeSave::new(dir.path(), &control);
        let began = Instant::now();
        let err = save.upload("Stop", Duration::from_secs(2)).await.err().unwrap();
        assert!(format!("{err:#}").contains("the upload gave up: stalled"), "{err:#}");
        assert!(began.elapsed() < Duration::from_secs(6), "{err:#}");
        assert_eq!(control.asked(), ["objects from 0"]);
    }

    /// A save whose reads are all done goes on while its objects are stored, one by one, for many
    /// stall bounds: each object stored is progress (`upload_telling`, as the node's uploader
    /// tells its clock). The source here counts nothing, so only the stored objects do.
    #[tokio::test]
    async fn an_upload_whose_reads_are_done_goes_on_while_its_objects_are_stored() {
        let dir = tempfile::tempdir().unwrap();
        // Stores one PUT at a time, each in 400 ms.
        let one_at_a_time = Arc::new(tokio::sync::Mutex::new(()));
        let sink = axum::Router::new().fallback(move || {
            let one_at_a_time = one_at_a_time.clone();
            async move {
                let _turn = one_at_a_time.lock().await;
                tokio::time::sleep(Duration::from_millis(400)).await;
                StatusCode::OK
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, sink).await.unwrap() });
        let control = FakeControl::start(dir.path(), "", Some(sink_addr)).await;
        let save = FakeSave::new(dir.path(), &control);
        let stall = Duration::from_millis(900);
        let began = Instant::now();
        let saved = save.upload("Stop", stall).await;
        let took = began.elapsed();
        assert!(saved.is_ok(), "{:#}", saved.err().unwrap());
        assert!(took > stall * 2, "the objects were stored too fast to show it: {took:?}");
    }

    /// A source that reads one slot every `every`, and counts it for the save's clock.
    struct Trickle {
        source: Arc<ortam_storage::BlockDeviceSource>,
        every: Duration,
        moved: save_clock::Moved,
    }

    impl SlotSource for Trickle {
        fn slot_count(&self) -> u32 {
            self.source.slot_count()
        }
        fn read_slot(&self, slot: u32, buf: &mut ortam_storage::SlotBuf) -> Result<()> {
            std::thread::sleep(self.every);
            self.source.read_slot(slot, buf)?;
            self.moved.add(buf.len() as u64);
            Ok(())
        }
        fn done_with(&self, slot: u32) {
            self.source.done_with(slot)
        }
    }

    /// A save that keeps moving goes on for longer than its stall bound, many times over: it is
    /// bounded by its progress, not by a fixed time. Its ceiling still ends it.
    #[tokio::test]
    async fn an_upload_that_keeps_moving_outlasts_its_stall_bound_and_ends_at_its_ceiling() {
        let dir = tempfile::tempdir().unwrap();
        let control = FakeControl::start(dir.path(), "", None).await;
        let save = FakeSave::new(dir.path(), &control);
        let (stall, every) = (Duration::from_millis(600), Duration::from_millis(50));
        let clock = save_clock::SaveClock::with(tokio::time::Instant::now(), stall, Duration::from_secs(3600));
        let trickle = Arc::new(Trickle { source: save.source.clone(), every, moved: clock.moved().clone() });
        let began = Instant::now();
        let (up, _) = save.upload_from("Stop", clock, trickle).await.unwrap();
        assert!(began.elapsed() > stall * 3, "the save took {:?}, no longer than a few stall bounds", began.elapsed());
        assert_eq!(up.uploaded_pack.unwrap().chunk_count, SAVE_SLOTS);
        // The same upload under a ceiling it cannot meet ends there, however it moves.
        let clock = save_clock::SaveClock::with(tokio::time::Instant::now(), stall, stall * 2);
        let trickle = Arc::new(Trickle { source: save.source.clone(), every, moved: clock.moved().clone() });
        let err = save.upload_from("Stop", clock, trickle).await.err().unwrap();
        assert!(format!("{err:#}").contains("not finished within"), "{err:#}");
    }
}
