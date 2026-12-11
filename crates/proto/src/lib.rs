//! What the Ortam Bare-Metal binaries share:
//! 1. Control <-> Node (HTTP over mutual TLS) and Node <-> `ortam-ssh` (HTTP over a Unix socket) RPC types.
//! 2. Host <-> Guest binary-framed multiplexed AF_VSOCK protocol (`vsock` module).
//! 3. The two host-side rules every service follows: how a secret file must look
//!    (`secret_file`) and how the local Unix sockets are created (`local`).
//! 4. Which builds work together (`protocol`).
//! 5. The sizes Control admits by and nodes enforce (`sizing`).
//! 6. The names of the disks a VM has besides the Sandbox's own (`disks`).

pub mod disks;
pub mod local;
pub mod protocol;
pub mod secret_file;
pub mod sizing;
pub mod slots;
pub mod vsock;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

/// The unit a Sandbox disk is compared, stored and restored in: 1 MiB.
pub const GRANULE_BYTES: u64 = 1024 * 1024;
/// Chunks (granules) per object of the packs Control allocates now (ADR 0024). Each pack
/// records its own number, and everything that reads a pack takes it from there.
pub const DEFAULT_CHUNKS_PER_OBJECT: u32 = 8;
/// The most chunks an object of any pack holds: an object of 32 chunks stored raw is about
/// 32 MiB, well within what one GET reads.
pub const MAX_CHUNKS_PER_OBJECT: u32 = 32;
/// Chunks a save or restore has on their way at once, whatever the object size: 64, which is 8
/// objects of 8 chunks. A sealed object is held in memory until it is stored, so this, not the
/// object size alone, sets a transfer's memory.
pub const CHUNKS_IN_FLIGHT: u32 = 64;

/// Whether `chunks_per_object` is a number of chunks a pack's objects may hold.
pub fn valid_chunks_per_object(chunks_per_object: u32) -> bool {
    (1..=MAX_CHUNKS_PER_OBJECT).contains(&chunks_per_object)
}

/// Objects of `chunks_per_object` chunks a save has on their way at once, and the most upload
/// links Control signs in one answer for such a pack: [`CHUNKS_IN_FLIGHT`] worth, at least one.
pub const fn objects_in_flight(chunks_per_object: u32) -> usize {
    if chunks_per_object == 0 || chunks_per_object >= CHUNKS_IN_FLIGHT {
        1
    } else {
        (CHUNKS_IN_FLIGHT / chunks_per_object) as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryState {
    LocalDiskIntact,
    RollbackToRestorePoint,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedSandboxEntry {
    pub sandbox_id: Uuid,
    #[serde(default = "default_cluster_epoch")]
    pub cluster_epoch: i64,
    pub generation: i64,
    pub restore_point_id: Option<Uuid>,
    pub local_dirty: bool,
    /// What the disk holds of the volume group while no VM runs on it: the part of what the
    /// node does not report as free that a Start of this Sandbox there gets back. 0 while it
    /// starts, runs or stops.
    #[serde(default)]
    pub kept_mib: i64,
}

/// A local disk a node set aside in quarantine (ADR 0011), a volume `quar_<id>` with a record
/// (`quarantine/<id>.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantinedDiskReport {
    pub quarantine_id: Uuid,
    pub sandbox_id: Uuid,
    pub lv_name: String,
    pub size_bytes: u64,
    pub restore_epoch: i64,
    #[serde(default = "default_cluster_epoch")]
    pub source_epoch: i64,
    pub source_generation: i64,
    pub restore_point_id: Option<Uuid>,
    #[serde(default)]
    pub base_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeActivationReport {
    pub sandbox_id: Uuid,
    #[serde(default = "default_cluster_epoch")]
    pub cluster_epoch: i64,
    pub generation: i64,
    /// `"Starting"`, `"Running"`, or `"Stopping"`, from the node's journal and runtime.
    pub phase: String,
    #[serde(default)]
    pub vsock_socket: Option<String>,
    #[serde(default)]
    pub active_executions: u32,
    #[serde(default)]
    pub ssh_connected: bool,
    /// The restore point the running VM's disk still equals: nothing was written since the
    /// node captured it (ADR 0013). `None` when the node cannot show that.
    #[serde(default)]
    pub unwritten_since: Option<Uuid>,
    /// The newest `control_time` the node had received from Control before it put the report
    /// together: on Control's clock the report is no older than that, however long it then
    /// took. With `unwritten_since`, the disk was unwritten at least up to that moment.
    #[serde(default)]
    pub unwritten_at: Option<DateTime<Utc>>,
    /// What the running VM did in the minute before this report. `None` while the node has
    /// not watched it for a minute or cannot read its counters: nothing is known then, and
    /// Control must not take the Sandbox for unused.
    #[serde(default)]
    pub last_minute: Option<VmUsage>,
    /// While the node's Start of this activation is under way: the milliseconds since it last went
    /// forward (began a step or wrote to its new disk), right before the report was sent. A time
    /// on no clock, so that the node's and Control's need not agree. `None` from a node that does
    /// not report it.
    #[serde(default)]
    pub start_idle_ms: Option<u64>,
}

/// What a VM did in one minute, seen from the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmUsage {
    /// CPU time of the VM's process, all vCPUs together, in milliseconds.
    pub cpu_ms: u64,
    /// Bytes on the VM's network interface, sent and received.
    pub net_bytes: u64,
    /// Bytes the VM read from its disk.
    pub disk_read_bytes: u64,
    /// Bytes the VM wrote to its disk. Discards are not writes.
    pub disk_written_bytes: u64,
}

/// What a VM may do in a minute and still count as unused (ADR 0019): Control's settings,
/// the same for every Sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BusyAbove {
    pub cpu_ms_per_min: u64,
    pub net_bytes_per_min: u64,
    pub disk_read_bytes_per_min: u64,
    pub disk_written_bytes_per_min: u64,
}

impl VmUsage {
    /// Whether this minute was busier than an unused Sandbox's: one signal over its limit is
    /// enough.
    pub fn shows_use(&self, limits: BusyAbove) -> bool {
        self.cpu_ms > limits.cpu_ms_per_min
            || self.net_bytes > limits.net_bytes_per_min
            || self.disk_read_bytes > limits.disk_read_bytes_per_min
            || self.disk_written_bytes > limits.disk_written_bytes_per_min
    }
}

/// The most requests one node has open to Control's internal listener at the same time, its
/// heartbeat included. The node enforces it on itself; Control gives one source address twice
/// as many connections, so a node is never refused for its own load.
pub const NODE_MAX_INTERNAL_REQUESTS: usize = 16;

/// `ortam-node join`: the one request a node makes without a certificate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeJoinReq {
    /// The one-time token from `ortam-control node-token`. It names the node id.
    pub token: String,
    /// Certificate request for the key the node just created. Only its public key is used.
    pub csr_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeJoinResp {
    pub node_id: String,
    pub certificate_pem: String,
    pub ca_certificate_pem: String,
}

/// `ortam-node enrollment`: the address Control calls the asking node at, as enrolled
/// (`ortam-control node-token --rpc-addr`). Setup binds the node's RPC listener to it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeEnrollmentResp {
    pub node_id: String,
    pub rpc_addr: String,
}

/// Which start of the node process a report comes from, and which of that start's
/// measurements of its volume group it carries. A start is later than every start before it
/// (the node keeps the count in its state directory, not on its clock); a start hands out its
/// measurements in order, in heartbeats and in eviction answers. Control refuses a heartbeat of
/// an earlier start than one it has heard from, and one not later than a heartbeat it took,
/// whole; it records the space figures of the newest measurement.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceStamp {
    pub node_start: i64,
    pub seq: i64,
}

/// What stays free in a node's volume group whatever is admitted (ADR 0025, point 9).
pub const KEPT_FREE_MIB: i64 = 1024;

/// The room in a node's volume group that the disks starting, running or stopping there need
/// (ADR 0025, point 9): each disk, and for each save lane what it is or the largest disk,
/// whichever is more, and what stays free. `lane_mib` has one entry per lane, 0 for one that
/// is not made. A Start is admitted when this, with its disk among `disks_mib` and
/// `largest_disk_mib`, is at most the room the node reports for them (`free_disk_mib`).
pub fn disk_room_needed_mib(disks_mib: i64, largest_disk_mib: i64, lane_mib: &[i64]) -> i64 {
    let lanes: i64 = lane_mib.iter().map(|lane| (*lane).max(largest_disk_mib)).sum();
    disks_mib.saturating_add(lanes).saturating_add(KEPT_FREE_MIB)
}

/// The most disks a node deletes for one eviction request.
pub const MAX_EVICTIONS_PER_REQUEST: usize = 64;

/// A node's periodic report. Which node it is comes from its certificate, never from here.
/// What a node tells of its saves of running disks: those that have a lane, those that wait
/// for one, uploads Control has not named yet, and since the node started, saves refused by
/// reason and compares made.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SaveFigures {
    pub in_flight: u64,
    /// Of those, the ones that upload (after their last cut).
    pub uploading: u64,
    pub waiting: u64,
    pub longest_wait_ms: u64,
    pub pending: u64,
    pub not_converged: u64,
    pub untrusted: u64,
    pub audit: u64,
    pub compares: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeHeartbeatReq {
    pub ssh_host_pubkey: Option<String>,
    pub total_vcpus: i32,
    /// How many VMs the node can run at once: one network slot each.
    pub vm_slots: i32,
    pub total_ram_mib: i64,
    pub total_disk_mib: i64,
    pub free_ram_mib: i64,
    /// The node's volume group less everything but its save lanes and the disks that start, run
    /// or stop there: the room it has for them (ADR 0025, point 9).
    pub free_disk_mib: i64,
    /// Of each save lane, 0 for one that is not made.
    #[serde(default)]
    pub lane_mib: Vec<i64>,
    /// What is being wiped: room to come.
    #[serde(default)]
    pub wipe_debt_mib: i64,
    /// How long wiping all of it takes on drives that are not busy otherwise.
    #[serde(default)]
    pub wipe_eta_secs: i64,
    /// Why the wipe does not go on while there is something to wipe: `failed: ...` (a wipe of
    /// the last round failed; it is tried again) or `stalled: ...` (the wipe did nothing for two
    /// minutes).
    #[serde(default)]
    pub wipe_fault: Option<String>,
    /// What volumes of the group that are not the node's hold.
    #[serde(default)]
    pub foreign_disk_mib: i64,
    /// Why the node's storage is not whole: a drive missing or replaced, a self-test that
    /// failed. While it is set, nothing is placed on the node.
    #[serde(default)]
    pub storage_fault: Option<String>,
    /// The node's saves of running disks (ADR 0025, point 10).
    #[serde(default)]
    pub saves: SaveFigures,
    /// The group is a lab group (on loop files, tagged by the lab tools): not for production.
    #[serde(default)]
    pub lab_group: bool,
    /// Which node start the report is of, and when in that start it was put together: when
    /// `total_disk_mib`, `free_disk_mib`, `lane_mib`, `wipe_debt_mib` and `cached_sandboxes`
    /// were measured. Control refuses a report older than one it has (`SpaceStamp`).
    #[serde(default)]
    pub space_stamp: SpaceStamp,
    /// Every activation this node owns: `Starting`, `Running` or `Stopping`.
    #[serde(default)]
    pub activations: Vec<NodeActivationReport>,
    pub cached_sandboxes: Vec<CachedSandboxEntry>,
    /// Every quarantined disk on this node (ADR 0011).
    #[serde(default)]
    pub quarantined_disks: Vec<QuarantinedDiskReport>,
    /// Per Sandbox, the highest ended or tombstoned `(epoch, generation)` pair this node has
    /// recorded. Control uses it only to confirm that an activation owned by this node has
    /// ended; it never raises an epoch or generation from a node's report (ADR 0011).
    #[serde(default)]
    pub journal_ended_pairs: BTreeMap<Uuid, (i64, i64)>,
    /// The highest `cluster_epoch` this node has seen in a `NodeHeartbeatResp`.
    #[serde(default)]
    pub observed_cluster_epoch: i64,
    /// The latest `barrier_token` this node acknowledged, after it stopped its VMs and
    /// quarantined its disks.
    #[serde(default)]
    pub observed_barrier_token: Option<Uuid>,
    /// Revocations this node has enforced (`revocation_delivered = true`) since its last
    /// heartbeat.
    #[serde(default)]
    pub acked_revocation_ids: Vec<Uuid>,
    /// The node did what `NodeHeartbeatResp::quarantine_local_disks` asked, in full, since it
    /// last started: every VM stopped, every local Sandbox disk in quarantine.
    #[serde(default)]
    pub local_disks_quarantined: bool,
    /// The verified base images and kernels this node holds.
    #[serde(default)]
    pub bases: Vec<HeldBase>,
    /// Why the node cannot enforce its Sandbox network table, while it cannot. Its Sandboxes
    /// have no network meanwhile and it starts none.
    #[serde(default)]
    pub network_fault: Option<String>,
    /// The node could not ask its `ortam-ssh` which Sandboxes have an open session, so
    /// `ssh_connected` in this report says nothing. Control then counts every Sandbox on the
    /// node as in use.
    #[serde(default)]
    pub ssh_sessions_unknown: bool,
}

/// A base image or kernel a node holds, with the SHA-256 it verified the image against.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HeldBase {
    pub version: String,
    pub sha256: String,
}

/// A node asks where to download a base image it does not hold.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaseLinkReq {
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaseLinkResp {
    /// SHA-256 and size of the raw image, which the node checks while unpacking.
    pub sha256: String,
    pub size_bytes: u64,
    /// Short-lived GET link, signed by Control, to the zstd-compressed archive. Never logged.
    pub get_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SandboxDeleteCmd {
    pub sandbox_id: Uuid,
    /// Delete a local VM or cache only when its `(epoch, generation)` is at most
    /// `(max_epoch, max_generation)`.
    #[serde(default = "default_cluster_epoch")]
    pub max_epoch: i64,
    pub max_generation: i64,
    /// Stop the VM and keep the local disk and cache: for a VM of a stale generation whose
    /// Sandbox is still active.
    #[serde(default)]
    pub stop_vm_only: bool,
    /// Set only for Deleted Sandboxes. Without it the node refuses to delete a `local_dirty`
    /// disk.
    #[serde(default)]
    pub purge_dirty: bool,
    /// Stop the VM and move the local disk into quarantine instead of removing it. For a disk
    /// Control cannot prove it has a newer copy of elsewhere: one on a fenced node, or one of
    /// a Sandbox Control does not know.
    #[serde(default)]
    pub quarantine: bool,
    /// A cache purge: the disk goes only while its record says it is still saved as exactly this
    /// restore point (what the heartbeat that led to the purge reported).
    #[serde(default)]
    pub saved_as: Option<Uuid>,
}

impl SandboxDeleteCmd {
    /// Stop the VM and quarantine the disk, for a VM or disk at most `(max_epoch, max_generation)`.
    /// `stop_vm_only` is set too, so a node that does not act on `quarantine` still deletes
    /// nothing.
    pub fn quarantine(sandbox_id: Uuid, max_epoch: i64, max_generation: i64) -> Self {
        Self {
            sandbox_id,
            max_epoch,
            max_generation,
            stop_vm_only: true,
            purge_dirty: false,
            quarantine: true,
            saved_as: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeHeartbeatResp {
    pub ok: bool,
    /// The current restore epoch. Only Control decides it (ADR 0011).
    #[serde(default = "default_cluster_epoch")]
    pub cluster_epoch: i64,
    /// The current barrier token, replaced on every `mark-restored`.
    #[serde(default)]
    pub barrier_token: Option<Uuid>,
    /// True while Control holds the barrier after a restore.
    #[serde(default)]
    pub restore_barrier_active: bool,
    pub signed_host_cert: Option<String>,
    /// A renewed certificate for the node's enrolled key, when the one it presented is close
    /// to expiry.
    #[serde(default)]
    pub node_certificate_pem: Option<String>,
    /// Revoked keys the node must enforce. Each carries its `revocation_id`, so the node can
    /// retry and acknowledge it.
    pub revoked_keys: Vec<RevokedSshKey>,
    /// The node enrolled again after it was fenced or revoked: it must stop every VM and move
    /// every local Sandbox disk into quarantine, as on a restore fence, and say so in
    /// `NodeHeartbeatReq::local_disks_quarantined`, before it is given work again.
    #[serde(default)]
    pub quarantine_local_disks: bool,
    /// Cleanup commands for Deleted Sandboxes and for fenced or stale activations.
    #[serde(default)]
    pub delete_sandboxes: Vec<SandboxDeleteCmd>,
    /// Quarantined disks to remove: an operator discarded them or their Sandbox is Deleted.
    #[serde(default)]
    pub discard_quarantine_ids: Vec<Uuid>,
    /// Control's database clock when it began handling this heartbeat. The node echoes it as
    /// `NodeActivationReport::unwritten_at`.
    #[serde(default)]
    pub control_time: Option<DateTime<Utc>>,
    /// The base image new Sandboxes are created from; a node that lacks it downloads it ahead
    /// of the first Start.
    #[serde(default)]
    pub default_base: Option<String>,
    /// The kernel new Sandboxes boot; a node that lacks it downloads it ahead of the first
    /// Start.
    #[serde(default)]
    pub default_kernel: Option<String>,
    /// Held base images and kernels whose archive garbage collection has deleted: nothing can
    /// use them any more, so the node removes its copies.
    #[serde(default)]
    pub drop_bases: Vec<String>,
    /// The `rpc_addr` (`host:port`) of every server Control may call: enrolled and not revoked,
    /// or holding a join token that is open. A node keeps its Sandboxes from reaching these: from
    /// a Sandbox, a connection there comes from the node's own address and would take what that
    /// server allows the node.
    #[serde(default)]
    pub cluster_endpoints: Vec<String>,
}

fn default_cluster_epoch() -> i64 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokedSshKey {
    pub revocation_id: Uuid,
    pub sandbox_id: Uuid,
    pub key_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeSshReq {
    pub sandbox_id: Uuid,
    pub key_fingerprint: Option<String>,
}

/// Delivery of the revocation and the end of the guest's processes are reported separately:
/// root in the guest can resist `cgroup.kill`. `processes_ended` is true only when every
/// guest confirmed that the revoked connection's cgroup was empty; false also covers "not
/// confirmed in time".
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeSshResp {
    pub revoked_connections: usize,
    pub revocation_delivered: bool,
    pub processes_ended: bool,
}

/// Where an encrypted, compressed manifest lies in object storage, with a short-lived GET link
/// signed by Control. Nodes hold no object-storage credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestRef {
    pub manifest_id: Uuid,
    pub s3_key: String,
    /// Never logged or written to receipts.
    pub get_url: String,
    /// The size of the disk it describes.
    pub disk_bytes: u64,
    pub sha256_hex: String,
    pub size_bytes: u64,
    /// The 32-byte AES-256 key as 64 hex characters.
    pub key_hex: String,
}

/// A short-lived create-only upload link signed by Control (`If-None-Match: *` is among the
/// signed headers). Never logged or written to receipts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresignedUploadLink {
    pub object_index: u32,
    pub key: String,
    pub put_url: String,
    /// Signed headers the uploader must send exactly as given.
    #[serde(default)]
    pub required_headers: BTreeMap<String, String>,
    pub expires_at: DateTime<Utc>,
    /// The link's lifetime in seconds from when it was signed. A node counts it on its own
    /// monotonic clock from when it asked, and so never compares wall clocks across hosts. 0 when
    /// the signer did not say: `expires_at` is then all there is.
    #[serde(default)]
    pub ttl_secs: u64,
}

/// The most download links Control signs in one answer.
pub const RESTORE_LINKS_PER_REQUEST: usize = 32;

/// A node asks for create-only PUT links for consecutive objects it has sealed, of a pack upload
/// Control allocated: one link per entry of `sizes`, which uploads one body of exactly that
/// many bytes. Control checks the node, the activation or snapshot, the generation, `op_id`, the
/// upload's state, its cap on objects and the sizes, and never signs a path the caller supplies.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresignUploadBatchReq {
    pub sandbox_id: Uuid,
    pub generation: i64,
    pub op_id: Uuid,
    pub pack_id: Uuid,
    pub first_object_index: u32,
    pub sizes: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresignUploadBatchResp {
    pub links: Vec<PresignedUploadLink>,
}

/// A node asks for the create-only PUT link of a manifest Control allocated once it has sealed
/// the manifest: the link uploads one body of `size_bytes`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresignManifestPutReq {
    pub sandbox_id: Uuid,
    pub generation: i64,
    pub op_id: Uuid,
    pub manifest_id: Uuid,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresignManifestPutResp {
    pub link: PresignedUploadLink,
}

/// What a node reports for one uploaded pack object. Control checks the stored size and
/// content hash in object storage itself before it commits: a 412 on a retried upload proves
/// nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadedObjectDigest {
    pub object_index: u32,
    pub size_bytes: u64,
    pub sha256_hex: String,
    pub md5_hex: String,
}

/// What a node reports for an uploaded manifest. The manifest itself is never included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadedManifestStats {
    pub size_bytes: u64,
    pub sha256_hex: String,
    pub md5_hex: String,
}

/// The key of a pack.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackKey {
    pub pack_id: Uuid,
    /// The 32-byte AES-256 key as 64 hex characters.
    pub key_hex: String,
}

/// An object of a pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackObject {
    pub pack_id: Uuid,
    pub object_index: u32,
}

/// A node that restores a disk for a Start asks for GET links for the next objects it needs, at
/// most [`RESTORE_LINKS_PER_REQUEST`]. Control signs only objects of packs the restore point of
/// that Start refers to, while the Start is under way on that node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresignRestoreReq {
    pub sandbox_id: Uuid,
    pub cluster_epoch: i64,
    pub generation: i64,
    pub restore_point_id: Uuid,
    pub objects: Vec<PackObject>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresignRestoreResp {
    /// One short-lived link per object asked for, in the same order. Never logged.
    pub get_urls: Vec<String>,
    /// The links' lifetime in seconds, from when they were signed.
    pub ttl_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeStartSandboxReq {
    pub sandbox_id: Uuid,
    pub generation: i64,
    /// Control's current `cluster_epoch`. A node stores the highest epoch it has seen, with
    /// the latest `barrier_token` seen for it, and refuses a Start from before a restore.
    #[serde(default)]
    pub cluster_epoch: i64,
    /// Control's current `barrier_token`. It fences a delayed Start even when repeated
    /// restores from the same backup arrive at the same epoch number.
    #[serde(default)]
    pub barrier_token: Option<Uuid>,
    /// The generation of the local disk Control expects this node to still hold. The node
    /// boots from that disk when it holds it at this generation with nothing in it that is
    /// newer than `restore_point_id`; otherwise it restores from object storage.
    #[serde(default)]
    pub expected_cache_generation: Option<i64>,
    /// The local disk is newer than object storage (`local_ahead_of_s3`): the node must hold
    /// `expected_cache_generation` and must not restore over it from older packs.
    #[serde(default)]
    pub must_use_local_cache: bool,
    pub vcpus: i32,
    pub ram_mib: i32,
    pub disk_gib: i32,
    pub base_version: String,
    /// The registered SHA-256 of that base image. The node refuses to start from a local copy
    /// recorded under another hash.
    pub base_sha256: String,
    /// The kernel the VM boots, with its registered SHA-256. The node downloads a kernel it
    /// does not hold and refuses a local copy recorded under another hash.
    pub kernel_version: String,
    pub kernel_sha256: String,
    pub isolated: bool,
    /// The manifest for a cold restore, by reference: the node downloads it.
    pub restore_manifest: Option<ManifestRef>,
    /// Keys of exactly the packs `restore_manifest` refers to. The node asks for links to
    /// their objects as it restores (`PresignRestoreReq`).
    pub pack_keys: Vec<PackKey>,
    pub restore_point_id: Option<Uuid>,
    /// Restore points Control committed that this node's clean disk of the Sandbox may be saved
    /// as: the last of a run of it on this node, and the one the node last reported. Such a disk
    /// holds nothing storage lacks, and a cold Start replaces it. A disk saved as any other restore
    /// point than these or `restore_point_id` is not replaced.
    #[serde(default)]
    pub replaceable_saved_as: Vec<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeStartSandboxResp {
    pub ok: bool,
    pub restored_from_s3: bool,
    pub restore_ms: u64,
    pub boot_ms: u64,
    pub vsock_socket: String,
}

/// A stopped Sandbox's local disk that Control found to be only a cache: the Sandbox is saved
/// in object storage as `restore_point_id` and nothing newer exists anywhere.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvictableDisk {
    pub sandbox_id: Uuid,
    pub cluster_epoch: i64,
    pub generation: i64,
    pub restore_point_id: Uuid,
}

/// Control asks a node to make room in its volume group: give up the named disks, in this
/// order, until its free room and the room being wiped come to `want_free_mib`. The node gives
/// up a disk only when its own record agrees with what Control names, none once there is the
/// room, and at most `MAX_EVICTIONS_PER_REQUEST`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeEvictDisksReq {
    pub cluster_epoch: i64,
    pub barrier_token: Option<Uuid>,
    pub disks: Vec<EvictableDisk>,
    pub want_free_mib: i64,
    /// The caller has no use for less than `want_free_mib`: give up nothing when giving up
    /// every disk still named could not make it.
    pub all_or_nothing: bool,
}

/// What the node gave up, and the group as it is afterwards.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeEvictDisksResp {
    pub evicted: Vec<Uuid>,
    pub total_disk_mib: i64,
    pub free_disk_mib: i64,
    pub lane_mib: Vec<i64>,
    pub wipe_debt_mib: i64,
    pub space_stamp: SpaceStamp,
}

/// A node's `503` to a Start or a promote: what it needs is not there yet, for about
/// `retry_after_secs` more, which Control passes on as `Retry-After`. `error` says why:
/// [`SPACE_BEING_CLEARED`], [`DISK_BEING_SETTLED`], [`CLUSTER_ENDPOINTS_NOT_KNOWN`],
/// [`SERVER_SHUTTING_DOWN`] or [`RESTORE_STALLED`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeTryLater {
    pub error: String,
    pub retry_after_secs: u64,
}

/// The room is still being wiped (5 to 600 s, the node's estimate).
pub const SPACE_BEING_CLEARED: &str = "space_being_cleared";
/// A disk of the Sandbox that only Control can tell redundant or not sits where the Start would
/// put its disk: Control decides about it on the node's next report (ADR 0025, point 9).
pub const DISK_BEING_SETTLED: &str = "disk_being_settled";
/// The node does not know the cluster's endpoints yet, so it cannot keep a Sandbox from them:
/// a Start of a Sandbox with a network waits for Control's first answer to the node.
pub const CLUSTER_ENDPOINTS_NOT_KNOWN: &str = "cluster_endpoints_not_known";
/// The restore wrote nothing for [`PROGRESS_STALL_SECS`] (object storage, or Control's links to
/// it, did not come): the node gave the unfinished disk up, and nothing of the Start is left.
pub const RESTORE_STALLED: &str = "restore_stalled";

/// The server shuts down: its node stops its Sandboxes and starts none.
pub const SERVER_SHUTTING_DOWN: &str = "server_shutting_down";

/// A node whose server shuts down asks Control to stop its Sandboxes (`/internal/v1/nodes/shutdown`),
/// again and again, all under one id for this shutdown.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeShutdownReq {
    pub shutdown_id: Uuid,
}

/// Control's answer to a node whose server shuts down (`/internal/v1/nodes/shutdown`): it stops
/// every Sandbox that runs there, and `unsettled` of the node's Sandboxes are still `Starting`,
/// `Running` or `Stopping`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeShutdownResp {
    pub unsettled: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeStopSandboxReq {
    pub sandbox_id: Uuid,
    pub generation: i64,
    pub op_id: Uuid,
    #[serde(default)]
    pub cluster_epoch: i64,
    #[serde(default)]
    pub barrier_token: Option<Uuid>,
    pub base_version: String,
    /// The registered SHA-256 of that base image, which the manifest of the save names.
    pub base_sha256: String,
    /// The previously published manifest, which the node downloads and verifies.
    pub prev_manifest: Option<ManifestRef>,
    pub prev_restore_point_id: Option<Uuid>,
    /// The restore point and manifest id Control commits if this Stop's upload succeeds
    /// (binds `pub_lv`).
    pub target_restore_point_id: Uuid,
    /// The manifest's AES-256-GCM key, chosen by Control. The node asks for its upload link
    /// once the manifest is sealed (`PresignManifestPutReq`).
    pub target_manifest_key_hex: String,
    /// The pack's id and AES-256-GCM key, chosen by Control. The node asks for upload links as
    /// it seals objects (`PresignUploadBatchReq`).
    pub target_pack_id: Uuid,
    pub target_pack_key_hex: String,
    /// The chunks each object of that pack holds, chosen by Control: the node seals by it and
    /// records it in the pack's entry of the manifest.
    pub target_pack_chunks_per_object: u32,
    /// An idle auto-stop: the node stops the VM only if it is still unused when the Stop gets
    /// to it, and answers with an `idle_refusal` otherwise. `None` for a Stop someone asked for.
    pub only_if_idle: Option<IdleStop>,
}

/// What an idle Stop was decided on (ADR 0019). Both times are on Control's clock, the one it
/// sends the node in every heartbeat answer (`control_time`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdleStop {
    pub busy_above: BusyAbove,
    /// When Control received the node report the decision was made on.
    pub report_at: DateTime<Utc>,
    /// When Control decided: the Sandbox has been `Stopping` since then.
    pub decided_at: DateTime<Utc>,
}

/// Why a node did not carry out an idle Stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdleStopRefusal {
    /// The VM runs on: it was in use, its use could not be read, or the Stop came too late.
    InUse,
    /// No VM of the Sandbox runs on the node.
    NoVm,
}

/// An idle Stop the node checks later than this after its report is refused: the node's
/// reading covers one minute, and so must also hold everything since that report.
pub const IDLE_STOP_MAX_REPORT_AGE_MS: i64 = 45_000;
/// An idle Stop the node checks later than this after Control decided is refused. It is under
/// the 15 s after which a heartbeat that still shows the VM running puts a `Stopping` Sandbox
/// back to `Running`, so no login or Execution can have been let in meanwhile.
pub const IDLE_STOP_MAX_DECISION_AGE_MS: i64 = 10_000;

/// What a node reports after uploading a pack. It never reports a path or a key; Control
/// verifies the objects in storage itself.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadedPackStats {
    pub chunk_count: u32,
    pub object_count: u32,
    pub packed_bytes: u64,
    /// Per-object sizes and digests, which Control compares with what object storage holds.
    #[serde(default)]
    pub objects: Vec<UploadedObjectDigest>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeStopSandboxResp {
    pub ok: bool,
    /// An idle Stop (`only_if_idle`) that the node did not carry out, and why. Nothing was
    /// stopped or saved.
    pub idle_refusal: Option<IdleStopRefusal>,
    pub sync_ok: bool,
    pub final_uploaded: bool,
    pub captured_at: Option<DateTime<Utc>>,
    pub new_manifest_stats: Option<UploadedManifestStats>,
    pub new_pack_stats: Option<UploadedPackStats>,
    pub error: Option<String>,
}

/// Control waits this long for a node's answer to a save (a Stop, a Snapshot, an autosave, a
/// save of a stopped disk, a promote), and no longer once the node is unreachable. A node gives
/// a save up once it has moved nothing for [`PROGRESS_STALL_SECS`] while it works, and at the
/// latest [`PROGRESS_CEILING_SECS`] after it was asked for: a minute before this, so it never
/// finishes a save that Control has already written off (ADR 0027).
pub const SAVE_RPC_TIMEOUT_SECS: u64 = PROGRESS_CEILING_SECS + 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeSnapshotReq {
    pub sandbox_id: Uuid,
    pub snapshot_id: Uuid,
    /// Periodic autosave (ADR 0013): needs a running VM, at most one in flight per Sandbox,
    /// answers `unchanged` without uploading when no chunk differs from the last save, and is
    /// cancelled by a Stop, Snapshot or Delete for the same Sandbox.
    pub autosave: bool,
    /// The generation of the disk: the running activation's, or the one a stopped disk ahead
    /// of storage last ran as.
    pub generation: i64,
    /// The generation Control holds the Sandbox at. A stopped disk that is saved is recorded at
    /// it: a Start refused after that disk ran raised it, and the disk is then the Sandbox's
    /// cache at Control's generation (warm, evictable, and removed by a heartbeat once moved).
    pub authoritative_generation: i64,
    #[serde(default)]
    pub cluster_epoch: i64,
    #[serde(default)]
    pub barrier_token: Option<Uuid>,
    pub base_version: String,
    /// The registered SHA-256 of that base image, which the manifest of the save names.
    pub base_sha256: String,
    pub prev_manifest: Option<ManifestRef>,
    pub prev_restore_point_id: Option<Uuid>,
    /// The restore point and manifest id Control commits for this Snapshot (binds `pub_lv`).
    pub target_restore_point_id: Uuid,
    /// The manifest's AES-256-GCM key, chosen by Control. The node asks for its upload link
    /// once the manifest is sealed (`PresignManifestPutReq`).
    pub target_manifest_key_hex: String,
    /// The pack's id and AES-256-GCM key, chosen by Control. The node asks for upload links as
    /// it seals objects (`PresignUploadBatchReq`).
    pub target_pack_id: Uuid,
    pub target_pack_key_hex: String,
    /// The chunks each object of that pack holds, chosen by Control: the node seals by it and
    /// records it in the pack's entry of the manifest.
    pub target_pack_chunks_per_object: u32,
    /// When the Sandbox's saved state was last known current: the newest of its restore point's
    /// capture, its last autosave that found nothing changed, and its run's start. An autosave
    /// whose Sandbox's is the oldest gets the next lane after the Snapshots (ADR 0025, point 7).
    /// `None`: not known, the oldest.
    pub current_as_of: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeSnapshotResp {
    pub ok: bool,
    /// The longest any cut of the save held the disk's writes.
    pub pause_ms: u64,
    /// Cuts the save made.
    #[serde(default)]
    pub rounds: u32,
    /// Bytes the save wrote to its lane.
    #[serde(default)]
    pub staged_bytes: u64,
    /// How long the save waited for a lane.
    #[serde(default)]
    pub queued_ms: u64,
    /// The save read the whole disk to compare it with what it builds on.
    #[serde(default)]
    pub compared: bool,
    pub captured_at: DateTime<Utc>,
    pub manifest_stats: Option<UploadedManifestStats>,
    pub new_pack_stats: Option<UploadedPackStats>,
    /// Autosave only: no chunk differs from the last save, so nothing was uploaded.
    pub unchanged: bool,
    /// False when the node compared against the base image and uploaded everything.
    pub incremental: bool,
    /// What differs from the last save, or from the base image when not `incremental`: bytes of
    /// disk, whole 1 MiB blocks, before compression. Zeroed blocks count.
    pub changed_bytes: u64,
    /// Time spent reading, encrypting and uploading the pack and the manifest.
    pub upload_ms: u64,
    /// The whole call on the node, from request to answer.
    pub node_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeDeleteSandboxReq {
    pub sandbox_id: Uuid,
    /// With `max_generation` set, the VM and disk are deleted only if the local activation's
    /// `(epoch, generation)` is at most `(max_epoch, max_generation)`.
    #[serde(default)]
    pub max_epoch: Option<i64>,
    #[serde(default)]
    pub max_generation: Option<i64>,
    /// A pair to record as a tombstone even for an unconditional delete (`max_generation` is
    /// `None`), so that a delayed Start is refused.
    #[serde(default)]
    pub tombstone_epoch: Option<i64>,
    #[serde(default)]
    pub tombstone_generation: Option<i64>,
    #[serde(default)]
    pub purge_dirty: bool,
    /// Control's current `(cluster_epoch, barrier_token)` (ADR 0011).
    #[serde(default)]
    pub cluster_epoch: i64,
    #[serde(default)]
    pub barrier_token: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeDeleteSandboxResp {
    pub ok: bool,
    pub vm_stopped: bool,
    pub lv_removed: bool,
}

/// An operator's Promote, sent to the node that holds the quarantined disk (ADR 0011). The
/// node takes a thin snapshot of the disk, reads from that, and uploads a complete delta
/// against the base image through Control's create-only links.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodePromoteQuarantineReq {
    pub quarantine_id: Uuid,
    pub sandbox_id: Uuid,
    pub cluster_epoch: i64,
    pub barrier_token: Option<Uuid>,
    pub generation: i64,
    pub op_id: Uuid,
    pub base_version: String,
    /// The registered SHA-256 of that base image, which the manifest of the save names.
    pub base_sha256: String,
    pub target_restore_point_id: Uuid,
    pub target_manifest_key_hex: String,
    pub target_pack_id: Uuid,
    pub target_pack_key_hex: String,
    /// The chunks each object of that pack holds, chosen by Control: the node seals by it and
    /// records it in the pack's entry of the manifest.
    pub target_pack_chunks_per_object: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodePromoteQuarantineResp {
    pub ok: bool,
    pub captured_at: DateTime<Utc>,
    pub manifest_stats: Option<UploadedManifestStats>,
    pub new_pack_stats: Option<UploadedPackStats>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeDiscardQuarantineReq {
    pub quarantine_id: Uuid,
    pub cluster_epoch: i64,
    pub barrier_token: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeDiscardQuarantineResp {
    pub ok: bool,
    pub removed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeExecReq {
    pub exec_id: Uuid,
    pub sandbox_id: Uuid,
    /// The activation's `(cluster_epoch, generation)`, which must match the VM running on the
    /// node.
    #[serde(default = "default_cluster_epoch")]
    pub cluster_epoch: i64,
    #[serde(default)]
    pub barrier_token: Option<Uuid>,
    pub generation: i64,
    pub argv: Vec<String>,
    pub cwd: String,
    pub env: BTreeMap<String, String>,
    pub stdin_b64: Option<String>,
    pub timeout_secs: Option<u64>,
}

/// Control asks the node to kill a running Execution's process group. The Execution's id is in
/// the path; the rest fences the request to the activation it runs in.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeExecCancelReq {
    pub sandbox_id: Uuid,
    pub cluster_epoch: i64,
    pub barrier_token: Option<Uuid>,
    pub generation: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeExecStatusResp {
    pub exec_id: Uuid,
    pub finished: bool,
    pub outcome: Option<String>,
    pub exit_code: Option<i32>,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshAuthorizeReq {
    pub sandbox_id: Uuid,
    pub key_fingerprint: String,
    pub public_key: String,
}

/// Starts and saves are bounded by their progress, not by time (ADR 0027). A node fails a
/// restore that writes nothing to the new disk for this long, and answers [`RESTORE_STALLED`];
/// and a save that moves nothing for this long while it works. Two whole attempts of one request
/// to object storage (60 s each) and the wait between them, so one connection that hangs does not
/// stop a restore or a save that goes on.
pub const PROGRESS_STALL_SECS: u64 = 150;
/// Control waits for a node's answer to a Start at least this long, and after that while the
/// node's reports show the Start going forward within [`START_SILENT_SECS`] (a node that does
/// not report progress gets this long and no more).
pub const START_WAIT_LEAST_SECS: u64 = 300;
/// How old the last progress of a Start may be before Control stops waiting for it: the node's
/// own bound ([`PROGRESS_STALL_SECS`]) and the steps of a Start that write nothing (the wait for
/// wipes, 120 s; the boot, up to 140 s) fit in it, with a heartbeat that comes late.
pub const START_SILENT_SECS: u64 = 240;
/// The longest a Start or a save goes on, whatever its progress: Control waits no longer for a
/// node's answer to a Start, and a node gives a save up this long after it was asked for
/// ([`SAVE_RPC_TIMEOUT_SECS`]). 200 GiB of data that does not compress at 1 Gbit/s fit in it.
pub const PROGRESS_CEILING_SECS: u64 = 3600;
/// Control stops waiting for a Start this long after it was asked, at the latest:
/// [`PROGRESS_CEILING_SECS`], and time for
/// what it does before it sends the Start (eviction, other servers); its wait for the node ends
/// by then whatever those took. An SSH login to a Stopped Sandbox waits for that Start, so
/// `ortam-ssh` and its node wait this long and a little more (`local::SSH_AUTHORIZE_LIMIT`).
pub const START_ANSWERED_WITHIN_SECS: u64 = PROGRESS_CEILING_SECS + 600;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshAuthorizeResp {
    pub allowed: bool,
    pub reason: Option<String>,
    /// Set when `allowed`: the Sandbox runs on the node that asked.
    pub vsock_socket: Option<String>,
    pub restored_from_backup_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshVerifySessionReq {
    pub sandbox_id: Uuid,
    pub key_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshVerifySessionResp {
    pub valid: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_room_running_disks_need_has_the_lanes_made_for_the_largest() {
        let gib = 1024;
        // Two disks of 20 GiB and none of the lanes made: each lane is to be one of 20 GiB.
        assert_eq!(disk_room_needed_mib(40 * gib, 20 * gib, &[0, 0]), 80 * gib + KEPT_FREE_MIB);
        // A lane that is larger than any disk needs counts as it is.
        assert_eq!(disk_room_needed_mib(40 * gib, 20 * gib, &[50 * gib, 0]), 110 * gib + KEPT_FREE_MIB);
        // Nothing runs: what stays free, and the lanes as they are.
        assert_eq!(disk_room_needed_mib(0, 0, &[0, 0]), KEPT_FREE_MIB);
        assert_eq!(disk_room_needed_mib(0, 0, &[]), KEPT_FREE_MIB);
    }

    #[test]
    fn a_quarantine_command_never_allows_a_delete() {
        let cmd = SandboxDeleteCmd::quarantine(Uuid::nil(), 3, 9);
        assert!(cmd.quarantine);
        // A node that did not act on `quarantine` would stop the VM and keep the disk.
        assert!(cmd.stop_vm_only && !cmd.purge_dirty);
        assert_eq!((cmd.max_epoch, cmd.max_generation), (3, 9));
        // A command without the field asks for no quarantine.
        let plain: SandboxDeleteCmd = serde_json::from_str(
            r#"{"sandbox_id":"00000000-0000-0000-0000-000000000000","max_generation":1}"#,
        )
        .unwrap();
        assert!(!plain.quarantine);
    }
}
