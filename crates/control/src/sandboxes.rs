//! Transactional Sandbox lifecycle (Create, Get, Start, Stop, Delete) built on the
//! `activations` lease model (ADR 0008): PostgreSQL enforces at most one live activation per
//! Sandbox via `idx_activations_one_live_per_sandbox`, Control allocates immutable pack keys &
//! paths before Stop RPC (Decision 2), and Start/Stop run detached from HTTP disconnects (#5).

use crate::durable::OffServer;
use crate::cluster_ca::CallingNode;
use crate::auth::{Caller, OwnedSandbox};
use crate::autosave::BEHIND_AFTER_INTERVALS;
use crate::capacity::{self, Shortfall};
use crate::idle::MIN_IDLE_STOP_SECS;
use crate::ssh_access::push_ssh_revocation;
use crate::idempotency::CreateId;
use crate::state::{
    ApiErr, ControlState, JsonBody, RpcError, allocate_manifest_tx, allocate_pack_tx, api_err, api_err_host,
    base_ref_tx, gib_bytes, lock_shared_cluster_tx, mark_manifest_abandoned_tx, mark_pack_retired_tx, pin_packs_tx,
    record_restore_point_tx, release_owner_refs_tx, resolve_size, try_later, with_retry_after,
};
use axum::{
    Extension, Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse as _, Response},
};
use chrono::{DateTime, Utc};
use ortam_proto::{
    CachedSandboxEntry, HeldBase, IdleStopRefusal, NodeDeleteSandboxReq, NodeDeleteSandboxResp, NodeStartSandboxReq, NodeStartSandboxResp,
    NodeStopSandboxReq, NodeStopSandboxResp, PresignManifestPutReq, PresignManifestPutResp, PresignRestoreReq,
    PresignRestoreResp, PresignUploadBatchReq, PresignUploadBatchResp, RESTORE_LINKS_PER_REQUEST,
    protocol::SAVES_BY_PROGRESS,
    sizing::{LARGEST_DISK_GIB_ALLOWED, LARGEST_DISK_GIB_SAVED_BY_TIME, vm_memory_max_mib},
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;
use tracing::warn;
use uuid::Uuid;

/// A `Starting` activation that its node no longer reports is closed once it is this old (a node
/// that reports it keeps it fresh). Longer than Control waits for a node that reports no progress
/// (`START_WAIT_LEAST_SECS`), so that it is not closed while that wait goes on.
pub const STALE_STARTING_SECS: i64 = (ortam_proto::START_WAIT_LEAST_SECS as i64) + 60;

/// A Sandbox's state (docs/contract.md, "Sandbox lifecycle").
#[derive(utoipa::ToSchema)]
pub enum SandboxState {
    Stopped,
    Starting,
    Running,
    Stopping,
    Lost,
    Deleted,
}

/// Whether the Sandbox's newest data is in object storage: `current`, `saving` while a save
/// runs, or `failed` when the last save at Stop failed.
#[derive(utoipa::ToSchema)]
#[schema(rename_all = "lowercase")]
pub enum SaveStatus {
    Current,
    Saving,
    Failed,
}

/// What starting a `Lost` Sandbox would start it from: `local_disk_intact` (its own disk on its
/// server) or `rollback_to_restore_point`.
#[derive(utoipa::ToSchema)]
#[schema(rename_all = "snake_case")]
pub enum RecoveryState {
    LocalDiskIntact,
    RollbackToRestorePoint,
}

/// Why a Sandbox's last run ended: `stopped` on request, `idle` by idle auto-stop,
/// `server_shutdown` when its server shut down, `vm_lost` when its VM ended without a Stop.
#[derive(utoipa::ToSchema)]
#[schema(rename_all = "snake_case")]
pub enum StopReason {
    Stopped,
    Idle,
    ServerShutdown,
    VmLost,
}

/// A Sandbox's compute size: `small` is 2 vCPUs and 2 GiB of memory, `medium` 2 vCPUs and 4 GiB,
/// `large` 4 vCPUs and 8 GiB. `small` is for work without an editor (an agent, builds, tests),
/// `medium` for VS Code, `large` for VS Code with an agent beside it.
#[derive(utoipa::ToSchema)]
#[schema(rename_all = "lowercase")]
pub enum Size {
    Small,
    Medium,
    Large,
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateSandboxReq {
    /// Left out or `null`, Ortam picks one (`sandbox-<8 hex digits>`). One DNS label, not
    /// reading as an id.
    #[serde(default)]
    #[schema(pattern = "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")]
    pub name: Option<String>,
    #[serde(default = "default_size")]
    #[schema(value_type = Size, default = "medium")]
    pub size: String,
    /// The disk, in GiB. Left out or `null`: the Snapshot's disk, or without a Snapshot the
    /// cluster's default. At least 10 and the base image's size, at most the cluster's largest;
    /// never smaller than the Snapshot's disk.
    #[serde(default)]
    #[schema(minimum = 10, maximum = 100)]
    pub disk_gib: Option<i32>,
    /// Start from this Snapshot's disk; left out, from the default base image.
    #[serde(default)]
    pub snapshot_id: Option<Uuid>,
    /// `true`: no network interface, for life.
    #[serde(default)]
    #[schema(default = false)]
    pub isolated: bool,
    /// `true`: Delete is refused until it is cleared.
    #[serde(default)]
    #[schema(default = false)]
    pub protected: bool,
    /// Seconds of idleness before auto-stop, at least 60. Left out: the cluster default.
    /// `null`: never stopped for being idle.
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<i32>, minimum = 60)]
    pub idle_stop_secs: Option<Option<i32>>,
}
fn default_size() -> String {
    ortam_proto::sizing::DEFAULT_SIZE.name.into()
}

/// Tells a field that is present, `null` included, from one that was left out.
fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

fn checked_idle_stop_secs(secs: Option<i32>) -> Result<Option<i32>, ApiErr> {
    match secs {
        Some(s) if s < MIN_IDLE_STOP_SECS => Err(api_err(
            StatusCode::BAD_REQUEST,
            format!("idle_stop_secs must be at least {MIN_IDLE_STOP_SECS}, or null to never stop the Sandbox for being idle"),
        )),
        secs => Ok(secs),
    }
}

/// A Sandbox name is one DNS label, because `ssh <name>.ortam` uses it as a host name: 1 to 63
/// lowercase letters, digits and `-`, with a letter or digit at both ends. A name that reads
/// as an id is refused, since an id is accepted wherever a name is.
pub fn validate_sandbox_name(name: &str) -> Result<(), ApiErr> {
    let edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let bytes = name.as_bytes();
    let label = (1..=63).contains(&bytes.len())
        && edge(bytes[0])
        && edge(bytes[bytes.len() - 1])
        && bytes.iter().all(|&b| edge(b) || b == b'-');
    if !label {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "name must be 1 to 63 lowercase letters, digits and '-', starting and ending with a letter or digit",
        ));
    }
    if Uuid::parse_str(name).is_ok() {
        return Err(api_err(StatusCode::BAD_REQUEST, "name must not read as an id"));
    }
    Ok(())
}

/// How many names Create picks before it gives up, when each one it picked is taken.
pub const GENERATED_NAME_PICKS: usize = 4;

/// A name for a Sandbox that was created without one: `sandbox-<8 hex digits>`.
pub fn generated_name() -> String {
    format!("sandbox-{:08x}", rand::random::<u32>())
}

fn name_taken(name: &str) -> ApiErr {
    api_err(
        StatusCode::CONFLICT,
        format!("a Sandbox named '{name}' exists already in your organization; pick another name"),
    )
}

/// A Sandbox just created, or the one an earlier request under the same `Idempotency-Key`
/// created.
#[derive(utoipa::ToSchema)]
pub struct CreatedSandbox {
    pub id: Uuid,
    pub name: String,
    pub state: SandboxState,
    pub size: Size,
    pub vcpus: i32,
    pub ram_mib: i32,
    pub disk_gib: i32,
    pub base_version: String,
    #[schema(required = true)]
    pub restore_point_id: Option<Uuid>,
    pub save_status: SaveStatus,
    pub isolated: bool,
    pub protected: bool,
}

/// The answer to Create: the Sandbox's row.
async fn created_sandbox<'e>(
    db: impl sqlx::PgExecutor<'e>,
    id: Uuid,
) -> Result<Option<(StatusCode, Json<serde_json::Value>)>, ApiErr> {
    #[derive(sqlx::FromRow)]
    struct Row {
        name: String,
        state: String,
        size_name: String,
        vcpus: i32,
        ram_mib: i32,
        disk_gib: i32,
        base_version: String,
        restore_point_id: Option<Uuid>,
        save_status: String,
        isolated: bool,
        protected: bool,
    }
    let row: Option<Row> = sqlx::query_as(
        "SELECT name, state, size_name, vcpus, ram_mib, disk_gib, base_version, restore_point_id,
                save_status, isolated, protected
         FROM sandboxes WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(db)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(row.map(|row| {
        let created = serde_json::json!({
            "id": id,
            "name": row.name,
            "state": row.state,
            "size": row.size_name,
            "vcpus": row.vcpus,
            "ram_mib": row.ram_mib,
            "disk_gib": row.disk_gib,
            "base_version": row.base_version,
            "restore_point_id": row.restore_point_id,
            "save_status": row.save_status,
            "isolated": row.isolated,
            "protected": row.protected,
        });
        (StatusCode::CREATED, Json(created))
    }))
}

/// Creates a `Stopped` Sandbox from the default base image or from a Snapshot.
#[utoipa::path(
    post,
    path = "/v1/sandboxes",
    operation_id = "create_sandbox",
    tag = "Sandboxes",
    request_body = CreateSandboxReq,
    responses(
        (status = 201, description = "The Sandbox is created, `Stopped`. The retry of a Create under the same `Idempotency-Key` answers with the Sandbox as it is now.", body = CreatedSandbox),
        (status = 400, description = "The name, size, `disk_gib` or `idle_stop_secs` is not valid.", body = crate::state::ErrorBody),
        (status = 404, description = "No Snapshot with this id in the caller's organization, or it is not complete.", body = crate::state::ErrorBody),
        (status = 409, description = "The name is taken; `disk_cannot_shrink`: the Snapshot's disk is larger than `disk_gib`; the Snapshot's data cannot be used right now; or no base image or kernel is registered, which the operator must do.", body = crate::state::ErrorBody),
        (status = 503, description = "Every name Ortam picked was taken.", body = crate::state::ErrorBody),
    ),
)]
pub async fn api_create_sandbox(
    State(st): State<ControlState>,
    Extension(caller): Extension<Caller>,
    new: CreateId,
    JsonBody(req): JsonBody<CreateSandboxReq>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiErr> {
    if new.retried {
        // An earlier attempt under the same Idempotency-Key may have created the Sandbox.
        if let Some(created) = created_sandbox(&st.db, new.id).await? {
            return Ok(created);
        }
    }
    if let Some(name) = &req.name {
        validate_sandbox_name(name)?;
    }
    if let Some(snapshot_id) = req.snapshot_id {
        caller.owns_snapshot(&st.db, snapshot_id).await?;
    }
    let size = resolve_size(&req.size)?;
    let idle_stop_secs = checked_idle_stop_secs(req.idle_stop_secs.unwrap_or(st.idle_stop_default_secs))?;
    let id = new.id;

    let mut tx = st
        .db
        .begin()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    lock_shared_cluster_tx(&mut tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let cluster_epoch: i64 =
        sqlx::query_scalar("SELECT cluster_epoch FROM cluster_state WHERE id = 1 FOR SHARE")
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let (base_version, restore_point_id, snapshot_bytes, snapshot_packs) = if let Some(snp_id) = req.snapshot_id {
        let row: Option<(String, i64, Option<Uuid>)> = sqlx::query_as(
            "SELECT base_version, disk_bytes, restore_point_id
             FROM snapshots
             WHERE id = $1 AND state = 'Completed'
             FOR SHARE",
        )
        .bind(snp_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        let (bv, snp_bytes, rp) =
            row.ok_or_else(|| api_err(StatusCode::NOT_FOUND, "snapshot not found"))?;
        let packs: Vec<Uuid> = sqlx::query_scalar(
            "SELECT pack_id FROM pack_references
             WHERE owner_kind = 'snapshot' AND owner_id = $1
             ORDER BY pack_id ASC",
        )
        .bind(snp_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        (bv, rp, Some(snp_bytes), packs)
    } else {
        let default = crate::bases::default_version(&mut tx, crate::bases::Kind::Base)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
            .ok_or_else(|| {
                api_err(
                    StatusCode::CONFLICT,
                    "no base image is registered; the operator must run `ortam-control base add`",
                )
            })?;
        (default, None, None, Vec::new())
    };
    let base_bytes: i64 = sqlx::query_scalar("SELECT disk_bytes FROM bases WHERE version = $1")
        .bind(&base_version)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let disk_gib = st.disk_limits.for_new(req.disk_gib, base_bytes, snapshot_bytes)?;
    // The kernel is not part of the disk: a Sandbox made from a Snapshot boots today's default
    // kernel like any new one.
    let kernel_version = crate::bases::default_version(&mut tx, crate::bases::Kind::Kernel)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
        .ok_or_else(|| {
            api_err(
                StatusCode::CONFLICT,
                "no kernel is registered; the operator must run `ortam-control kernel add`",
            )
        })?;

    // The unique index decides who gets a name: of two Creates at once with the same name, the
    // second one waits here for the first and then inserts nothing. A name Ortam picked that
    // turns out to be taken is picked again, a few times.
    let mut picks = if req.name.is_some() { 1 } else { GENERATED_NAME_PICKS };
    loop {
        let name = req.name.clone().unwrap_or_else(st.generated_name);
        let inserted = sqlx::query(
            "INSERT INTO sandboxes(id, organization_id, name, size_name, vcpus, ram_mib, disk_gib,
                                   base_version, state, authoritative_epoch, authoritative_generation,
                                   restore_point_id, isolated, protected, idle_stop_secs, kernel_version)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'Stopped', $12, 0, $9, $10, $11, $13, $14)
             ON CONFLICT (organization_id, name) WHERE state <> 'Deleted' DO NOTHING",
        )
        .bind(id)
        .bind(caller.organization_id)
        .bind(&name)
        .bind(size.name)
        .bind(size.vcpus)
        .bind(size.ram_mib)
        .bind(disk_gib)
        .bind(&base_version)
        .bind(restore_point_id)
        .bind(req.isolated)
        .bind(req.protected)
        .bind(cluster_epoch)
        .bind(idle_stop_secs)
        .bind(&kernel_version)
        .execute(&mut *tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
        .rows_affected();
        picks -= 1;
        if inserted == 1 {
            break;
        }
        if picks == 0 {
            return Err(match req.name {
                Some(_) => name_taken(&name),
                None => api_err(StatusCode::SERVICE_UNAVAILABLE, "every name Ortam picked is taken; try again, or give a name"),
            });
        }
    }

    if !snapshot_packs.is_empty() {
        pin_packs_tx(&mut tx, "sandbox", id, &snapshot_packs)
            .await
            .map_err(|e| api_err_host(StatusCode::CONFLICT, "the Snapshot's data cannot be used right now; try again", e))?;
    }

    let created = created_sandbox(&mut *tx, id).await?;
    tx.commit()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    created.ok_or_else(|| api_err(StatusCode::INTERNAL_SERVER_ERROR, "the Sandbox just created is not there"))
}

#[derive(sqlx::FromRow)]
struct SandboxDetailRow {
    id: Uuid,
    name: String,
    state: String,
    recovery_state: Option<String>,
    authoritative_epoch: i64,
    authoritative_generation: i64,
    node_id: Option<String>,
    vsock_socket: Option<String>,
    local_ahead_of_s3: bool,
    restore_point_id: Option<Uuid>,
    restored_from_backup_at: Option<DateTime<Utc>>,
    save_status: String,
    isolated: bool,
    protected: bool,
    ssh_connected: bool,
    size_name: String,
    vcpus: i32,
    ram_mib: i32,
    disk_gib: i32,
    autosave_checked_at: Option<DateTime<Utc>>,
    last_autosave: Option<serde_json::Value>,
    save_retry_attempts: i32,
    save_retry_next_at: Option<DateTime<Utc>>,
    save_retry_error: Option<String>,
    /// Its server is not fenced, revoked or quarantining on rejoin: saves from it are taken.
    node_trusted: bool,
    restore_point_captured_at: Option<DateTime<Utc>>,
    running_since: Option<DateTime<Utc>>,
    idle_stop_secs: Option<i32>,
    kernel_version: String,
    running_kernel_version: Option<String>,
    stop_reason: Option<String>,
    db_now: DateTime<Utc>,
}

/// Whether a Sandbox's saves are behind: autosave is on, the Sandbox is running, and neither a
/// save (`last_saved_at`) nor its start is newer than `BEHIND_AFTER_INTERVALS` intervals.
pub(crate) fn save_behind(
    autosave_interval: Duration,
    state: &str,
    running_since: Option<DateTime<Utc>>,
    last_saved_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> bool {
    state == "Running"
        && !autosave_interval.is_zero()
        && running_since.is_some_and(|since| {
            let covered_until = last_saved_at.map_or(since, |saved| saved.max(since));
            (now - covered_until).to_std().unwrap_or_default() > autosave_interval * BEHIND_AFTER_INTERVALS
        })
}

/// A Sandbox and its saves, as `GET /v1/sandboxes/{id}` shows it.
#[derive(utoipa::ToSchema)]
pub struct Sandbox {
    pub id: Uuid,
    pub name: String,
    pub state: SandboxState,
    /// For a `Lost` Sandbox: what starting it would start it from.
    #[schema(required = true)]
    pub recovery_state: Option<RecoveryState>,
    pub authoritative_epoch: i64,
    pub authoritative_generation: i64,
    #[schema(required = true)]
    pub node_id: Option<String>,
    /// The SSH address of the server that holds the Sandbox. Null while no server does.
    #[schema(required = true)]
    pub ssh_host: Option<String>,
    #[schema(required = true)]
    pub vsock_socket: Option<String>,
    /// The disk on its server holds data that is not in object storage.
    pub local_ahead_of_s3: bool,
    #[schema(required = true)]
    pub restore_point_id: Option<Uuid>,
    #[schema(required = true)]
    pub restore_point: Option<RestorePoint>,
    /// When the disk was last known to be in object storage.
    #[schema(required = true)]
    pub last_saved_at: Option<DateTime<Utc>>,
    /// Autosave is on, the Sandbox runs, and no save is newer than a few intervals.
    pub save_behind: bool,
    /// The last autosave. Null: none since the Sandbox was created.
    #[schema(required = true)]
    pub autosave: Option<Autosave>,
    /// How the retries of a failed save at Stop are going. Null: none is needed.
    #[schema(required = true)]
    pub save_retry: Option<SaveRetry>,
    #[schema(required = true)]
    pub restored_from_backup_at: Option<DateTime<Utc>>,
    pub quarantined_disks: Vec<SandboxQuarantinedDisk>,
    pub save_status: SaveStatus,
    pub isolated: bool,
    pub protected: bool,
    pub ssh_connected: bool,
    /// Seconds of idleness before auto-stop. Null: never.
    #[schema(required = true)]
    pub idle_stop_secs: Option<i32>,
    /// The kernel the Sandbox boots at its next Start.
    pub kernel_version: String,
    /// The kernel the running VM booted.
    #[schema(required = true)]
    pub running_kernel_version: Option<String>,
    /// Why the last run of a `Stopped` Sandbox ended: `stopped`, `idle`, `server_shutdown` or `vm_lost`.
    #[schema(required = true)]
    pub stop_reason: Option<StopReason>,
    /// For a `Stopped` Sandbox; null in other states, or while its newest copy is on a server
    /// that is not online.
    #[schema(required = true)]
    pub next_start: Option<NextStart>,
    /// What it runs with, or while it is `Stopped` what its next Start has.
    pub size: Size,
    pub vcpus: i32,
    pub ram_mib: i32,
    /// The size of its disk, in GiB, or while it is `Stopped` the size its next Start grows it
    /// to.
    pub disk_gib: i32,
}

/// How a `Stopped` Sandbox's next Start begins: `warm` from its saved disk on its server, or
/// `cold`, restored from object storage.
#[derive(utoipa::ToSchema)]
#[schema(rename_all = "lowercase")]
pub enum NextStart {
    Warm,
    Cold,
}

/// What an autosave did: `saved`, `unchanged` (nothing was written since the last save),
/// `cancelled` (a Stop, Snapshot or Delete came first) or `failed`.
#[derive(utoipa::ToSchema)]
#[schema(rename_all = "lowercase")]
pub enum AutosaveOutcome {
    Saved,
    Unchanged,
    Cancelled,
    Failed,
}

/// The Sandbox's restore point: what a Start restores from object storage.
#[derive(utoipa::ToSchema)]
pub struct RestorePoint {
    pub id: Uuid,
    pub captured_at: DateTime<Utc>,
    pub age_secs: i64,
}

/// The last autosave.
#[derive(utoipa::ToSchema)]
pub struct Autosave {
    pub outcome: AutosaveOutcome,
    pub at: DateTime<Utc>,
    pub total_ms: u64,
    /// A save failed and none has succeeded since.
    pub failing: bool,
    pub captured_at: Option<DateTime<Utc>>,
    /// The longest the Sandbox's disk writes waited for this save.
    pub pause_ms: Option<u64>,
    /// Cuts of the disk the save made.
    pub rounds: Option<u32>,
    /// Bytes the save copied to its server's save lane.
    pub staged_bytes: Option<u64>,
    /// How long it waited for a save lane on its server.
    pub queued_ms: Option<u64>,
    /// It read the whole disk to compare it with the last save.
    pub compared: Option<bool>,
    /// Bytes of disk that differed from the last save (from the base image, if not
    /// `incremental`), in whole 1 MiB blocks.
    pub changed_bytes: Option<u64>,
    /// Bytes stored for this save: the changed blocks that are not all zeros, compressed and
    /// encrypted, and unchanged ones that were stored again to release old data.
    pub uploaded_bytes: Option<u64>,
    pub upload_ms: Option<u64>,
    pub node_ms: Option<u64>,
    pub incremental: Option<bool>,
    /// `write_counter` when the server's write counter showed nothing written since the last
    /// save, so nothing was read.
    pub checked_by: Option<String>,
    /// Why it was cancelled or failed.
    #[schema(value_type = Option<Object>)]
    pub host_detail: Option<serde_json::Value>,
}

/// The automatic retries of a save at Stop that failed.
#[derive(utoipa::ToSchema)]
pub struct SaveRetry {
    pub attempts: i32,
    #[schema(required = true)]
    pub next_attempt_at: Option<DateTime<Utc>>,
    /// Why the last attempt failed.
    #[schema(required = true)]
    pub host_detail: Option<String>,
}

/// A disk of this Sandbox that a server set aside.
#[derive(utoipa::ToSchema)]
pub struct SandboxQuarantinedDisk {
    pub id: Uuid,
    pub node_id: String,
    pub lv_name: String,
    pub size_bytes: i64,
    pub restore_epoch: i64,
    pub source_epoch: i64,
    pub source_generation: i64,
    pub status: crate::nodes::QuarantineStatus,
    pub detected_at: DateTime<Utc>,
}

#[utoipa::path(
    get,
    path = "/v1/sandboxes/{id}",
    operation_id = "get_sandbox",
    summary = "A Sandbox and its saves, in any state.",
    tag = "Sandboxes",
    params(("id" = Uuid, Path, description = "Sandbox id")),
    responses(
        (status = 200, description = "The Sandbox, in any state.", body = Sandbox),
        (status = 404, description = "No Sandbox with this id in the caller's organization.", body = crate::state::ErrorBody),
    ),
)]
pub async fn api_get_sandbox(
    State(st): State<ControlState>,
    OwnedSandbox(id): OwnedSandbox,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let row: SandboxDetailRow = sqlx::query_as(
        "SELECT s.id, s.name, s.state, s.recovery_state, s.authoritative_epoch, s.authoritative_generation,
                s.node_id, s.vsock_socket, s.local_ahead_of_s3, s.restore_point_id,
                s.restored_from_backup_at, s.save_status, s.isolated, s.protected,
                s.ssh_connected, s.size_name, s.vcpus, s.ram_mib, s.disk_gib,
                s.autosave_checked_at, s.last_autosave,
                s.save_retry_attempts, s.save_retry_next_at, s.save_retry_error,
                EXISTS (SELECT 1 FROM nodes n WHERE n.id = s.node_id AND n.revoked_at IS NULL AND n.status <> 'fenced' AND NOT n.rejoin_quarantine_pending) AS node_trusted,
                rp.captured_at AS restore_point_captured_at,
                (SELECT a.started_at FROM activations a
                 WHERE a.sandbox_id = s.id AND a.phase = 'Running' AND a.ended_at IS NULL
                ) AS running_since,
                s.idle_stop_secs, s.kernel_version,
                (SELECT a.kernel_version FROM activations a
                 WHERE a.sandbox_id = s.id AND a.ended_at IS NULL
                ) AS running_kernel_version,
                s.stop_reason,
                now() AS db_now
         FROM sandboxes s
         LEFT JOIN restore_points rp ON rp.id = s.restore_point_id
         WHERE s.id = $1",
    )
    .bind(id)
    .fetch_optional(&st.db)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
    .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "sandbox not found"))?;

    let next_start = capacity::next_start(&st.db, id)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    // Why the Sandbox's last run ended: `stopped` on request, `idle` by idle auto-stop,
    // `vm_lost` when its VM ended without a Stop and the disk was saved after. A Start that
    // failed since is not a run.
    let stop_reason = row.stop_reason.as_ref().filter(|_| row.state == "Stopped");

    let ssh_host = if let Some(ref nid) = row.node_id {
        sqlx::query_scalar::<_, String>("SELECT ssh_addr FROM nodes WHERE id = $1")
            .bind(nid)
            .fetch_optional(&st.db)
            .await
            .ok()
            .flatten()
    } else {
        None
    };

    let quar_rows: Vec<(Uuid, String, String, i64, i64, i64, i64, String, DateTime<Utc>)> =
        sqlx::query_as(
            "SELECT id, node_id, lv_name, size_bytes, restore_epoch, source_epoch,
                    source_generation, status, detected_at
             FROM quarantined_disks
             WHERE sandbox_id = $1 AND status <> 'discarded'
             ORDER BY detected_at ASC, id ASC",
        )
        .bind(id)
        .fetch_all(&st.db)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let quarantined_disks: Vec<serde_json::Value> = quar_rows
        .into_iter()
        .map(
            |(qid, nid, lv, sz, r_ep, s_ep, s_gen, qst, det_at)| {
                serde_json::json!({
                    "id": qid,
                    "node_id": nid,
                    "lv_name": lv,
                    "size_bytes": sz,
                    "restore_epoch": r_ep,
                    "source_epoch": s_ep,
                    "source_generation": s_gen,
                    "status": qst,
                    "detected_at": det_at,
                })
            },
        )
        .collect();

    let restore_point = row.restore_point_id.zip(row.restore_point_captured_at).map(|(rp_id, at)| {
        serde_json::json!({
            "id": rp_id,
            "captured_at": at,
            "age_secs": (row.db_now - at).num_seconds().max(0),
        })
    });
    // The disk is known to be in object storage as of the newest of: the restore point's capture,
    // and the last autosave that found nothing changed since it.
    let last_saved_at = row.restore_point_captured_at.max(row.autosave_checked_at);
    let save_behind = save_behind(st.autosave_interval, &row.state, row.running_since, last_saved_at, row.db_now);

    // A Stopped Sandbox whose Final upload failed: how the automatic retries are going.
    let disk_at_rest =
        row.state == "Stopped" || (row.state == "Lost" && row.recovery_state.as_deref() == Some("local_disk_intact"));
    let save_retry = (disk_at_rest && row.local_ahead_of_s3 && row.node_trusted).then(|| {
        serde_json::json!({
            "attempts": row.save_retry_attempts,
            "next_attempt_at": row.save_retry_next_at,
            "host_detail": row.save_retry_error,
        })
    });

    Ok(Json(serde_json::json!({
        "id": row.id,
        "name": row.name,
        "state": row.state,
        "recovery_state": row.recovery_state,
        "authoritative_epoch": row.authoritative_epoch,
        "authoritative_generation": row.authoritative_generation,
        "node_id": row.node_id,
        "ssh_host": ssh_host,
        "vsock_socket": row.vsock_socket,
        "local_ahead_of_s3": row.local_ahead_of_s3,
        "restore_point_id": row.restore_point_id,
        "restore_point": restore_point,
        "last_saved_at": last_saved_at,
        "save_behind": save_behind,
        "autosave": row.last_autosave,
        "save_retry": save_retry,
        "restored_from_backup_at": row.restored_from_backup_at,
        "quarantined_disks": quarantined_disks,
        "save_status": row.save_status,
        "isolated": row.isolated,
        "protected": row.protected,
        "ssh_connected": row.ssh_connected,
        "idle_stop_secs": row.idle_stop_secs,
        "kernel_version": row.kernel_version,
        "running_kernel_version": row.running_kernel_version,
        "stop_reason": stop_reason,
        "next_start": next_start,
        "size": row.size_name,
        "vcpus": row.vcpus,
        "ram_mib": row.ram_mib,
        "disk_gib": row.disk_gib,
    })))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateSandboxReq {
    /// A new name, under the rules of Create. `null` is the same as leaving it out.
    #[schema(pattern = "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")]
    pub name: Option<String>,
    /// `null` is the same as leaving it out.
    pub protected: Option<bool>,
    /// At least 60. `null`: never stopped for being idle.
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<i32>, minimum = 60)]
    pub idle_stop_secs: Option<Option<i32>>,
    /// Another compute size, from the next Start on. `null` is the same as leaving it out.
    #[schema(value_type = Option<Size>)]
    pub size: Option<String>,
    /// A larger disk, in GiB, from the next Start on: at most the cluster's largest. `null` is
    /// the same as leaving it out.
    #[schema(minimum = 1, maximum = 100)]
    pub disk_gib: Option<i32>,
}

/// A Sandbox's settings after a change.
#[derive(utoipa::ToSchema)]
pub struct SandboxSettings {
    pub id: Uuid,
    pub name: String,
    pub protected: bool,
    #[schema(required = true)]
    pub idle_stop_secs: Option<i32>,
    pub size: Size,
    pub vcpus: i32,
    pub ram_mib: i32,
    pub disk_gib: i32,
}

/// Changes a Sandbox's settings: its name, whether it is protected, `idle_stop_secs`, and while
/// it is `Stopped` its compute size and its disk, which only grows. What is left out stays as it
/// is. All of a request happens, or nothing.
#[utoipa::path(
    patch,
    path = "/v1/sandboxes/{id}",
    operation_id = "update_sandbox",
    tag = "Sandboxes",
    params(("id" = Uuid, Path, description = "Sandbox id")),
    request_body = UpdateSandboxReq,
    responses(
        (status = 200, description = "The settings are changed.", body = SandboxSettings),
        (status = 400, description = "Nothing to change (give `name`, `protected`, `idle_stop_secs`, `size` or `disk_gib`), or a value that is not valid.", body = crate::state::ErrorBody),
        (status = 404, description = "No Sandbox with this id in the caller's organization.", body = crate::state::ErrorBody),
        (status = 409, description = "The name is taken; the Sandbox is `Deleted`; `sandbox_not_stopped`: another `size` or `disk_gib` while the Sandbox is not `Stopped`, or while a quarantined disk of it is being promoted; `disk_cannot_shrink`: a `disk_gib` below what it has.", body = crate::state::ErrorBody),
    ),
)]
pub async fn api_update_sandbox(
    State(st): State<ControlState>,
    OwnedSandbox(id): OwnedSandbox,
    JsonBody(req): JsonBody<UpdateSandboxReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if req.name.is_none() && req.protected.is_none() && req.idle_stop_secs.is_none() && req.size.is_none() && req.disk_gib.is_none() {
        return Err(api_err(StatusCode::BAD_REQUEST, "nothing to change: give name, protected, idle_stop_secs, size or disk_gib"));
    }
    if let Some(name) = &req.name {
        validate_sandbox_name(name)?;
    }
    let idle_stop_secs = req.idle_stop_secs.map(checked_idle_stop_secs).transpose()?;
    let size = req.size.as_deref().map(resolve_size).transpose()?;
    // What no Sandbox has.
    if let Some(asked) = req.disk_gib.filter(|asked| !(1..=LARGEST_DISK_GIB_ALLOWED).contains(asked)) {
        st.disk_limits.refuse_outside(asked)?;
    }
    let mut tx = st
        .db
        .begin()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    lock_shared_cluster_tx(&mut tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    // The row's lock orders this with a Start, which reads size and disk under it and reserves
    // them in the same transaction: the change is wholly before the Start, or it is refused.
    let (state, size_now, disk_now): (String, String, i32) =
        sqlx::query_as("SELECT state, size_name, disk_gib FROM sandboxes WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if state == "Deleted" {
        return Err(api_err(StatusCode::CONFLICT, "cannot change a Deleted sandbox"));
    }
    let size = size.filter(|size| size.name != size_now);
    let grow = match req.disk_gib {
        Some(asked) => st.disk_limits.grows(disk_now, asked)?.then_some(asked),
        None => None,
    };
    if size.is_some() || grow.is_some() {
        let in_use: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM activations WHERE sandbox_id = $1 AND ended_at IS NULL)")
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        if state != "Stopped" || in_use {
            let why = if state == "Stopped" { "has an operation in progress".to_owned() } else { format!("is {state}") };
            return Err(api_err(
                StatusCode::CONFLICT,
                format!("sandbox_not_stopped: size and disk_gib change only while the Sandbox is Stopped, and it {why}; nothing was changed"),
            ));
        }
    }
    let updated: SettingsRow = sqlx::query_as(
        "UPDATE sandboxes
         SET name = COALESCE($2, name), protected = COALESCE($3, protected),
             idle_stop_secs = CASE WHEN $4 THEN $5 ELSE idle_stop_secs END,
             size_name = COALESCE($6, size_name), vcpus = COALESCE($7, vcpus), ram_mib = COALESCE($8, ram_mib),
             disk_gib = COALESCE($9, disk_gib),
             updated_at = now()
         WHERE id = $1
         RETURNING name, protected, idle_stop_secs, size_name, vcpus, ram_mib, disk_gib",
    )
    .bind(id)
    .bind(&req.name)
    .bind(req.protected)
    .bind(idle_stop_secs.is_some())
    .bind(idle_stop_secs.flatten())
    .bind(size.map(|size| size.name))
    .bind(size.map(|size| size.vcpus))
    .bind(size.map(|size| size.ram_mib))
    .bind(grow)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| match (e.as_database_error(), &req.name) {
        (Some(db), Some(name)) if db.is_unique_violation() => name_taken(name),
        _ => api_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    })?;
    if idle_stop_secs.is_some() {
        // Whoever sets the idle time is using the Sandbox: the new time counts from now.
        crate::idle::mark_used(&mut *tx, id)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    }
    tx.commit()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(serde_json::json!({
        "id": id,
        "name": updated.name,
        "protected": updated.protected,
        "idle_stop_secs": updated.idle_stop_secs,
        "size": updated.size_name,
        "vcpus": updated.vcpus,
        "ram_mib": updated.ram_mib,
        "disk_gib": updated.disk_gib,
    })))
}

#[derive(sqlx::FromRow)]
struct SettingsRow {
    name: String,
    protected: bool,
    idle_stop_secs: Option<i32>,
    size_name: String,
    vcpus: i32,
    ram_mib: i32,
    disk_gib: i32,
}

#[derive(Deserialize, Default, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct StartSandboxReq {
    /// Operator keys only: the server to start the Sandbox on.
    #[serde(default)]
    pub preferred_node_id: Option<String>,
    /// Also start a `Lost` Sandbox from its restore point, or empty. Without it such a start
    /// is refused, because it brings the Sandbox back without its latest changes.
    #[serde(default)]
    #[schema(default = false)]
    pub recover: bool,
}

/// What starting a `Lost` Sandbox starts it from.
#[derive(Clone, Copy, PartialEq, Eq, utoipa::ToSchema)]
#[schema(rename_all = "snake_case")]
pub enum RecoveredFrom {
    /// Its own disk, intact on its server, which is online: nothing is missing.
    LocalDisk,
    /// Its last restore point: what was written after it is gone.
    RestorePoint,
    /// An empty disk: it was never saved.
    Empty,
}

impl RecoveredFrom {
    fn of(uses_local_disk: bool, restore_point_id: Option<Uuid>) -> Self {
        match (uses_local_disk, restore_point_id) {
            (true, _) => Self::LocalDisk,
            (false, Some(_)) => Self::RestorePoint,
            (false, None) => Self::Empty,
        }
    }

    /// The one rule for recovering a `Lost` Sandbox: a start that can lose data needs to be
    /// asked for (`"recover": true`); a start from the Sandbox's own intact disk does not.
    fn needs_asking(self) -> bool {
        self != Self::LocalDisk
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::LocalDisk => "local_disk",
            Self::RestorePoint => "restore_point",
            Self::Empty => "empty",
        }
    }
}

/// The refusal to start a `Lost` Sandbox from its restore point, or empty, without being told
/// to: what would be lost, from when the restore point is, and how to ask for it. The restore
/// point is in the answer as data too.
async fn lost_needs_recover(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    recovery_state: Option<&str>,
    restore_point_id: Option<Uuid>,
) -> ApiErr {
    let captured_at: Option<DateTime<Utc>> = match restore_point_id {
        Some(id) => {
            let saved = sqlx::query_scalar("SELECT captured_at FROM restore_points WHERE id = $1")
                .bind(id)
                .fetch_one(&mut **tx)
                .await;
            match saved {
                Ok(at) => Some(at),
                Err(e) => return api_err(StatusCode::INTERNAL_SERVER_ERROR, e),
            }
        }
        None => None,
    };
    let from = match captured_at {
        Some(at) => format!(
            "its last restore point, saved at {}; changes made after that are not in it",
            at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        ),
        None => "an empty disk: it was never saved".to_owned(),
    };
    (
        StatusCode::CONFLICT,
        Json(serde_json::json!({
            "error": format!(
                "sandbox is Lost and is recovered only when asked to: recovering it starts it from {from}. \
                 To recover it, call Start with {{\"recover\": true}}"
            ),
            "recovery_state": recovery_state,
            "restore_point": restore_point_id.zip(captured_at).map(|(id, at)| {
                serde_json::json!({ "id": id, "captured_at": at })
            }),
        })),
    )
}

pub struct StartedSandboxInfo {
    pub sandbox_id: Uuid,
    pub state: String,
    pub node_id: String,
    pub ssh_addr: String,
    pub vsock_socket: String,
    pub cluster_epoch: i64,
    pub generation: i64,
    pub restored_from_s3: bool,
    pub restore_ms: u64,
    pub boot_ms: u64,
    pub restored_from_backup_at: Option<DateTime<Utc>>,
    /// What this Start recovered a `Lost` Sandbox from: `local_disk` (nothing is missing),
    /// `restore_point` (later changes are gone) or `empty` (it was never saved). None when the
    /// Sandbox was not `Lost`.
    pub recovered_from: Option<&'static str>,
}

#[derive(sqlx::FromRow)]
struct StartRow {
    state: String,
    recovery_state: Option<String>,
    vcpus: i32,
    ram_mib: i32,
    disk_gib: i32,
    base_version: String,
    base_sha256: String,
    base_disk_bytes: i64,
    kernel_version: String,
    kernel_sha256: String,
    isolated: bool,
    authoritative_epoch: i64,
    authoritative_generation: i64,
    local_ahead_generation: Option<i64>,
    node_id: Option<String>,
    vsock_socket: Option<String>,
    local_ahead_of_s3: bool,
    restore_point_id: Option<Uuid>,
    restored_from_backup_at: Option<DateTime<Utc>>,
    save_status: String,
}

impl StartRow {
    /// Whether this Sandbox can start on another server while its last one is unreachable,
    /// with nobody confirming that server is off. True only when the unreachable server can
    /// neither run the VM nor hold newer data:
    ///
    /// - **No VM there.** A Sandbox is `Stopped` with a last server in two cases only: Control
    ///   got that server's own answer to a Stop that the VM is gone, or a Start was taken back
    ///   because the server answered that it did not run it, or because the request never went
    ///   out. A VM starts only when Control asks, under an open activation, and Start has
    ///   already refused a Sandbox that has one. A Stop whose answer never reached Control
    ///   leaves the Sandbox `Stopping` or `Lost`, never `Stopped`. So what the server last
    ///   reported, or did not, cannot change this.
    /// - **No newer data there.** `save_status = current` without `local_ahead_of_s3` is
    ///   written in the transaction that checked the Final upload, so the restore point in
    ///   storage is the stopped disk. A failed upload sets `local_ahead_of_s3` (and the retry
    ///   keeps it until an upload succeeds), and that case stays refused. The disk cannot
    ///   change without a Start.
    ///
    /// The scheduler already starts such a Sandbox on another server when its own is online
    /// but full, so this adds no new path. The copy left behind is handled like there: once
    /// the Sandbox belongs to another server, the old one's heartbeat is answered with a
    /// purge that removes a clean copy only (`api_node_heartbeat`, `!owned_here`).
    fn needs_no_last_node(&self) -> bool {
        self.state == "Stopped" && self.save_status == "current" && !self.local_ahead_of_s3
    }
}

#[derive(Clone, sqlx::FromRow)]
struct SchedNodeRow {
    id: String,
    /// The protocol the node named last.
    protocol: Option<i32>,
    ssh_addr: String,
    status: String,
    barrier_cleared_epoch: i64,
    total_vcpus: i32,
    vm_slots: i32,
    total_ram_mib: i64,
    total_disk_mib: i64,
    free_ram_mib: i64,
    free_disk_mib: i64,
    quarantined_disk_mib: i64,
    lane_mib: sqlx::types::Json<Vec<i64>>,
    wipe_debt_mib: i64,
    storage_fault: Option<String>,
    network_fault: Option<String>,
    cached_sandboxes: sqlx::types::Json<Vec<CachedSandboxEntry>>,
    bases: sqlx::types::Json<Vec<HeldBase>>,
}

/// Core typed Start built on `activations` and ADR 0011 Decisions 1–4:
/// - Strict lock order: Tier 0 shared -> Tier 1 `cluster_state` -> Tier 2 `nodes ORDER BY id ASC FOR NO KEY UPDATE`
///   -> Tier 3 `sandboxes FOR UPDATE` -> Tier 6 `activations`.
/// - Atomic disk capacity reservation (ADR 0025, point 9); fails visibly (`507 Insufficient
///   Storage`) when space runs out — never silently reclaims quarantined disks! A node whose
///   storage is not whole (`storage_fault`) gets nothing.
/// - After a restore, every Sandbox cold-restores from off-server storage (`restored_from_backup_at`
///   set) without touching any quarantined LV on the same node!
///
/// `recover_lost` says whether a `Lost` Sandbox may be started when that loses data: from its
/// restore point, or empty. Only a Start that says so (`"recover": true`) allows it; a plain
/// Start, Execute and an SSH login do not. A `Lost` Sandbox whose own disk is intact on its
/// server, which must be online for it, loses nothing by starting there, and any of them
/// starts it (`RecoveredFrom::needs_asking`).
///
/// When the only thing missing is room in a volume group, saved stopped disks are evicted
/// there, least recently used first (`capacity`), and the Start is tried again. It is refused
/// with `507` once no node has anything left to evict. Room a node is wiping counts as room: the
/// Start is sent, and the node waits for its wipes (and answers `503` if they take too long).
///
/// When no connection to the chosen node came about, the Start was not sent: it is taken back
/// and tried on the other online nodes as they are, unless it can run on that node only.
/// Nothing is evicted there to make room: the Sandbox is `Stopped` between the two attempts,
/// and what waits for this Start would not wait that long.
///
/// A caller that goes away ends none of this.
pub async fn start_sandbox_core(
    st: &ControlState,
    id: Uuid,
    preferred_node_id: Option<String>,
    recover_lost: bool,
) -> Result<StartedSandboxInfo, ApiErr> {
    answered_in_time(st, move |st| async move { start_sandbox(&st, id, preferred_node_id, recover_lost, false).await }).await
}

/// A Start for an SSH login through `node_id`: on that node, and only if the Sandbox ran there
/// last, which is looked at under its row lock. The login's word comes from that node alone, so
/// it may not bring another node's Sandbox to itself. Never recovers a Lost Sandbox.
pub async fn start_sandbox_for_login(st: &ControlState, id: Uuid, node_id: String) -> Result<StartedSandboxInfo, ApiErr> {
    answered_in_time(st, move |st| async move { start_sandbox(&st, id, Some(node_id), false, true).await }).await
}

/// Runs a Start in a task of its own, which its caller going away does not end, and answers within
/// `START_ANSWERED_WITHIN_SECS` whatever eviction and other servers take: past that the caller
/// gets `502` and the Start goes on. The Start's own wait for its node ends by then
/// (`start_sandbox_once`).
async fn answered_in_time<F, Fut>(st: &ControlState, start: F) -> Result<StartedSandboxInfo, ApiErr>
where
    F: FnOnce(ControlState) -> Fut,
    Fut: std::future::Future<Output = Result<StartedSandboxInfo, ApiErr>> + Send + 'static,
{
    let running = tokio::spawn(start(st.clone()));
    match tokio::time::timeout(st.starts.bounds().answered_within, running).await {
        Ok(joined) => joined.map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?,
        Err(_) => Err(api_err(
            StatusCode::BAD_GATEWAY,
            "the Start took longer than Control answers in (making room for it, or finding a server that answers); it is not sent to a server after this",
        )),
    }
}

async fn start_sandbox(
    st: &ControlState,
    id: Uuid,
    preferred_node_id: Option<String>,
    recover_lost: bool,
    only_where_it_ran: bool,
) -> Result<StartedSandboxInfo, ApiErr> {
    let mut rounds_left = capacity::START_EVICTION_ROUNDS;
    let mut not_reached = Vec::new();
    // Whatever eviction and other servers take first, the caller is answered by then; a moment
    // before `answered_in_time` gives up, so that this answer comes first.
    let answer_by = tokio::time::Instant::now() + st.starts.bounds().answered_within.saturating_sub(ANSWER_MARGIN);
    loop {
        let mut short_on_disk = Vec::new();
        let tried = not_reached.len();
        let attempt = start_sandbox_once(
            st,
            id,
            preferred_node_id.clone(),
            recover_lost,
            only_where_it_ran,
            &mut short_on_disk,
            &mut not_reached,
            answer_by,
        );
        let refused = match attempt.await {
            Ok(started) => return Ok(started),
            Err(refused) => refused,
        };
        if not_reached.len() > tried {
            if too_late_to_send(st, answer_by) {
                return Err(naming_not_reached(not_sent_in_time(), &not_reached));
            }
            continue;
        }
        if !not_reached.is_empty() {
            return Err(naming_not_reached(refused, &not_reached));
        }
        if rounds_left == 0 || short_on_disk.is_empty() {
            return Err(refused);
        }
        // Room made too late to send the Start is no use: the answer is that it was not sent.
        if too_late_to_send(st, answer_by) {
            return Err(not_sent_in_time());
        }
        if !capacity::make_room_for_start(st, &short_on_disk, id).await {
            return Err(if too_late_to_send(st, answer_by) { not_sent_in_time() } else { refused });
        }
        rounds_left -= 1;
    }
}

/// How long before `answered_in_time` gives up the Start answers by itself.
const ANSWER_MARGIN: Duration = Duration::from_secs(5);

/// Whether a Start sent now would have less than the least wait for its node before its caller
/// is due (`answer_by`): then it is not sent at all, rather than given up right after.
fn too_late_to_send(st: &ControlState, answer_by: tokio::time::Instant) -> bool {
    tokio::time::Instant::now() + st.starts.bounds().least > answer_by
}

/// A Start not sent because what came before it took too long for its caller's answer.
fn not_sent_in_time() -> ApiErr {
    api_err(
        StatusCode::SERVICE_UNAVAILABLE,
        "making room for the Start, or finding a server that answers, took too long to wait for its node within the Start's answer; nothing was started",
    )
}

/// A refusal of the nodes that were left, with the ones that could not be reached before. Only
/// of the kind whose body an organization key does not see: it names nodes.
fn naming_not_reached((status, mut body): ApiErr, not_reached: &[String]) -> ApiErr {
    if status.is_server_error() {
        let error = body.0["error"].as_str().unwrap_or_default();
        body.0["error"] = format!("{error} (the Start could not be sent to {})", not_reached.join(", ")).into();
    }
    (status, body)
}

/// How often an activation's grace is renewed while Control checks an upload: well inside the
/// grace (60 heartbeats, about 180 s, for a Stop; 720 s for a promotion).
const GRACE_RENEWAL: Duration = Duration::from_secs(60);

/// The renewals of an activation's grace while Control checks the upload of its Stop (Final
/// upload) or its promotion: the check may wait its turn behind other saves' requests, or for
/// slow object storage, longer than the grace. `end` stops them and waits for one under way, so
/// that what the operation writes next is not overwritten; dropped without `end` (a panic), they
/// are cancelled. They stop on their own once the activation is no longer the operation's open
/// one (a Delete, a fence-confirm). Should Control end, they end with it and the grace runs out.
pub(crate) struct RenewGrace {
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl RenewGrace {
    /// A Stopping activation's: 60 more missed heartbeats.
    fn stopping(db: sqlx::PgPool, id: Uuid, epoch: i64, generation: i64, op_id: Uuid) -> Self {
        Self::start(
            db,
            "UPDATE activations SET missed_heartbeats = -60
             WHERE sandbox_id = $1 AND cluster_epoch = $2 AND generation = $3 AND phase = 'Stopping'
               AND op_id = $4 AND ended_at IS NULL",
            [id, op_id],
            [epoch, generation],
        )
    }

    /// A Promoting activation's: stale 720 s from now.
    pub(crate) fn promoting(db: sqlx::PgPool, id: Uuid, epoch: i64, generation: i64, op_id: Uuid) -> Self {
        Self::start(
            db,
            "UPDATE activations SET phase_updated_at = now()
             WHERE sandbox_id = $1 AND cluster_epoch = $2 AND generation = $3 AND phase = 'Promoting'
               AND op_id = $4 AND ended_at IS NULL",
            [id, op_id],
            [epoch, generation],
        )
    }

    fn start(db: sqlx::PgPool, renew: &'static str, [id, op_id]: [Uuid; 2], [epoch, generation]: [i64; 2]) -> Self {
        let (stop, mut stopped) = tokio::sync::oneshot::channel::<()>();
        // Renewed at once (the operation's node call may have used much of the grace), then
        // every `GRACE_RENEWAL`.
        let task = tokio::spawn(async move {
            loop {
                let renewed = sqlx::query(renew)
                    .bind(id)
                    .bind(epoch)
                    .bind(generation)
                    .bind(op_id)
                    .execute(&db)
                    .await;
                match renewed {
                    Ok(r) if r.rows_affected() == 0 => return,
                    Ok(_) => {}
                    Err(e) => warn!(sandbox_id = %id, "renewing the grace of an activation whose upload is checked: {e}"),
                }
                tokio::select! {
                    _ = &mut stopped => return,
                    _ = tokio::time::sleep(GRACE_RENEWAL) => {}
                }
            }
        });
        Self { stop: Some(stop), task: Some(task) }
    }

    pub(crate) async fn end(mut self) {
        drop(self.stop.take());
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for RenewGrace {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

pub const NOT_WHERE_IT_RAN: &str =
    "the Sandbox did not run on this server last, so a login here does not start it; start it through the API or with `ortam ssh`";

/// What came of asking the chosen node to start the Sandbox.
enum Launch {
    Answered { node_resp: NodeStartSandboxResp, restored_ts: Option<DateTime<Utc>>, ok_applied: bool },
    /// The node was never asked, or refused it as its server shuts down; the Start is taken back.
    NotSent(ApiErr),
}

/// One attempt at Start. When it is refused only for lack of room in a volume group,
/// `short_on_disk` names the nodes it could run on if they had the room, best first. The nodes
/// in `not_reached` are left out; one that could not be reached now is added when the Start was
/// taken back and another node may take it. The node's answer is waited for until `answer_by` at
/// the latest (`starts`).
#[allow(clippy::too_many_arguments)]
async fn start_sandbox_once(
    st: &ControlState,
    id: Uuid,
    preferred_node_id: Option<String>,
    recover_lost: bool,
    only_where_it_ran: bool,
    short_on_disk: &mut Vec<Shortfall>,
    not_reached: &mut Vec<String>,
    answer_by: tokio::time::Instant,
) -> Result<StartedSandboxInfo, ApiErr> {
    let op_id = Uuid::new_v4();
    let mut tx = st
        .db
        .begin()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    // Tier 0: Shared advisory lock.
    lock_shared_cluster_tx(&mut tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    // Tier 1: `cluster_state` — refuse EVERY Start while restore barrier is active!
    let (barrier_active, cluster_epoch, barrier_token): (bool, i64, Uuid) = sqlx::query_as(
        "SELECT restore_barrier_active, cluster_epoch, barrier_token FROM cluster_state WHERE id = 1 FOR SHARE",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if barrier_active {
        let waiting: Vec<String> = sqlx::query_scalar(&format!(
            "SELECT id FROM nodes WHERE {} ORDER BY id ASC",
            crate::restore::HOLDS_BARRIER
        ))
        .bind(cluster_epoch)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        return Err(api_err_host(
            StatusCode::CONFLICT,
            "post_restore_barrier_active: refusing Start until every server has reported in after the database restore",
            format!("epoch={cluster_epoch}; nodes {waiting:?} must report in or be fence-confirmed"),
        ));
    }

    // Tier 2: Lock ALL nodes in deterministic ascending `id` order with `FOR NO KEY UPDATE` BEFORE
    // locking Tier 3 `sandboxes`! This guarantees atomic capacity (RAM + disk) reservation
    // across concurrent Starts AND zero `40P01` deadlocks against heartbeats, sweeper, execs, and SSH!
    let all_nodes: Vec<SchedNodeRow> = sqlx::query_as(
        "SELECT id, protocol, ssh_addr, status, barrier_cleared_epoch,
                total_vcpus, vm_slots, total_ram_mib, total_disk_mib, free_ram_mib, free_disk_mib,
                quarantined_disk_mib, lane_mib, wipe_debt_mib, storage_fault, network_fault, cached_sandboxes, bases
         FROM nodes
         ORDER BY id ASC
         FOR NO KEY UPDATE",
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    // Compute exact live (`Starting`+`Running`+`Stopping`) disk and RAM reservations directly from
    // `activations` while holding Tier 2 node locks — zero drift/leak and strict 1.0x overcommit!
    // A deleted Sandbox's VM keeps its vCPUs, memory, slot and disk until its server confirms
    // that the VM is gone: Delete ends the activation before the server has stopped the VM, and
    // the server counts the disk of a VM that runs among the room it reports.
    let act_res_rows: Vec<(String, i64, i64, i64, i64, i64, i64, i64)> = sqlx::query_as(
        "SELECT node_id,
                count(*) AS live_vms,
                COALESCE(SUM(reserved_vcpus), 0)::bigint AS live_vcpus,
                COALESCE(SUM(reserved_disk_mib), 0)::bigint AS live_disk_mib,
                COALESCE(MAX(reserved_disk_mib), 0)::bigint AS largest_disk_mib,
                COALESCE(SUM(CASE WHEN phase = 'Starting' THEN reserved_base_mib ELSE 0 END), 0)::bigint AS starting_base_mib,
                COALESCE(SUM(reserved_ram_mib), 0)::bigint AS live_ram_mib,
                COALESCE(SUM(CASE WHEN phase = 'Starting' THEN reserved_ram_mib ELSE 0 END), 0)::bigint AS starting_ram_mib
         FROM (
             SELECT node_id, phase, reserved_vcpus, reserved_disk_mib, reserved_base_mib, reserved_ram_mib
             FROM activations
             WHERE ended_at IS NULL AND phase IN ('Starting', 'Running', 'Stopping')
             UNION ALL
             SELECT a.node_id, a.phase, a.reserved_vcpus, s.disk_gib::bigint * 1024, 0, a.reserved_ram_mib
             FROM sandboxes s
             JOIN activations a
               ON a.sandbox_id = s.id AND a.cluster_epoch = s.authoritative_epoch AND a.generation = s.authoritative_generation
             WHERE s.state = 'Deleted' AND s.deleted_confirmed_at IS NULL AND s.node_id IS NOT NULL
               AND a.end_reason = 'deleted' AND a.phase IN ('Starting', 'Running', 'Stopping')
         ) counted
         GROUP BY node_id",
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let mut node_live_vms: std::collections::BTreeMap<String, i64> = std::collections::BTreeMap::new();
    let mut node_live_vcpus: std::collections::BTreeMap<String, i64> = std::collections::BTreeMap::new();
    let mut node_live_reserved: std::collections::BTreeMap<String, i64> =
        std::collections::BTreeMap::new();
    let mut node_live_ram_reserved: std::collections::BTreeMap<String, i64> =
        std::collections::BTreeMap::new();
    let mut node_starting_ram_reserved: std::collections::BTreeMap<String, i64> =
        std::collections::BTreeMap::new();
    let mut node_largest_reserved: std::collections::BTreeMap<String, i64> = std::collections::BTreeMap::new();
    let mut node_starting_base: std::collections::BTreeMap<String, i64> = std::collections::BTreeMap::new();
    for (nid, live_vms, live_vcpus, live_disk, largest_disk, starting_base, live_ram, starting_ram) in act_res_rows {
        node_live_vms.insert(nid.clone(), live_vms);
        node_live_vcpus.insert(nid.clone(), live_vcpus);
        node_live_reserved.insert(nid.clone(), live_disk);
        node_largest_reserved.insert(nid.clone(), largest_disk);
        node_starting_base.insert(nid.clone(), starting_base);
        node_live_ram_reserved.insert(nid.clone(), live_ram);
        node_starting_ram_reserved.insert(nid, starting_ram);
    }

    // Tier 3: `sandboxes`.
    let sbx: StartRow = sqlx::query_as(
        "SELECT state, recovery_state, vcpus, ram_mib, disk_gib, base_version,
                (SELECT b.sha256 FROM bases b WHERE b.version = base_version) AS base_sha256,
                (SELECT b.disk_bytes FROM bases b WHERE b.version = base_version) AS base_disk_bytes,
                kernel_version,
                (SELECT b.sha256 FROM bases b WHERE b.version = kernel_version) AS kernel_sha256, isolated,
                authoritative_epoch, authoritative_generation, local_ahead_generation, node_id,
                vsock_socket, local_ahead_of_s3, restore_point_id, restored_from_backup_at,
                save_status
         FROM sandboxes WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
    .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "sandbox not found"))?;

    if only_where_it_ran && sbx.node_id != preferred_node_id {
        return Err(api_err(StatusCode::CONFLICT, NOT_WHERE_IT_RAN));
    }
    match sbx.state.as_str() {
        "Running" => {
            let cur_nid = sbx.node_id.clone().ok_or_else(|| {
                api_err(StatusCode::INTERNAL_SERVER_ERROR, "Running sandbox missing node_id")
            })?;
            if let Some(ref pref) = preferred_node_id {
                if pref != &cur_nid {
                    return Err(api_err(
                        StatusCode::CONFLICT,
                        format!("sandbox is already Running on {cur_nid}; stop it before moving to {pref}"),
                    ));
                }
            }
            let cur_node = all_nodes
                .iter()
                .find(|n| n.id == cur_nid)
                .ok_or_else(|| api_err(StatusCode::INTERNAL_SERVER_ERROR, "owner node missing"))?;
            if cur_node.status != "online" {
                return Err(api_err_host(
                    StatusCode::CONFLICT,
                    format!("the Sandbox's server is {}; refusing Start until it recovers", cur_node.status),
                    format!("owner node {cur_nid}"),
                ));
            }
            let ssh_addr = cur_node.ssh_addr.clone();
            tx.commit().await.ok();
            return Ok(StartedSandboxInfo {
                sandbox_id: id,
                state: "Running".into(),
                node_id: cur_nid,
                ssh_addr,
                vsock_socket: sbx.vsock_socket.unwrap_or_default(),
                cluster_epoch: sbx.authoritative_epoch,
                generation: sbx.authoritative_generation,
                restored_from_s3: false,
                restore_ms: 0,
                boot_ms: 0,
                restored_from_backup_at: sbx.restored_from_backup_at,
                recovered_from: None,
            });
        }
        "Starting" | "Stopping" | "Deleted" => {
            return Err(api_err(
                StatusCode::CONFLICT,
                format!("cannot Start sandbox in state '{}'", sbx.state),
            ));
        }
        "Stopped" | "Lost" => {}
        other => {
            return Err(api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("unexpected sandbox state '{other}'"),
            ));
        }
    }

    // Hard activation exclusion check (backed by partial unique index `idx_activations_one_live_per_sandbox`!):
    let open_act: Option<(i64, i64, String, String)> = sqlx::query_as(
        "SELECT cluster_epoch, generation, node_id, phase FROM activations WHERE sandbox_id = $1 AND ended_at IS NULL",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if let Some((open_ep, open_gen, open_nid, open_phase)) = open_act {
        return Err(api_err_host(
            StatusCode::CONFLICT,
            "sandbox still has an open activation; refusing duplicate Start until its server confirms termination or is fenced",
            format!("epoch={open_ep}, gen={open_gen}, node='{open_nid}', phase='{open_phase}'"),
        ));
    }

    let mut old_node_fenced = false;
    if let Some(ref old_nid) = sbx.node_id {
        if let Some(old_node) = all_nodes.iter().find(|n| &n.id == old_nid) {
            if old_node.status == "unreachable" && !sbx.needs_no_last_node() {
                return Err(api_err_host(
                    StatusCode::CONFLICT,
                    "the Sandbox's server is unreachable; refusing Start until it reconnects or an operator fence-confirms it",
                    format!("owner node '{old_nid}'"),
                ));
            }
            if old_node.status == "fenced" {
                old_node_fenced = true;
            }
        }
    }

    let mut online_nodes: Vec<SchedNodeRow> = all_nodes
        .into_iter()
        .filter(|n| n.status == "online" && n.barrier_cleared_epoch >= cluster_epoch)
        .filter(|n| !not_reached.contains(&n.id))
        .collect();
    online_nodes.sort_by(|a, b| b.free_ram_mib.cmp(&a.free_ram_mib).then_with(|| a.id.cmp(&b.id)));

    if online_nodes.is_empty() {
        return Err(api_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "no online fence-cleared compute nodes",
        ));
    }
    // During an upgrade, a node of the release before gives a save up at 540 s: a disk above
    // what that release allowed never saves there, so it does not start there.
    let saves_too_soon = |n: &SchedNodeRow| sbx.disk_gib > LARGEST_DISK_GIB_SAVED_BY_TIME && n.protocol.is_none_or(|p| p < SAVES_BY_PROGRESS as i32);
    let too_large_for = |n: &SchedNodeRow| {
        api_err_host(
            StatusCode::CONFLICT,
            format!("a disk above {LARGEST_DISK_GIB_SAVED_BY_TIME} GiB starts only on a server of this release; upgrade the server"),
            format!("node '{}'", n.id),
        )
    };

    let expected_local_gen = sbx
        .local_ahead_generation
        .unwrap_or(sbx.authoritative_generation);
    // The memory the node lets the VM use (its unit's `MemoryMax`), not only the guest's.
    let need_ram_mib = vm_memory_max_mib(sbx.ram_mib as u64) as i64;
    let need_disk_mib = (sbx.disk_gib as i64) * 1024;
    // A disk is a clone of its base image and never smaller than it: a larger image would
    // make a larger disk than the one the capacity rule counts.
    if sbx.base_disk_bytes > need_disk_mib << 20 {
        return Err(api_err(
            StatusCode::CONFLICT,
            format!("base image '{}' ({} bytes) is larger than the Sandbox's {} GiB disk", sbx.base_version, sbx.base_disk_bytes, sbx.disk_gib),
        ));
    }

    // Capacity accounting (ADR 0011 Decision 1, ADR 0025 point 9):
    // - Disk: every open activation reserves its disk's size, and the disks of a node's open
    //   activations need `ortam_proto::disk_room_needed_mib` of its group: each disk, and the
    //   save lanes made for the largest of them. A node's `free_disk_mib` is its group less what
    //   everything else holds (base images, stopped and quarantined disks, what is being wiped).
    //   The rule is the same whether the Start restores or resumes a local disk.
    // - RAM: strict 1.0x overcommit with `max(4 GiB, 10% RAM)` host reserve (`docs/contract.md:15,170`),
    //   counting all open `Starting`/`Running`/`Stopping` `reserved_ram_mib` against
    //   `total_ram_mib - host_reserve` AND deducting in-flight `Starting` reservations from
    //   live `free_ram_mib` (`MemAvailable`).
    let live_res_of = |n: &SchedNodeRow| -> i64 {
        node_live_reserved.get(&n.id).copied().unwrap_or(0)
    };
    let largest_res_of = |n: &SchedNodeRow| -> i64 { node_largest_reserved.get(&n.id).copied().unwrap_or(0) };
    let live_ram_res_of = |n: &SchedNodeRow| -> i64 {
        node_live_ram_reserved.get(&n.id).copied().unwrap_or(0)
    };
    let starting_ram_res_of = |n: &SchedNodeRow| -> i64 {
        node_starting_ram_reserved.get(&n.id).copied().unwrap_or(0)
    };
    let host_ram_reserve_of = |n: &SchedNodeRow| -> i64 {
        4096i64.max(n.total_ram_mib / 10)
    };
    let schedulable_ram_of = |n: &SchedNodeRow| -> i64 {
        let cap_rem = n
            .total_ram_mib
            .saturating_sub(host_ram_reserve_of(n))
            .saturating_sub(live_ram_res_of(n));
        let phys_rem = n.free_ram_mib.saturating_sub(starting_ram_res_of(n));
        cap_rem.min(phys_rem)
    };
    // CPU: the vCPUs of every open activation on a node, this Start's included, stay within
    // `vcpus_per_thread` times the node's hardware threads (`capacity::vcpu_limit`).
    let need_vcpus = i64::from(sbx.vcpus);
    let live_vcpus_of = |n: &SchedNodeRow| -> i64 { node_live_vcpus.get(&n.id).copied().unwrap_or(0) };
    let vcpu_limit_of = |n: &SchedNodeRow| -> i64 { capacity::vcpu_limit(n.total_vcpus, st.vcpus_per_thread) };
    let cpu_ok = |n: &SchedNodeRow| -> bool { live_vcpus_of(n) + need_vcpus <= vcpu_limit_of(n) };
    let cpu_diag = |n: &SchedNodeRow| -> String {
        format!(
            "node '{}' (threads={}, vcpus_per_thread={}, vcpu_limit={}, live_vcpus={}, need_vcpus={})",
            n.id,
            n.total_vcpus,
            st.vcpus_per_thread,
            vcpu_limit_of(n),
            live_vcpus_of(n),
            need_vcpus,
        )
    };
    // VM slots: every open activation holds one of the node's slots, which its VM runs in.
    let live_vms_of = |n: &SchedNodeRow| -> i64 { node_live_vms.get(&n.id).copied().unwrap_or(0) };
    let slot_ok = |n: &SchedNodeRow| -> bool { live_vms_of(n) < i64::from(n.vm_slots) };
    let slot_diag =
        |n: &SchedNodeRow| -> String { format!("node '{}' (vm_slots={}, live_vms={})", n.id, n.vm_slots, live_vms_of(n)) };
    // Memory, CPU and VM slots: what no eviction can make room for.
    let ram_headroom_ok =
        |n: &SchedNodeRow| -> bool { schedulable_ram_of(n) >= need_ram_mib && cpu_ok(n) && slot_ok(n) };
    // A node that does not hold the Sandbox's base image downloads it for this Start, into
    // the same pool. The Start reserves that room, once and not as a disk, until it runs: by
    // then the node counts the image among what its pool holds.
    // In whole extents of 4 MiB, as the node makes its volume.
    let base_mib = ((sbx.base_disk_bytes + (4 << 20) - 1) >> 22) << 2;
    let need_base_on = |n: &SchedNodeRow| -> i64 {
        let holds_base = n.bases.iter().any(|b| b.version == sbx.base_version);
        if holds_base { 0 } else { base_mib }
    };
    let starting_base_of = |n: &SchedNodeRow| -> i64 { node_starting_base.get(&n.id).copied().unwrap_or(0) };
    // What the Sandbox's own disk on a node holds of that node's group. The node does not
    // report it as free, and a Start there takes it over: the disk becomes a running one.
    let own_kept_on = |n: &SchedNodeRow| -> i64 { n.cached_sandboxes.iter().filter(|c| c.sandbox_id == id).map(|c| c.kept_mib).sum() };
    // The room the node's Sandboxes need with this one among them, and the images being
    // downloaded for Starts, less what this Sandbox's own disk there already holds.
    let want_free_on = |n: &SchedNodeRow| -> i64 {
        ortam_proto::disk_room_needed_mib(
            live_res_of(n).saturating_add(need_disk_mib),
            largest_res_of(n).max(need_disk_mib),
            &n.lane_mib.0,
        )
        .saturating_add(starting_base_of(n))
        .saturating_add(need_base_on(n))
        .saturating_sub(own_kept_on(n))
    };
    // What cannot be had by evicting stopped disks: more than the group is large, whatever the
    // Sandbox's own disk holds of it, or a group that is not whole. (What quarantined disks hold
    // is in what the node reports as not free, like everything else.)
    let fits_pool = |n: &SchedNodeRow| -> bool {
        n.storage_fault.is_none() && want_free_on(n).saturating_add(own_kept_on(n)) <= n.total_disk_mib
    };
    // Room now, or once what the node is wiping is wiped.
    let disk_free_now = |n: &SchedNodeRow| -> bool { fits_pool(n) && n.free_disk_mib >= want_free_on(n) };
    let disk_headroom_ok = |n: &SchedNodeRow| -> bool {
        fits_pool(n) && n.free_disk_mib.saturating_add(n.wipe_debt_mib) >= want_free_on(n)
    };
    let shortfall = |n: &SchedNodeRow| Shortfall {
        node_id: n.id.clone(),
        want_free_mib: want_free_on(n),
    };
    let ram_diag = |n: &SchedNodeRow| -> String {
        format!(
            "node '{}' (total_ram={} MiB, host_reserve={} MiB, live_ram_reserved={} MiB, free_ram={} MiB, starting_ram={} MiB, avail_ram={} MiB, need_ram={} MiB)",
            n.id,
            n.total_ram_mib,
            host_ram_reserve_of(n),
            live_ram_res_of(n),
            n.free_ram_mib,
            starting_ram_res_of(n),
            schedulable_ram_of(n),
            need_ram_mib,
        )
    };
    // What a node lacks, in the order the refusal across all nodes names it: vCPUs, then
    // memory, then a VM slot.
    let compute_shortage = |n: &SchedNodeRow| -> (&'static str, String) {
        if !cpu_ok(n) {
            ("insufficient_cpu_capacity", cpu_diag(n))
        } else if schedulable_ram_of(n) < need_ram_mib {
            ("insufficient_ram_capacity", ram_diag(n))
        } else {
            ("insufficient_vm_slots", slot_diag(n))
        }
    };
    let compute_refusal = |n: &SchedNodeRow| -> ApiErr {
        let (code, diag) = compute_shortage(n);
        api_err(StatusCode::SERVICE_UNAVAILABLE, format!("{code}: {diag}"))
    };
    let cap_diag = |n: &SchedNodeRow| -> String {
        let live_r = live_res_of(n);
        format!(
            "node '{}' (total={} MiB, free_disk={} MiB, being_wiped={} MiB, live_reserved={} MiB, quarantined={} MiB, storage_fault={:?}, need={} MiB, base_image={} MiB, needs_free={} MiB)",
            n.id,
            n.total_disk_mib,
            n.free_disk_mib,
            n.wipe_debt_mib,
            live_r,
            n.quarantined_disk_mib,
            n.storage_fault,
            need_disk_mib,
            need_base_on(n),
            want_free_on(n),
        )
    };

    // A node that cannot enforce its network table comes last for a Sandbox with a network:
    // it would refuse the Start. Then the node that still holds the stopped Sandbox's saved
    // disk, where the Start needs no restore. Then by remaining schedulable RAM descending,
    // then `id`.
    let would_refuse = |n: &SchedNodeRow| !sbx.isolated && n.network_fault.is_some();
    let saved_disk_on = sbx.node_id.as_deref().filter(|_| sbx.state == "Stopped" && !sbx.local_ahead_of_s3);
    let holds_saved_disk = |n: &SchedNodeRow| {
        saved_disk_on == Some(n.id.as_str())
            && capacity::holds_saved_disk(
                &n.cached_sandboxes,
                id,
                sbx.authoritative_epoch,
                sbx.restore_point_id,
            )
    };
    online_nodes.sort_by(|a, b| {
        would_refuse(a)
            .cmp(&would_refuse(b))
            .then_with(|| holds_saved_disk(b).cmp(&holds_saved_disk(a)))
            .then_with(|| schedulable_ram_of(b).cmp(&schedulable_ram_of(a)))
            .then_with(|| a.id.cmp(&b.id))
    });

    let must_use_local_cache = sbx.local_ahead_of_s3 && !old_node_fenced;
    let recovered_from = (sbx.state == "Lost").then(|| RecoveredFrom::of(must_use_local_cache, sbx.restore_point_id));
    if recovered_from.is_some_and(RecoveredFrom::needs_asking) && !recover_lost {
        return Err(lost_needs_recover(&mut tx, sbx.recovery_state.as_deref(), sbx.restore_point_id).await);
    }
    let recovered_from = recovered_from.map(RecoveredFrom::as_str);
    let chosen = if must_use_local_cache {
        let pinned_nid = sbx.node_id.as_deref().ok_or_else(|| {
            api_err(StatusCode::CONFLICT, "local_ahead_of_s3 sandbox has no owning node")
        })?;
        if let Some(ref pref) = preferred_node_id {
            if pref != pinned_nid {
                return Err(api_err(
                    StatusCode::CONFLICT,
                    format!(
                        "sandbox has newer un-uploaded local disk on '{pinned_nid}'; refusing Start on '{pref}' to prevent silent rollback"
                    ),
                ));
            }
        }
        let candidate = online_nodes
            .iter()
            .find(|n| n.id == pinned_nid)
            .cloned()
            .ok_or_else(|| {
                api_err_host(
                    StatusCode::CONFLICT,
                    "the server holding the Sandbox's newer local disk is offline",
                    format!("node '{pinned_nid}'"),
                )
            })?;
        if saves_too_soon(&candidate) {
            return Err(too_large_for(&candidate));
        }
        if !ram_headroom_ok(&candidate) {
            return Err(compute_refusal(&candidate));
        }
        if !disk_headroom_ok(&candidate) {
            short_on_disk.extend(fits_pool(&candidate).then(|| shortfall(&candidate)));
            return Err(api_err(
                StatusCode::INSUFFICIENT_STORAGE,
                format!(
                    "insufficient_disk_capacity: {} — discard quarantined disks or add capacity",
                    cap_diag(&candidate)
                ),
            ));
        }
        candidate
    } else if let Some(ref pref) = preferred_node_id {
        let candidate = online_nodes
            .iter()
            .find(|n| &n.id == pref)
            .cloned()
            .ok_or_else(|| {
                api_err(
                    StatusCode::CONFLICT,
                    format!("preferred node '{pref}' is not online"),
                )
            })?;
        if saves_too_soon(&candidate) {
            return Err(too_large_for(&candidate));
        }
        if !ram_headroom_ok(&candidate) {
            return Err(compute_refusal(&candidate));
        }
        if !disk_headroom_ok(&candidate) {
            short_on_disk.extend(fits_pool(&candidate).then(|| shortfall(&candidate)));
            return Err(api_err(
                StatusCode::INSUFFICIENT_STORAGE,
                format!(
                    "insufficient_disk_capacity: {} — discard quarantined disks or add capacity",
                    cap_diag(&candidate)
                ),
            ));
        }
        candidate
    } else if online_nodes.iter().all(saves_too_soon) {
        return Err(api_err(
            StatusCode::SERVICE_UNAVAILABLE,
            format!("a disk above {LARGEST_DISK_GIB_SAVED_BY_TIME} GiB starts only on a server of this release; no such server is online"),
        ));
    } else if let Some(fits) = online_nodes
        .iter()
        .filter(|n| !saves_too_soon(n))
        .find(|n| !would_refuse(n) && ram_headroom_ok(n) && disk_free_now(n))
        .or_else(|| online_nodes.iter().filter(|n| !saves_too_soon(n)).find(|n| !would_refuse(n) && ram_headroom_ok(n) && disk_headroom_ok(n)))
        .or_else(|| online_nodes.iter().filter(|n| !saves_too_soon(n)).find(|n| ram_headroom_ok(n) && disk_free_now(n)))
        .or_else(|| online_nodes.iter().filter(|n| !saves_too_soon(n)).find(|n| ram_headroom_ok(n) && disk_headroom_ok(n)))
    {
        fits.clone()
    } else {
        let any_ram_ok = online_nodes.iter().filter(|n| !saves_too_soon(n)).any(&ram_headroom_ok);
        if any_ram_ok {
            short_on_disk.extend(
                online_nodes
                    .iter()
                    // Room is made only where the Start may go.
                    .filter(|n| ram_headroom_ok(n) && fits_pool(n) && !would_refuse(n) && !saves_too_soon(n))
                    .map(shortfall),
            );
            // What each node lacks: disk, or what it was left out for before disk was looked at.
            let lacks = |n: &SchedNodeRow| if ram_headroom_ok(n) { cap_diag(n) } else { compute_shortage(n).1 };
            let diags: Vec<String> = online_nodes.iter().filter(|n| !saves_too_soon(n)).map(lacks).collect();
            return Err(api_err(
                StatusCode::INSUFFICIENT_STORAGE,
                format!(
                    "insufficient_disk_capacity across online nodes [{}] — discard quarantined disks or add capacity",
                    diags.join("; ")
                ),
            ));
        }
        // Only the nodes the Start may go to say what is missing.
        let eligible = || online_nodes.iter().filter(|n| !saves_too_soon(n));
        let diags: Vec<String> = eligible().map(|n| compute_shortage(n).1).collect();
        let has_ram = |n: &SchedNodeRow| schedulable_ram_of(n) >= need_ram_mib;
        // A node with the memory and the vCPUs was left out for its VM slots alone, or one with
        // the memory for its vCPUs: that is what is missing.
        let what = if eligible().any(|n| has_ram(n) && cpu_ok(n)) {
            "insufficient_vm_slots across online nodes"
        } else if eligible().any(has_ram) {
            "insufficient_cpu_capacity across online nodes"
        } else {
            "no online compute node has the memory and CPU capacity"
        };
        return Err(api_err(StatusCode::SERVICE_UNAVAILABLE, format!("{what} [{}]", diags.join("; "))));
    };

    let others_may_take_it = !must_use_local_cache && preferred_node_id.is_none() && online_nodes.iter().filter(|n| !saves_too_soon(n)).count() > 1;
    let target_node_id = chosen.id.clone();
    let target_ssh = chosen.ssh_addr.clone();
    let new_gen = if sbx.authoritative_epoch < cluster_epoch {
        1
    } else {
        sbx.authoritative_generation
            .checked_add(1)
            .ok_or_else(|| api_err(StatusCode::CONFLICT, "sandbox generation overflow"))?
    };
    let is_cold_recovery =
        (sbx.state == "Lost" || (sbx.local_ahead_of_s3 && old_node_fenced)) && !must_use_local_cache;
    // The node boots from its local disk in two cases: the disk is the newest copy there is
    // (`must_use_local_cache`, at the generation Control names), or it is still the unwritten copy
    // of the restore point the Start would restore (the node checks its own record, whatever
    // Starts were tried since). Otherwise it restores from object storage.
    let expected_cache_generation = must_use_local_cache.then_some(expected_local_gen);

    // A Start that could not be waited for the least time before its caller is due is not begun.
    if too_late_to_send(st, answer_by) {
        return Err(not_sent_in_time());
    }

    // Reserve activation AND full 1.0x virtual disk + RAM capacity atomically inside the same tx!
    sqlx::query(
        "INSERT INTO activations(sandbox_id, cluster_epoch, generation, node_id, phase, op_id, is_cold_recovery, reserved_disk_mib, reserved_ram_mib, reserved_vcpus, kernel_version, reserved_base_mib, disk_gib)
         VALUES ($1, $2, $3, $4, 'Starting', $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(id)
    .bind(cluster_epoch)
    .bind(new_gen)
    .bind(&target_node_id)
    .bind(op_id)
    .bind(is_cold_recovery)
    .bind(need_disk_mib)
    .bind(need_ram_mib)
    .bind(sbx.vcpus)
    .bind(&sbx.kernel_version)
    .bind(need_base_on(&chosen))
    .bind(sbx.disk_gib)
    .execute(&mut *tx)
    .await
    .map_err(|e| api_err_host(StatusCode::CONFLICT, "another Start of this Sandbox is in progress", e))?;

    let new_live_reserved = live_res_of(&chosen).saturating_add(need_disk_mib);
    sqlx::query("UPDATE nodes SET reserved_disk_mib = $2 WHERE id = $1")
        .bind(&target_node_id)
        .bind(new_live_reserved)
        .execute(&mut *tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    sqlx::query(
        "UPDATE sandboxes
         SET state = 'Starting',
             node_id = $2,
             authoritative_epoch = $3,
             authoritative_generation = $4,
             recovery_state = NULL,
             local_ahead_of_s3 = CASE WHEN $5 THEN false ELSE local_ahead_of_s3 END,
             local_ahead_generation = CASE WHEN $5 THEN NULL ELSE local_ahead_generation END,
             -- A run starts without a failed autosave.
             last_autosave = last_autosave || jsonb_build_object('failing', false),
             updated_at = now()
         WHERE id = $1",
    )
    .bind(id)
    .bind(&target_node_id)
    .bind(cluster_epoch)
    .bind(new_gen)
    .bind(is_cold_recovery)
    .execute(&mut *tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    tx.commit()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    // Run manifest loading + pre-dispatch gate + node RPC + completion ALL inside a detached task
    // immediately after `tx.commit()` so caller disconnect CANNOT cancel Control in any window!
    let st_bg = st.clone();
    let target_nid_bg = target_node_id.clone();
    let sbx_state_prev = sbx.state.clone();
    let sbx_recovery_prev = sbx.recovery_state.clone();
    let sbx_node_prev = sbx.node_id.clone();
    let sbx_rp_prev = sbx.restore_point_id;
    let sbx_ahead_prev = sbx.local_ahead_of_s3;
    let sbx_ahead_gen_prev = sbx.local_ahead_generation;
    let sbx_vcpus = sbx.vcpus;
    let sbx_ram_mib = sbx.ram_mib;
    let sbx_disk_gib = sbx.disk_gib;
    let sbx_base_version = sbx.base_version.clone();
    let sbx_base_sha256 = sbx.base_sha256.clone();
    let sbx_kernel_version = sbx.kernel_version.clone();
    let sbx_kernel_sha256 = sbx.kernel_sha256.clone();
    let sbx_isolated = sbx.isolated;
    let start_res: Result<Launch, ApiErr> =
        tokio::spawn(async move {
            let revert_starting = |reason: &'static str| {
                let st_r = st_bg.clone();
                let nid_r = target_nid_bg.clone();
                let state_prev = sbx_state_prev.clone();
                let rec_prev = sbx_recovery_prev.clone();
                let node_prev = sbx_node_prev.clone();
                async move {
                    // ADR 0011 Decision 4 Lock Order: Tier 0 shared -> Tier 2 `nodes` ->
                    // Tier 3 `sandboxes` -> Tier 6 `activations`!
                    // Only revert if activation is STILL in `Starting` (never clobber a heartbeat-promoted `Running`!)
                    let mut reverted = false;
                    if let Ok(mut rtx) = st_r.db.begin().await {
                        let _ = lock_shared_cluster_tx(&mut rtx).await;
                        let _ = sqlx::query("SELECT id FROM nodes WHERE id = $1 OR id = $2 ORDER BY id FOR NO KEY UPDATE")
                            .bind(&nid_r)
                            .bind(&node_prev)
                            .fetch_all(&mut *rtx)
                            .await;
                        let _ = sqlx::query("SELECT id FROM sandboxes WHERE id = $1 FOR UPDATE")
                            .bind(id)
                            .fetch_optional(&mut *rtx)
                            .await;
                        let closed = sqlx::query(
                            "UPDATE activations
                             SET ended_at = now(), end_reason = $5, reserved_disk_mib = 0
                             WHERE sandbox_id = $1 AND cluster_epoch = $2 AND generation = $3
                               AND node_id = $4 AND phase = 'Starting' AND ended_at IS NULL",
                        )
                        .bind(id)
                        .bind(cluster_epoch)
                        .bind(new_gen)
                        .bind(&nid_r)
                        .bind(reason)
                        .execute(&mut *rtx)
                        .await;
                        if closed.map(|r| r.rows_affected() > 0).unwrap_or(false) {
                            let _ = sqlx::query(
                                "UPDATE nodes
                                 SET reserved_disk_mib = COALESCE(
                                     (SELECT SUM(reserved_disk_mib) FROM activations
                                      WHERE node_id = $1 AND phase IN ('Starting', 'Running', 'Stopping') AND ended_at IS NULL),
                                     0
                                 )
                                 WHERE id = $1",
                            )
                            .bind(&nid_r)
                            .execute(&mut *rtx)
                            .await;
                            let restored = sqlx::query(
                                "UPDATE sandboxes
                                 SET state = $2, node_id = $3, recovery_state = $4,
                                     -- A cold recovery did not happen: its fenced server still holds the
                                     -- newer disk, unless it came back and quarantined it meanwhile.
                                     local_ahead_of_s3 = local_ahead_of_s3 OR still_ahead,
                                     local_ahead_generation = CASE WHEN still_ahead THEN $8 ELSE local_ahead_generation END,
                                     updated_at = now()
                                 FROM (SELECT $7 AND EXISTS (SELECT 1 FROM nodes WHERE id = $3 AND status = 'fenced') AS still_ahead) prev
                                 WHERE id = $1 AND state IN ('Starting', 'Lost')
                                   AND authoritative_epoch = $5 AND authoritative_generation = $6",
                            )
                            .bind(id)
                            .bind(&state_prev)
                            .bind(&node_prev)
                            .bind(&rec_prev)
                            .bind(cluster_epoch)
                            .bind(new_gen)
                            .bind(sbx_ahead_prev)
                            .bind(sbx_ahead_gen_prev)
                            .execute(&mut *rtx)
                            .await;
                            reverted = restored.is_ok_and(|r| r.rows_affected() > 0);
                        }
                        reverted &= rtx.commit().await.is_ok();
                    }
                    reverted
                }
            };

            // A clean disk saved as a restore point Control committed is only a copy of what
            // storage has, and the node may replace it (ADR 0025, point 9's "committed"). Which
            // one the node's disk may be saved as: what Control committed last of a run of the
            // Sandbox there (a Stop's or a stopped save's answer, known before any report), and
            // what the node last reported (a clone's restore point, one GC collected, a save that
            // found nothing changed). The node replaces its disk only when its own record says
            // clean and saved as exactly one of them.
            let replaceable_saved_as: Vec<Uuid> = sqlx::query_scalar(
                "SELECT COALESCE(array_agg(DISTINCT x), '{}') FROM (
                     (SELECT rp.id AS x FROM restore_points rp
                      JOIN activations a ON a.sandbox_id = rp.sandbox_id AND a.generation = rp.generation
                      WHERE rp.sandbox_id = $2 AND a.node_id = $1 AND a.phase IN ('Running', 'Stopping')
                      ORDER BY a.cluster_epoch DESC, rp.generation DESC, rp.captured_at DESC
                      LIMIT 1)
                     UNION ALL
                     (SELECT (e->>'restore_point_id')::uuid AS x
                      FROM nodes n, jsonb_array_elements(n.cached_sandboxes) e
                      WHERE n.id = $1 AND (e->>'sandbox_id')::uuid = $2
                        AND NOT COALESCE((e->>'local_dirty')::bool, true)
                        AND (EXISTS (SELECT 1 FROM restore_points rp WHERE rp.id = (e->>'restore_point_id')::uuid)
                             OR EXISTS (SELECT 1 FROM allocated_manifests am
                                        WHERE am.id = (e->>'restore_point_id')::uuid AND am.committed_at IS NOT NULL)))
                 ) t WHERE x IS NOT NULL",
            )
            .bind(&target_nid_bg)
            .bind(id)
            .fetch_one(&st_bg.db)
            .await
            .unwrap_or_default();

            // Skip unwrapping pack keys when `must_use_local_cache == true`.
            let (restore_manifest, pack_keys) = if must_use_local_cache {
                (None, Vec::new())
            } else if let Some(rp_id) = sbx_rp_prev {
                match st_bg.fetch_restore_manifest_and_keys(rp_id).await {
                    Ok((m, keys)) => (Some(m), keys),
                    Err(e) => {
                        revert_starting("manifest_load_failed").await;
                        return Err(api_err(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("load restore point {rp_id}: {e}"),
                        ));
                    }
                }
            } else {
                (None, Vec::new())
            };

            let node_req = NodeStartSandboxReq {
                sandbox_id: id,
                generation: new_gen,
                cluster_epoch,
                barrier_token: Some(barrier_token),
                expected_cache_generation,
                must_use_local_cache,
                vcpus: sbx_vcpus,
                ram_mib: sbx_ram_mib,
                disk_gib: sbx_disk_gib,
                base_version: sbx_base_version,
                base_sha256: sbx_base_sha256,
                kernel_version: sbx_kernel_version,
                kernel_sha256: sbx_kernel_sha256,
                isolated: sbx_isolated,
                restore_manifest,
                pack_keys,
                restore_point_id: sbx_rp_prev,
                replaceable_saved_as,
            };

            // Pre-dispatch authorization gate: re-verify our open `Starting` activation is STILL active
            // on an `online` node AND refresh `phase_updated_at = now(), missed_heartbeats = 0`!
            let dispatch_ok = sqlx::query(
                "UPDATE activations
                 SET phase_updated_at = now(),
                     missed_heartbeats = 0
                 WHERE sandbox_id = $1
                   AND cluster_epoch = $2
                   AND generation = $3
                   AND node_id = $4
                   AND phase = 'Starting'
                   AND ended_at IS NULL
                   AND EXISTS (SELECT 1 FROM nodes WHERE id = $4 AND status = 'online')",
            )
            .bind(id)
            .bind(cluster_epoch)
            .bind(new_gen)
            .bind(&target_nid_bg)
            .execute(&st_bg.db)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
            if dispatch_ok.rows_affected() == 0 {
                revert_starting("aborted_before_dispatch").await;
                return Err(api_err(
                    StatusCode::CONFLICT,
                    "sandbox Start activation was superseded before node dispatch",
                ));
            }
            // Too little time left to wait for the node: not sent, so nothing is left behind.
            if too_late_to_send(&st_bg, answer_by) {
                revert_starting("aborted_before_dispatch").await;
                return Err(not_sent_in_time());
            }

            // Waited for while the node's reports show the Start going forward (`starts`); watched
            // until the outcome is in the database, for the Executes that wait for it.
            let watching = st_bg.starts.sent(&target_nid_bg, (id, cluster_epoch.max(1), new_gen), answer_by);
            let answer = st_bg.post_internal_classified(
                &target_nid_bg,
                "/internal/v1/sandboxes/start",
                &node_req,
                // Past the watch's own end, which says why.
                Some(st_bg.starts.bounds().ceiling + Duration::from_secs(60)),
            );
            let answered = tokio::select! {
                answered = answer => answered,
                why = watching.given_up() => {
                    return Err(api_err(
                        StatusCode::BAD_GATEWAY,
                        format!("node start outcome unknown (activation retained for reconciliation): {why}"),
                    ));
                }
            };
            let node_resp: NodeStartSandboxResp = match answered {
                Ok(r) => r,
                // The node had no free VM slot: one still held by a VM whose activation ended
                // here (a Delete, an orphan) until the node stops it.
                Err(RpcError::HttpStatus { status: StatusCode::TOO_MANY_REQUESTS, body }) => {
                    revert_starting("start_rejected").await;
                    return Err(api_err(
                        StatusCode::SERVICE_UNAVAILABLE,
                        format!("insufficient_vm_slots: node '{target_nid_bg}' refused the Start: {body}"),
                    ));
                }
                // The node's room is still being wiped, or a disk of the Sandbox there waits for
                // this Control's decision: nothing was done, and the Start can be asked for again
                // when the node says. Nothing more is evicted for it.
                Err(RpcError::HttpStatus { status: StatusCode::SERVICE_UNAVAILABLE, body }) => {
                    // A server that shuts down starts nothing: the Start is taken back as one not
                    // sent, and another server may take it.
                    let shutting_down = serde_json::from_str::<ortam_proto::NodeTryLater>(&body)
                        .is_ok_and(|later| later.error == ortam_proto::SERVER_SHUTTING_DOWN);
                    let reverted = revert_starting(if shutting_down { "start_not_sent" } else { "start_rejected" }).await;
                    let refused = try_later(&target_nid_bg, "the Start", &body);
                    return if shutting_down && reverted { Ok(Launch::NotSent(refused)) } else { Err(refused) };
                }
                Err(e) if e.not_executed() => {
                    let reason = if e.never_sent() { "start_not_sent" } else { "start_rejected" };
                    let reverted = revert_starting(reason).await;
                    let not_done = api_err(StatusCode::BAD_GATEWAY, format!("node start not done: {e}"));
                    return if e.never_sent() && reverted { Ok(Launch::NotSent(not_done)) } else { Err(not_done) };
                }
                Err(e) => {
                    return Err(api_err(
                        StatusCode::BAD_GATEWAY,
                        format!("node start outcome unknown (activation retained for reconciliation): {e}"),
                    ));
                }
            };

            // A cold recovery rolls back to the restore point, from storage or from a local disk
            // that is exactly that restore point.
            let recovered_from_loss = is_cold_recovery;
            let restored_ts: Option<DateTime<Utc>> = if recovered_from_loss {
                if let Some(rp_id) = sbx_rp_prev {
                    sqlx::query_scalar("SELECT captured_at FROM restore_points WHERE id = $1")
                        .bind(rp_id)
                        .fetch_optional(&st_bg.db)
                        .await
                        .ok()
                        .flatten()
                } else {
                    None
                }
            } else {
                None
            };

            // ADR 0011 Decision 4 Lock Order: Tier 0 shared -> Tier 2 `nodes` ->
            // Tier 3 `sandboxes` -> Tier 6 `activations`!
            let mut ctx = st_bg
                .db
                .begin()
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
            lock_shared_cluster_tx(&mut ctx)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            let _ = sqlx::query("SELECT id FROM nodes WHERE id = $1 FOR NO KEY UPDATE")
                .bind(&target_nid_bg)
                .fetch_optional(&mut *ctx)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            let _ = sqlx::query("SELECT id FROM sandboxes WHERE id = $1 FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *ctx)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            // Keep `activations.reserved_disk_mib` intact across `Running` for strict 1.0x virtual
            // capacity accounting (R10 P1-4 / P2-1); cleared only when the activation ends!
            // The idle time counts from when the Sandbox is up, however long the Start took.
            let act_upd = sqlx::query(
                "UPDATE activations
                 SET phase = 'Running',
                     vsock_socket = $5,
                     missed_heartbeats = 0,
                     phase_updated_at = now(),
                     last_active_at = CASE WHEN phase = 'Starting' THEN now() ELSE last_active_at END
                 WHERE sandbox_id = $1 AND cluster_epoch = $2 AND generation = $3 AND node_id = $4
                   AND phase IN ('Starting', 'Running') AND ended_at IS NULL",
            )
            .bind(id)
            .bind(cluster_epoch)
            .bind(new_gen)
            .bind(&target_nid_bg)
            .bind(&node_resp.vsock_socket)
            .execute(&mut *ctx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            let mut ok_applied = act_upd.rows_affected() > 0;
            if ok_applied {
                sqlx::query(
                    "UPDATE nodes
                     SET reserved_disk_mib = COALESCE(
                         (SELECT SUM(reserved_disk_mib) FROM activations
                          WHERE node_id = $1 AND phase IN ('Starting', 'Running', 'Stopping') AND ended_at IS NULL),
                         0
                     )
                     WHERE id = $1",
                )
                .bind(&target_nid_bg)
                .execute(&mut *ctx)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

                let clear_local_ahead = node_resp.restored_from_s3 || is_cold_recovery;
                let sbx_upd = sqlx::query(
                    "UPDATE sandboxes
                     SET state = 'Running',
                         stop_reason = NULL,
                         vsock_socket = $2,
                         recovery_state = NULL,
                         restored_from_backup_at = $3,
                         local_ahead_of_s3 = CASE WHEN $7 THEN false ELSE local_ahead_of_s3 END,
                         local_ahead_generation = CASE WHEN $7 THEN NULL WHEN local_ahead_of_s3 THEN $5 ELSE NULL END,
                         updated_at = now()
                     WHERE id = $1
                       AND authoritative_epoch = $4
                       AND authoritative_generation = $5
                       AND node_id = $6
                       AND state IN ('Starting', 'Running')",
                )
                .bind(id)
                .bind(&node_resp.vsock_socket)
                .bind(restored_ts)
                .bind(cluster_epoch)
                .bind(new_gen)
                .bind(&target_nid_bg)
                .bind(clear_local_ahead)
                .execute(&mut *ctx)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                ok_applied = sbx_upd.rows_affected() > 0;
            }

            if ok_applied {
                ctx.commit()
                    .await
                    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
            } else {
                ctx.rollback().await.ok();
            }

            Ok(Launch::Answered { node_resp, restored_ts, ok_applied })
        })
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let (node_resp, restored_ts, ok_applied) = match start_res? {
        Launch::Answered { node_resp, restored_ts, ok_applied } => (node_resp, restored_ts, ok_applied),
        Launch::NotSent(refused) => {
            if others_may_take_it {
                warn!(sandbox_id = %id, node_id = %target_node_id, "the Start was not sent; another node is tried: {}", refused.1.0["error"]);
                not_reached.push(target_node_id);
            }
            return Err(refused);
        }
    };

    if !ok_applied {
        return Err(api_err(
            StatusCode::CONFLICT,
            "sandbox activation changed concurrently during Start",
        ));
    }

    Ok(StartedSandboxInfo {
        sandbox_id: id,
        state: "Running".into(),
        node_id: target_node_id,
        ssh_addr: target_ssh,
        vsock_socket: node_resp.vsock_socket,
        cluster_epoch,
        generation: new_gen,
        restored_from_s3: node_resp.restored_from_s3,
        restore_ms: node_resp.restore_ms,
        boot_ms: node_resp.boot_ms,
        restored_from_backup_at: restored_ts,
        recovered_from,
    })
}

/// A Sandbox that runs.
#[derive(utoipa::ToSchema)]
pub struct Started {
    pub id: Uuid,
    /// Always `Running`.
    pub state: SandboxState,
    pub node_id: String,
    pub ssh_host: String,
    pub vsock_socket: String,
    pub cluster_epoch: i64,
    pub generation: i64,
    /// The disk was restored from object storage (a cold start).
    pub restored_from_s3: bool,
    /// Null when the Sandbox was not `Lost`.
    #[schema(required = true)]
    pub recovered_from: Option<RecoveredFrom>,
    pub restore_ms: u64,
    pub boot_ms: u64,
    #[schema(required = true)]
    pub restored_from_backup_at: Option<DateTime<Utc>>,
}

/// Start's refusal: a `Lost` Sandbox that would lose data also says what it would start from.
#[derive(utoipa::ToSchema)]
pub struct StartRefused {
    pub error: String,
    pub host_detail: Option<String>,
    pub recovery_state: Option<RecoveryState>,
    pub restore_point: Option<RestorePointRef>,
}

#[derive(utoipa::ToSchema)]
pub struct RestorePointRef {
    pub id: Uuid,
    pub captured_at: DateTime<Utc>,
}

/// Starts a Sandbox, or answers at once when it runs. The answer comes when the Sandbox runs,
/// however long the restore of its disk takes while it goes forward.
#[utoipa::path(
    post,
    path = "/v1/sandboxes/{id}/start",
    operation_id = "start_sandbox",
    tag = "Sandboxes",
    params(("id" = Uuid, Path, description = "Sandbox id")),
    request_body(content = Option<StartSandboxReq>, description = "May be left out: then send no body and no `Content-Type`."),
    responses(
        (status = 200, description = "The Sandbox runs.", body = Started),
        (status = 403, description = "`preferred_node_id` needs an operator key.", body = crate::state::ErrorBody),
        (status = 404, description = "No Sandbox with this id in the caller's organization.", body = crate::state::ErrorBody),
        (status = 409, description = "The Sandbox's state or server refuses a Start, or it is `Lost` and starting it would lose data without `\"recover\": true`.", body = StartRefused),
        (status = 502, description = "The chosen server did not confirm the Start: it did not answer, or its reports showed no progress of the Start for 240 s (after the first 300 s), or the Start went on for an hour, or it took 4,200 s from the request in all (making room for it and finding a server count). The Start may still end with the Sandbox running.", body = crate::state::ErrorBody),
        (status = 503, description = "No server is online and cleared of a database restore, or none has the memory, the vCPUs or a free VM slot (`insufficient_ram_capacity`, `insufficient_cpu_capacity`, `insufficient_vm_slots`); or `space_being_cleared`: the chosen server is still wiping the room for the Start; or `disk_being_settled`: the chosen server holds a disk of the Sandbox that Control decides about on the server's next report; or `cluster_endpoints_not_known`: the chosen server has not yet had Control's first answer and finished one round of lookups of the cluster's own endpoints it names, which it keeps Sandboxes from: a Start of a Sandbox that is not `isolated` waits up to 15 seconds for that, then gets this answer; or `server_shutting_down`: the chosen server shuts down; or `restore_stalled`: the restore of the disk wrote nothing for 150 s (object storage, or Control's links to it, did not come), and the Start was taken back; or the Start was not sent, and nothing was started, because making room for it or finding a server that answers left less than 300 s before Control's wait for it would end (4,195 s from the request, 5 s before Control answers in any case). Only an operator key gets these words; an organization key gets a fixed message.", body = crate::state::ErrorBody),
        (status = 507, description = "No server has the disk space, also after eviction (`insufficient_disk_capacity` for an operator key; an organization key gets a fixed message).", body = crate::state::ErrorBody),
    ),
)]
pub async fn api_start_sandbox(
    State(st): State<ControlState>,
    Extension(caller): Extension<Caller>,
    OwnedSandbox(id): OwnedSandbox,
    body: Option<JsonBody<StartSandboxReq>>,
) -> Result<Json<serde_json::Value>, Response> {
    let req = body.map(|b| b.0).unwrap_or_default();
    if req.preferred_node_id.is_some() && !caller.operator {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            "preferred_node_id needs an operator key; leave it out and Ortam picks the server",
        )
        .into_response());
    }
    let info = start_sandbox_core(&st, id, req.preferred_node_id, req.recover).await.map_err(with_retry_after)?;
    Ok(Json(serde_json::json!({
        "id": info.sandbox_id,
        "state": info.state,
        "node_id": info.node_id,
        "ssh_host": info.ssh_addr,
        "vsock_socket": info.vsock_socket,
        "cluster_epoch": info.cluster_epoch,
        "generation": info.generation,
        "restored_from_s3": info.restored_from_s3,
        "recovered_from": info.recovered_from,
        "restore_ms": info.restore_ms,
        "boot_ms": info.boot_ms,
        "restored_from_backup_at": info.restored_from_backup_at,
    })))
}

/// A Sandbox after Stop, and its save.
#[derive(utoipa::ToSchema)]
pub struct Stopped {
    pub id: Uuid,
    /// Always `Stopped`.
    pub state: SandboxState,
    /// The guest's file systems were synced. Null when the Sandbox was already `Stopped`.
    #[schema(required = true)]
    pub sync_ok: Option<bool>,
    /// The disk is saved in object storage.
    pub final_uploaded: bool,
    pub save_status: SaveStatus,
    pub local_ahead_of_s3: bool,
    #[schema(required = true)]
    pub restore_point_id: Option<Uuid>,
    /// Why the save failed.
    pub host_detail: Option<String>,
}

/// Stops a `Running` Sandbox and saves its disk.
#[utoipa::path(
    post,
    path = "/v1/sandboxes/{id}/stop",
    operation_id = "stop_sandbox",
    tag = "Sandboxes",
    params(("id" = Uuid, Path, description = "Sandbox id")),
    responses(
        (status = 200, description = "The Sandbox is `Stopped`, or was already.", body = Stopped),
        (status = 404, description = "No Sandbox with this id in the caller's organization.", body = crate::state::ErrorBody),
        (status = 409, description = "The Sandbox is not `Running` or `Stopped`, or its server is not online.", body = crate::state::ErrorBody),
        (status = 502, description = "The Sandbox's server did not confirm the Stop.", body = crate::state::ErrorBody),
    ),
)]
pub async fn api_stop_sandbox(
    State(st): State<ControlState>,
    OwnedSandbox(id): OwnedSandbox,
) -> Result<Json<serde_json::Value>, ApiErr> {
    stop_sandbox_core(&st, id, StopCause::Requested).await
}

/// Why a Stop happens. It is recorded as the reason the Sandbox's run ended and shown as
/// `stop_reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopCause {
    /// Someone asked for it.
    Requested,
    /// Idle auto-stop (`idle`). Refused with `409` when the Sandbox is not idle by the time
    /// the Stop holds its row.
    Idle,
    /// Its server shuts down (`server_shutdown`): its node asked (`shutdown::api_node_shutdown`).
    /// Of this run only: refused with `409` once the Sandbox runs another.
    ServerShutdown { epoch: i64, generation: i64 },
}

impl StopCause {
    fn end_reason(self) -> &'static str {
        match self {
            StopCause::Requested => "stopped",
            StopCause::Idle => "idle",
            StopCause::ServerShutdown { .. } => "server_shutdown",
        }
    }
}

/// Undoes what an idle Stop committed when the node refused it: the Sandbox has no stop reason
/// and the save status it had, and the pack and manifest allocated for the Final upload are let
/// go in any case. When the VM was in use, the activation of this Stop is `Running` again and
/// counts as used now, and so is the Sandbox (unless a heartbeat already did that or found its
/// server gone, `Lost`). When no VM runs, both stay `Stopping`: the node's heartbeats say what
/// became of the VM. Nothing changes when the activation has since ended or another Stop took
/// it over. ADR 0011 order: Tier 0 shared -> Tier 3 `sandboxes` -> Tier 6 `activations` -> Tier 7
/// `packs` -> Tier 8 `allocated_manifests`.
#[allow(clippy::too_many_arguments)]
async fn undo_refused_stop(
    st: &ControlState,
    id: Uuid,
    epoch: i64,
    generation: i64,
    op_id: Uuid,
    refusal: IdleStopRefusal,
    save_status_before: &str,
    pack_id: Uuid,
    manifest_id: Uuid,
) -> anyhow::Result<()> {
    let in_use = refusal == IdleStopRefusal::InUse;
    let mut tx = st.db.begin().await?;
    lock_shared_cluster_tx(&mut tx).await?;
    sqlx::query("SELECT id FROM sandboxes WHERE id = $1 FOR UPDATE").bind(id).execute(&mut *tx).await?;
    if in_use {
        sqlx::query(
            "UPDATE activations
             SET phase = 'Running', missed_heartbeats = 0, phase_updated_at = now(),
                 -- Used now, and maybe by a session (see the heartbeat's `ssh_connected`). Taken
                 -- under the lock, never earlier than what a heartbeat recorded meanwhile.
                 last_active_at = GREATEST(clock_timestamp(), last_active_at),
                 last_login_at = GREATEST(clock_timestamp(), last_login_at)
             WHERE sandbox_id = $1 AND cluster_epoch = $2 AND generation = $3
               AND phase IN ('Stopping', 'Running') AND op_id = $4 AND ended_at IS NULL",
        )
        .bind(id)
        .bind(epoch)
        .bind(generation)
        .bind(op_id)
        .execute(&mut *tx)
        .await?;
    }
    // An activation that ended unconfirmed is one whose VM was found gone before this ran: the
    // Sandbox became Lost through a Stop that did not happen, and may since be Stopped with its
    // disk saved. It was lost, not stopped.
    sqlx::query(
        "UPDATE sandboxes s
         SET state = CASE WHEN $5 AND s.state = 'Stopping' THEN 'Running' ELSE s.state END,
             save_status = CASE WHEN a.ended_at IS NULL AND s.save_status = 'saving' THEN $6 ELSE s.save_status END,
             stop_reason = CASE WHEN s.state = 'Stopped' THEN 'vm_lost' END,
             updated_at = now()
         FROM activations a
         WHERE s.id = $1 AND s.authoritative_epoch = $2 AND s.authoritative_generation = $3
           AND a.sandbox_id = s.id AND a.cluster_epoch = $2 AND a.generation = $3 AND a.op_id = $4
           AND (a.ended_at IS NULL OR (a.end_reason = 'stop_unconfirmed' AND s.state IN ('Lost', 'Stopped')))",
    )
    .bind(id)
    .bind(epoch)
    .bind(generation)
    .bind(op_id)
    .bind(in_use)
    .bind(save_status_before)
    .execute(&mut *tx)
    .await?;
    release_owner_refs_tx(&mut tx, "stop_inflight", op_id).await?;
    mark_pack_retired_tx(&mut tx, pack_id).await?;
    mark_manifest_abandoned_tx(&mut tx, manifest_id).await?;
    Ok(tx.commit().await?)
}

pub async fn stop_sandbox_core(
    st: &ControlState,
    id: Uuid,
    cause: StopCause,
) -> Result<Json<serde_json::Value>, ApiErr> {
    stop_sandbox_telling(st, id, cause, None).await
}

/// `stop_sandbox_core`, which also tells `answered` once the node has answered the Stop, before
/// Control checks the upload and records it (or drops it, when the Stop ends before).
pub async fn stop_sandbox_telling(
    st: &ControlState,
    id: Uuid,
    cause: StopCause,
    mut answered: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let op_id = Uuid::new_v4();
    let target_rp_id = Uuid::new_v4();
    let target_pack_id = Uuid::new_v4();

    let mut tx = st
        .db
        .begin()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    // ADR 0011 Decision 4: Tier 0 shared -> Tier 1 `cluster_state` -> Tier 3 `sandboxes` -> Tier 6 `activations`!
    lock_shared_cluster_tx(&mut tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let (stop_cluster_epoch, stop_barrier_token): (i64, Uuid) = sqlx::query_as(
        "SELECT cluster_epoch, barrier_token FROM cluster_state WHERE id = 1 FOR SHARE",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let row: Option<(String, Option<String>, i64, i64, String, i32, Option<Uuid>, bool, String)> =
        sqlx::query_as(
            "SELECT state, node_id, authoritative_epoch, authoritative_generation, base_version,
                    disk_gib, restore_point_id, local_ahead_of_s3, save_status
             FROM sandboxes WHERE id = $1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let (state, node_id, auth_epoch, auth_gen, base_version, disk_gib, prev_rp, local_ahead, save_status) =
        row.ok_or_else(|| api_err(StatusCode::NOT_FOUND, "sandbox not found"))?;
    let base = base_ref_tx(&mut tx, &base_version)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    if state == "Stopped" {
        tx.commit().await.ok();
        let final_uploaded = !local_ahead && prev_rp.is_some() && save_status == "current";
        return Ok(Json(serde_json::json!({
            "id": id,
            "state": "Stopped",
            "sync_ok": serde_json::Value::Null,
            "final_uploaded": final_uploaded,
            "local_ahead_of_s3": local_ahead,
            "save_status": save_status,
            "restore_point_id": prev_rp,
        })));
    }
    if state != "Running" {
        return Err(api_err(
            StatusCode::CONFLICT,
            format!("cannot Stop sandbox in state '{state}'; must be Running"),
        ));
    }
    if let StopCause::ServerShutdown { epoch, generation } = cause
        && (epoch, generation) != (auth_epoch, auth_gen)
    {
        return Err(api_err(StatusCode::CONFLICT, "the run its server's shutdown stops has ended"));
    }
    // Decided again under the row lock, which a new Execution takes too: a Sandbox that was
    // used since the loop looked is left running.
    if cause == StopCause::Idle
        && !crate::idle::is_idle(&mut *tx, st, id)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
    {
        return Err(api_err(StatusCode::CONFLICT, "sandbox is not idle"));
    }
    // What the node checks the decision against, on Control's clock: when the report it was
    // made on came in, and when it was made (this transaction's time, which `Stopping` gets).
    let idle_decision: Option<(chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>)> = if cause == StopCause::Idle {
        Some(
            sqlx::query_as(
                "SELECT COALESCE(n.last_heartbeat_at, now() - interval '1 hour'), now()
                 FROM sandboxes s JOIN nodes n ON n.id = s.node_id WHERE s.id = $1",
            )
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?,
        )
    } else {
        None
    };

    let nid = node_id.ok_or_else(|| api_err(StatusCode::CONFLICT, "sandbox has no assigned node"))?;
    let nstatus: String = sqlx::query_scalar("SELECT status FROM nodes WHERE id = $1")
        .bind(&nid)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if nstatus != "online" {
        return Err(api_err_host(
            StatusCode::CONFLICT,
            format!("the Sandbox's server is {nstatus}; cannot Stop"),
            format!("owner node '{nid}'"),
        ));
    }

    let stopping: Option<Option<i32>> = sqlx::query_scalar(
        "UPDATE activations
         SET phase = 'Stopping',
             op_id = $5,
             unwritten_since = NULL,
             missed_heartbeats = 0,
             phase_updated_at = now()
         WHERE sandbox_id = $1 AND cluster_epoch = $2 AND generation = $3 AND node_id = $4
           AND phase = 'Running' AND ended_at IS NULL
         RETURNING disk_gib",
    )
    .bind(id)
    .bind(auth_epoch)
    .bind(auth_gen)
    .bind(&nid)
    .bind(op_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let run_disk_gib = stopping.ok_or_else(|| {
        api_err(
            StatusCode::CONFLICT,
            "sandbox does not have an open Running activation",
        )
    })?;

    sqlx::query(
        "UPDATE sandboxes
         SET state = 'Stopping',
             stop_reason = $2,
             save_status = 'saving',
             updated_at = now()
         WHERE id = $1",
    )
    .bind(id)
    .bind(cause.end_reason())
    .execute(&mut *tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    // Decision 3: Control allocates immutable pack ID/prefix/max_objects/key AND manifest ID/key/AES-key BEFORE RPC!
    let alloc_pack = allocate_pack_tx(
        &mut tx,
        &st.master_keys,
        target_pack_id,
        &nid,
        disk_gib,
        Some((id, auth_gen, op_id)),
    )
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let alloc_manifest = allocate_manifest_tx(
        &mut tx,
        &st.master_keys,
        target_rp_id,
        &nid,
        disk_gib,
        Some((id, auth_gen, op_id)),
    )
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    pin_packs_tx(&mut tx, "stop_inflight", op_id, &[target_pack_id])
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    tx.commit()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    // #5: Run manifest ref load + Stop RPC + S3 verification + commit
    // ALL inside a detached `tokio::spawn` immediately after `tx.commit()`!
    let st_bg = st.clone();
    let expected_prefix = alloc_pack.s3_prefix.clone();
    let chunks_per_object = alloc_pack.chunks_per_object;
    let save_status_before = save_status.clone();
    let bg_res: Result<(NodeStopSandboxResp, Option<Uuid>, &'static str), ApiErr> = tokio::spawn(async move {
        let mark_stop_failed = || {
            let st_err = st_bg.clone();
            async move {
                // LOCK ORDER: `sandboxes` -> `activations` -> `packs` (`release_owner_refs_tx` /
                // `mark_pack_retired_tx`) -> `allocated_manifests` (`mark_manifest_abandoned_tx`)!
                // Blind R4 P1-1: Gate `UPDATE sandboxes` strictly on the open activation of this
                // Stop (`op_id`) so a delayed/superseded Stop failure NEVER clobbers a cleanly
                // Stopped or Deleted sandbox at the same generation! Heartbeats may have put it
                // back to `Running` before this failure is recorded (the node could not stop the
                // VM), or the sweeper made it `Lost` while the activation stayed open: the failure
                // is recorded then too, unless a save since did not leave it `saving`.
                if let Ok(mut err_tx) = st_err.db.begin().await {
                    let _ = lock_shared_cluster_tx(&mut err_tx).await;
                    // The Sandbox's row first, in a statement of its own: the check of the
                    // activation below then sees whatever a heartbeat that held the row committed
                    // (one statement keeps the snapshot it began with for the activation).
                    let _ = sqlx::query("SELECT 1 FROM sandboxes WHERE id = $1 FOR UPDATE")
                        .bind(id)
                        .execute(&mut *err_tx)
                        .await;
                    let _ = sqlx::query(
                        "UPDATE sandboxes s
                         SET local_ahead_of_s3 = true,
                             local_ahead_generation = s.authoritative_generation,
                             save_status = 'failed',
                             updated_at = now()
                         WHERE s.id = $1
                           AND s.authoritative_epoch = $2
                           AND s.authoritative_generation = $3
                           AND s.state IN ('Stopping', 'Running', 'Lost')
                           AND (s.state = 'Stopping' OR s.save_status = 'saving')
                           AND EXISTS (
                               SELECT 1 FROM activations a
                               WHERE a.sandbox_id = s.id
                                 AND a.cluster_epoch = $2
                                 AND a.generation = $3
                                 AND a.phase IN ('Stopping', 'Running')
                                 AND a.op_id = $4
                                 AND a.ended_at IS NULL
                           )",
                    )
                    .bind(id)
                    .bind(auth_epoch)
                    .bind(auth_gen)
                    .bind(op_id)
                    .execute(&mut *err_tx)
                    .await;
                    let _ = sqlx::query(
                        "UPDATE activations
                         SET missed_heartbeats = GREATEST(missed_heartbeats, 0)
                         WHERE sandbox_id = $1 AND cluster_epoch = $2 AND generation = $3
                           AND phase = 'Stopping' AND op_id = $4 AND ended_at IS NULL",
                    )
                    .bind(id)
                    .bind(auth_epoch)
                    .bind(auth_gen)
                    .bind(op_id)
                    .execute(&mut *err_tx)
                    .await;
                    let _ = release_owner_refs_tx(&mut err_tx, "stop_inflight", op_id).await;
                    let _ = mark_pack_retired_tx(&mut err_tx, target_pack_id).await;
                    let _ = mark_manifest_abandoned_tx(&mut err_tx, target_rp_id).await;
                    let _ = err_tx.commit().await;
                }
            }
        };

        let (prev_manifest, allowed_prev_packs) = if let Some(rp_id) = prev_rp {
            match st_bg.fetch_restore_manifest_ref(rp_id).await {
                Ok(m_ref) => match st_bg.fetch_restore_point_allowed_packs(rp_id).await {
                    Ok(allowed) => (Some(m_ref), allowed),
                    Err(e) => {
                        mark_stop_failed().await;
                        return Err(api_err(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("load allowed packs for {rp_id}: {e}"),
                        ));
                    }
                },
                Err(e) => {
                    mark_stop_failed().await;
                    return Err(api_err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("load previous restore point {rp_id} for stop: {e}"),
                    ));
                }
            }
        } else {
            (None, BTreeSet::new())
        };

        let node_req = NodeStopSandboxReq {
            sandbox_id: id,
            generation: auth_gen,
            op_id,
            cluster_epoch: stop_cluster_epoch,
            barrier_token: Some(stop_barrier_token),
            base_version: base.version.clone(),
            base_sha256: base.sha256_hex(),
            prev_manifest: prev_manifest.clone(),
            prev_restore_point_id: prev_rp,
            target_restore_point_id: target_rp_id,
            target_manifest_key_hex: alloc_manifest.key_hex.to_string(),
            target_pack_id,
            target_pack_key_hex: alloc_pack.key_hex.to_string(),
            target_pack_chunks_per_object: alloc_pack.chunks_per_object,
            only_if_idle: idle_decision.map(|(report_at, decided_at)| ortam_proto::IdleStop {
                busy_above: st_bg.idle_busy_above,
                report_at,
                decided_at,
            }),
        };

        let node_answer = st_bg
            .post_save::<_, NodeStopSandboxResp>(&nid, "/internal/v1/sandboxes/stop", &node_req)
            .await;
        if let Some(tell) = answered.take() {
            let _ = tell.send(());
        }
        let node_resp: NodeStopSandboxResp = match node_answer {
            Ok(NodeStopSandboxResp { ok: false, idle_refusal: Some(refusal), .. }) if cause == StopCause::Idle => {
                // An idle Stop the node did not carry out: nothing was stopped or saved. A VM
                // that was in use is Running again at once, used now.
                undo_refused_stop(&st_bg, id, auth_epoch, auth_gen, op_id, refusal, &save_status_before, target_pack_id, target_rp_id)
                    .await
                    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("undo a refused idle Stop: {e:#}")))?;
                return Err(match refusal {
                    IdleStopRefusal::InUse => api_err(StatusCode::CONFLICT, "sandbox is not idle"),
                    IdleStopRefusal::NoVm => api_err(StatusCode::BAD_GATEWAY, "no VM of the Sandbox runs on its server"),
                });
            }
            Ok(r) if r.ok => r,
            Ok(r) => {
                // Node returned ok=false (e.g. failed to stop VM cleanly): keep activation OPEN for
                // heartbeat reconciliation and pin local_ahead_of_s3=true!
                mark_stop_failed().await;
                return Err(api_err(
                    StatusCode::BAD_GATEWAY,
                    format!(
                        "node stop returned ok=false: {}",
                        r.error.as_deref().unwrap_or("unknown error")
                    ),
                ));
            }
            Err(e) => {
                // Keep `activations(G, Stopping)` OPEN (unique index blocks any premature Start
                // until node heartbeat confirms VM stopped or operator runs fence-confirm!),
                // release `stop_inflight` pin, and pin `local_ahead_of_s3 = true`!
                mark_stop_failed().await;
                return Err(api_err(StatusCode::BAD_GATEWAY, format!("node stop failed: {e}")));
            }
        };

        // Give Control's independent S3 verification up to 60 heartbeats (~180s) of grace so
        // normal heartbeats after the node returns `Idle` never close a valid `Stopping` activation
        // before parallel S3 verification finishes! (`mark_stop_failed` resets this to >= 0 on error.)
        let _ = sqlx::query(
            "UPDATE activations
             SET missed_heartbeats = -60, phase_updated_at = now()
             WHERE sandbox_id = $1 AND cluster_epoch = $2 AND generation = $3 AND phase = 'Stopping'
               AND op_id = $4 AND ended_at IS NULL",
        )
        .bind(id)
        .bind(auth_epoch)
        .bind(auth_gen)
        .bind(op_id)
        .execute(&st_bg.db)
        .await;

        // Decisions 2 & 3: Control independently verifies & pins pack objects AND downloads,
        // verifies SHA-256 + AEAD + bounded-decompresses the S3 manifest BEFORE Postgres commit!
        let verified_upload = if node_resp.final_uploaded {
            let (Some(ref m_stats), Some(captured_at)) =
                (node_resp.new_manifest_stats.as_ref(), node_resp.captured_at)
            else {
                mark_stop_failed().await;
                return Err(api_err(
                    StatusCode::BAD_GATEWAY,
                    "node reported final_uploaded=true without new_manifest_stats and captured_at",
                ));
            };

            // While the check runs the grace is renewed, so a Stop whose upload is good is not
            // taken for one whose node went away.
            let renew_grace = RenewGrace::stopping(st_bg.db.clone(), id, auth_epoch, auth_gen, op_id);
            let verified = st_bg
                .verify_upload(
                    target_pack_id,
                    &expected_prefix,
                    chunks_per_object,
                    node_resp.new_pack_stats.as_ref(),
                    &alloc_manifest,
                    m_stats,
                    &base,
                    disk_gib,
                    run_disk_gib.map_or(0, gib_bytes),
                    prev_manifest.as_ref(),
                    // An idle Stop is a background one: a wave of them leaves turns to the others.
                    cause == StopCause::Idle,
                )
                .await;
            // Ended, and any renewal under way finished, before anything else writes the activation.
            renew_grace.end().await;
            match verified {
                Ok(upload) => Some((captured_at, upload)),
                Err(e) => {
                    mark_stop_failed().await;
                    return Err(api_err(
                        StatusCode::BAD_GATEWAY,
                        format!("stop upload verification failed: {e:#}"),
                    ));
                }
            }
        } else {
            None
        };

        // Atomic commit: verify open `activations(E, G, Stopping, op_id)` STILL matches!
        // ADR 0011 Decision 4 Lock Order: Tier 0 shared -> Tier 2 `nodes` -> Tier 3 `sandboxes`
        // -> Tier 6 `activations` -> Tier 7 `packs`.
        let commit_res: Result<(Option<Uuid>, &'static str), ApiErr> = async {
            let mut ctx = st_bg
                .db
                .begin()
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
            lock_shared_cluster_tx(&mut ctx)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            let _ = sqlx::query("SELECT id FROM nodes WHERE id = $1 FOR NO KEY UPDATE")
                .bind(&nid)
                .fetch_optional(&mut *ctx)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            let (cur_epoch, cur_gen, cur_state): (i64, i64, String) = sqlx::query_as(
                "SELECT authoritative_epoch, authoritative_generation, state
                 FROM sandboxes WHERE id = $1 FOR UPDATE",
            )
            .bind(id)
            .fetch_one(&mut *ctx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            let act_closed = sqlx::query(
                "UPDATE activations
                 SET ended_at = now(), end_reason = $5, reserved_disk_mib = 0
                 WHERE sandbox_id = $1 AND cluster_epoch = $2 AND generation = $3
                   AND phase = 'Stopping' AND op_id = $4 AND ended_at IS NULL",
            )
            .bind(id)
            .bind(auth_epoch)
            .bind(auth_gen)
            .bind(op_id)
            .bind(cause.end_reason())
            .execute(&mut *ctx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            if cur_epoch != auth_epoch
                || cur_gen != auth_gen
                || cur_state != "Stopping"
                || act_closed.rows_affected() == 0
            {
                return Err(api_err(
                    StatusCode::CONFLICT,
                    "sandbox Stop activation was superseded before commit",
                ));
            }

            // Release the ended activation's virtual disk reservation on `nid`!
            sqlx::query(
                "UPDATE nodes
                 SET reserved_disk_mib = COALESCE(
                     (SELECT SUM(reserved_disk_mib) FROM activations
                      WHERE node_id = $1 AND phase IN ('Starting', 'Running', 'Stopping') AND ended_at IS NULL),
                     0
                 )
                 WHERE id = $1",
            )
            .bind(&nid)
            .execute(&mut *ctx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            // Finalize live executions (preserving any already-recorded outcome!)
            sqlx::query(
                "UPDATE executions
                 SET outcome = COALESCE(outcome, 'interrupted'),
                     is_live = false,
                     finished_at = COALESCE(finished_at, now())
                 WHERE sandbox_id = $1 AND generation = $2 AND is_live = true",
            )
            .bind(id)
            .bind(auth_gen)
            .execute(&mut *ctx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            // Lock ALL packs touched in this commit transaction (`stop_inflight`, existing `sandbox`
            // refs, `target_pack_id`, and any packs referenced by `verified_manifest`) in ONE
            // ascending-UUID pass BEFORE `record_restore_point_tx` / `release_owner_refs_tx` to
            // guarantee deadlock-free lock ordering!
            let inflight_and_sbx_packs: Vec<Uuid> = sqlx::query_scalar(
                "SELECT DISTINCT pack_id FROM pack_references
                 WHERE (owner_kind = 'stop_inflight' AND owner_id = $1)
                    OR (owner_kind = 'sandbox' AND owner_id = $2)",
            )
            .bind(op_id)
            .bind(id)
            .fetch_all(&mut *ctx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
            let mut tx_all_packs: BTreeSet<Uuid> = inflight_and_sbx_packs.into_iter().collect();
            tx_all_packs.insert(target_pack_id);
            if let Some((_, ref upload)) = verified_upload {
                tx_all_packs.extend(upload.manifest.pack_ids());
            }
            let tx_all_vec: Vec<Uuid> = tx_all_packs.into_iter().collect();
            let _ = crate::state::lock_packs_ordered_tx(&mut ctx, &tx_all_vec)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            let saved = if let Some((captured_at, ref upload)) = verified_upload {
                let committed_pack = node_resp
                    .new_pack_stats
                    .as_ref()
                    .map(|stats| (target_pack_id, expected_prefix.as_str(), stats));
                let max_disk_bytes = gib_bytes(disk_gib);
                let new_rp = record_restore_point_tx(
                    &mut ctx,
                    target_rp_id,
                    "sandbox",
                    id,
                    id,
                    auth_gen,
                    &base,
                    Some(max_disk_bytes),
                    captured_at,
                    upload,
                    &alloc_manifest,
                    committed_pack,
                    Some(&allowed_prev_packs),
                )
                .await
                .map_err(|e| {
                    api_err(
                        StatusCode::BAD_GATEWAY,
                        format!("invalid stop manifest/stats: {e}"),
                    )
                })?;

                // If Stop uploaded zero new pack objects (manifest-only / no dirty chunks), retire
                // the unused `target_pack_id` allocation immediately so no future PUT link can be
                // minted for it and GC sweeps any stray upload after link TTL!
                if node_resp.new_pack_stats.is_none() {
                    mark_pack_retired_tx(&mut ctx, target_pack_id)
                        .await
                        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                }

                sqlx::query(
                    "UPDATE sandboxes
                     SET state = 'Stopped',
                         stop_reason = $3,
                         restore_point_id = $2,
                         save_status = 'current',
                         local_ahead_of_s3 = false,
                         local_ahead_generation = NULL,
                         vsock_socket = NULL,
                         ssh_connected = false,
                         updated_at = now()
                     WHERE id = $1",
                )
                .bind(id)
                .bind(new_rp)
                .bind(cause.end_reason())
                .execute(&mut *ctx)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

                (Some(new_rp), "current")
            } else {
                let _ = mark_pack_retired_tx(&mut ctx, target_pack_id).await;
                mark_manifest_abandoned_tx(&mut ctx, target_rp_id)
                    .await
                    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                // The retry loop takes it from here (ADR 0015): first after the base delay.
                sqlx::query(
                    "UPDATE sandboxes
                     SET state = 'Stopped',
                         stop_reason = $5,
                         save_status = 'failed',
                         local_ahead_of_s3 = true,
                         local_ahead_generation = $2,
                         save_retry_attempts = 0,
                         save_retry_next_at = now() + ($3::bigint * interval '1 millisecond'),
                         save_retry_error = $4,
                         vsock_socket = NULL,
                         ssh_connected = false,
                         updated_at = now()
                     WHERE id = $1",
                )
                .bind(id)
                .bind(auth_gen)
                .bind(crate::save_retry::first_retry_delay_ms(&st_bg))
                .bind(&node_resp.error)
                .bind(cause.end_reason())
                .execute(&mut *ctx)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                (prev_rp, "failed")
            };

            release_owner_refs_tx(&mut ctx, "stop_inflight", op_id)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            ctx.commit()
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
            Ok(saved)
        }
        .await;

        let (final_rp_id, final_save_status) = match commit_res {
            Ok(v) => v,
            Err(err) => {
                // If commit failed (e.g. invalid manifest/stats or superseded), release pin and mark
                // save_status='failed', local_ahead_of_s3=true if still on this generation.
                mark_stop_failed().await;
                return Err(err);
            }
        };

        Ok((node_resp, final_rp_id, final_save_status))
    })
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let (node_resp, final_rp_id, final_save_status) = bg_res?;
    Ok(Json(serde_json::json!({
        "id": id,
        "state": "Stopped",
        "sync_ok": node_resp.sync_ok,
        "final_uploaded": node_resp.final_uploaded,
        "save_status": final_save_status,
        "local_ahead_of_s3": !node_resp.final_uploaded,
        "restore_point_id": final_rp_id,
        "host_detail": node_resp.error,
    })))
}

/// What a Delete answers: the Sandbox is deleted in Control, whether that is in the WAL
/// archive, and whether its server has confirmed that the VM is stopped and the disk removed.
/// `pending` names the server and why it has not confirmed, for operator keys.
fn deleted_answer(id: Uuid, durable: OffServer, pending: Option<String>) -> Json<serde_json::Value> {
    let mut answer = serde_json::json!({
        "id": id,
        "state": "Deleted",
        "durable_off_server": durable.json(),
        "node_cleanup_confirmed": pending.is_none(),
    });
    if let Some(pending) = pending {
        answer["host_detail"] = pending.into();
    }
    Json(answer)
}

/// Asks `node_id` to stop a Deleted Sandbox's VM and remove its disk, and records the cleanup
/// as confirmed when the node answers that both are gone. That answer is the only
/// confirmation there is: a heartbeat that does not show the Sandbox may have been put
/// together before it last started there. `Err` says why the node has not confirmed.
pub(crate) async fn confirm_node_cleanup(st: &ControlState, node_id: &str, id: Uuid) -> Result<(), String> {
    let row: (i64, i64, i64, Uuid) = sqlx::query_as(
        "SELECT s.authoritative_epoch, s.authoritative_generation, cs.cluster_epoch, cs.barrier_token
         FROM sandboxes s, cluster_state cs WHERE s.id = $1 AND cs.id = 1",
    )
    .bind(id)
    .fetch_one(&st.db)
    .await
    .map_err(|e| format!("could not be asked ({e})"))?;
    let (auth_epoch, auth_gen, cluster_epoch, barrier_token) = row;
    let request = NodeDeleteSandboxReq {
        sandbox_id: id,
        max_epoch: None,
        max_generation: None,
        tombstone_epoch: (auth_gen > 0).then_some(auth_epoch),
        tombstone_generation: (auth_gen > 0).then_some(auth_gen),
        purge_dirty: true,
        cluster_epoch,
        barrier_token: Some(barrier_token),
    };
    let answer = st
        .post_internal::<_, NodeDeleteSandboxResp>(node_id, "/internal/v1/sandboxes/delete", &request)
        .await
        .map_err(|e| format!("did not confirm ({e})"))?;
    if !(answer.vm_stopped && answer.lv_removed) {
        return Err(format!("answered vm_stopped={}, disk_removed={}", answer.vm_stopped, answer.lv_removed));
    }
    sqlx::query("UPDATE sandboxes SET deleted_confirmed_at = now() WHERE id = $1")
        .bind(id)
        .execute(&st.db)
        .await
        .map_err(|e| format!("confirmed, which could not be recorded ({e})"))?;
    Ok(())
}

/// A deleted Sandbox.
#[derive(utoipa::ToSchema)]
pub struct DeletedSandbox {
    pub id: Uuid,
    /// Always `Deleted`.
    pub state: SandboxState,
    /// Whether the deletion is in the WAL archive, off this server. Null: the database is not
    /// archived.
    #[schema(required = true)]
    pub durable_off_server: Option<bool>,
    /// The Sandbox's server confirmed that the VM is stopped and the disk removed.
    pub node_cleanup_confirmed: bool,
    /// Which server has not confirmed, and why.
    pub host_detail: Option<String>,
}

/// Deletes the Sandbox in Control at once: its access is revoked, its Executions end and its
/// name is free. Its server is then asked to stop the VM and remove the disk. If the server
/// does not confirm (it is down, cut off, or failed), the answer says so with
/// `node_cleanup_confirmed: false`. The server is asked again after each of its heartbeats
/// until it confirms, and whatever a heartbeat still shows of the Sandbox is ordered removed
/// in the answer to it (`api_node_heartbeat`). A repeated Delete answers with what is known by
/// then.
#[utoipa::path(
    delete,
    path = "/v1/sandboxes/{id}",
    operation_id = "delete_sandbox",
    summary = "Deletes a Sandbox.",
    description = "The Sandbox is deleted in Control at once: its SSH access is revoked, its Executions end and its name is free. Its server is then asked to stop the VM and remove the disk; if it does not confirm, the answer says so with `node_cleanup_confirmed: false`, and the server is asked again whenever it reports in. A repeated Delete answers with what is known by then.",
    tag = "Sandboxes",
    params(("id" = Uuid, Path, description = "Sandbox id")),
    responses(
        (status = 200, description = "The Sandbox is `Deleted`, or was already.", body = DeletedSandbox),
        (status = 404, description = "No Sandbox with this id in the caller's organization.", body = crate::state::ErrorBody),
        (status = 409, description = "`sandbox_protected`: the Sandbox is protected.", body = crate::state::ErrorBody),
    ),
)]
pub async fn api_delete_sandbox(
    State(st): State<ControlState>,
    OwnedSandbox(id): OwnedSandbox,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let mut tx = st
        .db
        .begin()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    // ADR 0011 Decision 4 + R10 P1-1/P1-3/P2-1:
    // Tier 0 shared -> Tier 1 `cluster_state` -> Tier 2 `nodes ORDER BY id ASC FOR NO KEY UPDATE`
    // -> Tier 3 `sandboxes` -> Tier 5 `quarantined_disks ORDER BY id ASC FOR UPDATE`
    // -> Tier 6 `activations`/`executions`/`ssh_*` -> Tier 7 `packs`.
    // Locking ALL nodes in Tier 2 prevents ANY `reserved_disk_mib` leak when racing a concurrent Start!
    lock_shared_cluster_tx(&mut tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    // Tier 1, for the lock order alone.
    sqlx::query("SELECT 1 FROM cluster_state WHERE id = 1 FOR SHARE")
        .execute(&mut *tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let _locked_nodes: Vec<String> =
        sqlx::query_scalar("SELECT id FROM nodes ORDER BY id ASC FOR NO KEY UPDATE")
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let row: Option<(Option<String>, bool, String, bool)> = sqlx::query_as(
        "SELECT node_id, protected, state, deleted_confirmed_at IS NOT NULL
         FROM sandboxes WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let (node_id, protected, state, cleanup_confirmed) =
        row.ok_or_else(|| api_err(StatusCode::NOT_FOUND, "sandbox not found"))?;

    if protected {
        return Err(api_err(
            StatusCode::CONFLICT,
            "sandbox_protected: this Sandbox is protected; set `protected` to false with PATCH /v1/sandboxes/{id}, then delete it",
        ));
    }
    if state == "Deleted" {
        tx.commit().await.ok();
        let durable = st.wal_archive.wait_archived(&st.db).await;
        let pending = node_id
            .filter(|_| !cleanup_confirmed)
            .map(|nid| format!("node '{nid}' has not confirmed the cleanup yet; it is asked again after each of its heartbeats"));
        return Ok(deleted_answer(id, durable, pending));
    }

    // Tier 5: Tombstones ALWAYS win — lock quarantined disks in strict `ORDER BY id ASC FOR UPDATE`
    // before marking them `'discarding'` (R10 P2-1)!
    let del_qids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM quarantined_disks
         WHERE sandbox_id = $1 AND status <> 'discarded'
         ORDER BY id ASC FOR UPDATE",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if !del_qids.is_empty() {
        sqlx::query(
            "UPDATE quarantined_disks
             SET status = 'discarding', updated_at = now()
             WHERE id = ANY($1)",
        )
        .bind(&del_qids)
        .execute(&mut *tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    }

    // Tier 6: Close open activations and recompute `reserved_disk_mib` on EVERY affected node
    // (all nodes are already locked in Tier 2 — zero leak on concurrent Delete-vs-Start race!).
    let closed_act_nodes: Vec<String> = sqlx::query_scalar(
        "UPDATE activations SET ended_at = now(), end_reason = 'deleted', reserved_disk_mib = 0
         WHERE sandbox_id = $1 AND ended_at IS NULL
         RETURNING node_id",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let mut affected_nodes: BTreeSet<String> = closed_act_nodes.into_iter().collect();
    if let Some(ref nid) = node_id {
        affected_nodes.insert(nid.clone());
    }
    for an_id in affected_nodes {
        sqlx::query(
            "UPDATE nodes
             SET reserved_disk_mib = COALESCE(
                 (SELECT SUM(reserved_disk_mib) FROM activations
                  WHERE node_id = $1 AND phase IN ('Starting', 'Running', 'Stopping') AND ended_at IS NULL),
                 0
             )
             WHERE id = $1",
        )
        .bind(&an_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    }

    // Queue durable fallback SSH revocations for all keys before clearing `ssh_access`.
    let existing_fps: Vec<String> =
        sqlx::query_scalar("SELECT key_fingerprint FROM ssh_access WHERE sandbox_id = $1")
            .bind(id)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let mut del_rev_ids: Vec<Uuid> = Vec::new();
    if let Some(ref nid) = node_id {
        for fp in &existing_fps {
            let rev_id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO ssh_revocations(revocation_id, node_id, sandbox_id, key_fingerprint)
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(rev_id)
            .bind(nid)
            .bind(id)
            .bind(fp)
            .execute(&mut *tx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
            del_rev_ids.push(rev_id);
        }
    }

    sqlx::query("DELETE FROM ssh_access WHERE sandbox_id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    sqlx::query(
        "UPDATE executions
         SET outcome = COALESCE(outcome, 'interrupted'),
             is_live = false,
             finished_at = COALESCE(finished_at, now())
         WHERE sandbox_id = $1 AND is_live = true",
    )
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    release_owner_refs_tx(&mut tx, "sandbox", id)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    sqlx::query(
        "UPDATE sandboxes
         SET state = 'Deleted', ssh_connected = false, vsock_socket = NULL, updated_at = now()
         WHERE id = $1",
    )
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    tx.commit()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    // Output reads that wait for this Sandbox's Executions end now, not when its server
    // has cleaned up.
    st.sandbox_deleted.notify_waiters();

    let mut pending = None;
    if let Some(nid) = node_id {
        if let Some(resp) = push_ssh_revocation(&st, &nid, id, None).await {
            if resp.revocation_delivered && !del_rev_ids.is_empty() {
                let _ = sqlx::query(
                    "UPDATE ssh_revocations SET delivered_at = now()
                     WHERE revocation_id = ANY($1) AND delivered_at IS NULL",
                )
                .bind(&del_rev_ids)
                .execute(&st.db)
                .await;
            }
        }
        pending = confirm_node_cleanup(&st, &nid, id).await.err().map(|why| {
            warn!(%id, %nid, "the node did not confirm the cleanup of a Deleted Sandbox: {why}");
            format!("node '{nid}' {why}; it is asked again after each of its heartbeats")
        });
    }

    let durable = st.wal_archive.wait_archived(&st.db).await;
    Ok(deleted_answer(id, durable, pending))
}

/// Refuses a node that is not online: for good (`403`), or with `503` when Control has only not
/// heard from it for a moment. That node asks again and is online by then. Asked last, so that a
/// node is not told to ask again for an operation that ended.
async fn require_online(st: &ControlState, node_id: &str) -> Result<(), ApiErr> {
    let status: Option<String> = sqlx::query_scalar("SELECT status FROM nodes WHERE id = $1")
        .bind(node_id)
        .fetch_optional(&st.db)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let refusal = match status.as_deref() {
        Some("online") => return Ok(()),
        Some("unreachable") => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::FORBIDDEN,
    };
    Err(api_err(refusal, format!("node '{node_id}' is not online")))
}

/// Decision 3: Control signs a bounded batch of short-lived create-only PUT links
/// (`If-None-Match: *`), each for the exact length the node sealed, ONLY for a Control-allocated uncommitted pack belonging to the node's
/// active Stop or Snapshot operation! Control checks node, activation, generation, `op_id`,
/// upload state (`committed_at IS NULL AND retired_at IS NULL`), and `max_objects`, and NEVER
/// signs a caller-supplied path.
pub async fn api_presign_upload_batch(
    State(st): State<ControlState>,
    CallingNode { node_id, .. }: CallingNode,
    JsonBody(req): JsonBody<PresignUploadBatchReq>,
) -> Result<Json<PresignUploadBatchResp>, ApiErr> {
    let pack_row: Option<(
        String,
        i32,
        i32,
        String,
        bool,
        bool,
        bool,
        Option<Uuid>,
        Option<i64>,
        Option<Uuid>,
    )> = sqlx::query_as(
        "SELECT s3_prefix, max_objects, chunks_per_object, gc_state,
                (deleted_at IS NOT NULL), (committed_at IS NOT NULL), (retired_at IS NOT NULL),
                upload_sandbox_id, upload_generation, upload_op_id
         FROM packs WHERE id = $1",
    )
    .bind(req.pack_id)
    .fetch_optional(&st.db)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let Some((
        s3_prefix,
        max_objects,
        chunks_per_object,
        gc_state,
        deleted,
        committed,
        retired,
        upload_sandbox_id,
        upload_generation,
        upload_op_id,
    )) = pack_row
    else {
        return Err(api_err(StatusCode::NOT_FOUND, "pack allocation not found"));
    };
    let expected_owner_prefix = format!("packs/{}/", node_id);
    if !s3_prefix.starts_with(&expected_owner_prefix)
        || gc_state != "live"
        || deleted
        || committed
        || retired
        || upload_sandbox_id != Some(req.sandbox_id)
        || upload_generation != Some(req.generation)
        || upload_op_id != Some(req.op_id)
    {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            "pack allocation is not open for upload by this (node, sandbox, generation, op_id)",
        ));
    }

    // Verify an active Stop (`stop_inflight`), Promote (`promote_inflight`), OR active Snapshot
    // (`snapshot_inflight`) for this exact `(sandbox_id, generation, node_id, op_id, pack_id)`!
    let valid_stop_or_promote: bool = sqlx::query_scalar(
        "SELECT EXISTS(
             SELECT 1 FROM activations a
             JOIN pack_references pr
               ON pr.owner_kind IN ('stop_inflight', 'promote_inflight')
              AND pr.owner_id = a.op_id
              AND pr.pack_id = $5
             WHERE a.sandbox_id = $1
               AND a.generation = $2
               AND a.node_id = $3
               AND a.op_id = $4
               AND a.phase IN ('Stopping', 'Promoting')
               AND a.ended_at IS NULL
         )",
    )
    .bind(req.sandbox_id)
    .bind(req.generation)
    .bind(&node_id)
    .bind(req.op_id)
    .bind(req.pack_id)
    .fetch_one(&st.db)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let valid_snapshot: bool = if valid_stop_or_promote {
        false
    } else {
        sqlx::query_scalar(
            "SELECT EXISTS(
                 SELECT 1 FROM pack_references pr
                 WHERE pr.owner_kind = 'snapshot_inflight'
                   AND pr.owner_id = $1
                   AND pr.pack_id = $2
             )",
        )
        .bind(req.op_id)
        .bind(req.pack_id)
        .fetch_one(&st.db)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
    };

    if !valid_stop_or_promote && !valid_snapshot {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            "no active Stop, Promote, or Snapshot upload authorization matches (node, sandbox, generation, op_id, pack_id)",
        ));
    }

    require_online(&st, &node_id).await?;
    let links = st
        .presign_pack_put_batch(
            &s3_prefix,
            req.first_object_index,
            &req.sizes,
            max_objects.max(0) as u32,
            chunks_per_object as u32,
        )
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;

    Ok(Json(PresignUploadBatchResp { links }))
}

/// Decision 3: Control signs a short-lived create-only PUT link (`If-None-Match: *`) for a
/// Control-allocated uncommitted manifest the node has sealed, for its exact size. Control verifies node, exact `(sandbox_id, generation,
/// op_id)` allocation binding, uncommitted/unretired state, and active Stop/Snapshot authorization,
/// and NEVER signs a caller-supplied path.
pub async fn api_presign_manifest_put(
    State(st): State<ControlState>,
    CallingNode { node_id, .. }: CallingNode,
    JsonBody(req): JsonBody<PresignManifestPutReq>,
) -> Result<Json<PresignManifestPutResp>, ApiErr> {
    let row: Option<(
        String,
        String,
        bool,
        bool,
        bool,
        Option<Uuid>,
        Option<i64>,
        Option<Uuid>,
        i32,
    )> = sqlx::query_as(
        "SELECT s3_key, gc_state,
                (deleted_at IS NOT NULL), (committed_at IS NOT NULL), (retired_at IS NOT NULL),
                upload_sandbox_id, upload_generation, upload_op_id, max_slots
         FROM allocated_manifests WHERE id = $1",
    )
    .bind(req.manifest_id)
    .fetch_optional(&st.db)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let Some((
        s3_key,
        gc_state,
        deleted,
        committed,
        retired,
        upload_sandbox_id,
        upload_generation,
        upload_op_id,
        max_slots,
    )) = row
    else {
        return Err(api_err(StatusCode::NOT_FOUND, "manifest allocation not found"));
    };

    let expected_owner_prefix = format!("manifests/{}/", node_id);
    if !s3_key.starts_with(&expected_owner_prefix)
        || gc_state != "live"
        || deleted
        || committed
        || retired
        || upload_sandbox_id != Some(req.sandbox_id)
        || upload_generation != Some(req.generation)
        || upload_op_id != Some(req.op_id)
    {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            "manifest allocation is not open for upload by this (node, sandbox, generation, op_id)",
        ));
    }

    let valid_stop_or_promote: bool = sqlx::query_scalar(
        "SELECT EXISTS(
             SELECT 1 FROM activations a
             WHERE a.sandbox_id = $1
               AND a.generation = $2
               AND a.node_id = $3
               AND a.op_id = $4
               AND a.phase IN ('Stopping', 'Promoting')
               AND a.ended_at IS NULL
         )",
    )
    .bind(req.sandbox_id)
    .bind(req.generation)
    .bind(&node_id)
    .bind(req.op_id)
    .fetch_one(&st.db)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let valid_snapshot: bool = if valid_stop_or_promote {
        false
    } else {
        sqlx::query_scalar(
            "SELECT EXISTS(
                 SELECT 1 FROM pack_references pr
                 WHERE pr.owner_kind = 'snapshot_inflight'
                   AND pr.owner_id = $1
             )",
        )
        .bind(req.op_id)
        .fetch_one(&st.db)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
    };

    if !valid_stop_or_promote && !valid_snapshot {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            "no active Stop, Promote, or Snapshot upload authorization matches manifest request",
        ));
    }

    require_online(&st, &node_id).await?;
    let link = st
        .presign_manifest_put(&s3_key, req.size_bytes, usize::try_from(max_slots).unwrap_or(0))
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(PresignManifestPutResp { link }))
}

/// Signs GET links for the pack objects a Start restores next, only while that Start is under
/// way on the node that asks and only for objects of packs its restore point refers to. Control
/// derives every key from its own records.
pub async fn api_presign_restore(
    State(st): State<ControlState>,
    CallingNode { node_id, .. }: CallingNode,
    JsonBody(req): JsonBody<PresignRestoreReq>,
) -> Result<Json<PresignRestoreResp>, ApiErr> {
    if req.objects.is_empty() || req.objects.len() > RESTORE_LINKS_PER_REQUEST {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            format!("links for {} objects, must be for 1..={RESTORE_LINKS_PER_REQUEST}", req.objects.len()),
        ));
    }
    let pack_ids: Vec<Uuid> = req.objects.iter().map(|o| o.pack_id).collect();
    let packs: Vec<(Uuid, String, i32)> = sqlx::query_as(
        "SELECT p.id, p.s3_prefix, p.object_count
         FROM sandboxes s
         JOIN activations a ON a.sandbox_id = s.id
         JOIN restore_points rp ON rp.id = s.restore_point_id
         JOIN packs p ON p.id = ANY(rp.referenced_pack_ids)
         WHERE s.id = $1
           -- A Start that must use the disk on its server restores nothing.
           AND NOT s.local_ahead_of_s3
           AND s.authoritative_epoch = $2 AND s.authoritative_generation = $3
           AND a.cluster_epoch = $2 AND a.generation = $3
           AND a.phase = 'Starting' AND a.ended_at IS NULL
           AND a.node_id = $4
           AND rp.id = $5
           AND p.id = ANY($6) AND p.committed_at IS NOT NULL
           AND p.gc_state = 'live' AND p.deleted_at IS NULL",
    )
    .bind(req.sandbox_id)
    .bind(req.cluster_epoch)
    .bind(req.generation)
    .bind(&node_id)
    .bind(req.restore_point_id)
    .bind(&pack_ids)
    .fetch_all(&st.db)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let packs: BTreeMap<Uuid, (String, i32)> =
        packs.into_iter().map(|(id, prefix, objects)| (id, (prefix, objects))).collect();

    let ttl_secs = st.presign_get_ttl_secs.clamp(60, 3600);
    let mut get_urls = Vec::with_capacity(req.objects.len());
    for object in &req.objects {
        let Some((s3_prefix, _)) = packs
            .get(&object.pack_id)
            .filter(|(_, objects)| i64::from(object.object_index) < i64::from(*objects))
        else {
            return Err(api_err(
                StatusCode::FORBIDDEN,
                "no Start of this Sandbox under way on this node restores that object",
            ));
        };
        let url = st
            .store
            .presign_get(&ortam_storage::object_key(s3_prefix, object.object_index), ttl_secs)
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        get_urls.push(url);
    }
    require_online(&st, &node_id).await?;
    Ok(Json(PresignRestoreResp { get_urls, ttl_secs }))
}
