//! What Control says about its own health: `/health` for anyone, and cluster status for the
//! operator.
//!
//! `/health` needs no key, so it only does what any request does anyway: one query to the
//! database. Whatever needs a judgement (how old a heartbeat or a backup may be, how full a
//! pool) or names servers is in cluster status, behind an operator key; a monitoring script
//! reads it and applies its own limits.

use crate::snapshots_gc::backup_horizon;
use crate::state::{ApiErr, ControlState, api_err};
use axum::{Json, extract::State, http::StatusCode};
use chrono::{DateTime, Utc};
use ortam_proto::protocol::{PROTOCOL, VERSION, control_and_node_work_together};
use std::time::Duration;
use tracing::warn;
use uuid::Uuid;

/// How long `/health` waits for the database.
const HEALTH_DATABASE_WAIT: Duration = Duration::from_secs(3);

/// Whether Control can query its database.
#[derive(utoipa::ToSchema)]
pub struct Health {
    pub ok: bool,
    /// Present when `ok` is false.
    pub error: Option<String>,
}

/// `200 {"ok": true}` when Control can query its database, `503` otherwise. The reason is
/// logged, not answered: anyone may ask.
#[utoipa::path(
    get,
    path = "/health",
    operation_id = "health",
    summary = "Whether Control can reach its database.",
    description = "Needs no key. The reason of a failure is logged, not answered.",
    tag = "Health",
    responses(
        (status = 200, description = "Control can query its database.", body = Health),
        (status = 503, description = "Control cannot reach its database.", body = Health),
    ),
)]
pub async fn api_health(State(st): State<ControlState>) -> (StatusCode, Json<serde_json::Value>) {
    let reached = tokio::time::timeout(HEALTH_DATABASE_WAIT, sqlx::query("SELECT 1").execute(&st.db)).await;
    let failure = match reached {
        Ok(Ok(_)) => return (StatusCode::OK, Json(serde_json::json!({ "ok": true }))),
        Ok(Err(e)) => e.to_string(),
        Err(_) => format!("no answer within {} s", HEALTH_DATABASE_WAIT.as_secs()),
    };
    warn!(event = "health_database_unreachable", "{failure}");
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({ "ok": false, "error": "Control cannot reach its database" })),
    )
}

#[derive(sqlx::FromRow)]
struct NodeRow {
    id: String,
    status: String,
    last_heartbeat_at: DateTime<Utc>,
    version: Option<String>,
    protocol: Option<i32>,
    network_fault: Option<String>,
    total_disk_mib: i64,
    free_disk_mib: i64,
    reserved_disk_mib: i64,
    quarantined_disk_mib: i64,
    lane_mib: sqlx::types::Json<Vec<i64>>,
    wipe_debt_mib: i64,
    wipe_eta_secs: i64,
    wipe_fault: Option<String>,
    foreign_disk_mib: i64,
    storage_fault: Option<String>,
    save_figures: sqlx::types::Json<serde_json::Value>,
    lab_group: bool,
    largest_reserved_disk_mib: i64,
    tls_cert_expires_at: Option<DateTime<Utc>>,
    running_sandboxes: i64,
}

#[derive(sqlx::FromRow)]
struct SaveRow {
    id: Uuid,
    name: String,
    organization_id: Uuid,
    state: String,
    node_id: Option<String>,
    autosave_failing: bool,
    only_on_server: bool,
    error: Option<String>,
    last_saved_at: Option<DateTime<Utc>>,
    running_since: Option<DateTime<Utc>>,
}

#[derive(sqlx::FromRow)]
struct ArchiverRow {
    archive_mode: String,
    archived_count: i64,
    last_archived_wal: Option<String>,
    last_archived_time: Option<DateTime<Utc>>,
    failed_count: i64,
    last_failed_wal: Option<String>,
    last_failed_time: Option<DateTime<Utc>>,
}

fn expires_at(not_after: anyhow::Result<i64>) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(not_after.ok()?, 0)
}

/// What an operator watches: Control, each server, the saves, the WAL archive, the backups, the
/// Sandbox bucket, the certificates, the restore barrier, the quarantined disks and garbage
/// collection.
#[derive(utoipa::ToSchema)]
pub struct ClusterStatus {
    pub control: ControlRelease,
    /// Every server that is not revoked, by id.
    pub nodes: Vec<NodeStatus>,
    pub saves: Saves,
    pub wal_archive: WalArchiveStatus,
    /// When the backup job last reported a backup. Null: never.
    #[schema(required = true)]
    pub last_backup_ok_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub last_backup_age_secs: Option<i64>,
    /// When the oldest backup still kept was started.
    #[schema(required = true)]
    pub oldest_backup_started_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub oldest_backup_age_secs: Option<i64>,
    /// No backup was reported, or the last report is more than 26 hours old (the daily full
    /// backup did not run or failed) or older than `backup_max_age_secs`.
    pub backup_late: bool,
    /// The oldest backup kept is more than 8 days old: pgBackRest keeps older backups while full
    /// backups fail, and garbage collection keeps unused objects that long.
    pub oldest_backup_too_old: bool,
    /// Garbage collection pauses when no backup was reported for this long.
    pub backup_max_age_secs: i64,
    pub bucket: BucketStatus,
    pub certificates: Certificates,
    pub cluster_epoch: i64,
    /// A database restore is being completed: Starts are refused until every server has
    /// cleared the barrier.
    pub restore_barrier_active: bool,
    #[schema(required = true)]
    pub restored_at: Option<DateTime<Utc>>,
    /// The servers that have not cleared the restore barrier yet.
    pub waiting_nodes: Vec<String>,
    /// Servers that presented a certificate of the cluster CA and were refused within
    /// `--node-timeout-secs`: they run, though no heartbeat of theirs is recorded. A
    /// `fence-confirm` of one is refused unless forced. Since this Control started.
    pub refused_nodes: Vec<RefusedNode>,
    /// Disks that are not discarded.
    pub quarantined_disks: Vec<crate::nodes::QuarantinedDisk>,
    /// Why garbage collection deletes nothing now. Null: it runs.
    #[schema(required = true)]
    pub gc_paused_reason: Option<String>,
    pub gc_interval_secs: u64,
    #[schema(required = true)]
    pub last_gc_run: Option<crate::snapshots_gc::GcLastRun>,
}

/// A server whose request Control refused, the last time it did.
#[derive(utoipa::ToSchema)]
pub struct RefusedNode {
    pub node_id: String,
    /// Why: `not_the_enrolled_key` (a key the database does not know, such as one of an
    /// enrollment a database restore lost), `unknown_node`, `revoked_node`,
    /// `fenced_or_returning_node`, `protocol_not_served`, `epoch_ahead_of_control`,
    /// `node_changed` (revoked, fenced or enrolled again while its request ran),
    /// `stale_heartbeat` (a report older than one already taken), or
    /// `expired_certificate` (only a connection opened before the certificate expired: a later
    /// one is refused at the TLS handshake and not listed).
    pub reason: String,
    pub refused_age_secs: u64,
}

/// The release of the Control that answered.
#[derive(utoipa::ToSchema)]
pub struct ControlRelease {
    pub version: String,
    pub protocol: u32,
    /// PostgreSQL's `server_version`.
    pub database_version: String,
}

/// One server: its heartbeat, release, pool and certificate.
#[derive(utoipa::ToSchema)]
pub struct NodeStatus {
    pub node_id: String,
    pub status: crate::nodes::NodeState,
    /// 1970-01-01 for a server that never reported.
    pub last_heartbeat_at: DateTime<Utc>,
    pub heartbeat_age_secs: i64,
    #[schema(required = true)]
    pub version: Option<String>,
    #[schema(required = true)]
    pub protocol: Option<i32>,
    /// Whether this Control and the server's protocol work together. Null until the server
    /// named one.
    #[schema(required = true)]
    pub protocol_supported: Option<bool>,
    #[schema(required = true)]
    pub network_fault: Option<String>,
    pub running_sandboxes: i64,
    /// Why the server's storage is not whole (a drive missing or replaced): it gets no Sandbox
    /// while this is set.
    #[schema(required = true)]
    pub storage_fault: Option<String>,
    /// The server's volume group is a lab group, on loop files: not for production.
    pub lab_group: bool,
    pub total_disk_mib: i64,
    pub free_disk_mib: i64,
    pub reserved_disk_mib: i64,
    pub available_disk_mib: i64,
    pub quarantined_disk_mib: i64,
    /// Of each save lane; 0 for one that is not made.
    pub lane_mib: Vec<i64>,
    /// What the server is wiping: room to come.
    pub wipe_debt_mib: i64,
    /// How long wiping all of it takes on drives that are not busy otherwise, in seconds.
    pub wipe_eta_secs: i64,
    /// Why the wipe does not go on while there is something to wipe: `failed: ` and why (it is
    /// tried again), or `stalled: ` (it did nothing for two minutes).
    #[schema(required = true)]
    pub wipe_fault: Option<String>,
    /// What volumes of the server's group that are not Ortam's hold.
    pub foreign_disk_mib: i64,
    /// Its saves of running disks: with a lane (`in_flight`, of which `uploading` upload), waiting for one (`waiting`, the
    /// longest for `longest_wait_ms`), uploaded and not yet named (`pending`), and since the
    /// server started, saves refused (`not_converged`, `untrusted`, `audit`) and `compares`.
    #[schema(value_type = Object)]
    pub saves: serde_json::Value,
    #[schema(required = true)]
    pub certificate_expires_at: Option<DateTime<Utc>>,
}

/// What Control stored in the Sandbox bucket, from its database, against the bucket's limits
/// (`--bucket-max-objects`, `--bucket-max-bytes`), counted at most a minute ago. At a limit the
/// store refuses new objects. Not counted: the objects of uploads not committed (in flight, or
/// failed and waiting for garbage collection), the bytes of base image and kernel archives, and
/// objects the database does not know (another program's, or left by a database restore).
#[derive(utoipa::ToSchema)]
pub struct BucketStatus {
    pub stored_objects: i64,
    pub stored_bytes: i64,
    /// Null: no limit set.
    #[schema(required = true)]
    pub max_objects: Option<u64>,
    #[schema(required = true)]
    pub max_bytes: Option<u64>,
    /// Of `max_objects`, in percent, to a tenth. Null: no limit set.
    #[schema(required = true)]
    pub objects_used_pct: Option<f64>,
    #[schema(required = true)]
    pub bytes_used_pct: Option<f64>,
    /// `warning` from 80% of a limit, `critical` from 90%.
    pub level: crate::bucket::BucketLevel,
}

/// When a save last reached object storage, and the Sandboxes whose saves need attention.
#[derive(utoipa::ToSchema)]
pub struct Saves {
    #[schema(required = true)]
    pub newest_restore_point_at: Option<DateTime<Utc>>,
    pub attention: Vec<SaveAttention>,
}

/// A Sandbox whose save is behind, whose autosave fails, or whose newest data is only on its
/// server.
#[derive(utoipa::ToSchema)]
pub struct SaveAttention {
    pub sandbox_id: Uuid,
    pub name: String,
    pub organization_id: Uuid,
    pub state: crate::sandboxes::SandboxState,
    #[schema(required = true)]
    pub node_id: Option<String>,
    pub newest_data_only_on_server: bool,
    pub autosave_failing: bool,
    pub save_behind: bool,
    #[schema(required = true)]
    pub last_saved_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub error: Option<String>,
}

/// PostgreSQL's WAL archiver (`pg_stat_archiver`).
#[derive(utoipa::ToSchema)]
pub struct WalArchiveStatus {
    pub archive_mode: String,
    pub archived_count: i64,
    #[schema(required = true)]
    pub last_archived_wal: Option<String>,
    #[schema(required = true)]
    pub last_archived_at: Option<DateTime<Utc>>,
    pub failed_count: i64,
    #[schema(required = true)]
    pub last_failed_wal: Option<String>,
    #[schema(required = true)]
    pub last_failed_at: Option<DateTime<Utc>>,
    /// The last archive attempt failed.
    pub failing: bool,
}

/// When each certificate expires. Null: not known, or the API is served without TLS.
#[derive(utoipa::ToSchema)]
pub struct Certificates {
    #[schema(required = true)]
    pub cluster_ca_expires_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub control_expires_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub api_expires_at: Option<DateTime<Utc>>,
}

/// Cluster status for the operator: each server's heartbeat, pool, release, protocol and
/// certificate; the Sandboxes whose saves need attention; the WAL archive and the backups; how
/// full the Sandbox bucket is; the certificates; the restore barrier, quarantined disks and
/// garbage collection.
#[utoipa::path(
    get,
    path = "/v1/cluster/status",
    operation_id = "get_cluster_status",
    summary = "What an operator watches in the cluster.",
    description = "Each server's heartbeat, pool, release, protocol and certificate; the Sandboxes whose saves need attention; the WAL archive and the backups; how full the Sandbox bucket is; the certificates; the restore barrier, the quarantined disks and garbage collection.",
    responses((status = 200, description = "The cluster as Control sees it now.", body = ClusterStatus)),
)]
pub async fn api_cluster_status(State(st): State<ControlState>) -> Result<Json<serde_json::Value>, ApiErr> {
    let internal = |e: sqlx::Error| api_err(StatusCode::INTERNAL_SERVER_ERROR, e);
    let (cluster_epoch, barrier_active, restored_at, now, database_version): (
        i64,
        bool,
        Option<DateTime<Utc>>,
        DateTime<Utc>,
        String,
    ) = sqlx::query_as(
        "SELECT cluster_epoch, restore_barrier_active, restored_at, now(), current_setting('server_version')
         FROM cluster_state WHERE id = 1",
    )
    .fetch_one(&st.db)
    .await
    .map_err(internal)?;

    let waiting_nodes: Vec<String> = if barrier_active {
        sqlx::query_scalar(&format!("SELECT id FROM nodes WHERE {} ORDER BY id ASC", crate::restore::HOLDS_BARRIER))
        .bind(cluster_epoch)
        .fetch_all(&st.db)
        .await
        .map_err(internal)?
    } else {
        Vec::new()
    };

    let quarantined: Vec<crate::nodes::QuarantinedDiskRow> = sqlx::query_as(
        "SELECT id, sandbox_id, node_id, lv_name, size_bytes, restore_epoch, source_epoch,
                source_generation, restore_point_id, base_version, status,
                promoted_restore_point_id, detected_at, updated_at
         FROM quarantined_disks
         WHERE status <> 'discarded'
         ORDER BY detected_at ASC, id ASC",
    )
    .fetch_all(&st.db)
    .await
    .map_err(internal)?;

    // Revoked nodes are left out: Control calls them no more and they report nothing.
    let node_rows: Vec<NodeRow> = sqlx::query_as(
        "SELECT n.id, n.status, n.last_heartbeat_at, n.version, n.protocol, n.network_fault,
                n.total_disk_mib, n.free_disk_mib, n.reserved_disk_mib, n.quarantined_disk_mib,
                n.lane_mib, n.wipe_debt_mib, n.wipe_eta_secs, n.wipe_fault, n.foreign_disk_mib, n.storage_fault, n.save_figures, n.lab_group, n.tls_cert_expires_at,
                (SELECT COALESCE(MAX(a.reserved_disk_mib), 0)::bigint FROM activations a
                 WHERE a.node_id = n.id AND a.ended_at IS NULL AND a.phase IN ('Starting', 'Running', 'Stopping')) AS largest_reserved_disk_mib,
                (SELECT count(*) FROM activations a WHERE a.node_id = n.id AND a.ended_at IS NULL) AS running_sandboxes
         FROM nodes n
         WHERE n.revoked_at IS NULL
         ORDER BY n.id ASC",
    )
    .fetch_all(&st.db)
    .await
    .map_err(internal)?;
    let nodes: Vec<serde_json::Value> = node_rows
        .into_iter()
        .map(|n| {
            // Unknown until the node has named one.
            let protocol_supported = n
                .protocol
                .map(|p| control_and_node_work_together(PROTOCOL, p as u32).is_ok());
            serde_json::json!({
                "node_id": n.id,
                "status": n.status,
                "last_heartbeat_at": n.last_heartbeat_at,
                "heartbeat_age_secs": (now - n.last_heartbeat_at).num_seconds().max(0),
                "version": n.version,
                "protocol": n.protocol,
                "protocol_supported": protocol_supported,
                "network_fault": n.network_fault,
                "running_sandboxes": n.running_sandboxes,
                "storage_fault": n.storage_fault,
                "lab_group": n.lab_group,
                "total_disk_mib": n.total_disk_mib,
                "free_disk_mib": n.free_disk_mib.max(0),
                "reserved_disk_mib": n.reserved_disk_mib,
                "available_disk_mib": crate::capacity::room_for_starts_mib(n.free_disk_mib, n.reserved_disk_mib, n.largest_reserved_disk_mib, &n.lane_mib.0),
                "quarantined_disk_mib": n.quarantined_disk_mib,
                "lane_mib": n.lane_mib.0,
                "wipe_debt_mib": n.wipe_debt_mib,
                "wipe_eta_secs": n.wipe_eta_secs,
                "wipe_fault": n.wipe_fault,
                "foreign_disk_mib": n.foreign_disk_mib,
                "saves": n.save_figures.0,
                "certificate_expires_at": n.tls_cert_expires_at,
            })
        })
        .collect();

    // Candidates: every Sandbox that runs, and every one at rest whose newest data is only on its
    // server (`local_ahead_of_s3`: its save at Stop failed, or its VM ended without one). Which
    // of them need attention is decided below, with the rule the Sandbox's own status uses for
    // `save_behind`. A Start clears `failing`, so it is about the current run. The error is the
    // one of the problem shown: the last retry's while a Stopped Sandbox, or a Lost one whose disk
    // is intact, waits for its save to be retried (as the Sandbox's own status shows it), or the
    // failed autosave's.
    let save_rows: Vec<SaveRow> = sqlx::query_as(
        "SELECT s.id, s.name, s.organization_id, s.state, s.node_id,
                s.state = 'Running' AND COALESCE((s.last_autosave->>'failing')::boolean, false) AS autosave_failing,
                s.state IN ('Stopped', 'Lost') AND s.local_ahead_of_s3 AS only_on_server,
                CASE WHEN (s.state = 'Stopped' OR (s.state = 'Lost' AND s.recovery_state = 'local_disk_intact'))
                          AND s.local_ahead_of_s3 AND EXISTS (SELECT 1 FROM nodes n WHERE n.id = s.node_id AND n.revoked_at IS NULL AND n.status <> 'fenced' AND NOT n.rejoin_quarantine_pending) THEN s.save_retry_error
                     -- A cancelled attempt after the failure keeps `failing` but not its error.
                     WHEN s.state = 'Running' AND s.last_autosave->>'outcome' = 'failed'
                          AND (s.last_autosave->>'failing')::boolean
                         THEN s.last_autosave->'host_detail'->>'error'
                END AS error,
                GREATEST(rp.captured_at, s.autosave_checked_at) AS last_saved_at,
                a.started_at AS running_since
         FROM sandboxes s
         LEFT JOIN restore_points rp ON rp.id = s.restore_point_id
         LEFT JOIN activations a ON a.sandbox_id = s.id AND a.phase = 'Running' AND a.ended_at IS NULL
         WHERE s.state = 'Running' OR (s.state IN ('Stopped', 'Lost') AND s.local_ahead_of_s3)
         ORDER BY s.created_at ASC, s.id ASC",
    )
    .fetch_all(&st.db)
    .await
    .map_err(internal)?;
    let attention: Vec<serde_json::Value> = save_rows
        .into_iter()
        .filter_map(|s| {
            let behind = crate::sandboxes::save_behind(st.autosave_interval, &s.state, s.running_since, s.last_saved_at, now);
            (behind || s.autosave_failing || s.only_on_server).then(|| {
                serde_json::json!({
                    "sandbox_id": s.id,
                    "name": s.name,
                    "organization_id": s.organization_id,
                    "state": s.state,
                    "node_id": s.node_id,
                    "newest_data_only_on_server": s.only_on_server,
                    "autosave_failing": s.autosave_failing,
                    "save_behind": behind,
                    "last_saved_at": s.last_saved_at,
                    "error": s.error,
                })
            })
        })
        .collect();
    // When a save last put data into object storage: the newest restore point recorded. Garbage
    // collection removes rows of restore points nothing uses any more, so it can move back.
    let newest_restore_point_at: Option<DateTime<Utc>> = sqlx::query_scalar("SELECT max(published_at) FROM restore_points")
        .fetch_one(&st.db)
        .await
        .map_err(internal)?;

    let archiver: ArchiverRow = sqlx::query_as(
        "SELECT current_setting('archive_mode') AS archive_mode, archived_count, last_archived_wal,
                last_archived_time, failed_count, last_failed_wal, last_failed_time
         FROM pg_stat_archiver",
    )
    .fetch_one(&st.db)
    .await
    .map_err(internal)?;
    let archive_failing = match (archiver.last_failed_time, archiver.last_archived_time) {
        (Some(failed), Some(archived)) => failed > archived,
        (Some(_), None) => true,
        (None, _) => false,
    };

    let backup = backup_horizon(&st.db, st.backup_max_age_secs, st.gc_grace_secs)
        .await
        .map_err(internal)?;

    let stored = st.bucket_count.recent(&st.db).await.map_err(internal)?;

    let quarantined_json: Vec<serde_json::Value> =
        quarantined.into_iter().map(crate::nodes::quarantined_disk_to_json).collect();

    Ok(Json(serde_json::json!({
        "control": {
            "version": VERSION,
            "protocol": PROTOCOL,
            "database_version": database_version,
        },
        "nodes": nodes,
        "saves": {
            "newest_restore_point_at": newest_restore_point_at,
            "attention": attention,
        },
        "wal_archive": {
            "archive_mode": archiver.archive_mode,
            "archived_count": archiver.archived_count,
            "last_archived_wal": archiver.last_archived_wal,
            "last_archived_at": archiver.last_archived_time,
            "failed_count": archiver.failed_count,
            "last_failed_wal": archiver.last_failed_wal,
            "last_failed_at": archiver.last_failed_time,
            "failing": archive_failing,
        },
        "last_backup_ok_at": backup.last_backup_ok_at,
        "last_backup_age_secs": backup.last_backup_age_secs,
        "oldest_backup_started_at": backup.oldest_backup_started_at,
        "oldest_backup_age_secs": backup.oldest_backup_age_secs,
        "backup_late": backup.late(),
        "oldest_backup_too_old": backup.oldest_too_old(),
        "backup_max_age_secs": st.backup_max_age_secs,
        "bucket": crate::bucket::status_json(&stored, st.bucket_limits),
        "certificates": {
            "cluster_ca_expires_at": expires_at(ortam_pki::not_after(st.ca.cert_der())),
            "control_expires_at": expires_at(st.node_rpc.certificate().map(|cert| cert.not_after)),
            "api_expires_at": st.api_certificate_expires_at,
        },
        "cluster_epoch": cluster_epoch,
        "restore_barrier_active": barrier_active,
        "restored_at": restored_at,
        "waiting_nodes": waiting_nodes,
        "refused_nodes": st
            .refused_contacts
            .all(std::time::Duration::from_secs(st.node_timeout_secs))
            .into_iter()
            .map(|(node_id, age, reason)| serde_json::json!({ "node_id": node_id, "reason": reason, "refused_age_secs": age.as_secs() }))
            .collect::<Vec<_>>(),
        "quarantined_disks": quarantined_json,
        "gc_paused_reason": backup.gc_paused_reason,
        "gc_interval_secs": st.gc_interval.as_secs(),
        "last_gc_run": st.gc.last_run(),
    })))
}
