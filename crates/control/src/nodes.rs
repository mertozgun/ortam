//! Node inventory, atomic `(epoch, generation)` `activations`-based heartbeat reconciliation,
//! Cluster SSH Host CA renewal, staleness sweeper, fencing, and durable post-restore quarantine
//! Promote/Discard operator APIs (ADR 0011 Decisions 1–4).

use crate::cluster_ca::CallingNode;
use crate::local_disk;
use crate::restore::{HOLDS_BARRIER, MAX_CLUSTER_EPOCH};
use crate::sandboxes::STALE_STARTING_SECS;
use crate::state::{
    ApiErr, ControlState, JsonBody, allocate_manifest_tx, allocate_pack_tx, api_err, base_ref_tx, gib_bytes, gib_for,
    lock_packs_ordered_tx, lock_shared_cluster_tx, mark_manifest_abandoned_tx, mark_pack_retired_tx, pin_packs_tx,
    record_restore_point_tx, release_owner_refs_tx,
};
use axum::{
    Json,
    extract::{Path as AxumPath, State},
    http::StatusCode,
};
use chrono::{DateTime, Utc};
use ortam_proto::{
    NodeDiscardQuarantineReq, NodeDiscardQuarantineResp, NodeHeartbeatReq, NodeHeartbeatResp,
    NodePromoteQuarantineReq, NodePromoteQuarantineResp, RevokedSshKey, SandboxDeleteCmd,
    sizing::LARGEST_DISK_GIB_ALLOWED,
};
use ortam_ssh::sign_host_cert;
use russh::keys::PublicKey;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;
use tracing::{error, info, warn};
use uuid::Uuid;

/// A `Promoting` activation is stale this long after Control last renewed it: every minute while
/// it waits for the node and checks the upload (`RenewGrace::promoting`), so only a Control that
/// stopped lets it go stale.
const STALE_PROMOTING_SECS: i64 = 720;

/// Atomically closes a stale `Starting` activation ONLY IF its `phase_updated_at` is STILL older
/// than `STALE_STARTING_SECS` and `missed_heartbeats >= 1` at UPDATE time, and releases any
/// `reserved_disk_mib` held on the node.
/// Lock order: Tier 0 shared -> Tier 2 `nodes` -> Tier 3 `sandboxes` -> Tier 6 `activations`.
pub async fn expire_stale_starting_activation(
    db: &sqlx::PgPool,
    sandbox_id: Uuid,
    node_id: &str,
    cluster_epoch: i64,
    generation: i64,
) -> Result<u64, sqlx::Error> {
    let mut tx = db.begin().await?;
    let _ = lock_shared_cluster_tx(&mut tx).await;
    let _ = sqlx::query("SELECT id FROM nodes WHERE id = $1 FOR NO KEY UPDATE")
        .bind(node_id)
        .fetch_optional(&mut *tx)
        .await?;
    let _ = sqlx::query("SELECT id FROM sandboxes WHERE id = $1 FOR UPDATE")
        .bind(sandbox_id)
        .fetch_optional(&mut *tx)
        .await?;
    let closed: Option<(i64,)> = sqlx::query_as(
        "UPDATE activations
         SET ended_at = now(),
             end_reason = 'start_timeout',
             reserved_disk_mib = 0
         WHERE sandbox_id = $1
           AND cluster_epoch = $2
           AND generation = $3
           AND node_id = $4
           AND phase = 'Starting'
           AND ended_at IS NULL
           AND missed_heartbeats >= 1
           AND phase_updated_at < now() - ($5::bigint * interval '1 second')
         RETURNING reserved_disk_mib",
    )
    .bind(sandbox_id)
    .bind(cluster_epoch)
    .bind(generation)
    .bind(node_id)
    .bind(STALE_STARTING_SECS)
    .fetch_optional(&mut *tx)
    .await?;

    let mut affected = 0;
    if closed.is_some() {
        // Recompute `reserved_disk_mib` directly from remaining open live activations on `node_id`.
        sqlx::query(
            "UPDATE nodes
             SET reserved_disk_mib = COALESCE(
                 (SELECT SUM(reserved_disk_mib) FROM activations
                  WHERE node_id = $1 AND phase IN ('Starting', 'Running', 'Stopping') AND ended_at IS NULL),
                 0
             )
             WHERE id = $1",
        )
        .bind(node_id)
        .execute(&mut *tx)
        .await?;

        let res = sqlx::query(
            "UPDATE sandboxes
             SET state = 'Lost',
                 recovery_state = CASE WHEN local_ahead_of_s3 THEN 'local_disk_intact' ELSE 'rollback_to_restore_point' END,
                 vsock_socket = NULL,
                 ssh_connected = false,
                 updated_at = now()
             WHERE id = $1
               AND node_id = $2
               AND authoritative_epoch = $3
               AND authoritative_generation = $4
               AND state = 'Starting'",
        )
        .bind(sandbox_id)
        .bind(node_id)
        .bind(cluster_epoch)
        .bind(generation)
        .execute(&mut *tx)
        .await?;
        affected = res.rows_affected();
    }
    tx.commit().await?;
    Ok(affected)
}

/// Marks `nodes` `unreachable` and their `Running`/`Starting`/`Stopping` Sandboxes
/// `Lost(rollback_to_restore_point)`, keeping open `activations` rows for exclusion. The caller
/// holds the Tier 0 lock and the Tier 2 locks of `nodes`.
pub async fn mark_unreachable_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    nodes: &[String],
) -> Result<(), sqlx::Error> {
    if nodes.is_empty() {
        return Ok(());
    }
    sqlx::query("UPDATE nodes SET status = 'unreachable' WHERE id = ANY($1)")
        .bind(nodes)
        .execute(&mut **tx)
        .await?;
    let sids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM sandboxes
         WHERE node_id = ANY($1) AND state IN ('Running', 'Starting', 'Stopping')
         ORDER BY id ASC FOR UPDATE",
    )
    .bind(nodes)
    .fetch_all(&mut **tx)
    .await?;
    if !sids.is_empty() {
        sqlx::query(
            "UPDATE sandboxes
             SET state = 'Lost',
                 recovery_state = 'rollback_to_restore_point',
                 ssh_connected = false,
                 updated_at = now()
             WHERE id = ANY($1)",
        )
        .bind(&sids)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// Background heartbeat staleness sweeper: marks nodes whose `last_heartbeat_at` exceeds
/// `node_timeout_secs` as `unreachable` and marks their `Running`/`Starting`/`Stopping` Sandboxes
/// `Lost(rollback_to_restore_point)` WITHOUT closing open `activations` rows.
/// Lock order: Tier 0 shared -> Tier 2 `nodes ORDER BY id ASC FOR NO KEY UPDATE` -> Tier 3 `sandboxes ORDER BY id ASC FOR UPDATE`.
pub fn spawn_heartbeat_sweeper(st: ControlState, node_timeout_secs: u64) -> tokio::task::JoinHandle<()> {
    let poll = Duration::from_secs((node_timeout_secs / 3).clamp(1, 10));
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(poll);
        loop {
            interval.tick().await;
            let res: Result<(), sqlx::Error> = async {
                let mut tx = st.db.begin().await?;
                let _ = lock_shared_cluster_tx(&mut tx).await;
                let stale_nodes: Vec<String> = sqlx::query_scalar(
                    "SELECT id FROM nodes
                     WHERE status = 'online'
                       AND last_heartbeat_at < now() - ($1::bigint * interval '1 second')
                     ORDER BY id ASC
                     FOR NO KEY UPDATE",
                )
                .bind(node_timeout_secs as i64)
                .fetch_all(&mut *tx)
                .await?;
                for nid in &stale_nodes {
                    warn!(node_id = %nid, timeout_secs = node_timeout_secs, "node heartbeat timed out; marking unreachable and Sandboxes Lost (open activations retained for exclusion)");
                }
                mark_unreachable_tx(&mut tx, &stale_nodes).await?;
                tx.commit().await?;
                Ok(())
            }
            .await;
            if let Err(e) = res {
                warn!("heartbeat sweeper error: {e}");
            }
        }
    })
}

/// The host part of a node's enrolled SSH address: the name users dial, and so the one name
/// in the node's SSH host certificate. In lower case, as OpenSSH compares it.
fn ssh_principal(ssh_addr: &str) -> Option<String> {
    let (host, _) = ortam_pki::host_port(ssh_addr).ok()?;
    Some(host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase())
}

/// A node's enrolled SSH address the way OpenSSH writes it in `known_hosts`.
fn known_hosts_pattern(ssh_addr: &str) -> Option<String> {
    let (_, port) = ortam_pki::host_port(ssh_addr).ok()?;
    let host = ssh_principal(ssh_addr)?;
    Some(if port == 22 { host } else { format!("[{host}]:{port}") })
}

#[derive(utoipa::ToSchema)]
pub struct HostCa {
    /// The Cluster SSH Host CA's public key, in OpenSSH form.
    pub public_key: String,
    /// The SSH addresses of the enrolled servers, as `known_hosts` patterns.
    pub ssh_hosts: Vec<String>,
}

/// `GET /v1/cluster/ssh-host-ca`: the public key every node's SSH host certificate is signed
/// with. An operator key also gets `ssh_hosts`, the SSH addresses of the enrolled nodes as
/// `known_hosts` patterns: `@cert-authority <ssh_hosts joined by commas> <public_key>` is the
/// one line that verifies every node. An organization key writes the same line with the
/// `ssh_host` of its Sandbox.
#[utoipa::path(
    get,
    path = "/v1/cluster/ssh-host-ca",
    operation_id = "get_ssh_host_ca",
    summary = "The key that signs every server's SSH host certificate.",
    description = "`@cert-authority <hosts> <public_key>` in `known_hosts` trusts every server: an operator key gets the servers' addresses as `ssh_hosts`; an organization key writes the line with the `ssh_host` of its Sandbox.",
    tag = "SSH access",
    responses((status = 200, description = "The key that signs every server's SSH host certificate.", body = HostCa)),
)]
pub async fn api_cluster_host_ca(State(st): State<ControlState>) -> Result<Json<serde_json::Value>, ApiErr> {
    let ssh_addrs: Vec<String> = sqlx::query_scalar(
        "SELECT ssh_addr FROM nodes WHERE enrolled_at IS NOT NULL AND revoked_at IS NULL",
    )
    .fetch_all(&st.db)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let ssh_hosts: BTreeSet<String> = ssh_addrs.iter().filter_map(|addr| known_hosts_pattern(addr)).collect();
    Ok(Json(serde_json::json!({
        "public_key": st.host_ca_pub_openssh,
        "ssh_hosts": ssh_hosts,
    })))
}

#[derive(sqlx::FromRow)]
pub(crate) struct QuarantinedDiskRow {
    id: Uuid,
    sandbox_id: Uuid,
    node_id: String,
    lv_name: String,
    size_bytes: i64,
    restore_epoch: i64,
    source_epoch: i64,
    source_generation: i64,
    restore_point_id: Option<Uuid>,
    base_version: String,
    status: String,
    promoted_restore_point_id: Option<Uuid>,
    detected_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

pub(crate) fn quarantined_disk_to_json(r: QuarantinedDiskRow) -> serde_json::Value {
    serde_json::json!({
        "id": r.id,
        "sandbox_id": r.sandbox_id,
        "node_id": r.node_id,
        "lv_name": r.lv_name,
        "size_bytes": r.size_bytes,
        "restore_epoch": r.restore_epoch,
        "source_epoch": r.source_epoch,
        "source_generation": r.source_generation,
        "restore_point_id": r.restore_point_id,
        "base_version": r.base_version,
        "status": r.status,
        "promoted_restore_point_id": r.promoted_restore_point_id,
        "detected_at": r.detected_at,
        "updated_at": r.updated_at,
    })
}

/// A quarantined disk's state.
#[derive(utoipa::ToSchema)]
#[schema(rename_all = "lowercase")]
pub enum QuarantineStatus {
    Quarantined,
    Promoting,
    Promoted,
    Discarding,
    Discarded,
}

/// A server's state as Control sees it.
#[derive(utoipa::ToSchema)]
#[schema(rename_all = "lowercase")]
pub enum NodeState {
    Online,
    Unreachable,
    Fenced,
    Draining,
}

/// A Sandbox disk a server set aside instead of using or deleting it, because it may hold data
/// that is not in object storage.
#[derive(utoipa::ToSchema)]
pub struct QuarantinedDisk {
    pub id: Uuid,
    pub sandbox_id: Uuid,
    pub node_id: String,
    pub lv_name: String,
    pub size_bytes: i64,
    pub restore_epoch: i64,
    pub source_epoch: i64,
    pub source_generation: i64,
    #[schema(required = true)]
    pub restore_point_id: Option<Uuid>,
    pub base_version: String,
    /// `quarantined`, `promoting`, `promoted`, `discarding` or `discarded`.
    pub status: QuarantineStatus,
    #[schema(required = true)]
    pub promoted_restore_point_id: Option<Uuid>,
    pub detected_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(utoipa::ToSchema)]
pub struct QuarantinedDisks {
    pub quarantined_disks: Vec<QuarantinedDisk>,
}

#[utoipa::path(
    get,
    path = "/v1/quarantined-disks",
    operation_id = "list_quarantined_disks",
    summary = "Every quarantined disk.",
    responses((status = 200, description = "Every quarantined disk, discarded ones included, oldest first.", body = QuarantinedDisks)),
)]
pub async fn api_list_quarantined_disks(
    State(st): State<ControlState>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let rows: Vec<QuarantinedDiskRow> = sqlx::query_as(
        "SELECT id, sandbox_id, node_id, lv_name, size_bytes, restore_epoch, source_epoch,
                source_generation, restore_point_id, base_version, status,
                promoted_restore_point_id, detected_at, updated_at
         FROM quarantined_disks
         ORDER BY detected_at ASC, id ASC",
    )
    .fetch_all(&st.db)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let items: Vec<serde_json::Value> = rows.into_iter().map(quarantined_disk_to_json).collect();
    Ok(Json(serde_json::json!({ "quarantined_disks": items })))
}

/// Requests to nodes, in flight at once, that ask again for the cleanup of a Deleted Sandbox.
const CLEANUP_ASKS_AT_ONCE: usize = 8;

/// ADR 0011 Decisions 1–4 heartbeat handler. The report is about the node whose certificate
/// made the request, and only ever updates that node's enrolled row:
/// - Control alone decides epochs & generations; node reports NEVER modify `cluster_epoch` or
///   `sandboxes.authoritative_generation`, and NEVER affect any other node!
/// - If `req.observed_cluster_epoch > cluster_epoch`, refuse ONLY this node (`409`).
/// - A report of an earlier node start than one heard from, or not later than the last one
///   taken, is refused whole (`409 stale_heartbeat`) before anything is written.
/// - Records every reported quarantined disk in `quarantined_disks`, instructs node to discard
///   disks belonging to `Deleted` sandboxes (tombstones always win) or operator-discarded entries.
/// - Lock order: Tier 0 shared -> Tier 1 `cluster_state` -> Tier 2 `nodes` -> Tier 3 `sandboxes`
///   -> Tier 5 `quarantined_disks` -> Tier 6 `activations`/`executions`.
pub async fn api_node_heartbeat(
    State(st): State<ControlState>,
    node: CallingNode,
    JsonBody(req): JsonBody<NodeHeartbeatReq>,
) -> Result<Json<NodeHeartbeatResp>, ApiErr> {
    let node_id = node.node_id.as_str();
    // What the report says of Starts counts from when it arrived.
    let received = tokio::time::Instant::now();
    if req.observed_cluster_epoch < 0 || req.observed_cluster_epoch >= MAX_CLUSTER_EPOCH {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "invalid observed_cluster_epoch",
        ));
    }
    if req.space_stamp.node_start < 0 || req.space_stamp.seq < 0 {
        return Err(api_err(StatusCode::BAD_REQUEST, "invalid space_stamp"));
    }
    let existing: Option<(Option<String>, Option<DateTime<Utc>>, String)> = sqlx::query_as(
        "SELECT ssh_host_pubkey, cert_signed_at, ssh_addr FROM nodes WHERE id = $1",
    )
    .bind(node_id)
    .fetch_optional(&st.db)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let cached_json = serde_json::to_value(&req.cached_sandboxes)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let mut delete_cmds: BTreeMap<Uuid, SandboxDeleteCmd> = BTreeMap::new();
    // Starts the report shows going forward, of activations this Control has open as `Starting`.
    let mut starts_heard: Vec<((Uuid, i64, i64), u64)> = Vec::new();
    let mut discard_quarantine_ids: BTreeSet<Uuid> = BTreeSet::new();

    let reported_map: BTreeMap<(Uuid, i64, i64), _> = req
        .activations
        .iter()
        .map(|a| ((a.sandbox_id, a.cluster_epoch.max(1), a.generation), a))
        .collect();
    let reported_ids: BTreeSet<Uuid> = req.activations.iter().map(|a| a.sandbox_id).collect();
    let cached_map: BTreeMap<Uuid, (i64, i64, bool, Option<Uuid>)> = req
        .cached_sandboxes
        .iter()
        .map(|c| (c.sandbox_id, (c.cluster_epoch.max(1), c.generation, c.local_dirty, c.restore_point_id)))
        .collect();
    let reported_quar_bytes: u64 = req
        .quarantined_disks
        .iter()
        .fold(0u64, |acc, q| acc.saturating_add(q.size_bytes));
    let reported_quar_mib: i64 = reported_quar_bytes.div_ceil(1024 * 1024) as i64;

    let mut hb_tx = st
        .db
        .begin()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    // Tier 0: Shared advisory lock (excludes a concurrent `mark-restored`).
    lock_shared_cluster_tx(&mut hb_tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let control_time: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *hb_tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    // Tier 1: `cluster_state`, read without a lock while the barrier is down: heartbeats of
    // different nodes run side by side, and hold nothing on the row that a backup report or a
    // fence-confirm would wait for. Only `mark-restored` raises the barrier or changes the epoch
    // or the token, and the shared lock above keeps it out until this commits, so what is read
    // holds. A barrier found up may be lifted by this heartbeat: then the row is taken
    // exclusively, so that the heartbeats that may lift it run one at a time and each counts the
    // nodes left with the others' reports committed.
    let read = "SELECT cluster_epoch, barrier_token, restore_barrier_active FROM cluster_state WHERE id = 1";
    let mut state: (i64, Uuid, bool) = sqlx::query_as(read)
        .fetch_one(&mut *hb_tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if state.2 {
        state = sqlx::query_as(&format!("{read} FOR UPDATE"))
            .fetch_one(&mut *hb_tx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    }
    let (cluster_epoch, barrier_token, mut restore_barrier_active) = state;

    // ADR 0011 Decision 2: If a node reports `observed_cluster_epoch > cluster_epoch`, refuse
    // ONLY this node (`409`) and alert.
    // NEVER bump `cluster_epoch` or impact any other node from a node report!
    if req.observed_cluster_epoch > cluster_epoch {
        drop(hb_tx);
        st.refused_contacts.record(node_id, "epoch_ahead_of_control");
        error!(
            node_id = %node_id,
            observed_cluster_epoch = req.observed_cluster_epoch,
            control_cluster_epoch = cluster_epoch,
            "ALERT: node reported observed_cluster_epoch ahead of Control; refusing ONLY this node"
        );
        return Err(api_err(
            StatusCode::CONFLICT,
            format!(
                "node_epoch_ahead_of_control: node '{}' holds cluster_epoch {} > Control cluster_epoch {}; if the database was restored, run `ortam-control mark-restored --min-epoch {}`",
                node_id,
                req.observed_cluster_epoch,
                cluster_epoch,
                req.observed_cluster_epoch + 1
            ),
        ));
    }

    // Tier 2: Lock ONLY this node's row with `FOR NO KEY UPDATE` (compatible with FK `FOR KEY SHARE`).
    // The same condition `require_node` checked, now under the row lock: a node that was
    // re-enrolled or revoked since then does not report under the new enrollment.
    let (prev_cleared_epoch, rejoin_quarantine_pending, latest_start, last_heartbeat, fenced) = sqlx::query_as::<_, (i64, bool, i64, i64, i64, bool)>(
        "SELECT barrier_cleared_epoch, rejoin_quarantine_pending, space_node_start, heartbeat_node_start, heartbeat_seq,
                status = 'fenced'
         FROM nodes
         WHERE id = $1 AND tls_key_sha256 = $2 AND revoked_at IS NULL
         FOR NO KEY UPDATE",
    )
    .bind(node_id)
    .bind(node.key_sha256().as_slice())
    .fetch_optional(&mut *hb_tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
    .map(|(cleared, pending, start, heartbeat_start, heartbeat_seq, fenced)| (cleared, pending, start, (heartbeat_start, heartbeat_seq), fenced))
    .ok_or_else(|| {
        // Revoked or enrolled again since `require_node` let it through: it runs all the same.
        st.refused_contacts.record(node_id, "node_changed");
        api_err(StatusCode::FORBIDDEN, "a valid node certificate is required")
    })?;
    // A node that enrolled again after it was fenced or revoked holds disks Control no longer
    // trusts. It is told to stop every VM and quarantine every local disk, and it stays
    // fenced until it says it has done so and its report shows nothing left outside quarantine.
    let needs_rejoin_quarantine = rejoin_quarantine_pending
        && !(req.local_disks_quarantined && req.activations.is_empty() && req.cached_sandboxes.is_empty());
    // The heartbeat that ends the wait. It is the proof that the node runs nothing of what
    // Control still counted on there (a revoked node was never confirmed off), so that is
    // let go of now, and nothing else is read from this report.
    let rejoin_quarantine_done = rejoin_quarantine_pending && !needs_rejoin_quarantine;
    // A fenced node, or one on its way back after a fence or a revocation, gets no new
    // credential: no SSH host certificate and no renewed node certificate. It comes back by
    // enrolling again, and serves again once it has quarantined what it holds: from the report
    // that ends its wait on.
    let trusted = (!fenced && !rejoin_quarantine_pending) || rejoin_quarantine_done;
    // A report put together before one Control has taken says nothing about the node now: a
    // heartbeat of an earlier node process, or one of this process that its client gave up on
    // and that arrives after its successor. It is refused whole, before anything is written:
    // its disks, VMs and quarantine would undo newer facts (a quarantined disk it does not
    // show would be given up).
    let stamp = (req.space_stamp.node_start, req.space_stamp.seq);
    if stamp.0 < latest_start || stamp <= last_heartbeat {
        drop(hb_tx);
        st.refused_contacts.record(node_id, "stale_heartbeat");
        warn!(node_id = %node_id, ?stamp, latest_start, ?last_heartbeat, "refused a heartbeat older than what is on record");
        return Err(api_err(
            StatusCode::CONFLICT,
            format!(
                "stale_heartbeat: node '{node_id}' sent a report of start {} measurement {}; start {latest_start} and heartbeat {last_heartbeat:?} are on record",
                stamp.0, stamp.1
            ),
        ));
    }

    let needs_cert = trusted && match (&req.ssh_host_pubkey, &existing) {
        (Some(pk), Some((old_pk, Some(signed_at), _))) => {
            old_pk.as_deref() != Some(pk.as_str())
                || Utc::now().signed_duration_since(*signed_at) >= chrono::Duration::hours(12)
        }
        (Some(_), _) => true,
        (None, _) => false,
    };

    // The certificate names the host of the address the node enrolled with, which is the
    // `ssh_host` users are told to dial.
    let principal = existing.as_ref().and_then(|(_, _, ssh_addr)| ssh_principal(ssh_addr));
    let signed_host_cert = if needs_cert {
        if let (Some(pub_s), Some(principal)) = (&req.ssh_host_pubkey, principal) {
            let pk = PublicKey::from_openssh(pub_s)
                .map_err(|e| api_err(StatusCode::BAD_REQUEST, format!("bad ssh_host_pubkey: {e}")))?;
            let cert = sign_host_cert(
                &st.host_ca_key,
                &pk,
                node_id,
                &[principal],
                Duration::from_secs(24 * 3600),
            )
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
            Some(cert.to_openssh().map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?)
        } else {
            None
        }
    } else {
        None
    };

    // When a restore barrier is active (or this node has not yet cleared `cluster_epoch > 1`), the
    // node MUST observe `(cluster_epoch, barrier_token)`, stop ALL running VMs, move all local
    // sandbox disks into durable quarantine, and send a fresh heartbeat with 0 running VMs!
    let token_acked = req.observed_barrier_token == Some(barrier_token);
    let needs_restore_ack = (restore_barrier_active || prev_cleared_epoch < cluster_epoch)
        && cluster_epoch > 1
        && (req.observed_cluster_epoch < cluster_epoch || !token_acked || !req.activations.is_empty());
    // A node on its way back after a fence or a revocation clears the barrier only with a report
    // read in full, after the one that ends its wait: that one records nothing else, and the
    // disks it quarantined are listed before the barrier lifts.
    let new_cleared_epoch = if needs_restore_ack || rejoin_quarantine_pending {
        prev_cleared_epoch
    } else {
        cluster_epoch
    };

    // Only an enrolled row is updated; its addresses and key were set at enrollment.
    let node_status: String = sqlx::query_scalar(
        "UPDATE nodes SET
            ssh_host_pubkey = COALESCE($2, ssh_host_pubkey),
            cert_signed_at = CASE WHEN $9 AND ssh_addr = $13 THEN now() ELSE cert_signed_at END,
            total_vcpus = $3,
            vm_slots = $21,
            total_ram_mib = $4,
            free_ram_mib = $6,
            quarantined_disk_mib = $11,
            -- The group and its disks as measured, unless an eviction answer of the same node
            -- start, measured later, is recorded already (a heartbeat of an earlier start was
            -- refused above).
            total_disk_mib = CASE WHEN space_node_start = $16 AND space_seq > $17 THEN total_disk_mib ELSE $5 END,
            free_disk_mib = CASE WHEN space_node_start = $16 AND space_seq > $17 THEN free_disk_mib ELSE $7 END,
            lane_mib = CASE WHEN space_node_start = $16 AND space_seq > $17 THEN lane_mib ELSE $12 END,
            wipe_debt_mib = CASE WHEN space_node_start = $16 AND space_seq > $17 THEN wipe_debt_mib ELSE $22 END,
            cached_sandboxes = CASE WHEN space_node_start = $16 AND space_seq > $17 THEN cached_sandboxes ELSE $8 END,
            space_seq = CASE WHEN space_node_start = $16 THEN GREATEST(space_seq, $17) ELSE $17 END,
            space_node_start = $16,
            heartbeat_node_start = $16,
            heartbeat_seq = $17,
            -- An eviction answer tells of none of these: the newest heartbeat is the newest word.
            foreign_disk_mib = $23,
            storage_fault = $24,
            lab_group = $25,
            save_figures = $26,
            bases = $27,
            wipe_eta_secs = $28,
            wipe_fault = $29,
            status = CASE
                WHEN $14 THEN status
                WHEN status = 'fenced' AND NOT rejoin_quarantine_pending THEN 'fenced'
                ELSE 'online' END,
            rejoin_quarantine_pending = $14,
            network_fault = $15,
            barrier_cleared_epoch = GREATEST(barrier_cleared_epoch, $10),
            last_heartbeat_at = now(),
            version = $18,
            protocol = $19,
            tls_cert_expires_at = $20
         WHERE id = $1
         RETURNING status",
    )
    .bind(node_id)
    .bind(&req.ssh_host_pubkey)
    .bind(req.total_vcpus)
    .bind(req.total_ram_mib)
    .bind(req.total_disk_mib)
    .bind(req.free_ram_mib)
    .bind(req.free_disk_mib)
    .bind(cached_json)
    .bind(signed_host_cert.is_some())
    .bind(new_cleared_epoch)
    .bind(reported_quar_mib)
    .bind(sqlx::types::Json(&req.lane_mib))
    // The address the certificate above was signed for. If the node enrolled at another one
    // since it was read, the certificate does not count as signed and the next heartbeat
    // signs one for the new address.
    .bind(existing.as_ref().map(|(_, _, ssh_addr)| ssh_addr.as_str()))
    .bind(needs_rejoin_quarantine)
    .bind(&req.network_fault)
    .bind(req.space_stamp.node_start)
    .bind(req.space_stamp.seq)
    .bind(&node.version)
    .bind(node.protocol as i32)
    .bind(DateTime::from_timestamp(node.certificate_not_after(), 0))
    .bind(req.vm_slots)
    .bind(req.wipe_debt_mib)
    .bind(req.foreign_disk_mib)
    .bind(&req.storage_fault)
    .bind(req.lab_group)
    .bind(sqlx::types::Json(&req.saves))
    .bind(sqlx::types::Json(&req.bases))
    .bind(req.wipe_eta_secs)
    .bind(&req.wipe_fault)
    .fetch_one(&mut *hb_tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let node_certificate_pem = if trusted {
        node.renew_if_due(&mut hb_tx, &st.ca, st.node_cert_lifetime)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")))?
    } else {
        None
    };

    // Track whether we should recompute `nodes.reserved_disk_mib` at end of activation reconciliation.
    let mut recompute_reserved_disk = false;

    if rejoin_quarantine_done {
        release_node_sandboxes_tx(&mut hb_tx, node_id)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        forget_local_copies_tx(&mut hb_tx, node_id)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    } else if node_status == "fenced" && !needs_rejoin_quarantine {
        // A fenced node never brings an activation back. What it still holds may be newer than
        // any copy elsewhere (its Sandboxes rolled back to their restore points), so nothing
        // is deleted: it stops the VMs it reports and moves the disks it reports into
        // quarantine, the same as it would after enrolling again. `(i64::MAX, i64::MAX)` so a
        // higher journal generation never wedges this.
        let reported = req.activations.iter().map(|a| a.sandbox_id);
        for sandbox_id in reported.chain(req.cached_sandboxes.iter().map(|c| c.sandbox_id)) {
            delete_cmds.insert(sandbox_id, SandboxDeleteCmd::quarantine(sandbox_id, i64::MAX, i64::MAX));
        }
    } else if needs_restore_ack || needs_rejoin_quarantine {
        // Hold the restore barrier until the node observes `(cluster_epoch, barrier_token)`, stops
        // all VMs, moves local disks into durable quarantine, and reports 0 running VMs! A node
        // that enrolled again after a fence or a revocation is held the same way.
        for a in &req.activations {
            delete_cmds.insert(
                a.sandbox_id,
                SandboxDeleteCmd {
                    sandbox_id: a.sandbox_id,
                    max_epoch: a.cluster_epoch.max(1),
                    max_generation: a.generation,
                    stop_vm_only: true,
                    purge_dirty: false,
                    quarantine: false,
                    saved_as: None,
                },
            );
        }
        info!(
            node_id = %node_id,
            observed = req.observed_cluster_epoch,
            cluster_epoch,
            running_vms = req.activations.len(),
            local_disks = req.cached_sandboxes.len(),
            after_rejoin = needs_rejoin_quarantine,
            "holding the node out of service until it stops all VMs, quarantines its disks, and reports that"
        );
    } else {
        // Collect ALL sandbox IDs we might inspect or update, then lock them in ONE ascending pass (Tier 3)!
        let db_live_act_sids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT sandbox_id FROM activations WHERE node_id = $1 AND ended_at IS NULL",
        )
        .bind(node_id)
        .fetch_all(&mut *hb_tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

        let mut all_lock_ids: BTreeSet<Uuid> = BTreeSet::new();
        all_lock_ids.extend(reported_ids.iter().copied());
        all_lock_ids.extend(cached_map.keys().copied());
        all_lock_ids.extend(db_live_act_sids.iter().copied());
        for q in &req.quarantined_disks {
            if !q.sandbox_id.is_nil() {
                all_lock_ids.insert(q.sandbox_id);
            }
        }

        let mut sandbox_states: BTreeMap<Uuid, String> = BTreeMap::new();
        let lock_vec: Vec<Uuid> = all_lock_ids.into_iter().collect();
        if !lock_vec.is_empty() {
            let locked_rows: Vec<(Uuid, String)> = sqlx::query_as(
                "SELECT id, state FROM sandboxes WHERE id = ANY($1) ORDER BY id ASC FOR UPDATE",
            )
            .bind(&lock_vec)
            .fetch_all(&mut *hb_tx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
            for (sid, s) in locked_rows {
                sandbox_states.insert(sid, s);
            }
        }

        // Tier 5: Reconcile `quarantined_disks` reported by this node in deterministic `id ASC` order!
        let mut sorted_quars = req.quarantined_disks.clone();
        sorted_quars.sort_by_key(|q| q.quarantine_id);
        let reported_quar_ids: BTreeSet<Uuid> =
            sorted_quars.iter().map(|q| q.quarantine_id).collect();

        // Lock existing rows for this node in ascending `id` order first.
        let existing_quars: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT id, status FROM quarantined_disks WHERE node_id = $1 ORDER BY id ASC FOR UPDATE",
        )
        .bind(node_id)
        .fetch_all(&mut *hb_tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        let mut existing_quar_map: BTreeMap<Uuid, String> = existing_quars.into_iter().collect();

        for q in &sorted_quars {
            let sbx_deleted = sandbox_states
                .get(&q.sandbox_id)
                .map(|s| s == "Deleted")
                .unwrap_or(false);
            if !existing_quar_map.contains_key(&q.quarantine_id) {
                let init_status = if sbx_deleted {
                    "discarding"
                } else {
                    "quarantined"
                };
                let ins_res = sqlx::query(
                    "INSERT INTO quarantined_disks(
                         id, sandbox_id, node_id, lv_name, size_bytes, restore_epoch,
                         source_epoch, source_generation, restore_point_id, base_version, status
                     )
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                     ON CONFLICT (id) DO NOTHING",
                )
                .bind(q.quarantine_id)
                .bind(q.sandbox_id)
                .bind(node_id)
                .bind(&q.lv_name)
                .bind(i64::try_from(q.size_bytes).unwrap_or(i64::MAX))
                .bind(q.restore_epoch)
                .bind(q.source_epoch)
                .bind(q.source_generation)
                .bind(q.restore_point_id)
                .bind(&q.base_version)
                .bind(init_status)
                .execute(&mut *hb_tx)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                // R13 Blind P2-4: If `rows_affected() == 0`, another node already owns this
                // `quarantine_id` — ignore it so one node can NEVER touch or Tier-5 lock a
                // different node's `quarantined_disks` row!
                if ins_res.rows_affected() == 0 {
                    warn!(
                        node_id = %node_id,
                        quarantine_id = %q.quarantine_id,
                        "ignoring heartbeat quarantined_disk whose id already belongs to another node"
                    );
                    continue;
                }
                existing_quar_map.insert(q.quarantine_id, init_status.to_owned());
            }
            let cur_status = existing_quar_map
                .get(&q.quarantine_id)
                .map(|s| s.as_str())
                .unwrap_or("quarantined");
            if sbx_deleted && cur_status != "discarded" {
                if cur_status != "discarding" {
                    sqlx::query(
                        "UPDATE quarantined_disks SET status = 'discarding', updated_at = now()
                         WHERE id = $1 AND node_id = $2",
                    )
                    .bind(q.quarantine_id)
                    .bind(node_id)
                    .execute(&mut *hb_tx)
                    .await
                    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                }
                discard_quarantine_ids.insert(q.quarantine_id);
            } else if cur_status == "discarding" || cur_status == "discarded" {
                discard_quarantine_ids.insert(q.quarantine_id);
            }
        }

        // R13 Blind P2-3: Reconcile any non-`'promoting'` row for THIS node absent from its
        // authoritative `list_quarantined_disks_strict()` report to `'discarded'` (covers both
        // completed `'discarding'` purges and any phantom rows from an older DB backup).
        for (qid, st_str) in &existing_quar_map {
            if st_str != "promoting" && st_str != "discarded" && !reported_quar_ids.contains(qid) {
                sqlx::query(
                    "UPDATE quarantined_disks SET status = 'discarded', updated_at = now()
                     WHERE id = $1 AND node_id = $2",
                )
                .bind(qid)
                .bind(node_id)
                .execute(&mut *hb_tx)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
            }
        }

        // A Sandbox whose newest data was on this server's disk, which the server now reports in
        // quarantine and no longer as its local disk (its record was lost, ADR 0025 point 3): it
        // is never silently older. A `Stopped` one ahead of storage, or a `Lost` one that counts
        // on its disk, becomes `Lost` with its restore point as what is left; the quarantined
        // copy stays for the operator to promote. Only a copy at least as new as the disk
        // Control counts on, or one of unknown source, is that disk: an older one is from
        // before the Sandbox ran again.
        let only_in_quarantine: Vec<&ortam_proto::QuarantinedDiskReport> = sorted_quars
            .iter()
            .filter(|q| !q.sandbox_id.is_nil() && !cached_map.contains_key(&q.sandbox_id) && !reported_ids.contains(&q.sandbox_id))
            .collect();
        if !only_in_quarantine.is_empty() {
            sqlx::query(
                "UPDATE sandboxes s
                 SET state = 'Lost', recovery_state = 'rollback_to_restore_point',
                     local_ahead_of_s3 = false, local_ahead_generation = NULL, updated_at = now()
                 FROM unnest($1::uuid[], $3::bigint[], $4::bigint[]) AS q(sandbox_id, source_epoch, source_generation)
                 WHERE s.id = q.sandbox_id AND s.node_id = $2
                   AND ((s.state = 'Stopped' AND s.local_ahead_of_s3)
                        OR (s.state = 'Lost' AND s.recovery_state = 'local_disk_intact'))
                   -- A copy whose source the node no longer knows (record and journal lost)
                   -- may be the newest there is.
                   AND ((q.source_epoch, q.source_generation) = (0, 0)
                        OR (s.authoritative_epoch, COALESCE(s.local_ahead_generation, s.authoritative_generation))
                           <= (q.source_epoch, q.source_generation))
                   AND NOT EXISTS (SELECT 1 FROM activations a WHERE a.sandbox_id = s.id AND a.ended_at IS NULL)",
            )
            .bind(only_in_quarantine.iter().map(|q| q.sandbox_id).collect::<Vec<_>>())
            .bind(node_id)
            .bind(only_in_quarantine.iter().map(|q| q.source_epoch).collect::<Vec<_>>())
            .bind(only_in_quarantine.iter().map(|q| q.source_generation).collect::<Vec<_>>())
            .execute(&mut *hb_tx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        }

        // Tier 6: 1. Positive reconciliation for every activation reported by the node!
        for (&(sid, act_epoch, act_gen), rep) in &reported_map {
            let sbx: Option<(String, Option<String>, i64, i64)> = sqlx::query_as(
                "SELECT state, node_id, authoritative_epoch, authoritative_generation
                 FROM sandboxes WHERE id = $1",
            )
            .bind(sid)
            .fetch_optional(&mut *hb_tx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            let Some((sbx_state, owner, auth_epoch, auth_gen)) = sbx else {
                // A VM of a Sandbox this database does not know. Control cannot tell what its
                // disk is worth, so the VM is stopped and the disk quarantined, not deleted.
                delete_cmds.insert(sid, SandboxDeleteCmd::quarantine(sid, act_epoch, act_gen));
                continue;
            };

            if sbx_state == "Deleted" {
                delete_cmds.insert(
                    sid,
                    SandboxDeleteCmd {
                        sandbox_id: sid,
                        max_epoch: i64::MAX,
                        max_generation: i64::MAX,
                        stop_vm_only: false,
                        purge_dirty: true,
                        quarantine: false,
                        saved_as: None,
                    },
                );
                continue;
            }

            if owner.as_deref() != Some(node_id)
                || (act_epoch, act_gen) < (auth_epoch, auth_gen)
            {
                // Stale/superseded VM on active sandbox -> stop VM ONLY (never delete dirty LV).
                delete_cmds.insert(
                    sid,
                    SandboxDeleteCmd {
                        sandbox_id: sid,
                        max_epoch: act_epoch,
                        max_generation: act_gen,
                        stop_vm_only: true,
                        purge_dirty: false,
                        quarantine: false,
                        saved_as: None,
                    },
                );
                continue;
            }

            let act: Option<(String, bool, i64)> = sqlx::query_as(
                "SELECT phase, is_cold_recovery, reserved_disk_mib FROM activations
                 WHERE sandbox_id = $1 AND cluster_epoch = $2 AND generation = $3
                   AND node_id = $4 AND ended_at IS NULL
                 FOR UPDATE",
            )
            .bind(sid)
            .bind(act_epoch)
            .bind(act_gen)
            .bind(node_id)
            .fetch_optional(&mut *hb_tx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            let Some((db_phase, is_cold_recovery, act_reserved)) = act else {
                // Node is running a VM whose activation is already closed in Control -> stop VM only!
                delete_cmds.insert(
                    sid,
                    SandboxDeleteCmd {
                        sandbox_id: sid,
                        max_epoch: act_epoch,
                        max_generation: act_gen,
                        stop_vm_only: true,
                        purge_dirty: false,
                        quarantine: false,
                        saved_as: None,
                    },
                );
                continue;
            };

            if let Some(idle_ms) = rep.start_idle_ms.filter(|_| rep.phase == "Starting" && db_phase == "Starting") {
                starts_heard.push(((sid, act_epoch, act_gen), idle_ms));
            }
            match rep.phase.as_str() {
                "Running" => {
                    if db_phase == "Starting" || db_phase == "Running" {
                        let _ = act_reserved;
                        // Keep `activations.reserved_disk_mib` reserved across the entire live VM
                        // lifetime (`Starting`/`Running`/`Stopping`) for strict 1.0x virtual capacity
                        // accounting (R10 P1-4 / P2-1); cleared only when the activation ends!
                        sqlx::query(
                            "UPDATE activations
                             SET phase = 'Running',
                                 vsock_socket = COALESCE($5, vsock_socket),
                                 -- A session may be open, as far as Control knows: the report
                                 -- shows one, or could not tell, or has no Control time, or the node
                                 -- put it together less than 15 s after a login (its Control time,
                                 -- $8): the login's answer and the guest may not have reached the
                                 -- node yet. The next report says whether it ended; idle auto-stop
                                 -- keeps the Sandbox meanwhile.
                                 ssh_connected = $6 OR $10 OR $8::timestamptz IS NULL
                                                 OR COALESCE(last_login_at > LEAST(now(), $8::timestamptz) - interval '15 seconds', false),
                                 unwritten_since = $7,
                                 -- A time Control itself issued before the node put the
                                 -- report together (and looked at the counters); without one
                                 -- the report proves nothing.
                                 unwritten_at = CASE WHEN $8::timestamptz IS NULL THEN NULL
                                                     ELSE LEAST(now(), $8::timestamptz) END,
                                 -- A session that may have been open and that this report does
                                 -- not show ended since the report before: it counts until this one.
                                 -- Never earlier than a login that came while this waited.
                                 last_active_at = CASE WHEN $9 OR phase = 'Starting' OR (ssh_connected AND NOT $6)
                                                       THEN GREATEST(now(), last_active_at) ELSE last_active_at END,
                                 missed_heartbeats = 0,
                                 phase_updated_at = now()
                             WHERE sandbox_id = $1 AND cluster_epoch = $2 AND generation = $3
                               AND node_id = $4 AND ended_at IS NULL",
                        )
                        .bind(sid)
                        .bind(act_epoch)
                        .bind(act_gen)
                        .bind(node_id)
                        .bind(&rep.vsock_socket)
                        .bind(rep.ssh_connected)
                        .bind(rep.unwritten_since)
                        .bind(rep.unwritten_at)
                        // In use, for idle auto-stop. A node that could not ask its `ortam-ssh`
                        // knows nothing about sessions, which counts as in use.
                        .bind(crate::idle::report_shows_use(rep, req.ssh_sessions_unknown, st.idle_busy_above))
                        .bind(req.ssh_sessions_unknown)
                        .execute(&mut *hb_tx)
                        .await
                        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

                        if is_cold_recovery && db_phase == "Starting" {
                            sqlx::query(
                                "UPDATE sandboxes s
                                 SET state = 'Running',
                                     -- A new run: no Stop has ended it yet.
                                     stop_reason = NULL,
                                     recovery_state = NULL,
                                     vsock_socket = COALESCE($2, s.vsock_socket),
                                     ssh_connected = $3,
                                     local_ahead_of_s3 = false,
                                     local_ahead_generation = NULL,
                                     restored_from_backup_at = COALESCE(
                                         (SELECT rp.captured_at FROM restore_points rp WHERE rp.id = s.restore_point_id),
                                         s.restored_from_backup_at
                                     ),
                                     updated_at = now()
                                 WHERE s.id = $1 AND s.node_id = $6
                                   AND s.authoritative_epoch = $4 AND s.authoritative_generation = $5",
                            )
                            .bind(sid)
                            .bind(&rep.vsock_socket)
                            .bind(rep.ssh_connected)
                            .bind(act_epoch)
                            .bind(act_gen)
                            .bind(node_id)
                            .execute(&mut *hb_tx)
                            .await
                            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                        } else {
                            sqlx::query(
                                "UPDATE sandboxes
                                 SET state = 'Running',
                                     recovery_state = NULL,
                                     vsock_socket = COALESCE($2, vsock_socket),
                                     ssh_connected = $3,
                                     local_ahead_generation = CASE WHEN local_ahead_of_s3 THEN $5 ELSE NULL END,
                                     restored_from_backup_at = CASE WHEN $7 = 'Starting' THEN NULL ELSE restored_from_backup_at END,
                                     stop_reason = CASE WHEN $7 = 'Starting' THEN NULL ELSE stop_reason END,
                                     updated_at = now()
                                 WHERE id = $1 AND node_id = $6
                                   AND authoritative_epoch = $4 AND authoritative_generation = $5",
                            )
                            .bind(sid)
                            .bind(&rep.vsock_socket)
                            .bind(rep.ssh_connected)
                            .bind(act_epoch)
                            .bind(act_gen)
                            .bind(node_id)
                            .bind(&db_phase)
                            .execute(&mut *hb_tx)
                            .await
                            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                        }
                    } else if db_phase == "Stopping" {
                        // Only a report the node put together after the Stop began says the VM
                        // still runs: one with a Control time (`unwritten_at`, the newest the
                        // node had when it looked) later than that. An older one, delayed on
                        // its way, may predate the Stop's journal on the node.
                        let revert: Option<(i32, bool)> = sqlx::query_as(
                            "UPDATE activations
                             SET missed_heartbeats = missed_heartbeats + 1
                             WHERE sandbox_id = $1 AND cluster_epoch = $2 AND generation = $3
                               AND node_id = $4 AND phase = 'Stopping' AND ended_at IS NULL
                               AND $5::timestamptz > phase_updated_at
                             RETURNING missed_heartbeats,
                                       -- The grace counts to when the node put the report
                                       -- together, not to when it arrived.
                                       (phase_updated_at < LEAST(now(), $5::timestamptz) - interval '15 seconds')",
                        )
                        .bind(sid)
                        .bind(act_epoch)
                        .bind(act_gen)
                        .bind(node_id)
                        .bind(rep.unwritten_at)
                        .fetch_optional(&mut *hb_tx)
                        .await
                        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

                        if let Some((misses, past_grace)) = revert {
                            if misses >= 2 && past_grace {
                                sqlx::query(
                                    "UPDATE activations
                                     SET phase = 'Running',
                                         missed_heartbeats = 0,
                                         -- Not watched while Stopping: counts as used now. What this
                                         -- report says of sessions holds from now.
                                         last_active_at = GREATEST(now(), last_active_at),
                                         ssh_connected = $5,
                                         phase_updated_at = now()
                                     WHERE sandbox_id = $1 AND cluster_epoch = $2 AND generation = $3
                                       AND node_id = $4 AND phase = 'Stopping' AND ended_at IS NULL",
                                )
                                .bind(sid)
                                .bind(act_epoch)
                                .bind(act_gen)
                                .bind(node_id)
                                .bind(rep.ssh_connected || req.ssh_sessions_unknown)
                                .execute(&mut *hb_tx)
                                .await
                                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

                                sqlx::query(
                                    "UPDATE sandboxes
                                     SET state = 'Running',
                                         -- The Stop did not happen; a later one says why.
                                         stop_reason = NULL,
                                         recovery_state = NULL,
                                         updated_at = now()
                                     WHERE id = $1 AND node_id = $2
                                       AND authoritative_epoch = $3 AND authoritative_generation = $4
                                       AND state IN ('Stopping', 'Lost')",
                                )
                                .bind(sid)
                                .bind(node_id)
                                .bind(act_epoch)
                                .bind(act_gen)
                                .execute(&mut *hb_tx)
                                .await
                                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                            }
                        }
                    }
                }
                "Starting" | "Stopping" => {
                    let node_forcing_stop = rep.phase == "Stopping" && db_phase == "Running";
                    if node_forcing_stop {
                        sqlx::query(
                            "UPDATE activations
                             SET phase = 'Stopping',
                                 unwritten_since = NULL,
                                 missed_heartbeats = LEAST(missed_heartbeats, 0),
                                 phase_updated_at = now()
                             WHERE sandbox_id = $1 AND cluster_epoch = $2 AND generation = $3
                               AND node_id = $4 AND ended_at IS NULL",
                        )
                        .bind(sid)
                        .bind(act_epoch)
                        .bind(act_gen)
                        .bind(node_id)
                        .execute(&mut *hb_tx)
                        .await
                        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

                        sqlx::query(
                            "UPDATE sandboxes
                             SET state = 'Stopping',
                                 recovery_state = NULL,
                                 updated_at = now()
                             WHERE id = $1 AND node_id = $2
                               AND authoritative_epoch = $3 AND authoritative_generation = $4
                               AND state IN ('Running', 'Lost')",
                        )
                        .bind(sid)
                        .bind(node_id)
                        .bind(act_epoch)
                        .bind(act_gen)
                        .execute(&mut *hb_tx)
                        .await
                        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                    } else {
                        sqlx::query(
                            "UPDATE activations
                             SET missed_heartbeats = LEAST(missed_heartbeats, 0), phase_updated_at = now()
                             WHERE sandbox_id = $1 AND cluster_epoch = $2 AND generation = $3
                               AND node_id = $4 AND ended_at IS NULL",
                        )
                        .bind(sid)
                        .bind(act_epoch)
                        .bind(act_gen)
                        .bind(node_id)
                        .execute(&mut *hb_tx)
                        .await
                        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

                        if sbx_state == "Lost" {
                            sqlx::query(
                                "UPDATE sandboxes
                                 SET state = $2,
                                     recovery_state = NULL,
                                     updated_at = now()
                                 WHERE id = $1 AND node_id = $3
                                   AND authoritative_epoch = $4 AND authoritative_generation = $5
                                   AND state = 'Lost'",
                            )
                            .bind(sid)
                            .bind(&db_phase)
                            .bind(node_id)
                            .bind(act_epoch)
                            .bind(act_gen)
                            .execute(&mut *hb_tx)
                            .await
                            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                        }
                    }
                }
                _ => {}
            }
        }

        // 2. Negative reconciliation for open `activations` on `node_id` NOT reported by the node:
        let open_acts: Vec<(Uuid, i64, i64, String, i32, i64, bool, bool)> = sqlx::query_as(
            "SELECT sandbox_id, cluster_epoch, generation, phase, missed_heartbeats, reserved_disk_mib,
                    (phase_updated_at < now() - ($2::bigint * interval '1 second')),
                    (phase_updated_at < now() - ($3::bigint * interval '1 second'))
             FROM activations
             WHERE node_id = $1 AND ended_at IS NULL
             ORDER BY sandbox_id ASC
             FOR UPDATE",
        )
        .bind(node_id)
        .bind(STALE_STARTING_SECS)
        .bind(STALE_PROMOTING_SECS)
        .fetch_all(&mut *hb_tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

        for (sid, act_epoch, act_gen, phase, missed, act_reserved, start_stale, promote_stale) in
            open_acts
        {
            if reported_map.contains_key(&(sid, act_epoch, act_gen)) {
                continue;
            }
            if phase == "Starting" && !start_stale {
                continue;
            }
            if phase == "Promoting" && !promote_stale {
                continue;
            }
            if missed < 1 {
                sqlx::query(
                    "UPDATE activations
                     SET missed_heartbeats = missed_heartbeats + 1
                     WHERE sandbox_id = $1 AND cluster_epoch = $2 AND generation = $3 AND ended_at IS NULL",
                )
                .bind(sid)
                .bind(act_epoch)
                .bind(act_gen)
                .execute(&mut *hb_tx)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                continue;
            }

            if phase == "Starting" {
                let ended_pair = req
                    .journal_ended_pairs
                    .get(&sid)
                    .copied()
                    .unwrap_or((0, 0));
                if ended_pair < (act_epoch, act_gen) {
                    delete_cmds.entry(sid).or_insert(SandboxDeleteCmd {
                        sandbox_id: sid,
                        max_epoch: act_epoch,
                        max_generation: act_gen,
                        stop_vm_only: true,
                        purge_dirty: false,
                        quarantine: false,
                        saved_as: None,
                    });
                    continue;
                }
            }

            let (end_reason, exec_outcome, mark_local_ahead) = match phase.as_str() {
                "Running" => ("vm_exited", Some("machine_lost"), true),
                "Stopping" => ("stop_unconfirmed", Some("interrupted"), true),
                "Starting" => ("start_timeout", None, false),
                "Promoting" => ("promote_timeout", None, false),
                _ => ("closed", None, false),
            };

            let closed = sqlx::query(
                "UPDATE activations
                 SET ended_at = now(), end_reason = $4, reserved_disk_mib = 0
                 WHERE sandbox_id = $1 AND cluster_epoch = $2 AND generation = $3 AND ended_at IS NULL
                   AND (phase <> 'Starting' OR phase_updated_at < now() - ($5::bigint * interval '1 second'))
                   AND (phase <> 'Promoting' OR phase_updated_at < now() - ($6::bigint * interval '1 second'))",
            )
            .bind(sid)
            .bind(act_epoch)
            .bind(act_gen)
            .bind(end_reason)
            .bind(STALE_STARTING_SECS)
            .bind(STALE_PROMOTING_SECS)
            .execute(&mut *hb_tx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            if closed.rows_affected() > 0 {
                if act_reserved > 0 {
                    recompute_reserved_disk = true;
                }
                if phase == "Promoting" {
                    // Revert stuck `'promoting'` disk back to `'quarantined'` (rows already locked in Tier 5).
                    sqlx::query(
                        "UPDATE quarantined_disks
                         SET status = 'quarantined', updated_at = now()
                         WHERE node_id = $1 AND sandbox_id = $2 AND status = 'promoting'",
                    )
                    .bind(node_id)
                    .bind(sid)
                    .execute(&mut *hb_tx)
                    .await
                    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                } else if mark_local_ahead {
                    sqlx::query(
                        "UPDATE sandboxes
                         SET state = 'Lost',
                             recovery_state = 'local_disk_intact',
                             local_ahead_of_s3 = true,
                             local_ahead_generation = GREATEST(COALESCE(local_ahead_generation, 0), $4),
                             save_status = CASE WHEN $5 = 'stop_unconfirmed' THEN 'failed' ELSE save_status END,
                             -- A new disk to save in the background (`save_retry`), at once.
                             save_retry_attempts = 0,
                             save_retry_next_at = NULL,
                             save_retry_error = NULL,
                             vsock_socket = NULL,
                             ssh_connected = false,
                             updated_at = now()
                         WHERE id = $1 AND node_id = $2
                           AND (authoritative_epoch > $3 OR (authoritative_epoch = $3 AND authoritative_generation >= $4))
                           AND state <> 'Deleted'
                           AND NOT EXISTS (SELECT 1 FROM activations a WHERE a.sandbox_id = $1 AND a.ended_at IS NULL)",
                    )
                    .bind(sid)
                    .bind(node_id)
                    .bind(act_epoch)
                    .bind(act_gen)
                    .bind(end_reason)
                    .execute(&mut *hb_tx)
                    .await
                    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                } else {
                    sqlx::query(
                        "UPDATE sandboxes
                         SET state = 'Lost',
                             recovery_state = CASE WHEN local_ahead_of_s3 THEN 'local_disk_intact' ELSE 'rollback_to_restore_point' END,
                             vsock_socket = NULL,
                             ssh_connected = false,
                             updated_at = now()
                         WHERE id = $1 AND node_id = $2
                           AND (authoritative_epoch > $3 OR (authoritative_epoch = $3 AND authoritative_generation >= $4))
                           AND state <> 'Deleted'
                           AND NOT EXISTS (SELECT 1 FROM activations a WHERE a.sandbox_id = $1 AND a.ended_at IS NULL)",
                    )
                    .bind(sid)
                    .bind(node_id)
                    .bind(act_epoch)
                    .bind(act_gen)
                    .execute(&mut *hb_tx)
                    .await
                    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                }

                if let Some(outcome) = exec_outcome {
                    sqlx::query(
                        "UPDATE executions
                         SET outcome = COALESCE(outcome, $3),
                             is_live = false,
                             finished_at = COALESCE(finished_at, now())
                         WHERE sandbox_id = $1 AND generation = $2 AND is_live = true",
                    )
                    .bind(sid)
                    .bind(act_gen)
                    .bind(outcome)
                    .execute(&mut *hb_tx)
                    .await
                    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                }
            }
        }

        let _ = recompute_reserved_disk;
        // Always refresh `nodes.reserved_disk_mib` from open live activations (Tier 2 `nodes` is
        // already locked) so capacity accounting self-heals and can never drift or leak!
        sqlx::query(
            "UPDATE nodes
             SET reserved_disk_mib = COALESCE(
                 (SELECT SUM(reserved_disk_mib) FROM activations
                  WHERE node_id = $1 AND phase IN ('Starting', 'Running', 'Stopping') AND ended_at IS NULL),
                 0
             )
             WHERE id = $1",
        )
        .bind(node_id)
        .execute(&mut *hb_tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

        // 3. Steady-state cached-LV reconciliation (ZERO post-restore auto-adoption — all
        //    pre-restore disks were moved into `quarantined_disks` by the node on restore fence!):
        for (&sid, &(cached_epoch, cached_gen, cached_dirty, cached_saved_as)) in &cached_map {
            let sbx: Option<(
                String,
                Option<String>,
                Option<String>,
                i64,
                bool,
                Option<i64>,
                bool,
                Option<Uuid>,
                bool,
            )> = sqlx::query_as(
                "SELECT s.state, s.recovery_state, s.node_id, s.authoritative_epoch,
                        s.local_ahead_of_s3, s.local_ahead_generation,
                        EXISTS(SELECT 1 FROM activations a WHERE a.sandbox_id = s.id AND a.ended_at IS NULL),
                        s.restore_point_id,
                        EXISTS(SELECT 1 FROM activations a WHERE a.sandbox_id = s.id AND a.ended_at IS NULL AND a.phase IN ('Starting', 'Promoting'))
                 FROM sandboxes s WHERE s.id = $1",
            )
            .bind(sid)
            .fetch_optional(&mut *hb_tx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            match sbx {
                None => {
                    // A disk of a Sandbox this database does not know: quarantined, not deleted.
                    delete_cmds.insert(sid, SandboxDeleteCmd::quarantine(sid, i64::MAX, i64::MAX));
                }
                Some((
                    state,
                    rec_state,
                    owner,
                    auth_epoch,
                    local_ahead,
                    local_ahead_gen,
                    has_open_act,
                    committed,
                    changing,
                )) => {
                    // What Control does about the disk: one decision (`local_disk::decide`, its
                    // table there and in ADR 0025).
                    let (came_up_after, saved_as_committed): (bool, bool) = sqlx::query_as(
                        "SELECT EXISTS (SELECT 1 FROM activations
                                        WHERE sandbox_id = $1 AND (cluster_epoch, generation) > ($2, $3)
                                          AND (phase IN ('Running', 'Stopping')
                                               OR end_reason IN ('promoted', 'start_timeout', 'promote_timeout', 'node_fenced'))),
                                EXISTS (SELECT 1 FROM restore_points WHERE id = $4)
                                OR EXISTS (SELECT 1 FROM allocated_manifests WHERE id = $4 AND committed_at IS NOT NULL)",
                    )
                    .bind(sid)
                    .bind(cached_epoch)
                    .bind(cached_gen)
                    .bind(cached_saved_as)
                    .fetch_one(&mut *hb_tx)
                    .await
                    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                    let reported = local_disk::Reported { epoch: cached_epoch, generation: cached_gen, written: cached_dirty, saved_as: cached_saved_as };
                    let known = local_disk::Known {
                        state: &state,
                        recovery: rec_state.as_deref(),
                        epoch: auth_epoch,
                        owned_here: owner.as_deref() == Some(node_id),
                        local_ahead,
                        local_ahead_generation: local_ahead_gen,
                        committed,
                        saved_as_committed,
                        open_activation: has_open_act,
                        changing,
                        vm_reported: reported_ids.contains(&sid),
                        came_up_after,
                    };
                    // A command already there (the stop of a VM the node reported) stays as it is:
                    // the disk is looked at again on the next report.
                    match local_disk::decide(&reported, &known) {
                        local_disk::Outcome::DeleteAll => {
                            delete_cmds.insert(
                                sid,
                                SandboxDeleteCmd {
                                    sandbox_id: sid,
                                    max_epoch: i64::MAX,
                                    max_generation: i64::MAX,
                                    stop_vm_only: false,
                                    purge_dirty: true,
                                    quarantine: false,
                                    saved_as: None,
                                },
                            );
                        }
                        local_disk::Outcome::Leave | local_disk::Outcome::Use => {}
                        local_disk::Outcome::Adopt => {
                            sqlx::query(
                                "UPDATE sandboxes
                                 SET recovery_state = 'local_disk_intact',
                                     local_ahead_of_s3 = true,
                                     local_ahead_generation = GREATEST(COALESCE(local_ahead_generation, 0), $2),
                                     save_retry_attempts = 0,
                                     save_retry_next_at = NULL,
                                     save_retry_error = NULL,
                                     updated_at = now()
                                 WHERE id = $1 AND state = 'Lost'
                                   AND recovery_state IN ('rollback_to_restore_point', 'local_disk_intact')",
                            )
                            .bind(sid)
                            .bind(cached_gen)
                            .execute(&mut *hb_tx)
                            .await
                            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                        }
                        // At its own generation (any, from before a database restore), and only
                        // while the node finds it saved as the restore point this report named.
                        local_disk::Outcome::Delete => {
                            let older_epoch = cached_epoch < auth_epoch;
                            delete_cmds.entry(sid).or_insert(SandboxDeleteCmd {
                                sandbox_id: sid,
                                max_epoch: cached_epoch,
                                max_generation: if older_epoch { i64::MAX } else { cached_gen },
                                stop_vm_only: false,
                                purge_dirty: false,
                                quarantine: false,
                                saved_as: cached_saved_as,
                            });
                        }
                        local_disk::Outcome::Quarantine => {
                            delete_cmds.entry(sid).or_insert(SandboxDeleteCmd::quarantine(sid, cached_epoch, cached_gen));
                        }
                    }
                }
            }
        }
    }

    // Lift the post-restore barrier ONLY once no node holds it (never clear on timeout!).
    if restore_barrier_active {
        let remaining: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM nodes WHERE {HOLDS_BARRIER}"))
        .bind(cluster_epoch)
        .fetch_one(&mut *hb_tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        if remaining == 0 {
            sqlx::query("UPDATE cluster_state SET restore_barrier_active = false WHERE id = 1")
                .execute(&mut *hb_tx)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
            restore_barrier_active = false;
            info!(cluster_epoch, "all nodes quarantined & reconciled or fence-confirmed; post-restore Start barrier lifted");
        }
    }

    hb_tx
        .commit()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    // Starts the node reports going forward: Control waits for them as long as they do (`starts`).
    for (key, idle_ms) in starts_heard {
        st.starts.heard(node_id, key, received, Duration::from_millis(idle_ms));
    }

    if !req.acked_revocation_ids.is_empty() {
        let _ = sqlx::query(
            "UPDATE ssh_revocations
             SET delivered_at = now()
             WHERE node_id = $1 AND revocation_id = ANY($2) AND delivered_at IS NULL",
        )
        .bind(node_id)
        .bind(&req.acked_revocation_ids)
        .execute(&st.db)
        .await;
    }

    let unconfirmed_deleted: Vec<(Uuid, i64)> = sqlx::query_as(
        "SELECT id, authoritative_generation
         FROM sandboxes
         WHERE node_id = $1 AND state = 'Deleted' AND deleted_confirmed_at IS NULL",
    )
    .bind(node_id)
    .fetch_all(&st.db)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    for (del_id, _del_gen) in unconfirmed_deleted {
        if reported_ids.contains(&del_id) || cached_map.contains_key(&del_id) {
            delete_cmds.entry(del_id).or_insert(SandboxDeleteCmd {
                sandbox_id: del_id,
                max_epoch: i64::MAX,
                max_generation: i64::MAX,
                stop_vm_only: false,
                purge_dirty: true,
                quarantine: false,
                saved_as: None,
            });
        }
        // The node is there: ask it again, one request at a time per Sandbox and at most
        // `CLEANUP_ASKS_AT_ONCE` in all. Only its own answer confirms the cleanup. A report
        // that does not show the Sandbox does not: it may have been put together before the
        // Sandbox last started on the node.
        let mut asked = st.cleanup_asked.lock().unwrap();
        let ask = asked.len() < CLEANUP_ASKS_AT_ONCE && asked.insert(del_id);
        drop(asked);
        if ask {
            let (st, node_id) = (st.clone(), node_id.to_owned());
            tokio::spawn(async move {
                let _ = crate::sandboxes::confirm_node_cleanup(&st, &node_id, del_id).await;
                st.cleanup_asked.lock().unwrap().remove(&del_id);
            });
        }
    }

    let pending_rev: Vec<(Uuid, Uuid, String)> = sqlx::query_as(
        "SELECT revocation_id, sandbox_id, key_fingerprint
         FROM ssh_revocations
         WHERE node_id = $1 AND delivered_at IS NULL
         ORDER BY id ASC",
    )
    .bind(node_id)
    .fetch_all(&st.db)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let revoked_keys = pending_rev
        .into_iter()
        .map(|(revocation_id, sandbox_id, key_fingerprint)| RevokedSshKey {
            revocation_id,
            sandbox_id,
            key_fingerprint,
        })
        .collect();

    // A fenced node, or one on its way back until the report that ends its wait, gets no base
    // image (`require_node`): it is not told to fetch one.
    let (default_base, default_kernel, drop_bases) = if trusted {
        crate::bases::heartbeat(&st.db, &req.bases)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
    } else {
        (None, None, Vec::new())
    };

    // Fenced nodes stay in: Control may still call them. Revoked ones do not: Control never
    // does, and their address may go to another machine. One statement, because a join
    // consumes its token and writes the node row together. "C" orders the same whatever the
    // database's locale.
    let cluster_endpoints: Vec<String> = sqlx::query_scalar(
        "SELECT rpc_addr FROM (
            SELECT rpc_addr FROM nodes WHERE revoked_at IS NULL
            UNION
            SELECT rpc_addr FROM node_join_tokens
            WHERE expires_at > now() AND consumed_key_sha256 IS NULL
         ) AS endpoints
         WHERE rpc_addr <> ''
         ORDER BY rpc_addr COLLATE \"C\"",
    )
    .fetch_all(&st.db)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    Ok(Json(NodeHeartbeatResp {
        ok: true,
        default_base,
        default_kernel,
        drop_bases,
        control_time: Some(control_time),
        cluster_epoch,
        barrier_token: Some(barrier_token),
        restore_barrier_active,
        signed_host_cert,
        node_certificate_pem,
        revoked_keys,
        quarantine_local_disks: needs_rejoin_quarantine,
        delete_sandboxes: delete_cmds.into_values().collect(),
        discard_quarantine_ids: discard_quarantine_ids.into_iter().collect(),
        cluster_endpoints,
    }))
}

#[derive(utoipa::ToSchema)]
pub struct Node {
    pub id: String,
    pub rpc_addr: String,
    pub ssh_addr: String,
    pub status: NodeState,
    pub free_ram_mib: i64,
    pub free_disk_mib: i64,
    /// Room for new Sandboxes, after what running Sandboxes and their save lanes need.
    pub available_disk_mib: i64,
    pub quarantined_disk_mib: i64,
    pub reserved_disk_mib: i64,
    /// What the server is wiping: room to come.
    pub wipe_debt_mib: i64,
    /// How long wiping all of it takes on drives that are not busy otherwise, in seconds.
    pub wipe_eta_secs: i64,
    /// Why the wipe does not go on while there is something to wipe: `failed: ` and why (it is
    /// tried again), or `stalled: ` (it did nothing for two minutes).
    #[schema(required = true)]
    pub wipe_fault: Option<String>,
    /// Why the server's storage is not whole; it gets no Sandbox while this is set.
    #[schema(required = true)]
    pub storage_fault: Option<String>,
    #[schema(required = true)]
    pub enrolled_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub revoked_at: Option<DateTime<Utc>>,
    /// The base images and kernels the server holds.
    pub bases: Vec<HeldBaseImage>,
    /// The server enrolled again after a fence or a revocation and has not yet reported its
    /// local disks quarantined; it gets no Sandbox until then.
    pub rejoin_quarantine_pending: bool,
    /// Set while the server cannot enforce its Sandbox network table: its Sandboxes have no
    /// network and it starts none.
    #[schema(required = true)]
    pub network_fault: Option<String>,
}

/// A base image or kernel a server holds.
#[derive(utoipa::ToSchema)]
pub struct HeldBaseImage {
    pub version: String,
    pub sha256: String,
}

#[derive(utoipa::ToSchema)]
pub struct Nodes {
    pub nodes: Vec<Node>,
}

#[utoipa::path(
    get,
    path = "/v1/nodes",
    operation_id = "list_nodes",
    summary = "Every server.",
    responses((status = 200, description = "Every server, revoked ones included, by id.", body = Nodes)),
)]
pub async fn api_list_nodes(State(st): State<ControlState>) -> Result<Json<serde_json::Value>, ApiErr> {
    #[derive(serde::Deserialize)]
    struct Space {
        wipe_debt_mib: i64,
        wipe_eta_secs: i64,
        wipe_fault: Option<String>,
        storage_fault: Option<String>,
        lane_mib: Vec<i64>,
    }
    type NodeRow = (
        String,
        String,
        String,
        String,
        i64,
        i64,
        i64,
        i64,
        // The rest of the group's figures.
        sqlx::types::Json<Space>,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        serde_json::Value,
        bool,
        Option<String>,
        i64,
    );
    let rows: Vec<NodeRow> = sqlx::query_as(
        "SELECT n.id, n.rpc_addr, n.ssh_addr, n.status, n.free_ram_mib, n.free_disk_mib,
                n.quarantined_disk_mib, n.reserved_disk_mib, jsonb_build_object('wipe_debt_mib', n.wipe_debt_mib, 'wipe_eta_secs', n.wipe_eta_secs, 'wipe_fault', n.wipe_fault, 'storage_fault', n.storage_fault, 'lane_mib', n.lane_mib),
                n.enrolled_at, n.revoked_at, n.bases,
                n.rejoin_quarantine_pending, n.network_fault,
                (SELECT COALESCE(MAX(a.reserved_disk_mib), 0)::bigint FROM activations a
                 WHERE a.node_id = n.id AND a.ended_at IS NULL AND a.phase IN ('Starting', 'Running', 'Stopping'))
         FROM nodes n ORDER BY n.id",
    )
    .fetch_all(&st.db)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let items: Vec<serde_json::Value> = rows
        .into_iter()
        .map(
            |(
                id,
                rpc_addr,
                ssh_addr,
                status,
                free_ram_mib,
                free_disk_mib,
                quarantined_disk_mib,
                reserved_disk_mib,
                sqlx::types::Json(space),
                enrolled_at,
                revoked_at,
                bases,
                rejoin_quarantine_pending,
                network_fault,
                largest_reserved_disk_mib,
            )| {
                serde_json::json!({
                    // Set while the node cannot enforce its Sandbox network table: its
                    // Sandboxes have no network and it starts none.
                    "network_fault": network_fault,
                    "id": id,
                    "rpc_addr": rpc_addr,
                    "ssh_addr": ssh_addr,
                    "status": status,
                    "free_ram_mib": free_ram_mib,
                    "free_disk_mib": free_disk_mib,
                    // What is left of it for further Starts.
                    "available_disk_mib": crate::capacity::room_for_starts_mib(free_disk_mib, reserved_disk_mib, largest_reserved_disk_mib, &space.lane_mib),
                    "quarantined_disk_mib": quarantined_disk_mib,
                    "reserved_disk_mib": reserved_disk_mib,
                    "wipe_debt_mib": space.wipe_debt_mib,
                    "wipe_eta_secs": space.wipe_eta_secs,
                    "wipe_fault": space.wipe_fault,
                    "storage_fault": space.storage_fault,
                    "enrolled_at": enrolled_at,
                    "revoked_at": revoked_at,
                    "bases": bases,
                    // The node enrolled again after a fence or a revocation and has not yet
                    // reported its local disks quarantined; it gets no Sandbox until then.
                    "rejoin_quarantine_pending": rejoin_quarantine_pending,
                })
            },
        )
        .collect();
    Ok(Json(serde_json::json!({ "nodes": items })))
}

/// Lets go of everything Control still counted on at a node that is known to run nothing any
/// more, with the node row already locked: its open activations end, its Sandboxes become
/// `Lost` with their restore point as what they recover from, and its live Executions are
/// lost. Called when the operator confirms the server is off (`fence-confirm`), and when a
/// node that came back after a revocation has reported its VMs stopped and its disks
/// quarantined. Running it again changes nothing.
/// Lock order from here: Tier 3 `sandboxes` -> Tier 5 `quarantined_disks` -> Tier 6
/// `activations`/`executions`.
async fn release_node_sandboxes_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    node_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE nodes SET reserved_disk_mib = 0 WHERE id = $1")
        .bind(node_id)
        .execute(&mut **tx)
        .await?;

    let sids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM sandboxes
         WHERE node_id = $1
           AND (state IN ('Running', 'Starting', 'Stopping', 'Lost')
                OR (state = 'Stopped' AND local_ahead_of_s3 = true))
         ORDER BY id ASC FOR UPDATE",
    )
    .bind(node_id)
    .fetch_all(&mut **tx)
    .await?;

    // Revert any in-flight `'promoting'` quarantined disks on this fenced node in strict Tier 5
    // `ORDER BY id ASC FOR UPDATE` order (R10 P2-1)!
    let fenced_prom_qids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM quarantined_disks
         WHERE node_id = $1 AND status = 'promoting'
         ORDER BY id ASC FOR UPDATE",
    )
    .bind(node_id)
    .fetch_all(&mut **tx)
    .await?;
    if !fenced_prom_qids.is_empty() {
        sqlx::query(
            "UPDATE quarantined_disks
             SET status = 'quarantined', updated_at = now()
             WHERE id = ANY($1)",
        )
        .bind(&fenced_prom_qids)
        .execute(&mut **tx)
        .await?;
    }

    sqlx::query(
        "UPDATE activations
         SET ended_at = now(), end_reason = 'node_fenced', reserved_disk_mib = 0
         WHERE node_id = $1 AND ended_at IS NULL",
    )
    .bind(node_id)
    .execute(&mut **tx)
    .await?;

    if !sids.is_empty() {
        sqlx::query(
            "UPDATE sandboxes
             SET state = 'Lost',
                 recovery_state = 'rollback_to_restore_point',
                 ssh_connected = false,
                 vsock_socket = NULL,
                 updated_at = now()
             WHERE id = ANY($1)",
        )
        .bind(&sids)
        .execute(&mut **tx)
        .await?;
    }

    sqlx::query(
        "UPDATE executions
         SET outcome = COALESCE(outcome, 'machine_lost'),
             is_live = false,
             finished_at = COALESCE(finished_at, now())
         WHERE node_id = $1 AND is_live = true",
    )
    .bind(node_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// A node that returned after a fence or a revocation has moved every disk it held into
/// quarantine, so no Sandbox can be waiting for a newer copy there any more. Each such Sandbox
/// recovers from its restore point; the newer copy is in quarantine, where the operator can
/// promote it first. Called after [`release_node_sandboxes_tx`], which locked these rows.
async fn forget_local_copies_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    node_id: &str,
) -> Result<(), sqlx::Error> {
    let forgotten = sqlx::query(
        "UPDATE sandboxes
         SET local_ahead_of_s3 = false,
             local_ahead_generation = NULL,
             recovery_state = CASE WHEN state = 'Lost' THEN 'rollback_to_restore_point' ELSE recovery_state END,
             updated_at = now()
         WHERE node_id = $1 AND local_ahead_of_s3 AND state <> 'Deleted'",
    )
    .bind(node_id)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    info!(event = "node_returned", %node_id, local_copies_forgotten = forgotten);
    Ok(())
}

#[derive(utoipa::ToSchema)]
pub struct Fenced {
    pub ok: bool,
    pub node_id: String,
    /// Always `fenced`.
    pub status: NodeState,
    /// This fence was the last one the restore barrier waited for.
    pub barrier_lifted: bool,
}

/// The options of an operator command that took no body in v0.1.0 (`fence-confirm`, a
/// promote): a request without a body, or with an empty one, also under
/// `Content-Type: application/json` as clients of that release send it, has the defaults. Any
/// other body is read as a `JsonBody`.
pub struct Options<T>(pub T);

impl<T: DeserializeOwned + Default, S: Send + Sync> axum::extract::FromRequest<S> for Options<T> {
    type Rejection = ApiErr;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, ApiErr> {
        let (parts, body) = req.into_parts();
        let read = axum::extract::Request::from_parts(parts.clone(), body);
        let bytes = <axum::body::Bytes as axum::extract::FromRequest<S>>::from_request(read, state)
            .await
            .map_err(|rejection| api_err(rejection.status(), rejection.body_text()))?;
        if bytes.is_empty() {
            return Ok(Self(T::default()));
        }
        let req = axum::extract::Request::from_parts(parts, axum::body::Body::from(bytes));
        <JsonBody<T> as axum::extract::FromRequest<S>>::from_request(req, state).await.map(|JsonBody(options)| Self(options))
    }
}

#[derive(Deserialize, Default, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FenceConfirmReq {
    /// Fence a server that still reports: its heartbeats arrive, but the operator knows it runs
    /// nothing of what Control counts on there.
    #[serde(default)]
    #[schema(default = false)]
    pub force: bool,
}

/// Operator confirmation that an unreachable node has been powered off (`ortam fence-confirm <node>`).
/// Lock order: Tier 0 shared -> Tier 1 `cluster_state` -> Tier 2 `nodes` -> Tier 3 `sandboxes`
/// -> Tier 5 `quarantined_disks` -> Tier 6 `activations`/`executions`.
/// The operator confirms that a server is off and runs nothing: its Sandboxes become `Lost`.
#[utoipa::path(
    post,
    path = "/v1/nodes/{id}/fence-confirm",
    operation_id = "confirm_node_fenced",
    summary = "Confirms that a server is off and runs nothing.",
    description = "Its Sandboxes become `Lost` and its Executions are lost. During a database restore, this also counts as the server's check-in, also for a server that was fenced already. A server that still reports is refused unless the request says `\"force\": true`: one that is `online`, one that sent a heartbeat within `--node-timeout-secs` (a fenced server, or one on its way back after a fence or a revocation, keeps its status while it reports), or one whose requests with a certificate of the cluster's CA Control refused within that time (cluster status lists those in `refused_nodes`). Every server counts as still reporting for `--node-timeout-secs` after Control started.",
    params(("id" = String, Path, description = "Node id")),
    request_body(content = Option<FenceConfirmReq>, description = "May be left out: send no body, or an empty one, with or without `Content-Type`."),
    responses(
        (status = 200, description = "The server is fenced.", body = Fenced),
        (status = 404, description = "No server with this id.", body = crate::state::ErrorBody),
        (status = 409, description = "`node_online`: the server still reports, and the request did not say `force`.", body = crate::state::ErrorBody),
    ),
)]
pub async fn api_fence_confirm(
    State(st): State<ControlState>,
    AxumPath(node_id): AxumPath<String>,
    Options(options): Options<FenceConfirmReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let force = options.force;
    let mut tx = st
        .db
        .begin()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    lock_shared_cluster_tx(&mut tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    // A fenced node returns only with a token created after the fence. The token it enrolled
    // with would otherwise answer once more for the same key. Token before everything else,
    // the order a join takes its locks in.
    sqlx::query("DELETE FROM node_join_tokens WHERE node_id = $1")
        .bind(&node_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let (cluster_epoch, barrier_active): (i64, bool) = sqlx::query_as(
        "SELECT cluster_epoch, restore_barrier_active FROM cluster_state WHERE id = 1 FOR UPDATE",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    // A server whose heartbeats arrive is not off: one that is `online` (the heartbeat sweeper
    // makes it `unreachable` once it stopped reporting for `--node-timeout-secs`), and a fenced
    // one or one on its way back that reported within that time (their status stays). A
    // heartbeat from before the last `mark-restored` was one to the old Control. A node that
    // never reported has none (`api_node_join`).
    let reports: bool = sqlx::query_scalar(
        "SELECT n.status = 'online'
                OR n.last_heartbeat_at > GREATEST(now() - make_interval(secs => $2), COALESCE(cs.restored_at, '-infinity'))
         FROM nodes n, cluster_state cs WHERE n.id = $1 AND cs.id = 1 FOR NO KEY UPDATE OF n",
    )
    .bind(&node_id)
    .bind(st.node_timeout_secs as f64)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
    .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "node not found"))?;
    // A server whose requests Control refused (a key it does not know, a revocation, an epoch
    // ahead of it) runs too.
    let timeout = Duration::from_secs(st.node_timeout_secs);
    let refused = st.refused_contacts.of(&node_id, timeout);
    // Right after Control started, every server may still report: its heartbeats and refused
    // requests have not had `--node-timeout-secs` to arrive (after a database restore, the
    // database holds none of this Control's).
    let kept_for = st.refused_contacts.kept_for();
    if (reports || refused.is_some() || kept_for < timeout) && !force {
        let how = match refused {
            Some((age, reason)) if !reports => format!("Control refused a request of it {} s ago ({reason})", age.as_secs()),
            _ if reports => format!("it is online or sent a heartbeat in the last {} s", st.node_timeout_secs),
            _ => format!(
                "Control started {} s ago and may not have heard from it yet; ask again in {} s",
                kept_for.as_secs(),
                (timeout - kept_for).as_secs() + 1
            ),
        };
        return Err(api_err(
            StatusCode::CONFLICT,
            format!(
                "node_online: node '{node_id}' may still run ({how}); \
                 fence it only once it is off, or with \"force\": true if you know it runs nothing"
            ),
        ));
    }

    // A node fenced while it was on its way back is plainly fenced again: its heartbeats do
    // not bring it into service, only another join does. The confirmation also clears the
    // restore barrier for it: it runs nothing from before the restore.
    sqlx::query(
        "UPDATE nodes SET status = 'fenced', rejoin_quarantine_pending = false,
                          barrier_cleared_epoch = GREATEST(barrier_cleared_epoch, $2)
         WHERE id = $1",
    )
    .bind(&node_id)
    .bind(cluster_epoch)
    .execute(&mut *tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    release_node_sandboxes_tx(&mut tx, &node_id)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let barrier_lifted = if barrier_active {
        let remaining: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM nodes WHERE {HOLDS_BARRIER}"))
        .bind(cluster_epoch)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        if remaining == 0 {
            sqlx::query("UPDATE cluster_state SET restore_barrier_active = false WHERE id = 1")
                .execute(&mut *tx)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        }
        remaining == 0
    } else {
        false
    };

    tx.commit()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    info!(%node_id, barrier_lifted, "operator confirmed node fence");
    Ok(Json(serde_json::json!({
        "ok": true,
        "node_id": node_id,
        "status": "fenced",
        "barrier_lifted": barrier_lifted,
    })))
}

#[derive(utoipa::ToSchema)]
pub struct Promoted {
    pub ok: bool,
    pub id: Uuid,
    pub sandbox_id: Uuid,
    /// Always `promoted`.
    pub status: QuarantineStatus,
    /// The Sandbox's new restore point, made from the disk.
    pub restore_point_id: Uuid,
    pub save_status: crate::sandboxes::SaveStatus,
    /// That the quarantined disk is kept, and how to discard it: a restore of the database to a
    /// backup from before the promote would need it again.
    pub note: String,
}

/// ADR 0011 Decision 1: Crash-safe operator command to promote a quarantined disk into a durable
/// restore point for its Sandbox.
/// - Refuses `Deleted` sandboxes (tombstones always win!), active barrier,
///   non-online node, or any open activation (`Running`/`Starting`/`Stopping`/`Promoting`).
/// - Fences all other writers via `activations(phase='Promoting')` at bumped `(epoch, generation)`.
/// - Uploads quarantined LV via Decision 3 create-only presigned links (never mutating the LV),
///   independently verifies pack + manifest, and commits the `restore_point`.
/// Uploads a quarantined disk and makes it its Sandbox's restore point.
#[utoipa::path(
    post,
    path = "/v1/quarantined-disks/{id}/promote",
    operation_id = "promote_quarantined_disk",
    summary = "Makes a quarantined disk its Sandbox's restore point.",
    description = "The server uploads the disk, unchanged, and Control verifies the upload and records it as the Sandbox's restore point. Refused while a restore barrier is active, while the disk's server is not online, while the Sandbox is `Deleted` or has a run that is not over, and when the Sandbox's restore point was saved or promoted after the run the disk is from, or the disk's server no longer knows that run and the restore point is one of this Sandbox, unless the request says `\"force\": true`. Which is newer is judged by the database's clock: if it went backwards across a database restore, an older restore point can be taken for a newer one, and `force` promotes the disk anyway. Garbage collection deletes the restore point a promotion replaces. A promotion counts for nothing if its server is fenced, revoked or enrolled again after a fence or a revocation while it uploads.",
    params(("id" = Uuid, Path, description = "Quarantined disk id")),
    request_body(content = Option<PromoteReq>, description = "May be left out: send no body, or an empty one, with or without `Content-Type`."),
    responses(
        (status = 200, description = "The disk is the Sandbox's restore point.", body = Promoted),
        (status = 404, description = "No quarantined disk with this id, or its server or its Sandbox is gone.", body = crate::state::ErrorBody),
        (status = 409, description = "A restore barrier is active, the server is not online or no longer trusted, the disk or its Sandbox is not in a state to promote, or `newer_restore_point_exists`: the Sandbox's restore point may be newer than the disk and the request did not say `force`.", body = crate::state::ErrorBody),
        (status = 502, description = "The server did not confirm the upload.", body = crate::state::ErrorBody),
        (status = 503, description = "`space_being_cleared`: the server is still wiping the room it needs for the base image.", body = crate::state::ErrorBody),
    ),
)]
pub async fn api_promote_quarantined_disk(
    State(st): State<ControlState>,
    AxumPath(quarantine_id): AxumPath<Uuid>,
    Options(options): Options<PromoteReq>,
) -> Result<Json<serde_json::Value>, axum::response::Response> {
    let force = options.force;
    promote_quarantined_disk(st, quarantine_id, force).await.map_err(crate::state::with_retry_after)
}

#[derive(Deserialize, Default, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PromoteReq {
    /// Promote the disk even though the Sandbox's restore point may be newer (saved or promoted
    /// after the run the disk is from, or that run is not known): that restore point is
    /// replaced, and garbage collection deletes it.
    #[serde(default)]
    #[schema(default = false)]
    pub force: bool,
}

/// The Sandbox's restore point, when it was saved or promoted after the run the quarantined disk
/// is from, `source` = `(epoch, generation)`. A restore point was made by the activation of its
/// Sandbox at its generation that began before it was published: an activation of the same
/// generation in a later epoch began after a `mark-restored`, so after it. A restore point of
/// another Sandbox (a Snapshot this one was created from) is older than any run of this one. A
/// promotion is such an activation too, so the restore point of an earlier promotion counts as
/// newer than any disk from before it, also one of the same run. A disk whose source the node no
/// longer knows, `(0, 0)` (its record is lost), may be older than any restore point of this
/// Sandbox, so every one counts as newer. Times are the database's: when its clock went backwards across a
/// restore, an older restore point can count as newer too, and the operator says `force`.
async fn newer_restore_point_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    sandbox_id: Uuid,
    source: (i64, i64),
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT rp.id FROM sandboxes s
         JOIN restore_points rp ON rp.id = s.restore_point_id
         WHERE s.id = $1
           AND rp.sandbox_id = s.id
           AND (($2, $3) = (0, 0)
                OR EXISTS (SELECT 1 FROM activations a
                           WHERE a.sandbox_id = s.id AND a.generation = rp.generation
                             AND a.started_at <= rp.published_at
                             AND (a.cluster_epoch, a.generation) > ($2, $3)))",
    )
    .bind(sandbox_id)
    .bind(source.0)
    .bind(source.1)
    .fetch_optional(&mut **tx)
    .await
}

async fn promote_quarantined_disk(st: ControlState, quarantine_id: Uuid, force: bool) -> Result<Json<serde_json::Value>, ApiErr> {
    // Plain read first so we know `(sandbox_id, node_id)` before entering the strict Tier 0..8 tx!
    let peek: Option<(Uuid, String)> = sqlx::query_as(
        "SELECT sandbox_id, node_id FROM quarantined_disks WHERE id = $1",
    )
    .bind(quarantine_id)
    .fetch_optional(&st.db)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let (sandbox_id, node_id) =
        peek.ok_or_else(|| api_err(StatusCode::NOT_FOUND, "quarantined disk not found"))?;

    let op_id = Uuid::new_v4();
    let target_rp_id = Uuid::new_v4();
    let target_pack_id = Uuid::new_v4();

    let mut pre_tx = st
        .db
        .begin()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    // Tier 0 -> Tier 1 -> Tier 2 -> Tier 3 -> Tier 5 -> Tier 6 -> Tier 7 -> Tier 8!
    lock_shared_cluster_tx(&mut pre_tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let (cluster_epoch, barrier_token, barrier_active): (i64, Uuid, bool) = sqlx::query_as(
        "SELECT cluster_epoch, barrier_token, restore_barrier_active FROM cluster_state WHERE id = 1 FOR SHARE",
    )
    .fetch_one(&mut *pre_tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if barrier_active {
        return Err(api_err(
            StatusCode::CONFLICT,
            "post_restore_barrier_active: wait for all nodes to check in or be fence-confirmed before promoting quarantined disks",
        ));
    }

    let nstatus: String = sqlx::query_scalar("SELECT status FROM nodes WHERE id = $1 FOR NO KEY UPDATE")
        .bind(&node_id)
        .fetch_optional(&mut *pre_tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
        .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "owning node not found"))?;
    if nstatus != "online" {
        return Err(api_err(
            StatusCode::CONFLICT,
            format!("owning node '{node_id}' is {nstatus}; must be online to promote quarantined disk"),
        ));
    }

    let sbx_row: Option<(String, String, i32, i64, i64)> = sqlx::query_as(
        "SELECT state, base_version, disk_gib, authoritative_epoch, authoritative_generation
         FROM sandboxes WHERE id = $1 FOR UPDATE",
    )
    .bind(sandbox_id)
    .fetch_optional(&mut *pre_tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let (sbx_state, base_version, disk_gib, auth_epoch, auth_gen) = sbx_row.ok_or_else(|| {
        api_err(
            StatusCode::NOT_FOUND,
            "sandbox not found in restored state; cannot promote quarantined disk",
        )
    })?;
    let base = base_ref_tx(&mut pre_tx, &base_version)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if sbx_state == "Deleted" {
        return Err(api_err(
            StatusCode::CONFLICT,
            "sandbox_deleted: tombstones always win; refusing Promote for Deleted sandbox",
        ));
    }
    if sbx_state != "Stopped" && sbx_state != "Lost" {
        return Err(api_err(
            StatusCode::CONFLICT,
            format!("cannot promote quarantined disk while sandbox is in state '{sbx_state}'; Stop sandbox first"),
        ));
    }

    let q_row: Option<(String, i64, i64, i64)> = sqlx::query_as(
        "SELECT status, size_bytes, source_epoch, source_generation FROM quarantined_disks WHERE id = $1 FOR UPDATE",
    )
    .bind(quarantine_id)
    .fetch_optional(&mut *pre_tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let (q_status, q_size_bytes, source_epoch, source_generation) =
        q_row.ok_or_else(|| api_err(StatusCode::NOT_FOUND, "quarantined disk not found"))?;
    if q_status != "quarantined" {
        return Err(api_err(
            StatusCode::CONFLICT,
            format!("quarantined disk is in status '{q_status}'; must be 'quarantined' to promote"),
        ));
    }
    // A promotion replaces the Sandbox's restore point, and garbage collection then deletes it.
    if !force {
        let newer = newer_restore_point_tx(&mut pre_tx, sandbox_id, (source_epoch, source_generation))
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        if let Some(newer) = newer {
            let why = if (source_epoch, source_generation) == (0, 0) {
                "may be newer than this disk, whose run its server no longer knows".to_owned()
            } else {
                format!("was saved or promoted after the run this disk is from (epoch {source_epoch}, generation {source_generation})")
            };
            return Err(api_err(
                StatusCode::CONFLICT,
                format!(
                    "newer_restore_point_exists: the Sandbox's restore point {newer} {why}; promoting the disk would replace it, \
                     and garbage collection would delete it. Send {{\"force\": true}} to promote it anyway"
                ),
            ));
        }
    }

    let has_open_act: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM activations WHERE sandbox_id = $1 AND ended_at IS NULL)",
    )
    .bind(sandbox_id)
    .fetch_one(&mut *pre_tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if has_open_act {
        return Err(api_err(
            StatusCode::CONFLICT,
            "sandbox has an open activation; refusing concurrent Promote",
        ));
    }
    // The disk can be larger than the Sandbox's as the restored database has it: it was grown
    // after the backup. Its size is the node's word, so it is bounded as any other.
    let q_gib = gib_for(q_size_bytes);
    if q_size_bytes <= 0 || q_gib > LARGEST_DISK_GIB_ALLOWED {
        return Err(api_err(
            StatusCode::CONFLICT,
            format!("the quarantined disk has {q_size_bytes} bytes; a disk has at most {LARGEST_DISK_GIB_ALLOWED} GiB"),
        ));
    }
    let disk_gib = disk_gib.max(q_gib);

    let new_gen = if auth_epoch < cluster_epoch {
        1
    } else {
        auth_gen
            .checked_add(1)
            .ok_or_else(|| api_err(StatusCode::CONFLICT, "sandbox generation overflow"))?
    };

    // Fence all other writers with a `Promoting` activation at `(cluster_epoch, new_gen)`!
    sqlx::query(
        "INSERT INTO activations(sandbox_id, cluster_epoch, generation, node_id, phase, op_id, is_cold_recovery, reserved_disk_mib)
         VALUES ($1, $2, $3, $4, 'Promoting', $5, false, 0)",
    )
    .bind(sandbox_id)
    .bind(cluster_epoch)
    .bind(new_gen)
    .bind(&node_id)
    .bind(op_id)
    .execute(&mut *pre_tx)
    .await
    .map_err(|e| crate::state::api_err_host(StatusCode::CONFLICT, "the Sandbox has another operation in progress", e))?;

    sqlx::query(
        "UPDATE sandboxes
         SET authoritative_epoch = $2,
             authoritative_generation = $3,
             updated_at = now()
         WHERE id = $1",
    )
    .bind(sandbox_id)
    .bind(cluster_epoch)
    .bind(new_gen)
    .execute(&mut *pre_tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    sqlx::query(
        "UPDATE quarantined_disks SET status = 'promoting', updated_at = now() WHERE id = $1",
    )
    .bind(quarantine_id)
    .execute(&mut *pre_tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let alloc_pack = allocate_pack_tx(
        &mut pre_tx,
        &st.master_keys,
        target_pack_id,
        &node_id,
        disk_gib,
        Some((sandbox_id, new_gen, op_id)),
    )
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let alloc_manifest = allocate_manifest_tx(
        &mut pre_tx,
        &st.master_keys,
        target_rp_id,
        &node_id,
        disk_gib,
        Some((sandbox_id, new_gen, op_id)),
    )
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    pin_packs_tx(&mut pre_tx, "promote_inflight", op_id, &[target_pack_id])
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    pre_tx
        .commit()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    // Detached task so caller disconnect never strands `Promoting` activation or `promote_inflight`!
    let st_bg = st.clone();
    let expected_prefix = alloc_pack.s3_prefix.clone();
    let chunks_per_object = alloc_pack.chunks_per_object;
    let bg_res: Result<Uuid, ApiErr> = tokio::spawn(async move {
        let revert_promote = |reason: &'static str| {
            let st_r = st_bg.clone();
            async move {
                if let Ok(mut rtx) = st_r.db.begin().await {
                    let _ = lock_shared_cluster_tx(&mut rtx).await;
                    let _ = sqlx::query("SELECT id FROM sandboxes WHERE id = $1 FOR UPDATE")
                        .bind(sandbox_id)
                        .fetch_optional(&mut *rtx)
                        .await;
                    let _ = sqlx::query("SELECT id FROM quarantined_disks WHERE id = $1 FOR UPDATE")
                        .bind(quarantine_id)
                        .fetch_optional(&mut *rtx)
                        .await;
                    let closed = sqlx::query(
                        "UPDATE activations
                         SET ended_at = now(), end_reason = $5
                         WHERE sandbox_id = $1 AND cluster_epoch = $2 AND generation = $3
                           AND op_id = $4 AND phase = 'Promoting' AND ended_at IS NULL",
                    )
                    .bind(sandbox_id)
                    .bind(cluster_epoch)
                    .bind(new_gen)
                    .bind(op_id)
                    .bind(reason)
                    .execute(&mut *rtx)
                    .await;
                    // Blind R10 P1-4: Only revert `quarantined_disks.status` back to `'quarantined'`
                    // IF THIS `op_id`'s open `Promoting` activation was actually closed here (never
                    // clobber a concurrent retry's `'promoting'` status)!
                    if closed.map(|r| r.rows_affected() > 0).unwrap_or(false) {
                        let _ = sqlx::query(
                            "UPDATE quarantined_disks
                             SET status = 'quarantined', updated_at = now()
                             WHERE id = $1 AND status = 'promoting'",
                        )
                        .bind(quarantine_id)
                        .execute(&mut *rtx)
                        .await;
                    }
                    let _ = release_owner_refs_tx(&mut rtx, "promote_inflight", op_id).await;
                    let _ = mark_pack_retired_tx(&mut rtx, target_pack_id).await;
                    let _ = mark_manifest_abandoned_tx(&mut rtx, target_rp_id).await;
                    let _ = rtx.commit().await;
                }
            }
        };

        let node_req = NodePromoteQuarantineReq {
            quarantine_id,
            sandbox_id,
            generation: new_gen,
            op_id,
            cluster_epoch,
            barrier_token: Some(barrier_token),
            base_version: base.version.clone(),
            base_sha256: base.sha256_hex(),
            target_restore_point_id: target_rp_id,
            target_manifest_key_hex: alloc_manifest.key_hex.to_string(),
            target_pack_id,
            target_pack_key_hex: alloc_pack.key_hex.to_string(),
            target_pack_chunks_per_object: alloc_pack.chunks_per_object,
        };

        // While the node saves, the promotion does not go stale: the save may take up to its ceiling.
        let renew_while_saved = crate::sandboxes::RenewGrace::promoting(st_bg.db.clone(), sandbox_id, cluster_epoch, new_gen, op_id);
        let node_answer = st_bg
            .post_save::<_, NodePromoteQuarantineResp>(&node_id, "/internal/v1/quarantine/promote", &node_req)
            .await;
        renew_while_saved.end().await;
        let node_resp: NodePromoteQuarantineResp = match node_answer
        {
            Ok(r) if r.ok => r,
            Ok(r) => {
                revert_promote("node_promote_failed").await;
                return Err(api_err(
                    StatusCode::BAD_GATEWAY,
                    format!(
                        "node promote returned ok=false: {}",
                        r.error.as_deref().unwrap_or("unknown error")
                    ),
                ));
            }
            Err(crate::state::RpcError::HttpStatus { status: StatusCode::SERVICE_UNAVAILABLE, body }) => {
                revert_promote("node_promote_space_being_cleared").await;
                return Err(crate::state::try_later(&node_id, "the base image", &body));
            }
            Err(e) => {
                revert_promote("node_promote_rpc_failed").await;
                return Err(api_err(StatusCode::BAD_GATEWAY, format!("node promote RPC failed: {e}")));
            }
        };

        let Some(ref m_stats) = node_resp.manifest_stats else {
            revert_promote("missing_manifest_stats").await;
            return Err(api_err(
                StatusCode::BAD_GATEWAY,
                "node promote returned ok=true without manifest_stats",
            ));
        };

        // While the check runs the promotion does not go stale.
        let renew_grace = crate::sandboxes::RenewGrace::promoting(st_bg.db.clone(), sandbox_id, cluster_epoch, new_gen, op_id);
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
                u64::try_from(q_size_bytes).unwrap_or(0),
                None,
                false,
            )
            .await;
        renew_grace.end().await;
        let upload = match verified {
            Ok(v) => v,
            Err(e) => {
                revert_promote("upload_verify_failed").await;
                return Err(api_err(
                    StatusCode::BAD_GATEWAY,
                    format!("promote upload verification failed: {e:#}"),
                ));
            }
        };

        let captured_at = node_resp.captured_at;

        // Atomic commit: Tier 0 shared -> Tier 2 `nodes` -> Tier 3 `sandboxes` -> Tier 5 `quarantined_disks` ->
        // Tier 6 `activations` -> Tier 7 `packs` -> Tier 8 `allocated_manifests`/`restore_points`.
        let commit_res: Result<Uuid, ApiErr> = async {
            let mut ctx = st_bg
                .db
                .begin()
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
            lock_shared_cluster_tx(&mut ctx)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            // Tier 2 before Tier 3: the upload is the node's word, which counts only while the
            // node is still trusted. A fence, a revocation or a rejoin that quarantines waits for
            // this commit, or this commit sees it.
            let trusted: bool = sqlx::query_scalar(
                "SELECT revoked_at IS NULL AND status <> 'fenced' AND NOT rejoin_quarantine_pending
                 FROM nodes WHERE id = $1 FOR NO KEY UPDATE",
            )
            .bind(&node_id)
            .fetch_optional(&mut *ctx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
            .unwrap_or(false);
            if !trusted {
                return Err(api_err(
                    StatusCode::CONFLICT,
                    format!("node '{node_id}' was fenced, revoked or enrolled again during the promotion; its upload counts for nothing"),
                ));
            }

            let (cur_epoch, cur_gen, cur_state): (i64, i64, String) = sqlx::query_as(
                "SELECT authoritative_epoch, authoritative_generation, state
                 FROM sandboxes WHERE id = $1 FOR UPDATE",
            )
            .bind(sandbox_id)
            .fetch_one(&mut *ctx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            let cur_q_status: String = sqlx::query_scalar(
                "SELECT status FROM quarantined_disks WHERE id = $1 FOR UPDATE",
            )
            .bind(quarantine_id)
            .fetch_one(&mut *ctx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            let act_closed = sqlx::query(
                "UPDATE activations
                 SET ended_at = now(), end_reason = 'promoted'
                 WHERE sandbox_id = $1 AND cluster_epoch = $2 AND generation = $3
                   AND op_id = $4 AND phase = 'Promoting' AND ended_at IS NULL",
            )
            .bind(sandbox_id)
            .bind(cluster_epoch)
            .bind(new_gen)
            .bind(op_id)
            .execute(&mut *ctx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            if cur_state == "Deleted"
                || cur_epoch != cluster_epoch
                || cur_gen != new_gen
                || cur_q_status != "promoting"
                || act_closed.rows_affected() == 0
            {
                return Err(api_err(
                    StatusCode::CONFLICT,
                    "sandbox or quarantined disk changed concurrently before Promote commit",
                ));
            }

            let inflight_and_sbx_packs: Vec<Uuid> = sqlx::query_scalar(
                "SELECT DISTINCT pack_id FROM pack_references
                 WHERE (owner_kind = 'promote_inflight' AND owner_id = $1)
                    OR (owner_kind = 'sandbox' AND owner_id = $2)",
            )
            .bind(op_id)
            .bind(sandbox_id)
            .fetch_all(&mut *ctx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
            let mut all_packs: BTreeSet<Uuid> = inflight_and_sbx_packs.into_iter().collect();
            all_packs.insert(target_pack_id);
            all_packs.extend(upload.manifest.pack_ids());
            let all_vec: Vec<Uuid> = all_packs.into_iter().collect();
            let _ = lock_packs_ordered_tx(&mut ctx, &all_vec)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            let committed_pack = node_resp
                .new_pack_stats
                .as_ref()
                .map(|stats| (target_pack_id, expected_prefix.as_str(), stats));
            let max_disk_bytes = gib_bytes(disk_gib);
            let new_rp = record_restore_point_tx(
                &mut ctx,
                target_rp_id,
                "sandbox",
                sandbox_id,
                sandbox_id,
                new_gen,
                &base,
                Some(max_disk_bytes),
                captured_at,
                &upload,
                &alloc_manifest,
                committed_pack,
                Some(&BTreeSet::new()),
            )
            .await
            .map_err(|e| api_err(StatusCode::BAD_GATEWAY, format!("invalid promote manifest: {e}")))?;

            if node_resp.new_pack_stats.is_none() {
                mark_pack_retired_tx(&mut ctx, target_pack_id)
                    .await
                    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
            }
            release_owner_refs_tx(&mut ctx, "promote_inflight", op_id)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            sqlx::query(
                "UPDATE sandboxes
                 SET state = 'Stopped',
                     stop_reason = NULL,
                     recovery_state = NULL,
                     node_id = NULL,
                     vsock_socket = NULL,
                     ssh_connected = false,
                     restore_point_id = $2,
                     restored_from_backup_at = NULL,
                     local_ahead_of_s3 = false,
                     local_ahead_generation = NULL,
                     save_status = 'current',
                     disk_gib = GREATEST(disk_gib, $3),
                     updated_at = now()
                 WHERE id = $1",
            )
            .bind(sandbox_id)
            .bind(new_rp)
            .bind(gib_for(upload.manifest.disk_bytes() as i64))
            .execute(&mut *ctx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            sqlx::query(
                "UPDATE quarantined_disks
                 SET status = 'promoted',
                     promoted_restore_point_id = $2,
                     updated_at = now()
                 WHERE id = $1",
            )
            .bind(quarantine_id)
            .bind(new_rp)
            .execute(&mut *ctx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            ctx.commit()
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
            Ok(new_rp)
        }
        .await;

        if commit_res.is_err() {
            revert_promote("commit_failed").await;
        }
        commit_res
    })
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let restore_point_id = bg_res?;
    info!(%quarantine_id, %sandbox_id, %restore_point_id, "promoted quarantined disk to durable restore point");
    Ok(Json(serde_json::json!({
        "ok": true,
        "id": quarantine_id,
        "sandbox_id": sandbox_id,
        "status": "promoted",
        "restore_point_id": restore_point_id,
        "save_status": "current",
        "note": format!(
            "the quarantined copy is kept; discard it with DELETE /v1/quarantined-disks/{quarantine_id} when you no longer need it"
        ),
    })))
}

#[derive(utoipa::ToSchema)]
pub struct Discarded {
    pub ok: bool,
    pub id: Uuid,
    /// `discarded`, or `discarding` until the server removes the disk.
    pub status: QuarantineStatus,
    pub removed: bool,
}

/// ADR 0011 Decision 1: Operator command to discard a quarantined disk, freeing its room in the volume group.
/// Synchronously removes the LV if the owning node is online, and idempotently reconciles via
/// heartbeat `discard_quarantine_ids` if the node is unreachable.
/// Discards a quarantined disk: its server removes it now if it is online, else after its
/// next heartbeat.
#[utoipa::path(
    delete,
    path = "/v1/quarantined-disks/{id}",
    operation_id = "discard_quarantined_disk",
    summary = "Discards a quarantined disk.",
    description = "Its server removes the disk now if it is online, else when it next reports in.",
    params(("id" = Uuid, Path, description = "Quarantined disk id")),
    responses(
        (status = 200, description = "The disk is discarded, or will be.", body = Discarded),
        (status = 404, description = "No quarantined disk with this id.", body = crate::state::ErrorBody),
        (status = 409, description = "The disk is being promoted.", body = crate::state::ErrorBody),
    ),
)]
pub async fn api_discard_quarantined_disk(
    State(st): State<ControlState>,
    AxumPath(quarantine_id): AxumPath<Uuid>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let peek: Option<(String,)> =
        sqlx::query_as("SELECT node_id FROM quarantined_disks WHERE id = $1")
            .bind(quarantine_id)
            .fetch_optional(&st.db)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let (node_id,) =
        peek.ok_or_else(|| api_err(StatusCode::NOT_FOUND, "quarantined disk not found"))?;

    let mut tx = st
        .db
        .begin()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    lock_shared_cluster_tx(&mut tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let (cluster_epoch, barrier_token): (i64, Uuid) = sqlx::query_as(
        "SELECT cluster_epoch, barrier_token FROM cluster_state WHERE id = 1 FOR SHARE",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let node_status: Option<String> =
        sqlx::query_scalar("SELECT status FROM nodes WHERE id = $1 FOR NO KEY UPDATE")
            .bind(&node_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let q_row: Option<(String,)> = sqlx::query_as(
        "SELECT status FROM quarantined_disks WHERE id = $1 FOR UPDATE",
    )
    .bind(quarantine_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let (q_status,) =
        q_row.ok_or_else(|| api_err(StatusCode::NOT_FOUND, "quarantined disk not found"))?;

    if q_status == "promoting" {
        return Err(api_err(
            StatusCode::CONFLICT,
            "cannot discard quarantined disk while Promote is in progress",
        ));
    }
    if q_status == "discarded" {
        tx.commit().await.ok();
        return Ok(Json(serde_json::json!({
            "ok": true,
            "id": quarantine_id,
            "status": "discarded",
            "removed": true,
        })));
    }

    sqlx::query(
        "UPDATE quarantined_disks SET status = 'discarding', updated_at = now() WHERE id = $1",
    )
    .bind(quarantine_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    tx.commit()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let mut removed = false;
    if node_status.as_deref() == Some("online") {
        match st
            .post_internal::<_, NodeDiscardQuarantineResp>(
                &node_id, "/internal/v1/quarantine/discard",
                &NodeDiscardQuarantineReq {
                    quarantine_id,
                    cluster_epoch,
                    barrier_token: Some(barrier_token),
                },
            )
            .await
        {
            Ok(resp) if resp.removed => {
                removed = true;
                let mut dtx = st
                    .db
                    .begin()
                    .await
                    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                lock_shared_cluster_tx(&mut dtx)
                    .await
                    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                let _ = sqlx::query("SELECT id FROM nodes WHERE id = $1 FOR NO KEY UPDATE")
                    .bind(&node_id)
                    .fetch_optional(&mut *dtx)
                    .await;
                sqlx::query(
                    "UPDATE quarantined_disks SET status = 'discarded', updated_at = now() WHERE id = $1",
                )
                .bind(quarantine_id)
                .execute(&mut *dtx)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                sqlx::query(
                    "UPDATE nodes
                     SET quarantined_disk_mib = COALESCE(
                         (SELECT CEIL(SUM(size_bytes)::double precision / (1024.0 * 1024.0))::bigint
                          FROM quarantined_disks
                          WHERE node_id = $1 AND status <> 'discarded'),
                         0
                     )
                     WHERE id = $1",
                )
                .bind(&node_id)
                .execute(&mut *dtx)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                dtx.commit()
                    .await
                    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
            }
            Ok(_) => {}
            Err(e) => {
                warn!(%quarantine_id, %node_id, "best-effort quarantine discard RPC failed (heartbeat will retry): {e:#}");
            }
        }
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "id": quarantine_id,
        "status": if removed { "discarded" } else { "discarding" },
        "removed": removed,
    })))
}
