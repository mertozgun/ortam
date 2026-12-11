//! Saves of a Sandbox's disk where it is (user Snapshots, periodic autosaves and retries of a
//! failed Final upload share one path: Decision 3
//! Control-allocated pack keys & create-only upload links, detached RPC execution, host capture
//! timestamp, `activations`-gated CAS), Snapshot deletes, and crash-safe shared-pack S3 GC bounded
//! by the backup retention horizon (ADR 0012).

use crate::durable::OffServer;
use crate::auth::{OwnedSandbox, OwnedSnapshot};
use crate::idempotency::CreateId;
use crate::state::{
    ApiErr, ControlState, RpcError, allocate_manifest_tx, allocate_pack_tx, api_err, api_err_host,
    base_ref_tx, gib_bytes, lock_shared_cluster_tx, mark_manifest_abandoned_tx, mark_pack_retired_tx, pin_packs_tx,
    record_restore_point_tx, release_owner_refs_tx,
};
use axum::{
    Json,
    extract::State,
    http::StatusCode,
};
use chrono::{DateTime, Utc};
use ortam_proto::{NodeSnapshotReq, NodeSnapshotResp};
use ortam_storage::{BlobStore, DELETE_BATCH_KEYS, object_key};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;
use tracing::warn;
use uuid::Uuid;

/// Why a running Sandbox is being saved.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SaveKind {
    /// User Snapshot: always leaves a Snapshot object, and advances the Sandbox's restore point
    /// when nothing newer was committed meanwhile.
    Snapshot,
    /// Periodic autosave (ADR 0013): only advances the Sandbox's restore point, and is thrown
    /// away when it cannot.
    Autosave,
    /// Saves a disk no VM runs on that is ahead of object storage, from the node that holds
    /// it (ADR 0015): a Stopped Sandbox's whose Final upload failed, or a Lost one's whose VM
    /// ended without a Stop (`local_disk_intact`), which is Stopped once saved. Thrown away when
    /// the Sandbox was started, deleted, restored or rolled back meanwhile.
    StoppedDisk,
}

pub struct SaveOutcome {
    /// The Snapshot ID for a Snapshot; the upload binding for both kinds.
    pub op_id: Uuid,
    /// `None` when an autosave found nothing changed.
    pub restore_point_id: Option<Uuid>,
    pub new_pack_id: Option<Uuid>,
    pub captured_at: DateTime<Utc>,
    pub pause_ms: u64,
    /// Cuts the node made, bytes it staged, how long it waited for a lane, and whether it read
    /// the whole disk to compare it.
    pub rounds: u32,
    pub staged_bytes: u64,
    pub queued_ms: u64,
    pub compared: bool,
    /// Bytes of disk the save found changed.
    pub changed_bytes: u64,
    /// Bytes stored for it as its pack.
    pub uploaded_bytes: u64,
    pub upload_ms: u64,
    pub node_ms: u64,
    pub incremental: bool,
}

/// A Snapshot's state.
#[derive(utoipa::ToSchema)]
pub enum SnapshotState {
    Completed,
    Deleted,
}

/// A Snapshot just taken, or the one an earlier request under the same `Idempotency-Key` took.
#[derive(utoipa::ToSchema)]
pub struct SnapshotTaken {
    pub id: Uuid,
    pub state: SnapshotState,
    #[schema(required = true)]
    pub restore_point_id: Option<Uuid>,
    /// The longest the Sandbox's disk writes waited for the Snapshot, in milliseconds. Not in
    /// the answer to a retry.
    pub stall_ms: Option<u64>,
    /// Not in the answer to a retry.
    pub new_pack_id: Option<Uuid>,
}

/// Takes a crash-consistent Snapshot of a Running Sandbox's disk.
#[utoipa::path(
    post,
    path = "/v1/sandboxes/{id}/snapshots",
    operation_id = "create_snapshot",
    tag = "Snapshots",
    params(("id" = Uuid, Path, description = "Sandbox id")),
    responses(
        (status = 201, description = "The Snapshot is complete.", body = SnapshotTaken),
        (status = 404, description = "No Sandbox with this id in the caller's organization.", body = crate::state::ErrorBody),
        (status = 409, description = "The Sandbox is not `Running`, its server is not online, or its saved data changed meanwhile.", body = crate::state::ErrorBody),
        (status = 502, description = "The Sandbox's server refused the Snapshot or did not confirm it.", body = crate::state::ErrorBody),
    ),
)]
pub async fn api_snapshot_sandbox(
    State(st): State<ControlState>,
    OwnedSandbox(sandbox_id): OwnedSandbox,
    new: CreateId,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiErr> {
    if new.retried {
        // An earlier attempt under the same Idempotency-Key may have committed the Snapshot.
        // What only that attempt measured (`stall_ms`, `new_pack_id`) is not in the answer.
        let existing: Option<(String, Option<Uuid>)> =
            sqlx::query_as("SELECT state, restore_point_id FROM snapshots WHERE id = $1")
                .bind(new.id)
                .fetch_optional(&st.db)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        if let Some((state, restore_point_id)) = existing {
            return Ok((
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "id": new.id,
                    "state": state,
                    "restore_point_id": restore_point_id,
                })),
            ));
        }
    }
    let saved = save_sandbox(&st, sandbox_id, SaveKind::Snapshot, new.id).await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "id": saved.op_id,
            "state": "Completed",
            "stall_ms": saved.pause_ms,
            "restore_point_id": saved.restore_point_id,
            "new_pack_id": saved.new_pack_id,
        })),
    ))
}

/// Saves a Sandbox's disk where it is: Control allocates the pack and manifest, the node
/// snapshots the disk (pausing a running VM briefly) and uploads what changed, and Control
/// verifies the upload and commits a restore point. A Snapshot and an autosave need a running
/// Sandbox; `StoppedDisk` needs one whose disk is ahead of object storage at rest
/// (`crate::save_retry::AHEAD_AT_REST`). Errors with
/// `409 Conflict` when the Sandbox is not in a state to be saved, or when a save other than a
/// Snapshot was refused or cancelled by the node or superseded before its commit.
///
/// `snap_id` names the save on the node and in its uploads, and is the id of the Snapshot a
/// user Snapshot leaves.
pub async fn save_sandbox(
    st: &ControlState,
    sandbox_id: Uuid,
    kind: SaveKind,
    snap_id: Uuid,
) -> Result<SaveOutcome, ApiErr> {
    let autosave = kind == SaveKind::Autosave;
    let stopped = kind == SaveKind::StoppedDisk;
    // Only a Snapshot has a caller waiting for an object; the other kinds exist to move the
    // Sandbox's restore point forward and are dropped when they cannot.
    let background = kind != SaveKind::Snapshot;
    let target_rp_id = Uuid::new_v4();
    let target_pack_id = Uuid::new_v4();

    let mut pre_tx = st
        .db
        .begin()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    lock_shared_cluster_tx(&mut pre_tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let (snap_cluster_epoch, snap_barrier_token): (i64, Uuid) = sqlx::query_as(
        "SELECT cluster_epoch, barrier_token FROM cluster_state WHERE id = 1 FOR SHARE",
    )
    .fetch_one(&mut *pre_tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    // An autosave writes its next due time on the row, so it takes the row lock it will need.
    let row: Option<(Option<String>, i64, i64, String, i32, Option<Uuid>, String, Option<i64>)> =
        sqlx::query_as(if autosave {
            "SELECT node_id, authoritative_epoch, authoritative_generation, base_version, disk_gib,
                    restore_point_id, state, local_ahead_generation
             FROM sandboxes WHERE id = $1 FOR UPDATE"
        } else {
            "SELECT node_id, authoritative_epoch, authoritative_generation, base_version, disk_gib,
                    restore_point_id, state, local_ahead_generation
             FROM sandboxes WHERE id = $1 FOR SHARE"
        })
        .bind(sandbox_id)
        .fetch_optional(&mut *pre_tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let (node_id, auth_epoch, auth_gen, base_version, disk_gib, prev_rp, state, local_ahead_gen) =
        row.ok_or_else(|| api_err(StatusCode::NOT_FOUND, "sandbox not found"))?;
    // How old the running Sandbox's saved state is, read under the row's lock with the rest of
    // the request: the node serves the oldest first.
    let current_as_of = if !autosave {
        None
    } else {
        sqlx::query_scalar::<_, Option<chrono::DateTime<chrono::Utc>>>(
            "SELECT GREATEST(rp.captured_at, s.autosave_checked_at, a.started_at)
             FROM sandboxes s
             JOIN activations a
               ON a.sandbox_id = s.id AND a.cluster_epoch = s.authoritative_epoch
              AND a.generation = s.authoritative_generation AND a.ended_at IS NULL
             LEFT JOIN restore_points rp ON rp.id = s.restore_point_id
             WHERE s.id = $1",
        )
        .bind(sandbox_id)
        .fetch_optional(&mut *pre_tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
        .flatten()
    };

    let base = base_ref_tx(&mut pre_tx, &base_version)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    // The generation the disk on the node carries: the running activation's, or for a stopped
    // disk that is ahead of storage the one it last ran as.
    let disk_gen = if stopped {
        let at_rest: bool = sqlx::query_scalar(&format!(
            "SELECT {} FROM sandboxes s WHERE s.id = $1",
            crate::save_retry::AHEAD_AT_REST
        ))
        .bind(sandbox_id)
        .fetch_one(&mut *pre_tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        match local_ahead_gen {
            Some(g) if at_rest => g,
            _ => {
                return Err(api_err(
                    StatusCode::CONFLICT,
                    format!("sandbox in state '{state}' has no stopped disk ahead of storage to save"),
                ));
            }
        }
    } else if state == "Running" {
        auth_gen
    } else {
        return Err(api_err(
            StatusCode::CONFLICT,
            format!("cannot snapshot sandbox in state '{state}'; must be Running"),
        ));
    };

    let nid = node_id.ok_or_else(|| api_err(StatusCode::CONFLICT, "sandbox has no node"))?;
    let act_running: bool = sqlx::query_scalar(
        "SELECT EXISTS(
             SELECT 1 FROM activations
             WHERE sandbox_id = $1 AND cluster_epoch = $2 AND generation = $3 AND node_id = $4
               AND phase = 'Running' AND ended_at IS NULL
         )",
    )
    .bind(sandbox_id)
    .bind(auth_epoch)
    .bind(auth_gen)
    .bind(&nid)
    .fetch_one(&mut *pre_tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    // The size of the disk the newest run that came up had, up to the disk's generation: no save
    // of the disk is of a smaller one. A Start that never came up may not have grown it, while
    // the disk's record moved on to its generation (a save whose answer was lost records the
    // disk at Control's generation: the node's `saved::ahead_since`).
    let run_disk_gib: Option<i32> = sqlx::query_scalar(
        "SELECT disk_gib FROM activations
         WHERE sandbox_id = $1 AND cluster_epoch = $2 AND generation <= $3 AND phase <> 'Starting' AND disk_gib IS NOT NULL
         ORDER BY generation DESC LIMIT 1",
    )
    .bind(sandbox_id)
    .bind(auth_epoch)
    .bind(disk_gen)
    .fetch_optional(&mut *pre_tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
    .flatten();
    if !stopped && !act_running {
        return Err(api_err(
            StatusCode::CONFLICT,
            "sandbox has no live Running activation",
        ));
    }

    let nstatus: String = sqlx::query_scalar("SELECT status FROM nodes WHERE id = $1")
        .bind(&nid)
        .fetch_one(&mut *pre_tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if nstatus != "online" {
        return Err(api_err_host(
            StatusCode::CONFLICT,
            format!("the Sandbox's server is {nstatus}"),
            format!("owner node '{nid}'"),
        ));
    }

    if autosave {
        sqlx::query(
            "UPDATE sandboxes
             SET autosave_next_at = now() + ($2::bigint * interval '1 millisecond')
             WHERE id = $1",
        )
        .bind(sandbox_id)
        .bind(crate::autosave::jittered_ms(st.autosave_interval))
        .execute(&mut *pre_tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    }

    // A save builds on the previous restore point: the node uploads only what changed, and the
    // new manifest keeps pointing at the previous packs, which stay pinned while the save is in
    // flight.
    let allowed_prev_packs: BTreeSet<Uuid> = if let Some(rp_id) = prev_rp {
        let inherited: Option<Vec<Uuid>> =
            sqlx::query_scalar("SELECT referenced_pack_ids FROM restore_points WHERE id = $1")
                .bind(rp_id)
                .fetch_optional(&mut *pre_tx)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        let inherited = inherited.unwrap_or_default();
        pin_packs_tx(&mut pre_tx, "snapshot_inflight", snap_id, &inherited).await.map_err(|e| {
            api_err_host(StatusCode::CONFLICT, "the Sandbox's saved data changed meanwhile; try again", e)
        })?;
        inherited.into_iter().collect()
    } else {
        BTreeSet::new()
    };

    let alloc_pack = allocate_pack_tx(
        &mut pre_tx,
        &st.master_keys,
        target_pack_id,
        &nid,
        disk_gib,
        Some((sandbox_id, disk_gen, snap_id)),
    )
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let alloc_manifest = allocate_manifest_tx(
        &mut pre_tx,
        &st.master_keys,
        target_rp_id,
        &nid,
        disk_gib,
        Some((sandbox_id, disk_gen, snap_id)),
    )
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    pin_packs_tx(&mut pre_tx, "snapshot_inflight", snap_id, &[target_pack_id])
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    // The node downloads the previous manifest during the save: GC keeps it while this
    // allocation is open, even if the Sandbox moves to a newer restore point meanwhile.
    sqlx::query("UPDATE allocated_manifests SET builds_on_manifest_id = $2 WHERE id = $1")
        .bind(target_rp_id)
        .bind(prev_rp)
        .execute(&mut *pre_tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    pre_tx
        .commit()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    // Run manifest ref fetch + Snapshot RPC + S3 verification + commit
    // ALL inside a detached `tokio::spawn` immediately after `pre_tx.commit()` so
    // caller disconnect NEVER strands `snapshot_inflight` pins!
    let nid_bg = nid.clone();
    let expected_prefix = alloc_pack.s3_prefix.clone();
    let chunks_per_object = alloc_pack.chunks_per_object;
    let st_bg = st.clone();
    tokio::spawn(async move {
        let release_inflight = || {
            let st_r = st_bg.clone();
            async move {
                if let Ok(mut rel_tx) = st_r.db.begin().await {
                    let _ = lock_shared_cluster_tx(&mut rel_tx).await;
                    let _ = release_owner_refs_tx(&mut rel_tx, "snapshot_inflight", snap_id).await;
                    let _ = mark_pack_retired_tx(&mut rel_tx, target_pack_id).await;
                    let _ = mark_manifest_abandoned_tx(&mut rel_tx, target_rp_id).await;
                    let _ = rel_tx.commit().await;
                }
            }
        };

        let prev_manifest = if let Some(rp_id) = prev_rp {
            match st_bg.fetch_restore_manifest_ref(rp_id).await {
                Ok(m_ref) => Some(m_ref),
                Err(e) => {
                    release_inflight().await;
                    return Err(api_err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("load prev manifest ref {rp_id}: {e}"),
                    ));
                }
            }
        } else {
            None
        };

        let node_req = NodeSnapshotReq {
            sandbox_id,
            snapshot_id: snap_id,
            autosave,
            generation: disk_gen,
            authoritative_generation: auth_gen,
            cluster_epoch: snap_cluster_epoch,
            barrier_token: Some(snap_barrier_token),
            base_version: base.version.clone(),
            base_sha256: base.sha256_hex(),
            prev_manifest: prev_manifest.clone(),
            prev_restore_point_id: prev_rp,
            target_restore_point_id: target_rp_id,
            target_manifest_key_hex: alloc_manifest.key_hex.to_string(),
            target_pack_id,
            target_pack_key_hex: alloc_pack.key_hex.to_string(),
            target_pack_chunks_per_object: alloc_pack.chunks_per_object,
            current_as_of,
        };

        let rpc_res = st_bg
            .post_save::<_, NodeSnapshotResp>(
                &nid_bg,
                if stopped { "/internal/v1/sandboxes/save-stopped" } else { "/internal/v1/sandboxes/snapshot" },
                &node_req,
            )
            .await;

        let node_resp = match rpc_res {
            Ok(r) => r,
            Err(e) => {
                release_inflight().await;
                // A node that refuses or cancels a background save has not failed to save.
                let refused = matches!(
                    e,
                    RpcError::HttpStatus { status: StatusCode::CONFLICT, .. }
                );
                return Err(api_err(
                    if background && refused {
                        StatusCode::CONFLICT
                    } else {
                        StatusCode::BAD_GATEWAY
                    },
                    format!("node snapshot failed: {e}"),
                ));
            }
        };

        if !node_resp.ok {
            release_inflight().await;
            return Err(api_err(
                StatusCode::BAD_GATEWAY,
                "node snapshot returned ok=false",
            ));
        }

        let uploaded_bytes = node_resp.new_pack_stats.as_ref().map_or(0, |p| p.packed_bytes);
        let outcome = |restore_point_id, new_pack_id| SaveOutcome {
            op_id: snap_id,
            restore_point_id,
            new_pack_id,
            captured_at: node_resp.captured_at,
            pause_ms: node_resp.pause_ms,
            rounds: node_resp.rounds,
            staged_bytes: node_resp.staged_bytes,
            queued_ms: node_resp.queued_ms,
            compared: node_resp.compared,
            changed_bytes: node_resp.changed_bytes,
            uploaded_bytes,
            upload_ms: node_resp.upload_ms,
            node_ms: node_resp.node_ms,
            incremental: node_resp.incremental,
        };

        if stopped && node_resp.unchanged {
            // The stopped disk equals the Sandbox's restore point: it was never ahead.
            let committed = async {
                let mut tx = st_bg.db.begin().await?;
                lock_shared_cluster_tx(&mut tx).await.map_err(|e| sqlx::Error::Protocol(format!("{e:#}")))?;
                let unmoved =
                    lock_unmoved_disk_tx(&mut tx, sandbox_id, auth_epoch, auth_gen, &state, prev_rp, disk_gen, &nid_bg)
                        .await?;
                if unmoved {
                    settle_saved_disk_tx(&mut tx, sandbox_id, disk_gen).await?;
                }
                tx.commit().await?;
                Ok::<_, sqlx::Error>(unmoved)
            }
            .await;
            release_inflight().await;
            return match committed {
                Ok(true) => Ok(outcome(None, None)),
                Ok(false) => Err(api_err(StatusCode::CONFLICT, "save superseded before commit")),
                Err(e) => Err(api_err(StatusCode::INTERNAL_SERVER_ERROR, e)),
            };
        }

        if autosave && node_resp.unchanged {
            // Nothing differs from the restore point the save started from: no restore point is
            // created, and the Sandbox counts as saved up to the capture time as long as that
            // restore point is still its current one.
            if let Ok(mut tx) = st_bg.db.begin().await {
                let _ = lock_shared_cluster_tx(&mut tx).await;
                let _ = sqlx::query(
                    "UPDATE sandboxes
                     SET autosave_checked_at = GREATEST(COALESCE(autosave_checked_at, $5), $5)
                     WHERE id = $1 AND authoritative_epoch = $2 AND authoritative_generation = $3
                       AND state = 'Running' AND restore_point_id IS NOT DISTINCT FROM $4",
                )
                .bind(sandbox_id)
                .bind(auth_epoch)
                .bind(auth_gen)
                .bind(prev_rp)
                .bind(node_resp.captured_at)
                .execute(&mut *tx)
                .await;
                let _ = tx.commit().await;
            }
            release_inflight().await;
            return Ok(outcome(None, None));
        }

        let Some(ref manifest_stats) = node_resp.manifest_stats else {
            release_inflight().await;
            return Err(api_err(
                StatusCode::BAD_GATEWAY,
                "node snapshot returned no manifest_stats",
            ));
        };

        // Decision 3: Control independently verifies pack objects AND downloads,
        // verifies SHA-256 + AEAD + bounded-decompresses the S3 manifest BEFORE Postgres commit!
        let verified = st_bg
            .verify_upload(
                target_pack_id,
                &expected_prefix,
                chunks_per_object,
                node_resp.new_pack_stats.as_ref(),
                &alloc_manifest,
                manifest_stats,
                &base,
                disk_gib,
                run_disk_gib.map_or(0, gib_bytes),
                prev_manifest.as_ref(),
                background,
            )
            .await;
        let upload = match verified {
            Ok(v) => v,
            Err(e) => {
                release_inflight().await;
                return Err(api_err(
                    StatusCode::BAD_GATEWAY,
                    format!("snapshot upload verification failed: {e:#}"),
                ));
            }
        };

        // ADR 0011 Decision 4 Lock Order: Tier 0 shared -> Tier 3 `sandboxes` -> Tier 6 `activations` -> Tier 7 `packs`.
        let commit_res: Result<Uuid, ApiErr> = async {
            let mut tx = st_bg
                .db
                .begin()
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
            lock_shared_cluster_tx(&mut tx)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            let unmoved = if stopped {
                lock_unmoved_disk_tx(&mut tx, sandbox_id, auth_epoch, auth_gen, &state, prev_rp, disk_gen, &nid_bg).await
            } else {
                lock_unmoved_tx(&mut tx, sandbox_id, auth_epoch, auth_gen, "Running", prev_rp).await
            }
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            let still_live_running: bool = sqlx::query_scalar(
                "SELECT EXISTS(
                     SELECT 1 FROM activations
                     WHERE sandbox_id = $1 AND cluster_epoch = $2 AND generation = $3
                       AND node_id = $4 AND phase = 'Running' AND ended_at IS NULL
                 )",
            )
            .bind(sandbox_id)
            .bind(auth_epoch)
            .bind(auth_gen)
            .bind(&nid_bg)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            // The Sandbox's restore point moves forward only for the disk the save was taken
            // from, and only if nothing newer was committed meanwhile. A running save also
            // needs its activation to be live still.
            let advance = unmoved && (stopped || still_live_running);
            if background && !advance {
                return Err(api_err(
                    StatusCode::CONFLICT,
                    "save superseded before commit",
                ));
            }

            let inflight_and_sbx_packs: Vec<Uuid> = sqlx::query_scalar(
                "SELECT DISTINCT pack_id FROM pack_references
                 WHERE (owner_kind = 'snapshot_inflight' AND owner_id = $1)
                    OR (owner_kind = 'sandbox' AND owner_id = $2)",
            )
            .bind(snap_id)
            .bind(sandbox_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
            let mut tx_all_packs: BTreeSet<Uuid> = inflight_and_sbx_packs.into_iter().collect();
            tx_all_packs.insert(target_pack_id);
            tx_all_packs.extend(upload.manifest.pack_ids());
            let tx_all_vec: Vec<Uuid> = tx_all_packs.into_iter().collect();
            let _ = crate::state::lock_packs_ordered_tx(&mut tx, &tx_all_vec)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            let committed_pack = node_resp
                .new_pack_stats
                .as_ref()
                .map(|stats| (target_pack_id, expected_prefix.as_str(), stats));

            let max_disk_bytes = gib_bytes(disk_gib);
            // A Snapshot owns its restore point; any other save's belongs to the Sandbox alone.
            let (owner_kind, owner_id) = if background {
                ("sandbox", sandbox_id)
            } else {
                ("snapshot", snap_id)
            };
            let rp_id = record_restore_point_tx(
                &mut tx,
                target_rp_id,
                owner_kind,
                owner_id,
                sandbox_id,
                disk_gen,
                &base,
                Some(max_disk_bytes),
                node_resp.captured_at,
                &upload,
                &alloc_manifest,
                committed_pack,
                Some(&allowed_prev_packs),
            )
            .await
            .map_err(|e| {
                api_err(
                    StatusCode::BAD_GATEWAY,
                    format!("invalid snapshot manifest/stats: {e}"),
                )
            })?;

            if node_resp.new_pack_stats.is_none() {
                let _ = mark_pack_retired_tx(&mut tx, target_pack_id).await;
            }
            release_owner_refs_tx(&mut tx, "snapshot_inflight", snap_id)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

            if advance {
                if !background {
                    let mut sb_allowed = allowed_prev_packs.clone();
                    if node_resp.new_pack_stats.is_some() {
                        sb_allowed.insert(target_pack_id);
                    }
                    let _ = record_restore_point_tx(
                        &mut tx,
                        rp_id,
                        "sandbox",
                        sandbox_id,
                        sandbox_id,
                        auth_gen,
                        &base,
                        Some(max_disk_bytes),
                        node_resp.captured_at,
                        &upload,
                        &alloc_manifest,
                        None,
                        Some(&sb_allowed),
                    )
                    .await
                    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                }
                // A stopped disk that is saved is no longer ahead of storage.
                sqlx::query(
                    "UPDATE sandboxes
                     SET restore_point_id = $2,
                         save_status = 'current',
                         autosave_checked_at = $3,
                         local_ahead_of_s3 = CASE WHEN $4 THEN false ELSE local_ahead_of_s3 END,
                         local_ahead_generation = CASE WHEN $4 THEN NULL ELSE local_ahead_generation END,
                         updated_at = now()
                     WHERE id = $1",
                )
                .bind(sandbox_id)
                .bind(rp_id)
                .bind(node_resp.captured_at)
                .bind(stopped)
                .execute(&mut *tx)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                if stopped {
                    settle_saved_disk_tx(&mut tx, sandbox_id, disk_gen)
                        .await
                        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                }
            }

            if !background {
                let disk_bytes = upload.manifest.disk_bytes() as i64;
                sqlx::query(
                    "INSERT INTO snapshots(id, organization_id, source_sandbox_id, base_version, disk_bytes, restore_point_id, state)
                     VALUES ($1, (SELECT organization_id FROM sandboxes WHERE id = $2), $2, $3, $4, $5, 'Completed')",
                )
                .bind(snap_id)
                .bind(sandbox_id)
                .bind(&base.version)
                .bind(disk_bytes)
                .bind(rp_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
            }

            tx.commit()
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
            Ok(rp_id)
        }
        .await;

        let rp_id = match commit_res {
            Ok(v) => v,
            Err(err) => {
                release_inflight().await;
                return Err(err);
            }
        };

        let new_pack = node_resp.new_pack_stats.as_ref().map(|_| target_pack_id);
        Ok(outcome(Some(rp_id), new_pack))
    })
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
}

/// Locks the Sandbox's row and tells whether a save taken from it still describes it: it is in
/// the same state on the same `(epoch, generation)` and on the same restore point as when the
/// save began. Every Start, even one that fails, raises the generation, a database restore
/// raises the epoch, and a save committed meanwhile moves the restore point.
/// Like `lock_unmoved_tx` for a disk no VM runs on: also the disk the save was taken from is
/// still the one ahead of storage on that node, no activation is open, and the node is still
/// trusted. A fence-confirm, a quarantine on rejoin or a revocation in the meantime makes the
/// save count for nothing.
#[allow(clippy::too_many_arguments)]
async fn lock_unmoved_disk_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    sandbox_id: Uuid,
    epoch: i64,
    generation: i64,
    state: &str,
    restore_point: Option<Uuid>,
    disk_generation: i64,
    node_id: &str,
) -> Result<bool, sqlx::Error> {
    // Tier 2 before Tier 3: a revocation or rejoin of the node waits for this commit, or this
    // commit sees it.
    sqlx::query("SELECT id FROM nodes WHERE id = $1 FOR NO KEY UPDATE").bind(node_id).execute(&mut **tx).await?;
    sqlx::query_scalar(&format!(
        "SELECT s.authoritative_epoch = $2 AND s.authoritative_generation = $3 AND s.state = $4
                AND s.restore_point_id IS NOT DISTINCT FROM $5
                AND s.local_ahead_generation = $6 AND s.node_id = $7 AND {}
                AND EXISTS (SELECT 1 FROM nodes n WHERE n.id = s.node_id AND n.revoked_at IS NULL
                                AND n.status <> 'fenced' AND NOT n.rejoin_quarantine_pending)
         FROM sandboxes s WHERE s.id = $1 FOR UPDATE",
        crate::save_retry::AHEAD_AT_REST
    ))
    .bind(sandbox_id)
    .bind(epoch)
    .bind(generation)
    .bind(state)
    .bind(restore_point)
    .bind(disk_generation)
    .bind(node_id)
    .fetch_one(&mut **tx)
    .await
}

/// A disk no VM runs on is saved: the Sandbox is `Stopped` and its retries start over. One
/// that was `Lost` says that its VM was lost, unless the disk is from a run a requested, idle or shutdown
/// Stop ended (one the node could not confirm, or one whose Final upload failed before a Start
/// that never ran): that Stop's reason stays. A run starts with no reason (`NULL`), so a Stop
/// the node began itself leaves none. The caller holds the row (`lock_unmoved_disk_tx`).
async fn settle_saved_disk_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    sandbox_id: Uuid,
    disk_generation: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE sandboxes
         SET stop_reason = CASE
                 WHEN state = 'Lost' AND (stop_reason IS NULL OR NOT EXISTS (
                     SELECT 1 FROM activations a
                     WHERE a.sandbox_id = sandboxes.id AND a.cluster_epoch = sandboxes.authoritative_epoch
                       AND a.generation = (SELECT max(b.generation) FROM activations b
                                           WHERE b.sandbox_id = sandboxes.id AND b.cluster_epoch = sandboxes.authoritative_epoch
                                             AND b.generation <= $2 AND b.phase IN ('Running', 'Stopping'))
                       AND a.end_reason IN ('stopped', 'idle', 'server_shutdown', 'stop_unconfirmed')))
                 THEN 'vm_lost'
                 ELSE stop_reason
             END,
             state = 'Stopped',
             recovery_state = NULL,
             vsock_socket = NULL,
             ssh_connected = false,
             save_status = 'current',
             local_ahead_of_s3 = false,
             local_ahead_generation = NULL,
             save_retry_attempts = 0,
             save_retry_next_at = NULL,
             save_retry_error = NULL,
             updated_at = now()
         WHERE id = $1",
    )
    .bind(sandbox_id)
    .bind(disk_generation)
    .execute(&mut **tx)
    .await
    .map(drop)
}

async fn lock_unmoved_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    sandbox_id: Uuid,
    epoch: i64,
    generation: i64,
    state: &str,
    restore_point: Option<Uuid>,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT authoritative_epoch = $2 AND authoritative_generation = $3 AND state = $4
                AND restore_point_id IS NOT DISTINCT FROM $5
         FROM sandboxes WHERE id = $1 FOR UPDATE",
    )
    .bind(sandbox_id)
    .bind(epoch)
    .bind(generation)
    .bind(state)
    .bind(restore_point)
    .fetch_one(&mut **tx)
    .await
}

/// A deleted Snapshot.
#[derive(utoipa::ToSchema)]
pub struct Deleted {
    pub id: Uuid,
    /// Always `Deleted`.
    pub state: SnapshotState,
    /// Whether the deletion is in the WAL archive, off this server. Null: the database is not
    /// archived.
    #[schema(required = true)]
    pub durable_off_server: Option<bool>,
}

#[utoipa::path(
    delete,
    path = "/v1/snapshots/{id}",
    operation_id = "delete_snapshot",
    summary = "Deletes a Snapshot. Sandboxes made from it keep their data.",
    tag = "Snapshots",
    params(("id" = Uuid, Path, description = "Snapshot id")),
    responses(
        (status = 200, description = "The Snapshot is deleted, or was already.", body = Deleted),
        (status = 404, description = "No Snapshot with this id in the caller's organization.", body = crate::state::ErrorBody),
    ),
)]
pub async fn api_delete_snapshot(
    State(st): State<ControlState>,
    OwnedSnapshot(snap_id): OwnedSnapshot,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let mut tx = st
        .db
        .begin()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    lock_shared_cluster_tx(&mut tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let state: String =
        sqlx::query_scalar("SELECT state FROM snapshots WHERE id = $1 FOR UPDATE")
            .bind(snap_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
            .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "snapshot not found"))?;

    let deleted = |durable: OffServer| {
        Json(serde_json::json!({ "id": snap_id, "state": "Deleted", "durable_off_server": durable.json() }))
    };
    if state == "Deleted" {
        tx.commit().await.ok();
        return Ok(deleted(st.wal_archive.wait_archived(&st.db).await));
    }

    release_owner_refs_tx(&mut tx, "snapshot", snap_id)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    sqlx::query("UPDATE snapshots SET state = 'Deleted' WHERE id = $1")
        .bind(snap_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    tx.commit()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    Ok(deleted(st.wal_archive.wait_archived(&st.db).await))
}

/// The shipped schedule takes a full backup every day (`deploy/systemd/ortam-backup-full.timer`);
/// a last report older than this, a day and two hours, is late.
pub const BACKUP_LATE_AFTER_SECS: i64 = 26 * 3600;
/// It keeps seven, so the oldest kept backup is up to 7 days old, about 8 after one full that
/// failed (the window docs/operations/capacity.md plans the bucket with). Older than this, the
/// bucket keeps more unused objects than planned.
pub const OLDEST_BACKUP_ALERT_SECS: i64 = 8 * 24 * 3600;

/// What the backup job last reported, and what GC may delete because of it.
pub struct BackupHorizon {
    pub last_backup_ok_at: Option<chrono::DateTime<chrono::Utc>>,
    pub last_backup_age_secs: Option<i64>,
    pub oldest_backup_started_at: Option<chrono::DateTime<chrono::Utc>>,
    pub oldest_backup_age_secs: Option<i64>,
    /// GC deletes only what has been unreferenced since before this moment. `None`: paused.
    pub delete_unreferenced_before: Option<chrono::DateTime<chrono::Utc>>,
    pub gc_paused_reason: Option<&'static str>,
}

/// GC may delete only what no retained backup references (ADR 0012). Every restore ends at a
/// database state from after the oldest retained backup was started, so an object that has
/// been unreferenced since before that start is unreferenced in all of them. Retention by
/// count, by age or by hand all come down to that one reported time. GC also waits
/// `gc_grace_secs`. Without a recent report the time may be out of date (a backup the job
/// could not report might have expired others), so destructive GC pauses.
pub async fn backup_horizon<'e, E>(exec: E, max_age_secs: i64, gc_grace_secs: i64) -> Result<BackupHorizon, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    type Time = Option<chrono::DateTime<chrono::Utc>>;
    type Secs = Option<i64>;
    let (last_backup_ok_at, last_age, oldest_backup_started_at, oldest_age, recent, before): (Time, Secs, Time, Secs, Option<bool>, Time) =
        sqlx::query_as(
            "SELECT last_backup_ok_at, extract(epoch FROM now() - last_backup_ok_at)::bigint,
                    oldest_backup_started_at, extract(epoch FROM now() - oldest_backup_started_at)::bigint,
                    last_backup_ok_at >= now() - ($1::bigint * interval '1 second'),
                    LEAST(oldest_backup_started_at, now() - ($2::bigint * interval '1 second'))
             FROM cluster_state WHERE id = 1",
        )
        .bind(max_age_secs)
        .bind(gc_grace_secs)
        .fetch_one(exec)
        .await?;
    // Null without a report; never below zero, on the database's clock.
    let (last_backup_age_secs, oldest_backup_age_secs) = (last_age.map(|a| a.max(0)), oldest_age.map(|a| a.max(0)));
    let gc_paused_reason = match (recent, oldest_backup_started_at) {
        (None, _) | (_, None) => Some("no_backup_reported"),
        (Some(false), _) => Some("last_backup_too_old"),
        (Some(true), Some(_)) => None,
    };
    Ok(BackupHorizon {
        last_backup_ok_at,
        last_backup_age_secs,
        oldest_backup_started_at,
        oldest_backup_age_secs,
        delete_unreferenced_before: before.filter(|_| gc_paused_reason.is_none()),
        gc_paused_reason,
    })
}

impl BackupHorizon {
    /// No backup reported, the last report older than the schedule allows, or so old that
    /// garbage collection pauses.
    pub fn late(&self) -> bool {
        self.gc_paused_reason.is_some() || self.last_backup_age_secs.is_none_or(|age| age > BACKUP_LATE_AFTER_SECS)
    }

    /// The oldest kept backup is older than the bucket is planned for.
    pub fn oldest_too_old(&self) -> bool {
        self.oldest_backup_age_secs.is_some_and(|age| age > OLDEST_BACKUP_ALERT_SECS)
    }
}

/// Packs one pass deletes at most, of each class (committed packs, abandoned allocations).
const PASS_PACKS: usize = 256;
/// Objects of packs one pass deletes at most, of each class: when it takes them, as their rows
/// count them (`object_count`, at least one), at most a quarter of it for retries; while it
/// deletes them, as their listings show them, again this much for fresh packs and a quarter for
/// retries (so up to 2,500). Each class takes one fresh pack and one retry whatever their size,
/// and packs whose listings are under way when a bound is reached are deleted too.
const PASS_KEYS: i64 = 2_000;
/// Manifests one pass deletes at most, of each class.
const PASS_MANIFESTS: usize = 1_000;
/// Rows whose deletion failed before take at most this share (1/4) of each bound, so rows that
/// keep failing never stop the others.
const RETRY_SHARE: usize = 4;
/// Listings GC has under way at once, of the store client's 48 background request turns. Its
/// DeleteObjects go one at a time: RustFS works through them one after another (about 55 keys
/// a second however many are sent at once, measured), so more at once only makes each slower.
const LISTS_IN_FLIGHT: usize = 4;
/// Rows one pruning step looks at, each step in a transaction of its own, and the steps of a
/// full pass per table at most.
const PRUNE_CHUNK: i64 = 5_000;
const PRUNE_CHUNKS: usize = 20;

/// The two kinds of row GC deletes, each with bounds of its own so neither holds up the other.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Class {
    Committed,
    /// Uploads that were never committed, retired.
    Abandoned,
}

/// A pack a pass deletes.
#[derive(Clone, Debug)]
struct PackWork {
    id: Uuid,
    class: Class,
    /// Failed before (not fresh).
    retry: bool,
    /// Fresh, claimed by a pass that ended before trying it.
    claimed_before: bool,
    /// For a retry, when it became due again (seconds since the epoch): retries go oldest first,
    /// across classes.
    due: f64,
    s3_prefix: String,
    object_count: i32,
    /// Its objects as its row counts them, at least one.
    keys: i64,
}

/// The first rows of `rows` whose keys stay within `budget`, and whether any were left out.
/// With `at_least_one`, the first row is taken whatever its size.
fn within_keys(rows: Vec<PackWork>, budget: i64, at_least_one: bool) -> (Vec<PackWork>, bool) {
    let mut kept = Vec::new();
    let mut keys = 0;
    let total = rows.len();
    for row in rows {
        if keys + row.keys > budget && !(at_least_one && kept.is_empty()) {
            break;
        }
        keys += row.keys;
        kept.push(row);
    }
    let cut = kept.len() < total;
    (kept, cut)
}

/// `a` and `b` taken in turn.
fn interleave<T>(a: Vec<T>, b: Vec<T>) -> Vec<T> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    let (mut a, mut b) = (a.into_iter(), b.into_iter());
    loop {
        match (a.next(), b.next()) {
            (None, None) => return out,
            (x, y) => out.extend(x.into_iter().chain(y)),
        }
    }
}

/// What a pass takes of one class: rows to try again and fresh rows, and whether its bounds
/// left due rows for another pass.
struct Taken<T> {
    retries: Vec<T>,
    fresh: Vec<T>,
    more: bool,
}

/// Picks the packs of `class` one pass deletes, in the claim transaction. Retries: packs
/// `deleting` that failed before and are due again (a quarter of the bounds, at least one).
/// Fresh: packs `deleting` not tried yet (claimed by a pass that ended first) or, when there are
/// none, due packs claimed now, which become `deleting` and not tried yet, in what the bounds
/// leave (at least one).
async fn take_packs(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    class: Class,
    delete_before: DateTime<Utc>,
    link_ttl_secs: i64,
) -> Result<Taken<PackWork>, sqlx::Error> {
    type Row = (Uuid, String, i32, f64);
    let row = |retry: bool| {
        move |(id, s3_prefix, object_count, due): Row| PackWork {
            id,
            class,
            retry,
            claimed_before: false,
            due,
            s3_prefix,
            object_count,
            keys: object_count.max(1).into(),
        }
    };
    let committed = class == Class::Committed;
    // One statement per class, so each walks its own index.
    let deleting = |retries: bool| match (committed, retries) {
        (true, true) => "SELECT id, s3_prefix, object_count, extract(epoch FROM gc_next_attempt_at)::float8 FROM packs
             WHERE gc_state = 'deleting' AND committed_at IS NOT NULL
               AND gc_next_attempt_at > '-infinity' AND gc_next_attempt_at <= now()
             ORDER BY gc_next_attempt_at ASC, id ASC LIMIT $1 FOR UPDATE SKIP LOCKED",
        (false, true) => "SELECT id, s3_prefix, object_count, extract(epoch FROM gc_next_attempt_at)::float8 FROM packs
             WHERE gc_state = 'deleting' AND committed_at IS NULL
               AND gc_next_attempt_at > '-infinity' AND gc_next_attempt_at <= now()
             ORDER BY gc_next_attempt_at ASC, id ASC LIMIT $1 FOR UPDATE SKIP LOCKED",
        (true, false) => "SELECT id, s3_prefix, object_count, 0::float8 FROM packs
             WHERE gc_state = 'deleting' AND committed_at IS NOT NULL AND gc_next_attempt_at = '-infinity'
             ORDER BY id ASC LIMIT $1 FOR UPDATE SKIP LOCKED",
        (false, false) => "SELECT id, s3_prefix, object_count, 0::float8 FROM packs
             WHERE gc_state = 'deleting' AND committed_at IS NULL AND gc_next_attempt_at = '-infinity'
             ORDER BY id ASC LIMIT $1 FOR UPDATE SKIP LOCKED",
    };
    let retry_limit = PASS_PACKS / RETRY_SHARE;
    let retries: Vec<Row> = sqlx::query_as(deleting(true)).bind(retry_limit as i64).fetch_all(&mut **tx).await?;
    let mut more = retries.len() == retry_limit;
    let (retries, cut) = within_keys(retries.into_iter().map(row(true)).collect(), PASS_KEYS / RETRY_SHARE as i64, true);
    more |= cut;

    let fresh_limit = PASS_PACKS - retries.len();
    let mut fresh: Vec<Row> = sqlx::query_as(deleting(false)).bind(fresh_limit as i64).fetch_all(&mut **tx).await?;
    // While rows claimed before are left, none are claimed: each pass then finishes or fails at
    // least the first of them (they go alone), so the rows left drain and none claimed later
    // goes before them.
    more |= !fresh.is_empty();
    let claim_limit = if fresh.is_empty() { fresh_limit } else { 0 };
    let due: Vec<Row> = if claim_limit == 0 {
        Vec::new()
    } else {
        sqlx::query_as(if committed {
            "SELECT p.id, p.s3_prefix, p.object_count, 0::float8
             FROM packs p
             WHERE p.gc_state = 'live'
               AND p.deleted_at IS NULL
               AND p.committed_at IS NOT NULL
               AND p.unreferenced_at IS NOT NULL
               AND p.unreferenced_seen_at < $1
               AND NOT EXISTS (SELECT 1 FROM pack_references pr WHERE pr.pack_id = p.id)
               AND NOT EXISTS (
                   SELECT 1 FROM restore_points rp
                   WHERE rp.referenced_pack_ids @> ARRAY[p.id]
                     AND (
                         EXISTS (SELECT 1 FROM sandboxes s WHERE s.restore_point_id = rp.id AND s.state <> 'Deleted')
                         OR EXISTS (SELECT 1 FROM snapshots sn WHERE sn.restore_point_id = rp.id AND sn.state = 'Completed')
                     )
               )
             ORDER BY p.unreferenced_seen_at ASC, p.id ASC
             LIMIT $3 FOR UPDATE SKIP LOCKED"
        } else {
            "SELECT p.id, p.s3_prefix, p.object_count, 0::float8
             FROM packs p
             WHERE p.gc_state = 'live'
               AND p.deleted_at IS NULL
               AND p.committed_at IS NULL
               AND p.retired_at IS NOT NULL
               AND p.retired_at <= now() - ($2::bigint * interval '1 second')
               AND NOT EXISTS (SELECT 1 FROM pack_references pr WHERE pr.pack_id = p.id)
               AND NOT EXISTS (
                   SELECT 1 FROM cluster_state cs
                   WHERE p.retired_at <= cs.restored_at
                     AND cs.restored_at >= $1
               )
             ORDER BY p.retired_at ASC, p.id ASC
             LIMIT $3 FOR UPDATE SKIP LOCKED"
        })
        .bind(delete_before)
        .bind(link_ttl_secs)
        .bind(claim_limit as i64)
        .fetch_all(&mut **tx)
        .await?
    };
    more |= fresh.len() + due.len() == fresh_limit;
    let untried = fresh.len();
    fresh.extend(due);
    // At most a quarter of the keys went to retries, unless one retry alone is larger.
    let spent: i64 = retries.iter().map(|p| p.keys).sum::<i64>().min(PASS_KEYS / RETRY_SHARE as i64);
    let (mut fresh, cut) = within_keys(fresh.into_iter().map(row(false)).collect(), PASS_KEYS - spent, true);
    more |= cut;
    for pack in fresh.iter_mut().take(untried) {
        pack.claimed_before = true;
    }
    let claim: Vec<Uuid> = fresh.iter().skip(untried).map(|p| p.id).collect();
    let claimed: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE packs p
         SET gc_state = 'deleting', gc_next_attempt_at = '-infinity'
         WHERE p.id = ANY($1)
           AND p.gc_state = 'live'
           AND NOT EXISTS (SELECT 1 FROM pack_references pr WHERE pr.pack_id = p.id)
         RETURNING p.id",
    )
    .bind(&claim)
    .fetch_all(&mut **tx)
    .await?;
    let mut i = 0;
    fresh.retain(|p| {
        i += 1;
        i <= untried || claimed.contains(&p.id)
    });
    Ok(Taken { retries, fresh, more })
}

/// [`take_packs`] for manifests: their ids and object keys.
async fn take_manifests(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    class: Class,
    delete_before: DateTime<Utc>,
    link_ttl_secs: i64,
) -> Result<Taken<(Uuid, String)>, sqlx::Error> {
    let committed = class == Class::Committed;
    let deleting = |retries: bool| match (committed, retries) {
        (true, true) => "SELECT id, s3_key FROM allocated_manifests
             WHERE gc_state = 'deleting' AND committed_at IS NOT NULL
               AND gc_next_attempt_at > '-infinity' AND gc_next_attempt_at <= now()
             ORDER BY gc_next_attempt_at ASC, id ASC LIMIT $1 FOR UPDATE SKIP LOCKED",
        (false, true) => "SELECT id, s3_key FROM allocated_manifests
             WHERE gc_state = 'deleting' AND committed_at IS NULL
               AND gc_next_attempt_at > '-infinity' AND gc_next_attempt_at <= now()
             ORDER BY gc_next_attempt_at ASC, id ASC LIMIT $1 FOR UPDATE SKIP LOCKED",
        (true, false) => "SELECT id, s3_key FROM allocated_manifests
             WHERE gc_state = 'deleting' AND committed_at IS NOT NULL AND gc_next_attempt_at = '-infinity'
             ORDER BY id ASC LIMIT $1 FOR UPDATE SKIP LOCKED",
        (false, false) => "SELECT id, s3_key FROM allocated_manifests
             WHERE gc_state = 'deleting' AND committed_at IS NULL AND gc_next_attempt_at = '-infinity'
             ORDER BY id ASC LIMIT $1 FOR UPDATE SKIP LOCKED",
    };
    let retry_limit = PASS_MANIFESTS / RETRY_SHARE;
    let retries: Vec<(Uuid, String)> = sqlx::query_as(deleting(true)).bind(retry_limit as i64).fetch_all(&mut **tx).await?;
    let mut more = retries.len() == retry_limit;

    let fresh_limit = PASS_MANIFESTS - retries.len();
    let mut fresh: Vec<(Uuid, String)> = sqlx::query_as(deleting(false)).bind(fresh_limit as i64).fetch_all(&mut **tx).await?;
    let claim_limit = fresh_limit - fresh.len();
    let due: Vec<Uuid> = if claim_limit == 0 {
        Vec::new()
    } else {
        sqlx::query_scalar(if committed {
            "SELECT am.id
             FROM allocated_manifests am
             WHERE am.gc_state = 'live'
               AND am.deleted_at IS NULL
               AND am.committed_at IS NOT NULL
               AND am.unreferenced_at IS NOT NULL
               AND am.unreferenced_at < $1
               AND NOT EXISTS (SELECT 1 FROM sandboxes s WHERE s.restore_point_id = am.id AND s.state <> 'Deleted')
               AND NOT EXISTS (SELECT 1 FROM snapshots sn WHERE sn.restore_point_id = am.id AND sn.state = 'Completed')
               -- Only the manifests an operation in flight actually reads are kept: the
               -- one an open save builds on, and the restore point of a Sandbox that is
               -- starting, stopping or being promoted.
               AND NOT EXISTS (
                   SELECT 1 FROM allocated_manifests op
                   WHERE op.builds_on_manifest_id = am.id
                     AND op.committed_at IS NULL AND op.retired_at IS NULL
               )
               AND NOT EXISTS (
                   SELECT 1 FROM activations a
                   JOIN sandboxes s ON s.id = a.sandbox_id
                   WHERE s.restore_point_id = am.id
                     AND a.phase IN ('Starting', 'Stopping', 'Promoting')
                     AND a.ended_at IS NULL
               )
             ORDER BY am.unreferenced_at ASC, am.id ASC
             LIMIT $3 FOR UPDATE SKIP LOCKED"
        } else {
            "SELECT am.id
             FROM allocated_manifests am
             WHERE am.gc_state = 'live'
               AND am.deleted_at IS NULL
               AND am.committed_at IS NULL
               AND am.retired_at IS NOT NULL
               AND am.retired_at <= now() - ($2::bigint * interval '1 second')
               AND NOT EXISTS (
                   SELECT 1 FROM cluster_state cs
                   WHERE am.retired_at <= cs.restored_at
                     AND cs.restored_at >= $1
               )
             ORDER BY am.retired_at ASC, am.id ASC
             LIMIT $3 FOR UPDATE SKIP LOCKED"
        })
        .bind(delete_before)
        .bind(link_ttl_secs)
        .bind(claim_limit as i64)
        .fetch_all(&mut **tx)
        .await?
    };
    more |= fresh.len() + due.len() == fresh_limit;
    let claimed: Vec<(Uuid, String)> = sqlx::query_as(
        "UPDATE allocated_manifests
         SET gc_state = 'deleting', gc_next_attempt_at = '-infinity'
         WHERE id = ANY($1) AND gc_state = 'live'
         RETURNING id, s3_key",
    )
    .bind(&due)
    .fetch_all(&mut **tx)
    .await?;
    fresh.extend(claimed);
    Ok(Taken { retries, fresh, more })
}

/// What became of the rows a pass set out to delete.
#[derive(Debug, Default, PartialEq)]
struct Outcome {
    /// Every object confirmed deleted.
    done: Vec<Uuid>,
    /// Tried, and not every object confirmed deleted: tried again after a wait.
    failed: Vec<Uuid>,
    /// Not tried (storage failed first, or a class reached its bound): left as they were.
    untried: Vec<Uuid>,
}

/// One DeleteObjects of `keys`: the keys not confirmed deleted, or `None` when the request
/// failed as a whole.
async fn refused_keys(store: &dyn BlobStore, keys: &[String]) -> Option<BTreeSet<String>> {
    match store.delete_batch(keys).await {
        Ok(refused) => Some(
            refused
                .into_iter()
                .map(|(key, why)| {
                    warn!(%key, "GC could not delete an object; it tries again later: {why}");
                    key
                })
                .collect(),
        ),
        Err(e) => {
            warn!(keys = keys.len(), "GC DeleteObjects failed; it tries again later: {e:#}");
            None
        }
    }
}

/// A pack being deleted.
#[derive(Default)]
struct PackProgress {
    /// Its listing worked.
    listed: bool,
    /// Some key was sent.
    sent: bool,
    /// Keys not yet confirmed deleted.
    unconfirmed: usize,
    /// Its listing failed, or a key of it was not confirmed.
    failed: bool,
}

/// Deletes the objects of `packs`, in order, while storage works (`stop` set means a request
/// failed as a whole: nothing more is begun, here or in the rest of the pass), while no listing
/// has failed (that ends only this call: a prefix refused must not keep the pass's other kind
/// from its turn; a pack that goes alone fails by itself, unless `LISTS_IN_FLIGHT` such
/// listings fail in a row) and while the listings of a pack's class and kind
/// (retries, fresh) have shown no more objects than its share of `PASS_KEYS` (a quarter for
/// retries, all for fresh) or than those rows count, whichever is more (the first pack of each
/// class and kind always). Listings run as tasks of their own, `LISTS_IN_FLIGHT` at a time, so a
/// listing is not held up while earlier packs' objects are deleted; they end with the pass. A
/// retry or a row claimed by an earlier pass goes alone: it is listed with no other listing in
/// flight and its objects are all sent before the next pack is listed, so listings that fail
/// cannot keep it from finishing (the pass puts these first). A pack's keys are what
/// its listing shows (late uploads up to the allocation's `max_objects` included), then those of
/// `0..object_count` the listing did not show, each once; keys go in DeleteObjects of
/// `DELETE_BATCH_KEYS`, one at a time, across packs. A pack is done when its listing worked and
/// every key was confirmed deleted; failed when its listing failed or a key sent was not
/// confirmed, or some keys were sent and storage failed before the rest; untried otherwise.
async fn delete_pack_objects(store: &Arc<dyn BlobStore>, packs: &[PackWork], stop: &mut bool) -> Outcome {
    // A listing failing ends this call; a request failing as a whole (`stop`) the pass.
    let mut ended = *stop;
    let alone = |pack: &PackWork| pack.retry || pack.claimed_before;
    // Listings of packs alone that failed since one worked.
    let mut in_row = 0;
    let slot = |pack: &PackWork| 2 * usize::from(pack.class == Class::Abandoned) + usize::from(pack.retry);
    let mut budget = [PASS_KEYS, PASS_KEYS / RETRY_SHARE as i64, PASS_KEYS, PASS_KEYS / RETRY_SHARE as i64];
    let mut counted = [0i64; 4];
    for pack in packs {
        counted[slot(pack)] += pack.keys;
    }
    for (b, c) in budget.iter_mut().zip(counted) {
        *b = (*b).max(c);
    }
    let mut listed_keys = [0i64; 4];
    let mut begun = [false; 4];
    let mut progress: Vec<PackProgress> = packs.iter().map(|_| PackProgress::default()).collect();
    let mut listings: std::collections::VecDeque<(usize, Owned<anyhow::Result<Vec<String>>>)> = Default::default();
    let mut next = 0;
    let mut pending: Vec<(String, usize)> = Vec::new();
    // Packs whose listing failed, as soon as it did, ahead of the packs before them: this call
    // ends then, not once their turn comes.
    let failed_lists: Arc<std::sync::Mutex<Vec<usize>>> = Default::default();
    // Wakes the pass while it waits for another listing.
    let list_failed = Arc::new(tokio::sync::Notify::new());
    // Whether the listings that failed end this call: one of a pack not alone does, or those of
    // packs alone, `LISTS_IN_FLIGHT` in a row (storage failing, not one prefix).
    let ends = |in_row: usize| in_row >= LISTS_IN_FLIGHT || failed_lists.lock().unwrap().iter().any(|&j| !alone(&packs[j]));
    'pass: loop {
        ended |= ends(in_row);
        while !ended
            && next < packs.len()
            && (listings.is_empty() || listings.len() < LISTS_IN_FLIGHT && !alone(&packs[next]) && !listings.iter().any(|(j, _)| alone(&packs[*j])))
        {
            let pack = &packs[next];
            let s = slot(pack);
            if !begun[s] || listed_keys[s] < budget[s] {
                begun[s] = true;
                let (store, prefix) = (store.clone(), format!("{}/", pack.s3_prefix.trim_end_matches('/')));
                let (pack_id, failed_lists, list_failed, index) = (pack.id, failed_lists.clone(), list_failed.clone(), next);
                let listing = tokio::spawn(async move {
                    let listed = store.list_prefix(&prefix).await;
                    if let Err(e) = &listed {
                        warn!(%pack_id, "GC could not list a pack's objects; it tries again later: {e:#}");
                        failed_lists.lock().unwrap().push(index);
                        list_failed.notify_one();
                    }
                    Ok(listed?.into_iter().map(|object| object.key).collect())
                });
                listings.push_back((next, Owned(listing)));
            }
            next += 1;
        }
        if ended {
            break;
        }
        let Some((i, mut listing)) = listings.pop_front() else { break };
        let pack = &packs[i];
        let listed = if alone(pack) {
            (&mut listing.0).await
        } else {
            // Another listing failing ends the wait for this one.
            loop {
                tokio::select! {
                    listed = &mut listing.0 => break listed,
                    _ = list_failed.notified() => if ends(in_row) {
                        ended = true;
                        break 'pass;
                    },
                }
            }
        };
        let mut keys = match listed {
            Ok(Ok(keys)) => {
                in_row = 0;
                keys
            }
            // Recorded by its task.
            Ok(Err(_)) if alone(pack) => {
                in_row += 1;
                continue;
            }
            Ok(Err(_)) => {
                ended = true;
                break;
            }
            Err(e) => {
                warn!(pack_id = %pack.id, "GC's listing of a pack's objects ended without an answer; it tries again later: {e}");
                progress[i].failed = true;
                if alone(pack) {
                    in_row += 1;
                    continue;
                }
                ended = true;
                break;
            }
        };
        // Listed objects first, then those its row counts the listing did not show; each once.
        let mut seen = BTreeSet::new();
        keys.retain(|key| seen.insert(key.clone()));
        keys.extend((0..pack.object_count.max(0) as u32).map(|n| object_key(&pack.s3_prefix, n)).filter(|key| !seen.contains(key)));
        listed_keys[slot(pack)] += keys.len() as i64;
        progress[i].listed = true;
        progress[i].unconfirmed = keys.len();
        pending.extend(keys.into_iter().map(|key| (key, i)));
        // A pack alone: all of it now, a short last batch too.
        let keep = if alone(pack) { 0 } else { DELETE_BATCH_KEYS - 1 };
        while pending.len() > keep {
            ended |= ends(in_row);
            if ended {
                break;
            }
            let batch: Vec<(String, usize)> = pending.drain(..pending.len().min(DELETE_BATCH_KEYS)).collect();
            send_pack_batch(&**store, &batch, &mut progress, stop).await;
            ended |= *stop;
        }
    }
    while !pending.is_empty() {
        ended |= ends(in_row);
        if ended {
            break;
        }
        let batch: Vec<(String, usize)> = pending.drain(..pending.len().min(DELETE_BATCH_KEYS)).collect();
        send_pack_batch(&**store, &batch, &mut progress, stop).await;
            ended |= *stop;
    }
    drop(listings);
    for &i in failed_lists.lock().unwrap().iter() {
        progress[i].failed = true;
    }
    let mut outcome = Outcome::default();
    for (pack, p) in packs.iter().zip(&progress) {
        if p.failed || (p.sent && p.unconfirmed > 0) {
            outcome.failed.push(pack.id);
        } else if p.listed && p.unconfirmed == 0 {
            outcome.done.push(pack.id);
        } else {
            outcome.untried.push(pack.id);
        }
    }
    outcome
}

/// Sends one DeleteObjects of `batch` (key, index of its pack) and notes what it confirmed; a
/// request that failed as a whole fails the packs of its keys and sets `stop`.
async fn send_pack_batch(store: &dyn BlobStore, batch: &[(String, usize)], progress: &mut [PackProgress], stop: &mut bool) {
    let keys: Vec<String> = batch.iter().map(|(key, _)| key.clone()).collect();
    let refused = refused_keys(store, &keys).await;
    *stop |= refused.is_none();
    for (key, pack) in batch {
        let p = &mut progress[*pack];
        p.sent = true;
        match &refused {
            Some(refused) if !refused.contains(key) => p.unconfirmed -= 1,
            _ => p.failed = true,
        }
    }
}

/// Deletes the objects of `manifests` (id, key), in order, in DeleteObjects of
/// `DELETE_BATCH_KEYS`, one at a time, until a request fails as a whole (`stop`).
async fn delete_manifest_objects(store: &dyn BlobStore, manifests: &[(Uuid, String)], stop: &mut bool) -> Outcome {
    let mut outcome = Outcome::default();
    for batch in manifests.chunks(DELETE_BATCH_KEYS) {
        if *stop {
            outcome.untried.extend(batch.iter().map(|(id, _)| *id));
            continue;
        }
        let keys: Vec<String> = batch.iter().map(|(_, key)| key.clone()).collect();
        let refused = refused_keys(store, &keys).await;
        *stop |= refused.is_none();
        for (id, key) in batch {
            match &refused {
                Some(refused) if !refused.contains(key) => outcome.done.push(*id),
                _ => outcome.failed.push(*id),
            }
        }
    }
    outcome
}

/// Marks the rows of `table` done deleted and puts off the failed ones: each waits 60 s after its
/// first failed attempt, doubling after each further one, at most an hour. Returns the rows
/// marked deleted.
async fn settle(st: &ControlState, table: &str, outcome: &Outcome) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query(&format!(
        "UPDATE {table}
         SET gc_attempts = gc_attempts + 1,
             gc_next_attempt_at = now() + LEAST(3600, 60 * power(2, LEAST(gc_attempts, 6))) * interval '1 second'
         WHERE id = ANY($1) AND gc_state = 'deleting'"
    ))
    .bind(&outcome.failed)
    .execute(&st.db)
    .await?;
    sqlx::query_scalar(&format!(
        "UPDATE {table} SET gc_state = 'deleted', deleted_at = now()
         WHERE id = ANY($1) AND gc_state = 'deleting'
         RETURNING id"
    ))
    .bind(&outcome.done)
    .fetch_all(&st.db)
    .await
}

/// Notes, under the cluster lock, what changed since the last upkeep: drops in-flight pack
/// references older than any operation, retires allocations nothing will commit, stamps when
/// manifests and packs were first seen unreferenced, and clears that of manifests referenced
/// again.
async fn note_changes(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>) -> Result<(), ApiErr> {
    let stale_inflight: Vec<Uuid> = sqlx::query_scalar(
        "SELECT DISTINCT pack_id FROM pack_references
         WHERE owner_kind IN ('snapshot_inflight', 'stop_inflight', 'promote_inflight')
           AND created_at < now() - ($1::bigint * interval '1 second')
         ORDER BY pack_id ASC",
    )
    .bind(SAVE_ALLOCATION_LIFE_SECS)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if !stale_inflight.is_empty() {
        let _ = crate::state::lock_packs_ordered_tx(tx, &stale_inflight)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        sqlx::query(
            "DELETE FROM pack_references
             WHERE owner_kind IN ('snapshot_inflight', 'stop_inflight', 'promote_inflight')
               AND created_at < now() - ($1::bigint * interval '1 second')",
        )
        .bind(SAVE_ALLOCATION_LIFE_SECS)
        .execute(&mut **tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        sqlx::query(
            "UPDATE packs p
             SET unreferenced_at = COALESCE(p.unreferenced_at, now()),
                 retired_at = CASE WHEN p.committed_at IS NULL THEN COALESCE(p.retired_at, now()) ELSE p.retired_at END
             WHERE p.id = ANY($1)
               AND NOT EXISTS (SELECT 1 FROM pack_references pr WHERE pr.pack_id = p.id)",
        )
        .bind(&stale_inflight)
        .execute(&mut **tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    }

    // Retire stale uncommitted packs & manifests in deterministic ascending `id` order
    // (Blind R6 P2-2: prevents 40P01 deadlocks under concurrent GC / restore barrier / Stop!).
    let retire_pack_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT p.id FROM packs p
         WHERE p.gc_state = 'live'
           AND p.deleted_at IS NULL
           AND p.committed_at IS NULL
           AND p.retired_at IS NULL
           AND p.created_at < now() - ($1::bigint * interval '1 second')
           AND NOT EXISTS (SELECT 1 FROM pack_references pr WHERE pr.pack_id = p.id)
         ORDER BY p.id ASC FOR UPDATE SKIP LOCKED",
    )
    .bind(SAVE_ALLOCATION_LIFE_SECS)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if !retire_pack_ids.is_empty() {
        sqlx::query(
            "UPDATE packs
             SET retired_at = COALESCE(retired_at, now()),
                 unreferenced_at = COALESCE(unreferenced_at, now())
             WHERE id = ANY($1)",
        )
        .bind(&retire_pack_ids)
        .execute(&mut **tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    }

    let retire_manifest_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT am.id FROM allocated_manifests am
         WHERE am.gc_state = 'live'
           AND am.deleted_at IS NULL
           AND am.committed_at IS NULL
           AND am.retired_at IS NULL
           AND (am.abandoned_at IS NOT NULL OR am.created_at < now() - ($1::bigint * interval '1 second'))
         ORDER BY am.id ASC FOR UPDATE SKIP LOCKED",
    )
    .bind(SAVE_ALLOCATION_LIFE_SECS)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if !retire_manifest_ids.is_empty() {
        sqlx::query(
            "UPDATE allocated_manifests
             SET retired_at = COALESCE(retired_at, now())
             WHERE id = ANY($1)",
        )
        .bind(&retire_manifest_ids)
        .execute(&mut **tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    }

    // Stamp durable `unreferenced_at` on committed manifests that are no longer referenced by any
    // non-Deleted sandbox or Completed snapshot so they obey the same retention window before GC.
    let unref_manifest_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT am.id FROM allocated_manifests am
         WHERE am.gc_state = 'live'
           AND am.deleted_at IS NULL
           AND am.committed_at IS NOT NULL
           AND am.unreferenced_at IS NULL
           AND NOT EXISTS (SELECT 1 FROM sandboxes s WHERE s.restore_point_id = am.id AND s.state <> 'Deleted')
           AND NOT EXISTS (SELECT 1 FROM snapshots sn WHERE sn.restore_point_id = am.id AND sn.state = 'Completed')
         ORDER BY am.id ASC FOR UPDATE SKIP LOCKED",
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if !unref_manifest_ids.is_empty() {
        sqlx::query(
            // The time of this statement, not of the transaction's start: after the commit
            // that left the manifest unreferenced, for certain.
            "UPDATE allocated_manifests
             SET unreferenced_at = COALESCE(unreferenced_at, clock_timestamp())
             WHERE id = ANY($1)",
        )
        .bind(&unref_manifest_ids)
        .execute(&mut **tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    }

    // A pack's `unreferenced_at` is the start time of the transaction that dropped its last
    // reference, and that transaction may have committed much later: after a backup started
    // that therefore still references the pack. So GC goes by when it first saw the pack
    // unreferenced, which is after that commit.
    let seen_pack_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT p.id FROM packs p
         WHERE p.gc_state = 'live'
           AND p.deleted_at IS NULL
           AND p.committed_at IS NOT NULL
           AND p.unreferenced_at IS NOT NULL
           AND p.unreferenced_seen_at IS NULL
         ORDER BY p.id ASC FOR UPDATE SKIP LOCKED",
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if !seen_pack_ids.is_empty() {
        sqlx::query("UPDATE packs SET unreferenced_seen_at = clock_timestamp() WHERE id = ANY($1)")
            .bind(&seen_pack_ids)
            .execute(&mut **tx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    }

    let reref_manifest_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT am.id FROM allocated_manifests am
         WHERE am.gc_state = 'live'
           AND am.unreferenced_at IS NOT NULL
           AND am.id IN (
               SELECT s.restore_point_id FROM sandboxes s WHERE s.state <> 'Deleted'
               UNION SELECT sn.restore_point_id FROM snapshots sn WHERE sn.state = 'Completed'
           )
         ORDER BY am.id ASC FOR UPDATE SKIP LOCKED",
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if !reref_manifest_ids.is_empty() {
        sqlx::query(
            "UPDATE allocated_manifests
             SET unreferenced_at = NULL
             WHERE id = ANY($1)",
        )
        .bind(&reref_manifest_ids)
        .execute(&mut **tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    }
    Ok(())
}

/// Where pruning goes on from in each table, in the order of `deleted_at` and id: a full pass
/// looks at `PRUNE_CHUNKS` chunks of `PRUNE_CHUNK` rows and the next goes on after them, so rows
/// pruning must keep (a restore point a Deleted Snapshot names, say) are looked at once a round,
/// not in every chunk. Back to the start after the last row; with a new process, from the start.
type PruneCursor = Option<(DateTime<Utc>, Uuid)>;

/// One pruning step: the next `PRUNE_CHUNK` deleted rows after `after` (`candidates`, binding
/// the cursor and `older_than_secs`), of which `delete` (binding their ids) removes those it may.
/// Returns where the next step starts, `None` after the last row.
async fn prune_step(
    st: &ControlState,
    candidates: &str,
    delete: &str,
    lock: bool,
    after: PruneCursor,
    older_than_secs: i64,
) -> anyhow::Result<PruneCursor> {
    let mut tx = st.db.begin().await?;
    if lock {
        lock_shared_cluster_tx(&mut tx).await?;
    }
    let rows: Vec<(DateTime<Utc>, Uuid)> = sqlx::query_as(candidates)
        .bind(after.map(|(at, _)| at))
        .bind(after.map(|(_, id)| id))
        .bind(older_than_secs)
        .bind(PRUNE_CHUNK)
        .fetch_all(&mut *tx)
        .await?;
    let ids: Vec<Uuid> = rows.iter().map(|(_, id)| *id).collect();
    sqlx::query(delete).bind(&ids).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(if rows.len() < PRUNE_CHUNK as usize { None } else { rows.last().copied() })
}

/// Removes finished rows, at most `PRUNE_CHUNKS` steps of each table, each step in a transaction
/// of its own: restore points whose manifest is deleted and that nothing names, and, unless
/// deletion is paused, allocation rows one link lifetime after their object was deleted.
async fn prune(st: &ControlState, paused: bool, link_ttl_secs: i64) -> anyhow::Result<()> {
    // Candidates: deleted rows by `deleted_at` and id after the cursor ($1, $2), deleted at least
    // $3 seconds ago.
    let deleted_manifests = "SELECT am.deleted_at, am.id FROM allocated_manifests am
         WHERE am.gc_state = 'deleted'
           AND (am.deleted_at, am.id) > (COALESCE($1, '-infinity'::timestamptz), COALESCE($2, '00000000-0000-0000-0000-000000000000'::uuid))
           AND am.deleted_at <= now() - ($3::bigint * interval '1 second')
         ORDER BY am.deleted_at ASC, am.id ASC LIMIT $4";
    let steps: [(&str, &str, &str, bool, i64); 3] = [
        // A restore point is gone with its manifest. Its row goes too, in this or any later run,
        // unless a Deleted Sandbox, a deleted Snapshot or a quarantined disk still names it.
        (
            "restore_points",
            deleted_manifests,
            "DELETE FROM restore_points rp
             WHERE rp.id = ANY($1)
               AND NOT EXISTS (SELECT 1 FROM sandboxes s WHERE s.restore_point_id = rp.id)
               AND NOT EXISTS (SELECT 1 FROM snapshots sn WHERE sn.restore_point_id = rp.id)
               AND NOT EXISTS (SELECT 1 FROM quarantined_disks q WHERE q.restore_point_id = rp.id)
               AND NOT EXISTS (SELECT 1 FROM quarantined_disks q WHERE q.promoted_restore_point_id = rp.id)",
            false,
            0,
        ),
        // Allocation rows whose object is deleted (or was never uploaded) are finished. They go
        // one more link lifetime after the deletion, once no restore point row names them.
        (
            "packs",
            "SELECT p.deleted_at, p.id FROM packs p
             WHERE p.gc_state = 'deleted'
               AND (p.deleted_at, p.id) > (COALESCE($1, '-infinity'::timestamptz), COALESCE($2, '00000000-0000-0000-0000-000000000000'::uuid))
               AND p.deleted_at <= now() - ($3::bigint * interval '1 second')
             ORDER BY p.deleted_at ASC, p.id ASC LIMIT $4",
            "DELETE FROM packs p
             WHERE p.id = ANY($1)
               AND NOT EXISTS (SELECT 1 FROM pack_references pr WHERE pr.pack_id = p.id)
               AND NOT EXISTS (SELECT 1 FROM restore_points rp WHERE rp.referenced_pack_ids @> ARRAY[p.id])",
            true,
            link_ttl_secs,
        ),
        (
            "allocated_manifests",
            deleted_manifests,
            "DELETE FROM allocated_manifests am
             WHERE am.id = ANY($1)
               AND NOT EXISTS (SELECT 1 FROM restore_points rp WHERE rp.id = am.id)",
            true,
            link_ttl_secs,
        ),
    ];
    for (n, (table, candidates, delete, lock, older_than_secs)) in steps.into_iter().enumerate() {
        if paused && table != "restore_points" {
            break;
        }
        let mut after = st.gc.prune_after.lock().unwrap()[n];
        for _ in 0..PRUNE_CHUNKS {
            after = prune_step(st, candidates, delete, lock, after, older_than_secs).await?;
            st.gc.prune_after.lock().unwrap()[n] = after;
            if after.is_none() {
                break;
            }
        }
    }
    Ok(())
}

/// The link lifetime GC waits out: a link signed under an earlier, longer
/// `--presign-put-ttl-secs` can still be live, so the longest lifetime any link can have, plus a
/// margin.
const LINK_TTL_SECS: i64 = crate::state::MAX_PRESIGN_PUT_TTL_SECS as i64 + 60;

/// The backup horizon, read under the shared cluster lock in `tx`, as the start of a run's answer.
async fn horizon(st: &ControlState, tx: &mut sqlx::Transaction<'_, sqlx::Postgres>) -> Result<(BackupHorizon, serde_json::Value), ApiErr> {
    let backup = backup_horizon(&mut **tx, st.backup_max_age_secs, st.gc_grace_secs)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let answer = serde_json::json!({
        "paused_reason": backup.gc_paused_reason,
        "last_backup_ok_at": backup.last_backup_ok_at,
        "gc_grace_secs": st.gc_grace_secs,
        "oldest_backup_started_at": backup.oldest_backup_started_at,
        "delete_unreferenced_before": backup.delete_unreferenced_before,
    });
    Ok((backup, answer))
}

/// How long a save's allocations (its pack and manifest) and in-flight pack references live
/// before GC retires them, whatever became of the save: longer than Control waits for the node
/// ([`ortam_proto::SAVE_RPC_TIMEOUT_SECS`]) and half an hour for the check and the commit after it.
/// A save whose allocation GC retired before its commit is refused at the commit and saved again:
/// nothing it uploaded is committed. One that commits later than this before any GC retired it
/// commits as any other.
const SAVE_ALLOCATION_LIFE_SECS: i64 = 2 * 3600;
const _: () = assert!(ortam_proto::SAVE_RPC_TIMEOUT_SECS as i64 + 1800 < SAVE_ALLOCATION_LIFE_SECS);

/// Upkeep, every `gc_interval` and in every requested run, alongside deletions: notes what
/// became unreferenced (so it misses no backup however long deletions take), retires stale
/// allocations, prunes finished rows, collects base images and kernels, counts the live packs.
/// Never two at once.
async fn upkeep(st: &ControlState, cap: Option<Option<DateTime<Utc>>>) -> Result<serde_json::Value, ApiErr> {
    let _one_at_a_time = st.gc.upkeep.lock().await;
    let db_err = |e: sqlx::Error| api_err(StatusCode::INTERNAL_SERVER_ERROR, e);
    let mut tx = st.db.begin().await.map_err(db_err)?;
    lock_shared_cluster_tx(&mut tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let (backup, mut answer) = horizon(st, &mut tx).await?;
    note_changes(&mut tx).await?;
    tx.commit().await.map_err(db_err)?;
    if let Err(e) = prune(st, backup.delete_unreferenced_before.is_none(), LINK_TTL_SECS).await {
        warn!("GC row cleanup failed: {e:#}");
    }
    let deleted_bases = crate::bases::gc(st, base_cutoff(backup.delete_unreferenced_before, cap))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let retained: i64 = sqlx::query_scalar("SELECT count(*) FROM packs WHERE gc_state = 'live' AND deleted_at IS NULL")
        .fetch_one(&st.db)
        .await
        .map_err(db_err)?;
    answer["deleted_bases"] = serde_json::json!(deleted_bases);
    answer["retained_packs"] = serde_json::json!(retained);
    Ok(answer)
}

/// The cutoff upkeep collects base images by: its own horizon's, and in a requested run (`cap`:
/// the deletion pass's) no later than the one the run reports, and none if either is paused.
fn base_cutoff(own: Option<DateTime<Utc>>, cap: Option<Option<DateTime<Utc>>>) -> Option<DateTime<Utc>> {
    match cap {
        None => own,
        Some(cap) => own.zip(cap).map(|(own, cap)| own.min(cap)),
    }
}

/// Crash-safe shared-pack & manifest S3 Garbage Collector, the deleting part:
/// 1) Deletes nothing while the backup horizon cannot be established (see `backup_horizon`),
///    and reports `paused_reason`.
/// 2) Committed unreferenced packs/manifests are deleted ONLY when a GC run saw them
///    unreferenced (`packs.unreferenced_seen_at`, `allocated_manifests.unreferenced_at`)
///    before the start of the oldest retained backup and at least `gc_grace_secs` ago,
///    keeping every pack/manifest any retained backup needs.
/// 3) Allocations retired at or before the last `mark-restored` may be committed in a newer
///    retained backup, so they wait until that restore is itself before the same moment.
/// 4) Uncommitted/abandoned allocations are first marked `retired_at = now()` (stopping link
///    issuance) and swept only after the longest link lifetime has elapsed so late uploads are caught.
///
/// One pass deletes at most `PASS_PACKS` packs of `PASS_KEYS` objects and `PASS_MANIFESTS`
/// manifests of each class, and says whether more may be due (`has_more`). A row whose deletion
/// fails stays `deleting` and is tried again after a wait of its own. Never two at once.
async fn deletion_pass(st: &ControlState) -> Result<serde_json::Value, ApiErr> {
    let _one_at_a_time = st.gc.deleting.lock().await;
    let db_err = |e: sqlx::Error| api_err(StatusCode::INTERNAL_SERVER_ERROR, e);
    let mut tx = st.db.begin().await.map_err(db_err)?;
    lock_shared_cluster_tx(&mut tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let (backup, mut answer) = horizon(st, &mut tx).await?;
    // Fresh rows, then retries. Fresh: those claimed by an earlier pass first (each alone), then
    // the classes in turn. Retries: oldest due first across classes (each alone).
    let (mut packs, mut manifests) = ([Vec::new(), Vec::new()], [Vec::new(), Vec::new()]);
    let mut has_more = false;
    if let Some(delete_before) = backup.delete_unreferenced_before {
        let (c, a) = (
            take_packs(&mut tx, Class::Committed, delete_before, LINK_TTL_SECS).await.map_err(db_err)?,
            take_packs(&mut tx, Class::Abandoned, delete_before, LINK_TTL_SECS).await.map_err(db_err)?,
        );
        has_more |= c.more || a.more;
        // Retries oldest due first, across classes: one that fails waits an hour at most and so
        // moves behind one that was not tried.
        let mut retries = [c.retries, a.retries].concat();
        retries.sort_by(|x, y| x.due.total_cmp(&y.due).then(x.id.cmp(&y.id)));
        let mut fresh = interleave(c.fresh, a.fresh);
        fresh.sort_by_key(|pack| !pack.claimed_before);
        packs = [fresh, retries];
        let (c, a) = (
            take_manifests(&mut tx, Class::Committed, delete_before, LINK_TTL_SECS).await.map_err(db_err)?,
            take_manifests(&mut tx, Class::Abandoned, delete_before, LINK_TTL_SECS).await.map_err(db_err)?,
        );
        has_more |= c.more || a.more;
        manifests = [interleave(c.fresh, a.fresh), interleave(c.retries, a.retries)];
    }
    tx.commit().await.map_err(db_err)?;

    // Fresh rows' manifests and packs are finished before retries begin: retries that fail again
    // (storage refusing their prefixes, say) stop the pass only after them, and a fresh row that
    // fails becomes a retry. Manifests (at most 2,000, 9 DeleteObjects in the two steps) before packs, in
    // DeleteObjects of their own: their lifetimes differ. A request that fails as a whole stops
    // what is left.
    let mut stop = false;
    let (mut deleted_manifests, mut deleted_packs) = (Vec::new(), Vec::new());
    for (manifests, packs) in manifests.iter().zip(&packs) {
        let manifests_out = delete_manifest_objects(&*st.background_store, manifests, &mut stop).await;
        deleted_manifests.extend(settle(st, "allocated_manifests", &manifests_out).await.map_err(db_err)?);
        let packs_out = delete_pack_objects(&st.background_store, packs, &mut stop).await;
        deleted_packs.extend(settle(st, "packs", &packs_out).await.map_err(db_err)?);
        has_more |= !packs_out.untried.is_empty() || !manifests_out.untried.is_empty();
    }
    answer["deleted_packs"] = serde_json::json!(deleted_packs);
    answer["deleted_manifests"] = serde_json::json!(deleted_manifests);
    answer["has_more"] = has_more.into();
    Ok(answer)
}

/// What Control remembers about garbage collection while it runs: the locks that keep upkeep and
/// deletions from overlapping themselves, where pruning goes on, the last run for cluster status,
/// and the call to deletions after upkeep. Nothing here needs to outlive the process: the loop
/// runs GC again right after a restart.
#[derive(Default)]
pub struct GcState {
    upkeep: tokio::sync::Mutex<()>,
    deleting: tokio::sync::Mutex<()>,
    last_run: std::sync::Mutex<Option<serde_json::Value>>,
    /// Where pruning goes on from: restore points, packs, manifests (`prune`).
    prune_after: std::sync::Mutex<[PruneCursor; 3]>,
    /// Upkeep calls the loop's deletions after each run.
    upkept: tokio::sync::Notify,
}

impl GcState {
    /// The last finished run: when, what asked for it, and what it did or why it failed.
    pub fn last_run(&self) -> Option<serde_json::Value> {
        self.last_run.lock().unwrap().clone()
    }
}

/// Records `result`, of a run `trigger` started at `started_at`, as the last run.
fn record(st: &ControlState, trigger: &'static str, started_at: DateTime<Utc>, result: &Result<serde_json::Value, ApiErr>) {
    let mut run = match result {
        Ok(done) => {
            let mut run = serde_json::json!({
                "ok": true,
                "paused_reason": done["paused_reason"],
                "deleted_packs": done["deleted_packs"].as_array().map_or(0, Vec::len),
                "deleted_manifests": done["deleted_manifests"].as_array().map_or(0, Vec::len),
            });
            if let Some(more) = done["has_more"].as_bool() {
                run["has_more"] = more.into();
            }
            run
        }
        Err((_, body)) => serde_json::json!({ "ok": false, "error": body.0["error"] }),
    };
    run["trigger"] = trigger.into();
    run["started_at"] = serde_json::json!(started_at);
    run["finished_at"] = serde_json::json!(Utc::now());
    *st.gc.last_run.lock().unwrap() = Some(run);
}

/// A whole run: one deletion pass, then upkeep, so it prunes and counts after what the pass
/// deleted; recorded as the last run. The answer's horizon is the one the deletion pass went by.
/// A run asked for while another is under way waits for it.
pub async fn run_gc(st: &ControlState, trigger: &'static str) -> Result<serde_json::Value, ApiErr> {
    let started_at = Utc::now();
    let result = match deletion_pass(st).await {
        Ok(deleted) => upkeep(st, Some(deleted["delete_unreferenced_before"].as_str().and_then(|at| at.parse().ok()))).await.map(|kept| {
            let mut answer = deleted;
            answer["deleted_bases"] = kept["deleted_bases"].clone();
            answer["retained_packs"] = kept["retained_packs"].clone();
            answer
        }),
        Err(e) => Err(e),
    };
    record(st, trigger, started_at, &result);
    result
}

/// One deletion pass of the loop, recorded as the last run.
pub async fn run_deletions(st: &ControlState) -> Result<serde_json::Value, ApiErr> {
    let started_at = Utc::now();
    let result = deletion_pass(st).await;
    record(st, "interval", started_at, &result);
    result
}

/// What one garbage collection run deleted, or why it deleted nothing.
#[derive(utoipa::ToSchema)]
pub struct GcRun {
    /// Why nothing is deleted now. Null: the run deleted what it may.
    #[schema(required = true)]
    pub paused_reason: Option<String>,
    #[schema(required = true)]
    pub last_backup_ok_at: Option<DateTime<Utc>>,
    pub deleted_packs: Vec<Uuid>,
    pub deleted_manifests: Vec<Uuid>,
    /// Whether more may be due than one run deletes (at most 512 packs and 2,000 manifests): run
    /// again to continue.
    pub has_more: bool,
    /// Base images and kernels whose archives this run deleted: retired now, by the cutoff
    /// reported, or by an earlier run whose deletion of the archive failed.
    pub deleted_bases: Vec<String>,
    pub retained_packs: i64,
    pub gc_grace_secs: i64,
    #[schema(required = true)]
    pub oldest_backup_started_at: Option<DateTime<Utc>>,
    /// Only what was unreferenced before this moment is deleted. Null: deletion is paused.
    #[schema(required = true)]
    pub delete_unreferenced_before: Option<DateTime<Utc>>,
}

/// What started a garbage collection run: `manual` (`POST /v1/gc/run`) or `interval` (the
/// loop: its upkeep every `gc_interval_secs` and the deletion passes that follow).
#[derive(utoipa::ToSchema)]
#[schema(rename_all = "lowercase")]
pub enum GcTrigger {
    Manual,
    Interval,
}

/// The last finished garbage collection run, as cluster status shows it.
#[derive(utoipa::ToSchema)]
pub struct GcLastRun {
    pub ok: bool,
    pub trigger: GcTrigger,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub paused_reason: Option<String>,
    /// Packs deleted, when `ok`.
    pub deleted_packs: Option<u64>,
    /// Manifests deleted, when `ok`.
    pub deleted_manifests: Option<u64>,
    /// Whether more may be due, when the run deleted: the loop goes on at once.
    pub has_more: Option<bool>,
    /// Why the run failed, when not `ok`.
    pub error: Option<String>,
}

/// Runs garbage collection now: one deletion pass and upkeep, each after any under way.
#[utoipa::path(
    post,
    path = "/v1/gc/run",
    operation_id = "run_gc",
    responses((status = 200, description = "The run finished.", body = GcRun)),
)]
pub async fn api_gc_run(State(st): State<ControlState>) -> Result<Json<serde_json::Value>, ApiErr> {
    run_gc(&st, "manual").await.map(Json)
}

/// A task that ends when its handle is dropped: when the work that started it ends or is
/// cancelled.
struct Owned<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for Owned<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Starts the loop, unless the interval is zero: upkeep every `gc_interval`, first right away,
/// and after each, deletion passes, one after another while one leaves more due (see
/// `idle_wait`), in a task of their own so upkeep keeps its cadence however long deletions take.
pub fn spawn_gc_loop(st: ControlState) -> Option<tokio::task::JoinHandle<()>> {
    if st.gc_interval.is_zero() {
        return None;
    }
    Some(tokio::spawn(async move {
        let _deletions = Owned(tokio::spawn(deletion_loop(st.clone())));
        let mut ticker = tokio::time::interval(st.gc_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let started_at = Utc::now();
            let kept = upkeep(&st, None).await;
            if let Err((code, body)) = &kept {
                warn!(%code, error = %body.0, "GC upkeep failed");
            }
            record(&st, "interval", started_at, &kept.map(|mut kept| {
                kept["deleted_packs"] = serde_json::json!([]);
                kept["deleted_manifests"] = serde_json::json!([]);
                kept
            }));
            st.gc.upkept.notify_one();
        }
    }))
}

/// After each upkeep: deletion passes while one leaves more due; after one that left more due
/// and deleted nothing (storage refusing, say), the next waits first (`idle_wait`). A pass that
/// leaves nothing due, or fails, waits for the next upkeep.
async fn deletion_loop(st: ControlState) {
    loop {
        st.gc.upkept.notified().await;
        let mut idle = 0;
        loop {
            let ran = run_deletions(&st).await;
            if let Err((code, body)) = &ran {
                warn!(%code, error = %body.0, "GC deletion pass failed");
            }
            match next_deletion(idle, ran.as_ref().ok()) {
                Some(wait) => {
                    idle = wait;
                    if idle > 0 {
                        tokio::time::sleep(idle_wait(idle)).await;
                    }
                }
                None => break,
            }
        }
    }
}

/// After a deletion pass (`None`: it failed), with `idle` passes before it in a row that left more
/// due and deleted nothing: `None` to wait for the next upkeep (nothing more due, or it failed),
/// else how many such passes there are now (0 after one that deleted: the next runs at once).
fn next_deletion(idle: u32, done: Option<&serde_json::Value>) -> Option<u32> {
    let done = done?;
    if done["has_more"] != true {
        return None;
    }
    let deleted = ["deleted_packs", "deleted_manifests"]
        .iter()
        .any(|field| done[field].as_array().is_some_and(|ids| !ids.is_empty()));
    Some(if deleted { 0 } else { idle + 1 })
}

/// The wait before the next deletion pass after `idle` passes in a row that left more due and
/// deleted nothing: 10 s, doubling, at most 5 min.
fn idle_wait(idle: u32) -> Duration {
    Duration::from_secs((10u64 << idle.saturating_sub(1).min(5)).min(300))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use ortam_storage::{LocalDirStore, ObjectMeta};

    /// After deletion passes that left more due and deleted nothing: 10 s, doubling, 5 min at
    /// most.
    #[test]
    fn deletion_passes_that_delete_nothing_wait_10_s_doubling_to_5_min() {
        let waits: Vec<u64> = (1..=8).map(|idle| idle_wait(idle).as_secs()).collect();
        assert_eq!(waits, [10, 20, 40, 80, 160, 300, 300, 300]);
        assert_eq!(idle_wait(u32::MAX).as_secs(), 300);
    }

    /// The loop goes on at once after a pass that deleted and left more due, counts the passes
    /// that deleted nothing (back to none after one that deletes), and waits for the next upkeep
    /// after one that left nothing due or failed.
    #[test]
    fn the_loop_goes_on_while_more_is_due_and_counts_passes_that_delete_nothing() {
        let pass = |more: bool, deleted: usize| serde_json::json!({ "has_more": more, "deleted_packs": vec![Uuid::nil(); deleted], "deleted_manifests": [] });
        assert_eq!(next_deletion(0, Some(&pass(true, 3))), Some(0));
        assert_eq!(next_deletion(0, Some(&pass(true, 0))), Some(1));
        assert_eq!(next_deletion(5, Some(&pass(true, 0))), Some(6));
        assert_eq!(next_deletion(5, Some(&pass(true, 1))), Some(0));
        assert_eq!(next_deletion(5, Some(&pass(false, 0))), None);
        assert_eq!(next_deletion(5, Some(&pass(false, 9))), None);
        assert_eq!(next_deletion(5, None), None);
        let manifests_only = serde_json::json!({ "has_more": true, "deleted_packs": [], "deleted_manifests": [Uuid::nil()] });
        assert_eq!(next_deletion(5, Some(&manifests_only)), Some(0));
    }

    /// A requested run collects base images by no later a cutoff than its deletion pass reports,
    /// and by none when either is paused.
    #[test]
    fn a_requested_run_collects_bases_by_no_later_a_cutoff_than_it_reports() {
        let (early, late) = (DateTime::<Utc>::from_timestamp(1_000, 0), DateTime::<Utc>::from_timestamp(2_000, 0));
        assert_eq!(base_cutoff(late, None), late);
        assert_eq!(base_cutoff(late, Some(early)), early);
        assert_eq!(base_cutoff(early, Some(late)), early);
        assert_eq!(base_cutoff(None, Some(late)), None);
        assert_eq!(base_cutoff(late, Some(None)), None);
    }

    /// A local store whose listings fail under one prefix and whose DeleteObjects refuse keys
    /// under another.
    struct Faulty {
        inner: LocalDirStore,
        list_fails: &'static str,
        refuses: &'static str,
        /// Every DeleteObjects fails as a whole.
        down: bool,
        /// Each listing and each DeleteObjects takes this long.
        list_delay: Duration,
        delete_delay: Duration,
        /// When each listing ended and when each DeleteObjects did.
        ended: std::sync::Mutex<Vec<(String, std::time::Instant)>>,
        /// Listings leave out this key, as a listing that lags.
        hidden: &'static str,
        /// A listing under `list_fails` fails after this long.
        fail_delay: Duration,
        /// A listing under this panics.
        list_panics: &'static str,
    }

    impl Faulty {
        fn new(dir: &tempfile::TempDir, list_fails: &'static str, refuses: &'static str) -> Self {
            Self {
                inner: LocalDirStore::new(dir.path()).unwrap(),
                list_fails,
                refuses,
                down: false,
                list_delay: Duration::ZERO,
                delete_delay: Duration::ZERO,
                ended: Default::default(),
                hidden: "-",
                fail_delay: Duration::ZERO,
                list_panics: "-",
            }
        }
    }

    #[async_trait::async_trait]
    impl BlobStore for Faulty {
        async fn put_create_only(&self, key: &str, body: Bytes) -> anyhow::Result<()> {
            self.inner.put_create_only(key, body).await
        }
        async fn put_create_only_file(&self, key: &str, path: &std::path::Path) -> anyhow::Result<()> {
            self.inner.put_create_only_file(key, path).await
        }
        async fn get(&self, key: &str) -> anyhow::Result<Bytes> {
            self.inner.get(key).await
        }
        async fn head(&self, key: &str) -> anyhow::Result<Option<ObjectMeta>> {
            self.inner.head(key).await
        }
        async fn delete(&self, key: &str) -> anyhow::Result<()> {
            self.inner.delete(key).await
        }
        async fn delete_batch(&self, keys: &[String]) -> anyhow::Result<Vec<(String, String)>> {
            anyhow::ensure!(!self.down, "injected storage outage");
            tokio::time::sleep(self.delete_delay).await;
            self.ended.lock().unwrap().push(("delete".to_owned(), std::time::Instant::now()));
            let (refused, allowed): (Vec<String>, Vec<String>) = keys.iter().cloned().partition(|k| k.starts_with(self.refuses));
            let mut failed = self.inner.delete_batch(&allowed).await?;
            failed.extend(refused.into_iter().map(|k| (k, "AccessDenied".to_owned())));
            Ok(failed)
        }
        async fn list_prefix(&self, prefix: &str) -> anyhow::Result<Vec<ObjectMeta>> {
            assert!(!prefix.starts_with(self.list_panics), "injected listing panic");
            if prefix.starts_with(self.list_fails) {
                tokio::time::sleep(self.fail_delay).await;
                anyhow::bail!("injected listing failure");
            }
            tokio::time::sleep(self.list_delay).await;
            self.ended.lock().unwrap().push((format!("list {prefix}"), std::time::Instant::now()));
            let mut listed = self.inner.list_prefix(prefix).await?;
            listed.retain(|object| object.key != self.hidden);
            Ok(listed)
        }
        async fn exists(&self, key: &str) -> anyhow::Result<bool> {
            self.inner.exists(key).await
        }
        fn presign_put_create_only(
            &self,
            object_index: u32,
            key: &str,
            expires_secs: u64,
            content_length: u64,
            sha256_hex: Option<&str>,
        ) -> anyhow::Result<ortam_proto::PresignedUploadLink> {
            self.inner.presign_put_create_only(object_index, key, expires_secs, content_length, sha256_hex)
        }
        fn presign_get(&self, key: &str, expires_secs: u64) -> anyhow::Result<String> {
            self.inner.presign_get(key, expires_secs)
        }
    }

    fn pack(prefix: &str, object_count: i32) -> PackWork {
        PackWork {
            id: Uuid::new_v4(),
            class: Class::Committed,
            retry: false,
            claimed_before: false,
            due: 0.0,
            s3_prefix: prefix.to_owned(),
            object_count,
            keys: object_count.max(1).into(),
        }
    }

    fn faulty(dir: &tempfile::TempDir, list_fails: &'static str, refuses: &'static str) -> Arc<dyn BlobStore> {
        Arc::new(Faulty::new(dir, list_fails, refuses))
    }

    async fn put(store: &Arc<dyn BlobStore>, prefix: &str, objects: u32) {
        for i in 0..objects {
            store.put_create_only(&object_key(prefix, i), Bytes::from_static(b"x")).await.unwrap();
        }
    }

    fn ids(packs: &[PackWork]) -> Vec<Uuid> {
        packs.iter().map(|p| p.id).collect()
    }

    /// A pack is done when its listing worked and all its objects, listed or counted, are
    /// confirmed deleted, across DeleteObjects; a key refused in a later batch fails its pack.
    #[tokio::test]
    async fn a_pack_is_done_only_when_every_object_listed_or_counted_is_confirmed() {
        let dir = tempfile::tempdir().unwrap();
        let refused: &'static str = Box::leak(object_key("p/refused", 287).into_boxed_str());
        let store = faulty(&dir, "-", refused);
        // `late` counts one object and has three; `empty` has none; `refused` has 300 objects
        // (two DeleteObjects) and its object 287 is refused.
        let packs = [pack("p/late", 1), pack("p/empty", 0), pack("p/refused", 300)];
        put(&store, "p/late", 3).await;
        put(&store, "p/refused", 300).await;
        let mut stop = false;
        let out = delete_pack_objects(&store, &packs, &mut stop).await;
        assert_eq!(out, Outcome { done: ids(&packs[..2]), failed: ids(&packs[2..]), untried: vec![] });
        assert!(!stop, "a refused key is not storage failing");
        let left: Vec<String> = store.list_prefix("p/").await.unwrap().into_iter().map(|o| o.key).collect();
        assert_eq!(left, [object_key("p/refused", 287)]);
    }

    /// An object the listing leaves out but the pack's row counts is deleted all the same, and
    /// the pack is done only once it is confirmed.
    #[tokio::test]
    async fn an_object_the_listing_leaves_out_is_deleted_by_its_count() {
        let dir = tempfile::tempdir().unwrap();
        let lagging = object_key("p/lag", 1);
        let hidden: &'static str = Box::leak(lagging.clone().into_boxed_str());
        let refusing: Arc<dyn BlobStore> = Arc::new(Faulty { hidden, ..Faulty::new(&dir, "-", hidden) });
        put(&refusing, "p/lag", 2).await;
        let packs = [pack("p/lag", 2)];
        assert_eq!(delete_pack_objects(&refusing, &packs, &mut false).await, Outcome { failed: ids(&packs), ..Default::default() });
        let store: Arc<dyn BlobStore> = Arc::new(Faulty { hidden, ..Faulty::new(&dir, "-", "-") });
        assert!(store.exists(&lagging).await.unwrap());
        assert_eq!(delete_pack_objects(&store, &packs, &mut false).await, Outcome { done: ids(&packs), ..Default::default() });
        assert!(!store.exists(&lagging).await.unwrap());
    }

    /// A listing that fails fails its pack and ends the call (not the pass): the listings begun
    /// meanwhile are dropped, and their packs, like those not begun, are left not tried.
    #[tokio::test]
    async fn a_failed_listing_fails_its_pack_and_ends_the_call() {
        let dir = tempfile::tempdir().unwrap();
        let store = faulty(&dir, "p/unlisted", "-");
        let packs: Vec<PackWork> = std::iter::once(pack("p/unlisted", 1)).chain((0..5).map(|i| pack(&format!("p/{i}"), 1))).collect();
        for p in &packs {
            put(&store, &p.s3_prefix, 1).await;
        }
        let mut stop = false;
        let out = delete_pack_objects(&store, &packs, &mut stop).await;
        assert_eq!(out, Outcome { done: vec![], failed: ids(&packs[..1]), untried: ids(&packs[1..]) });
        assert!(!stop, "a listing failing ends only its call");
        assert_eq!(store.list_prefix("p/").await.unwrap().len(), 6, "nothing was deleted");
    }

    /// A pack that goes alone (a retry) fails by itself when its listing fails, and the next is
    /// tried; `LISTS_IN_FLIGHT` such failures in a row end the call (storage failing).
    #[tokio::test]
    async fn a_pack_alone_fails_by_itself_until_listings_fail_in_a_row() {
        let dir = tempfile::tempdir().unwrap();
        let store = faulty(&dir, "p/x", "-");
        let retry = |prefix: &str| PackWork { retry: true, ..pack(prefix, 1) };
        let mut packs: Vec<PackWork> = ["p/x0", "p/ok0", "p/x1", "p/x2", "p/ok1"].iter().map(|p| retry(p)).collect();
        packs.extend((3..9).map(|i| retry(&format!("p/x{i}"))));
        packs.push(retry("p/ok2"));
        for p in &packs {
            put(&store, &p.s3_prefix, 1).await;
        }
        let mut stop = false;
        let out = delete_pack_objects(&store, &packs, &mut stop).await;
        let failed = [0, 2, 3, 5, 6, 7, 8].map(|i| packs[i].id).to_vec();
        assert_eq!(out, Outcome { done: vec![packs[1].id, packs[4].id], failed, untried: ids(&packs[9..]) });
        assert!(!stop);
    }

    /// A row claimed before that failed by itself does not end the packs after it, also those
    /// listed ahead.
    #[tokio::test]
    async fn packs_after_one_alone_that_failed_go_on() {
        let dir = tempfile::tempdir().unwrap();
        let store = faulty(&dir, "p/x", "-");
        let mut packs = vec![PackWork { claimed_before: true, ..pack("p/x0", 1) }];
        packs.extend((0..6).map(|i| pack(&format!("p/ok{i}"), 1)));
        for p in &packs {
            put(&store, &p.s3_prefix, 1).await;
        }
        let out = delete_pack_objects(&store, &packs, &mut false).await;
        assert_eq!(out, Outcome { done: ids(&packs[1..]), failed: ids(&packs[..1]), untried: vec![] });
    }

    /// A listing that fails while an earlier pack's objects are being deleted ends the call
    /// before its next DeleteObjects, not once its own turn comes.
    #[tokio::test]
    async fn a_listing_failing_behind_a_pack_ends_the_call_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let faulty = Arc::new(Faulty {
            delete_delay: Duration::from_millis(300),
            fail_delay: Duration::from_millis(450),
            ..Faulty::new(&dir, "p/unlisted", "-")
        });
        let store: Arc<dyn BlobStore> = faulty.clone();
        // A pack of 1,000 objects (4 DeleteObjects of 300 ms each), then one whose listing fails
        // during the second.
        let packs = [pack("p/big", 1_000), pack("p/unlisted", 1)];
        let mut stop = false;
        let out = delete_pack_objects(&store, &packs, &mut stop).await;
        assert!(!stop, "a listing failing ends only its call");
        assert_eq!(out, Outcome { failed: ids(&packs), ..Default::default() });
        let deletes = faulty.ended.lock().unwrap().iter().filter(|(what, _)| what == "delete").count();
        assert_eq!(deletes, 2, "DeleteObjects after the listing failed");
    }

    /// A listing task that ends without an answer (it panicked) fails its pack and ends the
    /// call, like a listing that fails.
    #[tokio::test]
    async fn a_listing_task_without_an_answer_fails_its_pack() {
        let dir = tempfile::tempdir().unwrap();
        let store: Arc<dyn BlobStore> = Arc::new(Faulty { list_panics: "p/panic", ..Faulty::new(&dir, "-", "-") });
        let packs: Vec<PackWork> = std::iter::once(pack("p/panic", 1)).chain((0..5).map(|i| pack(&format!("p/{i}"), 1))).collect();
        let mut stop = false;
        let out = delete_pack_objects(&store, &packs, &mut stop).await;
        assert!(!stop, "a listing failing ends only its call");
        assert_eq!(out, Outcome { done: vec![], failed: ids(&packs[..1]), untried: ids(&packs[1..]) });
    }

    /// A listing that fails while the call waits for an earlier, slow one ends it at once: the
    /// slow listing is dropped, not waited for.
    #[tokio::test]
    async fn a_listing_failing_while_another_is_awaited_ends_the_call_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let faulty = Arc::new(Faulty { list_delay: Duration::from_secs(30), ..Faulty::new(&dir, "p/unlisted", "-") });
        let store: Arc<dyn BlobStore> = faulty.clone();
        let packs = [pack("p/slow", 1), pack("p/unlisted", 1)];
        let mut stop = false;
        let out = tokio::time::timeout(Duration::from_secs(5), delete_pack_objects(&store, &packs, &mut stop)).await.expect("the pass waited for the slow listing");
        assert!(!stop, "a listing failing ends only its call");
        assert_eq!(out, Outcome { failed: ids(&packs[1..]), untried: ids(&packs[..1]), ..Default::default() });
    }

    /// Storage failing before (`stop` set by the manifests) begins no pack; a DeleteObjects that
    /// fails as a whole fails the packs it named and leaves the rest not tried, also the
    /// manifests after it.
    #[tokio::test]
    async fn a_failed_delete_objects_stops_the_pass() {
        let dir = tempfile::tempdir().unwrap();
        let store = faulty(&dir, "-", "-");
        let packs: Vec<PackWork> = (0..3).map(|i| pack(&format!("p/{i}"), 1)).collect();
        let mut stop = true;
        assert_eq!(delete_pack_objects(&store, &packs, &mut stop).await, Outcome { untried: ids(&packs), ..Default::default() });

        let down = Arc::new(Faulty { down: true, ..Faulty::new(&dir, "-", "-") });
        let store: Arc<dyn BlobStore> = down;
        // 300 keys: the first DeleteObjects (250) fails, naming packs 0 and 1.
        let packs = [pack("p/a", 200), pack("p/b", 50), pack("p/c", 50)];
        let mut stop = false;
        let out = delete_pack_objects(&store, &packs, &mut stop).await;
        assert_eq!(out, Outcome { done: vec![], failed: ids(&packs[..2]), untried: ids(&packs[2..]) });
        assert!(stop);
        let manifests: Vec<(Uuid, String)> = (0..300).map(|i| (Uuid::new_v4(), format!("m/{i}"))).collect();
        let mut stop = false;
        let out = delete_manifest_objects(&*store, &manifests, &mut stop).await;
        assert!(stop);
        let first: Vec<Uuid> = manifests[..DELETE_BATCH_KEYS].iter().map(|m| m.0).collect();
        let rest: Vec<Uuid> = manifests[DELETE_BATCH_KEYS..].iter().map(|m| m.0).collect();
        assert_eq!(out, Outcome { done: vec![], failed: first, untried: rest });
    }

    /// Listings go on while earlier packs' objects are deleted: they are not held up behind the
    /// DeleteObjects (and so cannot run out their time waiting).
    #[tokio::test]
    async fn listings_go_on_while_objects_are_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let faulty = Arc::new(Faulty { list_delay: Duration::from_millis(100), delete_delay: Duration::from_millis(400), ..Faulty::new(&dir, "-", "-") });
        let store: Arc<dyn BlobStore> = faulty.clone();
        let packs: Vec<PackWork> = (0..4).map(|i| pack(&format!("p/{i}"), 500)).collect();
        let out = delete_pack_objects(&store, &packs, &mut false).await;
        assert_eq!(out.done.len(), 4);
        let ended = faulty.ended.lock().unwrap().clone();
        let first_delete = ended.iter().find(|(what, _)| what == "delete").unwrap().1;
        let listed: Vec<std::time::Instant> = ended.iter().filter(|(what, _)| what.starts_with("list")).map(|(_, at)| *at).collect();
        assert_eq!(listed.len(), 4);
        assert!(listed.iter().all(|at| *at < first_delete), "a listing waited for a DeleteObjects: {ended:?}");
    }

    /// Retries whose listings show far more than their rows count do not keep fresh packs of
    /// their class from beginning: each kind has its own share.
    #[tokio::test]
    async fn retries_listing_more_than_counted_leave_fresh_packs_their_share() {
        let dir = tempfile::tempdir().unwrap();
        let store = faulty(&dir, "-", "r/");
        let retry = |prefix: &str| PackWork { retry: true, ..pack(prefix, 0) };
        let mut packs: Vec<PackWork> = (0..6).map(|i| retry(&format!("r/{i}"))).collect();
        for p in &packs {
            put(&store, &p.s3_prefix, 1_000).await;
        }
        packs.push(pack("f/0", 1));
        put(&store, "f/0", 1).await;
        let out = delete_pack_objects(&store, &packs, &mut false).await;
        // Retries go alone; after the first one's 1,000 objects no further retry begins.
        assert_eq!(out, Outcome { done: vec![packs[6].id], failed: ids(&packs[..1]), untried: ids(&packs[1..6]) });
    }

    /// A pass cancelled (the loop stopped) takes its listings with it.
    #[tokio::test]
    async fn listings_end_with_a_cancelled_pass() {
        let dir = tempfile::tempdir().unwrap();
        let faulty = Arc::new(Faulty { list_delay: Duration::from_millis(300), ..Faulty::new(&dir, "-", "-") });
        let store: Arc<dyn BlobStore> = faulty.clone();
        let packs: Vec<PackWork> = (0..4).map(|i| pack(&format!("p/{i}"), 1)).collect();
        let pass = tokio::spawn(async move { delete_pack_objects(&store, &packs, &mut false).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        pass.abort();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(faulty.ended.lock().unwrap().is_empty(), "a listing went on after its pass was cancelled");
    }

    /// A class begins no further pack once its listings showed `PASS_KEYS` objects; another class
    /// still begins its first.
    #[tokio::test]
    async fn a_class_stops_beginning_packs_at_its_listed_key_bound() {
        let dir = tempfile::tempdir().unwrap();
        let store = faulty(&dir, "-", "-");
        let mut packs: Vec<PackWork> = (0..6).map(|i| pack(&format!("c/{i}"), 0)).collect();
        for p in &packs {
            put(&store, &p.s3_prefix, 1_000).await;
        }
        packs.push(PackWork { class: Class::Abandoned, ..pack("a/0", 0) });
        put(&store, "a/0", 1).await;
        let out = delete_pack_objects(&store, &packs, &mut false).await;
        // Four listings start together; one more after the first (1,000 objects), none after the
        // second (2,000).
        let done: Vec<Uuid> = ids(&packs[..5]).into_iter().chain([packs[6].id]).collect();
        assert_eq!(out, Outcome { done, failed: vec![], untried: vec![packs[5].id] });
    }

    /// Manifests: confirmed ones done, refused ones failed, in DeleteObjects of at most 250.
    #[tokio::test]
    async fn manifests_go_in_batches_and_a_refused_one_is_tried_again() {
        let dir = tempfile::tempdir().unwrap();
        let store = Faulty::new(&dir, "-", "m/refused");
        let mut manifests: Vec<(Uuid, String)> = (0..600).map(|i| (Uuid::new_v4(), format!("m/{i}"))).collect();
        manifests.push((Uuid::new_v4(), "m/refused".to_owned()));
        for (_, key) in &manifests {
            store.put_create_only(key, Bytes::from_static(b"m")).await.unwrap();
        }
        let out = delete_manifest_objects(&store, &manifests, &mut false).await;
        assert_eq!(out.done.len(), 600);
        assert_eq!(out.failed, [manifests[600].0]);
        assert!(out.untried.is_empty());
    }

    #[test]
    fn rows_are_taken_while_their_keys_fit_and_at_least_one() {
        let rows = |counts: &[i32]| counts.iter().map(|&n| pack("p", n)).collect::<Vec<_>>();
        let taken = |rows: Vec<PackWork>, budget, one| {
            let (kept, cut) = within_keys(rows, budget, one);
            (kept.iter().map(|p| p.object_count).collect::<Vec<_>>(), cut)
        };
        assert_eq!(taken(rows(&[1_500, 400, 200]), 2_000, true), (vec![1_500, 400], true));
        assert_eq!(taken(rows(&[2_500, 1]), 2_000, true), (vec![2_500], true));
        assert_eq!(taken(rows(&[2_500]), 2_000, false), (vec![], true));
        assert_eq!(taken(rows(&[0, 0, 0]), 2, true), (vec![0, 0], true));
        assert_eq!(taken(rows(&[1, 1]), 2_000, true), (vec![1, 1], false));
    }
}
