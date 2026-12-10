//! The Ortam step after a PostgreSQL restore (ADR 0012).
//!
//! PostgreSQL is the only Control state and is restored with standard tooling. A restore
//! changes the PostgreSQL timeline; Control stores the timeline it last served on and refuses
//! to serve on a different one until the operator runs `ortam-control mark-restored`, which
//! allocates a new cluster epoch and engages the node barrier and disk quarantine (ADR 0011).

use crate::state::{lock_exclusive_cluster_tx, lock_packs_ordered_tx};
use anyhow::{Context, Result, bail};
use ortam_pki::valid_node_id;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

/// Timeline PostgreSQL is currently writing WAL on. Read from the current WAL file name, which
/// reflects a promotion immediately (the control file's checkpoint copy can lag behind one).
pub async fn current_pg_timeline(db: &PgPool) -> Result<i64> {
    let tli: i64 = sqlx::query_scalar(
        "SELECT ('x' || substr(pg_walfile_name(pg_current_wal_lsn()), 1, 8))::bit(32)::bigint",
    )
    .fetch_one(db)
    .await
    .context("read current PostgreSQL timeline")?;
    Ok(tli)
}

/// The timeline Control last served on and the one PostgreSQL writes on now, when they differ:
/// the database was restored and `mark-restored` has not run since. None before Control first
/// served it, also when the database has no cluster yet. Reads only.
pub async fn restored_not_marked(db: &PgPool) -> Result<Option<(i64, i64)>> {
    let cluster: bool = sqlx::query_scalar("SELECT to_regclass('public.cluster_state') IS NOT NULL").fetch_one(db).await?;
    if !cluster {
        return Ok(None);
    }
    let stored: Option<i64> = sqlx::query_scalar("SELECT pg_timeline_id FROM cluster_state WHERE id = 1")
        .fetch_optional(db)
        .await
        .context("read the timeline Control last served on")?
        .flatten();
    let current = current_pg_timeline(db).await?;
    Ok(stored.filter(|stored| *stored != current).map(|stored| (stored, current)))
}

/// Startup gate: records `current_timeline` on first run, passes when it matches the stored
/// one, and refuses when it differs (the database was restored and `mark-restored` has not run).
pub async fn ensure_timeline_unchanged(db: &PgPool, current_timeline: i64) -> Result<()> {
    let stored: i64 = sqlx::query_scalar(
        "UPDATE cluster_state SET pg_timeline_id = COALESCE(pg_timeline_id, $1)
         WHERE id = 1 RETURNING pg_timeline_id",
    )
    .bind(current_timeline)
    .fetch_one(db)
    .await?;
    if stored != current_timeline {
        bail!(
            "PostgreSQL timeline changed ({stored} -> {current_timeline}): this database was restored. \
             Stop every Control that served the old database, then run \
             `ortam-control mark-restored --confirm-old-control-stopped` before starting Control"
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarkRestoredReport {
    pub cluster_epoch: i64,
    pub barrier_token: Uuid,
    pub restore_barrier_active: bool,
    pub waiting_nodes: Vec<String>,
    pub fenced_nodes: Vec<String>,
    pub sandboxes_to_cold_restore: i64,
}

/// Allocates a new `(cluster_epoch, barrier_token)` and treats the database as the only truth:
/// - every non-Deleted Sandbox becomes `Lost(rollback_to_restore_point)` at `(new_epoch, 0)`
///   with no node and no pending local save, so its next Start cold-restores from its last
///   restore point;
/// - open activations and live executions are closed, in-flight pack pins dropped, and
///   uncommitted packs and manifests retired;
/// - the quarantine inventory is cleared (nodes report their authoritative inventory);
/// - every non-fenced node becomes `unreachable`, and every node, fenced ones too, is below the
///   new epoch, so it must stop its VMs, quarantine its local disks and report in, or be
///   fence-confirmed. A node fenced in the restored database may have enrolled again after the
///   restore point and run Sandboxes there; the database cannot tell.
///
/// `missing_nodes` are servers that exist but are absent from the restored database (added
/// after the last archived WAL). Each gets an `unreachable` row so it holds the barrier like
/// any known node, until its first heartbeat acknowledges the new epoch or it is fence-confirmed.
/// One the restored database knows already holds the barrier, as every node does.
///
/// `min_epoch` is a floor for the new epoch, for when a node already holds a higher epoch than
/// the wall clock would give (the clock went backwards between restores).
///
/// Takes the Tier 0 lock exclusively, then locks rows in the total lock order.
pub async fn mark_restored(
    db: &PgPool,
    current_timeline: i64,
    missing_nodes: &[String],
    min_epoch: Option<i64>,
) -> Result<MarkRestoredReport> {
    for id in missing_nodes {
        if !valid_node_id(id) {
            bail!("invalid --missing-node '{id}'");
        }
    }

    let mut tx = db.begin().await?;
    // No Control may serve while this runs. A serving Control holds this lock for its session;
    // taken here for the transaction, it also keeps one from starting until the commit.
    let alone: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
        .bind(crate::instance::INSTANCE_LOCK_ID)
        .fetch_one(&mut *tx)
        .await?;
    if !alone {
        bail!("an ortam-control is serving this database: stop it, then run mark-restored again");
    }
    lock_exclusive_cluster_tx(&mut tx).await?;

    // The restored database may predate an earlier `mark-restored` (same backup restored twice,
    // or a restore to an earlier point), so its own epoch is not enough: nodes may already hold
    // a higher one. The wall clock in microseconds keeps epochs increasing across restores.
    let (db_epoch, clock_micros): (i64, i64) = sqlx::query_as(
        "SELECT cluster_epoch, (extract(epoch FROM clock_timestamp()) * 1000000)::bigint
         FROM cluster_state WHERE id = 1 FOR UPDATE",
    )
    .fetch_one(&mut *tx)
    .await?;
    let new_epoch = db_epoch
        .checked_add(1)
        .context("cluster_epoch overflow")?
        .max(clock_micros)
        .max(min_epoch.unwrap_or(0));
    if new_epoch >= MAX_CLUSTER_EPOCH {
        bail!("cluster epoch {new_epoch} is out of range");
    }
    let _nodes: Vec<String> =
        sqlx::query_scalar("SELECT id FROM nodes ORDER BY id ASC FOR NO KEY UPDATE")
            .fetch_all(&mut *tx)
            .await?;
    for id in missing_nodes {
        sqlx::query(
            // No heartbeat was ever seen from it, and the restore review must not take the time
            // of this command for the restore point.
            "INSERT INTO nodes(id, rpc_addr, ssh_addr, total_vcpus, total_ram_mib, total_disk_mib,
                               status, barrier_cleared_epoch, last_heartbeat_at)
             VALUES ($1, '', '', 0, 0, 0, 'unreachable', 0, 'epoch')
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
    }
    let new_token = Uuid::new_v4();

    let _sandboxes: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM sandboxes ORDER BY id ASC FOR UPDATE")
            .fetch_all(&mut *tx)
            .await?;
    let sandboxes_to_cold_restore = sqlx::query(
        "UPDATE sandboxes
         SET state = 'Lost',
             recovery_state = 'rollback_to_restore_point',
             authoritative_epoch = $1,
             authoritative_generation = 0,
             node_id = NULL,
             vsock_socket = NULL,
             ssh_connected = false,
             local_ahead_of_s3 = false,
             local_ahead_generation = NULL,
             save_status = 'current',
             updated_at = now()
         WHERE state <> 'Deleted'",
    )
    .bind(new_epoch)
    .execute(&mut *tx)
    .await?
    .rows_affected() as i64;

    let _quarantined: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM quarantined_disks ORDER BY id ASC FOR UPDATE")
            .fetch_all(&mut *tx)
            .await?;
    sqlx::query("DELETE FROM quarantined_disks")
        .execute(&mut *tx)
        .await?;

    sqlx::query(
        "UPDATE activations SET ended_at = now(), end_reason = 'marked_restored', reserved_disk_mib = 0
         WHERE ended_at IS NULL",
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE executions
         SET outcome = COALESCE(outcome, 'machine_lost'),
             is_live = false,
             finished_at = COALESCE(finished_at, now())
         WHERE is_live = true",
    )
    .execute(&mut *tx)
    .await?;

    let inflight_packs: Vec<Uuid> = sqlx::query_scalar(
        "SELECT DISTINCT pack_id FROM pack_references
         WHERE owner_kind IN ('snapshot_inflight', 'stop_inflight', 'promote_inflight')",
    )
    .fetch_all(&mut *tx)
    .await?;
    let uncommitted_packs: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM packs
         WHERE committed_at IS NULL AND retired_at IS NULL AND deleted_at IS NULL",
    )
    .fetch_all(&mut *tx)
    .await?;
    let touched_packs: Vec<Uuid> = inflight_packs
        .iter()
        .chain(&uncommitted_packs)
        .copied()
        .collect();
    if !touched_packs.is_empty() {
        lock_packs_ordered_tx(&mut tx, &touched_packs).await?;
        sqlx::query(
            "DELETE FROM pack_references
             WHERE owner_kind IN ('snapshot_inflight', 'stop_inflight', 'promote_inflight')",
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE packs p
             SET unreferenced_at = COALESCE(p.unreferenced_at, now()),
                 retired_at = CASE WHEN p.committed_at IS NULL THEN COALESCE(p.retired_at, now()) ELSE p.retired_at END
             WHERE p.id = ANY($1)
               AND p.deleted_at IS NULL
               AND NOT EXISTS (SELECT 1 FROM pack_references pr WHERE pr.pack_id = p.id)",
        )
        .bind(&touched_packs)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query(
        "UPDATE allocated_manifests
         SET retired_at = now(), abandoned_at = COALESCE(abandoned_at, now())
         WHERE id IN (
             SELECT id FROM allocated_manifests
             WHERE committed_at IS NULL AND retired_at IS NULL AND deleted_at IS NULL
             ORDER BY id ASC FOR UPDATE
         )",
    )
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "UPDATE nodes
         SET quarantined_disk_mib = 0,
             reserved_disk_mib = 0,
             status = CASE WHEN status = 'fenced' THEN status ELSE 'unreachable' END",
    )
    .execute(&mut *tx)
    .await?;
    let waiting_nodes: Vec<String> = sqlx::query_scalar(&format!("SELECT id FROM nodes WHERE {HOLDS_BARRIER} ORDER BY id ASC"))
        .bind(new_epoch)
        .fetch_all(&mut *tx)
        .await?;
    let fenced_nodes: Vec<String> =
        sqlx::query_scalar("SELECT id FROM nodes WHERE status = 'fenced' ORDER BY id ASC")
            .fetch_all(&mut *tx)
            .await?;
    let restore_barrier_active = !waiting_nodes.is_empty();

    sqlx::query(
        "UPDATE cluster_state
         SET cluster_epoch = $1,
             barrier_token = $2,
             restore_barrier_active = $3,
             restored_at = now(),
             pg_timeline_id = $4
         WHERE id = 1",
    )
    .bind(new_epoch)
    .bind(new_token)
    .bind(restore_barrier_active)
    .bind(current_timeline)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(MarkRestoredReport {
        cluster_epoch: new_epoch,
        barrier_token: new_token,
        restore_barrier_active,
        waiting_nodes,
        fenced_nodes,
        sandboxes_to_cold_restore,
    })
}

/// What the operator should look at again after a restore (ADR 0014). A restore brings back
/// the database as it was at the restore point: a credential created after that point is
/// gone. A revocation is answered only once it is in the WAL archive (`durable.rs`), so it is
/// kept, unless its answer said the archive had not confirmed it. Changes made shortly before
/// the restore point show what was going on, so the operator can revoke again what needs it.
///
/// One list per kind of change; a new kind is one more field.
#[derive(Debug, Serialize)]
pub struct RestoreReview {
    /// The newest time the restored database knows of.
    pub restore_point: chrono::DateTime<chrono::Utc>,
    pub window_hours: i64,
    pub api_keys_created: Vec<ReviewedApiKey>,
    pub api_keys_revoked: Vec<ReviewedApiKey>,
    pub organizations_created: Vec<ReviewedOrganization>,
    /// A node enrolled after the restore point is unknown to the restored database and must
    /// join again; these enrolled shortly before it.
    pub nodes_enrolled: Vec<ReviewedNode>,
    /// These were revoked shortly before the restore point.
    pub nodes_revoked: Vec<ReviewedNode>,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct ReviewedNode {
    pub id: String,
    pub enrolled_at: Option<chrono::DateTime<chrono::Utc>>,
    pub revoked_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct ReviewedApiKey {
    pub id: String,
    pub organization_id: Uuid,
    pub scope: String,
    pub name: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub revoked_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct ReviewedOrganization {
    pub id: Uuid,
    pub name: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// Lists the changes made in the `window_hours` before the restore point. Times are the
/// database's own, never this machine's clock, so an old backup is judged by its own time.
/// The restore point is read only from timestamps `mark_restored` never writes (it rewrites
/// every Sandbox's `updated_at`, so that is not one of them), so running it any number of
/// times gives the same restore point and the same lists.
pub async fn restore_review(db: &PgPool, window_hours: i64) -> Result<RestoreReview> {
    if window_hours < 1 {
        bail!("the review window must be at least 1 hour");
    }
    let restore_point: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "SELECT GREATEST(
             (SELECT max(GREATEST(last_heartbeat_at, enrolled_at, revoked_at)) FROM nodes),
             (SELECT max(published_at) FROM restore_points),
             (SELECT max(GREATEST(created_at, revoked_at)) FROM api_keys),
             (SELECT max(created_at) FROM organizations),
             (SELECT last_backup_ok_at FROM cluster_state WHERE id = 1))",
    )
    .fetch_one(db)
    .await
    .context("the restored database holds no timestamp to take as the restore point")?;
    let since = restore_point - chrono::Duration::hours(window_hours);

    const KEY_COLUMNS: &str = "id, organization_id, scope, name, created_at, revoked_at";
    let api_keys_created = sqlx::query_as(&format!(
        "SELECT {KEY_COLUMNS} FROM api_keys WHERE created_at >= $1 ORDER BY created_at ASC, id ASC"
    ))
    .bind(since)
    .fetch_all(db)
    .await?;
    let api_keys_revoked = sqlx::query_as(&format!(
        "SELECT {KEY_COLUMNS} FROM api_keys WHERE revoked_at >= $1 ORDER BY revoked_at ASC, id ASC"
    ))
    .bind(since)
    .fetch_all(db)
    .await?;
    let organizations_created = sqlx::query_as(
        "SELECT id, name, created_at FROM organizations WHERE created_at >= $1
         ORDER BY created_at ASC, id ASC",
    )
    .bind(since)
    .fetch_all(db)
    .await?;
    let nodes_enrolled = sqlx::query_as(
        "SELECT id, enrolled_at, revoked_at FROM nodes WHERE enrolled_at >= $1
         ORDER BY enrolled_at ASC, id ASC",
    )
    .bind(since)
    .fetch_all(db)
    .await?;
    let nodes_revoked = sqlx::query_as(
        "SELECT id, enrolled_at, revoked_at FROM nodes WHERE revoked_at >= $1
         ORDER BY revoked_at ASC, id ASC",
    )
    .bind(since)
    .fetch_all(db)
    .await?;
    Ok(RestoreReview {
        restore_point,
        window_hours,
        api_keys_created,
        api_keys_revoked,
        organizations_created,
        nodes_enrolled,
        nodes_revoked,
    })
}

/// The condition on a `nodes` row under which a restore barrier at epoch `$1` waits for that
/// node: it has neither reported in at that epoch with no VM running (`api_node_heartbeat`) nor
/// been fence-confirmed since the epoch began. Fenced nodes too: one fenced in a restored
/// database may have enrolled again after its restore point.
pub const HOLDS_BARRIER: &str = "barrier_cleared_epoch < $1";

/// Epochs at or above this are refused, both from nodes and for `--min-epoch`.
pub const MAX_CLUSTER_EPOCH: i64 = i64::MAX - 1_000_000;

/// Node ids in the database, for the operator to compare with the real servers.
pub async fn known_nodes(db: &PgPool) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar("SELECT id FROM nodes ORDER BY id ASC")
        .fetch_all(db)
        .await?)
}

/// Records a successful PostgreSQL backup, and when the oldest backup still kept was started.
/// Destructive GC runs only while the report is recent, and deletes only what was unreferenced
/// before `oldest_backup_start` (`snapshots_gc::backup_horizon`).
pub async fn report_backup_ok(
    db: &PgPool,
    oldest_backup_start: chrono::DateTime<chrono::Utc>,
) -> Result<chrono::DateTime<chrono::Utc>> {
    // The report of a backup taken before mark-restored would move the restore review's window
    // (`restore_review` reads last_backup_ok_at), from a timer left running, say.
    if let Some((stored, current)) = restored_not_marked(db).await? {
        bail!(
            "this database was restored (PostgreSQL timeline {stored} -> {current}) and is not marked restored: \
             a backup is reported only after `ortam-control mark-restored`"
        );
    }
    let at = sqlx::query_scalar(
        "UPDATE cluster_state SET last_backup_ok_at = now(), oldest_backup_started_at = $1
         WHERE id = 1 AND $1 <= now()
         RETURNING last_backup_ok_at",
    )
    .bind(oldest_backup_start)
    .fetch_optional(db)
    .await?;
    // A time in the future would let GC delete what a kept backup still references.
    at.with_context(|| format!("the oldest backup cannot have started in the future ({oldest_backup_start})"))
}
