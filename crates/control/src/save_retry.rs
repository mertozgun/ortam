//! Saves of disks that are ahead of object storage while no VM runs on them (ADR 0015). When
//! the upload at Stop fails, the Sandbox ends `Stopped` with its newest data on one server only;
//! when its VM ends without a Stop (a crash, a server reboot), it is `Lost` with its disk intact
//! there. One loop asks that server to save the disk, with a growing wait between attempts,
//! until it is in object storage (a `Lost` Sandbox is then `Stopped`) or the Sandbox is
//! started, deleted or rolled back.

use crate::autosave::spawn_save_loop;
use crate::snapshots_gc::{SaveKind, save_sandbox};
use crate::state::{ControlState, lock_shared_cluster_tx};
use tokio::task::JoinHandle;
use tracing::{info, warn};
use uuid::Uuid;

/// The wait doubles with every failed retry, this many times at most: 32 times the base.
const MAX_BACKOFF_DOUBLINGS: i32 = 5;

/// The wait between a failed Stop and its first retry, or `None` when retries are off.
pub fn first_retry_delay_ms(st: &ControlState) -> Option<i64> {
    (!st.save_retry_base.is_zero()).then(|| st.save_retry_base.as_millis() as i64)
}

/// A Sandbox (`s`) whose disk is ahead of object storage and at rest on its node: `Stopped`
/// after a failed Final upload, or `Lost` with its disk intact, and no activation open.
pub const AHEAD_AT_REST: &str = "((s.state = 'Stopped' OR (s.state = 'Lost' AND s.recovery_state = 'local_disk_intact'))
     AND s.local_ahead_of_s3 AND s.local_ahead_generation IS NOT NULL
     AND NOT EXISTS (SELECT 1 FROM activations a WHERE a.sandbox_id = s.id AND a.ended_at IS NULL))";

/// Sandboxes whose disk is ahead of object storage at rest (`AHEAD_AT_REST`), held by an online
/// node, whose next attempt is due: longest waiting first, as `(sandbox, node)`. One with no
/// attempt planned (it was just lost, or its Stop failed while retries were off) is due at once.
pub async fn due_save_retries(st: &ControlState) -> Result<Vec<(Uuid, String)>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT s.id, s.node_id
         FROM sandboxes s
         JOIN nodes n ON n.id = s.node_id AND n.status = 'online'
         WHERE {AHEAD_AT_REST}
           AND COALESCE(s.save_retry_next_at, '-infinity') <= now()
         ORDER BY s.save_retry_next_at ASC NULLS FIRST, s.id ASC"
    ))
    .fetch_all(&st.db)
    .await
}

/// Runs one attempt. `saved` when the disk is now in object storage (the Sandbox is `Stopped`
/// and `current`), `failed` otherwise. A failure is recorded on the Sandbox, with the next
/// attempt twice as far away as the last and `save_status` `failed`, only while its disk is
/// still ahead at rest on the generation the attempt was for: one that lost to a Start or a
/// Delete leaves no trace, also when the Sandbox has since stopped again with a newer disk.
pub async fn retry_stopped_save(st: &ControlState, sandbox_id: Uuid) -> &'static str {
    let retried: Option<(i64, i64, Option<i64>)> = sqlx::query_as(
        "SELECT authoritative_epoch, authoritative_generation, local_ahead_generation FROM sandboxes WHERE id = $1",
    )
    .bind(sandbox_id)
    .fetch_optional(&st.db)
    .await
    .unwrap_or_default();
    let Some((epoch, generation, disk_generation)) = retried else {
        return "failed";
    };
    let (code, body) = match save_sandbox(st, sandbox_id, SaveKind::StoppedDisk, Uuid::new_v4()).await {
        Ok(saved) => {
            info!(%sandbox_id, restore_point_id = ?saved.restore_point_id, changed_bytes = saved.changed_bytes, uploaded_bytes = saved.uploaded_bytes, "Final upload retry saved the stopped disk");
            return "saved";
        }
        Err(e) => e,
    };
    let error = format!("{code}: {}", body.0["error"].as_str().unwrap_or_default());
    warn!(%sandbox_id, %error, "Final upload retry failed");
    let recorded: Result<(), sqlx::Error> = async {
        let mut tx = st.db.begin().await?;
        let _ = lock_shared_cluster_tx(&mut tx).await;
        // Tier 2 before Tier 3, as the save's commit: a revocation or rejoin is seen.
        sqlx::query("SELECT n.id FROM nodes n JOIN sandboxes s ON s.node_id = n.id WHERE s.id = $1 FOR NO KEY UPDATE OF n")
            .bind(sandbox_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(&format!(
            "UPDATE sandboxes s
             SET save_retry_attempts = save_retry_attempts + 1,
                 save_retry_error = $2,
                 save_status = 'failed',
                 save_retry_next_at = now()
                     + ($3::bigint << LEAST(save_retry_attempts + 1, $4)) * interval '1 millisecond'
             WHERE s.id = $1 AND {AHEAD_AT_REST}
               -- A server no longer trusted gets no retry; there is none to show.
               AND EXISTS (SELECT 1 FROM nodes n WHERE n.id = s.node_id AND n.revoked_at IS NULL
                               AND n.status <> 'fenced' AND NOT n.rejoin_quarantine_pending)
               AND s.authoritative_epoch = $5 AND s.authoritative_generation = $6
               AND s.local_ahead_generation IS NOT DISTINCT FROM $7"
        ))
        .bind(sandbox_id)
        .bind(&error)
        .bind(st.save_retry_base.as_millis() as i64)
        .bind(MAX_BACKOFF_DOUBLINGS)
        .bind(epoch)
        .bind(generation)
        .bind(disk_generation)
        .execute(&mut *tx)
        .await?;
        tx.commit().await
    }
    .await;
    if let Err(e) = recorded {
        warn!(%sandbox_id, "record Final upload retry: {e}");
    }
    "failed"
}

/// Starts the retry loop, unless retries are turned off (base delay zero).
pub fn spawn_save_retry_loop(st: ControlState) -> Option<JoinHandle<()>> {
    if st.save_retry_base.is_zero() {
        return None;
    }
    Some(spawn_save_loop(
        st.clone(),
        st.autosave_max_per_node,
        "Final upload retry",
        st.save_retry_base,
        |st| async move { due_save_retries(&st).await },
        |st, id| async move {
            retry_stopped_save(&st, id).await;
        },
    ))
}
