//! Security changes that survive a disaster restore.
//!
//! A restore brings the database back as of the last archived WAL segment, and PostgreSQL
//! archives a segment only once it is complete. A revocation or a delete that sits in the
//! segment still being written would come back after a restore. So the routes that take
//! access away or delete data (`API key revoke`, `SSH access` removals, `node revoke`,
//! Sandbox and Snapshot `Delete`) finish the current segment after their commit
//! (`pg_switch_wal`) and wait until PostgreSQL has archived it and every segment before it,
//! before they answer. PostgreSQL marks a segment `.done` in `pg_wal/archive_status` once
//! `archive_command` has succeeded for it, and removes a segment file from `pg_wal` only
//! after that. Control waits until every segment file up to its own that is still in
//! `pg_wal` is marked done. It does not go by `pg_stat_archiver.last_archived_wal`: after a
//! crash or a promotion PostgreSQL may archive a later segment before an earlier one. Nor by
//! the absence of a `.ready` mark: PostgreSQL carries on when it cannot write one, and
//! writes it at the next checkpoint.
//!
//! - Archiving off (`archive_mode = off`, as in development): nothing to wait for; the
//!   answer carries `durable_off_server: null`.
//! - Archived in time: `durable_off_server: true`.
//! - Not archived within [`ARCHIVE_WAIT`] (the archive is slow or failing): the change
//!   stands, and the answer says `durable_off_server: false`. PostgreSQL keeps retrying the
//!   segment by itself; repeating the request waits again.
//! - After a database restore or a standby's promotion (`mark-restored`), until a backup is
//!   reported: `false` as well. The archive may lack WAL from before that point (a promoted
//!   standby marks the segments it received as done without archiving them), so WAL archived
//!   now is only restorable on top of a backup taken after it.
//!
//! Requests that commit while a segment is on its way share the next one: one segment per
//! archive round trip, however many callers wait. While a segment that was ended here is not
//! archived, no further one is ended, so an archive that is down does not make these requests
//! fill the server with WAL. A segment is 16 MiB on the server and is compressed in the
//! archive (an almost empty one to about 1 KB by pgBackRest with zstd).

use anyhow::{Result, bail};
use sqlx::PgPool;
use std::time::Duration;
use tracing::warn;

/// Longest a request waits for its WAL segment to be archived.
pub const ARCHIVE_WAIT: Duration = Duration::from_secs(10);
const POLL_EVERY: Duration = Duration::from_millis(10);

/// Whether a committed change is in the WAL archive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OffServer {
    /// WAL archiving is off: there is no archive to be in.
    NoArchive,
    Archived,
    /// Archiving is on, and the segment was not reported archived in time.
    NotYet,
}

impl OffServer {
    /// The `durable_off_server` field of an answer.
    pub fn json(self) -> serde_json::Value {
        match self {
            OffServer::NoArchive => serde_json::Value::Null,
            OffServer::Archived => true.into(),
            OffServer::NotYet => false.into(),
        }
    }
}

/// The WAL archive of the database Control serves, as far as this process has seen it.
pub struct WalArchive {
    /// Held while a segment is on its way, so that everyone who committed meanwhile shares
    /// the next segment.
    seen: tokio::sync::Mutex<Seen>,
    wait: Duration,
}

#[derive(Default)]
struct Seen {
    /// WAL before this position (an LSN as a byte count) is archived.
    archived_before: i64,
    /// A segment ended here and not yet seen archived: the position it ends at, and its name.
    on_its_way: Option<(i64, String)>,
}

impl Default for WalArchive {
    fn default() -> Self {
        Self::with_wait(ARCHIVE_WAIT)
    }
}

impl WalArchive {
    pub fn with_wait(wait: Duration) -> Self {
        Self {
            seen: tokio::sync::Mutex::default(),
            wait,
        }
    }

    /// Call after the commit of a change that must not come back after a restore. Returns
    /// once everything committed so far is in the WAL archive, or the wait is over. Never
    /// fails the request: the change is committed either way.
    pub async fn wait_archived(&self, db: &PgPool) -> OffServer {
        match tokio::time::timeout(self.wait, self.archive(db)).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(e)) => {
                warn!(event = "wal_archive_wait_failed", "could not confirm the WAL archive: {e}");
                OffServer::NotYet
            }
            Err(_) => {
                warn!(
                    event = "wal_archive_wait_timeout",
                    wait_ms = self.wait.as_millis() as u64,
                    "the WAL segment was not archived in time; check pg_stat_archiver"
                );
                OffServer::NotYet
            }
        }
    }

    async fn archive(&self, db: &PgPool) -> Result<OffServer, sqlx::Error> {
        let (archiving, committed, backup_since_restore): (bool, i64, bool) = sqlx::query_as(
            "SELECT current_setting('archive_mode') <> 'off', (pg_current_wal_insert_lsn() - '0/0')::bigint,
                    restored_at IS NULL OR COALESCE(last_backup_ok_at > restored_at, false)
             FROM cluster_state WHERE id = 1",
        )
        .fetch_one(db)
        .await?;
        if !archiving {
            return Ok(OffServer::NoArchive);
        }
        if !backup_since_restore {
            warn!(
                event = "wal_archive_without_backup",
                "no backup was reported since mark-restored: nothing is confirmed archived until one is"
            );
            return Ok(OffServer::NotYet);
        }
        let mut seen = self.seen.lock().await;
        if committed <= seen.archived_before {
            return Ok(OffServer::Archived);
        }
        // Segments are archived in order: nothing ended now could be archived before the one
        // that is already waiting. So that one first, and no new one while it waits.
        if let Some((end, segment)) = seen.on_its_way.clone() {
            archived(db, &segment).await?;
            *seen = Seen { archived_before: end, on_its_way: None };
        }
        // Ends the segment being written. When nothing was written since the last switch it
        // does nothing and names the segment before the current one, which is the newest one
        // that can be archived.
        let (end, segment): (i64, String) =
            sqlx::query_as("SELECT (lsn - '0/0')::bigint, pg_walfile_name(lsn) FROM pg_switch_wal() AS lsn")
                .fetch_one(db)
                .await?;
        seen.on_its_way = Some((end, segment.clone()));
        archived(db, &segment).await?;
        *seen = Seen { archived_before: end, on_its_way: None };
        Ok(OffServer::Archived)
    }
}

/// Returns once `segment` and every WAL segment before it are archived: each one still in
/// `pg_wal` is marked done. The caller bounds the wait.
async fn archived(db: &PgPool, segment: &str) -> Result<(), sqlx::Error> {
    loop {
        // A segment's name is 24 hex digits; history and backup files have other names.
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM pg_ls_waldir() AS wal
                 WHERE wal.name ~ '^[0-9A-F]{24}$' AND wal.name <= $1
                   AND NOT EXISTS (
                       SELECT 1 FROM pg_ls_archive_statusdir() AS status
                       WHERE status.name = wal.name || '.done'))",
        )
        .bind(segment)
        .fetch_one(db)
        .await?;
        if !waiting {
            return Ok(());
        }
        tokio::time::sleep(POLL_EVERY).await;
    }
}

/// Start-up check: with WAL archiving on, Control's database user must be allowed to end a
/// WAL segment and to see which segments wait to be archived, or no security change could
/// ever be confirmed archived.
pub async fn ensure_can_switch_wal(db: &PgPool) -> Result<()> {
    let (archiving, allowed, user): (bool, bool, String) = sqlx::query_as(
        "SELECT current_setting('archive_mode') <> 'off',
                has_function_privilege(current_user, 'pg_switch_wal()', 'EXECUTE')
                    AND has_function_privilege(current_user, 'pg_ls_waldir()', 'EXECUTE')
                    AND has_function_privilege(current_user, 'pg_ls_archive_statusdir()', 'EXECUTE'),
                current_user::text",
    )
    .fetch_one(db)
    .await?;
    if archiving && !allowed {
        bail!(
            "WAL archiving is on, but the database user \"{user}\" may not end a WAL segment or see the archive \
             status, so revocations and deletes could not be confirmed archived. As a PostgreSQL superuser run: \
             GRANT EXECUTE ON FUNCTION pg_switch_wal(), pg_ls_waldir(), pg_ls_archive_statusdir() TO \"{user}\";"
        );
    }
    Ok(())
}
