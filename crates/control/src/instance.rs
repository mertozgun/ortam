//! One `ortam-control` serves a database at a time.
//!
//! Idempotency, the scheduler loops and the in-memory limits all assume a single Control. The
//! process that serves holds a PostgreSQL session advisory lock on a connection of its own for
//! as long as it runs; a second one finds the lock held and refuses to start. PostgreSQL
//! releases the lock when that connection ends, so a crashed Control leaves nothing behind.
//!
//! If the connection is lost while serving, the lock is gone with it and another Control could
//! start, so this one stops (`InstanceLock::lost`). The loss is noticed within
//! `CHECK_EVERY + CHECK_TIMEOUT`; for that long at most, two could serve.
//!
//! Host commands that read, or change the database in one transaction of their own, run next
//! to a serving Control without the lock. `mark-restored` must not: its transaction takes the
//! same lock (`restore::mark_restored`), so it is refused while a Control serves, and no
//! Control starts until it has committed.

use anyhow::{Context, Result, bail};
use sqlx::postgres::PgConnectOptions;
use sqlx::{ConnectOptions as _, PgConnection};
use std::time::Duration;

/// Advisory lock key of the serving Control. Session-level, so it is unrelated to the
/// transaction-level `state::CLUSTER_LOCK_ID`.
pub const INSTANCE_LOCK_ID: i64 = 7_959_099_722_222_223;

const CHECK_EVERY: Duration = Duration::from_secs(1);
const CHECK_TIMEOUT: Duration = Duration::from_secs(5);

/// The held lock. Dropping it closes the connection, which releases the lock.
pub struct InstanceLock {
    watch: tokio::task::JoinHandle<String>,
}

impl InstanceLock {
    /// Takes the lock, or fails at once when another process holds it.
    pub async fn acquire(options: &PgConnectOptions) -> Result<Self> {
        let mut conn: PgConnection = options.connect().await.context("connect for the instance lock")?;
        let held: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
            .bind(INSTANCE_LOCK_ID)
            .fetch_one(&mut conn)
            .await
            .context("take the instance lock")?;
        if !held {
            bail!(
                "another ortam-control is serving this database, or `mark-restored` is running on it: \
                 only one may at a time. Stop the other one first"
            );
        }
        let watch = tokio::spawn(async move {
            loop {
                tokio::time::sleep(CHECK_EVERY).await;
                let alive = tokio::time::timeout(CHECK_TIMEOUT, sqlx::query("SELECT 1").execute(&mut conn)).await;
                match alive {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => return e.to_string(),
                    Err(_) => return format!("no answer within {} s", CHECK_TIMEOUT.as_secs()),
                }
            }
        });
        Ok(Self { watch })
    }

    /// Resolves when the lock's connection is lost, with the reason. The lock is then no
    /// longer held and the process must stop serving.
    pub async fn lost(&mut self) -> String {
        match (&mut self.watch).await {
            Ok(reason) => reason,
            Err(e) => format!("the lock watcher ended: {e}"),
        }
    }
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        self.watch.abort();
    }
}
