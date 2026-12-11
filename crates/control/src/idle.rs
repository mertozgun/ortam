//! Idle auto-stop. A running Sandbox is idle when it has no open SSH session and no running
//! Execution and its VM does no more than an unused one (`BusyAbove`); once it has been idle
//! for its `idle_stop_secs` Control stops it, as a Stop request would (Final save, the same
//! retries), and records `idle` as the reason. One loop finds the idle Sandboxes; the Stop
//! decides again under the Sandbox's row lock.

use crate::autosave::spawn_save_loop;
use crate::sandboxes::{StopCause, stop_sandbox_core};
use crate::state::ControlState;
use axum::http::StatusCode;
use ortam_proto::{BusyAbove, NodeActivationReport};
use std::time::Duration;
use tokio::task::JoinHandle;
use tracing::{info, warn};
use uuid::Uuid;

/// The shortest idle time a Sandbox can be given. A new SSH session or Execution reaches
/// Control at once, but a session that ends is only seen with the node's next report.
pub const MIN_IDLE_STOP_SECS: i32 = 60;
/// A node's report of open SSH sessions is trusted for this long (five heartbeats).
const REPORT_MAX_AGE: Duration = Duration::from_secs(15);
/// The loop looks for idle Sandboxes four times in this.
const LOOP_PERIOD: Duration = Duration::from_secs(20);

/// Whether a node's report of a running VM is a sign of use: an open SSH session, a running
/// Execution, or a last minute busier than an unused Sandbox's (`BusyAbove`, ADR 0019). A
/// report that cannot tell (the node could not ask for the open sessions, or has not watched
/// the VM for a minute) counts as use.
pub fn report_shows_use(report: &NodeActivationReport, ssh_sessions_unknown: bool, busy_above: BusyAbove) -> bool {
    let worked = report.last_minute.is_none_or(|did| did.shows_use(busy_above));
    report.ssh_connected || report.active_executions > 0 || ssh_sessions_unknown || worked
}

/// What Control knows about one Sandbox that is `Running` on an online node.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct IdleFacts {
    /// `None`: never stopped for being idle.
    pub idle_stop_secs: Option<i32>,
    pub restore_barrier_active: bool,
    pub ssh_connected: bool,
    pub live_executions: i64,
    /// Seconds since the last sign of use: the Sandbox came up, an SSH login, an Execution
    /// starting or ending, or a node report that showed a session, an Execution or a busy VM
    /// (`report_shows_use`) or no longer showed a session that may have been open.
    pub idle_secs: f64,
    /// Seconds since the node last reported.
    pub report_age_secs: f64,
    /// A periodic save of this run failed and none has succeeded since (object storage cannot
    /// be reached from the node).
    pub last_save_failed: bool,
}

/// Why an idle check leaves a Sandbox running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepRunning {
    NeverStops,
    RestoreBarrier,
    SshOpen,
    ExecutionRunning,
    UsedRecently,
    ReportTooOld,
    SaveFailing,
}

/// Whether to stop a running Sandbox for being idle. It is never stopped while it is in use
/// or was until less than `idle_stop_secs` ago, while what Control knows about its SSH
/// sessions is old, during a restore barrier, or while its saves fail: stopping it then would
/// leave its newest files on one server only, startable only there.
pub fn idle_decision(f: &IdleFacts) -> Result<(), KeepRunning> {
    let Some(idle_stop_secs) = f.idle_stop_secs else {
        return Err(KeepRunning::NeverStops);
    };
    if f.restore_barrier_active {
        return Err(KeepRunning::RestoreBarrier);
    }
    if f.ssh_connected {
        return Err(KeepRunning::SshOpen);
    }
    if f.live_executions > 0 {
        return Err(KeepRunning::ExecutionRunning);
    }
    if f.idle_secs < f64::from(idle_stop_secs) {
        return Err(KeepRunning::UsedRecently);
    }
    if f.report_age_secs > REPORT_MAX_AGE.as_secs_f64() {
        return Err(KeepRunning::ReportTooOld);
    }
    if f.last_save_failed {
        return Err(KeepRunning::SaveFailing);
    }
    Ok(())
}

const FACTS: &str = "
    SELECT s.id, s.node_id, s.idle_stop_secs, c.restore_barrier_active, a.ssh_connected,
           (SELECT count(*) FROM executions e WHERE e.sandbox_id = s.id AND e.is_live) AS live_executions,
           -- An Execution is use until it ends, also before a report says so.
           EXTRACT(EPOCH FROM now() - GREATEST(a.last_active_at,
               (SELECT max(e.finished_at) FROM executions e WHERE e.sandbox_id = s.id)))::float8 AS idle_secs,
           EXTRACT(EPOCH FROM now() - n.last_heartbeat_at)::float8 AS report_age_secs,
           -- A Start clears `failing`, and only the run an autosave belongs to can set it.
           ($1 AND COALESCE((s.last_autosave->>'failing')::boolean, false)) AS last_save_failed
    FROM sandboxes s
    JOIN nodes n ON n.id = s.node_id AND n.status = 'online'
    JOIN activations a
      ON a.sandbox_id = s.id
     AND a.cluster_epoch = s.authoritative_epoch
     AND a.generation = s.authoritative_generation
     AND a.node_id = s.node_id
     AND a.phase = 'Running'
     AND a.ended_at IS NULL
    CROSS JOIN cluster_state c
    WHERE c.id = 1 AND s.state = 'Running' AND ($2::uuid IS NULL OR s.id = $2)
    ORDER BY idle_secs DESC, s.id ASC";

#[derive(sqlx::FromRow)]
struct Candidate {
    id: Uuid,
    node_id: String,
    #[sqlx(flatten)]
    facts: IdleFacts,
}

async fn candidates<'e>(
    db: impl sqlx::PgExecutor<'e>,
    autosave_on: bool,
    only: Option<Uuid>,
) -> Result<Vec<Candidate>, sqlx::Error> {
    sqlx::query_as(FACTS).bind(autosave_on).bind(only).fetch_all(db).await
}

/// Records that a running Sandbox is being used now. The caller holds the Sandbox's row lock,
/// so an idle Stop either sees this or has already taken the Sandbox out of `Running`. The time
/// is taken under that lock, not when the caller's transaction began, and never moves back.
pub async fn mark_used<'e>(db: impl sqlx::PgExecutor<'e>, sandbox_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE activations SET last_active_at = GREATEST(clock_timestamp(), last_active_at) WHERE sandbox_id = $1 AND ended_at IS NULL")
        .bind(sandbox_id)
        .execute(db)
        .await
        .map(drop)
}

/// Records an SSH login as use, under the Sandbox's row lock. `false` when the Sandbox is no
/// longer `Running` behind `vsock_socket` (a Stop got there first): the login must not go
/// ahead. ADR 0011 lock order: Tier 0 shared -> Tier 3 `sandboxes` -> Tier 6 `activations`.
pub async fn mark_login(db: &sqlx::PgPool, sandbox_id: Uuid, vsock_socket: &str) -> anyhow::Result<bool> {
    let mut tx = db.begin().await?;
    crate::state::lock_shared_cluster_tx(&mut tx).await?;
    let running: Option<(Uuid,)> = sqlx::query_as(
        "SELECT id FROM sandboxes WHERE id = $1 AND state = 'Running' AND vsock_socket = $2 FOR UPDATE",
    )
    .bind(sandbox_id)
    .bind(vsock_socket)
    .fetch_optional(&mut *tx)
    .await?;
    if running.is_some() {
        record_login(&mut tx, sandbox_id).await?;
    }
    tx.commit().await?;
    Ok(running.is_some())
}

/// Records an SSH login as use and as a session the node's reports may not show yet
/// (`activations.last_login_at`, see the heartbeat's `ssh_connected`). The caller holds the
/// Sandbox's row lock.
async fn record_login(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, sandbox_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE activations SET last_active_at = GREATEST(clock_timestamp(), last_active_at),
                                last_login_at = GREATEST(clock_timestamp(), last_login_at)
         WHERE sandbox_id = $1 AND ended_at IS NULL",
    )
    .bind(sandbox_id)
    .execute(&mut **tx)
    .await
    .map(drop)
}

/// Whether `sandbox_id` is idle right now. `false` also when it is not Running. A Stop for
/// idleness calls this under the Sandbox's row lock, which every new Execution takes too.
pub async fn is_idle<'e>(db: impl sqlx::PgExecutor<'e>, st: &ControlState, sandbox_id: Uuid) -> Result<bool, sqlx::Error> {
    let found = candidates(db, !st.autosave_interval.is_zero(), Some(sandbox_id)).await?;
    Ok(found.first().is_some_and(|c| idle_decision(&c.facts).is_ok()))
}

/// The running Sandboxes to stop for being idle, longest idle first, as `(sandbox, node)`.
pub async fn due_idle_stops(st: &ControlState) -> Result<Vec<(Uuid, String)>, sqlx::Error> {
    let found = candidates(&st.db, !st.autosave_interval.is_zero(), None).await?;
    Ok(found
        .into_iter()
        .filter(|c| idle_decision(&c.facts).is_ok())
        .map(|c| (c.id, c.node_id))
        .collect())
}

/// Stops one idle Sandbox. `stopped`, or `kept` when it was in use again by the time the Stop
/// looked, or `failed`.
pub async fn stop_if_idle(st: &ControlState, sandbox_id: Uuid) -> &'static str {
    match stop_sandbox_core(st, sandbox_id, StopCause::Idle).await {
        Ok(_) => {
            info!(%sandbox_id, "stopped an idle Sandbox");
            "stopped"
        }
        Err((StatusCode::CONFLICT, _)) => "kept",
        Err((code, body)) => {
            warn!(%sandbox_id, %code, error = %body.0, "idle auto-stop failed");
            "failed"
        }
    }
}

/// Starts the idle auto-stop loop: at most one Stop at a time per Sandbox and
/// `autosave_max_per_node` per node.
pub fn spawn_idle_stop_loop(st: ControlState) -> JoinHandle<()> {
    let max_per_node = st.autosave_max_per_node;
    spawn_save_loop(
        st,
        max_per_node,
        "idle auto-stop",
        LOOP_PERIOD,
        |st| async move { due_idle_stops(&st).await },
        |st, id| async move {
            stop_if_idle(&st, id).await;
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A Sandbox with a 10-minute setting that nobody has used for 11 minutes.
    fn idle() -> IdleFacts {
        IdleFacts {
            idle_stop_secs: Some(600),
            restore_barrier_active: false,
            ssh_connected: false,
            live_executions: 0,
            idle_secs: 660.0,
            report_age_secs: 2.0,
            last_save_failed: false,
        }
    }

    #[test]
    fn a_sandbox_is_stopped_only_when_nothing_speaks_against_it() {
        assert_eq!(idle_decision(&idle()), Ok(()));
        let kept = |change: fn(&mut IdleFacts)| {
            let mut f = idle();
            change(&mut f);
            idle_decision(&f).unwrap_err()
        };
        assert_eq!(kept(|f| f.idle_stop_secs = None), KeepRunning::NeverStops);
        assert_eq!(kept(|f| f.restore_barrier_active = true), KeepRunning::RestoreBarrier);
        assert_eq!(kept(|f| f.ssh_connected = true), KeepRunning::SshOpen);
        assert_eq!(kept(|f| f.live_executions = 1), KeepRunning::ExecutionRunning);
        assert_eq!(kept(|f| f.idle_secs = 599.0), KeepRunning::UsedRecently);
        assert_eq!(kept(|f| f.report_age_secs = 16.0), KeepRunning::ReportTooOld);
        assert_eq!(kept(|f| f.last_save_failed = true), KeepRunning::SaveFailing);
    }

    #[test]
    fn a_report_shows_use_by_a_session_a_command_a_busy_vm_or_by_not_knowing() {
        use ortam_proto::VmUsage;
        let busy_above = BusyAbove { cpu_ms_per_min: 3000, net_bytes_per_min: 256, disk_read_bytes_per_min: 4 << 20, disk_written_bytes_per_min: 1 << 20 };
        let did = |cpu_ms, net_bytes, disk_read_bytes, disk_written_bytes| Some(VmUsage { cpu_ms, net_bytes, disk_read_bytes, disk_written_bytes });
        let quiet = NodeActivationReport {
            sandbox_id: Uuid::nil(),
            cluster_epoch: 1,
            generation: 1,
            phase: "Running".into(),
            vsock_socket: None,
            active_executions: 0,
            ssh_connected: false,
            unwritten_since: None,
            unwritten_at: None,
            // The most an unused Sandbox was seen to do (`exp19`, with idle containers).
            last_minute: did(720, 70, 1_155_072, 655_360),
            start_idle_ms: None,
        };
        let shows_use = |change: fn(&mut NodeActivationReport)| {
            let mut report = quiet.clone();
            change(&mut report);
            report_shows_use(&report, false, busy_above)
        };
        assert!(!shows_use(|_| {}));
        assert!(shows_use(|r| r.ssh_connected = true));
        assert!(shows_use(|r| r.active_executions = 1));
        assert!(report_shows_use(&quiet, true, busy_above), "open sessions unknown");
        assert!(shows_use(|r| r.last_minute = None), "the VM's last minute unknown");
        // One signal over its limit is enough; at the limit is not over it.
        let at_limits = NodeActivationReport { last_minute: did(3000, 256, 4 << 20, 1 << 20), ..quiet.clone() };
        assert!(!report_shows_use(&at_limits, false, busy_above));
        for over in [did(3001, 0, 0, 0), did(0, 257, 0, 0), did(0, 0, (4 << 20) + 1, 0), did(0, 0, 0, (1 << 20) + 1)] {
            let report = NodeActivationReport { last_minute: over, ..quiet.clone() };
            assert!(report_shows_use(&report, false, busy_above), "{over:?}");
        }
        // What was measured for work with nobody connected: the quietest minute of a request
        // to a web API, and a build.
        // Measured too: a reader that waits on the disk, and a SQLite writer.
        for work in [did(250, 292, 0, 0), did(115_000, 0, 0, 0), did(1_686, 0, 189_595_648, 0), did(872, 0, 0, 8_388_608)] {
            assert!(report_shows_use(&NodeActivationReport { last_minute: work, ..quiet.clone() }, false, busy_above));
        }
    }

    #[test]
    fn the_idle_time_is_the_sandboxs_own_setting_to_the_second() {
        let after = |idle_stop_secs, idle_secs| {
            idle_decision(&IdleFacts { idle_stop_secs: Some(idle_stop_secs), idle_secs, ..idle() })
        };
        assert_eq!(after(60, 59.9), Err(KeepRunning::UsedRecently));
        assert_eq!(after(60, 60.0), Ok(()));
        assert_eq!(after(3600, 660.0), Err(KeepRunning::UsedRecently));
        assert_eq!(after(3600, 3600.0), Ok(()));
        // A report as old as it may be still counts.
        assert_eq!(idle_decision(&IdleFacts { report_age_secs: 15.0, ..idle() }), Ok(()));
    }
}
