//! Periodic autosave of running Sandboxes (ADR 0013): one loop picks the Sandboxes whose next
//! autosave is due and saves each through the live Snapshot path, at most one at a time per
//! Sandbox and `autosave_max_per_node` per node. The in-flight list lives only in the loop.

use crate::snapshots_gc::{SaveKind, save_sandbox};
use crate::state::{ControlState, lock_shared_cluster_tx};
use axum::http::StatusCode;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::time::{Duration, Instant};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{info, warn};
use uuid::Uuid;

/// A failed or cancelled autosave is tried again after this long, or after one interval if that
/// is shorter. One that fails again waits a whole interval: an outage or a full bucket does not
/// make every Sandbox pause and try once a minute.
const RETRY_DELAY: Duration = Duration::from_secs(60);

/// The node's "not written since" report is used for at most this long (five heartbeats). An
/// older one may predate a node restart or hang, during which the VM kept running.
const UNWRITTEN_REPORT_MAX_AGE: Duration = Duration::from_secs(15);

/// A Sandbox reports `save_behind` once its last save is older than this many intervals.
pub const BEHIND_AFTER_INTERVALS: u32 = 2;

/// `wait` times a random factor from 0.9 to 1.1, in milliseconds: when the next autosave of a
/// Sandbox is due. Sandboxes started or turned away together (an outage, a full bucket) would
/// otherwise save together for as long as they run; this way they drift apart within a few
/// intervals, and the mean interval stays the same.
pub fn jittered_ms(wait: Duration) -> i64 {
    let ms = wait.as_millis() as f64;
    (ms * rand::Rng::gen_range(&mut rand::thread_rng(), 0.9..=1.1)) as i64
}

/// Running Sandboxes on online nodes whose next autosave is due, most overdue first, as
/// `(sandbox, node)`. A Sandbox's first autosave is due 0.9 to 1.1 intervals after it started,
/// by its id (the last byte of a random one): Sandboxes started together do not save together.
pub async fn due_autosaves(st: &ControlState) -> Result<Vec<(Uuid, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT s.id, s.node_id
         FROM sandboxes s
         JOIN nodes n ON n.id = s.node_id AND n.status = 'online'
         JOIN activations a
           ON a.sandbox_id = s.id
          AND a.cluster_epoch = s.authoritative_epoch
          AND a.generation = s.authoritative_generation
          AND a.node_id = s.node_id
          AND a.phase = 'Running'
          AND a.ended_at IS NULL
         CROSS JOIN LATERAL (
             SELECT GREATEST(
                 COALESCE(s.autosave_next_at, '-infinity'),
                 a.started_at + ($1::bigint * (0.9 + get_byte(uuid_send(s.id), 15) / 1275.0))::float8 * interval '1 millisecond'
             ) AS due_at
         ) d
         WHERE s.state = 'Running' AND d.due_at <= now()
         ORDER BY d.due_at ASC, s.id ASC",
    )
    .bind(st.autosave_interval.as_millis() as i64)
    .fetch_all(&st.db)
    .await
}

/// The due Sandboxes to start now: none that already has a save of this kind in flight, and no
/// more than `max_per_node` in flight on any node.
pub fn pick_autosaves<'a>(
    due: Vec<(Uuid, String)>,
    inflight: impl Iterator<Item = &'a (Uuid, String)>,
    max_per_node: usize,
) -> Vec<(Uuid, String)> {
    let mut busy: HashSet<Uuid> = HashSet::new();
    let mut per_node: HashMap<String, usize> = HashMap::new();
    for (id, node) in inflight {
        busy.insert(*id);
        *per_node.entry(node.clone()).or_default() += 1;
    }
    due.into_iter()
        .filter(|(id, node)| {
            let on_node = per_node.entry(node.clone()).or_default();
            if busy.contains(id) || *on_node >= max_per_node {
                return false;
            }
            busy.insert(*id);
            *on_node += 1;
            true
        })
        .collect()
}

/// Skips the autosave when the node's last heartbeat says the disk has not been written since
/// the Sandbox's current restore point was captured: no allocation, no node call, no pause. The
/// Sandbox then counts as saved up to the heartbeat that said so, whose time is returned. `None` whenever the
/// node did not say exactly that, and the autosave takes the real path.
async fn skip_unwritten(
    st: &ControlState,
    sandbox_id: Uuid,
) -> Result<Option<chrono::DateTime<chrono::Utc>>, sqlx::Error> {
    let mut tx = st.db.begin().await?;
    let _ = lock_shared_cluster_tx(&mut tx).await;
    let reported_at = sqlx::query_scalar(
        "UPDATE sandboxes s
         SET autosave_checked_at = GREATEST(COALESCE(s.autosave_checked_at, a.unwritten_at), a.unwritten_at),
             autosave_next_at = now() + ($2::bigint * interval '1 millisecond')
         FROM activations a, nodes n
         WHERE s.id = $1
           AND s.state = 'Running'
           AND n.id = s.node_id AND n.status = 'online'
           AND a.sandbox_id = s.id
           AND a.cluster_epoch = s.authoritative_epoch
           AND a.generation = s.authoritative_generation
           AND a.node_id = s.node_id
           AND a.phase = 'Running'
           AND a.ended_at IS NULL
           AND a.unwritten_since = s.restore_point_id
           AND a.unwritten_at > now() - ($3::bigint * interval '1 millisecond')
         RETURNING a.unwritten_at",
    )
    .bind(sandbox_id)
    .bind(jittered_ms(st.autosave_interval))
    .bind(UNWRITTEN_REPORT_MAX_AGE.as_millis() as i64)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(reported_at)
}

/// Runs one autosave and records it on the Sandbox as `last_autosave`. Returns the outcome:
/// `saved`, `unchanged`, `cancelled` (the Sandbox was not in a state to be saved, the node
/// refused or cancelled, or something newer was committed first) or `failed`.
pub async fn autosave_sandbox(st: &ControlState, sandbox_id: Uuid) -> &'static str {
    let started = Instant::now();
    // The run this attempt belongs to: its outcome is recorded only while that run lasts.
    let run: Option<(i64, i64)> = sqlx::query_as(
        "SELECT authoritative_epoch, authoritative_generation FROM sandboxes WHERE id = $1",
    )
    .bind(sandbox_id)
    .fetch_optional(&st.db)
    .await
    .unwrap_or_else(|e| {
        warn!(%sandbox_id, "autosave: read the Sandbox's run: {e}");
        None
    });
    let Some((epoch, generation)) = run else {
        return "cancelled";
    };
    let unwritten_as_of = skip_unwritten(st, sandbox_id).await.unwrap_or_else(|e| {
        warn!(%sandbox_id, "autosave write-counter check: {e}");
        None
    });
    let res = match unwritten_as_of {
        Some(_) => None,
        None => Some(save_sandbox(st, sandbox_id, SaveKind::Autosave, Uuid::new_v4()).await),
    };
    let total_ms = started.elapsed().as_millis() as u64;

    let (outcome, mut report) = match &res {
        None => (
            "unchanged",
            serde_json::json!({
                "captured_at": unwritten_as_of,
                "pause_ms": 0,
                "rounds": 0,
                "staged_bytes": 0,
                "queued_ms": 0,
                "compared": false,
                "changed_bytes": 0,
                "uploaded_bytes": 0,
                "upload_ms": 0,
                "node_ms": 0,
                "incremental": true,
                "checked_by": "write_counter",
            }),
        ),
        Some(Ok(s)) => (
            if s.restore_point_id.is_some() { "saved" } else { "unchanged" },
            serde_json::json!({
                "captured_at": s.captured_at,
                "pause_ms": s.pause_ms,
                "rounds": s.rounds,
                "staged_bytes": s.staged_bytes,
                "queued_ms": s.queued_ms,
                "compared": s.compared,
                "changed_bytes": s.changed_bytes,
                "uploaded_bytes": s.uploaded_bytes,
                "upload_ms": s.upload_ms,
                "node_ms": s.node_ms,
                "incremental": s.incremental,
            }),
        ),
        Some(Err((code, body))) => (
            if *code == StatusCode::CONFLICT { "cancelled" } else { "failed" },
            serde_json::json!({ "host_detail": body.0 }),
        ),
    };
    report["outcome"] = outcome.into();
    report["at"] = serde_json::json!(chrono::Utc::now());
    report["total_ms"] = total_ms.into();
    if outcome == "failed" {
        warn!(%sandbox_id, %report, "autosave");
    } else {
        info!(%sandbox_id, %report, "autosave");
    }

    let retry_ms = matches!(res, Some(Err(_))).then(|| jittered_ms(RETRY_DELAY.min(st.autosave_interval)));
    let again_ms = jittered_ms(st.autosave_interval);
    let recorded: Result<(), sqlx::Error> = async {
        let mut tx = st.db.begin().await?;
        let _ = lock_shared_cluster_tx(&mut tx).await;
        sqlx::query(
            "UPDATE sandboxes
             -- `failing`: a save failed and none has succeeded since. An attempt that was
             -- cancelled says nothing either way.
             SET last_autosave = $2 || jsonb_build_object('failing', CASE $4
                     WHEN 'failed' THEN true
                     WHEN 'cancelled' THEN COALESCE((last_autosave->>'failing')::boolean, false)
                     ELSE false END),
                 autosave_next_at = CASE
                     WHEN $3::bigint IS NULL THEN autosave_next_at
                     -- A failure after a failure (this reads `last_autosave` as it was).
                     WHEN $4 = 'failed' AND COALESCE((last_autosave->>'failing')::boolean, false)
                         THEN now() + ($7::bigint * interval '1 millisecond')
                     ELSE now() + ($3::bigint * interval '1 millisecond')
                 END
             WHERE id = $1 AND authoritative_epoch = $5 AND authoritative_generation = $6",
        )
        .bind(sandbox_id)
        .bind(&report)
        .bind(retry_ms)
        .bind(outcome)
        .bind(epoch)
        .bind(generation)
        .bind(again_ms)
        .execute(&mut *tx)
        .await?;
        tx.commit().await
    }
    .await;
    if let Err(e) = recorded {
        warn!(%sandbox_id, "record autosave outcome: {e}");
    }
    outcome
}

/// Starts the autosave loop, unless autosave is turned off (interval zero).
pub fn spawn_autosave_scheduler(st: ControlState) -> Option<JoinHandle<()>> {
    if st.autosave_interval.is_zero() {
        return None;
    }
    Some(spawn_save_loop(
        st.clone(),
        st.autosave_max_per_node,
        "autosave",
        st.autosave_interval,
        |st| async move { due_autosaves(&st).await },
        |st, id| async move {
            autosave_sandbox(&st, id).await;
        },
    ))
}

/// How soon after a look the loop may look again, at most: a look reads every running (or
/// stopped) Sandbox, so looking after every task that ends would read them as often as saves end;
/// this way it reads them at most once a second (or once a tick, when ticks are closer).
const LOOK_AGAIN_AFTER: Duration = Duration::from_secs(1);

/// Runs a loop of background saves of one kind. It looks every quarter `period` (at least every
/// 5 s), and when a task ends, but never sooner after the last look ended than a tick or
/// `LOOK_AGAIN_AFTER`, whichever is shorter, for the Sandboxes `due` returns,
/// as `(sandbox, node)` in order of urgency, and at once runs `save` for each: at most one at a
/// time per Sandbox and `max_per_node` per node. A look's answer is used only right after it, so
/// what runs was due a moment ago, on the node it is on. The in-flight list lives only in the
/// loop, so a Control restart cannot leave a stuck marker.
pub(crate) fn spawn_save_loop<T, D, DFut, S, SFut>(
    st: T,
    max_per_node: usize,
    what: &'static str,
    period: Duration,
    due: D,
    save: S,
) -> JoinHandle<()>
where
    T: Clone + Send + 'static,
    D: Fn(T) -> DFut + Send + 'static,
    DFut: Future<Output = Result<Vec<(Uuid, String)>, sqlx::Error>> + Send,
    S: Fn(T, Uuid) -> SFut + Send + 'static,
    SFut: Future<Output = ()> + Send + 'static,
{
    let poll = (period / 4).clamp(Duration::from_millis(100), Duration::from_secs(5));
    tokio::spawn(async move {
        let mut saves: JoinSet<()> = JoinSet::new();
        let mut inflight: HashMap<tokio::task::Id, (Uuid, String)> = HashMap::new();
        let mut ticker = tokio::time::interval(poll);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let spacing = LOOK_AGAIN_AFTER.min(poll);
        let now = tokio::time::Instant::now();
        let mut last_look = now.checked_sub(spacing).unwrap_or(now);
        // The next look, asked for by the ticker or a task that ended: never sooner than
        // `spacing` after the last one ended.
        let mut look_at: Option<tokio::time::Instant> = None;
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    look_at.get_or_insert((last_look + spacing).max(tokio::time::Instant::now()));
                    continue;
                }
                _ = tokio::time::sleep_until(look_at.unwrap_or_else(tokio::time::Instant::now)), if look_at.is_some() => {}
                Some(done) = saves.join_next_with_id() => {
                    let task_id = match done {
                        Ok((task_id, ())) => task_id,
                        Err(e) => {
                            warn!("{what} task ended abnormally: {e}");
                            e.id()
                        }
                    };
                    inflight.remove(&task_id);
                    // A place on its node is free: the next save is looked for, soon.
                    look_at.get_or_insert(last_look + spacing);
                    continue;
                }
            }
            look_at = None;
            // Tasks that ended meanwhile free their places before the look counts them.
            while let Some(done) = saves.try_join_next_with_id() {
                let task_id = match done {
                    Ok((task_id, ())) => task_id,
                    Err(e) => {
                        warn!("{what} task ended abnormally: {e}");
                        e.id()
                    }
                };
                inflight.remove(&task_id);
            }
            let looked = due(st.clone()).await;
            last_look = tokio::time::Instant::now();
            let due = match looked {
                Ok(due) => due,
                Err(e) => {
                    warn!("{what} scheduler: {e}");
                    continue;
                }
            };
            for (id, node) in pick_autosaves(due, inflight.values(), max_per_node) {
                let task = saves.spawn(save(st.clone(), id));
                inflight.insert(task.id(), (id, node));
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// The loop looks for due Sandboxes on its timer and when a task ends, but not more than
    /// once a second: a look reads every running Sandbox, and saves can end many times a second.
    #[tokio::test]
    async fn a_save_loop_looks_at_most_once_a_second_however_many_saves_end() {
        use std::sync::{Arc, Mutex};
        // Looks and saves, counted together so that one reading sees both.
        let counts = Arc::new(Mutex::new((0usize, 0usize)));
        let due: Vec<(Uuid, String)> = (1..=20u128).map(|n| (Uuid::from_u128(n), "n1".to_owned())).collect();
        let _loop = spawn_save_loop(
            counts.clone(),
            2,
            "test",
            // A tick every 5 s.
            Duration::from_secs(40),
            move |counts: Arc<Mutex<(usize, usize)>>| {
                let due = due.clone();
                async move {
                    counts.lock().unwrap().0 += 1;
                    Ok(due)
                }
            },
            |counts: Arc<Mutex<(usize, usize)>>, _id| async move {
                counts.lock().unwrap().1 += 1;
                tokio::time::sleep(Duration::from_millis(20)).await;
            },
        );
        tokio::time::sleep(Duration::from_millis(2500)).await;
        // Two saves begin at each look (two per node) and end within 20 ms; a look after every
        // save that ends would be some hundred looks by now. The last look's two may not have
        // begun yet.
        let (looks, saves) = *counts.lock().unwrap();
        assert!((2..=4).contains(&looks), "{looks} looks");
        assert!((2 * looks - 2..=2 * looks).contains(&saves), "{saves} saves after {looks} looks");
    }

    /// Next autosaves are due within a tenth of the interval either way, and not at the same
    /// moment for Sandboxes saved together.
    #[test]
    fn next_autosaves_are_spread_around_the_interval() {
        let due: BTreeSet<i64> = (0..200).map(|_| jittered_ms(Duration::from_secs(300))).collect();
        let (first, last) = (*due.first().unwrap(), *due.last().unwrap());
        assert!(first >= 270_000 && last <= 330_000, "{first}..{last}");
        assert!(due.len() > 100, "only {} different times", due.len());
        assert!(first < 285_000 && last > 315_000, "{first}..{last}: not spread over the range");
    }

    #[test]
    fn pick_skips_busy_sandboxes_and_full_nodes_in_due_order() {
        let [a, b, c, d, e] = [1u128, 2, 3, 4, 5].map(Uuid::from_u128);
        let due = |ids: &[(Uuid, &str)]| -> Vec<(Uuid, String)> {
            ids.iter().map(|(id, n)| (*id, n.to_string())).collect()
        };

        // Nothing in flight: the two most overdue per node start, the third waits.
        let picked = pick_autosaves(
            due(&[(a, "n1"), (b, "n1"), (c, "n1"), (d, "n2")]),
            [].iter(),
            2,
        );
        assert_eq!(picked, due(&[(a, "n1"), (b, "n1"), (d, "n2")]));

        // A Sandbox with an autosave in flight is not started again, and it counts toward its
        // node's bound.
        let inflight = due(&[(a, "n1")]);
        let picked = pick_autosaves(
            due(&[(a, "n1"), (b, "n1"), (c, "n1"), (e, "n2")]),
            inflight.iter(),
            2,
        );
        assert_eq!(picked, due(&[(b, "n1"), (e, "n2")]));

        // A full node starts nothing.
        let inflight = due(&[(a, "n1"), (b, "n1")]);
        assert!(pick_autosaves(due(&[(c, "n1")]), inflight.iter(), 2).is_empty());
    }
}
