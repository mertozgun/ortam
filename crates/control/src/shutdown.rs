//! Servers that shut down. The node of a server that shuts down asks Control every 2 seconds
//! (`ortam-node`'s `shutdown`) until none of its Sandboxes is left to stop or to record; meanwhile
//! a loop stops each Sandbox that runs there as a Stop request would, with `stop_reason`
//! `server_shutdown`: each run that began before the node first asked, so none after a quick
//! reboot. The loop runs on the public database pool, as the other background Stops do, and at
//! most `STOPS_PER_NODE` Stops at a time go to one server.

use crate::autosave::spawn_save_loop;
use crate::cluster_ca::CallingNode;
use crate::sandboxes::{StopCause, stop_sandbox_telling};
use crate::state::{ApiErr, ControlState, JsonBody, api_err};
use axum::{Json, extract::State, http::StatusCode};
use chrono::{DateTime, Utc};
use ortam_proto::{NodeShutdownReq, NodeShutdownResp};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
use tracing::{info, warn};
use uuid::Uuid;

/// A server counts as shutting down while its node asked within this, and until an answer said
/// that none of its Sandboxes is left: it asks every 2 seconds, and goes on for 15 without an
/// answer while its own Stops run.
const ASKED_WITHIN: Duration = Duration::from_secs(20);
/// Stops to one server that its node has not answered yet: under the connections a node takes from
/// Control (256), with room for its other calls. A Stop frees its place once the node answered;
/// Control's check and record of the upload go on after.
const STOPS_PER_NODE: usize = 128;
const LOOP_PERIOD: Duration = Duration::from_secs(2);

/// A server that shuts down: its node's id for this shutdown, when it first asked under it, on the
/// database's clock, and when it last asked.
#[derive(Clone, Copy)]
struct Asked {
    id: Uuid,
    first: DateTime<Utc>,
    last: Instant,
}

/// The servers that shut down, by node id, and the Sandboxes whose shutdown Stop runs in this
/// Control, until it is recorded.
#[derive(Clone, Default)]
pub struct ShuttingDown {
    asked: Arc<Mutex<BTreeMap<String, Asked>>>,
    stopping: Arc<Mutex<BTreeSet<Uuid>>>,
}

/// A shutdown Stop of one Sandbox while it lives.
struct Stopping(ShuttingDown, Uuid);

impl Drop for Stopping {
    fn drop(&mut self) {
        self.0.stopping.lock().unwrap().remove(&self.1);
    }
}

impl ShuttingDown {
    /// `None` while another runs.
    fn stop(&self, sandbox_id: Uuid) -> Option<Stopping> {
        self.stopping.lock().unwrap().insert(sandbox_id).then(|| Stopping(self.clone(), sandbox_id))
    }

    fn is_stopping(&self, sandbox_id: Uuid) -> bool {
        self.stopping.lock().unwrap().contains(&sandbox_id)
    }

    /// A new shutdown of the server (another id) begins at `now`, also right after one that did not
    /// end with nothing left.
    fn asked(&self, node_id: &str, id: Uuid, now: DateTime<Utc>) {
        let mut asked = self.asked.lock().unwrap();
        let first = asked.get(node_id).filter(|a| a.id == id && a.last.elapsed() < ASKED_WITHIN).map_or(now, |a| a.first);
        asked.insert(node_id.to_owned(), Asked { id, first, last: Instant::now() });
    }

    /// Nothing is left to stop: a later shutdown of the server is one of its own.
    fn settled(&self, node_id: &str) {
        self.asked.lock().unwrap().remove(node_id);
    }

    /// Each server that shuts down, with when its node first asked.
    fn nodes(&self) -> Vec<(String, DateTime<Utc>)> {
        let mut asked = self.asked.lock().unwrap();
        asked.retain(|_, a| a.last.elapsed() < ASKED_WITHIN);
        asked.iter().map(|(node, a)| (node.clone(), a.first)).collect()
    }

    fn first_asked(&self, node_id: &str) -> Option<DateTime<Utc>> {
        self.nodes().into_iter().find(|(node, _)| node == node_id).map(|(_, first)| first)
    }
}

/// The Sandboxes `Running` on `$1` in a run that began by `$2`, as `(sandbox, node, epoch,
/// generation)`; `$3`, when not null, is the one Sandbox looked for.
const RUNS_TO_STOP: &str = "SELECT s.id, s.node_id, s.authoritative_epoch, s.authoritative_generation
     FROM sandboxes s
     JOIN activations a ON a.sandbox_id = s.id AND a.cluster_epoch = s.authoritative_epoch
                       AND a.generation = s.authoritative_generation AND a.ended_at IS NULL
     WHERE s.state = 'Running' AND s.node_id = $1 AND a.node_id = $1 AND a.started_at <= $2
       AND ($3::uuid IS NULL OR s.id = $3)
     ORDER BY s.id";

/// The node of a server that shuts down: from now on the loop stops its Sandboxes. The answer is
/// how many of them are `Starting`, `Running` or `Stopping`, or have a run still open: once none
/// is, every Stop is recorded.
pub async fn api_node_shutdown(
    State(st): State<ControlState>,
    node: CallingNode,
    JsonBody(req): JsonBody<NodeShutdownReq>,
) -> Result<Json<NodeShutdownResp>, ApiErr> {
    // Also one `Lost` while its server did not report, whose run is still open: the next report
    // puts it back to `Running`, and it is stopped then.
    let (unsettled, now): (i64, DateTime<Utc>) = sqlx::query_as(
        "SELECT count(*), now() FROM sandboxes s
         WHERE s.node_id = $1
           AND (s.state IN ('Starting', 'Running', 'Stopping')
                OR EXISTS (SELECT 1 FROM activations a
                           WHERE a.sandbox_id = s.id AND a.node_id = $1 AND a.ended_at IS NULL
                             AND a.phase IN ('Starting', 'Running', 'Stopping')))",
    )
    .bind(&node.node_id)
    .fetch_one(&st.db)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if unsettled == 0 {
        st.shutting_down.settled(&node.node_id);
    } else {
        st.shutting_down.asked(&node.node_id, req.shutdown_id, now);
    }
    Ok(Json(NodeShutdownResp { unsettled: u64::try_from(unsettled).unwrap_or(0) }))
}

/// The Sandboxes that run on a server that shuts down, as `(sandbox, node)`.
pub async fn due_shutdown_stops(st: &ControlState) -> Result<Vec<(Uuid, String)>, sqlx::Error> {
    let mut due = Vec::new();
    for (node_id, first) in st.shutting_down.nodes() {
        let runs: Vec<(Uuid, String, i64, i64)> =
            sqlx::query_as(RUNS_TO_STOP).bind(&node_id).bind(first).bind(None::<Uuid>).fetch_all(&st.db).await?;
        // One whose Stop runs still, after its node answered, is not due again meanwhile.
        due.extend(runs.into_iter().filter(|(id, ..)| !st.shutting_down.is_stopping(*id)).map(|(id, node, ..)| (id, node)));
    }
    Ok(due)
}

/// Stops one Sandbox whose server shuts down: the run it has now, if that runs there and began
/// before its node first asked.
pub async fn stop_for_shutdown(st: &ControlState, sandbox_id: Uuid) {
    let node: Option<String> = match sqlx::query_scalar("SELECT node_id FROM sandboxes WHERE id = $1").bind(sandbox_id).fetch_optional(&st.db).await {
        Ok(node) => node.flatten(),
        Err(e) => return warn!(%sandbox_id, "the Stop of a Sandbox whose server shuts down: {e}"),
    };
    let Some((node_id, first)) = node.and_then(|node| st.shutting_down.first_asked(&node).map(|first| (node, first))) else {
        return;
    };
    let run: Option<(Uuid, String, i64, i64)> =
        match sqlx::query_as(RUNS_TO_STOP).bind(&node_id).bind(first).bind(Some(sandbox_id)).fetch_optional(&st.db).await {
            Ok(run) => run,
            Err(e) => return warn!(%sandbox_id, "the Stop of a Sandbox whose server shuts down: {e}"),
        };
    let (Some((_, _, epoch, generation)), Some(stopping)) = (run, st.shutting_down.stop(sandbox_id)) else {
        return;
    };
    let (tell, answered) = tokio::sync::oneshot::channel();
    let st = st.clone();
    tokio::spawn(async move {
        let _stopping = stopping;
        match stop_sandbox_telling(&st, sandbox_id, StopCause::ServerShutdown { epoch, generation }, Some(tell)).await {
            Ok(_) => info!(%sandbox_id, node_id, "stopped a Sandbox: its server shuts down"),
            // No longer that run, or no longer running.
            Err((StatusCode::CONFLICT, _)) => {}
            Err((code, body)) => warn!(%sandbox_id, node_id, %code, error = %body.0, "the Stop of a Sandbox whose server shuts down failed"),
        }
    });
    // The node answered, or the Stop ended before it asked: the place on the server is free.
    let _ = answered.await;
}

/// Starts the loop that stops the Sandboxes of servers that shut down: one Stop at a time per
/// Sandbox, at most `STOPS_PER_NODE` per server waiting for its node.
pub fn spawn_shutdown_stop_loop(st: ControlState) -> JoinHandle<()> {
    spawn_save_loop(
        st,
        STOPS_PER_NODE,
        "shutdown Stop",
        LOOP_PERIOD,
        |st| async move { due_shutdown_stops(&st).await },
        |st, id| async move { stop_for_shutdown(&st, id).await },
    )
}
