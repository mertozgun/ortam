//! Async Executions: immediate 202, completion callback, and live byte-offset output.

use crate::cluster_ca::CallingNode;
use crate::auth::{OwnedExecution, OwnedSandbox};
use crate::idempotency::CreateId;
use crate::sandboxes::start_sandbox_core;
use crate::state::{ApiErr, JsonBody, ControlState, RpcError, api_err, api_err_host, lock_shared_cluster_tx};
use axum::{
    Extension, Json,
    extract::{Path as AxumPath, Query, State},
    http::{StatusCode, header},
    response::{IntoResponse as _, Response},
};
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ortam_proto::{NodeExecCancelReq, NodeExecReq, NodeExecStatusResp};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::warn;
use uuid::Uuid;

const MAX_EXEC_TIMEOUT_SECS: u64 = 86_400;
const MAX_EXEC_STDIN_BYTES: usize = 1024 * 1024; // 1 MiB
const MAX_OUTPUT_READ_BYTES: usize = 1024 * 1024; // 1 MiB
/// How often an Execute that waits for a Start looks at the Sandbox again.
const WAKE_POLL: Duration = Duration::from_millis(100);
/// How long after a Start was found not to be sent an Execute still waits for it: the request
/// that asked for the Start tries another server at once.
const RETRIED_START_GRACE_SECS: f64 = 3.0;
/// How long Control waits for a node to deliver a cancel to the guest.
/// How long after an Execution ended its server may still answer "not ended yet" for it
/// without that meaning the output is gone: the server marks the end a moment after Control
/// records it.
const OUTPUT_SETTLE_SECS: i64 = 10;

/// `410`: the Execution's output existed and is gone for good. `reason` is for programs:
/// `server_lost` (its server was confirmed gone) or `not_kept` (its server no longer holds it).
fn output_gone(reason: &'static str, explanation: &str) -> ApiErr {
    (
        StatusCode::GONE,
        Json(serde_json::json!({ "error": format!("execution_output_gone: {explanation}"), "reason": reason })),
    )
}

/// Whether a node's answer to an output read says it has neither output nor an end for the
/// Execution.
fn holds_nothing(output: &serde_json::Value) -> bool {
    output["finished"] == false && output["stdout_total_bytes"] == 0 && output["stderr_total_bytes"] == 0
}

const CANCEL_RPC_TIMEOUT: Duration = Duration::from_secs(10);
/// How long Cancel waits, after the kill was delivered, for the node to report the outcome. A
/// slower outcome still arrives; the answer then shows the Execution unfinished.
const CANCEL_WAIT: Duration = Duration::from_secs(5);

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateExecReq {
    /// The command and its arguments, run with no shell, with no NUL bytes.
    #[schema(min_items = 1, max_items = 1024)]
    pub argv: Vec<String>,
    #[serde(default = "default_cwd")]
    #[schema(default = "/home/developer")]
    pub cwd: String,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Standard input, base64, at most 1 MiB decoded.
    #[serde(default)]
    pub stdin_b64: Option<String>,
    /// Seconds; left out, none.
    #[serde(default)]
    #[schema(minimum = 1, maximum = 86400)]
    pub timeout_secs: Option<u64>,
}

/// How an Execution ended. `exited`: the command exited by itself; `timed_out`: its timeout
/// killed it; `cancelled`: a cancel killed it; `resource_exhausted`: it ran out of memory or
/// another limit; `machine_lost`: its VM ended; `interrupted`: its run ended without its own
/// end being known; `launch_failed`: it never ran; `unknown`: Control never learned whether
/// the launch happened.
#[derive(utoipa::ToSchema)]
#[schema(rename_all = "snake_case")]
pub enum ExecutionOutcome {
    Exited,
    TimedOut,
    Cancelled,
    Interrupted,
    ResourceExhausted,
    MachineLost,
    LaunchFailed,
    Unknown,
}

/// An Execution just launched, or the one an earlier request under the same
/// `Idempotency-Key` recorded.
#[derive(utoipa::ToSchema)]
pub struct Launched {
    pub id: Uuid,
    pub finished: bool,
    /// Null while it runs. Set when this is the retry of an Execute under the same
    /// `Idempotency-Key` that finds the Execution ended or its launch `unknown`.
    #[schema(required = true)]
    pub outcome: Option<ExecutionOutcome>,
    #[schema(required = true)]
    pub exit_code: Option<i32>,
}

/// An Execution and what is known of its end.
#[derive(utoipa::ToSchema)]
pub struct Execution {
    pub id: Uuid,
    pub sandbox_id: Uuid,
    /// It has ended and its outcome is final.
    pub finished: bool,
    /// It may still run: it counts against the Sandbox's 30 concurrent Executions.
    pub is_live: bool,
    /// Null while it runs. It never changes once set.
    #[schema(required = true)]
    pub outcome: Option<ExecutionOutcome>,
    #[schema(required = true)]
    pub exit_code: Option<i32>,
    /// What the server reported after the outcome was set, as when a launch whose outcome is
    /// `unknown` ends after all: the first end the server reports that is not `unknown`.
    #[schema(required = true)]
    pub learned_state: Option<LearnedState>,
    pub stdout_bytes: i64,
    pub stderr_bytes: i64,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

/// An Execution's end as its server reported it after its outcome was set.
#[derive(utoipa::ToSchema)]
pub struct LearnedState {
    /// The outcome the server reported, which did not replace the recorded one.
    pub outcome: String,
    #[schema(required = true)]
    pub exit_code: Option<i32>,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub recorded_at: DateTime<Utc>,
}

/// The output of an Execution whose output is gone.
#[derive(utoipa::ToSchema)]
pub struct OutputGone {
    /// Starts with `execution_output_gone:`.
    pub error: String,
    pub reason: OutputGoneReason,
}

/// `server_lost`: the server it ran on is gone. `not_kept`: it has ended and its server no
/// longer holds its output.
#[derive(utoipa::ToSchema)]
#[schema(rename_all = "snake_case")]
pub enum OutputGoneReason {
    ServerLost,
    NotKept,
}

/// Output from the given offsets, at most `limit` bytes of each stream.
#[derive(utoipa::ToSchema)]
pub struct ExecOutput {
    pub stdout_b64: String,
    pub stderr_b64: String,
    /// Pass as `stdout_offset` to read on.
    pub stdout_next_offset: u64,
    pub stderr_next_offset: u64,
    pub stdout_total_bytes: u64,
    pub stderr_total_bytes: u64,
    /// It has ended: nothing follows the total.
    pub finished: bool,
}
fn default_cwd() -> String {
    "/home/developer".into()
}

/// Execute wakes a Stopped Sandbox: it starts it under Start's own placement and capacity rules,
/// and Start's refusals are the answer. When several Executes find the Sandbox Stopped, one of
/// them starts it and the others wait for that Start, as does an Execute that finds it Starting.
/// A Lost Sandbox is woken only when that loses nothing (its own disk is intact on its server):
/// rolling it back to its restore point takes a Start that asks for it (`"recover": true`).
/// Start itself decides which it is and refuses, under the Sandbox's row lock.
///
/// An Execute makes at most one Start attempt, and none once it has waited for someone else's:
/// when that Start ends without the Sandbox running, the Execute is refused instead of starting
/// it again, so a Start that fails is not repeated once per waiting request.
///
/// It waits for someone else's Start as long as that Start's caller does (`starts`). A Start this
/// Control does not watch (one not sent yet, or sent before Control started) gets the least wait
/// for a Start, from when this request first found it `Starting`.
async fn wake_for_exec(st: &ControlState, sandbox_id: Uuid) -> Result<(), ApiErr> {
    let bounds = st.starts.bounds();
    // As long as Control waits for any Start, whichever servers it tries.
    let give_up = Instant::now() + bounds.answered_within;
    // A Start this Control does not watch (yet), and until when it is waited for.
    let mut unwatched: Option<(crate::starts::StartKey, Instant)> = None;
    let mut start_refusal: Option<ApiErr> = None;
    // Set once this request has seen the Sandbox `Starting`: a Start it did not make itself.
    let mut waited = false;
    // The wait for the Start it found, while Control watches that Start.
    let mut joined: Option<(crate::starts::StartKey, crate::starts::Watching)> = None;
    loop {
        let (state, epoch, generation): (String, i64, i64) = sqlx::query_as(
            "SELECT state, authoritative_epoch, authoritative_generation FROM sandboxes WHERE id = $1",
        )
        .bind(sandbox_id)
        .fetch_optional(&st.db)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
        .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "sandbox not found"))?;
        let key = (sandbox_id, epoch, generation);
        if state == "Starting" && joined.as_ref().is_none_or(|(of, _)| *of != key) {
            joined = st.starts.join(key).map(|watching| (key, watching));
        }
        // A watched Start's own bounds rule; one this Control does not watch gets the least wait,
        // from when this request first found that very Start.
        let start_goes_on = match &joined {
            Some((_, watching)) => Instant::now() < give_up && watching.going(),
            None if state == "Starting" => {
                let until = match unwatched {
                    Some((of, until)) if of == key => until,
                    _ => unwatched.insert((key, (Instant::now() + bounds.least).min(give_up))).1,
                };
                Instant::now() < until
            }
            None => false,
        };
        match state.as_str() {
            "Running" => return Ok(()),
            "Starting" if start_goes_on => {
                waited = true;
                tokio::time::sleep(WAKE_POLL).await;
            }
            // The Start it waited for is over and the Sandbox does not run. The row still carries
            // that attempt's `(epoch, generation)`, which names the activation that ended.
            "Stopped" | "Lost" if waited => {
                let ended: Option<(Option<String>, bool)> = sqlx::query_as(
                    "SELECT end_reason,
                            COALESCE(end_reason = 'start_not_sent' AND ended_at > now() - $4 * interval '1 second', false)
                     FROM activations
                     WHERE sandbox_id = $1 AND cluster_epoch = $2 AND generation = $3",
                )
                .bind(sandbox_id)
                .bind(epoch)
                .bind(generation)
                .bind(RETRIED_START_GRACE_SECS)
                .fetch_optional(&st.db)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                let (end_reason, may_be_retried) = ended.unwrap_or_default();
                if may_be_retried && Instant::now() < give_up {
                    tokio::time::sleep(WAKE_POLL).await;
                    continue;
                }
                return Err(api_err_host(
                    StatusCode::CONFLICT,
                    format!("the Start this Execute waited for did not succeed and the Sandbox is {state}; nothing was run"),
                    format!("activation (epoch {epoch}, generation {generation}) ended: {}", end_reason.as_deref().unwrap_or("unknown")),
                ));
            }
            // Start refuses to roll a Lost Sandbox back here (`recover_lost` is false) and says why.
            "Stopped" | "Lost" if start_refusal.is_none() => {
                match start_sandbox_core(st, sandbox_id, None, false).await {
                    Ok(_) => return Ok(()),
                    // Either another request started it first, or Start refuses: the next look
                    // at the Sandbox tells which.
                    Err(e) if e.0 == StatusCode::CONFLICT => start_refusal = Some(e),
                    Err(e) => return Err(e),
                }
            }
            _ => {
                return Err(start_refusal
                    .unwrap_or_else(|| api_err(StatusCode::CONFLICT, format!("sandbox is {state}"))));
            }
        }
    }
}

/// Runs a command in the Sandbox, starting it first when it is `Stopped` or `Lost` (as Start
/// without `recover`), and waiting for a Start under way.
#[utoipa::path(
    post,
    path = "/v1/sandboxes/{id}/executions",
    operation_id = "create_execution",
    tag = "Executions",
    params(("id" = Uuid, Path, description = "Sandbox id")),
    request_body = CreateExecReq,
    responses(
        (status = 202, description = "The command was launched.", body = Launched),
        (status = 400, description = "`argv`, `timeout_secs` or `stdin_b64` is not valid.", body = crate::state::ErrorBody),
        (status = 404, description = "No Sandbox with this id in the caller's organization.", body = crate::state::ErrorBody),
        (status = 409, description = "The Sandbox's state refuses it, its server is not online, it has 30 Executions running (`execution_limit_reached`), or the Start it needed was refused; or a Start that another request sent, which this one waited for, was given up by Control (the Sandbox stays `Starting` until its server says how it ended).", body = crate::sandboxes::StartRefused),
        (status = 502, description = "The server did not confirm the launch, or the Start this request sent: as for a Start, also when Control stopped waiting for that Start (no progress reported for 240 s after the first 300 s, an hour of it, or 4,200 s from the request in all).", body = crate::state::ErrorBody),
        (status = 503, description = "The Start it needed found no server online and cleared of a database restore, or none with the memory, the vCPUs or a free VM slot (`insufficient_ram_capacity`, `insufficient_cpu_capacity`, `insufficient_vm_slots`); or `space_being_cleared`: the chosen server is still wiping the room for it; or `disk_being_settled`: the chosen server holds a disk of the Sandbox that Control decides about on the server's next report; or `cluster_endpoints_not_known`: the chosen server has not yet had Control's first answer and finished one round of lookups of the cluster's own endpoints it names, which it keeps Sandboxes from: a Start of a Sandbox that is not `isolated` waits up to 15 seconds for that, then gets this answer; or `server_shutting_down`: the chosen server shuts down; or `restore_stalled`: the restore of the disk wrote nothing for 150 s (object storage, or Control's links to it, did not come), and the Start was taken back; or the Start was not sent, and nothing was started, because making room for it or finding a server that answers left less than 300 s before Control's wait for it would end (4,195 s from the request, 5 s before Control answers in any case). Only an operator key gets these words; an organization key gets a fixed message.", body = crate::state::ErrorBody),
        (status = 507, description = "The Start it needed found no server with the disk space (`insufficient_disk_capacity` for an operator key; an organization key gets a fixed message).", body = crate::state::ErrorBody),
    ),
)]
pub async fn api_create_exec(
    State(st): State<ControlState>,
    OwnedSandbox(sandbox_id): OwnedSandbox,
    new: CreateId,
    JsonBody(req): JsonBody<CreateExecReq>,
) -> Result<(StatusCode, Json<serde_json::Value>), axum::response::Response> {
    create_exec(st, sandbox_id, new, req).await.map_err(crate::state::with_retry_after)
}

async fn create_exec(st: ControlState, sandbox_id: Uuid, new: CreateId, req: CreateExecReq) -> Result<(StatusCode, Json<serde_json::Value>), ApiErr> {
    if new.retried {
        // An earlier attempt under the same Idempotency-Key may have recorded the Execution,
        // and may have launched it. It is never launched again: the answer is the Execution
        // as it is now, whatever became of it.
        let existing: Option<(Option<String>, Option<i32>, bool)> =
            sqlx::query_as("SELECT outcome, exit_code, is_live FROM executions WHERE id = $1")
                .bind(new.id)
                .fetch_optional(&st.db)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        if let Some((outcome, exit_code, is_live)) = existing {
            return Ok((
                StatusCode::ACCEPTED,
                Json(serde_json::json!({
                    "id": new.id,
                    "finished": !is_live && outcome.is_some(),
                    "outcome": outcome,
                    "exit_code": exit_code,
                })),
            ));
        }
    }
    if req.argv.is_empty() || req.argv.len() > 1024 || req.argv.iter().any(|a| a.contains('\0')) {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "argv must contain 1..=1024 entries with no NUL bytes",
        ));
    }
    if let Some(t) = req.timeout_secs {
        if t == 0 || t > MAX_EXEC_TIMEOUT_SECS {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                format!("timeout_secs must be within 1..={MAX_EXEC_TIMEOUT_SECS}"),
            ));
        }
    }
    if let Some(ref b64) = req.stdin_b64 {
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, format!("invalid stdin_b64: {e}")))?;
        if decoded.len() > MAX_EXEC_STDIN_BYTES {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                format!("stdin exceeds maximum of {MAX_EXEC_STDIN_BYTES} bytes"),
            ));
        }
    }

    wake_for_exec(&st, sandbox_id).await?;

    // Atomic admission transaction: Tier 0 shared -> Tier 1 `cluster_state` -> Tier 3 `sandboxes` -> Tier 6 `executions`!
    let mut tx = st
        .db
        .begin()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    lock_shared_cluster_tx(&mut tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let exec_barrier_token: Uuid =
        sqlx::query_scalar("SELECT barrier_token FROM cluster_state WHERE id = 1 FOR SHARE")
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let row: Option<(String, Option<String>, i64, i64)> = sqlx::query_as(
        "SELECT state, node_id, authoritative_epoch, authoritative_generation
         FROM sandboxes WHERE id = $1 FOR UPDATE",
    )
    .bind(sandbox_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let (state, node_id, auth_epoch, auth_gen) =
        row.ok_or_else(|| api_err(StatusCode::NOT_FOUND, "sandbox not found"))?;
    if state != "Running" {
        return Err(api_err(StatusCode::CONFLICT, format!("sandbox is {state}")));
    }
    let nid = node_id.ok_or_else(|| api_err(StatusCode::CONFLICT, "sandbox has no node"))?;

    let nstatus: String = sqlx::query_scalar("SELECT status FROM nodes WHERE id = $1")
        .bind(&nid)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if nstatus != "online" {
        return Err(api_err_host(
            StatusCode::CONFLICT,
            format!("the Sandbox's server is {nstatus}"),
            format!("owner node '{nid}'"),
        ));
    }

    // Scope active-execution cap strictly to live executions (`is_live = true`, which INCLUDES
    // `unknown` launches whose outcome is uncertain until completion or activation end — #10!).
    let active_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM executions WHERE sandbox_id = $1 AND generation = $2 AND is_live = true",
    )
    .bind(sandbox_id)
    .bind(auth_gen)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if active_count >= 30 {
        return Err(api_err(
            StatusCode::CONFLICT,
            "execution_limit_reached: max 30 concurrent executions per sandbox",
        ));
    }

    let exec_id = new.id;
    let argv_json = serde_json::to_value(&req.argv)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    sqlx::query(
        "INSERT INTO executions(id, sandbox_id, node_id, generation, argv, cwd, timeout_secs, is_live)
         VALUES ($1, $2, $3, $4, $5, $6, $7, true)",
    )
    .bind(exec_id)
    .bind(sandbox_id)
    .bind(&nid)
    .bind(auth_gen)
    .bind(argv_json)
    .bind(&req.cwd)
    .bind(req.timeout_secs.map(|v| v as i32))
    .execute(&mut *tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    crate::idle::mark_used(&mut *tx, sandbox_id)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    tx.commit()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let node_req = NodeExecReq {
        exec_id,
        sandbox_id,
        cluster_epoch: auth_epoch,
        barrier_token: Some(exec_barrier_token),
        generation: auth_gen,
        argv: req.argv,
        cwd: req.cwd,
        env: req.env,
        stdin_b64: req.stdin_b64,
        timeout_secs: req.timeout_secs,
    };

    // #5: Run Exec launch RPC + outcome recording in a detached `tokio::spawn` so caller disconnect
    // can NEVER strand an execution slot forever!
    let st_bg = st.clone();
    let launch_res: Result<NodeExecStatusResp, ApiErr> = tokio::spawn(async move {
        match st_bg
            .post_internal_classified(
                &nid, "/internal/v1/executions/run",
                &node_req,
                None,
            )
            .await
        {
            Ok(s) => Ok(s),
            Err(e) if e.not_executed() => {
                // Definite pre-launch rejection (400/404/409 generation mismatch), or no call
                // at all -> `launch_failed` + NOT live!
                let _ = sqlx::query(
                    "UPDATE executions SET outcome = 'launch_failed', is_live = false, finished_at = now()
                     WHERE id = $1 AND outcome IS NULL",
                )
                .bind(exec_id)
                .execute(&st_bg.db)
                .await;
                Err(api_err(StatusCode::BAD_GATEWAY, format!("node exec not launched: {e}")))
            }
            Err(e) => {
                // A 5xx answer or a transport error after/during launch is ambiguous (the process
                // may have started!) -> immutable `outcome = 'unknown'`, KEEP `is_live = true` so
                // the 30-exec concurrency cap is NEVER bypassed while the command may still be
                // running, and leave `finished_at = NULL` until definite completion or activation end!
                let _ = sqlx::query(
                    "UPDATE executions SET outcome = 'unknown'
                     WHERE id = $1 AND outcome IS NULL",
                )
                .bind(exec_id)
                .execute(&st_bg.db)
                .await;
                Err(api_err(StatusCode::BAD_GATEWAY, format!("node exec launch unknown: {e}")))
            }
        }
    })
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let status = launch_res?;
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "id": exec_id,
            "finished": status.finished,
            "outcome": status.outcome,
            "exit_code": status.exit_code,
        })),
    ))
}

/// Internal callback from `ortam-node` when a detached Execution finishes. Only the node the
/// Execution was launched on can complete it, and only while it is not fenced, revoked or on
/// its way back after one (`require_node` refuses such a node too, without a lock).
pub async fn api_complete_exec(
    State(st): State<ControlState>,
    node: CallingNode,
    AxumPath(exec_id): AxumPath<Uuid>,
    JsonBody(req): JsonBody<NodeExecStatusResp>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !req.finished {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "exec completion callback must have finished=true",
        ));
    }
    let outcome_str = req
        .outcome
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            api_err(
                StatusCode::BAD_REQUEST,
                "exec completion callback must provide non-empty outcome",
            )
        })?;
    let clear_live = outcome_str != "unknown";
    let learned = serde_json::json!({
        "outcome": outcome_str,
        "exit_code": req.exit_code,
        "stdout_bytes": req.stdout_bytes,
        "stderr_bytes": req.stderr_bytes,
        "stdout_truncated": req.stdout_truncated,
        "stderr_truncated": req.stderr_truncated,
        "recorded_at": Utc::now(),
    });
    // The node's word counts only while it is trusted. Its row is locked for this, so a
    // fence-confirm, a revocation or a rejoin that quarantines waits for this commit, or this
    // sees it (Tier 2 before the Tier 6 `executions` row).
    let mut tx = st.db.begin().await.map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let trusted: bool = sqlx::query_scalar(
        "SELECT tls_key_sha256 = $2 AND revoked_at IS NULL AND status <> 'fenced' AND NOT rejoin_quarantine_pending
         FROM nodes WHERE id = $1 FOR SHARE",
    )
    .bind(&node.node_id)
    .bind(node.key_sha256().as_slice())
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
    .unwrap_or(false);
    if !trusted {
        // Revoked, fenced or enrolled again since `require_node` let it through: it runs.
        st.refused_contacts.record(&node.node_id, "node_changed");
        return Err(api_err(StatusCode::FORBIDDEN, "a valid node certificate is required"));
    }
    let node_id = &node.node_id;
    // Immutable outcome invariant (#10):
    // - If `outcome IS NULL`: record primary outcome & clear `is_live = false` (unless `unknown`).
    // - If `outcome IS NOT NULL` (e.g. `unknown` or `interrupted`): preserve immutable `outcome`,
    //   persist late facts in `learned_state`, update output counters, and clear `is_live = false`
    //   when the outcome is definite (`!= 'unknown'`). Only a definite end is learned, and the
    //   first one stays: an `unknown` (the node's spool read back after a restart) knows less.
    let completed = sqlx::query(
        "UPDATE executions
         SET outcome = COALESCE(outcome, $2),
             exit_code = CASE WHEN outcome IS NULL THEN $3 ELSE exit_code END,
             learned_state = CASE
                 WHEN outcome IS NOT NULL AND $9 AND learned_state IS NULL THEN $8
                 ELSE learned_state
             END,
             stdout_bytes = GREATEST(stdout_bytes, $4),
             stderr_bytes = GREATEST(stderr_bytes, $5),
             stdout_truncated = stdout_truncated OR $6,
             stderr_truncated = stderr_truncated OR $7,
             is_live = CASE WHEN $9 THEN false ELSE is_live END,
             finished_at = CASE WHEN $9 THEN COALESCE(finished_at, now()) ELSE finished_at END
         WHERE id = $1 AND node_id = $10",
    )
    .bind(exec_id)
    .bind(outcome_str)
    .bind(req.exit_code)
    .bind(req.stdout_bytes as i64)
    .bind(req.stderr_bytes as i64)
    .bind(req.stdout_truncated)
    .bind(req.stderr_truncated)
    .bind(learned)
    .bind(clear_live)
    .bind(node_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
    .rows_affected();
    tx.commit().await.map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if completed == 0 {
        let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM executions WHERE id = $1)")
            .bind(exec_id)
            .fetch_one(&st.db)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        if !exists {
            // Final for the node: it drops the completion (the row is gone with a restore).
            return Err(api_err(StatusCode::NOT_FOUND, "execution not found"));
        }
        warn!(event = "internal_auth_failure", reason = "not_this_nodes_execution", %node_id, %exec_id);
        return Err(api_err(StatusCode::FORBIDDEN, "this execution runs on another node"));
    }

    Ok(Json(serde_json::json!({ "ok": true })))
}

#[utoipa::path(
    get,
    path = "/v1/executions/{id}",
    operation_id = "get_execution",
    summary = "An Execution and what is known of its end.",
    tag = "Executions",
    params(("id" = Uuid, Path, description = "Execution id")),
    responses(
        (status = 200, description = "The Execution.", body = Execution),
        (status = 404, description = "No Execution with this id in the caller's organization.", body = crate::state::ErrorBody),
    ),
)]
pub async fn api_get_exec(
    State(st): State<ControlState>,
    OwnedExecution(exec_id): OwnedExecution,
) -> Result<Json<serde_json::Value>, ApiErr> {
    exec_view(&st, exec_id).await
}

/// Cancels a running Execution: the node kills its process group, as a timeout does, and the
/// node's completion records the outcome. So there is one writer and one outcome: `cancelled`
/// when the kill ended the command, or whatever it ended with if it finished first. Cancelling
/// an Execution that has ended changes nothing. Answers with the Execution as `GET` shows it.
#[utoipa::path(
    post,
    path = "/v1/executions/{id}/cancel",
    operation_id = "cancel_execution",
    tag = "Executions",
    params(("id" = Uuid, Path, description = "Execution id")),
    responses(
        (status = 200, description = "The Execution, as `GET` shows it after the cancel.", body = Execution),
        (status = 404, description = "No Execution with this id in the caller's organization.", body = crate::state::ErrorBody),
        (status = 502, description = "The cancel did not reach the server.", body = crate::state::ErrorBody),
    ),
)]
pub async fn api_cancel_exec(
    State(st): State<ControlState>,
    OwnedExecution(exec_id): OwnedExecution,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let row: Option<(Uuid, Option<String>, i64, bool, Option<String>, String, i64, i64, Uuid)> = sqlx::query_as(
        "SELECT e.sandbox_id, e.node_id, e.generation, e.is_live, e.outcome,
                s.state, s.authoritative_epoch, s.authoritative_generation, cs.barrier_token
         FROM executions e
         JOIN sandboxes s ON s.id = e.sandbox_id
         CROSS JOIN cluster_state cs
         WHERE e.id = $1",
    )
    .bind(exec_id)
    .fetch_optional(&st.db)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let (sandbox_id, node_id, generation, is_live, outcome, state, auth_epoch, auth_gen, barrier_token) =
        row.ok_or_else(|| api_err(StatusCode::NOT_FOUND, "execution not found"))?;

    // Only the activation the Execution runs in can be asked to kill it. One that is ending
    // (Stop, Delete, node loss) ends its Executions itself.
    let runs_on = node_id.filter(|_| is_live && state == "Running" && auth_gen == generation);
    if let Some(nid) = runs_on {
        let delivered = st
            .post_internal_classified::<_, serde_json::Value>(
                &nid,
                &format!("/internal/v1/executions/{exec_id}/cancel"),
                &NodeExecCancelReq {
                    sandbox_id,
                    cluster_epoch: auth_epoch,
                    barrier_token: Some(barrier_token),
                    generation,
                },
                Some(CANCEL_RPC_TIMEOUT),
            )
            .await;
        match delivered {
            // The node no longer runs that activation: the Execution is over or ending.
            Ok(_) | Err(RpcError::HttpStatus { status: StatusCode::CONFLICT, .. }) => {}
            Err(e) => {
                return Err(api_err(StatusCode::BAD_GATEWAY, format!("cancel was not delivered: {e}")));
            }
        }
        // An Execution whose launch outcome is `unknown` has no stream to report its end.
        if outcome.is_none() {
            let give_up = Instant::now() + CANCEL_WAIT;
            while Instant::now() < give_up {
                let live: bool = sqlx::query_scalar("SELECT is_live FROM executions WHERE id = $1")
                    .bind(exec_id)
                    .fetch_one(&st.db)
                    .await
                    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                if !live {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    exec_view(&st, exec_id).await
}

async fn exec_view(st: &ControlState, exec_id: Uuid) -> Result<Json<serde_json::Value>, ApiErr> {
    let row: Option<(Uuid, Option<String>, Option<i32>, bool, Option<serde_json::Value>, i64, i64, bool, bool)> = sqlx::query_as(
        "SELECT sandbox_id, outcome, exit_code, is_live, learned_state, stdout_bytes, stderr_bytes, stdout_truncated, stderr_truncated
         FROM executions WHERE id = $1",
    )
    .bind(exec_id)
    .fetch_optional(&st.db)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let (sandbox_id, outcome, exit_code, is_live, learned_state, stdout_bytes, stderr_bytes, stdout_truncated, stderr_truncated) =
        row.ok_or_else(|| api_err(StatusCode::NOT_FOUND, "execution not found"))?;

    Ok(Json(serde_json::json!({
        "id": exec_id,
        "sandbox_id": sandbox_id,
        "finished": !is_live && outcome.is_some(),
        "is_live": is_live,
        "outcome": outcome,
        "exit_code": exit_code,
        "learned_state": learned_state,
        "stdout_bytes": stdout_bytes,
        "stderr_bytes": stderr_bytes,
        "stdout_truncated": stdout_truncated,
        "stderr_truncated": stderr_truncated,
    })))
}

/// The longest an output read waits for news (`wait_ms`); a longer wait is cut to this.
pub const MAX_OUTPUT_WAIT_MS: u64 = 30_000;
/// How many output reads may wait at once, in all and from one source: half of the `/v1`
/// listener's connections and half of one source's, so waiting reads never keep other
/// requests out, also not those of the same source (a cancel, say). One more is answered at
/// once, like a read that asks for no wait.
pub const MAX_OUTPUT_WAITERS: usize = crate::PUBLIC_LIMITS.connections / 2;
pub const MAX_OUTPUT_WAITERS_PER_SOURCE: usize = crate::PUBLIC_LIMITS.connections_per_source / 2;
/// How much longer than the wait itself Control gives the node to answer a waiting read.
const OUTPUT_WAIT_MARGIN: Duration = Duration::from_secs(10);

/// The slots of the output reads that wait, for a new `ControlState`.
pub fn output_waiters() -> Arc<ortam_proto::slots::Slots> {
    ortam_proto::slots::Slots::new(MAX_OUTPUT_WAITERS, MAX_OUTPUT_WAITERS_PER_SOURCE)
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ExecOutputQuery {
    /// Where to read stdout from: the `stdout_next_offset` of the last read.
    #[serde(default)]
    #[param(default = 0)]
    pub stdout_offset: u64,
    /// Where to read stderr from: the `stderr_next_offset` of the last read.
    #[serde(default)]
    #[param(default = 0)]
    pub stderr_offset: u64,
    /// Bytes of each stream; more than 1 MiB is cut to 1 MiB.
    #[serde(default = "default_limit")]
    #[param(default = 65536)]
    pub limit: usize,
    /// When nothing is new, wait up to this many milliseconds for news; more than 30000 is
    /// cut to 30000.
    #[serde(default)]
    #[param(default = 0)]
    pub wait_ms: u64,
}
fn default_limit() -> usize {
    65536
}

/// The output of an Execution from the given offsets: at most `limit` bytes of each stream,
/// once, as base64 (`stdout_b64`, `stderr_b64`), with the offsets to read on from.
///
/// With `wait_ms`, a read that finds nothing new is held until there is output, the Execution
/// has ended, or the time is over, and is then answered with what there is: a follower needs
/// one request in flight and does not poll. The node holds the read; Control only relays it,
/// with no database connection and no lock while it waits, and with a deadline of its own.
///
/// Once the Sandbox is `Deleted` its output is gone (`404`), also for a read that was waiting
/// then and whatever the node still holds: a waiting read ends when the Sandbox is deleted,
/// and what the node answered is given out only if the Sandbox is still there afterwards.
#[utoipa::path(
    get,
    path = "/v1/executions/{id}/output",
    operation_id = "read_execution_output",
    tag = "Executions",
    params(("id" = Uuid, Path, description = "Execution id"), ExecOutputQuery),
    responses(
        (status = 200, description = "The output read.", body = ExecOutput, headers(
            ("Connection" = String, description = "`close` on a read that asked to wait while too many reads wait: it was answered at once, and its connection is closed"),
        )),
        (status = 404, description = "No Execution with this id in the caller's organization, or its Sandbox is `Deleted`.", body = crate::state::ErrorBody),
        (status = 410, description = "`execution_output_gone`: the output is gone.", body = OutputGone, headers(
            ("Connection" = String, description = "`close` on a read that asked to wait while too many reads wait"),
        )),
        (status = 502, description = "The server did not answer the read.", body = crate::state::ErrorBody, headers(
            ("Connection" = String, description = "`close` on a read that asked to wait while too many reads wait"),
        )),
    ),
)]
pub async fn api_get_exec_output(
    State(st): State<ControlState>,
    OwnedExecution(exec_id): OwnedExecution,
    Extension(peer): Extension<ortam_pki::Peer>,
    Query(q): Query<ExecOutputQuery>,
) -> Result<Response, ApiErr> {
    // The node the Execution ran on, whether it has ended for that node too, and whether it did
    // so long enough ago that the node knows. Not when its Sandbox is Deleted, or its node was
    // confirmed gone: then the output is gone.
    //
    // `mark-restored` ends every Execution in the database at once. Until a node has cleared
    // that restore, a launch from before it can still run there.
    let on_node = || async {
        let row: Option<(String, String, String, bool, bool)> = sqlx::query_as(
            "SELECT e.node_id, s.state, n.status, NOT e.is_live AND n.barrier_cleared_epoch >= c.cluster_epoch,
                    COALESCE(e.finished_at < now() - ($2::bigint * interval '1 second'), false)
             FROM executions e
             JOIN sandboxes s ON s.id = e.sandbox_id
             JOIN nodes n ON n.id = e.node_id
             CROSS JOIN cluster_state c
             WHERE e.id = $1",
        )
        .bind(exec_id)
        .bind(OUTPUT_SETTLE_SECS)
        .fetch_optional(&st.db)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        match row {
            None => Err(api_err(StatusCode::NOT_FOUND, "execution not found")),
            Some((_, state, _, _, _)) if state == "Deleted" => {
                Err(api_err(StatusCode::NOT_FOUND, "sandbox deleted; execution output removed"))
            }
            Some((_, _, node, _, _)) if node == "fenced" => Err(output_gone(
                "server_lost",
                "the server this Execution ran on is gone, and its output with it",
            )),
            Some((node_id, _, _, ended, a_while_ago)) => Ok((node_id, ended, ended && a_while_ago)),
        }
    };
    // What the answer means is judged by how the Execution stood before the read was sent: what
    // the node says can be older than anything learned after. Ended by then, no launch of it is
    // on its way to the node any more.
    let (nid, ended, settled) = on_node().await?;
    // Held until the answer: a read waits only while fewer than `MAX_OUTPUT_WAITERS` do, and
    // fewer than `MAX_OUTPUT_WAITERS_PER_SOURCE` from its source.
    let waiter = (q.wait_ms > 0).then(|| st.output_waiters.take_logged_in(peer.addr.ip()).ok()).flatten();
    let declined = q.wait_ms > 0 && waiter.is_none();
    let wait_ms = if waiter.is_some() { q.wait_ms.min(MAX_OUTPUT_WAIT_MS) } else { 0 };
    let path = format!(
        "/internal/v1/executions/{exec_id}/output?stdout_offset={}&stderr_offset={}&limit={}&wait_ms={wait_ms}",
        q.stdout_offset,
        q.stderr_offset,
        q.limit.min(MAX_OUTPUT_READ_BYTES),
    );
    let deadline = (wait_ms > 0).then(|| Duration::from_millis(wait_ms) + OUTPUT_WAIT_MARGIN);
    let mut relayed = std::pin::pin!(st.get_internal::<serde_json::Value>(&nid, &path, deadline));
    let relayed = loop {
        // Listening starts before the look at the Sandbox, so a Delete in between is seen.
        let mut deleted = std::pin::pin!(st.sandbox_deleted.notified());
        deleted.as_mut().enable();
        on_node().await?;
        tokio::select! {
            relayed = &mut relayed => break relayed,
            // Some Sandbox was deleted: the next look tells whether it was this one.
            _ = deleted => {}
        }
    };
    // The node can answer with output after the Delete, before it has cleaned up.
    on_node().await?;
    let not_kept = || {
        output_gone("not_kept", "this Execution has ended and its server no longer holds its output").into_response()
    };
    let answer = match relayed {
        // The node holds nothing of the Execution (`410` from it). One that had ended before
        // the read is launched nowhere any more: its output went with the Sandbox's disk when
        // that was removed from the node, or made room for newer output. Of any other that is
        // a failed read: its output may be lost, or still to come.
        Err(RpcError::HttpStatus { status: StatusCode::GONE, .. }) if ended => not_kept(),
        // An Execution that ended a while ago and that its node still does not know as ended
        // has no output to come. Whatever bytes a node does hold are given out.
        Ok(output) if settled && holds_nothing(&output) => not_kept(),
        Ok(output) => Json(output).into_response(),
        Err(RpcError::HttpStatus { status, .. }) => {
            api_err(StatusCode::BAD_GATEWAY, format!("node output returned {status}")).into_response()
        }
        Err(e) => api_err(StatusCode::BAD_GATEWAY, e).into_response(),
    };
    // A follower that is not held asks again and again. Its connection is closed after each
    // answer, a failure too, so the followers beyond the limit do not sit on the connections
    // the limit keeps free for other requests.
    let close = declined.then_some([(header::CONNECTION, "close")]);
    Ok((close, answer).into_response())
}
