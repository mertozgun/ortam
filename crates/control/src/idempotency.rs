//! The optional `Idempotency-Key` header on mutating `/v1` requests.
//!
//! A key belongs to the caller's organization and to the kind of its API key: operator keys and
//! organization keys of one organization (the bootstrap organization has both) never share a
//! key. It is bound to the first request sent under it for 24 hours. Per key, one row in
//! `idempotency_keys` says which of three things holds:
//!
//! - **running**: an attempt is under way in this Control process. The same request again
//!   answers `409` with `Retry-After`.
//! - **done**: an attempt succeeded and its answer is stored. The same request again gets
//!   that answer, and nothing runs.
//! - **open**: no attempt is running and none succeeded: the last one was refused or failed,
//!   or it never ended (Control stopped, or the row could not be written). The same request
//!   again runs.
//!
//! Only a success (`2xx`) is stored. A refusal or a failure is not remembered, so the retry
//! runs again and may succeed.
//!
//! The row also carries one id, made when the key is first seen. A handler that creates an
//! object takes it as the new object's id (`CreateId`), in every attempt. So when an attempt
//! created the object and its answer was never stored (Control stopped in between, or the
//! commit went through and reported an error), the next attempt finds the object under that
//! id and answers with it instead of creating a second one. Every other mutation is not made
//! exactly once: after a lost answer the retry runs it again.
//!
//! Every attempt has a token of its own. The row names the attempt that is running, and this
//! process keeps the tokens of its running attempts in memory (`RUNNING`). An attempt the row
//! names and this process does not know is over, however it ended, so no key stays blocked
//! by an attempt that cannot finish. That needs one Control per database, which ADR 0015
//! already relies on. An attempt runs in its own task: it finishes and its answer is stored
//! even when the client is gone.
//!
//! The row is locked only in a transaction of its own that ends before the handler starts,
//! so it has no place in the lock order of ADR 0011.

use crate::state::api_err;
use axum::{
    Json,
    body::{Body, Bytes},
    extract::{FromRequestParts, Request},
    http::{HeaderValue, StatusCode, header, request::Parts},
    middleware::Next,
    response::{IntoResponse, Response},
};
use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;
use tracing::{error, warn};
use uuid::Uuid;

pub const HEADER: &str = "idempotency-key";
/// Set on an answer that came from the stored one.
pub const REPLAYED_HEADER: &str = "idempotent-replayed";
pub const MAX_KEY_BYTES: usize = 255;
/// How long a key stays bound to its first request.
pub const RETENTION: Duration = Duration::from_secs(24 * 3600);
/// A larger answer is not stored; the retry runs again.
pub const MAX_STORED_RESPONSE_BYTES: usize = 256 * 1024;
/// Attempts that may run at once. An attempt outlives its client, so the listener's
/// connection limit does not bound them; this does, at the same number.
pub const MAX_RUNNING: usize = crate::PUBLIC_LIMITS.connections;
/// Attempts of one organization that may run at once: half of all, so that one organization
/// cannot take every slot and leave the others refused.
pub const MAX_RUNNING_PER_ORGANIZATION: usize = MAX_RUNNING / 2;
const CLEANUP_INTERVAL: Duration = Duration::from_secs(3600);

/// The attempts running in this process: each one's token, and its organization.
static RUNNING: LazyLock<Mutex<HashMap<Uuid, Uuid>>> = LazyLock::new(Default::default);

/// One running attempt, from before its row is written until its answer is stored or it is
/// dropped.
struct Running(Uuid);

impl Running {
    /// `None` when `MAX_RUNNING` attempts are running, or `MAX_RUNNING_PER_ORGANIZATION` of
    /// `organization_id`.
    fn begin(organization_id: Uuid) -> Option<Self> {
        let mut running = RUNNING.lock().unwrap();
        let of_organization = running.values().filter(|of| **of == organization_id).count();
        if running.len() >= MAX_RUNNING || of_organization >= MAX_RUNNING_PER_ORGANIZATION {
            return None;
        }
        let token = Uuid::new_v4();
        running.insert(token, organization_id);
        Some(Self(token))
    }

    fn is_running(token: Uuid) -> bool {
        RUNNING.lock().unwrap().contains_key(&token)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        RUNNING.lock().unwrap().remove(&self.0);
    }
}

/// Whether a public route takes an `Idempotency-Key`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keyed {
    /// A read. The header is ignored.
    Read,
    /// A mutation. With the header, a retry gets the first success.
    Yes,
    /// A mutation that refuses the header with `400`, and why.
    No(&'static str),
}

/// The id a create handler gives its new object: the key's id when the request has an
/// `Idempotency-Key`, a new one otherwise.
pub struct CreateId {
    pub id: Uuid,
    /// An earlier attempt under the same key may have created the object already.
    pub retried: bool,
}

/// What an attempt tells its handler.
#[derive(Clone, Copy)]
struct Attempt {
    object_id: Uuid,
    retried: bool,
}

impl<S: Sync> FromRequestParts<S> for CreateId {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Infallible> {
        Ok(match parts.extensions.get::<Attempt>() {
            Some(attempt) => Self {
                id: attempt.object_id,
                retried: attempt.retried,
            },
            None => Self {
                id: Uuid::new_v4(),
                retried: false,
            },
        })
    }
}

/// A handler's answer, or the stored one.
pub struct Handled {
    pub response: Response,
    pub replayed: bool,
}

enum Claim {
    Run(Attempt),
    Replay(StatusCode, serde_json::Value),
    Running,
    OtherRequest,
}

/// The hash a retry must match: the method, the path with its query, and the body. A JSON
/// body counts by its value, so spacing and the order of an object's fields do not matter.
fn request_hash(method: &str, target: &str, body: &[u8]) -> [u8; 32] {
    let canonical = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|value| serde_json::to_vec(&value).ok());
    let body = canonical.as_deref().unwrap_or(body);
    let mut hash = Sha256::new();
    for part in [method.as_bytes(), target.as_bytes(), body] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    hash.finalize().into()
}

/// Decides what the request under `key` does, and writes `running` into the row when it is
/// the one to run.
async fn claim(
    db: &PgPool,
    organization_id: Uuid,
    operator: bool,
    key: &str,
    hash: [u8; 32],
    running: &Running,
) -> Result<Claim, sqlx::Error> {
    let fresh = Attempt {
        object_id: Uuid::new_v4(),
        retried: false,
    };
    // A row can be deleted by the cleanup between the insert and the read; the second pass
    // then inserts it.
    for _ in 0..2 {
        let mut tx = db.begin().await?;
        let inserted = sqlx::query(
            "INSERT INTO idempotency_keys(organization_id, idem_key, request_hash, object_id, attempt, operator)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (organization_id, operator, idem_key) DO NOTHING",
        )
        .bind(organization_id)
        .bind(key)
        .bind(hash.as_slice())
        .bind(fresh.object_id)
        .bind(running.0)
        .bind(operator)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if inserted == 1 {
            tx.commit().await?;
            return Ok(Claim::Run(fresh));
        }
        type Row = (Vec<u8>, Uuid, Option<Uuid>, Option<i32>, Option<serde_json::Value>, bool);
        let row: Option<Row> = sqlx::query_as(
            "SELECT request_hash, object_id, attempt, status_code, response_body,
                    created_at <= now() - ($3::bigint * interval '1 second')
             FROM idempotency_keys
             WHERE organization_id = $1 AND idem_key = $2 AND operator = $4
             FOR UPDATE",
        )
        .bind(organization_id)
        .bind(key)
        .bind(RETENTION.as_secs() as i64)
        .bind(operator)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((stored_hash, object_id, attempt, status_code, response_body, expired)) = row else {
            continue;
        };
        let is_running = attempt.is_some_and(Running::is_running);
        // A key does not expire under a running attempt: its retry must not start a second one.
        if expired && !is_running {
            sqlx::query(
                "UPDATE idempotency_keys
                 SET request_hash = $3, object_id = $4, attempt = $5,
                     status_code = NULL, response_body = NULL, created_at = now()
                 WHERE organization_id = $1 AND idem_key = $2 AND operator = $6",
            )
            .bind(organization_id)
            .bind(key)
            .bind(hash.as_slice())
            .bind(fresh.object_id)
            .bind(running.0)
            .bind(operator)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Ok(Claim::Run(fresh));
        }
        if stored_hash != hash {
            return Ok(Claim::OtherRequest);
        }
        if let (Some(code), Some(body)) = (status_code, response_body) {
            let status = StatusCode::from_u16(code as u16).unwrap_or(StatusCode::OK);
            return Ok(Claim::Replay(status, body));
        }
        if is_running {
            return Ok(Claim::Running);
        }
        sqlx::query(
            "UPDATE idempotency_keys SET attempt = $3
             WHERE organization_id = $1 AND idem_key = $2 AND operator = $4",
        )
        .bind(organization_id)
        .bind(key)
        .bind(running.0)
        .bind(operator)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(Claim::Run(Attempt {
            object_id,
            retried: true,
        }));
    }
    Err(sqlx::Error::RowNotFound)
}

/// Ends the attempt `token`: stores `answer`, or leaves the key open without one. When the
/// row cannot be written the key is open as well, since the attempt is no longer running.
async fn settle(
    db: &PgPool,
    organization_id: Uuid,
    operator: bool,
    key: &str,
    token: Uuid,
    answer: Option<(StatusCode, serde_json::Value)>,
) {
    let (status_code, body) = answer.unzip();
    let settled = sqlx::query(
        "UPDATE idempotency_keys
         SET attempt = NULL, status_code = $4, response_body = $5
         WHERE organization_id = $1 AND idem_key = $2 AND attempt = $3 AND operator = $6",
    )
    .bind(organization_id)
    .bind(key)
    .bind(token)
    .bind(status_code.map(|status: StatusCode| i32::from(status.as_u16())))
    .bind(body)
    .bind(operator)
    .execute(db)
    .await;
    if let Err(e) = settled {
        error!(event = "idempotency_answer_not_stored", %organization_id, "could not end an attempt: {e}");
    }
}

/// The answer to store for `status` and `body`: a success with a JSON body of bounded size.
/// An answer that says the change is not in the WAL archive yet (`durable_off_server: false`,
/// `durable.rs`) is not stored: the retry runs again, and waits again.
fn storable(status: StatusCode, body: &[u8]) -> Option<(StatusCode, serde_json::Value)> {
    if !status.is_success() {
        return None;
    }
    if body.len() > MAX_STORED_RESPONSE_BYTES {
        warn!(event = "idempotency_answer_not_stored", bytes = body.len(), "the answer is too large to store");
        return None;
    }
    let answer: serde_json::Value = serde_json::from_slice(body).ok()?;
    (answer.get("durable_off_server") != Some(&false.into())).then_some((status, answer))
}

/// Runs the handler behind `next` for a caller of `organization_id` with an operator key or
/// not (`operator`), at most once at a time per `Idempotency-Key`, or answers with the stored
/// success. `Err` is a refusal by this layer itself. Without the header, and on a read, the
/// request goes straight to the handler.
pub async fn handle(
    db: &PgPool,
    organization_id: Uuid,
    operator: bool,
    keyed: Keyed,
    max_body_bytes: usize,
    req: Request,
    next: Next,
) -> Result<Handled, Response> {
    let direct = |response| Handled {
        response,
        replayed: false,
    };
    let Some(key) = req.headers().get(HEADER) else {
        return Ok(direct(next.run(req).await));
    };
    let refuse = |status, message: &str| Err(api_err(status, message).into_response());
    let retry_later = |status, message: &str| {
        Err(([(header::RETRY_AFTER, "1")], api_err(status, message)).into_response())
    };
    match keyed {
        Keyed::Read => return Ok(direct(next.run(req).await)),
        Keyed::No(why) => return refuse(StatusCode::BAD_REQUEST, why),
        Keyed::Yes => {}
    }
    let key = match key.to_str() {
        Ok(key) if !key.is_empty() && key.len() <= MAX_KEY_BYTES => key.to_owned(),
        _ => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "Idempotency-Key must be 1..=255 visible ASCII characters",
            );
        }
    };
    let (parts, body) = req.into_parts();
    let Ok(body) = axum::body::to_bytes(body, max_body_bytes).await else {
        return refuse(StatusCode::PAYLOAD_TOO_LARGE, "the request body is too large or was cut off");
    };
    let target = parts.uri.path_and_query().map_or(parts.uri.path(), |target| target.as_str());
    let hash = request_hash(parts.method.as_str(), target, &body);

    let Some(running) = Running::begin(organization_id) else {
        return retry_later(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many requests with an Idempotency-Key are running; try again later",
        );
    };
    let attempt = match claim(db, organization_id, operator, &key, hash, &running).await {
        Ok(Claim::Run(attempt)) => attempt,
        Ok(Claim::Replay(status, body)) => {
            return Ok(Handled {
                response: (status, Json(body)).into_response(),
                replayed: true,
            });
        }
        Ok(Claim::Running) => {
            return retry_later(
                StatusCode::CONFLICT,
                "a request with this Idempotency-Key is still running; retry for its result",
            );
        }
        Ok(Claim::OtherRequest) => {
            return refuse(
                StatusCode::UNPROCESSABLE_ENTITY,
                "this Idempotency-Key was used for a different request; use a new key",
            );
        }
        Err(e) => {
            error!(event = "idempotency_error", %organization_id, "could not claim the key: {e}");
            return refuse(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    let mut req = Request::from_parts(parts, Body::from(body));
    req.extensions_mut().insert(attempt);
    // Its own task: the request finishes and its answer is stored even if the client is gone.
    let db = db.clone();
    let task = tokio::spawn(async move {
        // The task owns the attempt, so it is running until the task ends.
        let running = running;
        let (parts, body) = next.run(req).await.into_parts();
        let body: Bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap_or_default();
        settle(&db, organization_id, operator, &key, running.0, storable(parts.status, &body)).await;
        (parts, body)
    });
    match task.await {
        Ok((parts, body)) => Ok(direct(Response::from_parts(parts, Body::from(body)))),
        // The handler panicked. Its attempt is over, so the key is open.
        Err(e) => {
            error!(event = "idempotency_error", %organization_id, "the handler panicked: {e}");
            refuse(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        }
    }
}

/// Marks `response` as the stored answer of an earlier request.
pub fn mark_replayed(response: &mut Response) {
    response.headers_mut().insert(REPLAYED_HEADER, HeaderValue::from_static("true"));
}

/// Deletes the keys whose 24 hours are over, except under a running attempt. Returns how many.
pub async fn delete_expired(db: &PgPool) -> Result<u64, sqlx::Error> {
    let mut tx = db.begin().await?;
    // The rows are locked first and the running attempts looked up after. An attempt is known
    // as running before it is written into a row, so one found in a locked row is not missed.
    let expired: Vec<(Uuid, bool, String, Option<Uuid>)> = sqlx::query_as(
        "SELECT organization_id, operator, idem_key, attempt FROM idempotency_keys
         WHERE created_at <= now() - ($1::bigint * interval '1 second')
         FOR UPDATE",
    )
    .bind(RETENTION.as_secs() as i64)
    .fetch_all(&mut *tx)
    .await?;
    let ((organizations, operators), keys): ((Vec<Uuid>, Vec<bool>), Vec<String>) = expired
        .into_iter()
        .filter(|(.., attempt)| !attempt.is_some_and(Running::is_running))
        .map(|(organization_id, operator, key, _)| ((organization_id, operator), key))
        .unzip();
    let deleted = sqlx::query(
        "DELETE FROM idempotency_keys
         WHERE (organization_id, operator, idem_key) IN (SELECT * FROM unnest($1::uuid[], $2::bool[], $3::text[]))",
    )
    .bind(organizations)
    .bind(operators)
    .bind(keys)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(deleted.rows_affected())
}

/// Starts the loop that deletes expired keys every hour, first right away.
pub fn spawn_cleanup_loop(db: PgPool) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(CLEANUP_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            if let Err(e) = delete_expired(&db).await {
                warn!(event = "idempotency_cleanup_failed", "{e}");
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_request_hash_covers_method_target_and_json_value() {
        let base = request_hash("POST", "/v1/sandboxes", br#"{"name":"a","size":"small"}"#);
        assert_eq!(base, request_hash("POST", "/v1/sandboxes", b"{ \"size\": \"small\",\n \"name\": \"a\" }"));
        assert_ne!(base, request_hash("POST", "/v1/sandboxes", br#"{"name":"b","size":"small"}"#));
        assert_ne!(base, request_hash("PUT", "/v1/sandboxes", br#"{"name":"a","size":"small"}"#));
        assert_ne!(base, request_hash("POST", "/v1/sandboxes?x=1", br#"{"name":"a","size":"small"}"#));
        // Parts do not run into each other, and a body that is not JSON counts as its bytes.
        assert_ne!(request_hash("POST", "/a", b"b"), request_hash("POST", "/", b"ab"));
        assert_ne!(request_hash("POST", "/a", b"x y"), request_hash("POST", "/a", b"x  y"));
    }

    #[test]
    fn only_a_bounded_json_success_is_stored() {
        assert!(storable(StatusCode::CREATED, br#"{"id":1}"#).is_some());
        for status in [StatusCode::BAD_REQUEST, StatusCode::CONFLICT, StatusCode::BAD_GATEWAY] {
            assert!(storable(status, br#"{"error":"x"}"#).is_none(), "{status}");
        }
        assert!(storable(StatusCode::OK, b"not json").is_none());
        let large = format!("\"{}\"", "a".repeat(MAX_STORED_RESPONSE_BYTES));
        assert!(storable(StatusCode::OK, large.as_bytes()).is_none());
    }

    // The only test in this binary that starts attempts, so it sees all of them.
    #[test]
    fn running_attempts_are_bounded_in_all_and_per_organization_and_end_when_dropped() {
        let (a, b, c) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        // One organization gets its share and no more; the others are still served.
        let of_a: Vec<Running> = (0..MAX_RUNNING_PER_ORGANIZATION).map(|_| Running::begin(a).unwrap()).collect();
        assert!(Running::begin(a).is_none());
        let mut of_b: Vec<Running> =
            (0..MAX_RUNNING - MAX_RUNNING_PER_ORGANIZATION).map(|_| Running::begin(b).unwrap()).collect();
        // Every slot is taken: a third organization has to wait too.
        assert_eq!(RUNNING.lock().unwrap().len(), MAX_RUNNING);
        assert!(Running::begin(c).is_none());
        let ended = of_b.pop().unwrap();
        let token = ended.0;
        assert!(Running::is_running(token));
        drop(ended);
        assert!(!Running::is_running(token));
        // The free slot goes to an organization that is within its share.
        assert!(Running::begin(a).is_none());
        assert!(Running::begin(c).is_some());
        drop((of_a, of_b));
        assert!(RUNNING.lock().unwrap().is_empty());
    }
}
