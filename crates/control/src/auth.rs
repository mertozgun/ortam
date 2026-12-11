//! API keys for `/v1` (ADR 0014): the token format, the per-request check, the caller's
//! organization scope, the key endpoints, and the host commands that issue keys.
//!
//! A token is `ortam_<key id>_<secret>`. Control stores only the SHA-256 of the whole token and
//! reads the key row on every request, so a revoked key fails on the next request.

use crate::idempotency::{self, Keyed};
use crate::state::{ApiErr, JsonBody, ControlState, MasterKeyring, api_err};
use crate::throttle::Throttle;
use anyhow::{Context, Result, bail};
use axum::{
    Extension, Json,
    extract::{FromRequestParts, Path as AxumPath, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header, request::Parts},
    middleware::Next,
    response::{IntoResponse, Response},
};
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ortam_pki::Peer;
use ortam_ssh::generate_ed25519_key;
use rand::RngCore as _;
use russh::keys::ssh_key::{HashAlg, LineEnding};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq as _;
use tracing::{error, info, warn};
use uuid::Uuid;
use zeroize::Zeroizing;

const TOKEN_PREFIX: &str = "ortam_";
/// Hex characters of the key id (8 random bytes).
const KEY_ID_LEN: usize = 16;
/// Base64url characters of the 32-byte secret, without padding.
const SECRET_LEN: usize = 43;
const MAX_KEY_NAME_CHARS: usize = 100;

/// Who may call a `/v1` route. Every route in the route table carries one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// No key needed. Only `/health`.
    Public,
    /// Any valid key; the handler acts inside the key's organization.
    Org,
    /// Operator keys only; the handler acts on the whole cluster.
    Operator,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scope {
    Org,
    Operator,
}

impl Scope {
    fn as_str(self) -> &'static str {
        match self {
            Scope::Org => "org",
            Scope::Operator => "operator",
        }
    }
}

/// The authenticated key behind a request, inserted by `require_api_key` for handlers.
#[derive(Clone, Debug)]
pub struct Caller {
    pub key_id: String,
    pub organization_id: Uuid,
    pub operator: bool,
}

/// A freshly issued key. `token` is the only copy of the secret.
struct NewApiKey {
    id: String,
    token: Zeroizing<String>,
    organization_id: Uuid,
    scope: Scope,
}

impl NewApiKey {
    /// Logs the key's creation. Call it once the key is committed; `issued_by` is the calling
    /// key id, or `host` for a host command.
    fn log_created(&self, issued_by: &str) {
        info!(
            event = "api_key_created",
            key_id = %self.id,
            organization_id = %self.organization_id,
            scope = self.scope.as_str(),
            issued_by,
        );
    }
}

/// Returns the key id when `token` has exactly the issued shape.
fn parse_token(token: &str) -> Option<&str> {
    let rest = token.strip_prefix(TOKEN_PREFIX)?;
    let (id, secret) = rest.split_once('_')?;
    let id_ok = id.len() == KEY_ID_LEN && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let secret_ok = secret.len() == SECRET_LEN
        && secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    (id_ok && secret_ok).then_some(id)
}

fn token_hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn validate_key_name(name: &str) -> Result<&str, &'static str> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_KEY_NAME_CHARS || name.chars().any(char::is_control) {
        return Err("name must be 1..=100 characters with no control characters");
    }
    Ok(name)
}

/// Inserts an organization key for `organization_id`.
async fn insert_org_key(conn: &mut PgConnection, organization_id: Uuid, name: &str) -> Result<NewApiKey> {
    insert_api_key(conn, organization_id, Scope::Org, name).await
}

/// Inserts an operator key. It always belongs to the bootstrap organization.
async fn insert_operator_key(conn: &mut PgConnection, name: &str) -> Result<NewApiKey> {
    let organization_id = bootstrap_organization(&mut *conn).await?;
    insert_api_key(conn, organization_id, Scope::Operator, name).await
}

async fn insert_api_key(
    conn: &mut PgConnection,
    organization_id: Uuid,
    scope: Scope,
    name: &str,
) -> Result<NewApiKey> {
    let name = validate_key_name(name).map_err(anyhow::Error::msg)?;
    let mut secret = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(secret.as_mut_slice());
    let secret_b64 =
        Zeroizing::new(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret.as_slice()));
    // A 64-bit id colliding is not expected; the loop makes it harmless.
    loop {
        let mut id_bytes = [0u8; KEY_ID_LEN / 2];
        rand::rngs::OsRng.fill_bytes(&mut id_bytes);
        let id = hex::encode(id_bytes);
        let token = Zeroizing::new(format!("{TOKEN_PREFIX}{id}_{}", secret_b64.as_str()));
        let inserted = sqlx::query(
            "INSERT INTO api_keys(id, organization_id, scope, name, token_hash)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(&id)
        .bind(organization_id)
        .bind(scope.as_str())
        .bind(name)
        .bind(token_hash(&token).as_slice())
        .execute(&mut *conn)
        .await?
        .rows_affected();
        if inserted == 1 {
            return Ok(NewApiKey {
                id,
                token,
                organization_id,
                scope,
            });
        }
    }
}

/// Marks one key revoked, limited to `organization_id` when given. Returns whether a key
/// matched; revoking a revoked key keeps its first revocation time.
async fn revoke_api_key(
    db: &PgPool,
    id: &str,
    organization_id: Option<Uuid>,
    revoked_by: &str,
) -> Result<bool, sqlx::Error> {
    let found: Option<Uuid> = sqlx::query_scalar(
        "UPDATE api_keys SET revoked_at = COALESCE(revoked_at, now())
         WHERE id = $1 AND ($2::uuid IS NULL OR organization_id = $2)
         RETURNING organization_id",
    )
    .bind(id)
    .bind(organization_id)
    .fetch_optional(db)
    .await?;
    if let Some(organization_id) = found {
        info!(event = "api_key_revoked", key_id = %id, %organization_id, revoked_by);
    }
    Ok(found.is_some())
}

/// Why a request was refused, for the log. Never carries any part of the presented secret.
struct AuthFailure {
    reason: &'static str,
    key_id: Option<String>,
}

async fn authenticate(db: &PgPool, headers: &HeaderMap) -> Result<Result<Caller, AuthFailure>, sqlx::Error> {
    let fail = |reason, key_id: Option<&str>| {
        Ok(Err(AuthFailure {
            reason,
            key_id: key_id.map(str::to_owned),
        }))
    };
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return fail("missing_authorization", None);
    };
    let token = value.to_str().ok().and_then(|v| v.strip_prefix("Bearer "));
    let Some((token, key_id)) = token.and_then(|t| Some((t, parse_token(t)?))) else {
        return fail("malformed_key", None);
    };
    let row: Option<(Vec<u8>, Uuid, String, bool)> = sqlx::query_as(
        "SELECT token_hash, organization_id, scope, revoked_at IS NOT NULL
         FROM api_keys WHERE id = $1",
    )
    .bind(key_id)
    .fetch_optional(db)
    .await?;
    let Some((stored_hash, organization_id, scope, revoked)) = row else {
        return fail("unknown_key", Some(key_id));
    };
    if !bool::from(token_hash(token).ct_eq(stored_hash.as_slice())) {
        return fail("wrong_secret", Some(key_id));
    }
    if revoked {
        return fail("revoked_key", Some(key_id));
    }
    Ok(Ok(Caller {
        key_id: key_id.to_owned(),
        organization_id,
        operator: scope == Scope::Operator.as_str(),
    }))
}

/// The one gate in front of every public route. `table` is the route table the router was
/// built from: a route that is not in it is refused, so nothing is reachable without an
/// access class. Failed keys count against the caller's address in `throttle`; a valid key is
/// never refused for its address.
pub async fn require_api_key(
    db: &PgPool,
    throttle: &Throttle,
    table: &[(Method, &'static str, (Access, Keyed))],
    mut req: Request,
    next: Next,
) -> Response {
    let (path, route) = crate::route_access(table, &req);
    // The connection counts as logged in while its requests carry a valid key: one without,
    // or with a revoked key, makes it give way to newcomers again (`ortam_pki::serve`).
    let connection = req.extensions().get::<Peer>().cloned();
    let logged_out = || {
        if let Some(connection) = &connection {
            connection.logged_out();
        }
    };
    let Some((access, keyed)) = route else {
        logged_out();
        return api_err(StatusCode::METHOD_NOT_ALLOWED, "method not allowed").into_response();
    };
    if access == Access::Public {
        logged_out();
        return next.run(req).await;
    }
    let Some(connection) = connection.clone() else {
        error!(event = "auth_error", path, "the router is not served by ortam_pki::serve");
        return api_err(StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response();
    };
    let peer = connection.addr.ip();
    // A source with too many refused keys still has its key checked, and only a request that
    // fails the check gets the `429`: clients behind one address (the Sandboxes of a server,
    // an office) must not be locked out by one of them. The check is one indexed lookup and
    // runs before any body is read, so the listener's connection caps bound what it costs.
    let throttled = throttle.refusal(peer);
    let caller = match (authenticate(db, req.headers()).await, throttled) {
        (Ok(Ok(caller)), _) => {
            connection.logged_in();
            caller
        }
        (Ok(Err(_)), Some(refusal)) => {
            logged_out();
            return refusal;
        }
        (Ok(Err(failure)), None) => {
            logged_out();
            // A request without any key is not a refused key.
            if failure.reason != "missing_authorization" {
                throttle.failed(peer, "api_key");
            }
            warn!(
                event = "auth_failure",
                reason = failure.reason,
                key_id = failure.key_id.as_deref().unwrap_or(""),
                method = %req.method(),
                path,
            );
            return (
                [(header::WWW_AUTHENTICATE, "Bearer")],
                api_err(StatusCode::UNAUTHORIZED, "missing or invalid API key"),
            )
                .into_response();
        }
        (Err(e), _) => {
            logged_out();
            error!(event = "auth_error", method = %req.method(), path, "API key lookup failed: {e}");
            return api_err(StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response();
        }
    };
    if access == Access::Operator && !caller.operator {
        warn!(
            event = "auth_failure",
            reason = "operator_key_required",
            key_id = %caller.key_id,
            method = %req.method(),
            path,
        );
        return api_err(StatusCode::FORBIDDEN, "this route needs an operator key").into_response();
    }
    let (operator, organization_id) = (caller.operator, caller.organization_id);
    req.extensions_mut().insert(caller);
    let max_body_bytes = crate::PUBLIC_LIMITS.body_bytes;
    let handled = match idempotency::handle(db, organization_id, operator, keyed, max_body_bytes, req, next).await {
        Ok(handled) => handled,
        Err(refusal) => return refusal,
    };
    // A stored answer is the handler's own, so each caller gets its own view of it.
    let mut response = if operator {
        handled.response
    } else {
        organization_view(handled.response, &path).await
    };
    if handled.replayed {
        idempotency::mark_replayed(&mut response);
    }
    say_when_to_ask_again(&mut response);
    response
}

/// How long a `503` asks a client to wait when its handler did not say. Nothing tells Control
/// sooner when room frees up or a server comes back, so a client asks again this often.
pub const RETRY_AFTER_SECS: u64 = 5;

/// A `503` is a refusal that passes by itself: no server can take the request right now, and
/// the same request may succeed later. Every one says when to ask again.
fn say_when_to_ask_again(response: &mut Response) {
    if response.status() == StatusCode::SERVICE_UNAVAILABLE && !response.headers().contains_key(header::RETRY_AFTER) {
        response.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(RETRY_AFTER_SECS));
    }
}

/// JSON fields that describe the cluster's servers rather than the caller's own objects.
/// Operator keys get them; they are removed, at any depth, from every response to an
/// organization key.
pub const HOST_FIELDS: [&str; 10] = [
    "node_id",
    "ssh_hosts",
    "vsock_socket",
    "authoritative_epoch",
    "authoritative_generation",
    "cluster_epoch",
    "generation",
    "quarantined_disks",
    "new_pack_id",
    "host_detail",
];

fn strip_host_fields(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(fields) => {
            fields.retain(|name, _| !HOST_FIELDS.contains(&name.as_str()));
            fields.values_mut().for_each(strip_host_fields);
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(strip_host_fields),
        _ => {}
    }
}

/// What an organization key is told when a request fails on the server side. The real message
/// can carry server names, addresses or database errors, so it only goes to the log.
fn public_server_error(status: StatusCode) -> Option<&'static str> {
    match status {
        StatusCode::INTERNAL_SERVER_ERROR => Some("internal error"),
        StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT => {
            Some("the Sandbox's server did not confirm the request; its outcome may be unknown")
        }
        StatusCode::SERVICE_UNAVAILABLE => Some("no server can take this right now; try again later"),
        StatusCode::INSUFFICIENT_STORAGE => Some("the cluster is out of capacity"),
        _ => None,
    }
}

/// Turns a handler's response into what an organization key may see: host fields removed, and
/// server-side failures replaced by a fixed message.
async fn organization_view(response: Response, path: &str) -> Response {
    let (parts, body) = response.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, usize::MAX).await else {
        return api_err(StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response();
    };
    // The handler's own headers stay on a rewritten answer; the body's are written anew.
    let with_handler_headers = |mut rewritten: Response| {
        for (name, value) in &parts.headers {
            if name != header::CONTENT_TYPE && name != header::CONTENT_LENGTH {
                rewritten.headers_mut().insert(name, value.clone());
            }
        }
        rewritten
    };
    if let Some(public) = public_server_error(parts.status) {
        warn!(
            event = "error_detail_hidden",
            status = parts.status.as_u16(),
            path,
            detail = %String::from_utf8_lossy(&bytes),
        );
        return with_handler_headers(api_err(parts.status, public).into_response());
    }
    let is_json = parts
        .headers
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v.as_bytes().starts_with(b"application/json"));
    if !is_json {
        return Response::from_parts(parts, bytes.into());
    }
    let Ok(mut value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return api_err(StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response();
    };
    strip_host_fields(&mut value);
    with_handler_headers((parts.status, Json(value)).into_response())
}

/// The route's `{id}`, as a Sandbox of the caller's organization. A handler that takes this
/// cannot get the id without the check; another organization's Sandbox answers `404`, the same
/// as one that does not exist.
pub struct OwnedSandbox(pub Uuid);

/// The route's `{id}`, as a Snapshot of the caller's organization.
pub struct OwnedSnapshot(pub Uuid);

/// The route's `{id}`, as an Execution in a Sandbox of the caller's organization.
pub struct OwnedExecution(pub Uuid);

/// The `{id}` of a route. A route's other path parameters are its handler's.
#[derive(Deserialize)]
struct PathId {
    id: Uuid,
}

async fn caller_and_path_id(parts: &mut Parts, st: &ControlState) -> Result<(Caller, Uuid), Response> {
    let caller = parts.extensions.get::<Caller>().cloned().ok_or_else(|| {
        api_err(StatusCode::INTERNAL_SERVER_ERROR, "route is not behind the API key gate").into_response()
    })?;
    let AxumPath(PathId { id }) = AxumPath::<PathId>::from_request_parts(parts, st)
        .await
        .map_err(IntoResponse::into_response)?;
    Ok((caller, id))
}

impl FromRequestParts<ControlState> for OwnedSandbox {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, st: &ControlState) -> Result<Self, Response> {
        let (caller, id) = caller_and_path_id(parts, st).await?;
        caller.owns_sandbox(&st.db, id).await.map_err(IntoResponse::into_response)?;
        Ok(Self(id))
    }
}

impl FromRequestParts<ControlState> for OwnedSnapshot {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, st: &ControlState) -> Result<Self, Response> {
        let (caller, id) = caller_and_path_id(parts, st).await?;
        caller.owns_snapshot(&st.db, id).await.map_err(IntoResponse::into_response)?;
        Ok(Self(id))
    }
}

impl FromRequestParts<ControlState> for OwnedExecution {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, st: &ControlState) -> Result<Self, Response> {
        let (caller, id) = caller_and_path_id(parts, st).await?;
        caller.owns_execution(&st.db, id).await.map_err(IntoResponse::into_response)?;
        Ok(Self(id))
    }
}

impl Caller {
    async fn owns_sandbox(&self, db: &PgPool, id: Uuid) -> Result<(), ApiErr> {
        self.owns(
            db,
            "SELECT EXISTS(SELECT 1 FROM sandboxes WHERE id = $1 AND organization_id = $2)",
            id,
            "sandbox not found",
        )
        .await
    }

    /// Answers `404` unless the Snapshot belongs to the caller's organization. For a Snapshot
    /// named in a request body; a route's `{id}` goes through `OwnedSnapshot`.
    pub async fn owns_snapshot(&self, db: &PgPool, id: Uuid) -> Result<(), ApiErr> {
        self.owns(
            db,
            "SELECT EXISTS(SELECT 1 FROM snapshots WHERE id = $1 AND organization_id = $2)",
            id,
            "snapshot not found",
        )
        .await
    }

    async fn owns_execution(&self, db: &PgPool, id: Uuid) -> Result<(), ApiErr> {
        self.owns(
            db,
            "SELECT EXISTS(SELECT 1 FROM executions e JOIN sandboxes s ON s.id = e.sandbox_id
                           WHERE e.id = $1 AND s.organization_id = $2)",
            id,
            "execution not found",
        )
        .await
    }

    async fn owns(&self, db: &PgPool, sql: &'static str, id: Uuid, not_found: &'static str) -> Result<(), ApiErr> {
        let owned: bool = sqlx::query_scalar(sql)
            .bind(id)
            .bind(self.organization_id)
            .fetch_one(db)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        if owned {
            Ok(())
        } else {
            Err(api_err(StatusCode::NOT_FOUND, not_found))
        }
    }
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateApiKeyReq {
    /// 1 to 100 characters, no control characters.
    pub name: String,
}

/// What a key may do: `org` acts inside its organization; `operator` may also call the
/// operator routes.
#[derive(utoipa::ToSchema)]
#[schema(rename_all = "lowercase")]
pub enum ApiKeyScope {
    Org,
    Operator,
}

/// A key just created. `key` is its only copy: it is not stored and never shown again.
#[derive(utoipa::ToSchema)]
pub struct CreatedApiKey {
    pub id: String,
    pub name: String,
    /// Always `org`.
    pub scope: ApiKeyScope,
    /// The token to send as `Authorization: Bearer <key>`.
    pub key: String,
}

/// Creates an organization key in the caller's organization. The response is the only place
/// the token ever appears.
#[utoipa::path(
    post,
    path = "/v1/api-keys",
    operation_id = "create_api_key",
    tag = "API keys",
    request_body = CreateApiKeyReq,
    responses(
        (status = 201, description = "The key, with its secret, once.", body = CreatedApiKey),
        (status = 400, description = "The name is not 1 to 100 characters without control characters.", body = crate::state::ErrorBody),
    ),
)]
pub async fn api_create_api_key(
    State(st): State<ControlState>,
    Extension(caller): Extension<Caller>,
    JsonBody(req): JsonBody<CreateApiKeyReq>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiErr> {
    let name = validate_key_name(&req.name).map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;
    let mut conn = st
        .db
        .acquire()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let key = insert_org_key(&mut conn, caller.organization_id, name)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    key.log_created(&caller.key_id);
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "id": key.id,
            "name": name,
            "scope": Scope::Org.as_str(),
            "key": key.token.as_str(),
        })),
    ))
}

#[derive(utoipa::ToSchema)]
pub struct WhoAmI {
    pub key: KeyIdentity,
    pub organization: Organization,
}

#[derive(utoipa::ToSchema)]
pub struct KeyIdentity {
    pub id: String,
    pub name: String,
    /// `org` or `operator`.
    pub scope: ApiKeyScope,
}

#[derive(utoipa::ToSchema)]
pub struct Organization {
    pub id: Uuid,
    pub name: String,
}

/// The key a request was made with and the organization it acts in.
#[utoipa::path(
    get,
    path = "/v1/whoami",
    operation_id = "whoami",
    tag = "API keys",
    responses((status = 200, description = "The caller's key and organization.", body = WhoAmI)),
)]
pub async fn api_whoami(
    State(st): State<ControlState>,
    Extension(caller): Extension<Caller>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let (key_name, scope, organization_name): (String, String, String) = sqlx::query_as(
        "SELECT k.name, k.scope, o.name FROM api_keys k
         JOIN organizations o ON o.id = k.organization_id
         WHERE k.id = $1",
    )
    .bind(&caller.key_id)
    .fetch_one(&st.db)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(serde_json::json!({
        "key": { "id": caller.key_id, "name": key_name, "scope": scope },
        "organization": { "id": caller.organization_id, "name": organization_name },
    })))
}

/// A key of the organization, without its secret.
#[derive(utoipa::ToSchema)]
pub struct ApiKey {
    pub id: String,
    pub name: String,
    /// `org` or `operator`.
    pub scope: ApiKeyScope,
    pub created_at: DateTime<Utc>,
    #[schema(required = true)]
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(utoipa::ToSchema)]
pub struct ApiKeys {
    pub api_keys: Vec<ApiKey>,
}

/// Lists the keys of the caller's organization, never their secrets.
#[utoipa::path(
    get,
    path = "/v1/api-keys",
    operation_id = "list_api_keys",
    tag = "API keys",
    responses((status = 200, description = "Every key of the caller's organization, revoked ones included, oldest first.", body = ApiKeys)),
)]
pub async fn api_list_api_keys(
    State(st): State<ControlState>,
    Extension(caller): Extension<Caller>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let rows: Vec<(String, String, String, DateTime<Utc>, Option<DateTime<Utc>>)> = sqlx::query_as(
        "SELECT id, name, scope, created_at, revoked_at FROM api_keys
         WHERE organization_id = $1
         ORDER BY created_at ASC, id ASC",
    )
    .bind(caller.organization_id)
    .fetch_all(&st.db)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let keys: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|(id, name, scope, created_at, revoked_at)| {
            serde_json::json!({
                "id": id,
                "name": name,
                "scope": scope,
                "created_at": created_at,
                "revoked_at": revoked_at,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({ "api_keys": keys })))
}

#[derive(utoipa::ToSchema)]
pub struct RevokedApiKey {
    pub id: String,
    pub revoked: bool,
    /// Whether the revocation is in the WAL archive, off this server. Null: the database is
    /// not archived.
    #[schema(required = true)]
    pub durable_off_server: Option<bool>,
}

/// Revokes a key of the caller's organization. Only an operator key may revoke an operator key.
#[utoipa::path(
    delete,
    path = "/v1/api-keys/{id}",
    operation_id = "revoke_api_key",
    tag = "API keys",
    params(("id" = String, Path, description = "API key id: 16 hexadecimal characters")),
    responses(
        (status = 200, description = "The key is revoked, or was already.", body = RevokedApiKey),
        (status = 403, description = "Only an operator key can revoke an operator key.", body = crate::state::ErrorBody),
        (status = 404, description = "No key with this id in the caller's organization.", body = crate::state::ErrorBody),
    ),
)]
pub async fn api_revoke_api_key(
    State(st): State<ControlState>,
    Extension(caller): Extension<Caller>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let scope: Option<String> =
        sqlx::query_scalar("SELECT scope FROM api_keys WHERE id = $1 AND organization_id = $2")
            .bind(&id)
            .bind(caller.organization_id)
            .fetch_optional(&st.db)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let scope = scope.ok_or_else(|| api_err(StatusCode::NOT_FOUND, "API key not found"))?;
    if scope == Scope::Operator.as_str() && !caller.operator {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            "only an operator key can revoke an operator key",
        ));
    }
    revoke_api_key(&st.db, &id, Some(caller.organization_id), &caller.key_id)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let durable = st.wal_archive.wait_archived(&st.db).await;
    Ok(Json(serde_json::json!({ "id": id, "revoked": true, "durable_off_server": durable.json() })))
}

/// A secret file being written for the first time: created exclusively (an existing path,
/// symlinks included, is refused) with mode `0600`, and removed again unless `keep` is called.
struct NewSecretFile {
    path: PathBuf,
    file: std::fs::File,
    keep: bool,
}

impl NewSecretFile {
    fn create(path: &Path) -> Result<Self> {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .with_context(|| {
                format!("create key file {} (it must not exist yet; nothing was changed)", path.display())
            })?;
        Ok(Self {
            path: path.to_owned(),
            file,
            keep: false,
        })
    }

    fn write(&mut self, secret: &str) -> Result<()> {
        self.file.write_all(secret.as_bytes())?;
        self.file.write_all(b"\n")?;
        self.file.sync_all()?;
        let dir = match self.path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        std::fs::File::open(dir)?.sync_all()?;
        Ok(())
    }

    fn keep(mut self) {
        self.keep = true;
    }

    /// Writes `key` to the file and commits `tx`, which inserted it. Once the commit is sent
    /// the file stays: a commit that reports an error or gets no answer may still have gone
    /// through, and the file is then the only copy of a working key.
    async fn commit_key(mut self, tx: Transaction<'_, Postgres>, key: &NewApiKey) -> Result<()> {
        self.write(&key.token)?;
        let path = self.path.display().to_string();
        self.keep();
        tx.commit().await.with_context(|| {
            format!(
                "the commit did not succeed cleanly, so it may or may not have gone through. {path} was \
                 kept: its key works only if it did; delete the file if it did not"
            )
        })
    }
}

impl Drop for NewSecretFile {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

pub struct Bootstrapped {
    pub organization_id: Uuid,
    pub key_id: String,
}

/// `ortam-control bootstrap`: in one transaction creates the organization, the cluster CA, the
/// Cluster SSH Host CA and one operator key, and writes the key to the new file `key_file`. Refuses a
/// database that is already bootstrapped.
pub async fn bootstrap(
    db: &PgPool,
    master_keys: &MasterKeyring,
    organization_name: &str,
    key_file: &Path,
) -> Result<Bootstrapped> {
    // Checked once before the key file is touched, and again under the row lock.
    let refuse_bootstrapped = |existing: Option<Uuid>| match existing {
        Some(_) => Err(anyhow::anyhow!(
            "this database is already bootstrapped; to replace a lost key run `ortam-control create-key --operator`"
        )),
        None => Ok(()),
    };
    let read = "SELECT bootstrap_organization_id FROM cluster_state WHERE id = 1";
    refuse_bootstrapped(sqlx::query_scalar(read).fetch_one(db).await?)?;
    let file = NewSecretFile::create(key_file)?;
    let mut tx = db.begin().await?;
    refuse_bootstrapped(
        sqlx::query_scalar(&format!("{read} FOR UPDATE"))
            .fetch_one(&mut *tx)
            .await?,
    )?;

    let organization_id = create_organization(&mut tx, organization_name).await?;
    sqlx::query("UPDATE cluster_state SET bootstrap_organization_id = $1 WHERE id = 1")
        .bind(organization_id)
        .execute(&mut *tx)
        .await?;

    let ca_key = generate_ed25519_key()?;
    let ca_private = Zeroizing::new(ca_key.to_openssh(LineEnding::LF)?.to_string());
    let (kek_version, ca_wrapped) = master_keys.wrap("cluster_host_ca", "1", ca_private.as_bytes())?;
    sqlx::query(
        "INSERT INTO cluster_host_ca(id, kek_version, private_key_wrapped, public_key_openssh, fingerprint)
         VALUES (1, $1, $2, $3, $4)",
    )
    .bind(kek_version)
    .bind(&ca_wrapped)
    .bind(ca_key.public_key().to_openssh()?)
    .bind(ca_key.public_key().fingerprint(HashAlg::Sha256).to_string())
    .execute(&mut *tx)
    .await?;

    crate::cluster_ca::create_cluster_ca(&mut tx, master_keys).await?;

    let key = insert_operator_key(&mut tx, "bootstrap").await?;
    file.commit_key(tx, &key).await?;
    key.log_created("host");
    info!(event = "bootstrap", %organization_id, key_id = %key.id);
    Ok(Bootstrapped {
        organization_id,
        key_id: key.id,
    })
}

/// Refuses to continue on a database `ortam-control bootstrap` has not run on.
pub async fn ensure_bootstrapped(db: &PgPool) -> Result<()> {
    bootstrap_organization(&mut *db.acquire().await?).await.map(drop)
}

async fn bootstrap_organization(conn: &mut PgConnection) -> Result<Uuid> {
    sqlx::query_scalar::<_, Option<Uuid>>(
        "SELECT bootstrap_organization_id FROM cluster_state WHERE id = 1",
    )
    .fetch_one(conn)
    .await?
    .context("this database is not bootstrapped; run `ortam-control bootstrap --key-file <new file>` once")
}

pub async fn create_organization(conn: &mut PgConnection, name: &str) -> Result<Uuid> {
    let name = name.trim();
    if name.is_empty() {
        bail!("organization name must not be empty");
    }
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO organizations(id, name) VALUES ($1, $2)")
        .bind(id)
        .bind(name)
        .execute(conn)
        .await?;
    Ok(id)
}

/// `ortam-control create-key`: issues a key from the host and writes it to the new file
/// `key_file`. With `organization` it is an organization key; without, an operator key.
pub async fn create_key_file(
    db: &PgPool,
    organization: Option<Uuid>,
    name: &str,
    key_file: &Path,
) -> Result<String> {
    ensure_bootstrapped(db).await?;
    if let Some(id) = organization {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM organizations WHERE id = $1)")
                .bind(id)
                .fetch_one(db)
                .await?;
        if !exists {
            bail!("organization {id} does not exist");
        }
    }
    let file = NewSecretFile::create(key_file)?;
    let mut tx = db.begin().await?;
    let key = match organization {
        Some(id) => insert_org_key(&mut tx, id, name).await?,
        None => insert_operator_key(&mut tx, name).await?,
    };
    file.commit_key(tx, &key).await?;
    key.log_created("host");
    Ok(key.id)
}

/// `ortam-control revoke-key`: revokes any key by id.
pub async fn revoke_key(db: &PgPool, id: &str) -> Result<()> {
    if !revoke_api_key(db, id, None, "host").await? {
        bail!("API key {id} does not exist");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `organization_view` replaces the text of every `5xx`, where a database error may be.
    /// A `409` reaches an organization key as written, so none may be built from an error
    /// value: those go in `host_detail` (`api_err_host`), which only operator keys get.
    #[test]
    fn no_conflict_answer_is_built_from_an_error_value() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut conflicts = 0;
        for file in std::fs::read_dir(&src).unwrap() {
            let path = file.unwrap().path();
            let text = std::fs::read_to_string(&path).unwrap();
            for (at, _) in text.match_indices("api_err(") {
                // The call, to the end of its statement.
                let call = &text[at..];
                let call = &call[..call.find(';').unwrap_or(call.len())];
                if !call["api_err(".len()..].trim_start().starts_with("StatusCode::CONFLICT") {
                    continue;
                }
                conflicts += 1;
                let line = text[..at].lines().count();
                for error_value in ["{e}", "{e:#}", "{e:?}", "CONFLICT, e)", "CONFLICT, &e)", "to_string()"] {
                    assert!(!call.contains(error_value), "{}:{line}: a 409 carries an error value: {call}", path.display());
                }
            }
        }
        assert!(conflicts > 20, "the scan found only {conflicts} conflict answers");
    }

    #[test]
    fn token_parsing_accepts_only_the_issued_shape() {
        let id = "0123456789abcdef";
        let secret = "A".repeat(SECRET_LEN);
        assert_eq!(parse_token(&format!("ortam_{id}_{secret}")), Some(id));
        // The secret may itself contain `_` and `-`.
        let mixed = format!("{}_-", "b".repeat(SECRET_LEN - 2));
        assert_eq!(parse_token(&format!("ortam_{id}_{mixed}")), Some(id));

        for bad in [
            String::new(),
            format!("ortam_{id}"),
            format!("ortam_{id}_"),
            format!("Ortam_{id}_{secret}"),
            format!("ortam_{}_{secret}", &id[1..]),
            format!("ortam_{id}0_{secret}"),
            format!("ortam_{}_{secret}", id.to_uppercase().replace("0123456789", "ABCDEFABCD")),
            format!("ortam_{id}_{}", &secret[1..]),
            format!("ortam_{id}_{secret}A"),
            format!("ortam_{id}_{}=", &secret[1..]),
            format!("ortam_{id}_{}+", &secret[1..]),
            format!(" ortam_{id}_{secret}"),
            format!("ortam_{id}_{secret}\n"),
        ] {
            assert_eq!(parse_token(&bad), None, "{bad:?}");
        }
    }

    #[test]
    fn key_names_are_bounded() {
        assert_eq!(validate_key_name("  ci  "), Ok("ci"));
        assert!(validate_key_name("   ").is_err());
        assert!(validate_key_name("a\nb").is_err());
        assert!(validate_key_name(&"x".repeat(MAX_KEY_NAME_CHARS)).is_ok());
        assert!(validate_key_name(&"x".repeat(MAX_KEY_NAME_CHARS + 1)).is_err());
    }
}
