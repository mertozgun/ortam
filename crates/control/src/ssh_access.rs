//! SSH access to a Sandbox: the list of keys that may log in (read, replaced, or changed one
//! key at a time), revocation of removed keys with reliable delivery to the node (pushed, and
//! repeated with heartbeats until acknowledged), and the node's questions at a login.

use crate::auth::OwnedSandbox;
use crate::cluster_ca::CallingNode;
use crate::sandboxes::{NOT_WHERE_IT_RAN, start_sandbox_for_login};
use crate::state::{ApiErr, JsonBody, ControlState, api_err, lock_shared_cluster_tx};
use axum::{
    Json,
    extract::{Path as AxumPath, State},
    http::StatusCode,
};
use chrono::{DateTime, Utc};
use ortam_proto::{
    RevokeSshReq, RevokeSshResp, SshAuthorizeReq, SshAuthorizeResp, SshVerifySessionReq, SshVerifySessionResp,
};
use russh::keys::PublicKey;
use russh::keys::ssh_key::HashAlg;
use serde::Deserialize;
use std::collections::BTreeSet;
use tracing::warn;
use uuid::Uuid;

/// The most keys a Sandbox's SSH access list holds: more than a team has people and
/// machines, and few enough that reading the list at every login stays cheap.
pub const MAX_SSH_KEYS: usize = 100;

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SetSshAccessReq {
    #[schema(max_items = 100)]
    pub keys: Vec<ListedKey>,
}
/// A key of `PUT`, which takes back what `GET` lists: with the fingerprint and the time it was
/// added, which Control works out itself and does not read.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ListedKey {
    #[schema(max_length = 255)]
    pub user_id: String,
    /// One OpenSSH public key line.
    #[schema(max_length = 8192)]
    pub public_key: String,
    /// Ignored.
    #[serde(default, rename = "key_fingerprint")]
    _key_fingerprint: Option<String>,
    /// Ignored.
    #[serde(default, rename = "created_at")]
    _created_at: Option<String>,
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SshKeyGrant {
    #[schema(max_length = 255)]
    pub user_id: String,
    /// One OpenSSH public key line.
    #[schema(max_length = 8192)]
    pub public_key: String,
}

/// A key on a Sandbox's SSH access list.
#[derive(utoipa::ToSchema)]
pub struct SshKey {
    pub user_id: String,
    pub public_key: String,
    /// The key's SHA-256 fingerprint, `SHA256:<base64>`.
    pub key_fingerprint: String,
    pub created_at: DateTime<Utc>,
}

#[derive(utoipa::ToSchema)]
pub struct SshAccess {
    pub keys: Vec<SshKey>,
}

/// The list after a `PUT`, and the sessions that ended.
#[derive(utoipa::ToSchema)]
pub struct SshAccessSet {
    pub ok: bool,
    /// Whether the change is in the WAL archive, off this server. Null: the database is not
    /// archived.
    #[schema(required = true)]
    pub durable_off_server: Option<bool>,
    /// Keys in the request, a key given twice counted twice.
    pub count: usize,
    /// Keys taken off the list.
    pub revoked_fingerprints: usize,
    /// Sessions ended.
    pub revoked_connections: usize,
    /// The Sandbox's server confirmed the revocations; otherwise its next heartbeats deliver
    /// them.
    pub revocation_delivered: bool,
    pub processes_ended: bool,
}

/// A key removed, and the sessions that ended.
#[derive(utoipa::ToSchema)]
pub struct SshKeyRemoved {
    pub key_fingerprint: String,
    #[schema(required = true)]
    pub durable_off_server: Option<bool>,
    pub revoked_connections: usize,
    pub revocation_delivered: bool,
    pub processes_ended: bool,
}

/// No such key on the list, or no such Sandbox. A key not on the list also says whether the
/// list as it is now is in the WAL archive, as a removal would.
#[derive(utoipa::ToSchema)]
pub struct SshKeyNotFound {
    pub error: String,
    pub durable_off_server: Option<bool>,
}

/// Pushes a revocation to a node, which hands it to its local `ortam-ssh`; returns
/// `RevokeSshResp` if reachable.
pub async fn push_ssh_revocation(
    st: &ControlState,
    node_id: &str,
    sandbox_id: Uuid,
    key_fingerprint: Option<String>,
) -> Option<RevokeSshResp> {
    match st
        .post_internal::<_, RevokeSshResp>(
            node_id, "/internal/v1/ssh/revoke",
            &RevokeSshReq {
                sandbox_id,
                key_fingerprint,
            },
        )
        .await
    {
        Ok(resp) => Some(resp),
        Err(e) => {
            warn!(%node_id, %sandbox_id, "push /revoke failed (queued for heartbeat fallback): {e:#}");
            None
        }
    }
}

/// The keys that may open an SSH session to the Sandbox, in the shape `PUT` takes them.
#[utoipa::path(
    get,
    path = "/v1/sandboxes/{id}/ssh-access",
    operation_id = "get_ssh_access",
    tag = "SSH access",
    params(("id" = Uuid, Path, description = "Sandbox id")),
    responses(
        (status = 200, description = "The Sandbox's SSH access list.", body = SshAccess),
        (status = 404, description = "No Sandbox with this id in the caller's organization.", body = crate::state::ErrorBody),
    ),
)]
pub async fn api_get_ssh_access(
    State(st): State<ControlState>,
    OwnedSandbox(sandbox_id): OwnedSandbox,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let rows: Vec<(String, String, String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT user_id, public_key, key_fingerprint, created_at FROM ssh_access
         WHERE sandbox_id = $1
         ORDER BY user_id ASC, key_fingerprint ASC",
    )
    .bind(sandbox_id)
    .fetch_all(&st.db)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let keys: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|(user_id, public_key, key_fingerprint, created_at)| {
            serde_json::json!({
                "user_id": user_id,
                "public_key": public_key,
                "key_fingerprint": key_fingerprint,
                "created_at": created_at,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({ "keys": keys })))
}

/// The longest `user_id` of a key grant, in characters.
pub const MAX_SSH_USER_ID_CHARS: usize = 255;
/// The longest public key line, its comment included, in characters: far more than an RSA
/// key of 16,384 bits with a long comment takes.
pub const MAX_SSH_PUBLIC_KEY_CHARS: usize = 8192;

/// A key grant as it is stored: whose it is, the key line, and the key's SHA-256 fingerprint.
fn parse_grant(grant: SshKeyGrant) -> Result<(String, String, String), ApiErr> {
    if grant.user_id.chars().count() > MAX_SSH_USER_ID_CHARS {
        return Err(api_err(StatusCode::BAD_REQUEST, format!("user_id is longer than {MAX_SSH_USER_ID_CHARS} characters")));
    }
    if grant.public_key.chars().count() > MAX_SSH_PUBLIC_KEY_CHARS {
        return Err(api_err(StatusCode::BAD_REQUEST, format!("public_key is longer than {MAX_SSH_PUBLIC_KEY_CHARS} characters")));
    }
    let key = PublicKey::from_openssh(&grant.public_key)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, format!("invalid SSH pubkey: {e}")))?;
    Ok((grant.user_id, grant.public_key, key.fingerprint(HashAlg::Sha256).to_string()))
}

/// Opens the transaction that changes a Sandbox's SSH access list and locks the Sandbox's
/// row, so the changes of one list happen one after the other. Returns the node that holds
/// the Sandbox.
async fn begin_ssh_access_change(
    st: &ControlState,
    sandbox_id: Uuid,
) -> Result<(sqlx::Transaction<'static, sqlx::Postgres>, Option<String>), ApiErr> {
    let mut tx = st
        .db
        .begin()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    lock_shared_cluster_tx(&mut tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let (state, owner_node): (String, Option<String>) =
        sqlx::query_as("SELECT state, node_id FROM sandboxes WHERE id = $1 FOR UPDATE")
            .bind(sandbox_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
            .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "sandbox not found"))?;
    if state == "Deleted" {
        return Err(api_err(
            StatusCode::CONFLICT,
            "cannot modify SSH access for Deleted sandbox",
        ));
    }
    Ok((tx, owner_node))
}

/// What became of the keys a request removed.
struct Revoked {
    fingerprints: usize,
    connections: usize,
    delivered: bool,
    processes_ended: bool,
}

/// Records, in the transaction that removes them, that `fingerprints` are to be revoked on the
/// node that holds the Sandbox. The records are delivered with a heartbeat if the push after
/// the commit fails. Returns each fingerprint with its record's id.
async fn queue_revocations_tx(
    tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    owner_node: Option<&str>,
    sandbox_id: Uuid,
    fingerprints: &[String],
) -> Result<Vec<(String, Uuid)>, ApiErr> {
    let mut queued = Vec::new();
    let Some(node_id) = owner_node else {
        return Ok(queued);
    };
    for fingerprint in fingerprints {
        let revocation_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO ssh_revocations(revocation_id, node_id, sandbox_id, key_fingerprint)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(revocation_id)
        .bind(node_id)
        .bind(sandbox_id)
        .bind(fingerprint)
        .execute(&mut **tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        queued.push((fingerprint.clone(), revocation_id));
    }
    Ok(queued)
}

/// Pushes the committed revocations to the node, which ends the sessions opened with those
/// keys. A record is marked delivered only when the node said so.
async fn push_revocations(
    st: &ControlState,
    owner_node: Option<&str>,
    sandbox_id: Uuid,
    removed: usize,
    queued: &[(String, Uuid)],
) -> Revoked {
    let mut revoked = Revoked {
        fingerprints: removed,
        connections: 0,
        delivered: true,
        processes_ended: true,
    };
    let Some(node_id) = owner_node else {
        return revoked;
    };
    for (fingerprint, revocation_id) in queued {
        match push_ssh_revocation(st, node_id, sandbox_id, Some(fingerprint.clone())).await {
            Some(resp) => {
                revoked.connections += resp.revoked_connections;
                revoked.delivered &= resp.revocation_delivered;
                revoked.processes_ended &= resp.processes_ended;
                if resp.revocation_delivered {
                    let _ = sqlx::query(
                        "UPDATE ssh_revocations SET delivered_at = now()
                         WHERE revocation_id = $1 AND delivered_at IS NULL",
                    )
                    .bind(revocation_id)
                    .execute(&st.db)
                    .await;
                }
            }
            None => {
                revoked.delivered = false;
                revoked.processes_ended = false;
            }
        }
    }
    revoked
}

/// Replaces the whole list. The sessions of every key that is no longer on it end.
#[utoipa::path(
    put,
    path = "/v1/sandboxes/{id}/ssh-access",
    operation_id = "set_ssh_access",
    tag = "SSH access",
    params(("id" = Uuid, Path, description = "Sandbox id")),
    request_body = SetSshAccessReq,
    responses(
        (status = 200, description = "The list is replaced.", body = SshAccessSet),
        (status = 400, description = "More than 100 keys, a key that is not an OpenSSH public key, a key line over 8,192 characters or a `user_id` over 255.", body = crate::state::ErrorBody),
        (status = 404, description = "No Sandbox with this id in the caller's organization.", body = crate::state::ErrorBody),
        (status = 409, description = "The Sandbox is `Deleted`.", body = crate::state::ErrorBody),
    ),
)]
pub async fn api_set_ssh_access(
    State(st): State<ControlState>,
    OwnedSandbox(sandbox_id): OwnedSandbox,
    JsonBody(req): JsonBody<SetSshAccessReq>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if req.keys.len() > MAX_SSH_KEYS {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            format!("a Sandbox's SSH access list holds at most {MAX_SSH_KEYS} keys; this one has {}", req.keys.len()),
        ));
    }
    let grants = req
        .keys
        .into_iter()
        .map(|key| parse_grant(SshKeyGrant { user_id: key.user_id, public_key: key.public_key }))
        .collect::<Result<Vec<_>, _>>()?;
    let new_fps: BTreeSet<&str> = grants.iter().map(|(_, _, fp)| fp.as_str()).collect();

    let (mut tx, owner_node) = begin_ssh_access_change(&st, sandbox_id).await?;
    let old_fps: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT key_fingerprint FROM ssh_access WHERE sandbox_id = $1")
            .bind(sandbox_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let removed_fps: Vec<String> = old_fps.into_iter().filter(|fp| !new_fps.contains(fp.as_str())).collect();

    sqlx::query("DELETE FROM ssh_access WHERE sandbox_id = $1")
        .bind(sandbox_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    for (user_id, public_key, fingerprint) in &grants {
        sqlx::query(
            "INSERT INTO ssh_access(sandbox_id, user_id, public_key, key_fingerprint)
             VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
        )
        .bind(sandbox_id)
        .bind(user_id)
        .bind(public_key)
        .bind(fingerprint)
        .execute(&mut *tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    }
    let queued = queue_revocations_tx(&mut tx, owner_node.as_deref(), sandbox_id, &removed_fps).await?;
    tx.commit()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let revoked = push_revocations(&st, owner_node.as_deref(), sandbox_id, removed_fps.len(), &queued).await;
    // A `PUT` that repeats the list waits too: it is how a client asks again after `false`.
    let durable = st.wal_archive.wait_archived(&st.db).await;
    Ok(Json(serde_json::json!({
        "ok": true,
        "durable_off_server": durable.json(),
        "count": grants.len(),
        "revoked_fingerprints": revoked.fingerprints,
        "revoked_connections": revoked.connections,
        "revocation_delivered": revoked.delivered,
        "processes_ended": revoked.processes_ended,
    })))
}

/// Adds one key to the list and leaves every other key on it: the add is one insert under the
/// Sandbox's row lock, so of any number of adds at once none is lost. Answers `201` with the
/// key as `GET` lists it, or `200` when this user's key was on the list already. A list that
/// is full (`MAX_SSH_KEYS`) takes no further key.
#[utoipa::path(
    post,
    path = "/v1/sandboxes/{id}/ssh-access/keys",
    operation_id = "add_ssh_key",
    summary = "Adds one key to the list and leaves every other key on it.",
    description = "Of any number of adds at once, none is lost. A list that holds 100 keys takes no further key.",
    tag = "SSH access",
    params(("id" = Uuid, Path, description = "Sandbox id")),
    request_body = SshKeyGrant,
    responses(
        (status = 200, description = "This user's key was on the list already.", body = SshKey),
        (status = 201, description = "The key is added.", body = SshKey),
        (status = 400, description = "The key is not an OpenSSH public key, its line is over 8,192 characters or the `user_id` over 255.", body = crate::state::ErrorBody),
        (status = 404, description = "No Sandbox with this id in the caller's organization.", body = crate::state::ErrorBody),
        (status = 409, description = "The Sandbox is `Deleted`, or the list holds 100 keys (`ssh_key_limit_reached`).", body = crate::state::ErrorBody),
    ),
)]
pub async fn api_add_ssh_key(
    State(st): State<ControlState>,
    OwnedSandbox(sandbox_id): OwnedSandbox,
    JsonBody(grant): JsonBody<SshKeyGrant>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiErr> {
    let (user_id, public_key, fingerprint) = parse_grant(grant)?;
    let (mut tx, _) = begin_ssh_access_change(&st, sandbox_id).await?;
    let on_list: i64 = sqlx::query_scalar("SELECT count(*) FROM ssh_access WHERE sandbox_id = $1")
        .bind(sandbox_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let added: Option<DateTime<Utc>> = sqlx::query_scalar(
        "INSERT INTO ssh_access(sandbox_id, user_id, public_key, key_fingerprint)
         VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING
         RETURNING created_at",
    )
    .bind(sandbox_id)
    .bind(&user_id)
    .bind(&public_key)
    .bind(&fingerprint)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let (status, public_key, created_at) = match added {
        // Refused after the insert, which the transaction then takes back: a key that is on
        // the list already is answered, however full the list is.
        Some(_) if on_list >= MAX_SSH_KEYS as i64 => {
            return Err(api_err(
                StatusCode::CONFLICT,
                format!(
                    "ssh_key_limit_reached: a Sandbox's SSH access list holds at most {MAX_SSH_KEYS} keys; remove one first"
                ),
            ));
        }
        Some(created_at) => (StatusCode::CREATED, public_key, created_at),
        None => {
            let (public_key, created_at) = sqlx::query_as(
                "SELECT public_key, created_at FROM ssh_access
                 WHERE sandbox_id = $1 AND user_id = $2 AND key_fingerprint = $3",
            )
            .bind(sandbox_id)
            .bind(&user_id)
            .bind(&fingerprint)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
            (StatusCode::OK, public_key, created_at)
        }
    };
    tx.commit()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok((
        status,
        Json(serde_json::json!({
            "user_id": user_id,
            "public_key": public_key,
            "key_fingerprint": fingerprint,
            "created_at": created_at,
        })),
    ))
}

/// Removes one key from the list, whoever's it is, and leaves every other key on it. The
/// sessions opened with it end, as when `PUT` drops a key.
#[utoipa::path(
    delete,
    path = "/v1/sandboxes/{id}/ssh-access/keys/{fingerprint}",
    operation_id = "remove_ssh_key",
    tag = "SSH access",
    params(
        ("id" = Uuid, Path, description = "Sandbox id"),
        ("fingerprint" = String, Path, description = "The key's `key_fingerprint`, percent-encoded (it can hold `/`)"),
    ),
    responses(
        (status = 200, description = "The key is removed.", body = SshKeyRemoved),
        (status = 404, description = "No Sandbox with this id in the caller's organization, or no such key on its list.", body = SshKeyNotFound),
        (status = 409, description = "The Sandbox is `Deleted`.", body = crate::state::ErrorBody),
    ),
)]
pub async fn api_remove_ssh_key(
    State(st): State<ControlState>,
    OwnedSandbox(sandbox_id): OwnedSandbox,
    AxumPath((_, fingerprint)): AxumPath<(Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let (mut tx, owner_node) = begin_ssh_access_change(&st, sandbox_id).await?;
    let removed = sqlx::query("DELETE FROM ssh_access WHERE sandbox_id = $1 AND key_fingerprint = $2")
        .bind(sandbox_id)
        .bind(&fingerprint)
        .execute(&mut *tx)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
        .rows_affected();
    if removed == 0 {
        drop(tx);
        // The repeat of a removal that was answered `durable_off_server: false` ends here, so
        // this waits for the archive too and says how it went.
        let durable = st.wal_archive.wait_archived(&st.db).await;
        return Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": "SSH key not found on this Sandbox",
                "durable_off_server": durable.json(),
            })),
        ));
    }
    let fingerprints = [fingerprint];
    let queued = queue_revocations_tx(&mut tx, owner_node.as_deref(), sandbox_id, &fingerprints).await?;
    tx.commit()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let revoked = push_revocations(&st, owner_node.as_deref(), sandbox_id, 1, &queued).await;
    let [fingerprint] = fingerprints;
    let durable = st.wal_archive.wait_archived(&st.db).await;
    Ok(Json(serde_json::json!({
        "key_fingerprint": fingerprint,
        "durable_off_server": durable.json(),
        "revoked_connections": revoked.connections,
        "revocation_delivered": revoked.delivered,
        "processes_ended": revoked.processes_ended,
    })))
}

fn ssh_refused(reason: impl Into<String>) -> Json<SshAuthorizeResp> {
    Json(SshAuthorizeResp {
        allowed: false,
        reason: Some(reason.into()),
        vsock_socket: None,
        restored_from_backup_at: None,
    })
}

/// Whether the key may open an SSH session to the Sandbox on the node that asks. A stopped
/// Sandbox is started first, but only by the node it ran on last: the proof of the key was made
/// to the asking node, and a node that was taken over could name any Sandbox to have it, with
/// its data, started on itself. So is a Lost one whose own disk is intact there. A login never rolls a Lost Sandbox back to its restore point, also not one
/// that became Lost just before the start: Start refuses that under the Sandbox's row lock. A
/// node only ever gets the way into a Sandbox it runs itself: one that runs on another node
/// is refused.
pub async fn api_ssh_authorize(
    State(st): State<ControlState>,
    CallingNode { node_id: calling_node, .. }: CallingNode,
    JsonBody(req): JsonBody<SshAuthorizeReq>,
) -> Result<Json<SshAuthorizeResp>, ApiErr> {
    let allowed_key: Option<(String,)> = sqlx::query_as(
        "SELECT user_id FROM ssh_access WHERE sandbox_id = $1 AND key_fingerprint = $2",
    )
    .bind(req.sandbox_id)
    .bind(&req.key_fingerprint)
    .fetch_optional(&st.db)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    if allowed_key.is_none() {
        return Ok(ssh_refused("unauthorized key"));
    }

    let row: Option<(String, Option<String>, Option<String>, Option<DateTime<Utc>>)> = sqlx::query_as(
        "SELECT state, node_id, vsock_socket, restored_from_backup_at FROM sandboxes WHERE id = $1",
    )
    .bind(req.sandbox_id)
    .fetch_optional(&st.db)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let (state, node_id, vsock_socket, restored_ts) =
        row.ok_or_else(|| api_err(StatusCode::NOT_FOUND, "sandbox not found"))?;
    let on_another_node = || ssh_refused("sandbox runs on another node; connect to that node's SSH address");

    if state == "Stopped" || state == "Lost" {
        if node_id.as_ref() != Some(&calling_node) {
            return Ok(ssh_refused(NOT_WHERE_IT_RAN));
        }
        let info = start_sandbox_for_login(&st, req.sandbox_id, calling_node.clone()).await?;
        // Blind R3 P2-3: Re-verify `ssh_access` after potentially multi-minute cold Start so a key
        // revoked during wake-on-SSH is never authorized!
        let still_allowed: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM ssh_access WHERE sandbox_id = $1 AND key_fingerprint = $2)",
        )
        .bind(req.sandbox_id)
        .bind(&req.key_fingerprint)
        .fetch_one(&st.db)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        if !still_allowed {
            return Ok(ssh_refused("key revoked during sandbox start"));
        }
        // A login like any other: use now, and a session the node's reports may not show yet.
        let still_running = crate::idle::mark_login(&st.db, req.sandbox_id, &info.vsock_socket)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        if !still_running {
            return Ok(ssh_refused("sandbox is being stopped; connect again to start it"));
        }
        return Ok(Json(SshAuthorizeResp {
            allowed: true,
            reason: None,
            vsock_socket: Some(info.vsock_socket),
            restored_from_backup_at: info.restored_from_backup_at,
        }));
    }

    if state != "Running" {
        return Ok(ssh_refused(format!("sandbox is {state}")));
    }

    let nid = node_id.ok_or_else(|| api_err(StatusCode::CONFLICT, "missing node_id"))?;
    if nid != calling_node {
        return Ok(on_another_node());
    }
    let nstatus: String = sqlx::query_scalar("SELECT status FROM nodes WHERE id = $1")
        .bind(&nid)
        .fetch_one(&st.db)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if nstatus != "online" {
        return Ok(ssh_refused(format!("owner node '{nid}' is {nstatus}")));
    }

    let sock = vsock_socket.ok_or_else(|| {
        api_err(
            StatusCode::CONFLICT,
            "running sandbox has no reported vsock_socket",
        )
    })?;
    // The login counts as use at once; the open session shows with the node's next report.
    // An idle auto-stop that got hold of the Sandbox first wins, and the login is refused.
    let still_running = crate::idle::mark_login(&st.db, req.sandbox_id, &sock)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if !still_running {
        return Ok(ssh_refused("sandbox is being stopped; connect again to start it"));
    }

    Ok(Json(SshAuthorizeResp {
        allowed: true,
        reason: None,
        vsock_socket: Some(sock),
        restored_from_backup_at: restored_ts,
    }))
}

/// Whether an open SSH session on the calling node is still allowed: the key is still
/// authorized, the Sandbox still runs on that node, and the node is not fenced or on its way
/// back after a fence or a revocation. Such a node reaches this route (`InternalAccess::AlsoFenced`)
/// so that it is told `valid: false` and closes its sessions at once: a refusal would read as
/// Control being out of reach, and the sessions would last the partition grace.
pub async fn api_ssh_verify(
    State(st): State<ControlState>,
    CallingNode { node_id, .. }: CallingNode,
    JsonBody(req): JsonBody<SshVerifySessionReq>,
) -> Result<Json<SshVerifySessionResp>, ApiErr> {
    let valid: Option<(i32,)> = sqlx::query_as(
        "SELECT 1 FROM ssh_access a
         JOIN sandboxes s ON s.id = a.sandbox_id
         JOIN nodes n ON n.id = s.node_id
         WHERE a.sandbox_id = $1 AND a.key_fingerprint = $2 AND s.state != 'Deleted'
           AND s.node_id = $3 AND n.status <> 'fenced' AND NOT n.rejoin_quarantine_pending",
    )
    .bind(req.sandbox_id)
    .bind(&req.key_fingerprint)
    .bind(&node_id)
    .fetch_optional(&st.db)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(SshVerifySessionResp {
        valid: valid.is_some(),
    }))
}
