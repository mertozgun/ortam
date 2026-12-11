//! Control as the cluster CA (ADR 0014): node enrollment with one-time join tokens, the
//! per-request node identity check on the internal listener, certificate renewal, revocation,
//! and Control's own certificate.
//!
//! A node is who its client certificate says it is, and only while its row holds the same
//! public key and is not revoked. The row is read on every request, so revoking a node or
//! re-enrolling it under a new key takes effect on the next request.

use crate::state::{ApiErr, JsonBody, ControlState, MasterKeyring, api_err, lock_shared_cluster_tx};
use crate::throttle::Throttle;
use anyhow::{Context, Result, bail};
use axum::{
    Extension, Json,
    extract::{FromRequestParts, Request, State},
    http::{Method, StatusCode, request::Parts},
    middleware::Next,
    response::{IntoResponse, Response},
};
use ortam_pki::{
    CONTROL_NAME, Ca, Identity, JoinToken, Peer, PeerCert, PublicKeyData as _, csr_public_key,
    generate_key, host_port, key_sha256, node_id_of, node_name, valid_node_id,
};
use sha2::{Digest as _, Sha256};
use ortam_proto::{NodeEnrollmentResp, NodeJoinReq, NodeJoinResp};
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq as _;
use tracing::{error, info, warn};
use zeroize::Zeroizing;

/// How long a node certificate is valid.
pub const CERT_LIFETIME: Duration = Duration::from_secs(90 * 24 * 3600);
/// How long a join token can be used.
const JOIN_TOKEN_TTL_SECS: i64 = 3600;
/// Wrong presentations of one join token before it stops working.
const MAX_JOIN_ATTEMPTS: i32 = 5;
/// Control replaces its own key and certificate this often, and each lasts three times as
/// long: a refresh may fail twice before calls to nodes do.
const CONTROL_CERT_REFRESH: Duration = Duration::from_secs(24 * 3600);
const CONTROL_CERT_LIFETIME: Duration = Duration::from_secs(3 * 24 * 3600);

/// Who may call a route on the internal listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InternalAccess {
    /// No certificate needed; the join token is the credential. Only the join route.
    Join,
    /// The certificate of an enrolled node that is not revoked, also of one that is fenced or on
    /// its way back after a fence or a revocation (`rejoin_quarantine_pending`). Only routes that
    /// give such a node nothing and tell it to stop: the heartbeat, by which it stops its VMs,
    /// quarantines its disks and comes back into service, the check of open SSH sessions,
    /// which tells it to close them, and the address it is enrolled at, which its heartbeat
    /// answers tell it too (`cluster_endpoints`).
    AlsoFenced,
    /// The certificate of an enrolled node that is not revoked, not fenced and not on its way
    /// back. A fenced node may still run (the operator said it was off), and one on its way back
    /// holds what Control no longer trusts: neither completes Executions, approves SSH sessions,
    /// downloads base images or uploads saves.
    Node,
}

/// Creates the cluster CA inside the bootstrap transaction.
pub async fn create_cluster_ca(conn: &mut PgConnection, master_keys: &MasterKeyring) -> Result<()> {
    let (ca, key) = Ca::create()?;
    let (kek_version, wrapped) = master_keys.wrap("cluster_ca", "1", &key)?;
    sqlx::query(
        "INSERT INTO cluster_ca(id, kek_version, private_key_wrapped, certificate_der)
         VALUES (1, $1, $2, $3)",
    )
    .bind(kek_version)
    .bind(&wrapped)
    .bind(ca.cert_der())
    .execute(conn)
    .await?;
    Ok(())
}

/// Loads the cluster CA with its private key, for serving.
pub async fn load_cluster_ca(db: &PgPool, master_keys: &MasterKeyring) -> Result<Ca> {
    let (kek_version, wrapped, cert_der): (i32, Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT kek_version, private_key_wrapped, certificate_der FROM cluster_ca WHERE id = 1",
    )
    .fetch_one(db)
    .await
    .context("load the cluster CA")?;
    let key = master_keys
        .unwrap("cluster_ca", "1", kek_version, &wrapped)
        .context("unwrap the cluster CA private key")?;
    Ca::load(&cert_der, &key)
}

/// A fresh key and certificate for Control itself. The chain carries the CA certificate so a
/// joining node can pin it by fingerprint.
fn control_chain(ca: &Ca) -> Result<(Vec<Vec<u8>>, ortam_pki::KeyPair)> {
    let key = generate_key()?;
    let cert = ca.issue(CONTROL_NAME, &key.subject_public_key_info(), CONTROL_CERT_LIFETIME)?;
    Ok((vec![cert.der, ca.cert_der().to_vec()], key))
}

/// Control's TLS identity, replaced with a fresh one every day while Control runs.
pub fn control_identity(ca: Arc<Ca>) -> Result<Arc<Identity>> {
    let (chain, key) = control_chain(&ca)?;
    let identity = Identity::new(chain, &key)?;
    let refreshed = identity.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(CONTROL_CERT_REFRESH).await;
            match control_chain(&ca).and_then(|(chain, key)| refreshed.replace(chain, &key)) {
                Ok(()) => info!(event = "control_certificate_issued"),
                Err(e) => error!(event = "control_certificate_error", "{e:#}"),
            }
        }
    });
    Ok(identity)
}

/// Records, when Control starts serving, whether nodes reach it over a network (its internal
/// listener is beyond loopback). `ortam-control node-token` reads it.
pub async fn record_nodes_on_network(db: &PgPool, on_network: bool) -> Result<()> {
    sqlx::query("UPDATE cluster_state SET nodes_on_network = $1 WHERE id = 1")
        .bind(on_network)
        .execute(db)
        .await?;
    Ok(())
}

/// `ortam-control node-token`: a one-time token that lets one server enroll as `node_id`
/// within the hour, at the addresses the operator states here: `rpc_addr` is where Control
/// calls the node, `ssh_addr` where users reach its SSH endpoint. The joining node does not
/// choose them. Any earlier token for the same node stops working.
pub async fn create_join_token(
    db: &PgPool,
    node_id: &str,
    rpc_addr: &str,
    ssh_addr: &str,
) -> Result<Zeroizing<String>> {
    crate::auth::ensure_bootstrapped(db).await?;
    if !valid_node_id(node_id) {
        bail!("invalid node id '{node_id}': use 1 to 63 of a-z, 0-9 and '-', not starting or ending with '-'");
    }
    let (Ok((rpc_host, _)), Ok((ssh_host, _))) = (host_port(rpc_addr), host_port(ssh_addr)) else {
        bail!("--rpc-addr and --ssh-addr must be host:port");
    };
    let nodes_on_network: bool = sqlx::query_scalar("SELECT nodes_on_network FROM cluster_state WHERE id = 1")
        .fetch_one(db)
        .await?;
    if nodes_on_network && (is_local_host(rpc_host) || is_local_host(ssh_host)) {
        bail!(
            "this Control serves nodes over the network (its --internal-listen is not loopback), so a node needs addresses that reach it from other machines: --rpc-addr '{rpc_addr}' and --ssh-addr '{ssh_addr}' cannot be loopback or unspecified addresses"
        );
    }
    let cert_der: Vec<u8> = sqlx::query_scalar("SELECT certificate_der FROM cluster_ca WHERE id = 1")
        .fetch_one(db)
        .await
        .context("load the cluster CA certificate")?;
    let token = JoinToken::generate(Sha256::digest(&cert_der).into());
    // One row per node: the new token takes the place of any earlier one in one statement.
    sqlx::query(
        "INSERT INTO node_join_tokens(node_id, id, secret_hash, expires_at, rpc_addr, ssh_addr)
         VALUES ($1, $2, $3, now() + make_interval(secs => $4), $5, $6)
         ON CONFLICT (node_id) DO UPDATE SET
            id = EXCLUDED.id,
            secret_hash = EXCLUDED.secret_hash,
            rpc_addr = EXCLUDED.rpc_addr,
            ssh_addr = EXCLUDED.ssh_addr,
            expires_at = EXCLUDED.expires_at,
            failed_attempts = 0,
            consumed_key_sha256 = NULL,
            created_at = now()",
    )
    .bind(node_id)
    .bind(&token.id)
    .bind(token.secret_sha256().as_slice())
    .bind(JOIN_TOKEN_TTL_SECS as f64)
    .bind(rpc_addr)
    .bind(ssh_addr)
    .execute(db)
    .await?;
    info!(event = "node_join_token_created", %node_id, token_id = %token.id, %rpc_addr, %ssh_addr);
    Ok(token.encode())
}

/// `ortam-control node revoke`: the node's unused join token stops working, the node is
/// refused from its next request, and it becomes `unreachable` at once, and its `Running`,
/// `Starting` and `Stopping` Sandboxes become `Lost`, exactly as when its heartbeats stop. For
/// a node id that has only a join token so far, the token is what is revoked.
pub async fn revoke_node(db: &PgPool, node_id: &str) -> Result<()> {
    let mut tx = db.begin().await?;
    lock_shared_cluster_tx(&mut tx).await?;
    // Token before node row, the order a join takes them in.
    let tokens = sqlx::query("DELETE FROM node_join_tokens WHERE node_id = $1")
        .bind(node_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    let status: Option<String> = sqlx::query_scalar(
        "UPDATE nodes SET revoked_at = COALESCE(revoked_at, now()) WHERE id = $1 RETURNING status",
    )
    .bind(node_id)
    .fetch_optional(&mut *tx)
    .await?;
    match status.as_deref() {
        None if tokens == 0 => bail!("node '{node_id}' does not exist"),
        None | Some("fenced") => {}
        Some(_) => crate::nodes::mark_unreachable_tx(&mut tx, &[node_id.to_owned()]).await?,
    }
    tx.commit().await?;
    info!(event = "node_revoked", %node_id, enrolled = status.is_some());
    Ok(())
}

/// Why a join was refused.
enum JoinRefused {
    /// The token does not enroll this request, with the reason for the log. The node only ever
    /// learns "refused".
    Token(&'static str),
    /// The certificate request is not a valid ECDSA P-256 request.
    Request(anyhow::Error),
}

/// The node a token enrolls, with the addresses its operator stated, and the key of the
/// request it enrolls.
struct TokenNode {
    node_id: String,
    rpc_addr: String,
    ssh_addr: String,
    spki_der: Vec<u8>,
    key_hash: [u8; 32],
}

/// Checks and consumes the token for the key of the certificate request `csr_pem`. The request
/// is read and its signature checked only once the token's secret is right, so a caller
/// without the secret costs one row lookup. `Ok(Err(JoinRefused::Token(_)))` is a refusal whose
/// attempt count, if any, must still be committed.
async fn consume_join_token(
    tx: &mut Transaction<'_, Postgres>,
    token: &JoinToken,
    csr_pem: &str,
) -> Result<Result<TokenNode, JoinRefused>, sqlx::Error> {
    let row: Option<(String, Vec<u8>, bool, i32, Option<Vec<u8>>, String, String)> = sqlx::query_as(
        "SELECT node_id, secret_hash, expires_at <= now(), failed_attempts, consumed_key_sha256,
                rpc_addr, ssh_addr
         FROM node_join_tokens WHERE id = $1 FOR UPDATE",
    )
    .bind(&token.id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some((node_id, secret_hash, expired, failed_attempts, consumed_key, rpc_addr, ssh_addr)) = row else {
        return Ok(Err(JoinRefused::Token("unknown_token")));
    };
    if failed_attempts >= MAX_JOIN_ATTEMPTS {
        return Ok(Err(JoinRefused::Token("too_many_attempts")));
    }
    let count_failure = async |tx: &mut Transaction<'_, Postgres>| {
        sqlx::query("UPDATE node_join_tokens SET failed_attempts = failed_attempts + 1 WHERE id = $1")
            .bind(&token.id)
            .execute(&mut **tx)
            .await
    };
    if !bool::from(token.secret_sha256().ct_eq(secret_hash.as_slice())) {
        count_failure(tx).await?;
        return Ok(Err(JoinRefused::Token("wrong_secret")));
    }
    if expired {
        return Ok(Err(JoinRefused::Token("expired_token")));
    }
    let spki_der = match csr_public_key(csr_pem) {
        Ok(spki_der) => spki_der,
        Err(e) => return Ok(Err(JoinRefused::Request(e))),
    };
    let key_hash = key_sha256(&spki_der);
    // A used token answers again only for the key it was used with: the retry of a join whose
    // answer was lost.
    if consumed_key.as_deref().is_some_and(|used| used != key_hash) {
        count_failure(tx).await?;
        return Ok(Err(JoinRefused::Token("token_already_used")));
    }
    sqlx::query("UPDATE node_join_tokens SET consumed_key_sha256 = $2 WHERE id = $1")
    .bind(&token.id)
    .bind(key_hash.as_slice())
    .execute(&mut **tx)
    .await?;
    Ok(Ok(TokenNode {
        node_id,
        rpc_addr,
        ssh_addr,
        spki_der,
        key_hash,
    }))
}

/// `POST /internal/v1/nodes/join`: enrolls the node the token names under the key in the
/// request, and answers with its certificate.
///
/// A token works once. If the answer is lost, the node asks again with the same token and the
/// same key and gets a new certificate for that key; any other key is refused.
///
/// The node is enrolled at the addresses the token was created with; the request names none.
/// Enrolling replaces the node's key and addresses and ends a revocation, and changes
/// nothing else of the row of a node in good standing. The node's SSH host certificate is signed anew for
/// the address on its next heartbeat.
///
/// A node that was fenced or revoked comes back only this way, and then with
/// `rejoin_quarantine_pending`: Control recovered its Sandboxes elsewhere, or will, so what it
/// still holds is not trusted. Its status does not change (`fenced`, or `unreachable` after
/// a revocation), so it gets no Sandbox, until a heartbeat says it has quarantined its disks
/// and shows no VM and no disk outside quarantine (`api_node_heartbeat`). The join itself
/// proves nothing about what the server still runs, so it lets go of none of its Sandboxes.
pub async fn api_node_join(
    State(st): State<ControlState>,
    Extension(peer): Extension<Peer>,
    JsonBody(req): JsonBody<NodeJoinReq>,
) -> Result<Json<NodeJoinResp>, ApiErr> {
    let internal = |e: &dyn std::fmt::Display| {
        error!(event = "node_join_error", "{e}");
        api_err(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    };
    let refused = |reason: &'static str, token_id: &str| {
        warn!(event = "node_join_refused", reason, token_id);
        st.throttle.failed(peer.addr.ip(), "join_token");
        api_err(StatusCode::FORBIDDEN, "join refused: the token is wrong, used, expired or blocked")
    };
    let Some(token) = JoinToken::parse(&req.token) else {
        return Err(refused("malformed_token", ""));
    };

    let bad_request = |e: anyhow::Error| {
        warn!(event = "node_join_refused", reason = "bad_certificate_request", token_id = %token.id, "{e:#}");
        api_err(StatusCode::BAD_REQUEST, "the certificate request must be a valid ECDSA P-256 request")
    };

    let mut tx = st.db.begin().await.map_err(|e| internal(&e))?;
    lock_shared_cluster_tx(&mut tx).await.map_err(|e| internal(&e))?;
    let TokenNode { node_id, rpc_addr, ssh_addr, spki_der, key_hash } = match consume_join_token(&mut tx, &token, &req.csr_pem)
        .await
        .map_err(|e| internal(&e))?
    {
        Ok(node) => node,
        Err(JoinRefused::Token(reason)) => {
            tx.commit().await.map_err(|e| internal(&e))?;
            return Err(refused(reason, &token.id));
        }
        // Nothing was written: the token stays as it was.
        Err(JoinRefused::Request(e)) => return Err(bad_request(e)),
    };
    // The name is the one the token was issued for; the request cannot choose it.
    let cert = st
        .ca
        .issue(&node_name(&node_id), &spki_der, st.node_cert_lifetime)
        .map_err(bad_request)?;
    let quarantine_pending: bool = sqlx::query_scalar(
        "INSERT INTO nodes(id, rpc_addr, ssh_addr, tls_key_sha256, enrolled_at, tls_cert_issued_at,
                           total_vcpus, total_ram_mib, total_disk_mib, status, barrier_cleared_epoch,
                           last_heartbeat_at)
         -- No heartbeat was ever taken from a new node: it has not reported (fence-confirm).
         VALUES ($1, $2, $3, $4, now(), now(), 0, 0, 0, 'unreachable', 0, 'epoch')
         ON CONFLICT (id) DO UPDATE SET
            -- A new key is a new enrollment: what the node starts from is counted afresh (its
            -- state directory may be new). The old enrollment's reports are refused by their
            -- key. A retry of the same join keeps the count, which refuses late reports.
            space_node_start = CASE WHEN nodes.tls_key_sha256 IS DISTINCT FROM EXCLUDED.tls_key_sha256 THEN 0 ELSE nodes.space_node_start END,
            space_seq = CASE WHEN nodes.tls_key_sha256 IS DISTINCT FROM EXCLUDED.tls_key_sha256 THEN 0 ELSE nodes.space_seq END,
            heartbeat_node_start = CASE WHEN nodes.tls_key_sha256 IS DISTINCT FROM EXCLUDED.tls_key_sha256 THEN 0 ELSE nodes.heartbeat_node_start END,
            heartbeat_seq = CASE WHEN nodes.tls_key_sha256 IS DISTINCT FROM EXCLUDED.tls_key_sha256 THEN 0 ELSE nodes.heartbeat_seq END,
            rpc_addr = EXCLUDED.rpc_addr,
            ssh_addr = EXCLUDED.ssh_addr,
            tls_key_sha256 = EXCLUDED.tls_key_sha256,
            enrolled_at = now(),
            tls_cert_issued_at = now(),
            cert_signed_at = NULL,
            revoked_at = NULL,
            rejoin_quarantine_pending = nodes.rejoin_quarantine_pending
                OR nodes.status = 'fenced' OR nodes.revoked_at IS NOT NULL
         RETURNING rejoin_quarantine_pending",
    )
    .bind(&node_id)
    .bind(&rpc_addr)
    .bind(&ssh_addr)
    .bind(key_hash.as_slice())
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| internal(&e))?;
    tx.commit().await.map_err(|e| internal(&e))?;
    info!(
        event = "node_joined",
        %node_id,
        token_id = %token.id,
        %rpc_addr,
        %ssh_addr,
        quarantine_pending,
        key_sha256 = %hex::encode(key_hash),
    );
    info!(event = "node_certificate_issued", %node_id, reason = "join");
    Ok(Json(NodeJoinResp {
        node_id,
        certificate_pem: cert.pem,
        ca_certificate_pem: st.ca.cert_pem(),
    }))
}

/// `GET /internal/v1/nodes/enrollment`: the address the calling node is enrolled at, where
/// Control calls it. An open token for a new address is not it until the node joins with it.
pub async fn api_node_enrollment(
    State(st): State<ControlState>,
    CallingNode { node_id, .. }: CallingNode,
) -> Result<Json<NodeEnrollmentResp>, ApiErr> {
    let rpc_addr: String = sqlx::query_scalar("SELECT rpc_addr FROM nodes WHERE id = $1")
        .bind(&node_id)
        .fetch_one(&st.db)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(NodeEnrollmentResp { node_id, rpc_addr }))
}

/// Whether `host` (the host part of a `host:port`) cannot be reached from another machine:
/// a loopback name or address, or the unspecified address.
///
/// This catches the addresses left over from a single-host setup, not every name that
/// resolves to loopback.
fn is_local_host(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    match host.parse::<std::net::IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(ip) => ip.is_loopback() || ip.is_unspecified(),
        Err(_) => {
            let name = host.trim_end_matches('.').to_ascii_lowercase();
            name == "localhost" || name.ends_with(".localhost")
        }
    }
}

/// When Control last refused a request of each node that presented a certificate of the
/// cluster CA (a key the database does not know, a revocation, a protocol it does not serve, an
/// epoch ahead of it): such a server still runs, though no heartbeat of it is recorded.
/// `fence-confirm` refuses it unless forced, and cluster status lists it. In memory only: one
/// entry per node name the CA signed, which only a join token's node id gets. A certificate that
/// has expired is refused at the TLS handshake, before anything is recorded. The record holds
/// what was refused since `since`, when this Control started; `None` for a Control that is to
/// count as having heard its nodes for longer than any timeout already.
pub struct RefusedContacts {
    since: Option<std::time::Instant>,
    refused: std::sync::Mutex<std::collections::HashMap<String, (std::time::Instant, &'static str)>>,
}

impl Default for RefusedContacts {
    fn default() -> Self {
        Self::since(Some(std::time::Instant::now()))
    }
}

impl RefusedContacts {
    /// A record that holds what was refused from `since` on.
    pub fn since(since: Option<std::time::Instant>) -> Self {
        Self { since, refused: Default::default() }
    }

    /// How long the record has been kept: since this Control started.
    pub fn kept_for(&self) -> Duration {
        self.since.map_or(Duration::MAX, |since| since.elapsed())
    }

    pub fn record(&self, node_id: &str, reason: &'static str) {
        self.refused.lock().unwrap().insert(node_id.to_owned(), (std::time::Instant::now(), reason));
    }

    /// How long ago `node_id` was last refused, and why, if within `within`.
    pub fn of(&self, node_id: &str, within: Duration) -> Option<(Duration, &'static str)> {
        let (at, reason) = *self.refused.lock().unwrap().get(node_id)?;
        Some((at.elapsed(), reason)).filter(|(age, _)| *age < within)
    }

    /// Every node refused within `within`, by id.
    pub fn all(&self, within: Duration) -> Vec<(String, Duration, &'static str)> {
        let mut recent: Vec<_> = self
            .refused
            .lock()
            .unwrap()
            .iter()
            .map(|(node, (at, reason))| (node.clone(), at.elapsed(), *reason))
            .filter(|(_, age, _)| *age < within)
            .collect();
        recent.sort();
        recent
    }
}

/// The node behind an internal request, from its verified certificate. Inserted by
/// [`require_node`]; a handler that takes it acts as that node and no other.
#[derive(Clone, Debug)]
pub struct CallingNode {
    pub node_id: String,
    cert: Arc<PeerCert>,
    /// The protocol the node named, one this Control serves.
    pub protocol: u32,
    /// The release the node named.
    pub version: Option<String>,
}

impl<S: Send + Sync> FromRequestParts<S> for CallingNode {
    type Rejection = ApiErr;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<CallingNode>()
            .cloned()
            .ok_or_else(|| api_err(StatusCode::UNAUTHORIZED, "a node certificate is required"))
    }
}

/// The one gate in front of every internal route. `table` is the route table the router was
/// built from. Everything but the join route needs the certificate of a node whose row holds
/// the same public key and is not revoked. A source `throttle` holds too many refused join
/// tokens for gets `429` for every join that fails; a valid token still enrolls its node.
/// Every refusal of a certificate the cluster CA signed is recorded in `contacts`.
pub async fn require_node(
    db: &PgPool,
    throttle: &Throttle,
    contacts: &RefusedContacts,
    table: &[(Method, &'static str, InternalAccess)],
    mut req: Request,
    next: Next,
) -> Response {
    let (path, access) = crate::route_access(table, &req);
    let Some(access) = access else {
        return api_err(StatusCode::METHOD_NOT_ALLOWED, "method not allowed").into_response();
    };
    let Some(peer) = req.extensions().get::<Peer>().cloned() else {
        error!(event = "internal_auth_error", path, "the router is not served by ortam_pki::serve");
        return api_err(StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response();
    };
    // A node of a protocol this Control does not serve may send requests it does not
    // understand: it is refused before its request is read.
    let refuse_protocol = |refusal: String, node_id: &str| {
        warn!(event = "node_protocol_refused", node_id, path, "{refusal}");
        api_err(StatusCode::PRECONDITION_FAILED, refusal).into_response()
    };
    if access == InternalAccess::Join {
        if let Err(refusal) = node_protocol(req.headers()) {
            return refuse_protocol(refusal, "");
        }
        // A source with too many refused tokens still has its token checked, and only a join
        // that fails gets the `429`: a valid token is never refused for its address. The body
        // is small (`JOIN_BODY_BYTES`) and the connection caps bound the work.
        let throttled = throttle.refusal(peer.addr.ip());
        let response = next.run(req).await;
        return match throttled {
            Some(refusal) if !response.status().is_success() => refusal,
            _ => response,
        };
    }
    let method = req.method().clone();
    let refuse = |status: StatusCode, reason: &'static str, node_id: &str| {
        warn!(event = "internal_auth_failure", reason, node_id, %method, path);
        api_err(status, "a valid node certificate is required").into_response()
    };
    let Some(cert) = peer.cert else {
        return refuse(StatusCode::UNAUTHORIZED, "no_certificate", "");
    };
    let Some(node_id) = node_id_of(&cert.name).map(str::to_owned) else {
        return refuse(StatusCode::FORBIDDEN, "not_a_node_certificate", "");
    };
    // The certificate is the cluster CA's: whatever is refused from here on, the server runs.
    let refuse = |status: StatusCode, reason: &'static str, node_id: &str| {
        contacts.record(node_id, reason);
        refuse(status, reason, node_id)
    };
    // The handshake checked the dates once; a connection can outlive them.
    if cert.expired() {
        return refuse(StatusCode::UNAUTHORIZED, "expired_certificate", &node_id);
    }
    let row: Result<Option<(Option<Vec<u8>>, bool, bool)>, _> = sqlx::query_as(
        "SELECT tls_key_sha256, revoked_at IS NOT NULL, status = 'fenced' OR rejoin_quarantine_pending
         FROM nodes WHERE id = $1",
    )
    .bind(&node_id)
    .fetch_optional(db)
    .await;
    let (enrolled_key, revoked, out_of_service) = match row {
        Ok(Some(row)) => row,
        Ok(None) => return refuse(StatusCode::FORBIDDEN, "unknown_node", &node_id),
        Err(e) => {
            error!(event = "internal_auth_error", %node_id, path, "node lookup failed: {e}");
            return api_err(StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response();
        }
    };
    if enrolled_key.as_deref() != Some(cert.key_sha256().as_slice()) {
        return refuse(StatusCode::FORBIDDEN, "not_the_enrolled_key", &node_id);
    }
    if revoked {
        return refuse(StatusCode::FORBIDDEN, "revoked_node", &node_id);
    }
    if out_of_service && access != InternalAccess::AlsoFenced {
        return refuse(StatusCode::FORBIDDEN, "fenced_or_returning_node", &node_id);
    }
    let protocol = match node_protocol(req.headers()) {
        Ok(protocol) => protocol,
        Err(refusal) => {
            record_refused_protocol(db, &node_id, req.headers()).await;
            contacts.record(&node_id, "protocol_not_served");
            return refuse_protocol(refusal, &node_id);
        }
    };
    let version = ortam_pki::sender_version(req.headers());
    req.extensions_mut().insert(CallingNode { node_id, cert, protocol, version });
    next.run(req).await
}

/// Records the protocol and release an enrolled node named in a request that was refused for
/// them, so that cluster status shows why it no longer reports. A heartbeat that is accepted
/// records them again.
async fn record_refused_protocol(db: &PgPool, node_id: &str, headers: &axum::http::HeaderMap) {
    let Some(named) = ortam_pki::sender_protocol(headers).ok().and_then(|p| i32::try_from(p).ok()) else {
        return;
    };
    let recorded = sqlx::query("UPDATE nodes SET protocol = $2, version = $3 WHERE id = $1")
        .bind(node_id)
        .bind(named)
        .bind(ortam_pki::sender_version(headers))
        .execute(db)
        .await;
    if let Err(e) = recorded {
        warn!(event = "node_protocol_not_recorded", node_id, "{e}");
    }
}

/// The protocol a request from a node names, when this Control serves it.
fn node_protocol(headers: &axum::http::HeaderMap) -> Result<u32, String> {
    let protocol = ortam_pki::sender_protocol(headers)?;
    ortam_proto::protocol::control_and_node_work_together(ortam_proto::protocol::PROTOCOL, protocol)?;
    Ok(protocol)
}

impl CallingNode {
    /// SHA-256 of the public key in the certificate the node presented.
    pub fn key_sha256(&self) -> [u8; 32] {
        self.cert.key_sha256()
    }

    /// When the certificate the node presented expires, in seconds since the Unix epoch.
    pub fn certificate_not_after(&self) -> i64 {
        self.cert.not_after
    }

    /// A new certificate for the node's enrolled key, when the one it presented is in the last
    /// third of its life. Called inside the heartbeat transaction with the node row locked.
    ///
    /// `tls_cert_issued_at` paces this: after issuing, Control waits [`renewal_pause`] before
    /// issuing again, so a node that keeps presenting the old certificate (the answer was
    /// lost, or it could not store the new one) is not issued one per heartbeat.
    pub async fn renew_if_due(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        ca: &Ca,
        lifetime: Duration,
    ) -> Result<Option<String>> {
        if self.cert.remaining() >= lifetime / 3 {
            return Ok(None);
        }
        let paced: Option<String> = sqlx::query_scalar(
            "UPDATE nodes SET tls_cert_issued_at = now()
             WHERE id = $1
               AND (tls_cert_issued_at IS NULL OR tls_cert_issued_at <= now() - make_interval(secs => $2))
             RETURNING id",
        )
        .bind(&self.node_id)
        .bind(renewal_pause(lifetime, self.cert.remaining()).as_secs_f64())
        .fetch_optional(&mut **tx)
        .await?;
        if paced.is_none() {
            return Ok(None);
        }
        let cert = ca.issue(&node_name(&self.node_id), &self.cert.spki_der, lifetime)?;
        info!(event = "node_certificate_issued", node_id = %self.node_id, reason = "renewal");
        Ok(Some(cert.pem))
    }
}

/// How long Control waits after issuing a node a certificate before it issues that node
/// another: a thirtieth of the lifetime, or half of what the certificate the node still
/// presents has left when that is shorter, so there is always another offer before it expires.
fn renewal_pause(lifetime: Duration, remaining: Duration) -> Duration {
    (lifetime / 30).min(remaining / 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_renewal_pause_always_leaves_another_offer_before_expiry() {
        const DAY: Duration = Duration::from_secs(24 * 3600);
        // In most of the renewal window: three days between offers.
        assert_eq!(renewal_pause(CERT_LIFETIME, 30 * DAY), 3 * DAY);
        assert_eq!(renewal_pause(CERT_LIFETIME, 6 * DAY), 3 * DAY);
        // Close to expiry the pause is half of what is left, never more.
        assert_eq!(renewal_pause(CERT_LIFETIME, DAY), DAY / 2);
        assert_eq!(renewal_pause(CERT_LIFETIME, Duration::from_secs(10)), Duration::from_secs(5));
        assert_eq!(renewal_pause(CERT_LIFETIME, Duration::ZERO), Duration::ZERO);
        for left_secs in [1, 59, 3600, 86_400, 5 * 86_400, 29 * 86_400] {
            let left = Duration::from_secs(left_secs);
            assert!(renewal_pause(CERT_LIFETIME, left) < left, "{left_secs}");
        }
    }
}
