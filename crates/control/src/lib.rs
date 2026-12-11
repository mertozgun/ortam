//! `ortam-control` library exposing `build_router`, `state`, and lifecycle modules for binary & DB tests.

pub mod auth;
pub mod autosave;
pub mod bases;
pub mod bucket;
pub mod capacity;
pub mod check;
pub mod cluster_ca;
pub mod durable;
pub mod executions;
pub mod idempotency;
pub mod idle;
pub mod instance;
pub mod lists;
pub mod local_disk;
pub mod nodes;
pub mod openapi;
pub mod restore;
pub mod sandboxes;
pub mod save_retry;
pub mod shutdown;
pub mod snapshots_gc;
pub mod starts;
pub mod ssh_access;
pub mod state;
pub mod status;
pub mod throttle;

use auth::{Access, require_api_key};
use axum::{
    Router,
    extract::{DefaultBodyLimit, Request},
    handler::Handler,
    http::{Method, StatusCode},
    middleware::{self, Next},
    routing::{MethodFilter, MethodRouter, on},
};
use cluster_ca::{InternalAccess, api_node_enrollment, api_node_join, require_node};
use idempotency::Keyed;
use executions::api_complete_exec;
use nodes::api_node_heartbeat;
use shutdown::api_node_shutdown;
use ssh_access::{api_ssh_authorize, api_ssh_verify};
use sandboxes::{api_presign_manifest_put, api_presign_restore, api_presign_upload_batch};
use utoipa_axum::{router::UtoipaMethodRouter, routes};
use ortam_pki::Limits;
use state::ControlState;
use std::sync::Arc;
use std::time::Duration;

/// The `/v1` listener.
///
/// With every connection of both listeners in use, each calling a node, both database pools full
/// and the object store client full (64 requests at once, 64 idle connections), Control holds
/// about 1,200 file descriptors, and its background calls to servers about 19 more per server:
/// `deploy/systemd/ortam-control.service`
/// allows 16,384, systemd's default is 1,024. An idle connection costs under 10 KiB of memory, and a body is read only
/// after the caller's key was accepted. A quarter of the connections can come from one source.
pub const PUBLIC_LIMITS: Limits = Limits {
    connections: 256,
    connections_per_source: 64,
    handshake: Duration::from_secs(10),
    header_read: Duration::from_secs(30),
    body_read: Duration::from_secs(30),
    body_bytes: 2 * 1024 * 1024,
};

/// The listener nodes call, with a new connection for every request. It has its own
/// connections, so a full public listener cannot hold up a heartbeat.
///
/// A node never has more than `NODE_MAX_INTERNAL_REQUESTS` open, one of them kept for its
/// heartbeat: it queues the rest itself. One source address gets twice that, so a node is
/// never refused for its own load (a closing connection can overlap the next one), and one
/// address still cannot take more than an eighth of the listener. A heartbeat carries the
/// node's whole report; a body is read only after the node's certificate was accepted.
pub const INTERNAL_LIMITS: Limits = Limits {
    connections_per_source: 2 * ortam_proto::NODE_MAX_INTERNAL_REQUESTS,
    body_bytes: 32 * 1024 * 1024,
    ..PUBLIC_LIMITS
};

/// Database connections of the pool behind `/v1` and the background loops.
pub const PUBLIC_DB_CONNECTIONS: u32 = 16;
/// Database connections of the internal listener's own pool. `/v1` requests that hold every
/// connection of theirs cannot keep a heartbeat, an upload link or an SSH login waiting.
///
/// A heartbeat holds one for its transaction, about 70 ms for a server with 48 Sandboxes
/// (exp47), and servers report every 3 s: 200 servers keep about 5 busy, an upload link or a
/// login a few ms each. 16 leaves more than half free for those at 200 servers; with the 16 of
/// `/v1` and the one that holds the instance lock they are 33 of PostgreSQL's 100 by default.
pub const INTERNAL_DB_CONNECTIONS: u32 = 16;

/// The join request needs no certificate, so its body is kept small: a token, a certificate
/// request and two addresses.
const JOIN_BODY_BYTES: usize = 64 * 1024;

/// One route: who may call it, and its handler. `A` is the listener's access class.
pub struct Route<A> {
    pub method: Method,
    pub path: &'static str,
    pub access: A,
    /// Why this route refuses an `Idempotency-Key`, when it does.
    unkeyed: Option<&'static str>,
    handler: MethodRouter<ControlState>,
    /// The route's OpenAPI operation and the schemas it names. Every public route has one.
    pub(crate) operation: Option<Operation>,
}

/// A route's OpenAPI operation, from its handler's `#[utoipa::path]` annotation.
pub(crate) struct Operation {
    pub(crate) paths: utoipa::openapi::path::Paths,
    pub(crate) schemas: Vec<(String, utoipa::openapi::RefOr<utoipa::openapi::schema::Schema>)>,
}

impl PublicRoute {
    /// Makes this mutating route refuse an `Idempotency-Key`, and says why.
    fn unkeyed(mut self, why: &'static str) -> Self {
        self.unkeyed = Some(why);
        self
    }

    /// Whether the route takes an `Idempotency-Key`: every mutating route does unless it is
    /// marked `unkeyed` in the table.
    pub fn keyed(&self) -> Keyed {
        match self.unkeyed {
            _ if self.method == Method::GET => Keyed::Read,
            Some(why) => Keyed::No(why),
            None => Keyed::Yes,
        }
    }
}

pub type PublicRoute = Route<Access>;
pub type InternalRoute = Route<InternalAccess>;

/// An internal route. A public route is `documented`.
fn route<H, T>(method: Method, path: &'static str, access: InternalAccess, handler: H) -> InternalRoute
where
    H: Handler<T, ControlState>,
    T: 'static,
{
    let filter = MethodFilter::try_from(method.clone()).expect("standard HTTP method");
    Route {
        method,
        path,
        access,
        unkeyed: None,
        handler: on(filter, handler),
        operation: None,
    }
}

/// A public route whose handler is annotated with `#[utoipa::path]`, given as
/// `routes!(module::handler)`. The annotation must name this method and path, and only them:
/// `openapi::openapi` documents the route from its table entry.
fn documented(
    method: Method,
    path: &'static str,
    access: Access,
    (schemas, paths, handler): UtoipaMethodRouter<ControlState>,
) -> PublicRoute {
    let annotated = openapi::operations(&paths);
    assert!(
        annotated == [(method.clone(), path.to_owned())],
        "{method} {path} is annotated as {annotated:?}"
    );
    Route {
        method,
        path,
        access,
        unkeyed: None,
        handler,
        operation: Some(Operation { paths, schemas }),
    }
}

/// The route a request matched and its access class in `table`, the route table the router
/// was built from. No class means the method and path are not in the table: nothing is
/// reachable without one. axum answers HEAD with the GET handler, so HEAD takes GET's class.
pub(crate) fn route_access<A: Copy>(table: &[(Method, &'static str, A)], req: &Request) -> (String, Option<A>) {
    let path = req
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|p| p.as_str().to_owned())
        .unwrap_or_default();
    let listed_method = if req.method() == Method::HEAD { &Method::GET } else { req.method() };
    let access = table
        .iter()
        .find(|(method, route, _)| method == listed_method && *route == path)
        .map(|(_, _, access)| *access);
    (path, access)
}

/// Every route of the internal listener, the one nodes call over mutual TLS. The router is
/// built from this table alone and `require_node` refuses whatever is not in it.
pub fn internal_routes() -> Vec<InternalRoute> {
    use InternalAccess::{AlsoFenced, Join, Node};
    const POST: Method = Method::POST;
    vec![
        route(POST, "/internal/v1/nodes/join", Join, api_node_join),
        route(Method::GET, "/internal/v1/nodes/enrollment", AlsoFenced, api_node_enrollment),
        route(POST, "/internal/v1/nodes/heartbeat", AlsoFenced, api_node_heartbeat),
        route(POST, "/internal/v1/nodes/shutdown", Node, api_node_shutdown),
        route(POST, "/internal/v1/bases/link", Node, bases::api_base_link),
        route(POST, "/internal/v1/uploads/presign-batch", Node, api_presign_upload_batch),
        route(POST, "/internal/v1/uploads/presign-manifest", Node, api_presign_manifest_put),
        route(POST, "/internal/v1/restores/presign-objects", Node, api_presign_restore),
        route(POST, "/internal/v1/executions/{id}/complete", Node, api_complete_exec),
        route(POST, "/internal/v1/ssh/authorize", Node, api_ssh_authorize),
        route(POST, "/internal/v1/ssh/verify", AlsoFenced, api_ssh_verify),
    ]
}

/// The router for the internal listener. Serve it with `ortam_pki::serve` over TLS: the node's
/// identity is read from the connection's verified client certificate. Everything behind it
/// uses `db`, the listener's own pool (`INTERNAL_DB_CONNECTIONS`), in place of `st.db`.
pub fn build_internal_router(st: ControlState, db: sqlx::PgPool) -> Router {
    let st = ControlState { db, ..st };
    let routes = internal_routes();
    let table: Arc<[(Method, &'static str, InternalAccess)]> = routes
        .iter()
        .map(|r| (r.method.clone(), r.path, r.access))
        .collect();
    let (db, throttle, contacts) = (st.db.clone(), st.throttle.clone(), st.refused_contacts.clone());
    routes
        .into_iter()
        .fold(Router::new(), |router, r| {
            let handler = match r.access {
                InternalAccess::Join => r.handler.layer(DefaultBodyLimit::max(JOIN_BODY_BYTES)),
                InternalAccess::AlsoFenced | InternalAccess::Node => r.handler,
            };
            router.route(r.path, handler)
        })
        .route_layer(middleware::from_fn(move |req: Request, next: Next| {
            let (db, throttle, contacts, table) = (db.clone(), throttle.clone(), contacts.clone(), table.clone());
            async move { require_node(&db, &throttle, &contacts, &table, req, next).await }
        }))
        .with_state(st)
}

/// Every public route. The router is built from this table alone and `require_api_key` refuses
/// whatever is not in it, so a route cannot exist without an access class. Every route but a
/// `GET` takes an `Idempotency-Key` unless it is marked `unkeyed` here.
pub fn public_routes() -> Vec<PublicRoute> {
    use Access::{Operator, Org, Public};
    const DELETE: Method = Method::DELETE;
    const GET: Method = Method::GET;
    const PATCH: Method = Method::PATCH;
    const POST: Method = Method::POST;
    const PUT: Method = Method::PUT;
    vec![
        documented(GET, "/health", Public, routes!(status::api_health)),
        documented(GET, "/v1/whoami", Org, routes!(auth::api_whoami)),
        documented(GET, "/v1/api-keys", Org, routes!(auth::api_list_api_keys)),
        documented(POST, "/v1/api-keys", Org, routes!(auth::api_create_api_key)).unkeyed(
            "POST /v1/api-keys takes no Idempotency-Key: its answer is the only copy of the new \
             key's secret and is not stored. If the answer was lost, revoke the key and create another",
        ),
        documented(DELETE, "/v1/api-keys/{id}", Org, routes!(auth::api_revoke_api_key)),
        documented(GET, "/v1/cluster/ssh-host-ca", Org, routes!(nodes::api_cluster_host_ca)),
        documented(GET, "/v1/sandboxes", Org, routes!(lists::api_list_sandboxes)),
        documented(POST, "/v1/sandboxes", Org, routes!(sandboxes::api_create_sandbox)),
        documented(GET, "/v1/sandboxes/{id}", Org, routes!(sandboxes::api_get_sandbox)),
        documented(PATCH, "/v1/sandboxes/{id}", Org, routes!(sandboxes::api_update_sandbox)),
        documented(DELETE, "/v1/sandboxes/{id}", Org, routes!(sandboxes::api_delete_sandbox)),
        documented(POST, "/v1/sandboxes/{id}/start", Org, routes!(sandboxes::api_start_sandbox)),
        documented(POST, "/v1/sandboxes/{id}/stop", Org, routes!(sandboxes::api_stop_sandbox)),
        documented(POST, "/v1/sandboxes/{id}/snapshots", Org, routes!(snapshots_gc::api_snapshot_sandbox)),
        documented(POST, "/v1/sandboxes/{id}/executions", Org, routes!(executions::api_create_exec)),
        documented(GET, "/v1/sandboxes/{id}/ssh-access", Org, routes!(ssh_access::api_get_ssh_access)),
        documented(PUT, "/v1/sandboxes/{id}/ssh-access", Org, routes!(ssh_access::api_set_ssh_access)),
        documented(POST, "/v1/sandboxes/{id}/ssh-access/keys", Org, routes!(ssh_access::api_add_ssh_key)),
        documented(
            DELETE,
            "/v1/sandboxes/{id}/ssh-access/keys/{fingerprint}",
            Org,
            routes!(ssh_access::api_remove_ssh_key),
        ),
        documented(GET, "/v1/snapshots", Org, routes!(lists::api_list_snapshots)),
        documented(DELETE, "/v1/snapshots/{id}", Org, routes!(snapshots_gc::api_delete_snapshot)),
        documented(GET, "/v1/executions/{id}", Org, routes!(executions::api_get_exec)),
        documented(GET, "/v1/executions/{id}/output", Org, routes!(executions::api_get_exec_output)),
        documented(POST, "/v1/executions/{id}/cancel", Org, routes!(executions::api_cancel_exec)),
        documented(GET, "/v1/cluster/status", Operator, routes!(status::api_cluster_status)),
        documented(GET, "/v1/nodes", Operator, routes!(nodes::api_list_nodes)),
        documented(POST, "/v1/nodes/{id}/fence-confirm", Operator, routes!(nodes::api_fence_confirm)),
        documented(GET, "/v1/quarantined-disks", Operator, routes!(nodes::api_list_quarantined_disks)),
        documented(
            POST,
            "/v1/quarantined-disks/{id}/promote",
            Operator,
            routes!(nodes::api_promote_quarantined_disk),
        ),
        documented(
            DELETE,
            "/v1/quarantined-disks/{id}",
            Operator,
            routes!(nodes::api_discard_quarantined_disk),
        ),
        documented(POST, "/v1/gc/run", Operator, routes!(snapshots_gc::api_gc_run)),
    ]
}

/// The router for the public `/v1` listener. Serve it with `ortam_pki::serve`.
pub fn build_router(st: ControlState) -> Router {
    let routes = public_routes();
    let table: Arc<[(Method, &'static str, (Access, Keyed))]> = routes
        .iter()
        .map(|r| (r.method.clone(), r.path, (r.access, r.keyed())))
        .collect();
    let (db, throttle) = (st.db.clone(), st.throttle.clone());
    routes
        .into_iter()
        .fold(Router::new(), |router, r| router.route(r.path, r.handler))
        .route_layer(middleware::from_fn(move |req: Request, next: Next| {
            let (db, throttle, table) = (db.clone(), throttle.clone(), table.clone());
            async move { require_api_key(&db, &throttle, &table, req, next).await }
        }))
        .fallback(not_found)
        .with_state(st)
}

/// `404` for a path no route has. Like any request without a valid key, it makes its connection
/// give way to newcomers again (`require_api_key` does not see it).
async fn not_found(req: Request) -> StatusCode {
    if let Some(peer) = req.extensions().get::<ortam_pki::Peer>() {
        peer.logged_out();
    }
    StatusCode::NOT_FOUND
}
