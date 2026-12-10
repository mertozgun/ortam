//! `GET /v1/sandboxes` and `GET /v1/snapshots`: the objects of the caller's organization,
//! newest first, one page at a time.
//!
//! A page ends at an object, and the next page is asked for with `after=<that object's id>`.
//! The order is `(created_at, id)`, which never changes for a row, so pages neither repeat nor
//! skip objects however many are created or deleted in between.
//!
//! `GET /v1/sandboxes?name=<name>` lists the Sandbox with exactly that name: at most one,
//! unless deleted ones are asked for too.

use crate::auth::Caller;
use crate::state::{ApiErr, ControlState, api_err};
use axum::{
    Extension, Json,
    extract::{Query, State},
    http::StatusCode,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use sqlx::PgPool;
use uuid::Uuid;

pub const DEFAULT_PAGE_SIZE: i64 = 50;
pub const MAX_PAGE_SIZE: i64 = 200;

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListQuery {
    /// Objects per page, 1 to 200; 50 when left out.
    #[param(minimum = 1, maximum = 200, default = 50)]
    limit: Option<i64>,
    /// The id the previous page ended at (`next_after`).
    after: Option<Uuid>,
    /// Also list objects in state `Deleted`.
    #[serde(default)]
    #[param(default = false)]
    include_deleted: bool,
}

/// `?name=` on the Sandbox list.
#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct NameQuery {
    /// Only the Sandbox with exactly this name: at most one, unless deleted ones are listed
    /// too.
    name: Option<String>,
}

/// A checked page request: how many rows to return and the position to continue from.
struct Page {
    limit: i64,
    after: Option<(DateTime<Utc>, Uuid)>,
    include_deleted: bool,
}

impl Page {
    /// `table` is `sandboxes` or `snapshots`. An `after` that is not an object of the caller's
    /// organization is refused, the same whether it exists elsewhere or not.
    async fn check(db: &PgPool, caller: &Caller, q: ListQuery, table: &'static str) -> Result<Self, ApiErr> {
        let limit = q.limit.unwrap_or(DEFAULT_PAGE_SIZE);
        if !(1..=MAX_PAGE_SIZE).contains(&limit) {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                format!("limit must be within 1..={MAX_PAGE_SIZE}"),
            ));
        }
        let after = match q.after {
            None => None,
            Some(id) => {
                let created_at: Option<DateTime<Utc>> = sqlx::query_scalar(&format!(
                    "SELECT created_at FROM {table} WHERE id = $1 AND organization_id = $2"
                ))
                .bind(id)
                .bind(caller.organization_id)
                .fetch_optional(db)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                let created_at = created_at.ok_or_else(|| {
                    api_err(StatusCode::BAD_REQUEST, "after must be the next_after of an earlier page")
                })?;
                Some((created_at, id))
            }
        };
        Ok(Self {
            limit,
            after,
            include_deleted: q.include_deleted,
        })
    }

    /// The shared tail of both list queries. Binds: `$1` organization, `$2`/`$3` the position
    /// to continue after, `$4` one row more than the page. `and` is one more condition, or
    /// nothing. Whether deleted objects count is written into the query, so a lookup by name
    /// can use the index over the names of Sandboxes that are not deleted.
    fn filter(&self, and: &str) -> String {
        let not_deleted = if self.include_deleted { "" } else { "AND state <> 'Deleted'" };
        format!(
            "WHERE organization_id = $1 {not_deleted} {and}
               AND ($3::uuid IS NULL OR (created_at, id) < ($2::timestamptz, $3))
             ORDER BY created_at DESC, id DESC
             LIMIT $4"
        )
    }

    /// Cuts the extra row off and names the id to continue after, if there are more rows.
    fn finish(&self, mut rows: Vec<serde_json::Value>) -> (Vec<serde_json::Value>, Option<serde_json::Value>) {
        let more = rows.len() as i64 > self.limit;
        rows.truncate(self.limit as usize);
        let next_after = more.then(|| rows.last().map(|row| row["id"].clone())).flatten();
        (rows, next_after)
    }
}

type SandboxListRow = (
    Uuid,
    String,
    String,
    Option<String>,
    String,
    i32,
    i32,
    i32,
    bool,
    String,
    Option<String>,
    Option<String>,
    DateTime<Utc>,
);

/// A Sandbox in a list.
#[derive(utoipa::ToSchema)]
pub struct SandboxRow {
    pub id: Uuid,
    pub name: String,
    pub state: crate::sandboxes::SandboxState,
    #[schema(required = true)]
    pub recovery_state: Option<crate::sandboxes::RecoveryState>,
    pub size: crate::sandboxes::Size,
    pub vcpus: i32,
    pub ram_mib: i32,
    pub disk_gib: i32,
    pub protected: bool,
    pub save_status: crate::sandboxes::SaveStatus,
    #[schema(required = true)]
    pub node_id: Option<String>,
    /// The SSH address of the server that holds the Sandbox. Null while no server does.
    #[schema(required = true)]
    pub ssh_host: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(utoipa::ToSchema)]
pub struct SandboxPage {
    pub sandboxes: Vec<SandboxRow>,
    /// Present when more Sandboxes follow: pass it as `after` for the next page.
    #[schema(required = true)]
    pub next_after: Option<Uuid>,
}

/// A Snapshot in a list. A Snapshot is read through the list: there is no `GET` of one Snapshot.
#[derive(utoipa::ToSchema)]
pub struct SnapshotRow {
    pub id: Uuid,
    /// The Sandbox it was taken of.
    #[schema(required = true)]
    pub source_sandbox_id: Option<Uuid>,
    pub state: crate::snapshots_gc::SnapshotState,
    pub base_version: String,
    pub disk_bytes: i64,
    pub created_at: DateTime<Utc>,
}

#[derive(utoipa::ToSchema)]
pub struct SnapshotPage {
    pub snapshots: Vec<SnapshotRow>,
    /// Present when more Snapshots follow: pass it as `after` for the next page.
    #[schema(required = true)]
    pub next_after: Option<Uuid>,
}

/// The Sandboxes of the caller's organization, newest first, one page at a time.
#[utoipa::path(
    get,
    path = "/v1/sandboxes",
    operation_id = "list_sandboxes",
    tag = "Sandboxes",
    params(ListQuery, NameQuery),
    responses(
        (status = 200, description = "A page of Sandboxes.", body = SandboxPage),
        (status = 400, description = "`limit` is out of range, or `after` is not the `next_after` of an earlier page.", body = crate::state::ErrorBody),
    ),
)]
pub async fn api_list_sandboxes(
    State(st): State<ControlState>,
    Extension(caller): Extension<Caller>,
    Query(q): Query<ListQuery>,
    Query(NameQuery { name }): Query<NameQuery>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let page = Page::check(&st.db, &caller, q, "sandboxes").await?;
    let sql = format!(
        "SELECT id, name, state, recovery_state, size_name, vcpus, ram_mib, disk_gib, protected, save_status,
                node_id, (SELECT ssh_addr FROM nodes WHERE nodes.id = node_id) AS ssh_host, created_at
         FROM sandboxes {}",
        page.filter(if name.is_some() { "AND name = $5" } else { "" })
    );
    let mut query = sqlx::query_as(&sql)
        .bind(caller.organization_id)
        .bind(page.after.map(|(at, _)| at))
        .bind(page.after.map(|(_, id)| id))
        .bind(page.limit + 1);
    if let Some(name) = &name {
        query = query.bind(name);
    }
    let rows: Vec<SandboxListRow> = query
        .fetch_all(&st.db)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let rows = rows
        .into_iter()
        .map(
            |(id, name, state, recovery_state, size, vcpus, ram_mib, disk_gib, protected, save_status, node_id, ssh_host, created_at)| {
                serde_json::json!({
                    "id": id,
                    "name": name,
                    "state": state,
                    "recovery_state": recovery_state,
                    "size": size,
                    "vcpus": vcpus,
                    "ram_mib": ram_mib,
                    "disk_gib": disk_gib,
                    "protected": protected,
                    "save_status": save_status,
                    "node_id": node_id,
                    "ssh_host": ssh_host,
                    "created_at": created_at,
                })
            },
        )
        .collect();
    let (sandboxes, next_after) = page.finish(rows);
    Ok(Json(serde_json::json!({ "sandboxes": sandboxes, "next_after": next_after })))
}

type SnapshotListRow = (Uuid, Option<Uuid>, String, String, i64, DateTime<Utc>);

/// The Snapshots of the caller's organization, newest first, one page at a time.
#[utoipa::path(
    get,
    path = "/v1/snapshots",
    operation_id = "list_snapshots",
    tag = "Snapshots",
    params(ListQuery),
    responses(
        (status = 200, description = "A page of Snapshots.", body = SnapshotPage),
        (status = 400, description = "`limit` is out of range, or `after` is not the `next_after` of an earlier page.", body = crate::state::ErrorBody),
    ),
)]
pub async fn api_list_snapshots(
    State(st): State<ControlState>,
    Extension(caller): Extension<Caller>,
    Query(q): Query<ListQuery>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let page = Page::check(&st.db, &caller, q, "snapshots").await?;
    let rows: Vec<SnapshotListRow> = sqlx::query_as(&format!(
        "SELECT id, source_sandbox_id, state, base_version, disk_bytes, created_at
         FROM snapshots {}",
        page.filter("")
    ))
    .bind(caller.organization_id)
    .bind(page.after.map(|(at, _)| at))
    .bind(page.after.map(|(_, id)| id))
    .bind(page.limit + 1)
    .fetch_all(&st.db)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let rows = rows
        .into_iter()
        .map(|(id, source_sandbox_id, state, base_version, disk_bytes, created_at)| {
            serde_json::json!({
                "id": id,
                "source_sandbox_id": source_sandbox_id,
                "state": state,
                "base_version": base_version,
                "disk_bytes": disk_bytes,
                "created_at": created_at,
            })
        })
        .collect();
    let (snapshots, next_after) = page.finish(rows);
    Ok(Json(serde_json::json!({ "snapshots": snapshots, "next_after": next_after })))
}
