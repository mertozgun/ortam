//! Room in a node's volume group (ADR 0025, point 9). A Stopped Sandbox's local disk is only a
//! cache once the Sandbox is saved in object storage and nothing newer exists anywhere
//! (`evictable`); Control has the node give up such disks, least recently used first, when a
//! Start lacks space on it and when its group runs low. Control alone decides which disks; the
//! node gives one up only if its own record agrees (`ortam-node`, `evictable_at_rest`). What a
//! node is wiping counts as room to come.

use crate::state::{ControlState, lock_shared_cluster_tx};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use ortam_proto::{CachedSandboxEntry, EvictableDisk, NodeEvictDisksReq, NodeEvictDisksResp};
use sqlx::types::Json;
use std::time::Duration;
use tokio::task::{JoinHandle, JoinSet};
use tracing::{info, warn};
use uuid::Uuid;

/// A Start asks a node to make room at most this many times. A node gives up at most
/// `ortam_proto::MAX_EVICTIONS_PER_REQUEST` disks per request.
pub const START_EVICTION_ROUNDS: usize = 4;
const EVICT_RPC_TIMEOUT: Duration = Duration::from_secs(120);
const LOW_WATER_PERIOD: Duration = Duration::from_secs(20);

/// What a node's volume group has left for further Starts (ADR 0025, point 9): the room it
/// reports for Sandboxes less what those starting, running or stopping there need with the
/// lanes made for them, at least nothing.
pub fn room_for_starts_mib(free_disk_mib: i64, reserved_disk_mib: i64, largest_reserved_disk_mib: i64, lane_mib: &[i64]) -> i64 {
    let running_need_mib = ortam_proto::disk_room_needed_mib(reserved_disk_mib, largest_reserved_disk_mib, lane_mib);
    free_disk_mib.saturating_sub(running_need_mib).max(0)
}

/// The most vCPUs of open activations a node with `threads` hardware threads carries.
pub fn vcpu_limit(threads: i32, vcpus_per_thread: f64) -> i64 {
    (f64::from(threads) * vcpus_per_thread).floor() as i64
}

/// What Control knows about one local disk a node reported in its last heartbeat, next to the
/// Sandbox it belongs to.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct LocalDisk {
    pub sandbox_id: Uuid,
    pub state: String,
    /// The reporting node is the one the Sandbox last ran on.
    pub on_owner: bool,
    pub open_activation: bool,
    pub save_status: String,
    /// The node holds data that is not in object storage (a Final upload failed); the retry
    /// loop is still working on it.
    pub ahead_of_storage: bool,
    /// A quarantined copy of the Sandbox awaits the operator's promote or discard.
    pub quarantined_copy_undecided: bool,
    pub restore_point_id: Option<Uuid>,
    pub authoritative_epoch: i64,
    pub reported_epoch: i64,
    pub reported_generation: i64,
    /// The restore point the node last saved the disk as.
    pub reported_restore_point_id: Option<Uuid>,
    pub reported_dirty: bool,
    /// When the Sandbox last stopped running. A Start that failed does not count.
    pub last_used_at: Option<DateTime<Utc>>,
}

/// Why a local disk is not a cache that may be deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keep {
    NotStopped,
    /// The Sandbox moved to another node; the heartbeat reconciliation deletes this copy.
    OwnedElsewhere,
    InUse,
    SaveNotCurrent,
    AheadOfStorage,
    QuarantinedCopyUndecided,
    NoRestorePoint,
    OtherEpoch,
    OtherRestorePoint,
    WrittenSinceSave,
}

/// The one rule for deleting a Sandbox's local disk to make room: the Sandbox is Stopped, or
/// `Lost` with nothing newer than storage (its recovery then restores from storage), nothing is
/// in flight, its newest state is the restore point in object storage, and the disk is the
/// unwritten copy of exactly that state. Returns what the node is told.
pub fn evictable(d: &LocalDisk) -> Result<EvictableDisk, Keep> {
    if d.state != "Stopped" && d.state != "Lost" {
        return Err(Keep::NotStopped);
    }
    if !d.on_owner {
        return Err(Keep::OwnedElsewhere);
    }
    if d.open_activation {
        return Err(Keep::InUse);
    }
    if d.save_status != "current" {
        return Err(Keep::SaveNotCurrent);
    }
    if d.ahead_of_storage {
        return Err(Keep::AheadOfStorage);
    }
    if d.quarantined_copy_undecided {
        return Err(Keep::QuarantinedCopyUndecided);
    }
    let restore_point_id = d.restore_point_id.ok_or(Keep::NoRestorePoint)?;
    // Its restore point says what it is (below), whatever Starts were tried since: not across a
    // database restore.
    if d.reported_epoch != d.authoritative_epoch {
        return Err(Keep::OtherEpoch);
    }
    if d.reported_restore_point_id != Some(restore_point_id) {
        return Err(Keep::OtherRestorePoint);
    }
    if d.reported_dirty {
        return Err(Keep::WrittenSinceSave);
    }
    Ok(EvictableDisk {
        sandbox_id: d.sandbox_id,
        cluster_epoch: d.reported_epoch,
        generation: d.reported_generation,
        restore_point_id,
    })
}

/// The disks to name to a node: the evictable ones, the Sandbox stopped longest ago first, a
/// `Lost` Sandbox's last (it only speeds up its recovery), never `spare` (the Sandbox being
/// started). All of them: the node deletes only as many as the room takes, and none if all of
/// them together could not make it.
pub fn pick_victims(mut disks: Vec<LocalDisk>, spare: Option<Uuid>) -> Vec<EvictableDisk> {
    disks.sort_by_key(|d| (d.state == "Lost", d.last_used_at, d.sandbox_id));
    disks
        .iter()
        .filter(|d| Some(d.sandbox_id) != spare)
        .filter_map(|d| evictable(d).ok())
        .collect()
}

/// Whether a node's report lists the local disk of a Sandbox of `epoch`, whatever its generation,
/// unwritten since it was saved as `restore_point`: the disk a Start there boots from without
/// restoring.
pub fn holds_saved_disk(
    cached: &[CachedSandboxEntry],
    sandbox_id: Uuid,
    epoch: i64,
    restore_point: Option<Uuid>,
) -> bool {
    cached.iter().any(|c| {
        c.sandbox_id == sandbox_id
            && c.cluster_epoch == epoch
            && c.restore_point_id.is_some()
            && c.restore_point_id == restore_point
            && !c.local_dirty
    })
}

/// How the next Start of a Sandbox gets its disk: `warm` from the local disk of the server it
/// last ran on, `cold` by restoring from object storage. `None` unless it is Stopped, and for
/// a Sandbox whose only newest copy is on a server that is not online: it cannot start until
/// that server is back.
pub async fn next_start(db: &sqlx::PgPool, sandbox_id: Uuid) -> Result<Option<&'static str>, sqlx::Error> {
    #[derive(sqlx::FromRow)]
    struct Row {
        state: String,
        ahead: bool,
        epoch: i64,
        restore_point_id: Option<Uuid>,
        node_online: bool,
        cached: Option<Json<Vec<CachedSandboxEntry>>>,
    }
    let row: Option<Row> = sqlx::query_as(
        "SELECT s.state, s.local_ahead_of_s3 AS ahead, s.authoritative_epoch AS epoch, s.restore_point_id,
                COALESCE(n.status = 'online', false) AS node_online, n.cached_sandboxes AS cached
         FROM sandboxes s LEFT JOIN nodes n ON n.id = s.node_id
         WHERE s.id = $1",
    )
    .bind(sandbox_id)
    .fetch_optional(db)
    .await?;
    Ok(row.and_then(|r| {
        if r.state != "Stopped" {
            return None;
        }
        if r.ahead {
            return r.node_online.then_some("warm");
        }
        let saved_disk = r.node_online
            && r.cached.is_some_and(|c| {
                holds_saved_disk(&c.0, sandbox_id, r.epoch, r.restore_point_id)
            });
        Some(if saved_disk { "warm" } else { "cold" })
    }))
}

/// The local disks `node_id` last reported, each with the state of its Sandbox.
async fn local_disks(db: &sqlx::PgPool, node_id: &str) -> Result<Vec<LocalDisk>, sqlx::Error> {
    sqlx::query_as(
        "SELECT s.id AS sandbox_id, s.state,
                s.node_id IS NOT DISTINCT FROM n.id AS on_owner,
                EXISTS (SELECT 1 FROM activations a WHERE a.sandbox_id = s.id AND a.ended_at IS NULL)
                    AS open_activation,
                s.save_status,
                s.local_ahead_of_s3 AS ahead_of_storage,
                EXISTS (SELECT 1 FROM quarantined_disks q
                        WHERE q.sandbox_id = s.id AND q.status IN ('quarantined', 'promoting'))
                    AS quarantined_copy_undecided,
                s.restore_point_id, s.authoritative_epoch,
                c.cluster_epoch AS reported_epoch, c.generation AS reported_generation,
                c.restore_point_id AS reported_restore_point_id, c.local_dirty AS reported_dirty,
                (SELECT max(a.ended_at) FROM activations a
                 WHERE a.sandbox_id = s.id AND a.phase <> 'Starting') AS last_used_at
         FROM nodes n
         CROSS JOIN LATERAL jsonb_to_recordset(n.cached_sandboxes)
              AS c(sandbox_id uuid, cluster_epoch bigint, generation bigint, restore_point_id uuid,
                   local_dirty boolean)
         JOIN sandboxes s ON s.id = c.sandbox_id
         WHERE n.id = $1",
    )
    .bind(node_id)
    .fetch_all(db)
    .await
}

/// What a node's group should have after making room: free, or being wiped.
#[derive(Debug, Clone, Copy)]
pub struct Room {
    pub free_mib: i64,
    /// Less than `free_mib` is of no use (a Start): the node then deletes nothing if all the
    /// evictable disks together cannot make that room. The background loop takes what it gets.
    pub all_or_nothing: bool,
}

/// Has `node_id` give up evictable disks, least recently used first, until its group has
/// `room`. Records the group as the node then reports it. Returns how many disks were given up
/// and whether the group now has the room; `(0, false)` means the node cannot make the room.
pub async fn make_room(st: &ControlState, node_id: &str, room: Room, spare: Option<Uuid>) -> Result<(usize, bool)> {
    let (cluster_epoch, barrier_token, barrier_active): (i64, Uuid, bool) = sqlx::query_as(
        "SELECT cluster_epoch, barrier_token, restore_barrier_active FROM cluster_state WHERE id = 1",
    )
    .fetch_one(&st.db)
    .await?;
    if barrier_active {
        return Ok((0, false));
    }
    let disks = pick_victims(local_disks(&st.db, node_id).await?, spare);
    if disks.is_empty() {
        return Ok((0, false));
    }
    let named: std::collections::HashMap<Uuid, i64> = disks.iter().map(|d| (d.sandbox_id, d.generation)).collect();
    // The enrollment the answer comes from at the latest: an answer of an enrollment replaced
    // since says nothing about the node now, and its start may be later than the new one's.
    let enrolled: Option<Vec<u8>> = sqlx::query_scalar("SELECT tls_key_sha256 FROM nodes WHERE id = $1").bind(node_id).fetch_optional(&st.db).await?.flatten();
    let resp: NodeEvictDisksResp = st
        .post_internal_classified(
            node_id,
            "/internal/v1/disks/evict",
            &NodeEvictDisksReq {
                cluster_epoch,
                barrier_token: Some(barrier_token),
                disks,
                want_free_mib: room.free_mib,
                all_or_nothing: room.all_or_nothing,
            },
            Some(EVICT_RPC_TIMEOUT),
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if !resp.evicted.is_empty() {
        info!(node_id, evicted = ?resp.evicted, free_disk_mib = resp.free_disk_mib, "evicted saved stopped disks to make room");
    }

    // The answer is recorded only if it is newer than the measurement on record: not when a
    // heartbeat overtook it, not when it comes from a node process that has restarted since (a
    // heartbeat of the new one is on record), and not when the node enrolled again or was revoked
    // since the request was sent. From the inventory go the disks that
    // were deleted, at the generation named: a Sandbox started there again since has a new
    // disk. ADR 0011 lock order: Tier 0 shared -> Tier 2 `nodes`.
    let evicted_generations: Vec<i64> =
        resp.evicted.iter().map(|id| named.get(id).copied().unwrap_or(-1)).collect();
    let mut tx = st.db.begin().await?;
    lock_shared_cluster_tx(&mut tx).await?;
    sqlx::query(
        "UPDATE nodes n
         SET total_disk_mib = $2, free_disk_mib = $3, lane_mib = $4, wipe_debt_mib = $9,
             cached_sandboxes = COALESCE(
                 (SELECT jsonb_agg(c) FROM jsonb_array_elements(n.cached_sandboxes) c
                  WHERE NOT EXISTS (
                      SELECT 1 FROM unnest($5::uuid[], $6::bigint[]) AS e(sandbox_id, generation)
                      WHERE e.sandbox_id = (c->>'sandbox_id')::uuid
                        AND e.generation = (c->>'generation')::bigint)),
                 '[]'::jsonb),
             space_node_start = $7, space_seq = $8
         WHERE n.id = $1 AND ($7::bigint, $8::bigint) > (n.space_node_start, n.space_seq)
           AND n.tls_key_sha256 = $10 AND n.revoked_at IS NULL",
    )
    .bind(node_id)
    .bind(resp.total_disk_mib)
    .bind(resp.free_disk_mib)
    .bind(Json(&resp.lane_mib))
    .bind(&resp.evicted)
    .bind(&evicted_generations)
    .bind(resp.space_stamp.node_start)
    .bind(resp.space_stamp.seq)
    .bind(resp.wipe_debt_mib)
    .bind(&enrolled)
    .execute(&mut *tx)
    .await
    .context("record the volume group after eviction")?;
    tx.commit().await?;

    let has_room = resp.free_disk_mib.saturating_add(resp.wipe_debt_mib) >= room.free_mib;
    Ok((resp.evicted.len(), has_room))
}

/// A node a Start could run on if its group had `want_free_mib` free or being wiped.
#[derive(Debug, Clone)]
pub struct Shortfall {
    pub node_id: String,
    pub want_free_mib: i64,
}

/// Makes room for the Start of `sandbox_id` on the first of `nodes` that can provide it.
/// `false` when no node had anything left to evict: the Start is then refused for good.
pub async fn make_room_for_start(st: &ControlState, nodes: &[Shortfall], sandbox_id: Uuid) -> bool {
    for n in nodes {
        let room = Room { free_mib: n.want_free_mib, all_or_nothing: true };
        match make_room(st, &n.node_id, room, Some(sandbox_id)).await {
            Ok((evicted, has_room)) if evicted > 0 || has_room => return true,
            Ok(_) => {}
            Err(e) => warn!(node_id = %n.node_id, %sandbox_id, "making room for a Start failed: {e:#}"),
        }
    }
    false
}

/// What the background loop wants a node's group to have free, in the terms of ADR 0025's
/// admission: `free_mib` is the room the node reports with what it is wiping, and the
/// Sandboxes there need `running_need_mib` of it. The loop exists so that a Start does not have
/// to evict first, so it aims at room for one more Start with the default disk, or at
/// `target_pct` of the group beyond what is running, whichever is more. Giving up every
/// evictable disk frees at most `evictable_mib`: a target that even that cannot reach is not
/// worth a single warm disk, and then the smaller of the two is tried, or nothing.
///
/// `None`: the group has the room, or cannot be given it.
pub fn low_water_want_mib(
    total_mib: i64,
    free_mib: i64,
    target_pct: i64,
    running_need_mib: i64,
    need_with_default_mib: i64,
    evictable_mib: i64,
) -> Option<i64> {
    let beyond_running = running_need_mib + total_mib * target_pct / 100;
    let mut wants = [beyond_running.max(need_with_default_mib), beyond_running.min(need_with_default_mib)];
    wants.sort_by(|a, b| b.cmp(a));
    if free_mib >= wants[0] {
        return None;
    }
    wants.into_iter().find(|want| free_mib < *want && free_mib + evictable_mib >= *want)
}

/// Online nodes that have saved stopped disks to evict and whose group is below the free-space
/// target (`low_water_want_mib`), as `(node, free MiB wanted)`.
async fn nodes_low_on_room(st: &ControlState) -> Result<Vec<(String, i64)>> {
    let nodes: Vec<(String, i64, i64, Json<Vec<i64>>, i64, i64)> = sqlx::query_as(
        "SELECT n.id, n.total_disk_mib, n.free_disk_mib + n.wipe_debt_mib, n.lane_mib,
                COALESCE(SUM(a.reserved_disk_mib), 0)::bigint, COALESCE(MAX(a.reserved_disk_mib), 0)::bigint
         FROM nodes n
         CROSS JOIN cluster_state c
         LEFT JOIN activations a ON a.node_id = n.id AND a.ended_at IS NULL AND a.phase IN ('Starting', 'Running', 'Stopping')
         WHERE c.id = 1 AND NOT c.restore_barrier_active
           AND n.status = 'online' AND n.barrier_cleared_epoch >= c.cluster_epoch
           AND n.total_disk_mib > 0 AND n.storage_fault IS NULL
           AND n.cached_sandboxes <> '[]'::jsonb
         GROUP BY n.id
         ORDER BY n.id",
    )
    .fetch_all(&st.db)
    .await?;
    let default_mib = i64::from(st.disk_limits.default_gib) * 1024;
    let mut low = Vec::new();
    for (id, total_mib, free_mib, lanes, disks_mib, largest_mib) in nodes {
        let disks = local_disks(&st.db, &id).await?;
        let kept: std::collections::HashMap<Uuid, i64> = sqlx::query_as::<_, (Json<Vec<CachedSandboxEntry>>,)>("SELECT cached_sandboxes FROM nodes WHERE id = $1")
            .bind(&id)
            .fetch_one(&st.db)
            .await?
            .0
            .0
            .into_iter()
            .map(|c| (c.sandbox_id, c.kept_mib))
            .collect();
        let evictable_mib: i64 = pick_victims(disks, None).iter().filter_map(|d| kept.get(&d.sandbox_id)).sum();
        let need = |disks_mib: i64, largest_mib: i64| ortam_proto::disk_room_needed_mib(disks_mib, largest_mib, &lanes.0);
        let want = low_water_want_mib(
            total_mib,
            free_mib,
            i64::from(st.disk_free_target_pct),
            need(disks_mib, largest_mib),
            need(disks_mib + default_mib, largest_mib.max(default_mib)),
            evictable_mib,
        );
        low.extend(want.map(|want_free_mib| (id, want_free_mib)));
    }
    Ok(low)
}

/// One pass of the background loop: every node that is low on room evicts saved stopped
/// disks until it is back at the target, all nodes at the same time.
pub async fn keep_groups_above_low_water(st: &ControlState) {
    let low = match nodes_low_on_room(st).await {
        Ok(low) => low,
        Err(e) => return warn!("low-water check: {e:#}"),
    };
    let mut passes = JoinSet::new();
    for (node_id, want_free_mib) in low {
        let st = st.clone();
        passes.spawn(async move {
            let room = Room { free_mib: want_free_mib, all_or_nothing: true };
            if let Err(e) = make_room(&st, &node_id, room, None).await {
                warn!(%node_id, "low-water eviction failed: {e:#}");
            }
        });
    }
    passes.join_all().await;
}

/// Starts the loop that keeps `disk_free_target_pct` of every volume group free, unless the target
/// is zero.
pub fn spawn_low_water_loop(st: ControlState) -> Option<JoinHandle<()>> {
    if st.disk_free_target_pct == 0 {
        return None;
    }
    Some(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(LOW_WATER_PERIOD);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            keep_groups_above_low_water(&st).await;
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_background_loop_aims_at_room_for_a_start_and_leaves_disks_it_cannot_help_with() {
        let gib = 1024;
        // Nothing runs in a group of 2,000 GiB; a Start of 60 GiB needs 181 GiB, 10% is 200 GiB.
        let want = |free_gib: i64, evictable_gib: i64| low_water_want_mib(2000 * gib, free_gib * gib, 10, 0, 181 * gib, evictable_gib * gib);
        assert_eq!(want(200, 50), None, "at the target");
        assert_eq!(want(199, 50), Some(200 * gib));
        // 10% cannot be reached, room for that Start can: that much is worth evicting for.
        assert_eq!(want(150, 40), Some(181 * gib));
        // Neither can be reached: every warm disk stays.
        assert_eq!(want(150, 30), None);
        assert_eq!(want(150, 0), None);
        // A group one Sandbox nearly fills: 68 GiB, a `small` running needs 61 of it, and 10%
        // beyond that is 67.8 GiB. With 63 GiB free and 4 GiB of disks to evict that cannot be
        // had, so none is evicted; with a GiB more it can.
        let tight = |free_gib: i64, evictable_gib: i64| low_water_want_mib(68 * gib, free_gib * gib, 10, 61 * gib, 241 * gib, evictable_gib * gib);
        assert_eq!(tight(63, 4), None);
        assert_eq!(tight(64, 4), Some(61 * gib + 68 * gib * 10 / 100));
        // A small group with nothing running and a percentage that can be met.
        assert_eq!(low_water_want_mib(68 * gib, 59 * gib, 89, 0, 181 * gib, 4 * gib), Some(68 * gib * 89 / 100));
    }

    #[test]
    fn the_vcpu_limit_is_the_ratio_times_the_threads_rounded_down() {
        assert_eq!(vcpu_limit(16, 2.0), 32);
        assert_eq!(vcpu_limit(16, 1.0), 16);
        assert_eq!(vcpu_limit(3, 1.5), 4);
        assert_eq!(vcpu_limit(16, 3.0), 48);
    }

    const RP: Uuid = Uuid::from_u128(0xA);

    /// A Stopped Sandbox saved as `RP`, whose unwritten disk the node it stopped on reports.
    fn saved(n: u128) -> LocalDisk {
        LocalDisk {
            sandbox_id: Uuid::from_u128(n),
            state: "Stopped".into(),
            on_owner: true,
            open_activation: false,
            save_status: "current".into(),
            ahead_of_storage: false,
            quarantined_copy_undecided: false,
            restore_point_id: Some(RP),
            authoritative_epoch: 1,
            reported_epoch: 1,
            reported_generation: 3,
            reported_restore_point_id: Some(RP),
            reported_dirty: false,
            last_used_at: DateTime::from_timestamp(1_000 + n as i64, 0),
        }
    }

    #[test]
    fn a_saved_stopped_disk_is_evictable_and_named_as_the_node_reported_it() {
        assert_eq!(
            evictable(&saved(1)),
            Ok(EvictableDisk {
                sandbox_id: Uuid::from_u128(1),
                cluster_epoch: 1,
                generation: 3,
                restore_point_id: RP,
            })
        );
    }

    #[test]
    fn every_reason_to_keep_a_disk_is_one() {
        let kept = |change: fn(&mut LocalDisk)| {
            let mut d = saved(1);
            change(&mut d);
            evictable(&d).unwrap_err()
        };
        for state in ["Starting", "Running", "Stopping", "Deleted"] {
            let mut d = saved(1);
            d.state = state.into();
            assert_eq!(evictable(&d), Err(Keep::NotStopped), "{state}");
        }
        // A Lost Sandbox's disk is kept while it is newer than storage, written, or of another
        // restore point; the clean copy of its committed restore point is a cache like any.
        let lost = |change: fn(&mut LocalDisk)| {
            let mut d = saved(1);
            d.state = "Lost".into();
            change(&mut d);
            evictable(&d)
        };
        assert!(lost(|_| {}).is_ok());
        assert_eq!(lost(|d| d.ahead_of_storage = true), Err(Keep::AheadOfStorage));
        assert_eq!(lost(|d| d.reported_dirty = true), Err(Keep::WrittenSinceSave));
        assert_eq!(lost(|d| d.reported_restore_point_id = Some(Uuid::from_u128(0xB))), Err(Keep::OtherRestorePoint));
        assert_eq!(kept(|d| d.on_owner = false), Keep::OwnedElsewhere);
        assert_eq!(kept(|d| d.open_activation = true), Keep::InUse);
        assert_eq!(kept(|d| d.save_status = "saving".into()), Keep::SaveNotCurrent);
        assert_eq!(kept(|d| d.save_status = "failed".into()), Keep::SaveNotCurrent);
        assert_eq!(kept(|d| d.ahead_of_storage = true), Keep::AheadOfStorage);
        assert_eq!(kept(|d| d.quarantined_copy_undecided = true), Keep::QuarantinedCopyUndecided);
        assert_eq!(kept(|d| d.restore_point_id = None), Keep::NoRestorePoint);
        // Another generation (Starts tried since) is the same disk; another epoch never.
        for generation in [2, 4] {
            let mut d = saved(1);
            d.reported_generation = generation;
            assert!(evictable(&d).is_ok());
        }
        assert_eq!(kept(|d| d.reported_epoch = 2), Keep::OtherEpoch);
        assert_eq!(kept(|d| d.reported_restore_point_id = Some(Uuid::from_u128(0xB))), Keep::OtherRestorePoint);
        assert_eq!(kept(|d| d.reported_restore_point_id = None), Keep::OtherRestorePoint);
        assert_eq!(kept(|d| d.reported_dirty = true), Keep::WrittenSinceSave);
    }

    #[test]
    fn victims_are_the_evictable_disks_least_recently_used_first() {
        let ids = |victims: Vec<EvictableDisk>| -> Vec<u128> {
            victims.iter().map(|v| v.sandbox_id.as_u128()).collect()
        };
        let mut unsaved = saved(2);
        unsaved.ahead_of_storage = true;
        // Given in any order: 1 stopped first, 4 last; 2 is not a cache.
        let disks = vec![saved(4), unsaved, saved(1), saved(3)];
        assert_eq!(ids(pick_victims(disks.clone(), None)), [1, 3, 4]);
        // The Sandbox being started keeps its own disk.
        assert_eq!(ids(pick_victims(disks, Some(Uuid::from_u128(1)))), [3, 4]);

        // The same instant: by id, so two requests name the same order.
        let mut tie = saved(9);
        tie.last_used_at = saved(5).last_used_at;
        assert_eq!(ids(pick_victims(vec![tie, saved(5)], None)), [5, 9]);

        // A Lost Sandbox's clean copy goes after every ordinary one, however long ago it ran.
        let mut lost = saved(0);
        lost.state = "Lost".into();
        assert_eq!(ids(pick_victims(vec![saved(7), lost, saved(6)], None)), [6, 7, 0]);

        // All of them are named, however many: the node decides how many go.
        let many: Vec<LocalDisk> = (1..=200).rev().map(saved).collect();
        assert_eq!(ids(pick_victims(many, None)), (1..=200).collect::<Vec<u128>>());
    }

    #[test]
    fn a_node_holds_the_saved_disk_only_unwritten_and_of_the_restore_point() {
        let id = Uuid::from_u128(7);
        let entry = |cluster_epoch, generation, local_dirty| CachedSandboxEntry {
            sandbox_id: id,
            cluster_epoch,
            generation,
            restore_point_id: Some(RP),
            local_dirty,
            kept_mib: 0,
        };
        assert!(holds_saved_disk(&[entry(1, 3, false)], id, 1, Some(RP)));
        assert!(!holds_saved_disk(&[entry(1, 3, true)], id, 1, Some(RP)));
        // Whatever Starts were tried since: the restore point says what the disk is.
        assert!(holds_saved_disk(&[entry(1, 2, false)], id, 1, Some(RP)));
        assert!(!holds_saved_disk(&[entry(2, 3, false)], id, 1, Some(RP)));
        assert!(!holds_saved_disk(&[entry(1, 3, false)], id, 1, Some(Uuid::from_u128(0xB))));
        assert!(!holds_saved_disk(&[entry(1, 3, false)], id, 1, None));
        let unsaved = CachedSandboxEntry { restore_point_id: None, ..entry(1, 3, false) };
        assert!(!holds_saved_disk(&[unsaved], id, 1, None));
        assert!(!holds_saved_disk(&[entry(1, 3, false)], Uuid::from_u128(8), 1, Some(RP)));
        assert!(!holds_saved_disk(&[], id, 1, Some(RP)));
    }
}
