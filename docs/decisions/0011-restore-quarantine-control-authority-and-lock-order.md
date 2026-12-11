# ADR 0011: Quarantine after a restore (no automatic reuse of local disks), `(epoch, generation)` decided by Control, an operator-only rebuild, and one total lock order

- **Status:** Accepted (supersedes ADR 0010's post-restore provenance-based local-disk reuse, node high-water-mark feedback, and live restore-barrier endpoints)
- **Superseded in part by:** [ADR 0012](0012-postgres-is-the-only-control-state.md) (Decision 3, the operator-only rebuild and the S3 watermarks: a database restore is a PostgreSQL restore and `mark-restored`; the recovery outbox of Decision 4's Tier 9 is gone), [ADR 0025](0025-local-disks-and-captures.md) (the thin-pool storage of Decision 1) and [ADR 0016](0016-capacity-eviction-idle-stop-disk-limits.md) (a Stopped Sandbox boots from its saved local disk; still never across a restore). What Control does with each local disk a node reports is the table of [ADR 0025](0025-local-disks-and-captures.md), point 9.
- **Date:** 2026-12-01

## 1. Context: why the restore approach changed

Between `25541cc` and `de7c7aa`, nine two-part review rounds (blind and regression) found defects rated P0, the most severe, and P1, the next; section 2 lists them. Nearly all of those that recurred were in three areas of the restore subsystem:

1. Automatic adoption of local dirty disks after a PostgreSQL restore, with provenance heuristics that ran per heartbeat (`prev_restore_point_id`, `pre_restore_generation`, rollback and escalation of conflicts between nodes).
2. Numbers that nodes report (`observed_cluster_epoch`, `journal_high_water_marks`, `cached_sandboxes.generation`) driving Control's epochs, generations, or restore barriers. This was forced because node journals compared a plain `generation` and not `(epoch, generation)`.
3. Restore and rebuild logic running live inside HTTP handlers and heartbeats, next to normal traffic, without one total lock order proved by tests of concurrent interleavings.

The practice this project followed was to reassess the design and simplify it when more than three reviews keep finding concrete bugs in one area. Decisions 1–4 remove these classes of bugs by removing the mechanisms that produced them.

## 2. Inventory of every P0 and P1 since `25541cc`, grouped by root cause

Legend:

- An ID such as `R6 Blind P0-1` is the review round (`R1` to `R9`), its part (`Blind`, the blind review, or `Reg`, the regression review), the defect's rating and its number in that part; section 3 leaves the part out. The review records are not published.
- Removed by D1–D4: Decisions 1–4 delete the entire mechanism or code path.
- Already fixed: an ordinary lifecycle, upload-link or replay bug that is already fixed and regression-tested.
- Still needs protection: the defect survives Decisions 1–4 and requires an explicit guard or fix in this pass.

### Group A: automatic reuse of local disks after a restore, and provenance heuristics (7 P0, 7 P1)

| Round / ID | Defect summary | Disposition and how |
|---|---|---|
| R1 Blind P0-1 | Sidecar overwritten before commit + dirty disk purged on `restore_point_id` mismatch | Removed by D1: no automatic local-disk reuse; every local disk at restore is renamed into durable quarantine and never auto-purged or auto-booted. |
| R1 Blind P0-2 / R1 Reg P1-1 | Order-dependent two-node dirty-disk conflict quarantine purged lower-gen disk | Removed by D1: every node's local disk at restore is independently quarantined under its own durable ID; no streaming adoption or conflict ranking. |
| R2 Blind P0-2 / R2 Reg P1-1 | Multi-hop ahead-of-DB clean disk (`local_dirty=false`) purged instead of quarantined | Removed by D1: all non-Deleted local disks present at restore (clean or dirty, 1-hop or multi-hop) are quarantined unconditionally. |
| R3 Blind P0-2 | Cold `Start` scheduled onto node with quarantined disk `lvremove`d the quarantined LV | Removed by D1: quarantined LVs are renamed to `<lv_prefix>_quar_<qid_short>` with separate `<state_dir>/quarantine/<qid>.json`, disjoint from `<lv_prefix>_sbx_<short>`. |
| R5 Blind P0-1 | 1-hop dirty disk adopted while another node held strictly newer multi-hop dirty disk | Removed by D1: no automatic adoption; all disks quarantined for explicit operator Promote or Discard. |
| R6 Blind P0-1 | Multi-hop `provenance_mismatch_dirty_disk` did not block `Start` on another node, which caused a silent rollback | Removed by D1: every Sandbox cold-restores from rebuilt off-server state (`restored_from_backup_at` surfaced explicitly); local disks remain safely quarantined. |
| R9 Blind P0-1 | `pre_restore_generation` inflated by failed Starts or node high-water marks caused LV purge / silent rollback | Removed by D1 & D2: `pre_restore_generation`, provenance matching, and node high-water-mark feedback are deleted completely. |
| R2 Blind P1-4 | `promote_snapshot_to_pub_locked` froze `prev_restore_point_id` across Live Snapshots | Removed by D1: `prev_restore_point_id` provenance tracking is deleted. |
| R4 Blind P1-4 | Multi-node conflict left tentative first-reporter adoption on `sandboxes` | Removed by D1: no tentative adoption. |
| R5 Blind P1-1 | `normalize_state_for_restore_barrier_tx` skipped `Stopped(local_ahead_of_s3=true)` | Removed by D1: rebuild resets `local_ahead_of_s3 = false` and cold-restores every Sandbox from off-server storage. |
| R6 Blind P1-2 | `stop_sandbox_inner` failure paths overwrote `CacheSidecar.prev_restore_point_id` | Removed by D1: `prev_restore_point_id` deleted from sidecar/protocol. |
| R9 Reg P1-1 | `reconciling_after_restore` true at `epoch == 1` + unbounded `cached_sandboxes.generation` | Removed by D1 & D2: `reconciling_after_restore` and node-driven generation bumps deleted. |
| R1 Blind P0-3 | Live barrier left stale open `activations`, bypassing post-restore disk checks | Removed by D1 & D3: live barrier endpoints deleted; `--rebuild-db-from-recovery` closes all open activations before barrier. |

### Group B: epochs and generations reported by nodes, and fencing by a plain generation (3 P0, 4 P1)

| Round / ID | Defect summary | Disposition and how |
|---|---|---|
| R2 Blind P0-1 | `i64::MAX` in `SandboxJournal.highest_generation` overflowed `authoritative_generation + 1` | Removed by D2: Control never reads or applies `journal_high_water_marks` from nodes; journals compare `(epoch, generation)` pairs. |
| R8 Blind P0-1 | Compromised node sending `observed_cluster_epoch = i64::MAX - 2` bricked entire cluster | Removed by D2 & D3: Control never advances `cluster_epoch` from a node heartbeat; a node reporting a newer epoch is refused locally (`409`) with no cluster-wide effect. |
| R8 Blind P0-2 | Compromised node sending steady-state `journal_high_water_marks` killed honest peers' VMs | Removed by D2: `journal_high_water_marks` removed from Control entirely; a node report can only cause refusals on that node. |
| R1 Blind P1-4 | New node after `cluster_epoch > 1` received `Start` before restore-fence handshake | Already fixed & protected by D2: scheduler requires `barrier_cleared_epoch >= cluster_epoch`; `(epoch, generation)` pair fencing enforced on node. |
| R4 Blind P1-6 | Pre-restore `Start` didn't re-check cluster fence immediately before `systemd-run` | Already fixed (`start_sandbox_inner` re-checks cluster fence right before `create_tap`/`systemd-run`). |
| R6 Blind P1-4 | `snapshot_sandbox_inner` omitted fence check inside `sandbox_lock` & before `pub_lv` promotion | Already fixed (`verify_rpc_cluster_fence` checked inside both lock blocks). |
| R6 Blind P1-5 | Torn read of `(observed_cluster_epoch, observed_barrier_token)` in `verify_rpc_cluster_fence` | Already fixed (atomic lock around `(epoch, token, acked_token)`). |

### Group C: restore entry points other than the CLI, and watermark detection of a stale database (1 P0, 5 P1)

| Round / ID | Defect summary | Disposition and how |
|---|---|---|
| R8 Blind P0-3 | Heartbeat auto-bump skipped `backups/recovery/records/` replay, which caused split-brain and resurrection | Removed by D3: heartbeat auto-bump deleted; restore happens only through operator CLI `--rebuild-db-from-recovery`. |
| R4 Blind P1-3 | Heartbeat auto-bump didn't advance outbox `seq` or write fence marker | Removed by D3: heartbeat auto-bump deleted. |
| R6 Blind P1-1 | `--post-restore-barrier` / `POST /internal/v1/cluster/restore-barrier` skipped recovery replay | Removed by D3: both `--post-restore-barrier` and `POST /internal/v1/cluster/restore-barrier` deleted; restore is strictly `--rebuild-db-from-recovery`. |
| R9 Blind P1-1 | Best-effort S3 fence marker write after `tx.commit()` broke stale-DB verification | Still needs protection (fixed by D2 & D3): `--rebuild-db-from-recovery` writes an authenticated AEAD-sealed fence marker off-server before committing/issuing anything under the new epoch and fails closed on write error. |
| R9 Blind P1-2 | Startup stale-DB check silently swallowed `s3_max_fence_and_record_seq` errors | Still needs protection (fixed by D3): Control startup fails closed (`?`) if `backups_store` watermarks cannot be read/authenticated; periodic runtime checks refuse lifecycle actions and alert when DB falls behind. |
| R9 Blind P1-3 | Node heartbeat loop killed post-barrier VMs on delayed `restore_barrier_active: true` response | Still needs protection: remove `|| ans.restore_barrier_active`; node stops VMs only for an unacknowledged `(cluster_epoch, barrier_token)` fence. |

### Group D: PostgreSQL lock ordering and deadlocks (`40P01`) (0 P0, 6 P1)

| Round / ID | Defect summary | Disposition and how |
|---|---|---|
| R2 Blind P1-1 | Two transactions took the same two locks in opposite orders in `normalize_state_for_restore_barrier_tx` / `enter_post_restore_barrier` | Removed by D3 & D4: live barrier endpoint deleted; one total Control lock order enforced and tested. |
| R3 Blind P1-2 | Lock-order inversion between `api_node_heartbeat` (`node_registered`) and Stop/Snapshot commits | Already fixed & proved by D4: `RECOVERY_SEQ_ADVISORY_LOCK_ID` always acquired strictly last; verified by concurrent-interleaving tests. |
| R5 Blind P1-4 | Unordered `nodes` lock in `spawn_heartbeat_sweeper` | Already fixed & proved by D4: `ORDER BY id ASC FOR NO KEY UPDATE`. |
| R7 Blind P1-1 | `rebuild_db_from_recovery_records` locked advisory lock before entity tables | Removed by D3 & D4: rebuild is offline operator CLI + exclusive `CLUSTER_REBUILD_LOCK_ID`. |
| R8 Blind P1-1 | `nodes FOR UPDATE` deadlocked with FK `FOR KEY SHARE` from `executions` / `ssh_revocations` | Already fixed & proved by D4: all `nodes` locks use `FOR NO KEY UPDATE`; proved by concurrent `heartbeat`/`sweeper` vs `exec`/`ssh-access`/`delete` interleaving tests. |
| R8 Blind P1-2 | `flush_recovery_outbox_record` locked `recovery_outbox` before entity rows | Already fixed & proved by D4: target entity locked before `UPDATE recovery_outbox`; bulk self-heal updates in `flush_all_pending_recovery_outbox` also ordered `ORDER BY id ASC FOR [NO KEY] UPDATE SKIP LOCKED` (R9 P2-1). |

### Group E: recovery replay and outbox durability (3 P0, 4 P1)

| Round / ID | Defect summary | Disposition and how |
|---|---|---|
| R1 Blind P0-4 | `rebuild_db_from_recovery_records` used `ON CONFLICT DO NOTHING` on `packs`/`allocated_manifests` | Already fixed (`ON CONFLICT DO UPDATE` restores committed pack/manifest metadata). |
| R2 Blind P0-3 | Rebuild on top of a DB backup ahead of `backups_store` rewound `sandboxes.restore_point_id` | Already fixed (generation-guarded `CASE` prevents rewinding newer DB restore point). |
| R3 Blind P0-1 | Cloned Sandboxes inherited source snapshot's `generation >= 2`, shadowing gen=1 Stops on rebuild | Already fixed (`sandbox_cloned` uses `authoritative_generation = 0`). |
| R1 Blind P1-5 | `rebuild_db_from_recovery_records` crashed on duplicate `recovery_outbox.seq` PK | Already fixed (handles existing `seq` without crashing + monotonic `setval`). |
| R1 Blind P1-6 | Non-atomic `flushed_at` vs durability side-effects wedged `DeletePending` / `not_yet_recoverable` | Already fixed (same-tx side-effects + self-heal in flusher). |
| R6 Blind P1-3 | `api_fence_confirm` ignored `node_fenced` flush failure; `Start` didn't gate failover on durability | Already fixed (`recovery_record_written` reported; idempotent retry; `Start` gates on durable fence). |
| R7 Blind P1-2 | `api_fence_confirm` lifted barrier before `node_fenced` flushed; `sbx.node_id = NULL` bypassed guard | Already fixed (barrier lifts only after `node_fenced` flush; unconditional check in `Start`). |

### Group F: ordinary lifecycle, upload-link, GC and node-local bugs (0 P0, 12 P1)

| Round / ID | Defect summary | Disposition and how |
|---|---|---|
| R1 Blind P1-1 | `api_presign_upload_batch` lacked `(sandbox_id, generation, op_id)` binding & broke >1 GiB Snapshots | Already fixed. |
| R1 Blind P1-2 | `target_manifest_put` 300s TTL < 600s RPC timeout with no refresh | Already fixed (`/internal/v1/uploads/presign-manifest`). |
| R1 Blind P1-3 | Deleted-sandbox LV purge wedged when `journal > sidecar` | Already fixed (`max_generation = i64::MAX` / pair fencing). |
| R2 Blind P1-2 | Presigned refill failed near `max_objects` or when `ttl == 30` | Already fixed (tail clamp + `60..=3600` TTL clamp). |
| R2 Blind P1-3 | Sequential `HEAD` in `verify_pack_objects` exceeded 60s `Stopping` grace | Already fixed (16-way parallel HEAD + `-60` grace). |
| R2 Blind P1-5 | `local_ahead_of_s3` wedged after lost Start RPC response + VM exit | Already fixed (`GREATEST` on `local_ahead_generation`). |
| R3 Blind P1-1 | `api_gc_run` `READ COMMITTED` race with concurrent outbox enqueue | Already fixed (advisory-lock outbox recheck inside claim tx). |
| R3 Blind P1-3 | `api_delete_sandbox` sent `max_generation: None`, defeating tombstone | Already fixed (`tombstone_generation` became an `(epoch, gen)` pair tombstone). |
| R3 Blind P1-4 | `vm.pause`/`vm.resume` stop failure left frozen VM reported `Running` | Already fixed (writes `Stopping` journal on `!stopped`). |
| R4 Blind P1-1 | `mark_stop_failed` clobbered Stopped/Deleted Sandboxes at same gen | Already fixed (`Stopping + op_id` guard). |
| R4 Blind P1-2 | Partial LV delete removed main LV when `pub_lv` removal failed | Already fixed (short-circuit `remove_lv(&pub_lv) && remove_lv(&lv_name)` + `list_sidecars_strict` checks both). |
| R4 Blind P1-5 | Pre-dispatch Start gate left `activations(Starting)` open 6m if node went unreachable | Already fixed (`revert_starting` on 0-row gate). |
| R5 Blind P1-2 | `start_sandbox_core` committed `Running` when `UPDATE sandboxes` matched 0 rows | Already fixed (rolls back `ctx`). |
| R5 Blind P1-3 | `revert_starting` missed `Lost` Sandboxes marked by sweeper before dispatch | Already fixed (`IN ('Starting', 'Lost')`). |
| R5 Blind P1-5 | Heartbeat ignored node-reported `phase == "Stopping"` when `db_phase == "Running"` | Already fixed. |
| R7 Blind P1-3 | Cross-host wall-clock skew broke presigned link expiry/refresh | Already fixed (monotonic `Instant` + `ttl_secs` anchored at `rpc_received_at`). |
| R9 Blind P1-4 | Fenced-node cleanup sent `max_generation = c.generation`, leaking LVs when `journal > sidecar` | Still needs protection: fenced-node purge sends `(i64::MAX, i64::MAX)` (unconditional purge). |

## 3. Which test would have caught each past P0

| Past P0 | Status under D1–D4 | Test that catches it |
|---|---|---|
| R1 P0-1 (unflushed Stop sidecar purge) | Removed by D1 | Crash/restore drill where Stop fails after upload, DB rebuilds, node reconnects. Assert: local disk is renamed into durable quarantine LV (never `lvremove`d) and Sandbox cold-restores with `restored_from_backup_at != null`. |
| R1 P0-2 (order-dependent 2-node conflict) | Removed by D1 | 2-node post-restore test replayed in both heartbeat orders (`node-1` then `node-2`, and `node-2` then `node-1`). Assert: identical `quarantined_disks` set and identical `sandboxes` state. |
| R1 P0-3 (stale open activation after restore) | Removed by D1 & D3 | Start VM. Then run `--rebuild-db-from-recovery`. Assert: `SELECT count(*) FROM activations WHERE ended_at IS NULL` == `0`. |
| R1 P0-4 (`ON CONFLICT DO NOTHING` on packs/manifests) | Kept & tested | Rebuild on top of older DB containing pre-allocated uncommitted pack/manifest rows. Assert: `packs.committed_at IS NOT NULL`, `allocated_manifests.committed_at IS NOT NULL`, and GC preserves live manifest. |
| R2 P0-1 (`i64::MAX` journal overflow) | Removed by D2 | Delete Sandbox (writes tombstone). Then rebuild DB. Then Start Sandbox. Assert: `(epoch_new, 1)` boots cleanly without overflow. |
| R2 P0-2 (multi-hop clean disk purged) | Removed by D1 | Stop twice during `backups_store` outage. Then rebuild DB. Then node reconnects. Assert: disk is quarantined under durable quarantine ID, never `lvremove`d. |
| R2 P0-3 (rebuild rewinds DB ahead of S3) | Kept & tested | Stop with `backups_store` outage (DB at RP2, S3 at RP1). Then run `--rebuild-db-from-recovery` on existing DB. Assert: `sandboxes.restore_point_id == RP2`. |
| R3 P0-1 (cloned Sandbox gen shadowed on rebuild) | Kept & tested | Run source Sandbox to gen 3. Then Snapshot. Then Clone B. Then Start/Stop B (gen 1). Then rebuild into empty DB. Assert: B keeps its own gen-1 Stop restore point. |
| R3 P0-2 (cold Start `lvremove`s quarantined LV) | Removed by D1 | Restore. Then quarantine `S` on `node-1`. Then cold-Start `S` on the same `node-1`. Assert: fresh `<lv_prefix>_sbx_<short>` boots and `<lv_prefix>_quar_<qid_short>` remains intact bit-for-bit. |
| R5 P0-1 (1-hop adopted over multi-hop) | Removed by D1 | 2-node restore with 1-hop disk on `node-1` and multi-hop disk on `node-2`. Assert: both disks are quarantined with no auto-adoption. |
| R6 P0-1 (multi-hop quarantine allows silent rollback) | Removed by D1 | Restore. Then `Start(S)` cold-restores from off-server storage with explicit `restored_from_backup_at` while every local disk stays quarantined until operator Promote/Discard. |
| R8 P0-1 (`observed_cluster_epoch = i64::MAX - 2` bricks cluster) | Removed by D2 & D3 | Compromised node heartbeats with `observed_cluster_epoch = i64::MAX - 2` and `cluster_epoch + 1`. Assert: only that node gets `409/400`, `cluster_epoch` is unchanged, honest peer VMs stay Running. |
| R8 P0-2 (steady-state high-water mark kills honest peer VM) | Removed by D2 | `S` Running on `node-1`; `node-2` sends arbitrary generation report. Assert: `S.authoritative_generation` unchanged and `node-1` receives no stop commands. |
| R8 P0-3 (heartbeat auto-bump skips replay) | Removed by D3 | Restore stale DB behind S3 watermark. Assert: Control detects behind-watermark from S3 (not heartbeat), refuses Start/Stop/Snapshot/Delete (`503`), and never auto-bumps from node heartbeats. |
| R9 P0-1 (`pre_restore_generation` inflation purges/rolls back) | Removed by D1 & D2 | Failed Start bumps gen. Then rebuild. Then node reconnects. Assert: local disk is quarantined (never purged) and cold Start boots cleanly at `(epoch_new, 1)`. |

## 4. Architecture of Decisions 1–4

### Decision 1: no automatic reuse of local disks after a restore; durable quarantine, promote or discard, and capacity accounting

1. **The rebuilt state is authoritative.** `--rebuild-db-from-recovery` marks every non-Deleted Sandbox `state = 'Lost'`, `recovery_state = 'rollback_to_restore_point'`, `node_id = NULL`, `local_ahead_of_s3 = false`, `local_ahead_generation = NULL`, `authoritative_generation = 0` (under the new `cluster_epoch`). So its next `Start` always cold-restores from off-server storage and shows `restored_from_backup_at` (`"restored to <time>"`).
2. **No exact-match cache reuse for now.** A cold restore always materializes from off-server storage. `expected_cache_generation = None`, except for a steady-state `local_ahead_of_s3` on the owning node after a failed Stop upload, and never across a restore. *Superseded by [ADR 0016](0016-capacity-eviction-idle-stop-disk-limits.md): a Stopped Sandbox boots from its saved local disk when the node's own record says it is the unwritten copy of exactly the restore point, of the current epoch. "Never across a restore" still holds.*
3. **Durable quarantine identity.**
   - When `ortam-node` observes a new restore fence `(cluster_epoch, barrier_token)`, it:
     1. Persists the new fence to `cluster_epoch.json`, so that it refuses delayed RPCs.
     2. Stops every running VM (`stop_systemd_unit` + `delete_tap`) and removes `vms/*.json`.
     3. For every local Sandbox LV (`<lv_prefix>_sbx_<short>`) present on disk, with or without a sidecar:
        - Generates a unique `quarantine_id = Uuid::new_v4()`. The step is idempotent if the disk is already quarantined, and it never quarantines an existing `_quar_` LV again.
        - Renames `<lv_prefix>_sbx_<short>` → `<lv_prefix>_quar_<qid_short>` (`lvrename`), removes any transient `<lv_prefix>_pub_<short>` and `<state_dir>/cache/<sandbox_id>.json`, and atomically writes `<state_dir>/quarantine/<quarantine_id>.json` (`QuarantinedDiskSidecar`: `quarantine_id`, `sandbox_id`, `lv_name`, `size_bytes`, `restore_epoch`, `source_epoch`, `source_generation`, `restore_point_id`, `base_version`, `created_at`).
        - `_quar_` LVs are in their own namespace. So they survive node restarts, repeated restores, cache eviction, and cold restores of the same Sandbox onto the same node.
     4. Writes `acked_barrier_token = Some(barrier_token)` and reports `quarantined_disks` in its heartbeat.
   - Control records every reported quarantined disk in `quarantined_disks`. If `sandboxes.state == 'Deleted'`, it issues `discard_quarantine_ids`, so that the disks of Deleted Sandboxes are still purged. A tombstone always wins.
4. **Operator commands.**
   - **List and status:** `GET /v1/quarantined-disks`, `GET /v1/sandboxes/{id}` (includes `restored_from_backup_at` and `quarantined_disks: [...]`), and `GET /v1/cluster/status` (includes `quarantined_disks` and the quarantined MiB per node).
   - **Promote (`POST /v1/quarantined-disks/{id}/promote`):**
     - Control refuses (`409`) if `restore_barrier_active`, if `db_behind_watermark`, if the Sandbox is `Deleted` (a tombstone always wins), if the Sandbox has an open activation or is `Running`/`Starting`/`Stopping`, or if the owning node is offline or fenced.
     - Control reserves a fencing `activations` row (`phase = 'Promoting'`, bumping `(cluster_epoch, generation)`), so that no concurrent Start, Stop, Delete or Promote can race with it.
     - Control allocates a new pack and manifest with Decision 3 create-only presigned PUT links and sends `POST /internal/v1/quarantine/promote` to the owning node. The node snapshots `<lv_prefix>_quar_<qid_short>` and uploads a full or delta pack and the sealed manifest. It never changes the quarantined LV.
     - Control independently verifies all pack objects and the manifest. It commits the new `restore_point` onto `sandboxes` (`state = 'Stopped', local_ahead_of_s3 = false, restored_from_backup_at = NULL`), marks `quarantined_disks.status = 'promoted'`, and enqueues a `sandbox_stopped` recovery record in the same transaction. It then flushes to `backups_store` (`save_status = 'current'` vs `'not_yet_recoverable'`). A crash at any step leaves the quarantined LV untouched, and a retry is safe.
   - **Discard (`DELETE /v1/quarantined-disks/{id}`):**
     - Control marks `quarantined_disks.status = 'discarding'`. It orders the node to `lvremove <lv_prefix>_quar_<qid_short>` and to remove `quarantine/<id>.json`: synchronously if the node is online, and idempotently through the heartbeat's `discard_quarantine_ids`. It marks `'discarded'` once the removal is confirmed, which releases the reserved capacity.
5. **Atomic capacity reservation and headroom for thin pool metadata.**
   - `nodes` tracks `total_disk_mib`, `free_disk_mib`, `quarantined_disk_mib`, `reserved_disk_mib`, and `tmeta_used_pct` (reported by `ortam-node` from the `lvs` fields `data_percent` and `metadata_percent`).
   - Inside the atomic transaction of `start_sandbox_core`, which holds `nodes ORDER BY id ASC FOR NO KEY UPDATE`, Control:
     - Enforces three limits, and fails visibly with `507 Insufficient Storage` when space or metadata headroom runs out:
       - strict `1.0×` virtual capacity (`live_reserved_mib + quarantined_disk_mib + need_disk_mib <= total_disk_mib`);
       - physical free space minus the cold restores that are in flight in `Starting` (`free_disk_mib - starting_reserved_mib >= need_disk_mib`);
       - fail-closed headroom for thin pool metadata (`tmeta_used_pct < 80.0`).
     - Atomically records `activations.reserved_disk_mib = need_disk_mib`. The reservation is kept across `Starting`, `Running`, and `Stopping` until the activation ends (Stop, Delete, VM exit, timeout, or fence). It is recomputed directly from the open `activations` under the Tier 2 node locks, so reservations cannot drift or leak.
     - Never silently reclaims quarantined disks. The operator must `DELETE /v1/quarantined-disks/{id}` or add capacity.
   - This replaces `"pool can never fill"` in `docs/contract.md:169`.

### Decision 2: Control alone decides epochs and generations (`(epoch, generation)` pairs)

- `SandboxJournal` stores `(highest_epoch, highest_generation)` and `(ended_epoch, ended_generation)` alongside `(active_epoch, active_generation)`.
- Every node RPC (`Start`, `Stop`, `Snapshot`, `Delete`, `Exec`) carries `cluster_epoch` and `generation`. The node compares `(req_epoch, req_gen)` lexicographically against `(highest_epoch, highest_generation)` and `(ended_epoch, ended_generation)`.
- Because `(epoch_new > epoch_old, 1) > (epoch_old, any_gen)`, a rebuilt Control starts at `(new_epoch, 1)` and is never refused by stale journals from before the restore. Control needs no generation or high-water-mark numbers from nodes.
- Each rebuild writes an authenticated AEAD-sealed fence marker (`backups/recovery/fences/epoch-<epoch>-<token>.fence.enc`, sealed with `MasterKeyring` and the AAD `"ortam:recovery_fence:v1"`) before it commits `cluster_state` or issues anything under `new_epoch`.
- An interrupted or repeated rebuild computes `new_epoch = max(db_epoch, max_auth_s3_fence_epoch) + 1`, writes the authenticated fence marker first, and then commits PostgreSQL. That is always safe and monotonic.
- A node's report can only reject or refuse work on that node, never on another node or the cluster.

### Decision 3: restore only through the operator's rebuild CLI, and detection by authenticated S3 watermarks

- Deleted: `--post-restore-barrier`, `POST /internal/v1/cluster/restore-barrier`, and the heartbeat auto-bump.
- **Authenticated watermarks.** Control reads authenticated fence markers (`backups/recovery/fences/*.fence.enc`, verified by `MasterKeyring`) and authenticated recovery records (`backups/recovery/records/*.rec.enc`, verified by `MasterKeyring`, or by a key and manifest check on the watermark record). From them it computes `(s3_max_fence_epoch, s3_max_record_seq)`.
- **Startup check (fails closed).** On startup, Control must reach `backups_store` and verify the watermarks before it opens its HTTP listener. If `backups_store` is unreachable at startup, Control refuses to start: it exits non-zero with an explicit alert. If `s3_max_fence_epoch > db_cluster_epoch` OR `s3_max_record_seq > db_max_seq`, Control refuses to serve lifecycle actions and sets `db_behind_watermark = true`; the alternative is that the operator runs `--rebuild-db-from-recovery`.
- **Periodic runtime check (detection window: `5 seconds` by default, configurable with `--watermark-poll-secs`):**
  - A background task checks `(s3_max_fence_epoch, s3_max_record_seq)` against the database's `(cluster_epoch, COALESCE(MAX(seq), 0))` every `5s`.
  - **How pending outbox rows count.** Unflushed rows in `recovery_outbox` already have a `seq` assigned in PostgreSQL. So `db_max_seq = COALESCE(MAX(seq), 0)` is always `>= s3_max_record_seq` for an up-to-date Control. Only a stale or restored database, or an older Control fenced by a newer rebuild, can have `s3_max_fence_epoch > db_cluster_epoch` OR `s3_max_record_seq > db_max_seq`.
  - When the database is behind, Control sets the atomic `db_behind_watermark = true`, logs an ERROR alert, and shows `db_behind_watermark: true` with `(db_epoch, s3_epoch, db_seq, s3_seq)` in `GET /v1/cluster/status`. It refuses all lifecycle mutations at once (`Start`, `Stop`, `Snapshot`, `Create`, `Delete`, `Exec`, `SSH authorize`, `Promote`, `Discard`, `GC`) with `503 control_db_behind_recovery_watermark`.
  - If `backups_store` is transiently unreachable during steady-state runtime, Control logs an alert and shows `watermark_check_degraded: true` and `last_watermark_ok_age_secs` in `/v1/cluster/status`. Running VMs continue untouched, per the contract, and the outbox flush retries automatically.
- **A node that reports a newer epoch.** If a node heartbeats with `req.observed_cluster_epoch > cluster_epoch`, Control refuses only that node (`409 node_epoch_ahead_of_control`), logs an ERROR alert, and triggers an immediate out-of-band watermark check against `backups_store`. It never bumps `cluster_epoch` and never affects another node.
- **All-node barrier.** Retained for `--rebuild-db-from-recovery`. A missing node holds the barrier indefinitely, until it checks in (having stopped all VMs and quarantined all local disks) or is `fence-confirm`ed.

### Decision 4: one documented total lock order for all of Control

Every transaction in `crates/control` follows this single total order and never goes backward in it:

1. **Tier 0: coarse rebuild advisory lock (`CLUSTER_REBUILD_LOCK_ID`).**
   - `--rebuild-db-from-recovery` acquires `pg_advisory_xact_lock(CLUSTER_REBUILD_LOCK_ID)` (exclusive) first.
   - All normal Control write transactions acquire `pg_advisory_xact_lock_shared(CLUSTER_REBUILD_LOCK_ID)` first (no mutual contention).
2. **Tier 1: `cluster_state` (`WHERE id = 1`).** `FOR UPDATE` (only a barrier lift or a rebuild) or `FOR SHARE` (`start_sandbox_core`, `api_create_sandbox`, `api_promote_quarantined_disk`).
3. **Tier 2: `nodes` (`ORDER BY id ASC FOR NO KEY UPDATE`).** Always `FOR NO KEY UPDATE`, never `FOR UPDATE`. So the implicit PostgreSQL FK `FOR KEY SHARE` locks from `INSERT INTO activations / executions / ssh_revocations / quarantined_disks` never conflict with node locks.
4. **Tier 3: `sandboxes` (`ORDER BY id ASC FOR UPDATE`).** The PK `id` is never updated. Locks on several rows are always taken in ascending `id`.
5. **Tier 4: `snapshots` (`ORDER BY id ASC FOR UPDATE`).**
6. **Tier 5: `quarantined_disks` (`ORDER BY id ASC FOR UPDATE`).**
7. **Tier 6: `activations` and `executions`** (child rows of a locked parent Sandbox or node).
8. **Tier 7: `packs` (`ORDER BY id ASC FOR UPDATE [SKIP LOCKED]`).**
9. **Tier 8: `allocated_manifests` (`ORDER BY id ASC FOR UPDATE [SKIP LOCKED]`).**
10. **Tier 9: `recovery_outbox` (`WHERE record_id = $1` on flush) and `RECOVERY_SEQ_ADVISORY_LOCK_ID`** (strictly last, on enqueue and on the GC outbox recheck).

**Async rule.** No PostgreSQL transaction or row lock is ever held across an HTTP RPC or an S3 network call. Every RPC follows three phases: a short database transaction that reserves, then the async RPC or S3 I/O with no transaction open, then a short database transaction that commits.

**Proof requirement.** Verified by a dedicated test suite for concurrent interleavings in `crates/control/tests/lifecycle.rs`. It runs all contending pairs at the same time (`heartbeat`, `sweeper`, `exec`, `ssh-access`, `start`, `stop`, `snapshot`, `delete`, `gc`, `flush_outbox`, `fence-confirm`, `promote`, `discard`) and asserts that there are no `40P01` deadlocks.

## 5. Code, tables, columns, endpoints and states removed

| Category | Removed |
|---|---|
| Tables | `orphaned_post_restore_sandboxes` (replaced by a durable `quarantined_disks` table with an explicit `status` lifecycle and capacity accounting) |
| Columns | `sandboxes.pre_restore_generation` (deleted); `CacheSidecar.prev_restore_point_id` and `CachedSandboxEntry.prev_restore_point_id` (deleted) |
| Heartbeat fields | `NodeHeartbeatReq.journal_high_water_marks` (Control no longer accepts high-water-mark generations that nodes push) |
| CLI flags and HTTP endpoints | The `--post-restore-barrier` CLI flag; the `POST /internal/v1/cluster/restore-barrier` endpoint |
| Control code paths | The heartbeat stale-DB auto-bump (`nodes.rs`); streaming adoption of dirty disks after a restore, `provenance_matches`, `is_ahead_clean_disk`, `conflict_with_other_node`, `other_node_ahead_quarantined`, `reconciling_after_restore`, and `pre_hwm_auth_gens` (~260 lines in `nodes.rs`) |
| Quarantine reasons and states | `conflicting_dirty_disks`, `provenance_mismatch_dirty_disk`, `unknown_after_restore` (replaced by one uniform `quarantined_disks` status lifecycle: `'quarantined' -> 'promoting' -> 'promoted'` or `'discarding' -> 'discarded'`) |
| Contract claims | `"pool can never fill"` (`docs/contract.md:169`) and the automatic continuation of dirty disks after a restore (`docs/contract.md:100`) |
