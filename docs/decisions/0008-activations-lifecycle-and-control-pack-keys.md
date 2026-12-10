# ADR 0008: The activations lifecycle model, pack keys owned by Control, and a Master Key read only from a file

- **Status:** Accepted (Owner Decisions 1–4). What Control checks of an uploaded pack and manifest (section on the node's report, with `packed_bytes` and `data_slots`) was replaced by [ADR 0024](0024-stored-format.md)
- **Date:** 2026-12-01

## 1. Context

Independent reviews (Rounds 3–10 and the Q4 blind fresh-prompt review) found recurring concurrency defects. Their cause was that transient VM and RPC lifecycle state was tracked in ad-hoc mutable columns on `sandboxes` (`pending_op_id`, `pending_op_started_at`, `missed_heartbeat_count`, `recovery_state = 'stop_ambiguous'`, `required_local_generation`). HTTP handlers, the heartbeat sweeper, positive and negative heartbeat reconciliation, and `fence-confirm` raced on the same row.

At the same time, nodes generated the AES-256-GCM pack keys, and Control accepted the `s3_prefix` values that nodes reported. That violated least privilege and allowed key collisions and GC hijacks in edge cases.

## 2. Decision 1: the activations lifecycle model (Control and node together)

### 2.1 Database model (PostgreSQL enforces exclusion to one node)

1. `sandboxes` holds only the durable identity, the data pointer and the desired state:
   - `id`, `organization_id`, `size_name`, `vcpus`, `ram_mib`, `disk_gib`, `base_version`, `isolated`, `protected`, `auto_stop_idle_secs`
   - `state`: `'Stopped' | 'Starting' | 'Running' | 'Stopping' | 'Lost' | 'Deleted'`. This is the state the API shows. It is derived and updated atomically together with `activations`.
   - `recovery_state`: `'local_disk_intact' | 'rollback_to_restore_point' | NULL`. `stop_ambiguous` is gone: a Stop that is in flight or unresolved is an open `activations` row in `phase = 'Stopping'`.
   - `authoritative_generation BIGINT NOT NULL DEFAULT 0`: a strictly monotonic epoch, incremented on every Start.
   - `node_id TEXT REFERENCES nodes(id)`: the current or last authoritative owner node.
   - `local_ahead_of_s3 BOOLEAN NOT NULL DEFAULT false`
   - `local_ahead_generation BIGINT`: the exact generation of the newer local LV when `local_ahead_of_s3 = true`.
   - `restore_point_id UUID REFERENCES restore_points(id)`
   - `restored_from_backup_at TIMESTAMPTZ`
   - `save_status`: `'current' | 'saving' | 'delayed' | 'failed'`
   - `vsock_socket`, `ssh_connected`, `deleted_confirmed_at`
   - Removed fields: `pending_op_id`, `pending_op_started_at`, `missed_heartbeat_count`, `required_local_generation`, and `recovery_state = 'stop_ambiguous'`.

2. `activations` has one row per `(sandbox_id, generation)`. A row is immutable once `ended_at IS NOT NULL`.
   ```sql
   CREATE TABLE activations (
       sandbox_id UUID NOT NULL REFERENCES sandboxes(id) ON DELETE CASCADE,
       generation BIGINT NOT NULL,
       node_id TEXT NOT NULL REFERENCES nodes(id),
       phase TEXT NOT NULL CHECK (phase IN ('Starting', 'Running', 'Stopping')),
       op_id UUID NOT NULL,
       vsock_socket TEXT,
       ssh_connected BOOLEAN NOT NULL DEFAULT false,
       started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
       phase_updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
       ended_at TIMESTAMPTZ,
       end_reason TEXT,
       PRIMARY KEY (sandbox_id, generation)
   );

   -- Hard database-enforced mutual exclusion: at most ONE live activation per Sandbox across ALL nodes!
   CREATE UNIQUE INDEX idx_activations_one_live_per_sandbox
       ON activations(sandbox_id)
       WHERE ended_at IS NULL;
   ```

### 2.2 Every transition and its crash behavior

Every transition locks in the same order: `sandboxes FOR UPDATE` → `activations FOR UPDATE`. For each transition this section gives the precondition, the atomic database change, and what happens on a crash or a disconnect.

#### Create

- **Precondition:** The organization and the catalog entry are valid. If the Sandbox is created from a Snapshot: `snapshots FOR SHARE` (`Completed`), and the packs are pinned in ascending order.
- **Database change:** Insert `sandboxes(state='Stopped', authoritative_generation=0, local_ahead_of_s3=false)` and `pack_references('sandbox', id)`. No `activations` row.
- **Crash or disconnect:** Rollback, with no side effects.

#### Start: reserve

- **Precondition:** `state IN ('Stopped', 'Lost')`, and no open `activations` row (the unique index enforces this). If `node_id` is `unreachable`, the answer is `409`, with one exception added 2026-12-02: a `Stopped` Sandbox with `save_status = 'current'` and `local_ahead_of_s3 = false` starts on another node from its restore point, without `fence-confirm`. The unreachable node cannot run its VM: `Stopped` is written only after the node's own answer to a Stop (or a Start it answered it did not run, or that was never sent to it), a VM starts only under an open activation, and a Stop whose answer was lost leaves `Stopping` or `Lost`. It cannot hold newer data: `current` without `local_ahead_of_s3` is written in the transaction that verified the Final upload, and a disk does not change without a Start. The scheduler already starts such a Sandbox elsewhere when its node is online but full. The node's clean copy is purged by its next heartbeat because the Sandbox no longer belongs to it; a purge never removes a copy with unsaved writes. `Lost`, `local_ahead_of_s3` and a save that is not `current` stay refused. If `local_ahead_of_s3 && !fenced`, the Start must be scheduled on `node_id`.
- **Database change:** Bump `authoritative_generation = G+1`. Insert `activations(id, G+1, target_node, phase='Starting', op_id=new_uuid, ended_at=NULL)`. Set `sandboxes(state='Starting', node_id=target_node, authoritative_generation=G+1, recovery_state=NULL)`.
- **Crash or disconnect:** The Start runs in a detached `tokio::spawn`, so a client disconnect does not cancel it. If Control crashes before the RPC reaches the node, `activations(G+1, Starting)` stays open. The node's heartbeat shows that `G+1` is absent from its disk journal and that the node does not hold `G+1`. Control closes the row only once `phase_updated_at` exceeds the dispatch grace (`>360s`), or when the node is fenced.

#### Start: dispatch gate

- **Precondition:** Runs right before the node RPC, after Control has loaded the manifest and unwrapped the pack keys.
- **Database change:** `UPDATE activations SET phase_updated_at = now() WHERE sandbox_id=$1 AND generation=G+1 AND phase='Starting' AND ended_at IS NULL AND EXISTS(nodes online)`. If 0 rows match, abort with `409` and do not send the RPC.
- **Crash or disconnect:** The gate prevents a paused Control task from dispatching after a fence or a timeout.

#### Start: the node rejects (4xx or 5xx before boot)

- **Precondition:** The node returns a definite non-2xx HTTP status and never booted the VM.
- **Database change:** Close `activations(G+1)` (`ended_at=now(), end_reason='start_rejected'`). Revert `sandboxes.state` to the prior state (`Stopped`/`Lost`) and the prior `node_id`. Keep the bumped `authoritative_generation=G+1`, so that a late retry of `<= G+1` can never replay, and keep `local_ahead_generation` intact.
- **Crash or disconnect:** If Control crashes before it processes the 500, the node journal has no live VM at `G+1`, so heartbeat reconciliation closes `activations(G+1)`.

#### Start: the node succeeds

- **Precondition:** The node returns `200 { vsock_socket, restored_from_s3 }`.
- **Database change:** Update `activations(G+1)` to `phase='Running', vsock_socket=$2`. Update `sandboxes` to `state='Running', vsock_socket=$2, recovery_state=NULL`. If the Sandbox was recovered from `Lost` through S3 (`restored_from_s3=true`), set `restored_from_backup_at = rp.captured_at` and clear `local_ahead_of_s3 = false, local_ahead_generation = NULL` (fixes #7). If `local_ahead_of_s3` stayed true (a local warm recovery on the same node), update `local_ahead_generation = G+1`.
- **Crash or disconnect:** If Control crashes after the node boots the VM and before it commits `Running`, the node's next heartbeat reports `(id, G+1, Running)`. Positive reconciliation then promotes `activations(G+1)` and `sandboxes` to `Running`.

#### Start: transport error or timeout

- **Precondition:** A network or timeout error after a connection was established; the outcome is unknown. An error before that (the name does not resolve, the connection is refused or cannot be made, the TLS handshake fails, or all that is not done within 10 s) is certain: nothing was sent. It is handled as a rejection, with `end_reason='start_not_sent'`, and the same request tries another server if the Sandbox can run there.
- **Database change:** Leave `activations(G+1, Starting)` open. Return `502` (`unknown`).
- **Crash or disconnect:** The node either finishes booting, and the next heartbeat promotes the activation to `Running`, or it fails or exits. In the second case, once the node has stopped reporting `G+1` in its activation list and the dispatch grace has passed, reconciliation closes `activations(G+1)` to `Lost`.

#### Stop: reserve

- **Precondition:** `state = 'Running'` and a live `activations(G, Running)` on an `online` node.
- **Database change:** Allocate `op_id`, `target_pack_id`, `s3_prefix`, and a wrapped `pack_key` (Decision 2). Pin `stop_inflight`. Update `activations(G)` to `phase='Stopping', op_id=$op_id, phase_updated_at=now()`. Update `sandboxes` to `state='Stopping', save_status='saving'`.
- **Crash or disconnect:** The Stop runs in a detached `tokio::spawn` (fixes #5), so a caller disconnect never cancels the Stop RPC or its commit.

#### Stop: commit

- **Precondition:** The node returns `200 { final_uploaded, new_manifest, ... }`.
- **Database change:**
  1. Lock `sandboxes FOR UPDATE` → `activations(G) FOR UPDATE` (`phase='Stopping' AND op_id=$op_id AND ended_at IS NULL`).
  2. Finalize open `executions` (`interrupted`, preserving existing outcomes).
  3. If `final_uploaded`: validate the pack counts and bytes, then commit `packs`, `restore_points(captured_at=node.captured_at)`, and `sandboxes(state='Stopped', local_ahead_of_s3=false, local_ahead_generation=NULL, save_status='current')`. Otherwise: `sandboxes(state='Stopped', local_ahead_of_s3=true, local_ahead_generation=G, save_status='failed')`.
  4. Close `activations(G)` (`ended_at=now(), end_reason='stopped'`).
  5. Release the `stop_inflight` pin.
- **Crash or disconnect:** If Control crashes during the Stop, `activations(G, Stopping)` remains open. While the node reports `(id, G, Stopping)` in its journal/heartbeat, exclusion holds indefinitely. Once the node has finished the Stop (the activation is absent from the node's live activations), Control closes `activations(G)` → `Lost(local_disk_intact)` with `local_ahead_of_s3=true, local_ahead_generation=G`, so the dirty local disk is never lost.

#### Stop: node error or transport timeout

- **Precondition:** The RPC returns an error or times out.
- **Database change:** Release the `stop_inflight` pin. Keep `activations(G, Stopping)` open; do not set a separate `stop_ambiguous` string. Mark `sandboxes(local_ahead_of_s3=true, local_ahead_generation=G, save_status='failed')`.
- **Crash or disconnect:** Because `activations(G)` stays open, `idx_activations_one_live_per_sandbox` blocks any concurrent Start on any node until one of two things happens: (a) a node heartbeat confirms that `G` is no longer in `activations`, which closes `activations(G)` → `Lost/local_disk_intact`, or (b) `fence-confirm` fences the node.

#### Heartbeat: positive and negative reconciliation

- **Precondition:** A single atomic `hb_tx` that locks `nodes` and then `sandboxes`. The Sandbox rows are the union of all reported running, active and cached IDs, locked in ascending `id` order.
- **Database change:**
  0. Refuse the heartbeat whole (`409 stale_heartbeat`, nothing written) if its stamp `(node_start, seq)` is of an earlier node start than `nodes.space_node_start` or not later than the last heartbeat taken (`nodes.heartbeat_node_start, heartbeat_seq`). It was put together before what is on record: a heartbeat of a node process that has ended since, or one whose client gave up on it and that arrives after its successor. The node start is a count the node keeps in its state directory, written before its first report and later than the one before whatever its clock does. A new enrollment (a new key) counts afresh.
  1. Upsert `nodes(status = CASE WHEN fenced THEN 'fenced' ELSE 'online' END)`.
  2. If `fenced`: return `delete_sandboxes` for every reported live VM.
  3. For each node activation `(id, gen, phase)` in the report:
     - If it matches an open `activations(id, gen)` on `req.node_id`: advance `Starting → Running` if `phase == Running`; keep `Starting`/`Stopping` alive (`phase_updated_at = now()`) if `phase ∈ {Starting, Stopping}`.
     - If `(id, gen)` is stale or foreign: emit `SandboxDeleteCmd { max_generation: gen, stop_vm_only: !is_deleted }`.
  4. Cached-LV cleanup (fixes #6). For every entry `(id, cached_gen)` in `req.cached_sandboxes`: if `sandboxes.state == 'Deleted'` OR `cached_gen < authoritative_generation` OR (`sandboxes.node_id != req.node_id && !local_ahead_of_s3`), emit `SandboxDeleteCmd { max_generation: cached_gen, stop_vm_only: false }`.
  5. Recovery of an intact local disk after a partition and a crash (fixes #8). For any `Lost/rollback_to_restore_point` Sandbox owned by `req.node_id` with no live activation on `req.node_id`: if `req.cached_sandboxes` reports `(id, cached_gen == authoritative_generation)`, promote it to `recovery_state = 'local_disk_intact', local_ahead_of_s3 = true, local_ahead_generation = authoritative_generation`.
  6. Negative reconciliation, for open `activations` on `req.node_id` that are not reported in `req.activations`:
     - If `phase == 'Running'`: close `activations(G)` (`end_reason='vm_exited'`), set `sandboxes(state='Lost', recovery_state='local_disk_intact', local_ahead_of_s3=true, local_ahead_generation=G)`, and finalize open `executions` as `machine_lost`.
     - If `phase == 'Stopping'`: close `activations(G)` (`end_reason='stop_unconfirmed'`), set `sandboxes(state='Lost', recovery_state='local_disk_intact', local_ahead_of_s3=true, local_ahead_generation=G, save_status='failed')`, and finalize open `executions` as `interrupted`.
     - If `phase == 'Starting'` AND `phase_updated_at < now() - 360s`: close `activations(G)` (`end_reason='start_timeout'`) and set `sandboxes(state='Lost', recovery_state=CASE WHEN local_ahead_of_s3 THEN 'local_disk_intact' ELSE 'rollback_to_restore_point' END)`.

     Every heartbeat taken is later than the one before it (step 0), and negative reconciliation waits for a 2nd consecutive heartbeat that omits `G`. This makes it free of races against in-flight snapshots.
- **Crash or disconnect:** Fully idempotent, and atomic with `nodes.status = 'online'`. There are no deadlocks, because Sandbox rows are locked in strict ascending ID order.

#### Heartbeat sweeper (node timeout)

- **Precondition:** `nodes.status = 'online'` and `last_heartbeat_at < now() - node_timeout_secs`.
- **Database change:** Mark `nodes.status = 'unreachable'`. Mark the node's `Running`/`Starting`/`Stopping` Sandboxes `state = 'Lost', recovery_state = 'rollback_to_restore_point'`, without closing their open `activations` rows.
- **Crash or disconnect:** The open `activations` rows stay open while the node is `unreachable`, so `idx_activations_one_live_per_sandbox` prevents a second Start on another node until the node reconnects or is fenced with `fence-confirm`. On reconnect, if the node still runs `(id, gen, phase)`, positive reconciliation restores `sandboxes.state = phase` atomically in `hb_tx`.

#### Fence confirm (`ortam node fence-confirm`)

- **Precondition:** The operator confirms that the node is powered off.
- **Database change:** Mark `nodes.status = 'fenced'`. Close all open `activations` for `node_id` (`ended_at=now(), end_reason='node_fenced'`). Mark all Sandboxes on `node_id` where `state IN ('Running','Starting','Stopping','Lost') OR (state = 'Stopped' AND local_ahead_of_s3 = true)` as `state = 'Lost', recovery_state = 'rollback_to_restore_point'` (fixes #7). Finalize all open `executions` on `node_id` as `machine_lost`.
- **Crash or disconnect:** This immediately unblocks a recovery Start from S3 on another online node. It also makes `local_ahead_of_s3` Sandboxes report `Lost/rollback_to_restore_point` and `restored_from_backup_at` truthfully.

#### Delete

- **Precondition:** `protected = false`.
- **Database change:** In this order: lock `sandboxes FOR UPDATE`, close any open `activations` (`end_reason='deleted'`), delete `ssh_access`, finalize open `executions` (`interrupted`), release `pack_references('sandbox', id)`, and set `state='Deleted'`. Control sends a best-effort node RPC at once. The heartbeat's cached-LV cleanup (#6) guarantees cleanup on all nodes that ever cached the Sandbox.
- **Crash or disconnect:** The delete is retried through the heartbeat until the Sandbox is absent from every node's `activations` and `cached_sandboxes`.

### 2.3 What `ortam-node` persists to disk, and how it rejects late and duplicate RPCs

Every Sandbox that a node has touched has a durable JSON journal, `<state_dir>/journals/<sandbox_id>.json`. The node updates it in four steps: write to `.tmp`, `file.sync_all()`, atomic `rename()`, directory `fsync()`.
```json
{
  "sandbox_id": "uuid",
  "highest_generation": 5,
  "active_phase": "Starting | Running | Stopping | null",
  "active_generation": 5,
  "active_op_id": "uuid | null",
  "paused_for_snapshot": false,
  "local_disk_generation": 5,
  "local_disk_dirty": true,
  "vsock_socket": "<state_dir>/vsock/<sandbox_id>.g5.sock"
}
```
The node rejects late and duplicate RPCs under a per-Sandbox `AsyncMutex`:

- `Start(gen)`: If `gen < journal.highest_generation`, reject with `409 stale_generation`. If `gen == journal.highest_generation`: answer an idempotent `200` when the VM is already running at `gen`, and reject with `409 duplicate_generation` when it is not. Before allocating the LV or booting, persist `highest_generation = gen, active_phase = Starting, active_generation = gen, vsock_socket = "<state_dir>/vsock/<id>.g<gen>.sock"` and `fsync`.
- `Stop(gen, op_id)`: If `gen < journal.highest_generation`, reject with `409 stale_generation`. Persist `active_phase = Stopping, active_op_id = op_id` and `fsync`. Kill the VMM and verify that the systemd cgroup and unit are gone: poll until `SubState == dead/failed` AND `ExecMainPID == 0`, or the unit is not found. Never treat `deactivating` or a dbus error as stopped (fixes #4). Then upload with Control's pack credentials, then clear `active_phase = null` and `fsync`. A VM the Stop could not stop stays journaled `Stopping` (one systemd shows exited after all is let go of at once). Once the Stop is over (it no longer holds the Sandbox's lock) the heartbeat stops the VM again, every heartbeat until systemd shows the unit exited, and then ends its run as the reaper does; a node start journals a surviving VM that was being stopped, or that never came up and could not be stopped, `Stopping` for the same. Control, whose activation stays `Stopping` after the failed Stop, ends it once the node no longer reports the VM (`Lost`, disk intact and ahead of storage, saved in the background). If the node reports the VM running after the Stop's 15 s grace instead, the Sandbox is `Running` again with its save `failed`.
- `Exec(gen)` (fixes #2): The call acquires the per-Sandbox `AsyncMutex`, or reads the live activation map while holding an `Arc<AsyncMutex>`, when it opens the generation-specific vsock `<id>.g<gen>.sock`. So an Exec for generation `N` can never connect to generation `N+1`.
- `Snapshot(gen)` (fixes #3): The node persists `paused_for_snapshot = true` and `fsync`s before it calls `vm.pause`. It clears `paused_for_snapshot = false` and `fsync`s after `vm.resume` succeeds. During rehydration at `ortam-node` startup, the node immediately calls `vm.resume` for any surviving VM that has `paused_for_snapshot == true`, or whose Cloud Hypervisor `vm.info` reports `"state": "Paused"`. If the resume fails, the node terminates the VM. A frozen VM is never reported healthy.
- Node heartbeat: The node sends one unified `activations: Vec<NodeActivationReport>`, built directly from the in-memory state and the journal. It covers `Starting`, `Running`, and `Stopping` the same way. There is no separate `active_ops` set, which was the source of a bug.

### 2.4 How `local_ahead_of_s3` is kept

- `local_ahead_of_s3 = true` and `local_ahead_generation = G` are set whenever the local disk state on `node_id` is newer than `restore_point_id`: a VM crash on a live node, a failed Final upload on Stop, or an unconfirmed Stop.
- On a warm Start on the same node while `local_ahead_of_s3 = true`, `node_id` is pinned, `must_use_local_cache = true`, and `expected_cache_generation = local_ahead_generation`. After the boot succeeds, `local_ahead_generation` advances to `G+1`. `local_ahead_of_s3` stays `true` until a clean Stop or Snapshot advances S3.
- After a partition and a VM crash on a surviving node: the heartbeat on reconnect shows `cached_sandboxes` reporting `cached_gen == authoritative_generation`. The heartbeat reconciliation promotes `Lost/rollback_to_restore_point` to `Lost/local_disk_intact` with `local_ahead_of_s3 = true, local_ahead_generation = authoritative_generation` (fixes #8).
- `fence-confirm` also marks `Stopped` Sandboxes with `local_ahead_of_s3 = true` as `Lost/rollback_to_restore_point`. The cold Start from S3 that follows sets `restored_from_backup_at` and clears `local_ahead_of_s3 = false, local_ahead_generation = NULL` (fixes #7).

### 2.5 How `Snapshot` and `Clone` are ordered against `Stop` and `Start`

- **Global lock hierarchy (free of deadlocks):** `nodes` → `sandboxes` → `activations` → `snapshots` → `packs` (strictly ascending UUID `ORDER BY id ASC FOR UPDATE`).
- **Snapshot against Stop and Start:**
  1. The transaction before the RPC locks `sandboxes FOR SHARE` and checks that `activations` has a live row `(phase = 'Running', generation = G)`. It pins all packs in `prev_rp`, and the `target_pack_id` that Control allocated beforehand, under `('snapshot_inflight', snap_id)`.
  2. The Snapshot runs detached in `tokio::spawn` (fixes #5). On the node, `Snapshot` acquires the per-Sandbox mutex for the ~200ms `vm.pause → lvcreate -s → vm.resume` step, which makes that step mutually exclusive with `Stop`. The node releases the mutex during the slow S3 upload of the immutable LVM snapshot LV.
  3. The commit transaction locks `sandboxes FOR UPDATE`. It verifies the `packs` row `(id = target_pack_id, s3_prefix = expected, chunk_count = 0, gc_state = 'live')` and validates the `chunk_count`, `object_count`, and `packed_bytes` that the node reported. It records `restore_points(captured_at = node_resp.captured_at)`, pins `pack_references('snapshot', snap_id)`, and releases `snapshot_inflight`. It advances `sandboxes.restore_point_id` only if `activations` is still live at `(G, Running)` AND `sandboxes.restore_point_id == prev_rp`.

  `pack_references('snapshot', snap_id)` is always valid, also when a Stop won in parallel. So neither Snapshot nor Stop can corrupt the other.
- **Clone (`Create` from a Snapshot) against Snapshot delete:** `Create` locks `snapshots FOR SHARE` and verifies `state = 'Completed'`. It locks all packs in `snapshot.restore_point_id` in ascending UUID order and verifies `gc_state = 'live'`. It inserts `pack_references('sandbox', new_sbx_id)` in the same transaction, before it releases `snapshots`. `Delete Snapshot` locks `snapshots FOR UPDATE`, which prevents a concurrent Clone from referencing the packs of a deleted Snapshot.

## 3. Decision 2: Control creates immutable pack keys and paths

1. Before it dispatches a Stop or Snapshot RPC, Control:
   - generates `pack_id = Uuid::new_v4()`, computes `s3_prefix = format!("packs/{node_id}/{pack_id}")`, generates a random 32-byte `pack_key`, and wraps it with `MasterKeyring` → `(kek_version, key_wrapped)`;
   - inserts `packs(id, s3_prefix, chunk_count=0, object_count=0, packed_bytes=0, kek_version, key_wrapped, unreferenced_at=now(), gc_state='live')` and pins `stop_inflight`/`snapshot_inflight`.
2. Control sends `(target_pack_id, target_s3_prefix, target_pack_key_hex)` to `ortam-node`.
3. `PackUploader::upload_delta_with_key` seals only with Control's key and uploads to Control's `s3_prefix`. The node's response reports only `UploadedPackStats { chunk_count, object_count, packed_bytes }`, never a path or a key.
4. On commit, Control validates:
   - `chunk_count > 0`;
   - `object_count == chunk_count.div_ceil(CHUNKS_PER_OBJECT)`;
   - `packed_bytes == (chunk_count as u64) * (GRANULE_BYTES + 16)`, the exact AES-256-GCM sealed size;
   - every slot in `manifest.data_slots` that references `target_pack_id` has `chunk_index < chunk_count`.

   Control then updates `packs` with `WHERE id = $1 AND s3_prefix = $2 AND gc_state = 'live' AND deleted_at IS NULL AND chunk_count = 0`. It never modifies `s3_prefix`, `kek_version`, or `key_wrapped`.

## 4. Decision 3: a Master Key read only from a file, its backup and its rotation

- **CLI and configuration:** Only `--master-key-file` (`ORTAM_MASTER_KEY_FILE`). `--master-key-hex` and `ORTAM_MASTER_KEY_HEX` are removed from `ortam-control`.
- **One file format:** Exactly 64 ASCII hex characters (`[0-9a-fA-F]{64}`) that represent 32 random bytes, with an optional single trailing `\n` (64 or 65 bytes in total). Any other length or format is rejected.
- **Permission and ownership check on the opened file (`fstat` on the opened `File` with `O_NOFOLLOW`):**
  1. A regular file (`is_file()`). Symlinks, FIFOs, sockets, and directories are refused.
  2. Owned by the current effective UID (`meta.uid() == geteuid()`).
  3. Mode `0400` or stricter (`(meta.mode() & 0o777) & !0o400 == 0`): no write, execute, group, or world bits.
- **Development setup:** Test harnesses and local development scripts write a temporary `0400` file with 64 hex chars, deleted on drop or exit.
- **Backup procedure:** At install (`ortam-control bootstrap`), generate 32 bytes (`openssl rand -hex 32 > /etc/ortam/master.key && chmod 0400 /etc/ortam/master.key`). Store an offline backup copy in the operator's secrets manager, hardware vault or paper safe, and never inside PostgreSQL, PGDATA, or the S3 bucket. Verify the recovery unwrap against `backups/recovery/ca.enc` before bootstrap completes.
- **Rotation procedure:**
  1. Generate a new 64-hex-char key file for `kek_version = N + 1` (`0400`).
  2. Configure Control with the active key `N + 1` and the prior decryption key `N` (a keyring file list, or a directory of `v<N>.key` files).
  3. Run `ortam-control rotate-master-key`. It re-wraps every row in `cluster_host_ca` and `packs` where `kek_version < N + 1` under `N + 1`, with fresh random 12B nonces and updated AAD. It writes updated `backups/recovery/` copies under `N + 1`, and verifies the unwrap of all rows with only key `N + 1`.
  4. Remove key `N` from Control's runtime configuration once no row references `kek_version <= N`. Keep key `N` offline only for as long as an older database backup still needs it.

## 5. Decision 4: two-part review rounds and the "Kept" criteria

- Every review round has two separate passes with independent CLI reviewers (Codex and Claude):
  1. **Blind pass:** a fresh prompt with no earlier findings and no artificial out-of-scope exclusions.
  2. **Regression pass:** a dedicated check of all invariants that were fixed before.
- A subsystem is Kept only when:
  1. a full two-part review round (blind and regression) finds nothing real;
  2. fault-injection tests (crash, restart, network loss) pass;
  3. a fresh bare-metal receipt exists at the exact commit (environment, commands, outputs). A change to documentation only does not invalidate a receipt.
