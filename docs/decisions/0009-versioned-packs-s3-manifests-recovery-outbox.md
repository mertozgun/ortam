# ADR 0009: Versioned packs (no Object Lock), manifests in S3, the recovery outbox, and the barrier after a restore

- **Status:** Accepted (Owner Decisions 1–6 + Decision 2 revision, 2026-12-01). The fixed-length chunks and the JSON manifest were replaced by [ADR 0024](0024-stored-format.md)
- **Superseded in part by:** [ADR 0010](0010-linear-restore-stop-vms-presigned-uploads.md) (buckets are not versioned; no point-in-time cuts or takeover of live VMs), [ADR 0012](0012-postgres-is-the-only-control-state.md) (the recovery outbox) and [ADR 0024](0024-stored-format.md) (chunks and manifest). Still in force: manifests in object storage and the barrier after a restore.
- **Supersedes / Extends:** [ADR 0008](0008-activations-lifecycle-and-control-pack-keys.md)

## 1. Hosted packs: a versioned bucket without Object Lock (Decision 2)

### Why a versioned bucket without Object Lock

1. **Measured basis (`exp15` on Hetzner Object Storage).** On versioned buckets Hetzner ignores `If-None-Match: *`: it answers `200 OK` and creates a new version on every PUT. It also ignores `"s3:if-none-match"` in bucket policies. Bucket Versioning with `VersionId` pinning works.
2. **Why no Object Lock.** Object Lock retention counts from when an object is written, not from when it stops being referenced. So it does not protect long-lived old packs that are still in use, it does not measure the recovery window from the deletion or the loss of the last reference, and it keeps unwanted overwrite and garbage versions alive. Also, if Control's running key were stolen and could edit bucket policies, the thief could grant the key a bypass.
3. **Bucket policies are set by an install-only admin key.** Control's running S3 key is denied `s3:PutBucketPolicy` and `s3:DeleteBucketPolicy`. A separate install-only admin key sets the bucket policies once at install time. It is never stored on a running Control or node host.
4. **Protection model:**
   - Node keys are denied every delete (`s3:DeleteObject`, `s3:DeleteObjectVersion`), `s3:ListBucket`, `PUT` to another node's prefix, and `s3:PutBucketPolicy` (`403 AccessDenied`).
   - Every read is pinned to a `VersionId` that Control verified.
   - No lifecycle rule that expires noncurrent versions may ever be added to the packs bucket, because an overwrite turns a version that is still referenced into a noncurrent version.
   - GC safety: Control GC deletes a pack's versions only once the recovery window has elapsed since `packs.unreferenced_at`, a durable timestamp set when the last reference is removed. It never deletes a version that a kept restore point needs. That includes unreferenced retry and overwrite versions on a live pack: GC sweeps only `gc_state = 'deleting'` packs, once they have been unreferenced for longer than `GREATEST(gc_grace_secs, recovery_window_secs)`.

### Control commit protocol (no trust in a node's `VersionId`s)

1. **Allocation beforehand.** Before a Stop or Snapshot RPC, Control allocates `pack_id`, `s3_prefix = packs/<node_id>/<pack_id>`, and a wrapped AES-256-GCM key in `packs` (`committed_at IS NULL`).
2. **Node upload and report.** The node uploads sealed pack objects (`0000000000000000`, `0000000000000008`, …) under `s3_prefix`. For each object it returns `{ object_index, size_bytes, sha256_hex, md5_hex }`. It never reports `VersionId`s.
3. **Independent verification by Control.**
   - Control calls `list_object_versions(s3_prefix)`, and `head_version` if needed. It builds its own per-object table `(key, version_id, size_bytes, etag)` from the S3 responses alone.
   - For each expected object key (`object_index` in `0..object_count`), Control takes all versions of that key that are not delete markers and that match `size_bytes == reported.size_bytes`.
   - Identical versions from upload retries are handled as follows:
     - A single clean upload: one candidate version matches `(size_bytes, etag == md5_hex)`, and Control pins that `VersionId`.
     - An upload retry that created duplicate versions of one key: several versions of the key have the same `size_bytes` and `etag == reported.md5_hex`, which is identical ciphertext from an HTTP retry. Control verifies that all candidates hold identical bytes and pins exactly one version, deterministically: the lexicographically lowest `VersionId`.
     - If a candidate's ETag is multipart or differs from `md5_hex`, Control reads it with `get_version` to verify the exact `sha256_hex`.
     - Control fails the commit (`502 Bad Gateway`) if any candidate differs in content or size, if no version matches `(size_bytes, sha256_hex)`, or if unexpected extra object keys exist under `s3_prefix`.
   - Control stores its own verified `object_versions` (`[{object_index, key, version_id, size_bytes, etag, sha256_hex}]`) in `packs.object_versions` and sets `committed_at = now()`.
4. **Version-pinned reads.** Every read (`DeltaRestorer` on a cold restore) fetches each pack object with `?versionId=<pinned_version_id>`, which Control supplies from `packs.object_versions`. If a compromised node later overwrites `packs/<node_id>/<pack_id>/0000000000000000`, the pinned `v1` version remains intact and readable.
5. **GC after `unreferenced_at + recovery_window`.** Control GC claims only packs where `NOT EXISTS (SELECT 1 FROM pack_references ...)` AND `unreferenced_at <= now() - GREATEST(gc_grace_secs, recovery_window_secs)`, a durable database timestamp. It verifies that no kept restore point references the pack. It lists all versions and delete markers with `list_object_versions(s3_prefix)` and calls `delete_version(key, version_id)` for each of them before it marks `gc_state = 'deleted'`.

### Bounding the cost of overwrites by a compromised node (Question 3)

A versioned bucket without noncurrent expiry keeps every overwrite until Control GC deletes the unwanted versions.

1. **Cleanup of unpinned versions and stray keys (implemented in `POST /v1/gc/run`).** No Object Lock retention holds the unwanted overwrite versions. So Control GC deletes any `VersionId` that is not pinned, and any stray key, on a committed pack or manifest at once, whenever `recovery_outbox` has no unflushed rows. It keeps every pinned version of every pack that is live or retained for the recovery window.
2. **Anomaly detection per node, with automatic revocation of the provider key (planned / unbuilt; tracked in the contract ledger).** A periodic accounting sweeper in hosted will monitor `(extra_versions_count, unallocated_bytes_written)` per `packs/<node_id>/` prefix every 5 minutes. It will compare them with each node's pack budget as Control allocated it (`1.25×` margin and `<= 2` retry versions per object). On a breach it will revoke that node's S3 access key through the provider API at once and quarantine the node. That caps the peak overwrite volume at `link_rate × 5 min`.

## 2. Manifests in object storage (Decision 3)

- **No full manifests in PostgreSQL or in RPC bodies.**
- **Allocation by Control.** Before a Stop or Snapshot RPC, Control allocates:
  - `manifest_id` (a `Uuid`, equal to `target_restore_point_id`);
  - `manifest_s3_key = manifests/<node_id>/<manifest_id>.bin.enc`;
  - a fresh 32-byte AES-256-GCM key wrapped with the Master Key (`manifest_kek_version`, `manifest_key_wrapped`). The wrapped key is persisted in a pending `restore_points` or `allocated_manifests` record, or passed alongside the allocated pack and persisted in `restore_points` on commit.
- **Serialization, bounded compression and encryption on the node.** The node serializes `RootManifest` to canonical JSON and compresses it with gzip. It seals the result with `ortam-seal` AES-256-GCM, using `manifest_key` and the AAD `b"ortam-manifest-v1:" || manifest_id || ":" || base_version`. The AAD is bound to `(manifest_id, base_version)` so that Clones of a Snapshot inherit and decrypt the same immutable S3 manifest. The node uploads to `manifest_s3_key` and returns only `UploadedManifestStats { size_bytes, sha256_hex }`. No full manifest bytes are in the RPC response.
- **Independent verification by Control.** Control calls `list_object_versions(manifest_s3_key)`, picks the matching version (`size_bytes`, and the exact SHA-256 after `get_version`), and pins `manifest_version_id`. It decrypts with its unwrapped `manifest_key` and decompresses with a hard cap (`MAX_MANIFEST_DECOMPRESSED_BYTES = 16 MiB`) as protection against a zip bomb. It validates the structure (`base_version`, `disk_bytes <= sandbox.disk_gib`, no duplicate or overlapping slots) and checks that every referenced `pack_id` is in `allowed_prev_packs ∪ {target_pack_id}`. It computes `referenced_pack_ids` itself.
- **PostgreSQL `restore_points`.** The table stores only metadata and the pinned pointer (`manifest_s3_key`, `manifest_version_id`, `manifest_sha256`, `manifest_size_bytes`, `manifest_kek_version`, `manifest_key_wrapped`, and `referenced_pack_ids` through `pack_references`).
- **Node reads on Start, Stop and Snapshot.** Control sends only a `ManifestRef { s3_key, version_id, sha256, size_bytes, key_hex }` of ~250 bytes, instead of several MiB of JSON. The node downloads the pinned version from S3, verifies the exact `size_bytes` and SHA-256, decrypts with the AAD, and decompresses with the `16 MiB` bound.

## 3. Recovery record design and the transactional outbox (Decision 4 and Question 2)

### 3.1 Format and sequence numbers

- Every durable state change that affects disaster recovery inserts a row into `recovery_outbox` inside the same PostgreSQL transaction as the domain commit:
  - `seq BIGSERIAL PRIMARY KEY` (a strictly monotonic integer per database),
  - `record_id UUID UNIQUE NOT NULL`,
  - `kind TEXT NOT NULL` (`host_ca_init`, `base_image_registered`, `sandbox_restore_point`, `snapshot_created`, `sandbox_deleted`, `snapshot_deleted`, `pack_retired`),
  - `sandbox_id UUID`, `snapshot_id UUID`, `restore_point_id UUID`,
  - `payload JSONB NOT NULL`: a self-contained recovery payload. It includes the wrapped pack keys and `object_versions`, the wrapped manifest key and `manifest_s3_key`/`manifest_version_id`/`manifest_sha256`, `base_version` and `base_sha256`, `sandbox_id`, `generation`, and `captured_at`. It never includes plaintext keys.
  - `created_at TIMESTAMPTZ NOT NULL DEFAULT now()`,
  - `flushed_at TIMESTAMPTZ`,
  - `s3_key TEXT`, `s3_version_id TEXT`.
- A record is flushed to the backups bucket at `backups/recovery/records/ep-{epoch:010}-seq-{seq:020}-{record_id}.rec.enc`. The serialized canonical JSON envelope `{ schema_version: 2, cluster_epoch, seq, record_id, kind, created_at, payload }` is compressed with gzip and sealed with `ortam-seal` AES-256-GCM under the active Master Key (`kek_version`, `MasterKeyring` AAD `"recovery_outbox:<record_id>"`). It is written in the compact binary v2 wire format `b"ORTAMRC2" || cluster_epoch(i64 BE) || seq(i64 BE) || record_id(16B) || kek_version(i32 BE) || nonce(12B) || ciphertext || tag(16B)`. The writer enforces a `48 MiB` cap and the reader a `128 MiB` bound on decompression. The reader still accepts v1 JSON envelopes.

### 3.2 Atomic visibility (a commit appears all at once)

- An S3 `PUT` of a single object is atomic: a reader sees either the complete sealed recovery record object or nothing.
- A record is written to `backups/recovery/records/` only after two things are true. (1) Every pack object and the manifest object it references already exist in the packs bucket, and Control has verified and version-pinned them independently. (2) The PostgreSQL commit transaction has committed.
- So a recovery record can never point to an object that is not yet written to S3, and a reader never sees half a commit.

### 3.3 Tombstones for deletions

- `sandbox_deleted { sandbox_id, deleted_at, generation }` and `snapshot_deleted { snapshot_id, deleted_at }` are written as explicit tombstone recovery records in the same transaction as `DELETE`.
- A replay on a clean machine applies tombstones, so deleted Sandboxes and Snapshots do not come back.

### 3.4 Idempotent replay

- Every record carries an immutable `(seq, record_id)` and self-contained entity metadata (`sandbox_id`, `generation`, `restore_point_id`, `manifest_ref`, `wrapped_packs[]`).
- Records are replayed in ascending `(seq, record_id)` order. They are deduplicated by `record_id`, and each Sandbox advances to the highest `(generation, seq)` unless a tombstone exists at `>= generation`. The replay is idempotent: applying the same record stream 1× or 10× produces the same reconstructed database state.

### 3.5 Outbox ordering across concurrent transactions (`seq` in commit order)

- Every call to `enqueue_recovery_record_tx` and `enter_post_restore_barrier` acquires `pg_advisory_xact_lock(RECOVERY_SEQ_ADVISORY_LOCK_ID)` before it allocates `seq` or computes `cutoff_seq`. So `recovery_outbox.seq` matches the PostgreSQL commit order, and MVCC cannot leave out-of-order gaps in the sequence.
- **Write path.** Each caller flushes its own `record_id` (`ep-<epoch>-seq-<seq>-<id>.rec.enc`, gzip-compressed compact binary v2, sealed under the Master Key) immediately on commit. It first flushes any pending `timeline_cut` records of ancestors and epochs, so that a replay never sees a descendant epoch without the link to its parent. A background outbox sweeper retries every row with `flushed_at IS NULL`, in ascending `(cluster_epoch, seq)` order.
- **Read and replay path.** Recovery on a clean machine lists all objects under `backups/recovery/records/`. It walks the `timeline_cut` parent pointers back from `head_epoch` to epoch 1, and fails closed if an active epoch `> 1` is missing its `timeline_cut`. It excludes abandoned sibling branches and ancestor records after the cutoff. It replays the active records idempotently in ascending `(cluster_epoch, seq, record_id)` order.

### 3.6 Compaction (planned / unbuilt; tracked in the contract ledger)

- Once the recovery logs are too large for a single scan, a periodic compaction job will compute the safe compaction watermark `W = MIN(all_active_tx_xid_safe_seq, max_contiguous_flushed_seq)`. `W` is strictly below any open transaction (`pg_snapshot_xmin(pg_current_snapshot())`), and no row `<= W` is unflushed. The job will write a sealed checkpoint `backups/recovery/checkpoints/ckpt-{W:020}-{ckpt_id}.enc` and retain the individual records `<= W` for the full Recovery Retention Window. Today's implementation writes and replays the complete log of per-commit records directly.

### 3.7 Save status contract (`sandboxes.save_status`)

The values are defined identically in `docs/contract.md` and in Control's API responses:

- **`"current"`:** The latest disk state of the Sandbox is uploaded, verified in S3 (packs and manifest pinned), and committed in PostgreSQL, and its recovery record is durably written to off-server `backups/recovery/`.
- **`"saving"`:** A Stop or Snapshot save is in progress.
- **`"not_yet_recoverable"`:** The Stop or Snapshot commit succeeded in PostgreSQL, and the packs and the manifest are verified in S3, but writing the encrypted recovery record to `backups/recovery/` failed (for example, a transient outage of the backups bucket). The commit stands, and `recovery_outbox` retains the pending row for an idempotent retry. Stop or Snapshot reports `recovery_record_written: false` and `save_status: "not_yet_recoverable"`. A repeated Stop on the already Stopped Sandbox retries the flush of the pending outbox record and reports the current `recovery_record_written` boolean.
- **`"failed"`:** The final S3 upload of the pack or the manifest failed. The local NVMe on the owning node holds newer data (`local_ahead_of_s3 = true`).

### 3.8 Retention window value (`14 Days` default)

The unified Recovery Retention Window is 14 days (`336 hours`). That is the hosted default; the self-host minimum is `7 days`. It is measured from the durable `unreferenced_at` timestamp of each pack or manifest, not from the object's creation time.

- **PostgreSQL base backups and the continuous WAL archive:** retained 7 days.
- **Margin for a delayed outbox and for the operator's incident response:** up to 7 days (the worst case of an outage of several days, or delayed detection).
- **Packs and manifests (GC retention from `unreferenced_at`):** `14 days` (`>= 7d WAL/DB backup retention + 7d safety/outbox margin`). Control GC enforces it: it checks `unreferenced_at <= now() - GREATEST(gc_grace_secs, recovery_window_secs)` AND verifies that no kept restore point references the version. So GC can never delete a pack or manifest that a retained PostgreSQL backup or an unflushed recovery outbox record still references.
- **Wrapped keys, recovery records and checkpoints:** `>= 14 days`. Compacted checkpoints retain all live keys and manifests for as long as they are live; superseded records are kept 14 days.
- **Base images (`bases/<version>/<sha256>.img.zst`):** Retained while the image is the default or any Sandbox, Snapshot, restore point or quarantined disk was created from it, and after that until the same moment as packs and manifests (unreferenced since before the oldest retained database backup started, and for `gc_grace_secs`; ADR 0012) instead of a separate 14-day grace.

## 4. Generations and the barrier after a PostgreSQL restore (Decision 5 and Question 1)

### Chosen rule: both `cluster_epoch` and the per-Sandbox `highest_generation` that nodes report, plus the Decision 5 check-in barrier

`cluster_epoch` alone cannot recover a VM whose activation row disappeared in the restore. The generations that nodes report cannot, alone, protect against a partitioned node that has not reported yet. The three together give the proof below.

1. **Decision 5 startup barrier (`cluster_state.restore_barrier_active = true`):**
   - When Control starts after a PostgreSQL restore (`--post-restore-barrier`), it atomically increments `cluster_state.cluster_epoch += 1`, sets `restore_barrier_active = true`, and marks every non-`fenced` node in `nodes` as `barrier_cleared_epoch < cluster_epoch`.
   - While `restore_barrier_active == true`, every Sandbox `Start` is rejected (`409 Conflict: restore_barrier_active`).
   - Every node heartbeat includes `(activations[], cached_sandboxes[], journal_high_water_marks: Map<sandbox_id, highest_generation>)`.
   - When a node reports in at the new `cluster_epoch`:
     - For every Sandbox the node reports in `journal_high_water_marks`, Control bumps `sandboxes.authoritative_generation = GREATEST(authoritative_generation, node_highest_gen)`.
     - For every live VM the node reports:
       * If the Sandbox exists in PostgreSQL and has no open activation (for example, its activation row disappeared in the restore), Control adopts the live activation: it re-inserts `(sandbox_id, generation = vm_gen, node_id, phase = 'Running', vsock_socket)` and updates `sandboxes` to `state = 'Running', node_id = node_id, authoritative_generation = GREATEST(authoritative_generation, vm_gen)`. It does not kill the VM or start a second one.
       * If the Sandbox has `state = 'Deleted'` in PostgreSQL, Control sends `SandboxDeleteCmd { max_generation: vm_gen, purge_dirty: true }` to terminate it. If the Sandbox is completely absent from the restored database (it was created after the PITR timestamp `T`, since Delete never drops rows), Control durably records it in `orphaned_post_restore_sandboxes`. It preserves the live VM and the local disk across later heartbeats until the operator acts.
       * If two nodes reported the same Sandbox live, Control fences the lower generation and keeps the higher generation. This is impossible in normal operation and conceivable only if an operator mis-fenced.
     - Control sets `nodes.barrier_cleared_epoch = cluster_epoch`.
   - A node that never comes back keeps `barrier_cleared_epoch < cluster_epoch`. That keeps `restore_barrier_active = true`, and all Starts blocked, until an operator physically powers the node off and runs `fence-confirm` on it. `fence-confirm` sets `status = 'fenced'` and clears the node from the barrier.
   - Once no non-fenced node remains with `barrier_cleared_epoch < cluster_epoch`, `restore_barrier_active` clears to `false` automatically.

### Proof that no Sandbox is activated twice (including a VM whose activation row disappeared in the restore)

- Suppose Sandbox `S` was started at generation `G = 5` on Node `A` at time `T + 30s`, and PostgreSQL is restored to time `T`. There `S` shows `Stopped` and `authoritative_generation = 4`, and has no activation row for `G = 5`.
- Because `restore_barrier_active == true`, no `Start` for `S` can succeed on any node `B` until Node `A` either checks in or is `fence-confirm`ed.
  - **Case 1 (Node `A` checks in).** Node `A`'s heartbeat reports the live activation `(S, G = 5)` and `highest_generation = 5`. Control adopts `(S, G = 5)` into `activations`, and `idx_activations_one_live_per_sandbox` now locks `S` to Node `A`. Control sets `sandboxes.state = 'Running', authoritative_generation = 5, node_id = A`, and only then clears Node `A` from the barrier. When the barrier lifts, `S` is already `Running` on `A` at `G = 5`, so Node `B` cannot start `S`.
  - **Case 2 (Node `A` never comes back).** All Starts stay blocked until the operator physically fences Node `A`, which confirms that VM `S` on `A` is dead, and calls `fence-confirm` on `A`. Only then does the barrier lift. Any later Start on `B` starts at `G >= 5` while `A` is fenced and cannot bring `S` back.
- **Why `cluster_epoch` as well.** A Sandbox may have been stopped at `G = 5` on `A` and its local journal wiped later, or the node may be new. Bumping `cluster_epoch` guarantees that every new activation after a restore carries a strictly newer `(cluster_epoch, generation)` tuple than any RPC from before the restore that is still in flight.

### Point-in-time restore to time `T`, and disaster rebuild to the latest acknowledged state

- **The primary supported mode is a disaster rebuild to the latest acknowledged state.** It uses PostgreSQL continuous WAL archiving, and a replay of the `backups/recovery/` outbox for any Stop or Snapshot acknowledged after the last archived WAL segment. Every acknowledged commit and every acknowledged deletion (`sandbox_deleted` / `snapshot_deleted` tombstone) survives.
- **Point-in-time restore (PITR) to an earlier time `T` that the operator chooses** is supported as an explicit disaster-recovery procedure for the operator (for example, to recover from an accidental drop or corruption of the database by an admin). Its semantics are:
  - Restoring PostgreSQL to `T` rolls the database metadata back to `T` and triggers the Decision 5 barrier.
  - Whether deletions made after `T` survive a PITR to `T` depends on the replay:
    - If Control restores PostgreSQL to `T` without replaying the `backups/recovery/` tombstones written after `T`, Sandboxes and Snapshots deleted between `T` and `now` reappear in the database state as of `T`, provided their packs and manifests are still within the 14-day GC retention window from the durable `unreferenced_at`. Their local LVs on surviving nodes were deleted on disk, so they cold-restore from the pinned S3 packs and manifests.
    - In a latest-state disaster rebuild, which replays `backups/recovery/` to the head sequence, all deletions made after `T` do survive, because their tombstone records are replayed.
  - The operator runbook states this distinction. PITR to `T` is "rewind to `T` (undoing post-`T` deletes within the 14-day retention window)". Disaster rebuild is "reconstruct latest acknowledged state (honouring all post-`T` deletes)".
