# ADR 0010: One linear restore mode, a restore barrier that stops VMs, and presigned create-only storage (no S3 keys on nodes)

- **Status:** Partially superseded by [ADR 0011](0011-restore-quarantine-control-authority-and-lock-order.md). Section 3 (presigned create-only storage) remains active. Section 4 (durable deletes through recovery records) is superseded by [ADR 0012](0012-postgres-is-the-only-control-state.md): a delete waits for the WAL archive and answers `durable_off_server`. Section 2's reuse of local disks after a restore, based on provenance, is superseded by ADR 0011: unconditional quarantine with operator promote or discard, fencing by `(epoch, generation)` pairs, and a total lock order in Control. How links get their lengths, and the links of a restore, are described in [ADR 0024](0024-stored-format.md).
- **Superseded in part by:** [ADR 0011](0011-restore-quarantine-control-authority-and-lock-order.md) (reuse of local disks after a restore), [ADR 0012](0012-postgres-is-the-only-control-state.md) (recovery records) and [ADR 0024](0024-stored-format.md) (link lengths, restore links). Still in force: nodes hold no storage keys, create-only upload links and download links signed by Control, unversioned buckets.
- **Date:** 2026-12-01

## Decisions

### 1. One restore mode: rebuild to the latest acknowledged state

- Control supports one disaster restore mode: rebuild PostgreSQL from `backups/recovery/records/` and the Master Key (`ortam-control --rebuild-db-from-recovery`) to the latest acknowledged state. The rebuild can optionally start from a database backup, only for the non-recovery tables.
- User deletions (`sandbox_deleted`, `snapshot_deleted`) are never undone by a rebuild.
- Removed: rewind to a time T, epoch branches, `timeline_cut` lineage, and the `SealedRecoveryBlob` v1 format. One binary gzip format remains, `ORTAMREC`, at `backups/recovery/records/seq-<seq>-<record_id>.rec.enc`.
- Preserved: fencing by the monotonic `cluster_epoch` and a random `barrier_token`, and a monotonic `authoritative_generation` across repeated restores.
- What this gives up: undoing a bad change that Control already acknowledged, and writes inside a running VM that were never saved to a restore point.

### 2. Nodes stop VMs on a restore (no takeover of live VMs)

- When a node observes a new restore fence (`cluster_epoch`, `barrier_token`), it does four things in order. It persists the fence at once, so that it refuses delayed RPCs. It stops every running VM and keeps the local LVs and sidecars intact. It fsyncs the ended generations (`SandboxJournal::idle_at`). Only then does it acknowledge the fence with `activations: []`.
- Control refuses to clear `barrier_cleared_epoch` while a node still reports running VMs. It never clears the restore barrier on a timeout: a missing node holds the barrier until it reports in or is `fence-confirm`ed.
- Node registrations (`node_registered`) and fences (`node_fenced`) are written into `recovery_outbox`. So a rebuilt Control discovers every node, including nodes added after any database backup, without a hand-typed `--post-restore-expected-nodes` list.
- Disk rules per Sandbox after a restore:
  - A local disk is adopted only when all three conditions hold:
    - The provenance matches: `cached.restore_point_id == sbx.restore_point_id` OR `cached.prev_restore_point_id == sbx.restore_point_id` (the second for an unflushed Stop or Snapshot).
    - `cached.generation >= sbx.pre_restore_generation`. This is an immutable baseline, recorded when the barrier is entered, which makes conflict detection across nodes independent of the order of reports.
    - The disk is dirty or ahead of the rebuilt database.

    Conflicting dirty disks on several nodes are quarantined (`conflicting_dirty_disks`, and `Start` returns `409`). Dirty disks whose provenance does not match are quarantined (`provenance_mismatch_dirty_disk`): the disk is kept and not adopted, and the Sandbox stays free to Start from S3.
  - A Deleted Sandbox is purged (`max_generation = i64::MAX`, so that a higher generation in a node journal never blocks the deletion).
  - An unknown Sandbox is quarantined (`unknown_after_restore`): the disk is kept, no VM runs, and it is reported in `GET /v1/cluster/status`.
- All code that adopted live VMs, on the same node or across nodes, is removed.
- `docs/contract.md` discloses the disaster exception: running Executions, guest memory, and open connections are lost during a disaster restore.

### 3. No versioning; no S3 credentials on nodes

- Nodes (`ortam-node`) hold no S3 keys. All `--s3-*` flags and the direct `SigV4S3Store` are removed.
- **Uploads.** Control signs short-lived create-only PUT links (`If-None-Match: *` and `content-length` in `SignedHeaders`, with an optional `x-amz-content-sha256` binding), and only for packs and manifests that Control allocated. A link uploads one body of the signed length: a full pack object, a pack's shorter last object, or a sealed manifest of the size the node states. It enforces a `max_objects` cap and a `(upload_sandbox_id, upload_generation, upload_op_id)` binding. Pack links are refilled through `POST /internal/v1/uploads/presign-batch`, and the node asks for the manifest's link through `POST /internal/v1/uploads/presign-manifest` once the manifest is sealed. Control never signs a path that the caller supplied.
- **Reads.** Control hands out short-lived presigned GET URLs for assigned Sandboxes on `Start`/`Stop`/`Snapshot`. On every S3 target this blocks reads of another tenant's data, access to `backups/*`, `LIST`, and `DELETE`, without node bucket policies that are specific to a provider.
- **Cost limit.** This replaces the earlier claim about pruning unpinned versions. A node can write only the exact objects Control signed for it, each no larger than its signed length, bounded by Control's caps per allocation.
- **Commit and cleanup.** Control independently verifies the size and hash of each stored object (ETag / SHA-256) before it commits; a `412` on a retry proves nothing alone. Object names are never reused. Failed and abandoned allocations are stamped `retired_at`, which stops new links from being issued. GC sweeps late uploads after `presign_put_ttl_secs + 60s`.
- **Bucket policies, and hardening against `x-amz-copy-source` on Ceph RGW.** Control's runtime key cannot modify bucket policies (`PutBucketPolicy`/`DeleteBucketPolicy` are denied with `403`); a separate install-only key sets the policies. A live test on Ceph RGW (Hetzner Object Storage) found that an unsigned `x-amz-copy-source` header turns a presigned `If-None-Match: *` PUT link into a `CopyObject` that overwrites existing objects. The install-only bucket policy must therefore include a `Deny` on `s3:PutObject` with `Condition: {"StringLike": {"s3:x-amz-copy-source": "*"}}`. With it, live Hetzner answered `403`, and normal presigned PUTs still succeeded with `200`.
- **Target qualification (`exp15_s3_probe decision3-links`):**
  - Qualified (PASS): Hetzner Object Storage (with the `DenyCopySource` policy), RustFS 1.0.7 (used in `exp14`), SeaweedFS 4.56.
  - Not supported (FAIL): Garage v1.1.0. It ignores `If-None-Match: *`, and a replay overwrites with `200`.
  - Not claimed as supported (untested): Cloudflare R2. There were no credentials to test it.

### 4. Durable deletes and visibility of the backlog

- A Sandbox or Snapshot `DELETE` returns `"state": "Deleted"` (`delete_durable: true, recovery_record_written: true`) only once the off-server tombstone (`sandbox_deleted` / `snapshot_deleted`) is written to `backups/recovery/records/`.
- During an outage of the backups bucket, Delete returns `"state": "DeletePending"` (`delete_durable: false, recovery_record_written: false`). A retry, by the background flusher or by a repeated `DELETE`, promotes it idempotently.
- When unflushed recovery records pause GC, `POST /v1/gc/run` and `GET /v1/cluster/status` report `unflushed_recovery_backlog_count` and `oldest_unflushed_recovery_age_secs`.
