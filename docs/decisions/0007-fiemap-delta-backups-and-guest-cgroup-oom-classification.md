# ADR 0007: `thin_delta` backups to S3 with a flat-root manifest, delta-download restore, online `resize2fs`, and OOM classification from the leaf cgroup

- **Status:** Accepted. Amended: presigned per-object URLs, MD5 pins, `RangeServer`/NBD, and the two-slot Final merge were dropped. Nodes transfer directly to and from S3, and a restore downloads the delta.
- **Superseded in part by:** [ADR 0025](0025-local-disks-and-captures.md) (`thin_delta`: a save finds the written blocks with the write marker), [ADR 0024](0024-stored-format.md) (the manifest and the chunks), [ADR 0010](0010-linear-restore-stop-vms-presigned-uploads.md) (transfers through links Control signs) and [ADR 0012](0012-postgres-is-the-only-control-state.md) (no recovery records: PostgreSQL is the only state). Growing a disk is as [ADR 0027](0027-size-and-disk.md) describes. Still in force: one autosave in flight per Sandbox, and OOM classification and cancel through the Execution's leaf cgroup.
- **Evidence rating:** Proven on the patched kernel `6.8.0-151-generic`: live `thin_delta` under 8 VMs, bit for bit; a 1,000-cycle `_tmeta` soak; an online `12G→60G` LVM resize; OOM classification from the leaf cgroup. Designed / Unverified: the `BlockDeviceSource` S3 upload and a 5 GiB cold delta restore.
- **Date:** 2026-11-30
- **Evidence:** [`../evidence/exp8-resize-fiemap.json`](../evidence/exp8-resize-fiemap.json), [`../evidence/exp9-guest-cgroups.json`](../evidence/exp9-guest-cgroups.json), [`../evidence/exp11-rigor-audit.json`](../evidence/exp11-rigor-audit.json) (`11b`), [`../evidence/exp12-falsification-20261130T224107Z.json`](../evidence/exp12-falsification-20261130T224107Z.json) (`12b`, `12c`), [`../evidence/exp13-hardening-20261130T230648Z.json`](../evidence/exp13-hardening-20261130T230648Z.json) (`13b`, `13c`)

## Decision

1. **Flat-root backups written by the node directly to S3, Master Key wrapping, recovery records, and GC of shared packs.**
   - **Off-server storage.** Every v1 install requires off-server S3-compatible storage; there is no `local_only`. A storage provider is named as supported only after it passes automated qualification against the exact S3 calls Ortam makes. A bounded run against a test bucket proves compatibility for that exact configuration, not general "supported" status.
   - **Key wrapping.** Every AES-256-GCM pack key and the private key of the Cluster SSH Host CA are wrapped (`kek_version`) by a Master Key. The Master Key is never stored in PostgreSQL or its backups. This protects copies of the database; it does not protect against a compromised running Control.
   - **Recovery records.** Control writes an encrypted copy of the keys plus recovery records to `backups/recovery/` in off-server storage. The recovery records map packs to restore points and Snapshots. An install does not finish until recovery is verified.
   - **Credentials.** Components have no built-in default secrets, and each holds its own least-privilege S3 credentials. "Nodes can't reach `backups/*`" must be enforced and tested per provider, with verified per-key bucket policies or a separate bucket in a separate project or account. Hosted also requires that nodes cannot delete or overwrite packs. Nodes never invoke S3 `DELETE`; Control's GC is the only deleter of partial uploads and expired packs. Self-host status reports each protection as `verified`, `not supported by this provider`, or `not tested`.
   - **Shared packs.** Sandboxes, Snapshots, and Clones share immutable packs, tracked in PostgreSQL as `pack_references(pack_id, owner_kind, owner_id)`. GC never deletes a pack that a retained database backup still needs.
   - **Commit.** Control commits each `Root` only if the monotonic `authoritative_generation` matches inside the same transaction.
2. **Autosave and Final.** Allow at most 1 periodic autosave in flight per Sandbox, and skip the next tick while one is uploading. On `Stop`, cancel any unfinished periodic autosave and upload one clean `Final` diff from the last published restore point to the stopped LV. There is no two-slot Final merge.
3. **Parallel delta-download restore (no `RangeServer` or NBD in v1).** On a cold cache miss, clone the local `base_lv`. Then GET in parallel only the non-base 1 MiB slots and write them directly into the LV (`pwrite`). Authenticate every AES-256-GCM chunk before booting Cloud Hypervisor.
4. **Online resize.** Run `lvresize` while the Sandbox is Stopped, and an online `resize2fs /dev/vda` at the next Start.
5. **OOM classification and cancellation.** Read `memory.events.local` (`oom_kill > 0`) on `/sys/fs/cgroup/ortam-exec/exec-<id>`, and cancel with `cgroup.kill`.

## Measured evidence

- **Live `thin_delta` under 8 concurrent VMs, bit for bit (`exp13b`).** The live `thin_delta` took `79.8 ms` while 8 VMs wrote heavily to the same thin pool. The reconstruction matched by SHA-256, bit for bit. All 8 VMs stayed healthy with 0 I/O errors.
- **1,000-cycle `_tmeta` soak (`exp13c`).** 1,000 snapshot, write and delete cycles with 10 live `thin_delta` probes ran in `344.4 s`. `_tmeta` was at `0.93%` at its peak and `0.93%` at the end, so nothing leaked. The `thin_delta` of cycle 1000 took `44.1 ms`.
- **Online resize on LVM-thin (`exp12c`).** `lvresize -L 60G` followed by `resize2fs /dev/vda` completed in `425 ms` (`12G → 59G` usable).
- **Leaf cgroup OOM (`exp9`).** `cgroup.kill` ended a 3-process `setsid` tree (`BEFORE=3 -> AFTER=0`). A guest-wide OOM incremented `oom_kill 1` in the leaf `memory.events.local`, with no per-exec `memory.max`.

## Falsification trigger and cheapest test

- **Falsifier:** The `BlockDeviceSource` S3 upload or the delta restore fails SHA-256 verification, or a 5 GiB cold restore proves too slow without lazy reads through `vhost-user-blk` or `ublk`.
- **Test (Phase 1 vertical slice):** Upload a 5 GiB dirty Sandbox from Node 1 to S3 through `BlockDeviceSource`, delta-restore it onto Node 2, assert an exact SHA-256 match, and measure the wall-clock restore time.
