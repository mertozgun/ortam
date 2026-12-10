# ADR 0002: LVM-thin (`dm-thin`), a strict `1.0×` LRU cache, a bounded `sync()`, and pause-only Live Snapshots

- **Status:** Accepted. Amended: the local thin pool is an LRU warm cache; off-server S3 is mandatory, with no `local_only`; a restore downloads the delta directly from S3; Stop is a bounded `2 s` `sync()` and then a power-cut.
- **Superseded in part by:** [ADR 0025](0025-local-disks-and-captures.md): the thin pool, pause-only snapshots and the clone of a base volume; a disk is a fully reserved volume of its own, saved while it runs. Still in force: off-server storage is required, the local disk of a Stopped Sandbox is a cache ([ADR 0016](0016-capacity-eviction-idle-stop-disk-limits.md)), and Stop runs a bounded `2 s` guest `sync()` before it ends the VM.
- **Evidence rating:** Proven on the patched kernel `6.8.0-151-generic`: 50/50 crash consistency under `pg_amcheck`, SQLite and `e2fsck`; live `thin_delta` under 8 VMs, bit for bit; a 1,000-cycle `_tmeta` soak; an online `12G→60G` resize. Designed / Unverified: the `BlockDeviceSource` S3 upload and a 5 GiB cold delta restore.
- **Date:** 2026-11-30
- **Evidence:** [`../evidence/exp2-storage-snapshots.json`](../evidence/exp2-storage-snapshots.json), [`../evidence/exp11-rigor-audit.json`](../evidence/exp11-rigor-audit.json) (`11a`, `11b`), [`../evidence/exp12-falsification-20261130T224107Z.json`](../evidence/exp12-falsification-20261130T224107Z.json) (`12b`, `12c`), [`../evidence/exp13-hardening-20261130T230648Z.json`](../evidence/exp13-hardening-20261130T230648Z.json) (`13b`, `13c`), [`../evidence/exp13a-crash50-20261130T232047Z.json`](../evidence/exp13a-crash50-20261130T232047Z.json), [`../evidence/exp13a-crash50-20261130T232248Z.json`](../evidence/exp13a-crash50-20261130T232248Z.json)

## Decision

1. Use LVM-thin (`dm-thin`) with `O_DIRECT` (`direct=on`) and a pre-sized `_tmeta` (`≥ 4 GiB` per TiB of pool).
2. Account disk capacity at a strict `1.0×`: there is no disk overcommit, the pool can never fill, and no VM is proactively paused (`vm.pause`) or stopped. When S3 is configured, treat the local thin pool as an LRU warm cache. Keep the LVs of Stopped Sandboxes locally for `~1.5 s` warm starts. Evict the least recently used Stopped LV, which must have a confirmed S3 restore point, only when a new `Create` or `Start` needs its `1.0×` slot.
3. On a cold S3 cache miss (a move to another node, or a Start after eviction), clone the node's local immutable `base_lv` (`~255 ms`). Then download in parallel only the changed non-base 1 MiB slots and write them directly into the LV (`pwrite`) before booting Cloud Hypervisor. There is no `RangeServer`, QSD, or NBD in v1.
4. Take a Live Snapshot in four steps: a bounded best-effort guest `sync()` (`1 s` ceiling), `vm.pause`, `lvcreate -s`, `vm.resume`. There is no `FIFREEZE` and no guest watchdog. On Stop, run a bounded `2 s` best-effort guest `sync()` and then cut the VMM's power at once. The `sync()` flushes recent page cache that was not `fsync`'d, without waiting for slow `dockerd` or `systemd` shutdowns. Stop then cancels any unfinished periodic autosave and uploads one clean `Final` diff from the last published restore point.

## Measured evidence (patched `6.8.0-151-generic`)

1. **Why XFS was rejected (CVE-2026-64600, RefluXFS).** Concurrent `O_DIRECT` writes to reflinked XFS files on kernels `< 6.8.0-147` can bypass copy-on-write and silently corrupt blocks shared with the base or a sibling. `dm-thin` does not have that class of bug.
2. **50/50 pause-only crash consistency (`exp13a-crash50-20261130T232248Z.json`).** The load was concurrent PostgreSQL (`--data-checksums` with `pgbench`), SQLite WAL (`synchronous=FULL`), and file churn. 50/50 pause-only snapshots passed all of these checks:
   - boot recovery;
   - `pg_amcheck -d postgres --heapallindexed` (0 errors);
   - 0 lost externally acknowledged commits (`15 → 175` on both PostgreSQL and SQLite);
   - SQLite `PRAGMA integrity_check == ok`;
   - `e2fsck -fn` after the stop.

   The stall was `239.4 ms` median and `265.5 ms` maximum.

   The failed run is preserved as [`exp13a-crash50-20261130T232047Z.json`](../evidence/exp13a-crash50-20261130T232047Z.json). It showed that writes without an `fsync`, still in the guest's 30s dirty page cache, can be NUL-filled on a raw pause-only snapshot. The bounded best-effort guest `sync()` flushes recent developer writes when the guest is healthy, and a hostile or dead `ortam-guest` cannot block it. The contract states that only `fsync()`'d writes are guaranteed to survive.
3. **Live `thin_delta` under several VMs, bit for bit (`exp13b`).** While 8 VMs wrote heavily to the same thin pool, a live `thin_delta` ran in `79.8 ms` and reconstructed S2 bit for bit. All 8 VMs reported 0 I/O errors.
4. **1,000-cycle `_tmeta` soak (`exp13c`).** 1,000 snapshot, write and delete cycles with 10 live `thin_delta` probes completed in `344.4 s`. `_tmeta` was at `0.93%` at its peak and `0.93%` at the end, so nothing leaked. The `thin_delta` of cycle 1000 took `44.1 ms`.
5. **Online resize (`exp12c`).** `lvresize -L 60G` followed by an online `resize2fs /dev/vda` succeeded in `425 ms` (`12G → 59G` usable).

## Falsification trigger and cheapest test

- **Falsifier:** A cold S3 delta restore of a 5–20 GiB agent disk routinely exceeds the start expectations of SSH, VS Code or an agent, or `BlockDeviceSource` fails SHA-256 verification.
- **Test (Phase 1 vertical slice):** Upload a 5 GiB dirty Sandbox from Node 1 to S3 through `BlockDeviceSource`, delta-restore it onto Node 2, and verify exact SHA-256 parity and the real cold-start latency.
