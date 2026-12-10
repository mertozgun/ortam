# ADR 0005: Mutual TLS between Control and nodes, exclusion held by Control (no self-kill), a measured shared-CPU ratio, and guest OOM invariants

- **Status:** Accepted. Amended: the 25s self-fencing watchdog on nodes was deleted, so a Control outage never kills VMs; the per-user Argon2id password moved onto the `users` table.
- **Evidence rating:** Proven in `exp4`, `exp9` and `exp13d`: 24-VM density, real CPU build scaling at `1/8/16/24` VMs, KSM=0, guest OOM survival, `cgroup.kill`. Designed / Unverified: mutual-TLS RPC in a cluster of several nodes, exclusion during a Control outage, and `fence-confirm`.
- **Date:** 2026-11-30
- **Evidence:** [`../evidence/exp4-density-oom.json`](../evidence/exp4-density-oom.json), [`../evidence/exp9-guest-cgroups.json`](../evidence/exp9-guest-cgroups.json), [`../evidence/exp13-hardening-20261130T230648Z.json`](../evidence/exp13-hardening-20261130T230648Z.json) (`13d`)

## Decision

1. **Mutual TLS always.** HTTP and RPC between `ortam-control` and `ortam-node` or `ortam-ssh` use mutual TLS with standard node client certificates. The address is `127.0.0.1` on a 1-node install and a private LAN or WireGuard on 2 or more nodes. `node_id` and a monotonic `activation_generation` are in PostgreSQL from migration 001.
2. **Optional modules, not a global `if mode` switch.** Cloud supply, a published price book, self-signup and approval for several organizations, email, OAuth, OIDC, and the `ORTAM_SYNCHRONOUS_STANDBYS` write gate are left unconfigured when unused. Per-user local Argon2id passwords are in `password_credentials(user_id)`, on the same `users` / `sessions` / `identities` account model as OIDC.
3. **Exclusion during Control outages and node failures (the 25s self-fencing is deleted).**
   - A node never kills its running VMs because Control is unreachable. A 2-minute Control upgrade, migration, or outage leaves every running Sandbox and Execution untouched. The earlier draft's 25s lease self-fence contradicted this.
   - If a node stops sending heartbeats (`60 s`), Control marks its Sandboxes `Lost` (`recovery_state: "rollback_to_restore_point"`). Control refuses to start them on another node until termination is positively confirmed: the old node reconnects and reports them stopped, an IPMI or cloud power-off succeeds, or the operator runs `ortam node fence-confirm`. A monotonic `authoritative_generation`, checked atomically in PostgreSQL, prevents a returning stale node from overwriting newer S3 restore points.
4. **Packing and a provisional CPU default.**
   - KSM is off (`0`), and host RAM is not overcommitted.
   - Disk is a strict `1.0×` LRU cache (ADR 0002).
   - The provisional default is `2.0×` vCPUs per hardware thread. The operator can set `1.0×`–`3.0×`. The hosted ratio and the size catalog will be set later from measured real workloads. The controls are `cpu.weight` and `cpu.max`.
   - `virtio-blk` rate limiters are `150 MiB/s` and `3,000 IOPS`.
5. **Guest OOM invariants (`exp4`, `exp9`).** `ortam-guest.service` sets `OOMScoreAdjust=-1000`, `OOMPolicy=continue`, and `MemoryMin=64M`. Every spawned child resets `/proc/self/oom_score_adj = 0` in `pre_exec` and runs inside `/sys/fs/cgroup/ortam-exec/exec-<id>`.

## Measured evidence (`exp4`, `exp9`, `exp13d`)

**Real CPU build scaling (`exp13d`).** The workload was a 16-file `gcc -O2 make -j2` build inside 2-vCPU VMs, on an 8C/16T EPYC 7232P with kernel `6.8.0-151-generic`.

| VMs | vCPUs per thread | vCPUs per physical core | Build p50 | Relative to 1 VM | `ortam-guest` ping p99 |
|---|---|---|---|---|---|
| 1 | `0.125×` | | `10.56s` | `1.00×` | `3.16 ms` |
| 8 | `1.0×` | `2.0×` | `17.38s` | `1.65×` | `5.70 ms` |
| 16 | `2.0×` | `4.0×` | `33.51s` | `3.17×` | `19.82 ms` |
| 24 | `3.0×` | `6.0×` | `49.94s` | `4.73×` (p95 `4.86×`) | `26.58 ms` |

There were `0` timeouts and `0` OOMs across all 49 builds.

**Memory and OOM with 24 VMs (`exp4`, `exp9`).** The median idle RSS was `402.3 MiB` per VM (`9.6 GiB` in total of `62 GiB`, KSM=0). A sibling's 4 MiB fsync took `42.2 ms` p50 under heavy disk load. `ortam-guest` survived a guest OOM. The leaf `memory.events.local` incremented `oom_kill 1` even on a guest-wide OOM.

## Falsification trigger and cheapest test

- **Falsifier:** Stopping `ortam-control` for 3 minutes drops running VMs, or fails to block a duplicate Start on Node 2 before `fence-confirm`, or a returning stale Node 1 overwrites Node 2's S3 restore point.
- **Test (Phase 1 vertical slice):** Stop `ortam-control` for 3 minutes while a VM, an Execution and an SSH session run on Node 1, and assert that all survive. Then partition Node 1 and verify that a Start on Node 2 is refused until `fence-confirm`. Then reconnect Node 1 and verify that its stale save is rejected by `activation_generation`.
