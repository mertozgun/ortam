# ADR 0016: Capacity nobody has to manage — warm starts, eviction, idle auto-stop, disk limits

- **Status:** Accepted. Decision 4 (what idle means) is extended by [ADR 0019](0019-idle-means-no-activity.md). Built and tested on real PostgreSQL with fake nodes (`crates/control/tests/lifecycle.rs`), with the rules as pure functions under unit tests (`capacity.rs`, `idle.rs`, node `saved.rs`, `vm.rs`, `lvm.rs`); the eviction rule, the node's own check and the idle guards are mutation-checked. **Run on bare metal:** `spike/exp14_vertical_slice_2node.py` gate `14K` at `9d7bd06` ([receipt](../evidence/exp14-9d7bd06.json)).
- **Superseded in part by:** [ADR 0025](0025-local-disks-and-captures.md): point 3 (the free-space and metadata marks of a thin pool), and in point 2 the metadata level an eviction asks for and the background target's pool and metadata marks. The background target is room by ADR 0025's rule: one more default Start, or `--disk-free-target-pct` of the group beyond what running Sandboxes need, whichever is more. Room is [ADR 0025](0025-local-disks-and-captures.md)'s point 9, and room being wiped counts as room to come. Eviction checks that the reported disk is of the Sandbox's epoch and restore point, not its generation (`capacity::evictable`).
- **Date:** 2026-12-02

## Context

The contract promises three things that were not built: Stopped Sandboxes' local disks are an LRU cache, idle Sandboxes stop on their own, and a Sandbox's disk I/O is limited. Without them a daily user hits walls that only a person can clear: a pool full of stopped disks refuses every Start with `507`, forgotten Sandboxes hold a server's memory, and one Sandbox can take the NVMe from its neighbours.

Reading the code showed a fourth gap. Every Start restored the disk from object storage, also when the Sandbox had just been stopped on the same server with its disk still there (ADR 0011: "no exact-match cache reuse for now"). The local disk of a saved Stopped Sandbox was therefore worth nothing, and "evicting a cache" would have had no cache to speak of. The warm start comes first.

## Decision

### 1. A Start boots from the saved local disk when it is exactly the restore point

Control sends the restore point and its manifest. The node boots from its disk only if its own record (the sidecar) says the disk is from the current cluster epoch and unwritten since it was saved as exactly that restore point (`warm_disk_usable`), whatever Starts were tried since: the Sandbox's generation is its newest Start attempt's and fences runs, and says nothing about what a disk holds (2026-12-05). Only a disk ahead of storage is named by its generation (`must_use_local_cache`, `expected_cache_generation`). Anything else is a cold restore, as before. So Control never has to be right about what a node holds: a disk that was evicted, lost or replaced costs a restore, never a wrong disk.

This replaces item 2 of Decision 1 in ADR 0011. What that item protected still holds: a disk from before a database restore is from an older epoch and is never booted (it is in quarantine anyway), and a disk that is ahead of storage is still used only through `must_use_local_cache`.

A saved disk that is booted is a cache being used up. Right before it launches the VM the node records the disk as written, at the new generation, and as doomed: if the VM does not come up, the disk is removed whole, as a half-restored one is. The first record written once the VM is up lifts that. A doomed disk is not reported to Control, never booted and never saved. The node removes doomed disks after each heartbeat answer and at no other time: only then does it know that no database restore, and no quarantine after re-enrollment, claims the disk; such a disk goes to quarantine like every disk. A removal that fails is tried again after the next answer. A VM that cannot be stopped is kept, journaled `Stopping`, and never taken for running: the heartbeat stops it as soon as systemd lets it, and its disk stays doomed and is removed then. That holds for a Start whose VM failed and could not be stopped, and for a VM found at node startup on a disk that is still doomed (the node stops that one if it can). A Start that restores from object storage does the same with the disk it builds: before it touches the disk it replaces any older record with its own, written and doomed, and the record written once the VM is up lifts the mark. So a restore or boot that fails, also over the doomed disk of an earlier failed Start, leaves a disk the node knows to remove. A Start the node refuses before the launch (no free slot, a wrong base copy) leaves the disk and its record as they are: the disk stays the unwritten copy of its restore point, warm and evictable. So does a Start that never reached the node, or that another node refused. A Start whose VM was never launched puts the record of the saved disk back as it was. A refusal by the restore fence changes nothing: that disk goes to quarantine as it was. When Control never hears the refusal and the Sandbox ends `Lost`, the kept disk is not taken for a copy newer than storage: the heartbeat adopts a `Lost` Sandbox's local disk only when the node reports it written, or saved as a restore point Control never committed, and nothing newer may have come up since (a run that reached Running, a Promote that succeeded, or a Start or Promote whose end nobody saw). Whether a node's disk is kept, adopted, deleted or quarantined follows from facts about it, never from a Start that was tried: [ADR 0025](0025-local-disks-and-captures.md)'s table (point 9). A disk is deleted only when it is provably redundant (clean, saved as a restore point Control committed, and something else is the Sandbox's), and one that may hold what no committed restore point holds is quarantined. A warm start needs no base image and fetches none, but a held copy of its base that the node knows to be the wrong image refuses it like any other Start.

Placement prefers the node that holds the saved disk. If that node lacks room or memory, the Sandbox starts cold on another node that has both; other Sandboxes' disks are evicted only when no node can take it otherwise.

Status shows `next_start`: `warm` or `cold` (`null` while a Sandbox's only newest copy is on a server that is not online). Which server holds the disk is `node_id`, for operator keys only.

### 2. Control evicts saved stopped disks, least recently used first; the node double-checks

**The rule** is one function, `capacity::evictable`. A local disk is only a cache when the Sandbox is `Stopped`, or `Lost` with nothing newer than storage (its recovery then restores from storage; such a disk goes after every ordinary one), on the node that reports the disk, has no open activation, has `save_status = 'current'`, is not ahead of storage (so no retry is pending), has no quarantined copy awaiting the operator, has a restore point, and the node reports the disk at the Sandbox's authoritative epoch (whatever its generation: Starts tried since change nothing of it), unwritten since it was saved as exactly that restore point. Everything else is kept. ADR 0015 already required that a Stopped disk that is ahead of storage is never deleted; this is where that is enforced for eviction.

**Who decides.** Control alone picks victims, from the node's last heartbeat inventory joined with its own rows, ordered by when the Sandbox last stopped running. It sends the node one request (`POST /internal/v1/disks/evict`): every evictable disk in that order, the free space wanted and the metadata level wanted, fenced by `(cluster_epoch, barrier_token)`. The node:

- for a Start, deletes nothing when even deleting every named disk could not make the room (it frees at most what their volumes map), so no cache is thrown away for a Start that is refused anyway. The background loop takes what it can get;
- otherwise works through the list and stops as soon as the pool has the room, or after 64 disks, so a request never deletes more than it needs and repeating it is harmless;
- for each disk tries the Sandbox's lock and skips a Sandbox that holds it (it is being started, stopped, saved or deleted), and deletes only if its sidecar agrees: at rest, at the named `(epoch, generation)`, unwritten since it was saved as exactly the named restore point, no save in flight (`evictable_at_rest`).

The node answers with what it deleted and the pool as measured afterwards. Every pool measurement a node hands out, in a heartbeat or in such an answer, carries a stamp (the node process's start, a count the node keeps in its state directory, and a count within that start). Control records an answer only if it is newer than the measurement on record and the node has neither enrolled again nor been revoked since, so one that a heartbeat overtook, or that comes from a node process restarted since, changes nothing; a heartbeat measured before such an answer keeps the answer's figures. A heartbeat older than one taken, or of an earlier start, is refused whole ([ADR 0008](0008-activations-lifecycle-and-control-pack-keys.md)). With the numbers Control takes the deleted disks, at the generation it named, out of its inventory.

The node's record calls a disk unwritten only while it also names the restore point the disk equals: after a Final upload, after a save of the stopped disk (in the write that names that upload), or when a save found nothing changed. It is withdrawn when an upload turns out not to be the one Control committed.

**Why this is safe under any interleaving.** A disk is deleted only when Control's row says restore point R is the Sandbox's newest state and the node's record says the disk is exactly R. A Start of the victim takes the same lock on the node: if it gets there first, the disk is at a new generation and written, and the eviction leaves it; if the eviction gets there first, the Start finds no disk and restores R. There is no state in between: the node removes the snapshots first, the disk last, and the sidecar after that.

**When.** A Start that is refused only for lack of pool space or metadata headroom on a node it could otherwise use asks that node to make the room and tries again, at most 4 times. The reservation itself is unchanged: it happens atomically in the Start's transaction, against the pool numbers the node measured, so two Starts racing for the last room cannot both get it. When no node can make the room, the Start is refused with the same `507` as before. The room a Start needs, and reserves until it ends, now includes the base image when the node does not hold it yet.

**Background target.** A loop keeps `--disk-free-target-pct` (default 10) of every pool free and its metadata below 70%, by the same request.

### 3. The free-space and metadata marks, from measurement

Measured on the lab server (kernel 6.8.0, thin pools on throwaway loop devices; scripts `spike/exp17_thin_pool_*.sh`, [receipt with their output](../evidence/exp17-thin-pool-full.json)):

| What | Measured |
|---|---|
| Throughput near full | No slowdown: 432 MB/s direct writes at 97% data |
| Data at 100% | Every write on every volume is held for 60 s (61.5 s measured), then fails; `lvcreate` of a snapshot is refused |
| Recovery from data full | One `lvremove` (0.15 s) returns the space at once and the pool is back in write mode within the second |
| `lvremove` of a volume with 1,000 MiB mapped | 0.16 s; data and metadata usage are down when the command returns |
| Metadata at 75% on a 4 MiB metadata volume | `lvcreate` refused ("free space in thin pool reached threshold") |
| Metadata at 100% | Pool goes to fail mode: I/O errors on every volume, `lvremove` fails, nothing recovers online |

So there is no "pool gets slow" zone to stay out of: the pool works until it is full and then stops. Eviction is fast and synchronous, which makes evicting at Start cheap (a Start that first had one disk evicted took 3.2 s, against 2.3 s for the Starts before it). The free-space target exists for what the reservation does not cover: a running Sandbox's disk and its last-saved snapshot share blocks until the Sandbox overwrites them, so between two saves it can take more than its reserved size. 10% is the default; it is a margin, not a guarantee (see Open). Metadata is different: full metadata is unrecoverable online, so the background loop acts at 70%, ten points before Starts are refused (80%, ADR 0011) and below the 75% at which LVM itself refuses new volumes on a small metadata volume.

### 4. Idle auto-stop

**Idle** means: no open SSH session and no running Execution. One sentence a user can check. Disk writes are not a signal: a quiet Ubuntu writes now and then, a chatty daemon writes always, and either way the answer would surprise someone.

Each Sandbox has `idle_stop_secs` (`null`: never; minimum 60), set at Create or by PATCH; a Sandbox created without it gets `--idle-stop-default-secs` (0, never, since 2026-12-02; it was 600. Use inside the VM with nobody connected is not counted yet, so a default that stops Sandboxes would end work left in `tmux` or under `nohup`; the default returns to a time once that use is counted). Control keeps `activations.last_active_at`, the last sign of use: the Sandbox came up, Control let an SSH login in, it accepted an Execution, someone set `idle_stop_secs`, or a node report showed an open session or a running Execution. A node that could not ask its `ortam-ssh` which sessions are open says so, and every Sandbox on it counts as in use. A loop like the autosave scheduler (same bounds per node) stops a Sandbox once its last sign of use is `idle_stop_secs` old. The Stop is the ordinary one with `end_reason = 'idle'`; status shows it as `stop_reason` (`idle`, or `stopped` after a Stop request).

The loop decides, and the Stop decides again under the Sandbox's row lock (`idle::idle_decision`). A new Execution and an SSH login take the same lock: either they are counted before the Stop looks, or the Stop has the Sandbox first and they are refused as during any Stop. A Sandbox is kept running by:

- an open session or a live Execution;
- a last sign of use newer than `idle_stop_secs`;
- a report from its node older than 15 s: Control then knows nothing current about sessions. (The node asks for the open sessions last, right before it sends a report, and says "unknown" when the answer took more than 5 s);
- a restore barrier;
- **a periodic save that failed in this run with none succeeding since** (`autosave.failing` in status; an attempt that was cancelled counts as neither). A Stop then ends with the newest files on one server only: the Sandbox can start only there and its disk cannot be evicted. Left running it costs memory, and its saves keep being retried. So it runs until a save succeeds.

### 5. Disk I/O limits

Every VM gets one Cloud Hypervisor rate limit group shared by all its disks: 150 MiB/s and 3,000 operations per second (`--disk-mib-per-sec`, `--disk-iops` on the node; 0: no limit). Each bucket holds one second of its rate. That is the whole burst policy: after a quiet second a VM may do up to twice the rate for one second, then the plain rate. Measured with `fio` in a guest (gate `14K`): sequential write 158.9 MiB/s and read 155.0 MiB/s over 15 s, 4 KiB random read 3,059 and write 2,987 IOPS; 263.4 MiB/s in the first second after a quiet time. With both limits off the same Sandbox wrote 2,219.3 MiB/s and read 113,194 IOPS. A neighbour doing 200 small writes a second saw a 99th-percentile latency of 1.94 ms beside a noisy Sandbox with the limit (0.91 ms alone) and 6.85 ms without it (0.96 ms alone).

No one-time boot allowance was added, because boot does not need one: a first boot took 1472 ms with the limit (1427 ms at `2ddb344` without), and a warm Start of a Sandbox on NVMe took 1706 ms with the limit and 2034 ms with the node's limits off.

Saves read the disk's snapshot on the host, outside the VM, so the limit cannot slow them: the 512 MiB autosave of gate `14F` uploaded at 350.5 MiB/s (297.5 MiB/s at `2ddb344`, before the limit), and its Stop during an upload took 3483 ms (3471 ms).

## Consequences

- A pool full of stopped Sandboxes no longer refuses Starts. `507` now means that running Sandboxes, unsaved disks and quarantined disks fill the pool.
- A Sandbox that stopped and starts again on its server skips the restore (1.7 s warm on NVMe; on the gate's small pool 3.0 s warm against 13.2 s cold for a Sandbox with 2 GiB written, of which 11.5 s is the restore).
- Output of finished commands is kept on the server that ran them, with the disk. Evicting the disk removes it, as moving the Sandbox to another server already did.
- While an idle Stop saves the disk (seconds), an SSH login or an Execute is refused, as during a Stop someone asked for.
- `auto_stop_idle_secs` (never read) is replaced by `idle_stop_secs`.

## Open

- **Accounting of snapshot blocks.** Closed by [ADR 0021](0021-pool-capacity-rule.md): a Start needs room for three copies of every running disk. The free-space target is no longer what keeps a pool from filling.
- **A Start needs the full disk size free beyond what running Sandboxes reserved, even when its disk is already on the node, and although running disks have used part of their reservation already** (the rule ADR 0011 set). As an admission test that is only cautious. As an eviction target it evicts warm disks earlier than the pool needs, and a Sandbox ahead of storage on a pool full of running Sandboxes cannot start until room appears. Reserving what is not yet allocated needs the node to report allocated sizes per disk.
- **SSH and Execute during `Stopping`** are refused; they could wait for the Stop and then wake the Sandbox. With idle auto-stop a user can meet that without having asked for a Stop.
- **Output of an evicted Sandbox's finished commands is gone.** Storing finished output in object storage (architecture, "Execution output spooling") would end that.
- The node logs why it keeps a disk Control named, and does not report it back; Control names the same disk again next time.
- A Start's VM that failed and could not be stopped, in the Start or at a node start, never counts as running: the heartbeat stops it as soon as systemd lets it, and its disk, doomed unless it is ahead of storage, is removed then; the Sandbox recovers from its restore point. While systemd cannot stop it, the Sandbox stays `Starting`.
- A state directory whose writes fail (no space, a flush that fails after the rename) can leave a journal or disk record that does not say what happened: a Start that cannot put its disk's record back keeps a disk it meant to drop, which Control may then take for the newest copy; a journal left `Running` by a failed Start while it stops its VM is reported for that moment; an idle Stop that found the VM in use and cannot put its journal back leaves `Stopping`, and the heartbeat carries the Stop out. Such a Start or Stop answers an error, and the heartbeat settles what it can; the node fails in many other ways first.
- A warm Start that fails after its VM was launched runs only on real LVM. Its rules have unit tests (`doomed_disk_removable`, the startup check, what a doomed disk is excluded from); the failing boot itself has no automated test, and neither has the place in the heartbeat loop where doomed disks are removed. Gate `14K` covers the warm Start and a Start refused before launch.
- A heartbeat that is still on its way when its node process is replaced is taken only if it arrives before anything of the new process (a heartbeat or an eviction answer); it is then simply the older report, and the new process's first one follows. Arriving after, it is refused whole.
- The CLI has no flag for `idle_stop_secs` yet.
