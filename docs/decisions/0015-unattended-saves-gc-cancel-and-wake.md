# ADR 0015: Unattended work: Final upload retry, GC loop, cancel, Execute wakes

- **Status:** Accepted. Built and tested on real PostgreSQL with fake nodes (`crates/control/tests/lifecycle.rs`, node unit tests; guards mutation-checked). Run on bare metal: the node side of the retry and of cancel runs real LVM and guest processes; `spike/exp14_vertical_slice_2node.py` gate `14G` covers them and passed at `c898b73` ([receipt](../evidence/exp14-c898b73.json)).
- **Date:** 2026-12-02

## Context

A readiness study found four things that only worked when a person remembered them, or did not work at all:

- When the Final upload at Stop failed (storage down), the Sandbox ended `Stopped` with `save_status: "failed"` and its newest data on one server only. Nothing tried again until someone started the Sandbox.
- Garbage collection ran only when someone called `POST /v1/gc/run`.
- A running Execution could not be cancelled.
- The contract says Execute wakes a Stopped Sandbox; the API answered `409`.

It also found two small API holes: `protected` could be set at Create and never cleared, and the SSH access list could be replaced but not read.

## Decision

### 1. A failed Final upload is retried until the disk is saved

1. **Control retries, in a loop of the autosave kind.** `crates/control/src/save_retry.rs` looks for Sandboxes that are `Stopped`, ahead of storage and due, on an online node, and saves each through the one save function (`save_sandbox`, kind `StoppedDisk`): Control allocates the pack and the manifest and signs the links, the node uploads, Control verifies and commits. There is no second upload path. The loop shares `spawn_save_loop` with the autosave scheduler: one retry at a time per Sandbox, at most `--autosave-max-per-node` per node (counted apart from autosaves), the in-flight list only in memory.
2. **Backoff.** The first retry comes `--save-retry-base-secs` (default 30, `0` turns retries off) after the failed Stop. Every failed retry doubles the wait, up to 32 times the base (16 minutes by default). The count, the next attempt and the last error are on the Sandbox row (`save_retry_attempts`, `save_retry_next_at`, `save_retry_error`).
3. **Start, Delete and a database restore win.** The retry holds no lock and no activation while the node uploads, so nothing waits for it. It commits only if the Sandbox is still `Stopped` on the same `(epoch, generation)` and the same restore point as when the retry began (`lock_unmoved_tx`, the same check every save uses). Every Start raises the generation, also one that fails; a restore raises the epoch; Delete changes the state; another save moves the restore point. A retry that fails this check is thrown away: its pack and manifest are retired and GC removes them.
4. **On success** the Sandbox has a new restore point, `save_status: "current"` and is no longer ahead. If the node finds the stopped disk equal to the last save, nothing is uploaded and the Sandbox is settled the same way without a new restore point.
5. **Status.** `GET /v1/sandboxes/{id}` shows `save_retry` while a Stopped Sandbox is ahead: `attempts`, `next_attempt_at`, and for operator keys the last error (`host_detail`).
6. **What the node keeps and does.** After a failed Final upload the node keeps the stopped disk, its sidecar (which names the generation the disk last ran as) and its "last saved" snapshot. Control asks a node to remove a disk that is ahead only when the Sandbox is deleted or after an operator fence-confirmed the node, and the node refuses any other request to remove a disk it holds as dirty. The new call `/internal/v1/sandboxes/save-stopped` takes a Snapshot request. Under the Sandbox lock the node checks that no VM runs, nothing is starting or stopping, and the sidecar holds the generation Control named (`stopped_disk_at_rest` in `crates/node/src/saved.rs`); it settles the pending snapshot, snapshots the disk and compares it with "last saved". It uploads without the lock. Then, under the lock again and after the same check, it keeps the snapshot as the pending save (ADR 0013, point 9) and marks the disk clean in the sidecar. A retry that Control did not commit therefore costs nothing later: the next one is still incremental.
7. **A Start cancels the upload.** The save uses the node's one-save-per-Sandbox slot, so a Start or a Delete for the Sandbox drops the upload and the node answers `409`. The disk is untouched: the retry only ever reads a snapshot of it.
8. **The node marks the disk clean before Control has committed**, exactly as Stop already does. Until the commit, Control still holds the Sandbox as ahead and will not remove or replace the disk, so nothing depends on the node's flag in that window. Without this, a disk whose save was committed would stay "dirty" on the node and could never be cleaned up after the Sandbox moves to another server.

**Not covered:**

- ~~A `Lost` Sandbox whose disk is intact on a live node (the VM crashed) is not retried.~~ Changed 2026-12-03, see point 9: it is saved like a stopped disk.
- No eviction of stopped disks exists yet. When it is built it must never take a disk that is ahead of storage.
- While the holding server is down, nothing can be retried. The Sandbox stays `failed` and says so.
- Only a Stop whose node answered "stopped, upload failed" ends `Stopped`. A Stop whose call to the node failed, or whose upload Control could not verify, stays `Stopping` and becomes `Lost` with its disk intact once the node confirms the VM is gone, as before; that disk is then saved as in point 9.
- One attempt goes on while it moves data, like an autosave, and gives up once it has moved nothing for 150 s or an hour after it began ([ADR 0027](0027-size-and-disk.md)); the next attempt starts over. The same bound applies to the Final upload at Stop.
- Between a retry's upload and Control's commit the node's sidecar already says the disk is clean. If Control does not commit and a later Start writes to the disk and then fails before the node records it, the node's own refusal to remove a dirty disk does not cover those writes. Control still holds the Sandbox as ahead and sends no removal, so nothing is lost; one of two safeguards is off in that window.

### 1b. A lost VM's disk is saved too (2026-12-03)

9. **A `Lost` Sandbox whose disk is intact is saved like a stopped disk.** A VM that ends without a Stop (a crash, the memory limit, a server reboot) leaves its Sandbox `Lost` with `recovery_state: "local_disk_intact"` and its newest writes on that server only. Nothing saved them before: autosave needs `Running`, the retry needed `Stopped`, eviction skips `Lost`; a Sandbox nobody woke kept them on one server for as long as it took that server to fail. The retry loop now takes every Sandbox whose disk is ahead of storage at rest (`save_retry::AHEAD_AT_REST`): `Stopped`, or `Lost` with `local_disk_intact`, ahead of storage, with no activation open. It is due at once: entering `Lost` with `local_disk_intact` starts the retry count over. The node side is the same `save-stopped` call; the node's reaper of a dead VM, and its boot recovery after a reboot, leave the journal `Idle`, so `stopped_disk_at_rest` holds, and the reaper cancels an autosave of the dead VM that would hold the slot. The disk is crash-consistent: what a Start from it would boot.
10. **Once saved, the Sandbox is `Stopped`**, `save_status: "current"`, `recovery_state` cleared and `stop_reason: "vm_lost"` (a column now, written by Stop and by this save), so it can be evicted, starts on any server, and still says that its VM was lost. Clearing only `local_ahead_of_s3` would not do: a `Lost` Sandbox that is not ahead is rolled back by Start and needs `"recover": true`.
11. **The commit checks more than point 3** (`lock_unmoved_disk_tx`): the state seen when the save began (`Stopped` or `Lost`), the disk generation, the node, that the disk is still ahead at rest, and that the node is not fenced, revoked or quarantining on rejoin. A fence-confirm, a Start (also a wake by SSH or Execute) or a quarantine during the upload makes the save count for nothing. A failed attempt sets `save_status: "failed"`, and status shows `save_retry` for such a `Lost` Sandbox as for a Stopped one.

### 2. GC runs on an interval

1. **A loop in Control** (`spawn_gc_loop` in `crates/control/src/snapshots_gc.rs`) runs GC every `--gc-interval-secs` (default 3600, `0` turns the loop off), first right after start. `POST /v1/gc/run` stays.
2. **Runs never overlap.** One in-process lock: a run asked for while another is under way waits for it, then runs. That is enough because one Control serves a database; two overlapping runs would also be safe (packs are claimed with row locks and deletes can be repeated), only wasteful.
3. **Nothing else changes.** The loop calls the same GC pass: it deletes nothing without a recent backup report, keeps the backup retention window and takes locks in the order of ADR 0011.
4. **Cluster status** shows `gc_interval_secs` and `last_gc_run` (when, `interval` or `manual`, whether it was paused and why, how much it deleted, or the error). The last run is kept in memory only: after a restart the loop runs again at once.

### 3. Cancel

1. `POST /v1/executions/{id}/cancel` asks the node that runs the Execution to kill its cgroup in the guest (`ExecCancel`, the same `cgroup.kill` a timeout uses).
2. **One writer, one outcome.** Control does not record the cancel request. The node's stream sees the command end and reports it, as for every Execution. The outcome is `cancelled` when a cancel was asked for and a signal ended the command; a command that finished by itself just before the kill keeps its own exit (`exit_outcome` in `crates/node/src/exec.rs`). Control records the first completion and nothing replaces it; anything later lands in `learned_state`.
3. **Idempotent.** Cancelling an Execution that has ended changes nothing and does not go to the node. The answer is the Execution as `GET` shows it; Control waits up to 5 s for the node's report so that the answer usually carries the final outcome.
4. Cancel is sent only to the activation the Execution runs in. When the Sandbox is stopping or its server is gone, that path ends the Execution (`interrupted`, `machine_lost`).
5. **Limits, accepted:** the cancel flag lives on the node, not in the guest. A cancel that arrives in the instant after launch, before the guest has put the command in its cgroup, kills nothing; the answer then shows the Execution unfinished and the cancel can be repeated. A command that a signal of its own ended just before a cancel arrived is reported `cancelled`. Closing both needs the guest to order cancel and exit itself (`ortam-guest` is unchanged by this ADR).
6. **Limit:** an Execution whose launch outcome is `unknown`, or one that was running when `ortam-node` restarted, has no stream left to report its end. The kill is still delivered; the Execution keeps its recorded outcome until its Sandbox stops.

### 4. Execute wakes a Stopped Sandbox

1. `POST /v1/sandboxes/{id}/executions` on a `Stopped` Sandbox starts it first, through the same function as Start, with Ortam choosing the server. Start's refusals are the answer: no capacity (`503`, `507`), the restore barrier, a disk that is ahead on an offline server (`409`).
2. **One Start for many Executes.** Start already lets exactly one request through. An Execute that loses that race, or that finds the Sandbox `Starting`, waits for the Start to end and then runs. If that Start ends without the Sandbox running, the waiting Execute is refused (`409`, with the ended activation and its reason as operator-only detail) and does not start the Sandbox again: a Start that fails is tried once, not once per waiting request. An Execute makes at most one Start attempt of its own.
3. **A `Lost` Sandbox is not woken.** Recovering it can roll its disk back to the restore point, and only an explicit Start does that. The refusal is made inside Start's own transaction (`recover_lost`), so a Sandbox that becomes Lost while an Execute waits is not recovered either. (Since then the rule is one for Start, Execute and an SSH login: a Lost Sandbox whose own disk is intact on its server is started by any of them, and one that would be rolled back only by a Start with `"recover": true`. See the contract, "A `Lost` Sandbox is rolled back only when asked to".)

### 5. Small API holes

- `PATCH /v1/sandboxes/{id}` with `{"protected": true|false}` sets the flag in every state before `Deleted` and starts nothing. Renaming is not part of it: the contract does not promise it.
- `GET /v1/sandboxes/{id}/ssh-access` returns the list in the shape `PUT` takes, plus each key's fingerprint and creation time.

## Consequences

- After a storage outage during Stop, the save completes without an operator once storage is back and the server that holds the disk is up.
- Unreferenced objects are removed without an operator, within the same safety windows as before.
- `ortam-control` has two more loops and two more flags. `ortam-node` has two more calls.
- The execution outcome list gains `cancelled`.
