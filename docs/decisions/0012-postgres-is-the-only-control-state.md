# ADR 0012: PostgreSQL is the only Control state; disaster recovery uses standard PostgreSQL backups

- **Status:** Accepted and proven on bare metal (`docs/evidence/exp16-restore-drill-4f3ae29.json`: all acceptance items pass; loss window 3.6–4.5 s at `archive_timeout` 10 s, restore 28–36 s for a 1 GiB database, barrier lifted 4–6 s after `mark-restored`, cold start about 3 s). Supersedes the recovery-record parts of ADR 0009, 0010 and 0011 (transactional `recovery_outbox`, off-server recovery records, replay / `--rebuild-db-from-recovery`, S3 watermarks, `not_yet_recoverable` / `DeletePending` states).
- **Date:** 2026-12-01

## Context

Control kept a second copy of its state as encrypted recovery records in object storage, so that a lost database could be rebuilt by replaying them. The evidence after 13 two-part review rounds:

- Every round since `25541cc` found defects of the most severe rating in this subsystem: repeat rebuilds dropping saves, stale Controls writing records, abandoned-epoch records destroying newer ones, watermark checks bricking a healthy Control.
- `crates/control/src/recovery.rs` is 2,468 lines, with about 100 call sites and the largest share of the lifecycle tests.
- The records still do not cover organizations, users, API keys or SSH access, so a rebuild loses every account. Completing them means a second, hand-written persistence layer for every table, forever.
- The contract already promises continuous WAL archiving and a synchronous standby for hosted. The records duplicate what those give.

## Decision

1. **PostgreSQL is the only source of truth for Control state.** Delete the recovery outbox, recovery records, replay, the rebuild command, S3 watermarks and every "record written" durability state. Stop, Snapshot and Delete return plain results again.
2. **Disaster recovery is standard PostgreSQL tooling.** The reference setup is pgBackRest: continuous WAL archiving plus base backups to the backups bucket, run by the operator. Ortam ships reviewed configuration, health checks and an executable restore drill. Ortam does not wrap or reimplement backup. Hosted adds a synchronous standby.
3. **One Ortam step after a database restore: `ortam-control mark-restored`.** It durably allocates a new cluster epoch. Generations are compared as `(epoch, generation)` everywhere. Control refuses to start on a restored database until this has run (a restore changes the PostgreSQL timeline; Control stores the timeline it last ran on and compares).
4. **After `mark-restored`, the existing barrier applies** (ADR 0011): no Sandbox starts until every known node has stopped its VMs and reported in, or been fence-confirmed. Every local disk is quarantined; the operator can promote or discard one. Every Sandbox cold-restores from its last restore point in the restored database.
5. **The operator must stop the old Control before restoring.** `mark-restored` asks for explicit confirmation, like fence-confirm for a node. Old presigned links stay valid until they expire; uploads through them are create-only and land as orphans that GC sweeps, and object names are never reused.
6. **GC keeps everything any retained backup needs.** A pack, manifest or base image is deleted only after it has been unreferenced for longer than the backup retention horizon, measured from when it was last unreferenced. If the horizon cannot be established (for example the last successful backup is too old), destructive GC pauses and status says why.
7. **Kept unchanged:** master-key wrapping of pack keys and the Host CA key, Control-allocated packs and manifests with create-only presigned uploads, manifests in object storage, quarantine, the node barrier, the total lock order.

## What is given up

- **Revocations and deletes wait for the archive (added 2026-12-02).** API key and node revocations, SSH access removals, and Sandbox and Snapshot deletes wait for the WAL archive before they answer: Control ends the WAL segment after their commit and waits at most 10 s for PostgreSQL to archive it. `durable_off_server` in the answer says how that went: `true`; `false` when the archive did not confirm, and, without any wait, when no backup was reported since the last `mark-restored`; `null` with archiving off. A change answered `true` does not depend on `archive_timeout`.
- **Per-operation off-server durability.** A change committed in the un-archived WAL tail (about a minute with WAL archiving, none with a synchronous standby) is lost from Control's view in a disaster. A save in that window is not in the restored database; its disk is still quarantined on the node if the node survived. A delete in that window can reappear.
- **Security rollback in that window.** A key revocation, SSH access removal or membership removal made in the lost tail comes back. The restore runbook tells the operator to invalidate sessions and review recent revocations before reopening.

The measured loss window and restore time are release-gate numbers from the drill, not estimates.

## Acceptance (bare-metal drill, receipt committed)

1. Clean machine: restore PostgreSQL from the backups bucket with pgBackRest, run `mark-restored`, cold-start every Sandbox, data matches.
2. Lost WAL tail: a save and a delete made after the last archived WAL behave as described above.
3. Repeated restore, and restore to an earlier point, both end with one authority and one VM per Sandbox.
4. A zombie Control on the old database or old epoch cannot start a VM or get a completion accepted.
5. A node that is unreachable, and a node added after the backup, both hold the barrier until handled.
6. Stale presigned links: a late upload lands once (create-only) as an object nothing references. Retired allocations still in the database are swept after the longest link lifetime and the backup horizon; objects whose allocation rows vanished in the restore are not swept (accepted gap: seconds of uploads per disaster, storage cost only).
7. GC pauses when the backup horizon is unknown and never deletes what a retained backup references.
8. Measured: WAL archive lag (loss window) and time to restore at the test database size.
