# Watch a cluster

Two things tell you whether an install is healthy: `GET /health` and cluster status. Point your monitoring at both. To check one machine itself, run [`ortam-doctor`](doctor.md) on it.

## `/health`

`GET /health` needs no key. It answers `200 {"ok": true}` when Control can run a query on its database, and `503 {"ok": false, "error": "Control cannot reach its database"}` when it cannot within 3 seconds. The reason is in Control's log (`health_database_unreachable`), not in the answer, because anyone may ask. A Control that loses the database connection that holds its instance lock stops within about 6 seconds, so a dead database usually shows as no answer at all.

`/health` checks nothing else. Use it for a load balancer or a service check. Everything that needs a judgement, such as how old a heartbeat or a backup may be, is in cluster status.

## Cluster status

`GET /v1/cluster/status` needs an operator key. `ortam cluster status` shows it as text; `ortam --json cluster status` prints the API's answer, which is what a script should read. Times are RFC 3339 in UTC; ages are in seconds, counted on the database's clock. Revoked servers are left out.

### Alert on these

A cluster is healthy when none of these holds. The fields under `nodes[]` other than `status` count only for a server whose `status` is `online`.

| Field | Alert when | What it means |
|---|---|---|
| `nodes[].status` | not `online`, except for a server you fenced on purpose | `unreachable`: no heartbeat for `--node-timeout-secs` (60 by default; Control checks every third of that, 1 to 10 seconds apart, so at the default it can take up to about 70 s; heartbeats come every 3 seconds, and `heartbeat_age_secs` shows the age of the last). Its running Sandboxes are `Lost`. `fenced`: an operator fenced it. |
| `nodes[].protocol_supported` | not `true` | `false`: the server's release is too old or too new for this Control; see [Upgrade](upgrade.md). `null` until the server has reported its protocol. |
| `nodes[].network_fault` | not `null` | The server cannot enforce its Sandbox network in full, and says why. What each message means is in [networking](networking.md#when-the-node-cannot-keep-the-network). |
| `nodes[].storage_fault` | not `null` | The server's storage is not whole, and Control places no Sandbox there while it is set. The text says why: a drive of the volume group is missing, is another drive than it was, cannot be told apart from others, or is mapped by another device; saves have waited more than 10 seconds for a drive; a thread of a save lane is not locked in memory; the write marker failed (an unqualified kernel, or its self-test at start, see [host requirements](host-requirements.md#kernel)); or the group cannot be measured. Sandboxes there keep running. A drive that hangs can hold every save lane of its server, so the saves of Sandboxes on healthy drives wait too. Replace the drive, or fix the cause and restart `ortam-node`. |
| `nodes[].wipe_debt_mib`, `nodes[].wipe_fault` | `wipe_debt_mib` above 0 for much longer than `wipe_eta_secs`, or `wipe_fault` not `null` | Room the server is wiping before it can use it again ([Capacity](capacity.md#wiping-before-reuse)). `wipe_eta_secs` is how long that takes on drives that are not busy otherwise. If it stays, `wipe_fault` says why: `failed: ` and the error (tried again every 10 seconds; see the node's log), or `stalled: ` (the wipe did nothing for two minutes). |
| `nodes[].foreign_disk_mib` | above 0 | The volume group holds volumes that are not Ortam's. The node does not use their room. Remove them; their room is the node's after its next start. |
| `saves.attention` | not empty | Each entry names a Sandbox and says what is wrong: `newest_data_only_on_server` (a Stopped or `Lost` Sandbox holds newer data on its server than in object storage, because its save at Stop failed or its VM ended without one; Ortam retries the save unless `--save-retry-base-secs` is `0`; do not wipe that server), `autosave_failing` (an autosave of the current run failed and none has succeeded since), or `save_behind` (a running Sandbox has gone more than two autosave intervals without a save). `error` is the last error when it is known. Control does not probe object storage by itself: an outage shows here, as failing and late saves with their errors. |
| `wal_archive.failing` | `true` | PostgreSQL's last attempt to archive a WAL segment failed and none succeeded since (from `pg_stat_archiver`). A database restore would lose what was written since the last archived segment. |
| `backup_late` | `true` | No backup was reported for more than 26 hours (the daily full backup did not run or failed), or none ever. `last_backup_age_secs` is the time since the last report, `null` when there was none. From `backup_max_age_secs` (2 days by default) garbage collection pauses. |
| `oldest_backup_too_old` | `true` | The oldest backup the repository keeps (`oldest_backup_age_secs`) is more than 8 days old: daily full backups failed, and pgBackRest keeps the older ones. Garbage collection keeps unused objects as long, longer than the bucket is planned for ([Capacity](capacity.md#how-long-unused-objects-stay)). |
| `bucket.level` | not `ok` | `warning`: what Control stored in the Sandboxes' bucket reached 80% of the bucket's limit of objects or of bytes (`bucket.objects_used_pct`, `bucket.bytes_used_pct`); `critical`: 90%. The figures come from Control's database, counted at most a minute ago, and leave out uploads not committed yet. What a full bucket does and what to do: [Capacity](capacity.md#when-the-bucket-is-full). |
| `gc_paused_reason` | not `null` | Garbage collection deletes nothing: `no_backup_reported` or `last_backup_too_old`. Get a backup to succeed ([disaster recovery](disaster-recovery.md)). |
| `restore_barrier_active` | `true` | A database restore is being completed: Starts are refused until every server in `waiting_nodes` has cleared the barrier ([disaster recovery](disaster-recovery.md)). |
| `quarantined_disks` | has an entry with `status` `quarantined` | A server set a disk aside that may hold data not in object storage. Promote or discard each ([disaster recovery](disaster-recovery.md)). A `promoted` disk stays on its server and keeps its room until you discard it. |

### Look at these too

| Field | Act when |
|---|---|
| `nodes[].certificate_expires_at` | Less than 20 days left. Control renews a server's certificate in its heartbeats once less than 30 of its 90 days are left, so this means renewal is not happening. |
| `certificates.api_expires_at` | Close to expiry. It is your `--tls-cert`, `null` when Control serves plain HTTP behind a proxy. Control reads it at start, so restart Control after you replace it ([Expose Control](expose-control.md)). |
| `certificates.control_expires_at` | In the past or within a day. Control issues its own certificate at start and every 24 hours, valid for 3 days. |
| `certificates.cluster_ca_expires_at` | The cluster CA lasts ten years; there is no rotation in this release. |
| `wal_archive.last_archived_at` | Older than a few `archive_timeout`s while the database is written. `failed_count` counts failures since PostgreSQL's statistics were last reset. |
| `saves.newest_restore_point_at` | Older than you expect while Sandboxes run. Garbage collection removes rows of restore points nothing uses, so it can move back; an autosave that finds nothing changed makes no restore point. |
| `nodes[].lab_group` | `true`: the server's volume group is a lab group on loop files, not for production ([host requirements](host-requirements.md#a-lab-group-on-a-file)). |
| `control.version`, `nodes[].version`, `control.protocol`, `nodes[].protocol` | They differ for longer than an upgrade takes. |

`nodes[].saves` has a server's save figures: saves with a lane (`in_flight`, of which `uploading` upload), saves waiting for one (`waiting`, the longest for `longest_wait_ms`), uploads not yet named (`pending`), and, since the server started, saves refused (`not_converged`, `untrusted`, `audit`) and `compares`. Of the disk figures, `total_disk_mib` is the size of the volume group's drives that are present, `reserved_disk_mib` the disks of the Sandboxes that start, run or stop there, `quarantined_disk_mib` the quarantined disks (promoted ones too, until discarded), and `lane_mib` the size of each save lane (`0` for one not made). `free_disk_mib` and `available_disk_mib` are explained in [Capacity](capacity.md#disk-the-room-rule). `running_sandboxes` counts what each server runs, starts, stops or promotes from quarantine. `control.database_version` is PostgreSQL's `server_version`. `last_gc_run` says when garbage collection last ran, what asked for it and what it did.
