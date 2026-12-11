# Ortam product contract

Ortam runs Sandboxes: isolated Linux workspaces, each in its own KVM virtual machine, on servers you operate. It is built for coding agents, and a person can connect to the same Sandbox over SSH with OpenSSH, `scp`, `rsync`, port forwarding or VS Code Remote-SSH.

This contract states what the first release promises to its users and its operators. The release is self-hosted, on one or more servers, and one install is meant for one organization's own use. More organizations can be added (`ortam-control create-organization`), each with its own keys and Sandboxes, kept apart by the API ([API keys](#api-keys)). There is no billing, no quota per organization, and no isolation between organizations beyond that API scoping. Every statement outside [Not in this release](#not-in-this-release) describes code that exists today. The fields of every request and answer are in the API reference, [`openapi.json`](openapi.json), which is generated from the code; this page names a field only where a promise needs it. The `ortam` tool is described in [cli.md](cli.md). Which statements a bare-metal run has shown is recorded in the [qualification ledger](architecture.md#qualification-ledger).

## Supported platform

| Part | Supported |
|---|---|
| Servers | Ubuntu 24.04, x86-64, with KVM. Of the `exp14` gates only `14A`, `14C`, `14D`, `14F` and `14K` ran on Intel ([`exp14-9314d4a-bm-c`](evidence/exp14-9314d4a-bm-c.json), [`exp14-9314d4a-bm-c-rerun`](evidence/exp14-9314d4a-bm-c-rerun.json)); on Intel (a Xeon E-2176G) also ran a load run of the saves ([`exp50`](evidence/exp50-copy-bursts-2026-12-09.json)), runs of size changes ([`exp36`](evidence/exp36-resize-bm-c-full-75144f8.json)) and the release qualification's Control and first server of layouts 1 and 2 ([Qualification Ledger](architecture.md#qualification-ledger)). |
| Server kernel | Ubuntu 24.04's kernels of the 6.8, 6.11, 6.14, 6.17 and 7.0 lines. Ortam's write marker, which saves of running Sandboxes need, is qualified on these alone; on another kernel the server reports a storage fault and gets no Sandbox. |
| Sandbox disks on a server | One LVM volume group on whole drives or partitions of them. A drive under md, device-mapper (dm-crypt, dm-raid or any other) or another stacked block layer is refused. |
| Control database | PostgreSQL 16, which `deploy/setup.sh` installs. |
| Object storage | An S3-compatible store that passes the qualification probe (`exp15_s3_probe decision3-links` in `crates/storage/examples`), with two buckets, one for the Sandboxes and one for the database backups; the Sandboxes' bucket has versioning and Object Lock off ([install](operations/install.md#what-you-need)). |
| Hypervisor | Cloud Hypervisor `v55.0`. |

[Host requirements](operations/host-requirements.md) lists what each server needs.

The probe checks the calls Ortam depends on: presigned uploads that can create an object and cannot replace one (`If-None-Match: *`), and that take only a body of the length they were signed for. Results ([`exp15-decision3-de7c7aa`](evidence/exp15-decision3-de7c7aa.json), [`exp15-upload-length-d456344`](evidence/exp15-upload-length-d456344.json)):

| Store | Result |
|---|---|
| Hetzner Object Storage | Passed with the bucket policy below, in a run before the probe had the length check; without the policy, the copy-source checks fail. The length check passed in a later run without the policy. No run has both |
| RustFS 1.0.7 | Passed |
| SeaweedFS 4.56 | Passed |
| Garage v1.1.0 | Failed: it ignores `If-None-Match: *`, so an upload can replace an object. Not supported |
| Cloudflare R2 | Not tested. Not supported until it passes |

Ortam sets no bucket policy; the operator does. On Hetzner Object Storage, an unsigned `x-amz-copy-source` header turns a create-only upload link into a copy that replaces an object, so a bucket policy that denies such copies is required there. The policy and how to apply it are in [the bucket policy in install](operations/install.md).

Ortam is licensed under the [GNU Affero General Public License, version 3 only](../LICENSE) (AGPL-3.0-only). The software enforces no license. Security reports go through [SECURITY.md](../SECURITY.md). There is no paid support.

## Core promises

1. **One virtual machine per Sandbox.** A running Sandbox is a KVM virtual machine with its own Linux kernel. It is isolated from the server, from containers on the server, from cloud metadata, and from every other Sandbox, including Sandboxes of the same organization. A Sandbox never runs on two servers at once.
2. **The disk persists.** Files, installed packages, system configuration, caches, Docker images and volumes, and uncommitted Git state survive Stop and Start, and are in every Snapshot and in every Sandbox created from one. Processes and memory do not survive a Stop.
3. **You choose the size and the disk, and nothing is overcommitted.** A Sandbox has one of three compute sizes and a disk of the size you ask for ([Size and disk](#size-and-disk)). A Start is refused when no server has the memory. On its server, a running Sandbox's disk is a volume of its full size, reserved before the virtual machine starts. A full server refuses new Starts; it never pauses or stops a running Sandbox, and a running Sandbox's writes never wait for room. Inside a Sandbox, `fstrim` and `discard` free nothing: the disk does not offer them.
4. **Saves leave the server.** Every install needs object storage outside the servers it protects; there is no local-only mode. Ortam saves each Sandbox's disk there, encrypted. A Sandbox survives the loss of its server up to its reported restore point.
5. **Nothing is replayed.** Ortam never runs an Execution or a changing request a second time on its own, also when it does not know how the first attempt ended. An Execution whose result is not known has the outcome `unknown`. A recorded outcome never changes; what Ortam learns later is shown next to it as `learned_state`: the first end a server reports that is not `unknown`.
6. **Delete is immediate and logical.** Deleting a Sandbox refuses every new login, Execution and Start at once, and tells its server to close open sessions, end the virtual machine and remove the local disk. Deleting a Sandbox or a Snapshot removes that object's references to stored data. Garbage collection later deletes stored data that nothing references, so deleting a Sandbox never breaks a Snapshot taken from it, and deleting a Snapshot never breaks a Sandbox created from it. On the server, the space of a removed disk is wiped before another Sandbox gets it. Ortam does not claim physical erasure: flash storage, retained database backups and shared Snapshot data can hold deleted bytes.
7. **No telemetry.** Ortam sends nothing to its authors: no metrics, logs or crash reports. Its programs connect only to each other, to the object storage and to PostgreSQL. The connections that a Sandbox opens, or that an SSH user forwards, are the user's.

### What the vCPUs are

A Sandbox's vCPUs are threads on host cores that all Sandboxes on the server share. A Sandbox is not promised a physical core. A server carries at most `--vcpus-per-thread` vCPUs of running Sandboxes per hardware thread (`2.0` by default, from `1.0` to `3.0`); a Start that would exceed that goes to another server or is refused (`503`).

Each Sandbox has a hard CPU ceiling and a fair share. The ceiling is one hardware thread per vCPU for the Sandbox's whole virtual machine process, the work the host does for its disk and network included. The share counts when a server is out of CPU: each Sandbox then gets CPU time in proportion to its vCPUs, and all Sandboxes together get as much as the server's own services. Each Sandbox also has a hard memory limit just above its own memory; a virtual machine process that goes over it is ended alone, and its Sandbox becomes `Lost`. [Capacity](operations/capacity.md) says how to choose the ratio.

### When a Sandbox runs low on memory

Inside a Sandbox, `ortam-guest` ends one of your processes rather than let the Sandbox thrash for memory ([ADR 0028](decisions/0028-guest-memory-low.md)). Memory is low when the memory available is at or below 5 % of the Sandbox's memory (at least 100 MiB, at most 256 MiB) and the Sandbox suffers for it: tasks stall on memory over 25 % of the time, or files are read back faster than 100 MiB/s. When memory stays low for 2 seconds, the process with the highest `oom_score` (on a tie, the youngest) gets SIGTERM. If memory is that low again 5 to 10 seconds later, it gets SIGKILL. At most one process gets SIGTERM in 10 seconds. Only processes of SSH sessions, Executions and Docker containers are picked, and never one with `oom_score_adj` `-1000`. Each signal is a warning in the guest's journal (`journalctl -u ortam-guest`, events `memory_low_term` and `memory_low_kill`). An Execution that loses a process this way ends `resource_exhausted`.

### What is on a server and what is in storage

In object storage a disk is a manifest and packs. A pack is a group of disk blocks, each compressed and then encrypted with the pack's own key; packs are never changed, and Sandboxes and Snapshots share them. A manifest lists which pack holds each block, and which base image the disk is a change to. The size of a stored object shows how well its blocks compress to whoever can list the bucket; nothing else about the content is readable without the keys. A restore point is one saved state of a disk: a manifest and the packs it names.

On a server, a Sandbox's disk is an LVM volume of its full size. A Stopped Sandbox's disk stays there so that the next Start is fast. The server evicts such a disk to make room only when every byte of it is in object storage, and only when a Start there needs the room or the server is below its free-space target. A disk is also removed after a Start from it failed, and once the Sandbox has run on another server ([Start](#start)). The disks of the Sandboxes stopped longest ago go first. The Sandbox stays `Stopped`, and its next Start restores the disk from storage. The disk of a `Lost` Sandbox that holds nothing newer than its restore point can be evicted too, after the Stopped ones; that Sandbox then recovers from storage. [Capacity](operations/capacity.md) describes the room rule, eviction and wiping for the operator.

### The Control database

PostgreSQL holds all of Control's state. It is protected by standard PostgreSQL backups that the operator runs: base backups, and continuous archiving of the write-ahead log (WAL). The reference setup is pgBackRest ([`deploy/pgbackrest`](../deploy/pgbackrest/)).

- The shipped configuration sets `archive_timeout = 10`, so a healthy install loses about 10 seconds of database changes when the database is lost. This is a target, not a maximum during a network or storage outage.
- Every pack key, the cluster CA key and the Cluster SSH Host CA key are stored wrapped with authenticated encryption by a Master Key. The Master Key is never in PostgreSQL or its backups. Recovery needs both a database backup and the Master Key. Wrapping protects copies of the database and its backups; it does not protect against a compromised running `ortam-control`.
- Garbage collection never deletes a pack, a manifest, a base image or a kernel that a retained database backup can still reference. A committed object is deleted only if a garbage collection run saw it unreferenced before the oldest backup still kept was started, and at least `--gc-grace-secs` ago. The backup job reports that start time after every backup (`ortam-control report-backup-ok --oldest-backup-start`; [`backup-and-report.sh`](../deploy/pgbackrest/backup-and-report.sh) reads it from pgBackRest), so the rule holds whether backups are kept by count or by age. An upload that was never committed, which no database backup can reference, is deleted sooner: within a few hours of being abandoned. After a database restore, an upload abandoned before the restore waits like a committed object, counted from the restore. If no backup was reported in the last two days, or none ever, all deletion pauses, also of uncommitted uploads, and cluster status says why.

## Objects

| Object | What it is |
|---|---|
| Sandbox | A Linux environment with a persistent ext4 disk, a compute size, a name, SSH access and Executions. It outlives every virtual machine that runs it. |
| Snapshot | An immutable, crash-consistent copy of a Sandbox's disk. A new Sandbox can be created from it. It is independent of its source. |
| Execution | One command, given as `argv` with no implicit shell. It has captured output and one outcome that never changes. |

Sandbox, Snapshot and Execution ids are UUIDs. An API key id is 16 hexadecimal characters. A node id is the name the operator gave the server.

### Size and disk

| `size` | vCPUs | Memory |
|---|---|---|
| `small` | 2 | 2 GiB |
| `medium` (default) | 2 | 4 GiB |
| `large` | 4 | 8 GiB |

`small` is for work without an editor: an agent, builds, tests. `medium` is for VS Code: its language servers do not fit 2 GiB. `large` is for VS Code with an agent beside it ([`exp33-real-use-2026-12-04`](evidence/exp33-real-use-2026-12-04.json)). The sizes are fixed in the code.

`disk_gib` is a whole number of GiB of your choice: from `10`, and no less than the base image, to the operator's largest (`--max-disk-gib`, at most `100`, the default). Without it, Create gives the operator's default (`--default-disk-gib`, `20`), or for a Sandbox made from a Snapshot the Snapshot's disk.

Saves and cold Starts are bounded by their progress, not by time ([ADR 0027](decisions/0027-size-and-disk.md)): a save gives up when it has moved nothing for 150 seconds, or an hour after it was asked for, and its caller waits as long as it goes on ([A failed save at Stop is retried](#a-failed-save-at-stop-is-retried)); a Start's caller waits while the disk is restored ([Start](#start)). So the largest disk is bounded by how long these take: `100` is the largest disk whose save and cold Start were measured, rewritten whole with data that does not compress, each well within its hour over a 1 Gbit/s link to object storage. During an upgrade a disk above `80` starts only on a server of this release.

**Changing them** (`PATCH /v1/sandboxes/{id}` with `size`, `disk_gib` or both):

- **Only while the Sandbox is `Stopped`,** and no quarantined disk of it is being promoted. Otherwise `409` with `sandbox_not_stopped`, and nothing of the request happens. A request refused for its value (below) gets that refusal first, in any state. So what an answer says a Sandbox has is what it runs with, or while it is `Stopped` what its next Start has.
- **A disk only grows.** A smaller `disk_gib` of at least 1 answers `409` with `disk_cannot_shrink`; 0 or less answers `400`; one above the operator's largest, or an unknown `size`, `400`.
- **What a Sandbox has already is no change:** it is accepted in every state but `Deleted`, so a request sent again does not fail because the Sandbox runs by now. A disk that exists is never refused for its size, also after the operator lowered the largest.
- **It costs nothing until the next Start,** which counts the new size and the whole new disk like any other Start. A `Stopped` Sandbox reserves nothing, whatever its size.
- **The disk is grown before the virtual machine boots, and the filesystem at every boot** when it is smaller than the disk. If the filesystem cannot be grown, the Sandbox starts with the one it has, and its journal says why (`journalctl -u ortam-early`).
- **Snapshots and clones.** A Snapshot is of the disk as the run had it. A Sandbox made from a Snapshot has a disk of at least that size (`409` with `disk_cannot_shrink` for less, `400` below 10 GiB) and any compute size.

## API access

Every route is in the API reference, an OpenAPI 3.1 document that `ortam-control openapi` prints.

### API keys

Every `/v1` request carries `Authorization: Bearer <key>`. Only `GET /health` needs no key; it answers `200` when Control can query its database and `503` when it cannot. A key looks like `ortam_<key id>_<secret>`. Control stores only the key's SHA-256 and checks it on every request, so a revoked key is refused on its next request. A missing, malformed, unknown or revoked key gets `401`.

- **Organization keys** act inside one organization. They create, read and change only that organization's Sandboxes, Snapshots, Executions and SSH access. Another organization's object answers `404`, like one that does not exist.
- **Operator keys** may also call the operator routes: cluster status, the node list, `fence-confirm`, quarantined disks and a garbage collection run ([Watch a cluster](operations/monitoring.md)). An organization key gets `403` there. An operator key belongs to the organization that `bootstrap` created and acts inside it on all other routes, so one key does everything in a single-organization install. Of other organizations' Sandboxes it sees what the operator routes show: in cluster status, those whose saves need attention (with their id, name, organization, state, server, last save and save error), and every quarantined disk of every organization, which it can promote or discard. `fence-confirm` acts on the Sandboxes of every organization on that server.
- **Key management.** `POST /v1/api-keys` creates an organization key in the caller's organization and returns the key once. `GET /v1/api-keys` lists that organization's keys without secrets. `DELETE /v1/api-keys/{id}` revokes one; only an operator key can revoke an operator key. `GET /v1/whoami` says which key made the request and which organization it acts in.
- **Host commands.** `ortam-control bootstrap --key-file <new file>` runs once on a new database. In one transaction it creates the organization, the cluster CA, the Cluster SSH Host CA and one operator key, and writes the key to a new `0600` file. It never overwrites a file and never prints or logs the key. Control refuses to serve until it has run, and a second run is refused. `ortam-control create-key` writes another key to a new file; this is how a lost operator key is replaced. `ortam-control create-organization` adds an organization. `ortam-control revoke-key <key id>` revokes any key.

Control logs refused requests (with the reason and the key id, never the key), key creation, key revocation and bootstrap.

### Lists

`GET /v1/sandboxes` and `GET /v1/snapshots` return the objects of the caller's organization, newest first, a page of up to `limit` objects (default `50`, at most `200`). When there are more, the answer carries `next_after`, and `after=<next_after>` asks for the next page. No object appears on two pages. An object created or deleted while a client pages can be missing from the later pages. Objects in state `Deleted` are left out unless `include_deleted=true`. `GET /v1/sandboxes?name=<name>` finds a Sandbox by its name. A Snapshot is read through the list; there is no route for a single Snapshot.

### What an organization key is not told

An organization key is never told which server runs a Sandbox, nor any other detail of the servers. The server fields of an answer, such as `node_id`, `host_detail` and `ssh_hosts`, appear only for an operator key; the reference marks them "Operator keys only". An organization key does get `ssh_host`, the address it connects to.

An organization key cannot pass `preferred_node_id` on Start (`403`); Ortam picks the server. When a request fails on the server side (`500`, `502`, `503`, `504`, `507`), an organization key gets the status and a fixed message, except for the one `503` under [Errors](#errors) that every key gets with its own text. The full reason goes to Control's log and to operator keys.

### Errors

- An error answers with a status and `{"error": "<text>"}`. A path or query parameter that does not parse answers `400` in plain text, and a path the API does not have answers `404` with no body.
- A JSON body without `Content-Type: application/json` answers `415`. A JSON body that does not fit its request answers `400` with a text that says why: it is not JSON, a field is missing or has the wrong type, or it has a field the request does not know, which the text names. A request that takes no body ignores a body sent with it, and an unknown query parameter is ignored. Under an `Idempotency-Key` both still count as part of the request the key is bound to ([Safe retries](#safe-retries-with-idempotency-key)), and the body still has the size limit.
- A request that does not fit the Sandbox's state is refused with `409`; Ortam does not queue it. One request waits: an Execute on a `Starting` Sandbox.
- A `503` on a `/v1` route means the request was not carried out and may succeed later. It always carries `Retry-After`, the seconds to wait before sending it again: `5` unless Control knows better. Sending it again is safe, and under the same `Idempotency-Key` it stays one request. A Start refused with `503` may already have made room for itself on a server by removing other Sandboxes' saved disks there.
- Some refusals start their text with a fixed word that a client can match: `sandbox_protected`, `sandbox_not_stopped`, `disk_cannot_shrink`, `execution_limit_reached`, `ssh_key_limit_reached`, `post_restore_barrier_active`, and `execution_output_gone` (`410`). Only operator keys get these: `sandbox_deleted` (a promote of a quarantined disk whose Sandbox is `Deleted`); `newer_restore_point_exists` (a promote that would replace a newer restore point); `node_online` (a `fence-confirm` of a server that still reports); the `503` words `insufficient_cpu_capacity`, `insufficient_vm_slots`, `insufficient_ram_capacity` (only when the Start must run on one server; when no server has the memory, a Start answers `no online compute node has the memory and CPU capacity`, with no fixed word), `space_being_cleared`, `disk_being_settled`, `cluster_endpoints_not_known`, `server_shutting_down` and `restore_stalled`; and the `507` word `insufficient_disk_capacity`. An organization key gets such a `503` with the fixed message `no server can take this right now; try again later` and `Retry-After`, and such a `507` with `the cluster is out of capacity`, so it cannot tell the causes apart. One `503` reaches every key with its own text: `too many requests with an Idempotency-Key are running; try again later`, with `Retry-After: 1`.

### Safe retries with `Idempotency-Key`

A request that changes something may carry an `Idempotency-Key` header. A client can then send the request again after a dropped connection, a timeout or its own restart. The header is optional.

- **The key** is text the client picks, `1` to `255` characters (visible ASCII, space or tab), new for each operation; a UUID works. It belongs to the organization of the API key and to its kind: the operator keys and the organization keys of one organization never share a key, so the same key text sent by both is two keys. (A key stored before the upgrade to v0.1.1 serves both kinds until it expires.) For 24 hours it is bound to the first request sent under it: the method, the path with its query string, and the body (a JSON body counts by its value, not its spelling). After 24 hours the key is forgotten, unless a request under it is still running; then it is forgotten when that request ends.
- **The same request again, after it succeeded:** the first answer comes back with the same status and the header `Idempotent-Replayed: true`, and nothing runs. An organization key never sees server fields in it.
- **The same request again, while the first is still running:** `409` with `Retry-After`. A request with a key runs to its end and keeps its answer even if the client is gone. At most `256` such requests run at once, and at most `128` of one organization; beyond that a request with a key answers `503` with `Retry-After` and does nothing.
- **A different request under the same key:** `422`. Nothing runs.
- **Only a success is kept.** After any answer that is not `2xx`, the same request runs again and may succeed, for example once the Sandbox has left the state that caused a `409`. A success that says `"durable_off_server": false` is not kept either, so its retry waits for the archive again (see [Database restore](#database-restore)).
- **Nothing is created twice.** Create Sandbox (also from a Snapshot), Snapshot and Execute never make a second object under one key, also when Control stopped after it made the object and before it stored the answer. The retry then answers with the object as it is now.
- **A command is launched at most once per key.** If Control never learned whether the launch happened (`502`), or stopped around it, the retry answers with the Execution as it is and does not launch it again. Its `outcome` may be `unknown`, `launch_failed` or still empty. To run the command again, send it under a new key.
- **Every other change** (Start, Stop, Delete, `PATCH`, SSH access, cancel, revoking a key, the operator actions) creates nothing, and running it twice in a row ends in the same state as running it once. It is not made exactly once: if Control stopped before it stored the answer, the retry runs the change again, on top of whatever happened in between. A retried Start after someone else's Stop starts the Sandbox again. A retried `PUT` of the SSH access list replaces a newer list. To know the state of an object, read it.
- **Not covered:** `POST /v1/api-keys` refuses the header (`400`), because its answer is the only copy of the new key's secret and Ortam does not store it. If that answer was lost, revoke the key and create another. On a `GET` the header is ignored. A malformed key answers `400`. An answer over `256 KiB` is not stored, and its retry runs again.

## Servers and the network

### Node identity

Control is the cluster's certificate authority (CA). `ortam-control bootstrap` creates the CA key and stores it in PostgreSQL wrapped by the Master Key, so it comes back with a database restore.

- **Enrollment.** `ortam-control node-token <node id> --rpc-addr <host:port> --ssh-addr <host:port>` prints a join token that works once, for one hour, and carries the CA's fingerprint. A new token for the node voids the earlier one, and a token stops working after 5 tries with a wrong secret or another node key. The operator states the node's two addresses there; the server that joins is enrolled at them and cannot choose its own. Changing a node's addresses takes a new token and a new join. On the server, `ortam-node join` creates the node's key, which never leaves the server, checks that it reached the Control of that CA, and stores the certificate it gets. A node id is 1 to 63 characters of `a-z`, `0-9` and `-`, and does not start or end with `-`. If the answer is lost, the same token works again for the same key only. See [Add a server](operations/add-a-server.md).
- **A node is its certificate.** Every call between Control and an enrolled node runs over mutual TLS 1.3. The join call is the exception: the node has no certificate yet, so it authenticates with the token and checks Control against the CA fingerprint in it. Control accepts a node only while the node's row holds the same public key and is not revoked, and reads the row on every request. No request field names the node. A node can report, get upload links, complete Executions and authorize SSH sessions only for itself and for Sandboxes that run on it. Heartbeats update an enrolled node; they never create one or change its addresses.
- **Control calls only the node it means.** The server must hold that node's name and its enrolled key. Nodes answer only Control. Nothing is sent to a revoked node.
- **Certificates** last 90 days and are renewed through the heartbeat in their last 30 days. A node whose certificate expired enrolls again with a new token. `ortam-control node revoke <node id>` shuts a node out from its next request and marks it unreachable at once. Its Sandboxes that were `Running`, `Starting` or `Stopping` become `Lost`.
- **`ortam-ssh` holds no network credential and no privilege.** It runs as a user of its own and talks only to the `ortam-node` on the same server, over Unix sockets that only the two can use. The node asks Control under its own certificate and connects an allowed login to its Sandbox; `ortam-ssh` cannot reach a Sandbox any other way.

### Listening on a network

- **`/v1` leaves the host only over TLS.** Control serves `/v1` beyond loopback only with a certificate and key the operator supplies (`--tls-cert`, `--tls-key`; TLS 1.3). Without them it refuses to start on such an address. On loopback it may serve plain HTTP, for a reverse proxy on the same host. The certificate is read at start; replacing it means restarting Control. See [Expose Control](operations/expose-control.md).
- **Every secret of the server programs comes from a file.** The file must be a regular file, not a symbolic link, owned by the service user, with mode `0400` or stricter. This holds for `ortam-control`, `ortam-node` and `ortam-ssh`, and so for the Master Key, the database URL, the storage credentials, the `/v1` TLS key, a node's identity and join token, and the SSH host key. Any other file is refused, and the program does not start. No secret is passed as a command-line option or an environment variable. The database password is the one in the URL file: Control refuses to start when `PGPASSWORD` is set and does not read a `.pgpass` file.
- **Ortam has no default secret.** The operator writes these files, except a node's identity, which `ortam-node join` creates. A program refuses to start when a secret it needs is missing. Control creates its own short-lived TLS certificate for the internal listener at every start.
- **Servers hold no storage keys.** Control picks the name of every stored object and signs short-lived links for exactly those objects: create-only upload links and download links for the Sandboxes a server runs. A server therefore cannot list a bucket, read another Sandbox's data, replace an object, store an object larger than Control signed for, delete an object, or reach the database backups.
- **One client cannot use up a listener.** Each listener has a fixed number of connections and its own count, so a full `/v1` listener does not delay a server's heartbeat. One source address gets at most a share of them; for IPv6, one source is a whole `/64`. Slow handshakes, slow request headers and slow request bodies are cut off, and request bodies have a size limit (`413`). A request body is read only after the caller's key or certificate was accepted; the join request, which has neither, is limited to 64 KiB. When a listener is full, a connection that has not shown a credential (a valid API key, a cluster certificate, an SSH login signed with a key on the access list) gives its place to a new one from an address with at least two fewer such connections; a connection that has shown one is not closed for a newcomer (on the API, while its requests go to routes that need a key and carry a valid one), and a request being served is answered first (for up to a quarter of the listener's connections at a time; beyond that the connection is closed at once). So a few addresses cannot keep others out without credentials. These limits bound what one address can take; a flood from many addresses is for the firewall.
- **Wrong credentials are throttled.** After 20 refused API keys or join tokens from one address (for IPv6, one `/64`) within a minute, every further request from that address that fails the check gets `429` with `Retry-After` until the minute ends. A valid API key or join token is never refused for its address, so clients that share one address (one NAT) keep working. A throttled address therefore still has each credential it sends checked against the database; the per-address connection limit above bounds how many such checks it can have under way. A request without an `Authorization` header is not counted; it gets `401`, or the `429` while its address is throttled.
- **Per-address limits do not apply to connections from loopback** (any `127.x.x.x` address or `::1`). Behind a reverse proxy every client reaches Control from loopback, so the proxy is where to limit them.
- **A server gets addresses other machines can reach.** When Control serves servers over a network, `node-token` refuses loopback addresses for a node.

### Releases that work together

Control and its servers check that they can work together on every request between them. Each release has one protocol number for the link between Control and servers. Control serves servers of its own protocol and of the one before, and a server works with a Control of its own protocol or of the one after. So an upgrade goes Control first, then the servers one at a time ([Upgrade](operations/upgrade.md)). An upgrade cannot be undone in this release; a problem is fixed forward, with the next release.

- A request from a server Control does not serve is refused with `412`, and the message names both protocols and which side to upgrade. Cluster status shows the protocol it named and that Control does not serve it. Such a server's heartbeats are refused too, so after `--node-timeout-secs` it is `unreachable` and its running Sandboxes are `Lost`, as for a server that stopped reporting. Its virtual machines keep running.
- A server refuses a Control it does not work with the same way.
- A server delivers its own guest agent (`ortam-guest`) to a Sandbox at every Start. It refuses to start a Sandbox whose agent protocol it does not serve: the Start fails with `502`, and an operator key sees why. If that Start used the server's copy of the Sandbox's last save, the copy is dropped and the next Start restores from object storage; a disk that holds newer data than the save is kept.
- An `ortam-control` of an older release refuses a database that a newer release has migrated.

### A fenced or revoked server

A fenced or revoked server comes back only by enrolling again. Its heartbeats never end a fence.

- If a fenced server is switched on again before that, it stops any virtual machine it still runs and moves its local Sandbox disks into quarantine. Nothing on it is deleted.
- Until it is back in service, a fenced server, and one that enrolled again after a fence or a revocation, gets no renewed node certificate and no SSH host certificate. Its SSH logins are refused, its open sessions are told to close at the next check, and the results of its Executions, its base image downloads and its uploads are refused. A revoked server that has not enrolled again is refused on every request; its open sessions end after `--partition-grace-secs` of `ortam-ssh`.
- After the new join, the server again stops every virtual machine and moves every local Sandbox disk into quarantine. It gets no Sandbox until it has reported that.
- Its Sandboxes that were recovered on other servers are not touched. One that was not recovered yet starts from its last restore point.
- After a revocation without a fence, a Sandbox of that server can start elsewhere only once the returned server has reported that it runs nothing. The exception is a `Stopped` Sandbox whose save is current, which starts elsewhere at once (see [Start](#start)).
- The quarantined disks are listed for the operator to promote or discard.

## Sandbox lifecycle

### States

| State | Meaning |
|---|---|
| `Stopped` | No virtual machine, no memory or vCPU in use. The disk is on a server, in object storage, or both. |
| `Starting` | A server is restoring the disk, if it has to, and booting the virtual machine. |
| `Running` | The virtual machine runs. Executions and SSH work. |
| `Stopping` | The virtual machine is being stopped and the disk saved. |
| `Lost` | The virtual machine ended without a Stop, or its server is unreachable. |
| `Deleted` | Final. No new request can use the Sandbox, and its server removes the disk and the output. |

### What each state accepts

| Request | `Stopped` | `Starting` | `Running` | `Stopping` | `Lost` | `Deleted` |
|---|---|---|---|---|---|---|
| Start | starts it | `409` | `200`, nothing changes | `409` | starts it from its own disk when that is intact; otherwise `409` unless `"recover": true` | `409` |
| Stop | `200`, nothing changes | `409` | stops it | `409` | `409` | `409` |
| Snapshot | `409` | `409` | takes it | `409` | `409` | `409` |
| Execute | starts it, then runs | waits for the Start as long as its caller does ([Start](#start)), then runs | runs | `409` | as Start without `recover`, then runs | `409` |
| SSH login | starts it, through the server it ran on last, and connects (waits for the Start, at most 4,230 s) | refused | connects | refused | as `Stopped`; never rolls back | refused |
| Delete | deletes | deletes | deletes | deletes | deletes | `200`, nothing changes |
| `PATCH` that changes `size` or grows `disk_gib` | applied, unless a quarantined disk of it is being promoted (`409`) | `409` | `409` | `409` | `409` | `409` |
| Any other `PATCH`, SSH access changes | applied | applied | applied | applied | applied | `409` |

Delete answers `409` in every state while the Sandbox is `protected`. Start, Stop, Snapshot and Execute on a `Running` Sandbox answer `409` while its server is not online. So does a Start that names another server than the one it runs on (`preferred_node_id`). A Sandbox can be read in every state; the output of its Executions is gone once it is `Deleted`. Reads, `PATCH` and SSH access changes never start a virtual machine.

A Start of a `Stopped` or `Lost` Sandbox can also be refused for a reason outside the Sandbox:

- `409` while a database restore is being completed, while the Sandbox's last server is unreachable and not fenced (except for a `Stopped` Sandbox whose save is current, see [Start](#start)), or while that server has not confirmed that the earlier run ended. `"recover": true` does not override these.
- `503` with `Retry-After` when no server is online or none has the memory, the vCPUs and a free VM slot. Also `503` while the chosen server still wipes the room the Start needs (`space_being_cleared`; `Retry-After` is the server's estimate, 5 to 600 seconds), and while that server holds an older copy of the Sandbox's disk that Control decides about first, or is still ending a save of the disk (`disk_being_settled`; `Retry-After` is `10`, or `5` while a save ends), and while that server has not yet had Control's first answer and looked up the cluster's own endpoints it names, which it keeps Sandboxes from: a Start of a Sandbox that is not `isolated` waits up to 15 seconds for it, then answers `cluster_endpoints_not_known` with `Retry-After: 5`. Also `503` while the chosen server shuts down (`server_shutting_down`, `Retry-After: 60`), and when the restore of the disk wrote nothing for 150 seconds (`restore_stalled`, `Retry-After: 30`; see [Start](#start)). Only an operator key sees these five words ([Errors](#errors)).
- `507` when no server has the disk space, also after eviction.
- `502` when the chosen server did not confirm the Start (it did not answer, or Control stopped waiting: see [Start](#start)), or could not be reached and no other server was left to try.

A refused SSH login sees only the SSH authentication failure.

### Create

`POST /v1/sandboxes` creates a `Stopped` Sandbox from the default base image or from a Snapshot of the same organization. A Sandbox's settings at Create: its `name` (see below), `size`, `disk_gib`, `isolated` (no network interface, for life), `protected` (Delete is refused until it is cleared) and `idle_stop_secs` (see [Idle auto-stop](#idle-auto-stop)). Create answers `409` when the Snapshot's disk is larger than `disk_gib` or while the operator has not registered a base image and a kernel ([Platform artifacts](operations/platform-artifacts.md)).

A Sandbox's machine id (`/etc/machine-id`) is its own id, written without dashes: the server sets it at every boot. So a Sandbox created from a Snapshot has the Snapshot's files but its own machine id, and no Start changes it. The host name (`ortam`), SSH host keys (none) and the network (set from the kernel command line, no DHCP client) are the same in every Sandbox. Other files that programs in the Sandbox made once and keep on its disk, such as Docker's `/var/lib/docker/engine-id`, are copied into a clone as they are.

### Names

Every Sandbox has a `name`, unique in its organization among the Sandboxes that are not `Deleted`. A name is one DNS label, because `ssh <name>.ortam` uses it as a host name: 1 to 63 lowercase letters, digits and `-`, with a letter or digit at both ends. It may not read as an id. Any other name answers `400`.

Create with a name that is taken answers `409` and creates nothing. Of several Creates at once with one name, exactly one succeeds. Create without a name gets one from Ortam (`sandbox-<8 hex digits>`), and the answer says which; a picked name that is taken is picked again. `PATCH /v1/sandboxes/{id}` with `{"name": ...}` renames under the same rules. Deleting a Sandbox frees its name. Snapshots have no name; they are addressed by id.

### Start

- **Warm start.** A Stopped Sandbox whose saved disk is still on the server it stopped on starts there from that disk, with no restore. Control prefers that server. When it lacks memory or room, the Sandbox starts cold on another one. The server uses the disk only if its own record says that the disk is a copy of exactly the Sandbox's restore point and was not written since; otherwise it restores.
- **A server that cannot be reached, or shuts down.** When no connection to the chosen server comes about (within 10 seconds), or the server answers that it shuts down, the Start was certainly not carried out. It is taken back, and the same request tries the other online servers that have the room (nothing is evicted there), except when it named a server (`preferred_node_id`, an SSH login) or the Sandbox's newest disk is on that server only. A Start that may have arrived is never sent to a second server.
- **Cold start.** When the disk was evicted or the Sandbox moves to another server, the server makes the disk from its local copy of the base image and downloads only the blocks that differ from the base, in parallel, before it boots. The time depends on how much was written and on the storage's throughput.
- **A Start is bounded by its progress, not by time.** The answer comes when the Sandbox runs, however long the restore takes while it goes forward. Control waits at least 300 seconds, and after that for as long as the server reports progress of the Start within the last 240 seconds, and for an hour at most; then the caller gets `502`, and the Sandbox may still come up. A restore that writes nothing for 150 seconds, because object storage does not deliver, fails: the server gives the unfinished disk up, the Start is taken back, the Sandbox is `Stopped`, and the caller gets `503` (`restore_stalled` for an operator key) with `Retry-After: 30`. An Execute or an SSH login that starts the Sandbox waits the same way. Control stops waiting for a Start 4,200 seconds after the request at the latest (the hour, and time for what it does before it sends the Start, such as eviction): a caller should give the request a minute more; `ortam` does. A Start that what came before it left less than 300 seconds before Control stops waiting for it (4,195 seconds from the request, so that its answer comes first) is not sent: `503`, and nothing was started.
- **Status says which.** `next_start` of a Stopped Sandbox is `warm` or `cold`, or `null` while its only newest copy is on a server that is not online. A Start that fails after the server launched the virtual machine from a saved disk makes the next one cold, because that disk is removed. A disk that holds data newer than storage is never removed this way. A Start that the server refuses before the launch, or that could not reach it, or that went to another server and was refused there, leaves the disk in place and the next Start warm.
- **Room is made.** A Start needs room on its server for its whole disk, and for the server's save lanes to copy the largest disk running there ([Limits and defaults](#limits-and-defaults)). When a server lacks it, saved disks of other Stopped Sandboxes are evicted there, least recently used first, then those of `Lost` Sandboxes that hold nothing newer than their restore point, and the Start goes ahead. It is refused (`507`) when no server can make the room that way: the space is taken by running Sandboxes, by disks whose save failed, or by quarantined disks, or four rounds of eviction were not enough. A disk whose save failed is never evicted, because it holds the only copy of its newest data. A server evicts nothing for a Start when all the disks it could evict would not make the room together. Eviction does not reserve the room, so another request can take it, and the Start is then refused after all. Room that is still being wiped counts as room to come: the Start waits for it and is then answered `503` (`space_being_cleared` for an operator key), never `507`.
- **What a Start gives the Sandbox.** It boots the kernel recorded for the Sandbox, never the server's own: the default kernel of the day it was created, until the operator moves Sandboxes to another one (`ortam-control kernel move`), which each then boots at its next Start with its disk untouched. A Sandbox runs the same kernel on every server, and a kernel fix needs no server reboot and no new base image ([ADR 0017](decisions/0017-kernel-artifact.md)). It gets its network interface, or none when it is `isolated`. It never brings back earlier processes or memory.

### A `Lost` Sandbox is rolled back only when asked

One rule decides, at the moment of the start: does starting the Sandbox lose data?

- A `Lost` Sandbox whose own disk is intact on its server, with that server online, loses nothing. A plain Start, an Execute and an SSH login start it there, from that disk, like a Stopped one.
- Any other start of a `Lost` Sandbox brings it back without its latest changes: from its last restore point, or empty when it was never saved. `POST /v1/sandboxes/{id}/start` refuses that with `409` unless the body says `{"recover": true}`. The refusal says what the Sandbox would be started from and when that restore point was saved.
- Nothing else rolls a `Lost` Sandbox back: not Execute, not an SSH login, and not a request that saw the Sandbox `Stopped` a moment before it was lost.
- With `"recover": true` a Sandbox that is not `Lost` starts as usual.

The answer to a Start that recovered a `Lost` Sandbox says what it started from, in `recovered_from`: `local_disk` (its own disk; nothing is missing), `restore_point` (later changes are gone; `restored_from_backup_at` is when that restore point was saved) or `empty` (it was never saved).

While the Sandbox's server is unreachable, no Start of a `Lost` Sandbox is accepted, with or without `recover`: the server may still run the virtual machine. The Sandbox can start elsewhere once the server reconnects and confirms that the virtual machine ended, or once an operator confirms that the server is off (`POST /v1/nodes/{id}/fence-confirm`). A `fence-confirm` of a server that still reports is refused (`409`, `node_online`) unless the request says `{"force": true}`. That is a server that is `online`, or one Control heard from within `--node-timeout-secs`: a heartbeat it took (a fenced server, or one that enrolled again, keeps its status while it reports), or a request with a certificate of the cluster's CA that it refused since it started, such as one of a server that enrolled again after the backup a database restore went back to. Cluster status lists the refused ones in `refused_nodes`. For `--node-timeout-secs` after Control starts, every server counts as still reporting: Control has not heard from them yet, and after a database restore the database holds no heartbeat of this Control's. A server whose certificate expired is refused at the TLS handshake, and a heartbeat that fails for another reason is not counted: such a server can look silent. A heartbeat from before the last `mark-restored` does not count; if the database's clock went backwards across that restore, one can, and `force` is the way past it.

A `Stopped` Sandbox does not have to wait for either when its save is current (`save_status` is `current`, and its disk is not ahead of storage): its last server answered the Stop, so no virtual machine runs there, and the save in storage is the stopped disk. It starts on another server from that save. The copy left on the unreachable server is removed when that server reports again. A `Stopped` Sandbox whose newest data is only on the unreachable server (a failed save) is refused like a `Lost` one.

### Idle auto-stop

By default no Sandbox is stopped for being idle: `idle_stop_secs` is `null` unless it was set at Create or with `PATCH`, or the operator set a cluster default.

A `Running` Sandbox is idle when it has no open SSH session, no running Execution, and its virtual machine does no more than an unused one: in the last minute at most 3 s of CPU time, 256 bytes on its network interface, 4 MiB read from its disk and 1 MiB written to it (the operator's `--idle-busy-*` options; [ADR 0019](decisions/0019-idle-means-no-activity.md)). Once a Sandbox with an `idle_stop_secs` has been idle that long, Ortam stops it exactly as a Stop request would: files are saved, and it wakes on SSH, Execute or Start. Its status then shows `stop_reason: "idle"`.

- `idle_stop_secs` is at least `60`, or `null` for never. The cluster default is never (`--idle-stop-default-secs 0`).
- A Sandbox with an open SSH session or a running Execution is never stopped for being idle. A new login or Execution counts from the moment it is accepted, and so does setting `idle_stop_secs`. The server checks once more when the Stop reaches it: a Sandbox in use by then, or whose use the server cannot read, keeps running.
- Work left running with nobody connected (`nohup`, a detached `tmux`) counts as use while it computes, talks to the network or reads and writes its disk. A process that only waits (a long `sleep`, an agent waiting for a person) does not. An agent can wait several minutes for an answer, so an `idle_stop_secs` under 10 minutes is too short for agents.
- While the Stop saves the disk, a login or an Execute is refused as during any Stop. The next attempt wakes the Sandbox.
- Auto-stop waits while an autosave has failed since the Sandbox started and none has succeeded after, because stopping then would leave the newest files on one server only. It also waits while the Sandbox's server has not reported for 15 seconds or has watched the Sandbox for less than a minute, and while a database restore is being completed.

### Stop

1. Ortam stops accepting Executions and logins for the Sandbox.
2. The guest gets up to 2 seconds to run `sync()`.
3. The virtual machine is ended at once, as by a power cut.
4. The server saves what changed since the last restore point, and Control commits the new restore point. An unfinished autosave is cancelled first. A Stop's save does not wait for a save lane. Memory and vCPUs are free, and the Sandbox reports `Stopped`.

Only writes that were `fsync()`ed before the Stop was accepted are guaranteed to survive. A guest process, or a hostile guest root, can refuse or stall `sync()`; buffered writes of every user and agent in that Sandbox can then be lost.

`save_status` is `current` once the upload is verified and committed. If the upload fails, the newer disk on the server stays authoritative: `save_status` is `failed`, `local_ahead_of_s3` is `true`, and an older copy in storage never replaces it.

### A failed save at Stop is retried

Ortam asks the server that holds the disk to upload it again: first 30 seconds after the Stop, then with a wait that doubles after every failure, up to 16 minutes (`--save-retry-base-secs`; `0` turns it off, and also the save of a lost virtual machine's disk below). When an upload succeeds, the Sandbox has a new restore point and `save_status` is `current`, with no request from anyone.

- Until then the newest data exists on that one server only. Losing the server loses it, and nothing can be retried while the server is down. Status shows `save_retry` meanwhile.
- A Start or a Delete never waits for a retry. A Start runs from the local disk, and the next Stop uploads again.
- Eviction never removes a stopped disk that is ahead of storage. Delete removes it, and so does a discard once it is in quarantine.
- One attempt goes on while it moves data, and gives up when it has moved nothing for 150 seconds, or an hour after it began. An upload that gives up is not resumed; the next attempt begins again.
- A Stop that could not be confirmed (the server did not answer, or the upload could not be verified) leaves the Sandbox `Stopping` until its server reports. If the virtual machine still runs, the Sandbox is `Running` again. If the virtual machine is gone, the Sandbox becomes `Lost` with `recovery_state` `local_disk_intact`. If the server becomes unreachable instead, the Sandbox becomes `Lost` with `rollback_to_restore_point`, and gets no retry.
- A Sandbox whose virtual machine ended without a Stop (it crashed, ran out of memory, or its server lost power) is `Lost` with `local_disk_intact` while its server is online. Unless `--save-retry-base-secs` is `0`, Ortam saves that disk the same way, at once and without booting it, and the Sandbox becomes `Stopped` with `save_status` `current` and `stop_reason` `vm_lost`: what the disk held when the virtual machine ended is in object storage, and the Sandbox starts on any server. A Start, Execute or SSH login before that save finishes starts it from the disk on its server, as for any `Lost` Sandbox with an intact disk.

### Autosave while running

Ortam saves a running Sandbox's disk to object storage every autosave interval: 5 minutes by default (`--autosave-interval-secs`; `0` turns it off). While saves keep up, losing the server or restoring the database loses about one interval of work. Saves can fall behind, and status says when they do.

- **A save copies the disk while the Sandbox runs.** The server copies what changed since the last save into one of its save lanes, in rounds, and uploads it from there; the restore point then moves forward. An autosave does not create a Snapshot.
- **The Sandbox's disk writes wait only briefly.** In each round they wait for the writes already sent to the drive to end, and in the last round at most 250 ms more, while the last changes are copied. If they waited longer than 700 ms (a slow drive), that save is not used. The autosave status shows the longest wait (`pause_ms`).
- **The guest is never slowed.** A Sandbox that writes faster than the server can copy is not saved while it does so: the save gives up and a later one tries again. If storage is down or saves take longer than the interval, the Sandbox keeps running and its status says that the save is behind.
- **Saves share the server's save lanes** (`--lanes` of `ortam-node`, `2` by default). One slow upload holds one lane, and the other saves go through the free ones. As many slow uploads as there are lanes hold up every save of the server; restore points then age, and status says so.
- A Sandbox whose disk was not written since its last save is skipped: its server sees that from the disk's write counters, and nothing is copied or uploaded. Once a day the server compares each running disk with its restore point anyway, which reads the whole disk and uploads nothing if nothing changed. After a restart of `ortam-node`, the next save of each running disk also reads the whole disk once to find what changed.
- A save that could not be committed costs nothing later: the next one is still measured against the last committed restore point.
- Stop, Snapshot and Delete go first and cancel an unfinished autosave.
- **A drive that stops answering** holds the Sandboxes on it, with or without saves, and can hold every save lane of its server. After 10 seconds the server reports a storage fault that names the drive and gets no new Sandbox; its Sandboxes keep running on their disks, and their saves wait until the drive is replaced or the server restarted. If the drive also holds the server's volume commands, its heartbeats stop: the server goes offline, and its Sandboxes become `Lost` and are recovered from their last restore points as on any server that went offline (see [A fenced or revoked server](#a-fenced-or-revoked-server)). Every restore point already saved stays.

### What status says about saves

`GET /v1/sandboxes/{id}` shows, among others:

- `save_status`: `current` when the newest restore point is uploaded, verified and committed and no save at Stop is running or has failed; `saving` once a Stop begins its save, until its end is recorded (if the end is never recorded, because the server was fenced or Control restarted during the Stop, it stays `saving`); `failed` once the save at Stop, or a background save of a lost virtual machine's disk, has failed. It goes back to `current` only when a later save of the Sandbox's disk succeeds, when a quarantined disk of it is promoted, or at `mark-restored`; a Start that leaves that disk behind does not change it. While a lost virtual machine's disk waits for its background save, `recovery_state` `local_disk_intact` says that the server holds newer data, whatever `save_status` says. A failed autosave does not change `save_status`; `autosave` shows it.
- `restore_point` and `last_saved_at`: the newest restore point, and the time up to which the disk is known to be in object storage. A running Sandbox can hold newer writes.
- `save_behind`: `true` when autosave is on and a running Sandbox has gone more than two autosave intervals without a save, counted from the later of its last save and its Start.
- `autosave`: the last autosave attempt and how it went.
- `recovery_state`, for a `Lost` Sandbox:
  - `local_disk_intact`: the virtual machine ended on a server that is alive. Start, Execute or an SSH login starts it from its local disk, with no committed write lost and without `"recover"`, while that server is online. Meanwhile Ortam saves the disk in the background; once saved the Sandbox is `Stopped` with `stop_reason` `vm_lost`. If the server is confirmed gone first, the Sandbox is recovered like the next case.
  - `rollback_to_restore_point`: the server is unreachable, revoked or fenced. Only a Start with `"recover": true` recovers the Sandbox, from `restore_point.captured_at`; later writes on the lost server are gone.

### Delete

Delete of a Sandbox needs `protected` to be `false`; otherwise it answers `409` with `sandbox_protected`. `PATCH /v1/sandboxes/{id}` sets and clears `protected`.

Delete commits the deletion at once; from then on no login, Execution or Start is accepted. Control then tells the server to close open SSH sessions, to end the virtual machine, and to remove the local disk and the Execution output. If the server cannot be reached, an open SSH session can last until the 5-minute grace without Control ends. The answer reports `"state": "Deleted"` and, in `node_cleanup_confirmed`, whether the server confirmed that. With `false`, the virtual machine may still be running on that server, unreachable through Ortam, and Control asks the server again whenever it reports until it confirms. A repeated `DELETE` answers with `node_cleanup_confirmed` as it is by then. The answer also carries `durable_off_server`; see [Database restore](#database-restore). Snapshots of the Sandbox stay usable until they are deleted.

### When Control or a server restarts

- A restart, an upgrade or an outage of `ortam-control` never ends a running Sandbox. Servers keep every virtual machine and Execution alive. Open SSH sessions continue for about 5 minutes without Control (`--partition-grace-secs` of `ortam-ssh`).
- While Control is unreachable, new SSH logins and starts are refused.
- A restart of `ortam-node` keeps its virtual machines running: each one runs in a systemd unit of its own. An Execution running at that moment loses its connection: the guest closes the command's input and output and does not kill it. A command that writes output after that fails on the write; one that does not runs on until it ends by itself or its timeout ends it. The Execution shows `outcome: "unknown"` and stays unfinished until the Sandbox stops.
- A shutdown or reboot of a server through systemd (`systemctl reboot` or `poweroff`, `shutdown`) first stops each Sandbox that runs there as a Stop would, with `stop_reason` `server_shutdown`. The saves get 120 seconds in all. A disk not saved by then stays on the server, as after a failed save at Stop: `save_status` `failed`, saved by the retry once the server is back. Meanwhile a Start sent to that server goes on to the other servers as when the server cannot be reached ([Start](#start)); when it cannot (it named the server, the newest disk is only there, or no other server is online) it is refused with `503`. A power cut, a crash, or a reboot that does not go through systemd ends the virtual machines at once; their Sandboxes are `Lost` afterwards ([Reboot a server](operations/reboot-a-server.md)).
- After a database restore, every server stops its virtual machines; see the next section.

## Database restore

Disaster recovery restores PostgreSQL with standard PostgreSQL tooling and then runs one Ortam command. Ortam ships configuration for pgBackRest and a restore drill; it does not wrap or reimplement backup. Sandbox data is in object storage and is not part of the database backup. The steps are in [Disaster recovery](operations/disaster-recovery.md).

- **Stop the old Control first.** After any restore, the operator runs `ortam-control mark-restored --confirm-old-control-stopped --nodes-verified` once. It allocates a new cluster epoch, higher than any earlier one, also when the same or an older backup is restored again. A save or an operation that carries an earlier epoch is refused afterwards. A server that still reports an earlier epoch is told the new one. API keys and node certificates that are valid in the restored database stay valid. `--min-epoch <n>` sets a floor if a server reports that it already holds a higher epoch.
- **One Control serves a database.** A second `ortam-control` on the same database refuses to start. If Control loses the database connection that holds its lock, it exits with an error, to be started again by its service manager. `mark-restored` is refused while a Control serves the database; the other host commands (`create-organization`, `create-key`, `revoke-key`, `node-token`, `node revoke`, `base`, `kernel`, `report-backup-ok`, `check`) run next to it.
- **Control refuses to start on a restored database until `mark-restored` has run.** A restore changes the PostgreSQL timeline; Control stores the timeline it last ran on and compares at startup. A restore that keeps the same timeline is not detected, so run `mark-restored` after every restore.
- **Servers missing from the restored database.** A server added in the lost window is not in the restored database. `mark-restored` prints the node list it found and changes nothing until the operator passes `--nodes-verified`. The operator names each real server that is not in the list with `--missing-node <node_id>`. Such a server holds the barrier like any other. Control does not know its key, so it refuses the server (`403`) until the operator enrolls it again with a new join token.
- **The barrier.** After `mark-restored`, no Sandbox can start until every server in the restored database, and every `--missing-node`, has stopped all its virtual machines, moved every local disk into quarantine, and reported in, or has been fence-confirmed. That includes a server that is fenced in the restored database: it may have enrolled again after the restore point and run Sandboxes there. Such a server reports in like the others if it still holds the certificate the restored database knows. If it does not, it enrolls again with a new join token and reports its disks quarantined, or it is fence-confirmed again. A missing server holds the barrier until then; no timeout clears it.
- **The restored database is the truth.** `mark-restored` makes every Sandbox that is not `Deleted` `Lost`, with `recovery_state` `rollback_to_restore_point`, also one that was `Stopped` with a current save. Each one starts again only with a Start that says `{"recover": true}`, unless an operator promotes a quarantined disk of it first; until then Execute and SSH logins are refused. It restores from its last restore point in the restored database, or starts empty when it was never saved. No local disk is reused automatically. After such a Start, status shows `restored_from_backup_at`, the time that restore point was saved (`null` for a Sandbox that started empty). The `ortam` tool prints it as "restored to <time>", and an SSH login shows it in a banner. Every local disk is moved to quarantine: it is never booted and never deleted automatically, and it survives restarts, further restores and eviction. Disks of Sandboxes that are `Deleted` in the restored database are removed.
- **Quarantined disks.** An operator decides about each one.
  - `GET /v1/quarantined-disks` lists them. They are also in `GET /v1/sandboxes/{id}` and `GET /v1/cluster/status`.
  - `POST /v1/quarantined-disks/{id}/promote` uploads the disk as a new restore point of its Sandbox and makes the Sandbox `Stopped`, so a plain Start starts it from that copy (`restored_from_backup_at` is `null`). It is refused (`409`, with the reason) while the barrier is up, while the disk's server is not online, and when the Sandbox is not `Stopped` or `Lost`. It is also refused (`newer_restore_point_exists`) when the Sandbox's restore point was saved or promoted after the run the disk is from, or the disk's server no longer knows that run and the Sandbox has a restore point of its own, unless the request says `{"force": true}`: the promotion would replace that restore point, and garbage collection would delete it. Which is newer is judged by the database's clock; if that clock went backwards across a database restore, an older restore point can be taken for a newer one, and `force` promotes the disk anyway. A promotion counts for nothing (`409`) if its server is fenced, revoked or enrolled again after a fence or a revocation before it commits. It answers `404` when the Sandbox is not in the restored database (one created after the restore point). Like a Start, it answers `503` with `Retry-After` while that server still wipes the room it needs. While a promotion runs, a Start of that Sandbox is refused (`409`). An interrupted promotion leaves the disk in quarantine. A promote keeps the disk on its server: discard it afterwards (`ortam quarantine discard <id>`) to free its room.
  - `DELETE /v1/quarantined-disks/{id}` discards the disk and frees its space.

What a restore loses:

- Everything committed in the part of the WAL that was not archived yet, about 10 seconds. A save in that window is not in the restored database; its disk is in quarantine on its server if the server survived, and an operator can promote it, unless its Sandbox was created in that window too.
- Running Executions, the memory of every Sandbox, and open network and SSH connections.
- API keys, organizations and nodes created in that window. `mark-restored` lists the API keys created or revoked, the organizations created and the nodes enrolled or revoked in the 24 hours before the point the database was restored to (`--review-window-hours` changes that). Review the list before reopening.

What a restore keeps: revocations and deletes whose answer said so. An API key revocation, an SSH access removal (a `PUT` of the list, or one key's `DELETE`), a node revocation, a Sandbox Delete and a Snapshot Delete wait for the WAL archive before they answer. Control ends the WAL segment after the commit and waits, for at most 10 seconds, until PostgreSQL has archived it and every segment before it. The answer says how that went, in `durable_off_server`:

- `true`: the change is in the archive. A restore that replays the archive to its end keeps it.
- `false`: WAL archiving is on and did not confirm within 10 seconds. The change is in effect now; a disaster before the archive catches up would undo it. Repeat the request to wait again, with the same `Idempotency-Key` if you use one (an answer with `false` is not stored for the key). The repeat of one SSH key's `DELETE` answers `404`, because the key is gone, and carries `durable_off_server` too. It is also `false` after a database restore until the first backup after it is reported: the archive may lack WAL from before the restore, so only a backup taken since makes later changes restorable.
- `null`: WAL archiving is off, as in development.

Each such request costs one WAL segment and one run of `archive_command`; requests that arrive together share one segment.

Upload links issued before the restore stay valid until they expire. Uploads through them are create-only and object names are never reused, so what lands replaces nothing. An object whose allocation is not in the restored database is never deleted by Ortam and stays in the bucket.

## Filesystem and Snapshots

- **What persists:** everything on the ext4 root disk: `/home/developer`, `/etc`, `/opt`, `/usr/local`, `/var`, installed packages, databases, Docker images, containers and named volumes, uncommitted Git state.
- **What does not:** `/lib/modules` (a read-only disk that comes with the kernel the Sandbox boots), `/run`, memory, processes and open sockets.
- **User.** Commands and SSH run as `developer` (UID and GID 1000), with `sudo` without a password, membership of the `docker` group, `systemd`, and unprivileged user namespaces (`bubblewrap`).

### Snapshot

`POST /v1/sandboxes/{id}/snapshots` works on a `Running` Sandbox. It is a save like an autosave ([Autosave while running](#autosave-while-running)): the server copies the disk while the Sandbox runs, asks the guest once to `sync()` (waiting at most 1 second), and uploads the copy. Snapshots get a free save lane before autosaves, but an autosave that has waited while two Snapshots got a lane goes before further Snapshots; among autosaves, the one whose Sandbox has the oldest saved state goes first. The answer comes once the Snapshot is in object storage; its `stall_ms` is the longest time the Sandbox's disk writes waited. The guest's filesystem is not frozen. A Sandbox that writes faster than the server can copy makes the Snapshot fail (`502`); send it again.

A Snapshot is crash-consistent. Only writes that were `fsync()`ed before the Snapshot was accepted are guaranteed to be in it. Buffered writes that the guest had not flushed can be missing or zero-filled, as after a power cut.

### Base images

A new Sandbox's disk starts as a base image: Ubuntu 24.04 LTS x86-64 with Docker, `build-essential`, `git`, `curl`, `python3`, common network and debugging tools and the `developer` user. It does not hold `ortam-guest`, the program that runs commands and SSH channels inside the Sandbox: the server delivers it on a read-only disk at every Start, so after a server is upgraded each Sandbox runs the new `ortam-guest` from its next Start on. It has no SSH server, no kernel and no `/lib/modules` (the kernel is a registered image of its own, `linux-<release>-<sha12>`, built from the same snapshot, archived, downloaded and checked like a base image), and no machine id or host keys from the build. [images/README.md](../images/README.md) lists what is in it.

- **Reserved paths.** `/run/ortam-guest`, `/run/ortam-tools/bin` and `/run/ortam` are reserved for Ortam. The base image mounts the delivered `ortam-guest` at `/run/ortam-guest`. Nothing is delivered into `/run/ortam-tools/bin` in this release. `/run/ortam` holds files the guest writes at every boot, such as `/run/ortam/resolv.conf`, which `/etc/resolv.conf` links to. `/run/ortam-tools/bin` is last on `PATH`, so a copy of a tool you install wins ([ADR 0023](decisions/0023-base-image-contract.md)).
- **Versions.** An image's version is `ubuntu-24.04-<sha12>`: the first 12 hexadecimal digits of the SHA-256 of its bytes. A version always means the same disk. One script builds the image from a pinned Ubuntu archive snapshot; the same inputs give the same version.
- **Updates.** A new image is a new version. The operator registers it and makes it the default; from then on new Sandboxes start from it. Existing Sandboxes and Snapshots never change base, and a Sandbox created from a Snapshot uses the Snapshot's base.
- **Security fixes.** The operator updates what every Sandbox gets from its server: the kernel (`ortam-control kernel add` and `kernel move`) and `ortam-guest` (by upgrading the server). Each takes effect at a Sandbox's next Start. The packages on an existing Sandbox's disk are its user's to update, with `sudo apt-get update && sudo apt-get upgrade`; the base image's own automatic updates are off.
- **Durability.** Every registered image is archived in object storage. A server that does not hold an image downloads it and checks its SHA-256 before it uses it. An image that does not match is refused, and the Start fails. The archive of an image is deleted only if garbage collection found it unused before the oldest database backup still kept was started, as for any stored object. See [Platform artifacts](operations/platform-artifacts.md).

## Executions

`POST /v1/sandboxes/{id}/executions` runs one command: `argv` (1 to 1,024 entries, no implicit shell), with an optional working directory (default `/home/developer`), environment, standard input (at most 1 MiB) and timeout (1 to 86,400 seconds, counted from the launch). `env` and the standard input are never returned by the API, stored in the database or written to a log.

Execute on a Stopped Sandbox starts it first, under the same rules as Start, and then runs the command. If the Sandbox cannot start, Execute fails with Start's answer, for example `507` when no server has room. Several Executes that arrive together share one start. A `Lost` Sandbox is started by Execute only when its own disk is intact on its server; otherwise Execute answers `409`, because recovering it rolls its disk back and takes a Start with `"recover": true`.

A Sandbox runs up to 30 unfinished Executions at once; one more answers `409` with `execution_limit_reached`.

### Outcomes

| Outcome | Meaning |
|---|---|
| `exited` | The command ended; `exit_code` has its code, or `-1` when a signal killed it |
| `timed_out` | The timeout ended it |
| `cancelled` | A cancel request ended it |
| `interrupted` | The Sandbox was stopped or deleted |
| `resource_exhausted` | The kernel's out-of-memory killer ended it, or `ortam-guest` did because the Sandbox's memory ran low ([When a Sandbox runs low on memory](#when-a-sandbox-runs-low-on-memory)); `ortam-guest` survived |
| `machine_lost` | The virtual machine or its server was lost |
| `launch_failed` | The command could not be launched |
| `unknown` | Ortam does not know how it ended |

### Cancel and timeout

`POST /v1/executions/{id}/cancel` and a timeout both kill the Execution's own cgroup in the guest (`cgroup.kill`), so the whole process tree goes. System services that `systemd` manages are not in it. If the command finished by itself just before the kill, its own exit stays the outcome. Cancelling an Execution that has ended changes nothing. If the guest has not reported the end 5 seconds after the timeout, the server closes its connection to the guest and the Execution ends `timed_out` with no `exit_code`.

### Output

`GET /v1/executions/{id}/output` reads output while the command runs or after it, from any byte offset of each stream, up to 1 MiB of each per read. With `wait_ms` (at most 30 seconds), a read that finds nothing new is held until there is output, the Execution ends, or the time is over, so a follower keeps one request open instead of polling. At most 128 reads wait at once, and at most 32 from one source address; one more is answered at once, as without `wait_ms`.

Each stream is kept up to 64 MiB, and less when its Sandbox has no more room for output. Output beyond that is dropped, and the Execution shows `stdout_truncated` or `stderr_truncated` once it has ended. What is kept is the beginning. The command runs on and does not notice.

Output is kept on the server that ran the command, and nowhere else, within the limits in [Limits and defaults](#limits-and-defaults):

- **Ended output can be deleted to make room,** never that of an Execution that runs. A Sandbox keeps its newest ended outputs up to 8 MiB; beyond that, its output shares room with other Sandboxes' on the server, and a single output larger than 8 MiB can be dropped whole when others need the room, even if it is the newest. Read what you need of it soon after the command ends. [ADR 0026](decisions/0026-execution-output-bound.md) gives the order.
- While less than about 1 GiB is free on the server's disk, new output is cut.
- The output is deleted with the Sandbox, and whenever the Sandbox's disk is removed from that server: at eviction, or after the Sandbox moved to another server.
- The output is lost when the server is lost, and cannot be read while the server is unreachable (`502`).
- A read of output that is gone answers `410` with a `reason`: `not_kept` (the Execution ended and its server no longer holds its output) or `server_lost` (its server was confirmed gone with `fence-confirm`). In the first 10 seconds after an Execution ended, a read that finds nothing can still answer `200` with empty streams and `finished: false`; ask again. After a database restore, until that server has cleared [the barrier](#database-restore), a read of output it does not hold answers `502` instead of `not_kept`, and such an empty answer is not limited to those 10 seconds. The Execution's status and exit code stay readable. After the Sandbox is `Deleted`, a read answers `404`, and a read that was waiting ends with that answer at the Delete.

## SSH

Each server runs `ortam-ssh`, which is the SSH server users connect to. No `sshd` runs in a Sandbox. `ortam-ssh` listens on the address the node enrolled as its SSH address. SSH bytes never pass through `ortam-control`. Open sessions survive a restart of `ortam-control`; while Control is unreachable, new logins and starts are refused.

### Connecting

**With the `ortam` tool:** `ortam ssh <name>`, or plain `ssh <name>.ortam`, `scp`, `rsync` and VS Code Remote-SSH after `ortam ssh-config`. Before each connection the tool adds the user's key to the Sandbox's access list if it is missing, starts the Sandbox if it is Stopped, and tells OpenSSH which server to connect to. It never rolls a `Lost` Sandbox back. [cli.md](cli.md#ssh) has the details and the configuration it writes.

**With stock `ssh`** (`ssh -p <port> <Sandbox id>@<server>`). `ortam-ssh` asks Control through its own node.

- A `Running` Sandbox is reached only through the server that runs it. Through any other server the login is refused. Connect to the `ssh_host` that `GET /v1/sandboxes/{id}` returns.
- A `Stopped` Sandbox is started by a login through the server it ran on last (its `ssh_host`), on that server. Through any other server the login is refused, also for a Sandbox that never ran: otherwise a server that was taken over could bring any Sandbox whose id and key it knows to itself. The login is refused as well if that server cannot take the Sandbox. Nothing is started elsewhere: start the Sandbox through the API, or use `ortam ssh`, which does that first. The login waits for the Start, as long as a Start's caller does ([Start](#start)), at most 4,230 seconds in all; a login whose Start is not done by then is refused, and a client that leaves meanwhile ends the wait.
- A `Lost` Sandbox is started the same way when its own disk is intact on that server. A login never rolls one back to its restore point.

### Host keys

`ortam-control bootstrap` creates one Ed25519 Cluster SSH Host CA. Each server's host key is signed by the CA, in a certificate that names the host of the server's SSH address: the `ssh_host` a user dials. A client pins one `@cert-authority` line in `known_hosts`, so a Sandbox that moves between servers never causes a host-key warning.

`GET /v1/cluster/ssh-host-ca` returns the CA's public key. An operator key also gets `ssh_hosts`, the SSH addresses of all enrolled servers in `known_hosts` form, so the line is `@cert-authority <ssh_hosts, comma-separated> <public_key>`. An organization key writes the line with the `ssh_host` of its Sandbox (`<host>:<port>`) in `known_hosts` form: `[<host>]:<port>`, or `<host>` for port 22.

### What a session can do

A connection carries up to 32 channels. Accepted: a shell with a PTY and terminal modes, `exec`, `sftp`, `scp`, `rsync`, `git`, VS Code Remote-SSH, and local port forwarding (`-L`, `-D`). `tmux` sessions inside the Sandbox survive a disconnect for as long as the Sandbox runs; when idle auto-stop stops it, what was left running ends with it (the files stay). Refused: remote forwarding (`-R`), X11 forwarding and agent forwarding. Login is by public key only. A connection that does not authenticate within 30 seconds is closed; the wait for a Start that the login causes does not count. A server waits on at most 2 logins at once that may start their Sandbox; a third is refused at once, as a wrong key is (the client sees `Permission denied`), and can connect again a moment later. Logins to Sandboxes that run there never wait behind them.

### Access and revocation

Each Sandbox has a list of public keys, each under an opaque `user_id` the customer chooses.

- `GET /v1/sandboxes/{id}/ssh-access` returns the list. `PUT` replaces all of it.
- `POST /v1/sandboxes/{id}/ssh-access/keys` adds one key. `DELETE /v1/sandboxes/{id}/ssh-access/keys/{fingerprint}` removes one key, for every user it is listed under; the fingerprint is the one that `GET` lists, with `/` written as `%2F`. Neither request touches another key, so any number of clients can add their keys at once and none is lost.
- A list holds at most `100` keys. An add to a full list answers `409` with `ssh_key_limit_reached`, and a `PUT` of a longer list `400`.
- A `user_id` is at most `255` characters, and a key line, its comment included, at most `8,192`. A longer one answers `400`.
- Adding a key that is on the list for that user changes nothing (`200` instead of `201`). Removing a key that is not on the list answers `404`.

Removing a key ends its sessions:

- **When Control can reach the server,** it pushes the revocation at once. `ortam-ssh` closes the connection and tells `ortam-guest` to kill the session's cgroup. As a second path, `ortam-ssh` checks every open session with Control every 4 seconds.
- **The answer has two parts,** because root in the guest can resist: `revocation_delivered` says that the server closed the connection, which the guest cannot prevent. `processes_ended` says that the guest confirmed the session's processes are gone.
- **When the server cannot reach Control,** an open session is closed about 5 minutes after the last successful check (`--partition-grace-secs`). New logins are refused at once.

## Sandbox network

The rules are enforced on the server, outside the virtual machine, by `ortam-node`'s own `nftables` table. [Networking](operations/networking.md) describes the operator's side.

**Allowed by default:** connections the Sandbox opens to the public IPv4 internet, on any protocol and port, sent from the server's address (NAT). Replies come back; nothing else does.

**Always blocked, whatever the Sandbox does as root:**

- every address of the server it runs on, on every port and protocol: the server's public address, the Sandbox's own gateway address, the Control, node, SSH and database ports, the server's Docker bridges and the published ports of its containers;
- every other Sandbox, on the same server or another;
- TCP to the cluster's own endpoints on the other servers: Control's internal port at the address in the node's `--control-url`, and every server's node RPC port at the address it was enrolled with, also while its join token is still open. A Sandbox's connections leave with its server's address, so they would take what those listeners allow that server. This is certain for endpoints given as IPv4 addresses; a name is blocked at the addresses the server resolved it to, and not where it never resolved ([Expose Control](operations/expose-control.md)). Every other port on those servers, the API and SSH among them, is reached like any public address;
- `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16` (cloud metadata at `169.254.169.254` included), `172.16.0.0/12`, `192.0.0.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `224.0.0.0/4`, `240.0.0.0/4`, and broadcast;
- the networks the server reaches without a gateway (its routes of scope `link`), and the gateways of all its routes, also when their addresses are public: the neighbours on a provider's shared network and its router;
- anything sent from an address or MAC other than the Sandbox's own;
- IPv4 fragments the Sandbox sends. Keep datagrams within the 1500-byte MTU, or within a smaller path MTU the Sandbox has learned: a UDP datagram over 1472 bytes or `ping -s 2000` is dropped. TCP and Path MTU Discovery work;
- packets connection tracking finds invalid, such as a TCP reset or FIN of no connection, and ICMP errors about a connection that is not the Sandbox's own;
- every connection opened from outside towards the Sandbox, the server's own included, and whatever is still sent to connections of an earlier Sandbox that had the same address.

SSH and Executions do not use the Sandbox's network. They reach the Sandbox through the server, over `vsock`.

- **Connection limits.** One Sandbox holds at most a fixed number of open connections through the server at a time, never more than 2048. Beyond that, new ones fail until some end. It also opens at most a fixed number of new connections per second, with a burst on top. Both come from the server's connection table shared among the most Sandboxes the server can run (1.5 per hardware thread); with the default table: 2048 open, 76 new per second and a burst of 512 on up to 21 threads; 910, 34 and 227 on 48 threads; 455, 17 and 113 on 96 threads.
- **If the server cannot enforce these rules,** it takes its Sandboxes off the network until it can. Executions and SSH keep working, and `GET /v1/nodes` shows the reason (`network_fault`).
- **Other network software on the server,** such as a VPN client with its own firewall rules and routes, does not stop the server's checks. When the server's routes send a Sandbox's traffic or the replies to it elsewhere, `network_fault` says where; those replies are dropped, never delivered elsewhere.
- **The interface.** A Sandbox's one network interface is `eth0`, at every Start on every server.
- **IPv6.** A Sandbox has no IPv6. The server drops every IPv6 packet a Sandbox sends.
- **DNS.** A Sandbox asks the public resolvers `1.1.1.1` and `8.8.8.8` itself; `/etc/resolv.conf` is a link to a file written at every boot; a file you put in the link's place stays. There is no resolver on the server, and a resolver on a private address is not reachable.
- **`isolated: true`** is set at Create and cannot be changed later. The Sandbox has no network interface, on any server it starts on. Nothing leaves it: no TCP, no UDP, no DNS, no ICMP. Executions, SSH, file transfer and port forwarding over SSH keep working.

## Limits and defaults

| What | Value | Notes |
|---|---|---|
| Host memory | not overcommitted | The server keeps `max(4 GiB, 10% of RAM)` for itself. A Start reserves the Sandbox's memory and what its virtual machine may use beyond it (128 MiB and a sixty-fourth of the memory) |
| vCPUs per server | `2.0` per hardware thread | `--vcpus-per-thread`, from `1.0` to `3.0`; a Start over it is refused (`503`) |
| Disk of a Sandbox | `20 GiB`, from `10` to `100` | `--default-disk-gib`, `--max-disk-gib` (at most `100`); see [Size and disk](#size-and-disk) |
| Room on a server | not overcommitted | A Start needs free room in the server's volume group for: every disk starting, running or stopping there, this one included, at full size; for each save lane, the largest of those disks or the lane as it is, if larger; 1 GiB; and the base image if the server must download it. Base images, saved disks of Stopped Sandboxes and quarantined disks hold room beside that. Saved disks are evicted, least recently used first, at a Start that needs the room, and in the background, every 20 seconds, to keep free the larger of two amounts: `--disk-free-target-pct` (`10`%) of the group beyond what running Sandboxes need, or room for one more Start with the default disk. If eviction cannot reach the larger, it aims for the smaller; `0` turns the background eviction off ([When it evicts](operations/capacity.md#when-it-evicts)). When nothing evictable is left, Starts fail (`507`) until the operator discards quarantined disks or adds capacity. [Capacity](operations/capacity.md) |
| Wiping freed room | before reuse | A removed disk's room is made zero and read back before another volume gets it. A request that needs room still being wiped gets `503` (`space_being_cleared` for an operator key) |
| Save lanes per server | `2` | `ortam-node --lanes`, from `1` to `4` |
| Disk rate per Sandbox | `150 MiB/s`, `3,000 IOPS` | One limit over all of a virtual machine's disks, reads and writes together. A machine that was quiet for a second may use up to twice the rate for one second. Saves read the disk on the server, outside this limit; they take turns at each drive instead ([ADR 0025](decisions/0025-local-disks-and-captures.md)). Per server: `ortam-node --disk-mib-per-sec`, `--disk-iops`; `0` means no limit |
| `sync()` before Stop | up to `2 seconds` | Then the virtual machine is ended |
| `sync()` before a save of a running Sandbox | up to `1 second` | Snapshots and autosaves |
| Disk writes held by a save | at most `250 ms` | After the writes already sent to the drive end; a save that held them over 700 ms is not used |
| Idle auto-stop | never | `idle_stop_secs` per Sandbox, at least `60`, `null` for never; cluster default `--idle-stop-default-secs`, `0` for never |
| Autosave interval | `5 minutes` | `--autosave-interval-secs`; `0` turns it off. Each Sandbox's next autosave is due 0.9 to 1.1 intervals after the last one started, so that Sandboxes do not all save at once |
| Autosaves in flight | `1` per Sandbox, `6` per server | `--autosave-max-per-node`; the server runs as many at once as it has save lanes, and queues the rest |
| Retry of a failed save at Stop | after `30 s`, doubling up to `16 min` | `--save-retry-base-secs`; `0` turns it off, and also the save of a lost virtual machine's disk. Same per-server bound as autosaves, counted separately |
| Garbage collection | upkeep every `1 hour`, deletion passes after it while more is due | `--gc-interval-secs`; `0` turns the loop off. `POST /v1/gc/run` always works: one deletion pass and upkeep. Upkeep and deletion each run once at a time. A pass takes at most 256 packs and 1,000 manifests of committed saves, and as many of abandoned uploads; it stops taking packs once it has listed 2,000 of their objects, but listings already under way finish, so a pass can delete more, and it always takes one pack whatever its size; and says whether more is due (`has_more`). Cluster status shows the last run, an upkeep or a deletion pass |
| Backup report | at most `2 days` old | Garbage collection deletes nothing while the last reported backup is older (`--backup-max-age-secs`) or none was reported. A committed object is deleted only if a run saw it unreferenced before the oldest backup still kept was started, and at least `7 days` ago (`--gc-grace-secs`) |
| Server heartbeat timeout | `60 s` | `--node-timeout-secs`. After that, at Control's next check (every third of it, 1 to 10 s apart), the server is unreachable and its running Sandboxes are `Lost` |
| SSH session without Control | about `5 minutes` | `ortam-ssh --partition-grace-secs` |
| Idempotency window | `24 hours` | Per organization and kind of API key; keys of up to `255` characters; expired keys are deleted hourly |
| Output read wait | at most `30 s` per read | `128` reads waiting at once, `32` from one source |
| Execution output | `64 MiB` per stream; `512 MiB` and `100` Executions per Sandbox | On the server that ran the command, running and ended together. Output without room is dropped, and the stream is marked truncated ([Output](#output)) |
| Execution output per server | `8 MiB` per Sandbox of its own, `4 GiB` shared, `256` Sandboxes (more on a server with more VM slots) | Up to 256 Sandboxes: at most 6 GiB, and 0.8 GiB for small files, on the disk of `--state-dir` ([ADR 0026](decisions/0026-execution-output-bound.md)). Ended output is deleted to make room |
| Unfinished Executions | `30` per Sandbox | |
| SSH access list | `100` keys per Sandbox | A `user_id` of up to `255` characters, a key line of up to `8,192` |
| SSH channels | `32` per connection | |
| SSH login | `32` keys refused, `3` logins with a listed key refused, `256 KiB` sent, `30 s` per connection | Then the client is disconnected. The waits for the server's answers about keys, which for a `Stopped` Sandbox include its Start, do not count toward the 30 s. As with OpenSSH, whoever knows a Sandbox's id and a public key can learn whether that key may log in to it |
| SSH service memory | `1 GiB` | `ortam-ssh`'s cap, inside what the server keeps for itself. A client that has not logged in may send 256 KiB before its connection is closed (measured: 256 such connections from 4 addresses peak at 57 MB). A client logged in with a key on a Sandbox's access list can make the kernel hold up to about 10 MiB per connection outside the SSH windows; from half the cap `ortam-ssh` ends the connections that hold the most, from the client address whose connections hold the most, so such a client loses its own connections and the service and other sessions go on. `ortam-ssh` logs every login and every connection it ends with its address; removing the key ends its sessions. Honest use and the measured attacks without such pressure peak at 151 to 190 MB; the measured logged-in attack, at 662 MB ([The SSH service](operations/capacity.md#the-ssh-service)) |

## Not in this release

None of the following exists in this release. The list is not a schedule.

- **Packages and published binaries.** A release is built from source with `deploy/build-release.sh` and installed with `deploy/setup.sh` ([Install](operations/install.md)). There is no package repository and no binary to download.
- **Master Key rotation.** Wrapped keys carry a key version, and no command re-wraps them.
- **Changing the size or the disk of a running Sandbox,** and shrinking a disk. A smaller disk is a new Sandbox and a copy.
- **Connections and Grants.** Ortam does not manage or deliver credentials for Claude Code, Codex or any other agent, and attaches no client bundle to a Sandbox. Install the agent in the Sandbox and give it its credential yourself.
- **A console, user accounts and OIDC.** API keys are the only way in.
- **SSH forwarding between servers.** A login must reach the server that runs the Sandbox.
- **A synchronous database standby.** The loss window of the database is the WAL archive interval.
- **Archival of Execution output.** Output is not copied to object storage and has no retention period.
- **`extra_allowed_cidrs`.** A Sandbox cannot be allowed to reach chosen private addresses, such as an internal Git server or registry.
- **Configurable DNS.** The resolvers are fixed.
- **IPv6** for Sandboxes.
- **An operator-defined size catalog,** and vCPUs and memory chosen freely.
- **Out-of-band fencing.** Only an operator's `fence-confirm` tells Control that a server is off.
- **Air-gapped operation.** A Sandbox resolves names through public resolvers, and the base image is built from the Ubuntu archive.
- **arm64 servers.** The write marker is qualified on x86-64 kernels only.
- **A hosted service.** Nothing in this contract describes one. Multi-tenant sign-up, billing, cloud server supply and hosted telemetry do not exist in the code.
