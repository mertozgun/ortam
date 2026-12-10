# Ortam architecture

This page explains how Ortam is built and why. The [contract](contract.md) says what users and operators can rely on, and the [decision records](decisions/README.md) give the reasons and the evidence for each design in detail. What is not in this release is listed in the contract under [Not in this release](contract.md#not-in-this-release).

Evidence for a statement is a test in the repository, a mutation check of the guard under test, or a receipt of a run on bare metal. The [Qualification Ledger](#qualification-ledger) says what the bare-metal runs show for each area, and [`docs/evidence/README.md`](evidence/README.md) describes every receipt and the machines it came from.

## Trust model

One server runs many Sandboxes. The programs on the server run outside the virtual machines, and the customer has root inside them.

| Component | Trust | Holds or enforces |
|---|---|---|
| Control (`ortam-control` and PostgreSQL) | Root of trust | API keys (hashed), SSH access lists, the cluster CA key, the Cluster SSH Host CA key, pack keys, restore points, and each Sandbox's authoritative `(epoch, generation)` |
| `ortam-node`, `ortam-resume` and `ortam-ssh` | Trusted host programs, outside KVM | The VM boundary, the node's `nftables` table, the volume group and its volumes, saves and restores through signed links, SSH authentication and revocation. They hold no storage credentials |
| `ortam-guest` | Not trusted for any security property | Convenience only: it runs Executions and SSH channels in cgroups and runs `sync()` when the node asks. Killing or replacing it does not get past KVM, the firewall, the disk limits or the SSH key check. The node saves a running disk without its help |
| Root in the guest | Hostile | Isolated from the host, the host's containers, cloud metadata, other Sandboxes and the management network. Trusted only with its own files |

`ortam-node` and `ortam-resume` run as root. Each VM's Cloud Hypervisor runs as a user of its own with no capability, jailed by its systemd unit. `ortam-ssh` and `ortam-control` run as users of their own without privilege ([ADR 0020](decisions/0020-host-privilege-model.md)).

Nodes hold no storage credentials ([ADR 0010](decisions/0010-linear-restore-stop-vms-presigned-uploads.md)). Control picks every object name and signs short-lived links: create-only uploads (`If-None-Match: *`) and downloads.

## Programs

One Rust workspace builds six programs. `deploy/setup.sh` installs all six, with the release's scripts and units, on every machine it sets up, whichever part it runs there, and records them in `/etc/ortam/installed` ([Upgrade](operations/upgrade.md)).

| Program | Runs | Does |
|---|---|---|
| `ortam-control` | once per cluster, next to PostgreSQL | The `/v1` API, scheduling and admission, signing of storage links, the cluster CA, garbage collection |
| `ortam-node` | on every server | VMs, the Sandboxes' volumes, saves and restores, the Sandbox network |
| `ortam-resume` | on every server, as `ortam-resume@<group>` | Resumes a Sandbox disk that a save holds suspended for longer than a second ([Saves of running disks](#saves-of-running-disks)) |
| `ortam-ssh` | on every server | The SSH server users connect to; it bridges channels into the VM |
| `ortam-guest` | inside each VM | Runs commands and SSH channels for the node |
| `ortam` | on the user's computer | The command-line client of `/v1` ([cli.md](cli.md)) |

The libraries they share:

| Crate | What |
|---|---|
| `crates/proto` | The messages between Control, nodes, `ortam-ssh` and guests; the protocol numbers; the rules for secret files and local sockets; sizes |
| `crates/pki` | Certificates and the mutual-TLS transport between Control and nodes ([ADR 0014](decisions/0014-security-gate.md)) |
| `crates/storage` | The stored format: slots, chunks, packs, manifests, digests, the S3 client and its signed links, Control's checks of an upload ([ADR 0024](decisions/0024-stored-format.md)) |
| `crates/capture` | The write marker (a BPF program), the cut of a running disk, and `ortam-resume` with the table it shares with the node ([ADR 0025](decisions/0025-local-disks-and-captures.md)) |
| `crates/seal` | AES-256-GCM, for chunks and wrapped keys |
| `crates/testkit` | What several crates' tests share; part of no program |

Control runs on one of the servers or on a machine of its own ([layouts](operations/layouts.md)). Nodes never connect to PostgreSQL.

```text
┌────────────────────────────────────────────────────────────────┐
│ ortam-control + PostgreSQL                                     │
│  • /v1 API, scheduling and admission, garbage collection       │
│  • cluster CA, Cluster SSH Host CA, signs storage links        │
└──────────────────────────────┬─────────────────────────────────┘
                               │ mutual TLS
              ┌────────────────┴────────────────────┐
              ▼                                     ▼
┌───────────────────────────┐  Unix   ┌─────────────────────────────┐
│ ortam-ssh                 │ sockets │ ortam-node                  │
│  • SSH server             │◀───────▶│  • Cloud Hypervisor on KVM  │
│  • host key signed by the │         │  • one volume per disk,     │
│    Cluster SSH Host CA    │         │    saves through links      │
└─────────────┬─────────────┘         │  • TAP per VM, nftables     │
              │                       └───────┬───────────┬─────────┘
              │                               │ table     │ vsock
              │                   ┌───────────┴─────────┐ │
              │                   │ ortam-resume@<group>│ │
              │ vsock             └─────────────────────┘ │
              ▼                                           ▼
┌────────────────────────────────────────────────────────────────┐
│ Guest VM (registered kernel, no initrd)                        │
│  • /dev/vda: the Sandbox's disk, a linear LVM volume           │
│  • disk ortam-kernel: read-only, at /lib/modules               │
│  • disk ortam-guest: read-only, at /run/ortam-guest            │
│  • ortam-guest on vsock port 500; no sshd                      │
└────────────────────────────────────────────────────────────────┘
```

## Control

### PostgreSQL is the only state

Everything Control knows is in PostgreSQL ([ADR 0012](decisions/0012-postgres-is-the-only-control-state.md)): Sandboxes, their activations (one run of a Sandbox on one node), restore points, pack references, nodes, keys. Disaster recovery is a standard PostgreSQL restore, then `ortam-control mark-restored` ([Database restore](#database-restore)). The reference setup is pgBackRest, archiving a WAL segment at least every 10 seconds (`archive_timeout = 10` in `deploy/pgbackrest`) to the backup bucket, under `/pgbackrest`, encrypted with the backup passphrase.

Pack keys, manifest keys and the two CA keys are stored wrapped with AES-256-GCM by the Master Key (`kek_version` on each wrapped key). Control reads the Master Key from a `0400` file of 64 hex characters, and the key is never in PostgreSQL or its backups. Wrapping protects copies of the database, not a running Control that has been taken over. There is no rotation command.

Revocations and deletes wait until their commit is in the WAL archive, at most 10 seconds, and the answer says whether the archive confirmed it (`durable_off_server`).

### One Control per database

The scheduler loops, safe retries and the in-memory limits assume one Control. A serving `ortam-control` holds a PostgreSQL session advisory lock on a connection of its own. A second Control on the same database refuses to start. If the connection is lost, Control checks every second (with a 5-second timeout), logs `instance_lock_lost` and exits, and systemd starts it again. `mark-restored` takes the same lock, so it is refused while a Control serves. The lock cannot see a Control on another PostgreSQL server, such as the old primary before a restore: stopping that one is the operator's step.

### Identity and transport

[ADR 0014](decisions/0014-security-gate.md) has the design; [the contract](contract.md#node-identity) states the promises.

- Control has two listeners: `/v1` (TLS with the operator's certificate, or plain HTTP on loopback only) and the internal listener for nodes (mutual TLS).
- `ortam-control bootstrap` creates the cluster CA (ECDSA P-256, a ten-year certificate). Every certificate names exactly one DNS name that Control chooses: `control.ortam.internal`, or `<node id>.node.ortam.internal`. A peer is addressed by that name, so the ordinary TLS name check proves that the peer is the one meant. A node certificate lasts 90 days and is renewed through the heartbeat; Control issues itself a certificate for three days, renewed every 24 hours.
- A node enrolls with a join token from `ortam-control node-token`: one use, one hour, five attempts. The token carries the CA's fingerprint, so the node trusts only that CA.
- On every internal request Control checks the client certificate against the node's enrolled key, with no cache. A node sees only its own Sandboxes, uploads and Executions. `ortam-control node revoke` ends a node's access at its next request.
- Each listener has its own connection slots and deadlines (10 seconds for the handshake, 30 for the headers, 30 for the body). `/v1` has 256 connections, 64 from one source.
- The internal listener has a database pool of its own, 16 connections next to the 16 behind `/v1` and the background loops, so `/v1` requests that hold all of theirs cannot keep a heartbeat, an upload link or an SSH login waiting. `ortam-control.service` allows 16,384 open files (`LimitNOFILE`); systemd's default of 1,024 is less than both listeners full with their calls. The unit's comment counts about 1,200 in the heaviest use, plus about 19 per server.

### The `/v1` API

- One route table (`public_routes()` in `crates/control/src/lib.rs`) lists every route with its access class: `Public` (only `/health`), `Org` or `Operator`. One layer in front of the router checks the API key, so no route is reachable without a class. An unknown path answers `404`, and a method that a path does not have answers `405`.
- An API key is `ortam_<key id>_<secret>`. Control stores its SHA-256 and looks the key up on every request.
- Handlers get the id of a Sandbox, Snapshot or Execution only through extractors that answer `404` for another organization's object.
- Fields that describe servers are removed from every answer to an organization key (`auth::HOST_FIELDS`).
- Every `503` of a route that needs a key carries `Retry-After`; the gate adds 5 seconds when the handler set none. `GET /health` answers its `503` without it.
- Refused keys and join tokens are counted per source address (an IPv6 `/64` is one source): after 20 failures in 60 seconds, further failures from that source get `429`. A loopback peer (any `127.x.x.x` address or `::1`) is never limited per source, so behind a reverse proxy the proxy must limit clients ([Expose Control](operations/expose-control.md#the-api-a-reverse-proxy-instead)).

### Scheduling and admission

A Start is placed inside one PostgreSQL transaction that takes the locks in one order ([ADR 0011](decisions/0011-restore-quarantine-control-authority-and-lock-order.md)). It raises the Sandbox's generation, opens an activation on the chosen node, and reserves on that node:

- memory: the VM's memory limit, within the node's RAM less a reserve of the larger of 4 GiB and 10% of the RAM;
- vCPUs: within `--vcpus-per-thread` (default 2.0) times the node's hardware threads ([ADR 0018](decisions/0018-vcpu-admission.md));
- a VM slot of the node;
- disk room, by the rule in [Room](#room-and-what-a-full-server-does).

A node that reports a `storage_fault` gets no Start. Control prefers the node that holds the Sandbox's saved disk. When only disk room is missing, Control evicts saved stopped disks there and tries again, up to four times, and answers `507` when no node has anything left to evict ([ADR 0016](decisions/0016-capacity-eviction-idle-stop-disk-limits.md), [capacity](operations/capacity.md)).

### Releases that work together

`ortam_proto::protocol::PROTOCOL` is one number for everything Control and nodes send each other. Every request carries it in the `ortam-protocol` header. A Control serves nodes of its own protocol and of the one before, so an upgrade goes Control first, then the nodes one at a time ([upgrade](operations/upgrade.md)). A request of a protocol that does not work with the other side's is refused with `412`, which carries both numbers. The node checks its guest agent the same way, against the range `OLDEST_GUEST_PROTOCOL` to `GUEST_PROTOCOL`. Control applies its migrations at start and refuses a database that a newer release migrated; an upgrade cannot be undone in this release. `ortam-control check --schema` reads the database alone and answers whether a release takes it as it is, migrates it, or must wait until it is marked restored (`check::schema`); `deploy/setup.sh` asks it before it installs anything.

## Node

### VMs in systemd units

`ortam-node` starts each VM with Cloud Hypervisor (`v55.0`) through `systemd-run`, in a transient unit `ortam-vm-<group>-<short Sandbox id>.service` in `ortam-vm.slice`. The unit does not belong to the node's process, so VMs keep running when the node restarts or is upgraded, and the node takes them up again.

Cloud Hypervisor is started with only its API socket. The node then creates the VM over that socket with:

- the Sandbox's kernel and no initrd ([Kernels](#kernels));
- vCPUs and memory from the Sandbox's size;
- three disks: the Sandbox's volume (raw, `O_DIRECT`) as `/dev/vda`, the kernel's modules image (read-only, serial `ortam-kernel`), and the node's guest image (read-only, serial `ortam-guest`). The guest finds a disk by its serial ([ADR 0023](decisions/0023-base-image-contract.md));
- one rate limit over all three disks: 150 MiB/s and 3,000 IOPS by default (`--disk-mib-per-sec`, `--disk-iops`);
- a vsock device; the serial port in Cloud Hypervisor's `Null` mode and the virtio console off.

The node opens the slot's TAP interface `otap<n>` itself and hands the open descriptor to Cloud Hypervisor (`vm.add-net`). An `isolated` Sandbox gets no network device.

### The jail

Each VM's unit is its jail and its limit ([ADR 0020](decisions/0020-host-privilege-model.md); the exact property names, with test paths, are in the golden file `crates/node/tests/golden/vm-unit-small.properties`).

- The process runs as the user of its slot (`70000 + slot`), group `kvm`, with no capability and `NoNewPrivileges`.
- It sees an empty read-only root with Cloud Hypervisor, the kernel and the two images, its run directory, `/dev/kvm` and its own disk. The node makes the slot's user the owner of that one disk right before the unit starts.
- It has an empty network namespace.
- `MemoryMax` is the guest's RAM plus 128 MiB plus a sixty-fourth of the RAM, with no swap. `CPUQuota` is 100% per vCPU, `CPUWeight` 100 per vCPU.
- Kernel same-page merging must be off: the node refuses to start when `/sys/kernel/mm/ksm/run` is not `0`, because merged pages let one tenant learn about another's memory.

### Kernels

A Sandbox boots a registered kernel, never the host's ([ADR 0017](decisions/0017-kernel-artifact.md)). `images/build-kernel.sh` builds one stock Ubuntu kernel with its modules as a read-only image. Kernels are registered, archived, fetched and verified by SHA-256 like base images. A Sandbox records its kernel, every Start names it, and `ortam-control kernel move` changes it for the next Start. A kernel fix therefore reaches a Sandbox at its next Start without a host reboot, and a Sandbox runs the same kernel on every node.

### The guest program

`ortam-guest` is not on the Sandbox's disk. Each node delivers its own `ortam-guest` on a read-only disk at every Start, so upgrading a node upgrades the guest at each Sandbox's next Start ([ADR 0022](decisions/0022-guest-program-from-the-node.md)). The base image only finds that disk by its serial and runs the program at three points of the boot ([ADR 0023](decisions/0023-base-image-contract.md)). The program is statically linked, so it runs on any base image.

The agent listens on vsock port 500. Its unit has `OOMScoreAdjust=-1000`, `MemoryMin=64M` and `Restart=always`.

- Before it starts a command or an SSH channel, the child sets its own `oom_score_adj` to `0`, then drops to UID and GID 1000. Without the first step children would inherit `-1000`, and a guest out of memory would panic ([ADR 0005](decisions/0005-dual-mode-control-node-seam-and-oom-invariants.md)).
- Every Execution runs in a cgroup of its own under `/sys/fs/cgroup/ortam-exec/`. Cancel and timeout write `1` to its `cgroup.kill`, and an out-of-memory kill is read from `memory.events.local`.
- A memory watch (`crates/guest/src/oom.rs`) reads memory four times a second. When the guest thrashes for memory, it ends the user's process with the highest `oom_score`, from the cgroups of SSH sessions, Executions and Docker containers only ([ADR 0028](decisions/0028-guest-memory-low.md), [contract](contract.md#when-a-sandbox-runs-low-on-memory)). An Execution that loses a process to it ends `resource_exhausted`, as for the kernel's out-of-memory killer.
- Every SSH session channel runs in a cgroup under `/sys/fs/cgroup/ortam-ssh/`; a revocation kills the connection's whole cgroup.
- The agent never freezes the filesystem. It runs `sync()` when the node asks: before a save of a running disk (up to 1 second) and before a Stop (up to 2 seconds).

Execution output is kept on the node that ran the command, within a hard bound per node ([ADR 0026](decisions/0026-execution-output-bound.md)). Control relays reads of it. Output is lost with the node and is never copied to object storage.

## Storage

A Sandbox's disk is a volume of its own, fully reserved, with nothing between the VM and the drive. A save finds out which blocks were written from a small program in the kernel, and copies them while the Sandbox runs. [ADR 0025](decisions/0025-local-disks-and-captures.md) has the design and the reasons; this section explains how the parts fit.

### One volume group per node

Each node has one LVM volume group of its own (`--vg`, default `ortam_vg`) with extents of 4 MiB. `deploy/host-prepare.sh --pool-device` makes it on whole drives or partitions. A drive under md, device-mapper, a loop device or another stacked block layer is refused: overlapping writes and write-zeroes can leave the two halves of an md mirror different ([`exp44`](evidence/exp44-md-divergence-2026-12-04.json)), and a save would then copy what the next read does not show. A loop file is allowed only in a lab group.

The group holds these volumes, each linear:

| Name | What |
|---|---|
| `base_<version>` | a base image, tagged with its SHA-256 |
| `sbx_<Sandbox id>` | a Sandbox's disk, its full size |
| `quar_<id>` | a disk in quarantine, for the operator to promote or discard |
| `lane_<n>` | a save lane |
| `probe` | 16 MiB for the write marker's self-test and the discard probe |
| `trash_<id>` | a volume that ended, waiting to be wiped |

A new disk or base image volume carries the tag `ortam.incomplete` until its content is flushed and, for a disk, its record is on disk. Lanes, `probe` and the `trash_*` pieces of a first take are made without the tag. Every change of the group is flushed to the drives before the next step relies on it. The state directory holds a record of each disk (`cache/<id>.json`: its run's `(epoch, generation)`, whether it was written since it was saved, and the restore point it equals when it was not), and the digests of its last restore points.

The group belongs to one state directory. The binding is a tag on the group that matches `volumes.json` in the state directory. A node that finds an empty group takes it. A node that finds a group bound to another state directory, or a lost state directory, refuses to start and changes nothing. A group with disks is taken over by a manual procedure ([ADR 0025](decisions/0025-local-disks-and-captures.md), point 3), after which the node quarantines every disk in it.

### Full reservation, and wiping before reuse

A disk takes its full size from the start, so a running Sandbox can never find the group full: it writes only into its own extents, and nothing in its write path allocates. Unwritten disk costs its full size ([ADR 0025](decisions/0025-local-disks-and-captures.md), "What is given up").

Every free extent the node allocates from reads zero. A volume ends in one way: it is renamed to `trash_*`, wiped whole, read back whole, and only then removed. The wipe runs in the background, one volume at a time, the smallest first:

- If every physical volume is an NVMe namespace or a partition of one, and the node's start-up probe showed that a discard of `probe` reads back as zeros, the wipe discards the volume in pieces of 1 GiB. Otherwise it writes zeros at up to 400 MB/s.
- Then one reader reads the whole volume back, in 1 MiB reads at up to 1 GB/s. If a drive refuses a discard, or the read-back after discards finds a byte that is not zero, the node switches to zeros until it restarts, and the same wipe writes zeros and reads back again.
- An error, a short read or a write to the volume during a read-back, or a byte that is not zero after zeros, fails the wipe, and the volume stays as debt to be tried again.

When a node takes a new group, it fills the free space with `trash_*` volumes of 16 GiB (or a 64th of the group, if that is larger) and wipes them like any other, so capacity appears as they finish. The node reports what it still has to wipe (`wipe_debt_mib`), how long that takes on an otherwise idle drive (`wipe_eta_secs`), and a failed or stalled wipe (`wipe_fault`).

The VM cannot discard: right before each launch the node sets the volume's `queue/discard_max_bytes` to 0 and refuses the Start if it does not read back 0.

### Marks and cuts

The write marker is a BPF program on the kernel's `block_bio_remap` tracepoint (`crates/capture/bpf/mark.bpf.c`). For every write that device-mapper maps onto one of the group's physical volumes, it sets the bits of the 4 KiB blocks the write touches, in one bitmap per physical volume (16 words of 64 bits per 4 MiB extent), and adds the write's sectors to a counter of the device it came from. A disk's marks are the words of its extents. The marks live in the node's memory and are gone when the node stops.

A cut makes a saved point of a running disk:

1. The node suspends the disk's device-mapper device. New writes wait, and writes in flight end.
2. It checks conservation: the sectors the marker counted since the marks were cleared equal what the kernel's own statistics say was written or discarded, and the marker lost nothing. If not, the marks are distrusted, the save is refused, and the next save compares the disk instead ([Digests and compares](#digests-and-compares)).
3. It takes the marks of the disk's extents.
4. It resumes the disk.

In the last round of a save the copy of the last changed blocks happens while the disk is held, for at most 250 ms; other cuts only take the marks. A cut that held the disk for more than 700 ms is not used. With 24 disks written at random at 3,000 IOPS each, the longest wait a save caused a guest's writes was 25 ms ([`exp46`](evidence/exp46-marks-4k-2026-12-05.json)). The node logs every cut's hold (`a cut held the disk`, with `held_ms`), and a refused save gives its longest hold in its error.

On start the node runs the marker's self-test on `probe`. It fails on a kernel outside the list a qualification run passed (`QUALIFIED_KERNELS` in `crates/capture/src/selftest.rs`: the x86_64 series 6.8.0, 6.11.0, 6.14.0, 6.17.0 and 7.0.0). When the self-test fails, the node reports a `storage_fault`: its running disks are not saved, its stopped disks are saved at rest by compare, which needs no marker, and Control places no Start on the server.

### `ortam-resume`

A suspended disk stalls its VM, so nothing may leave one suspended. If the node dies, is stopped or gets stuck during a cut, `ortam-resume@<group>` resumes the disk. It is a small static program in a unit of its own: locked in memory, `SCHED_FIFO`, `OOMScoreAdjust=-1000`, restarted always, and it allocates nothing after its start.

The node and `ortam-resume` share a table of holds in `/run/ortam/resume-<group>.table`. A cut writes its entry into the table before it suspends the disk. Every 50 ms `ortam-resume` looks at every entry, takes over a hold that is a second old, and resumes the disk if it is still suspended. A cut whose hold was taken over is not used. After each pass without a failure `ortam-resume` moves a clock in the table, and the node makes no cut while that clock has not moved for a second. A node starts only once the table holds nothing an earlier node left.

Neither program can end a suspend whose writes are stuck in an unresponsive drive. The Sandboxes on that drive wait as they would without saves ([ADR 0025](decisions/0025-local-disks-and-captures.md), point 6).

### Saves of running disks

An autosave or a Snapshot of a running Sandbox is a save of its running disk. Control asks for it and commits it ([Saves and restores through signed links](#saves-and-restores-through-signed-links)); the node runs it in a save lane.

- A lane is a volume as large as the largest disk that starts, runs or stops on the node. Each lane runs one save at a time. A node has 2 lanes by default (`--lanes`, 1 to 4). Each lane has 8 divided by the number of lanes copy threads, at least 2: 8 with one lane, 4 each with two, 2 each with three or four.
- The first cut takes every block written since the last save. The node reads each of those 1 MiB slots whole, hashes it, skips a slot whose digest is that of the last restore point, and writes the others into the lane. Then it asks the guest to `sync()`.
- Rounds follow: each cut takes the blocks written since the previous cut, and the node copies those 4 KiB blocks into the lane. In a slot already in the lane, a run of marked blocks side by side is one read and one write; a slot not in the lane yet is read whole. A round is the last one when the copy of what it took is expected to fit its budget (15 ms in rounds 2 to 8, 100 ms in rounds 9 to 12). The estimate counts the bytes and the I/Os of that copy at rates learned from the lane's latest copy on the same drives, as the copy threads and as the drive did them, and adds the turns already under way at the drive. It is an estimate, not a bound: what bounds the hold is the 250 ms cap, and the node logs every last copy (`a last copy`) with its estimate and its time. That copy happens while the disk is held, so the lane then holds the disk exactly as it was at that cut. A last copy that takes longer than its 250 ms goes on after the disk is resumed, and the next round cannot be the last. After 12 rounds, an overrun in round 11, or once four times the disk was read, the save gives up as `not_converged`.
- The copies and the uploads' reads of the lanes take turns at each drive: at most 2 MiB of their I/O at a drive at once, or one I/O of any size. Partitions of one drive share its turns. A last copy's I/O while its disk is held goes first, then one upload's read unless the turn before was an upload's, then the rest in order. While a save's disk is held, its drives give no turn to anything else. The cutter never waits for a turn. Wipes, Starts, saves of stopped disks and the guests' own I/O take no turns ([ADR 0025](decisions/0025-local-disks-and-captures.md), *Turns*).
- The upload reads the lane, not the disk. The guest is never slowed: a writer that outruns the copy is not saved while it does so, and its status says `save_behind`.
- Snapshots get a free lane first. An autosave that waited while two Snapshots got a lane goes before any further Snapshot. Among autosaves, the Sandbox whose saved state is oldest goes first. A Snapshot that finds no free lane cancels one autosave of another Sandbox that has not begun to upload, the same Sandbox at most once until its next successful save.

A Sandbox has at most one save in flight. A Start, Stop or Delete of the Sandbox, or the quarantine of its disk, cancels that save and waits a few seconds for it to stop reading the disk (a restore fence cancels every save); a Start that does not get the disk within 5 seconds answers `503` (`disk_being_settled`). Eviction leaves a disk that is being saved alone.

A save at Stop needs no lane. Once the VM is gone the node flushes the volume, takes the marks, and saves from the volume itself. Without marks it can use, it reads every slot of the disk.

### Digests and compares

The stored format holds no hash of a slot, so the node keeps a file of 16-byte SHA-256 digests of every slot for the restore point Control last named and the two newest others. A compare reads every slot of the disk and checks it against those digests, or against the base image when they are missing. A disk is compared when the node cannot vouch for its marks: after a node restart or upgrade (the marks are gone), after distrusted marks, and once a day per disk as a check of the marker itself.

The node treats a save as its base only once Control has committed it. Every save request names Control's current restore point. If the node's pending upload is that restore point, it becomes the base; otherwise it is dropped, and the next save is still incremental against the committed restore point.

### Room, and what a full server does

A Start, a download or a grown disk is admitted only if what stays free is at least 1 GiB plus what the lanes still lack to be as large as the largest disk. Control checks the same rule (`ortam_proto::disk_room_needed_mib`) inside the Start's transaction, over every disk that starts, runs or stops on the node, the lanes and the base image the node would download. The node checks it again under the group's lock when it makes the disk, and its check decides. Room still being wiped counts as room to come: the node waits for it up to 120 seconds, then answers a retryable `503` (`space_being_cleared` for an operator key) with its estimate, which Control passes on as `Retry-After`.

A full server refuses Starts and downloads. It never hurts a running Sandbox.

### What Control does with a reported local disk

Each heartbeat lists the disks a node holds, each with its `(epoch, generation)`, whether it was written, and the restore point it equals. Control decides what becomes of each one from facts about the disk and the Sandbox (`crates/control/src/local_disk.rs`), never from which Starts were tried. The first row that matches decides:

| When | Then |
|---|---|
| The Sandbox is Deleted | Deleted |
| A Start or Promote of it is under way, or the node reports its VM | Nothing yet |
| The Sandbox is `Lost` on this node, the disk is its run's, of this epoch, and nothing may have come up after it | Adopted as ahead of storage: the Sandbox can start from it |
| The node is the Sandbox's, and the disk may be its newest copy or a save of it runs | Kept |
| Clean, of this epoch, saved as the committed restore point, on the Sandbox's node | Kept: the warm disk |
| Clean, saved as a restore point Control committed, and redundant | Deleted |
| Anything else | Quarantined, for the operator to promote or discard (`GET /v1/quarantined-disks`) |

A property test enumerates every combination of these facts and finds a deletion only in the first and the sixth rows.

### Warm starts and eviction

A Stopped Sandbox's disk stays on its node. A Start there boots from it, without a restore, when the node's record says the disk is of the current epoch and is either the newest copy Control knows of or exactly the restore point the Start would restore. Otherwise the node restores from object storage. It replaces a clean disk only when the disk is saved as that restore point or as one Control names in the Start as committed (`replaceable_saved_as`: the newest restore point of a run of the Sandbox on that node, and the one the node last reported, if committed). A disk saved as any other restore point is kept: the node answers `503` (`disk_being_settled`, retry in 10 seconds), and Control decides about the disk by the table above on the node's next report. A disk that may hold data newer than storage is never replaced, and the Start is refused.

Control alone picks disks to evict, least recently stopped first, and only saved disks that nothing newer replaced (`capacity::evictable`): of Stopped Sandboxes, and then of `Lost` Sandboxes whose disk holds nothing newer than their restore point, which then recover from object storage. The node gives a disk up only if its own record agrees ([ADR 0016](decisions/0016-capacity-eviction-idle-stop-disk-limits.md)). Eviction runs when a Start lacks room, and in a background loop every 20 seconds. The loop aims for room for one more Start with the default disk, or `--disk-free-target-pct` (default 10) of the group beyond what running Sandboxes need, whichever is more ([when it evicts](operations/capacity.md#when-it-evicts)).

### Base images

`images/build-base.sh` builds a raw ext4 image from a pinned Ubuntu archive snapshot; its version names the SHA-256 of its bytes ([base images and kernels](operations/platform-artifacts.md)). `ortam-control base add` checks the image, archives it zstd-compressed in object storage and registers it. A node downloads a base it lacks through a link Control signs, unpacks it into a new volume while hashing it, and completes the volume only when the hash matches. A Start carries the registered hash. GC deletes a base archive only when it is not the default and no Sandbox, Snapshot, restore point or quarantined disk uses it, under the backup rule below.

### Snapshots and clones

`POST /v1/sandboxes/{id}/snapshots` takes a Snapshot of a `Running` Sandbox: a save of its running disk, kept as a Snapshot. A Sandbox created from a Snapshot starts from a disk that holds another Sandbox's `/etc/machine-id`. Every boot passes the Sandbox's own id to systemd (`systemd.machine_id=` on the kernel command line), so a clone has its own machine id from its first boot on.

### Saves and restores through signed links

The stored format is [ADR 0024](decisions/0024-stored-format.md). A manifest maps each 1 MiB slot of a disk to zero, to the base image, or to a chunk of a pack. A chunk is a slot compressed with zstd (stored raw when that is not smaller) and sealed with AES-256-GCM together with its pack, number, slot, codec and length. A pack's chunks are stored a fixed number to an object, from 1 to 32, which the pack's entry in each manifest records; Control gives every new pack 8. A manifest is complete, versioned and sealed with its own key. A disk is at most 1 TiB, and a manifest refers to at most 1,024 packs.

- **Uploads.** Control allocates each pack's and manifest's id, path and key, and caps the number of objects. A save has 64 chunks' worth of sealed objects on their way (8 objects of 8 chunks). The node asks for their links in one request, with the exact length of each sealed object. Control signs at most that many per request: create-only PUT links of exactly those lengths, never for a path the node supplies. A node can therefore write only objects Control signed for it, each once.
- **Commit.** Before it commits, Control checks every stored object. One listing of the pack's prefix gives each object's size and ETag; an object whose ETag is not the MD5 the node reported is downloaded and its SHA-256 compared, and a key the listing names twice refuses the save. The manifest gets a HEAD for its size. Control then opens the manifest to check that the new chunks fill their objects exactly and that every other chunk is where the previous manifest has it. It commits only if the Sandbox's `(epoch, generation)` and activation still match.
- **Control away.** A save keeps asking for links while requests fail in transit or with a `5xx`, until its deadline 540 seconds after Control asked for it; a refusal ends it. A save that fails leaves the disk running and the last committed restore point as it was, so the next save is still incremental.
- **Restore.** A cold Start makes the disk (it reads zero), copies the slots that are the base image's from the base's volume, and downloads only the stored slots, with 64 chunks' worth of objects on their way, through GET links Control signs 32 at a time and only for packs of that Start's restore point. It opens each chunk, writes it with `O_DIRECT`, and then boots the VM.
- **Garbage collection.** Sandboxes, Snapshots and clones share packs through `pack_references`. GC deletes a committed pack, manifest, base image or kernel archive only if a GC run saw it unreferenced before the start of the oldest retained database backup, as the backup job reports it, and at least `--gc-grace-secs` ago (7 days). An upload that was never committed is retired first and deleted once every link to upload it has expired (one hour and one minute later). One retired at or before a database restore waits until that restore is before the start of the oldest retained backup and at least `--gc-grace-secs` ago. It deletes nothing while the last backup report is missing or older than `--backup-max-age-secs` (2 days), so every database restore finds its objects. Deletion runs in bounded passes, one after another while more is due, beside an upkeep every `--gc-interval-secs` (1 hour) that notes what became unreferenced, retires stale uploads and prunes finished rows. A pass deletes at most 256 packs and 1,000 manifests of each kind, with DeleteObjects of up to 250 keys, one request at a time; a row whose deletion failed is tried again after 60 seconds, doubling up to an hour.
- **Requests.** Control's object storage client sends at most 64 requests at once, background work at most 48 of them. Control and nodes try a request that is throttled, or fails with a `5xx` or in transit, up to four more times after random waits ([capacity](operations/capacity.md#object-storage)).
- **Buckets.** The Sandboxes' bucket and the backup bucket are two, so that a full Sandboxes' bucket stops no backup. The Sandboxes' bucket has no versioning and no Object Lock: on Hetzner Object Storage either lets a second upload replace an object. The operator sets the bucket policy with a key Control does not hold. Each object store must pass `exp15_s3_probe` before it is called supported ([install](operations/install.md)).

Links are never written to a log, an error or a receipt.

## SSH

[ADR 0004](decisions/0004-single-port-vsock-ssh-mux.md) has the design.

- `ortam-ssh` runs on every server, as the user `ortam-ssh` without privilege. It uses the vendored `russh` (`vendor/russh`), with AES-GCM and Curve25519 or ML-KEM only. No `sshd` runs in a guest.
- It has no Control URL and no credential, and it cannot open a Sandbox's socket. It asks the local node over a Unix socket; the node asks Control under its own certificate. For an allowed key the node connects to the guest agent and hands the open connection to `ortam-ssh` as a file descriptor, so the session's bytes never pass through the node.
- Each node has its own Ed25519 host key, which the operator creates. Control signs a host certificate for it with the Cluster SSH Host CA, naming the SSH address the node enrolled with. Clients trust one `@cert-authority` line.
- A `Running` Sandbox is reached only through the node that runs it. A login to a `Stopped` Sandbox through the node it last ran on starts it there.
- Limits: 256 connections, 64 from one source; 30 seconds to authenticate, not counting the wait while the node answers for a key, which for a `Stopped` Sandbox includes its Start (at most 330 seconds); 256 KiB from the client before it has logged in, past which the connection is closed (`event="pre_login_bytes_exceeded"`, with its address); 32 keys refused when offered (a key signed with before it was offered counts as offered, and so does a user certificate, which is never taken), 3 logins refused for a key Control lists (each answered after 500 ms), or 43 refusals of any kind per connection (that one at the client's next request, or the 30 seconds), after which the client is disconnected (the `none` request a client starts with counts only toward the 43); 32 channels per connection. A key offered before the client signs with it is checked with Control on the node's login turns; a yes grants nothing, and the signed login is authorized again. Those checks wait on the same 3 turns as logins, one at a time per connection: each check of a login, and its authorization, waits behind about one check of each other connection ([measured](operations/capacity.md#logins-while-others-offer-keys)). Refused SSH keys do not count against Control's per-source limit on refused API keys: Control sees the node, not the client. Every login is logged with its Sandbox, key fingerprint and address (`event="ssh_login"`). The node asks Control about logins to Sandboxes it runs on 3 turns of their own, and about other logins, which may wait for a Start, on 2 turns that nobody waits for: a login that finds them taken is refused at once. Such a login first has Control check, on the short turns, that its key may enter a Sandbox of this node, so a key on no list never takes one of the 2.
- A channel's input window is reopened as the guest reports input consumed, in steps of at least 32 KiB (or half the window, if that is less), so a guest that reports byte by byte queues no more messages for its client than one that reports in large steps. A channel opens with 32 KiB of window and doubles it, up to 1 MiB from a server-wide input pool, each time the guest has consumed a whole window of its input, given back when the channel ends; output waiting for a slow client has a floor per connection and a server-wide pool. Unsent output in the kernel is bounded with `TCP_NOTSENT_LOWAT`, a client data packet larger than the 32 KiB announced ends the connection, and so does a guest that takes no input for 60 seconds while the connection's input queue is full. `ortam-ssh.service` caps the service at 1 GiB (`MemoryMax`) and allows 4,096 open files; `ortam-node.service` allows 65,536 (`LimitNOFILE`). The numbers and their measurement are in [capacity](operations/capacity.md#the-ssh-service).
- While Control is away, an open session is closed once the partition grace (`--partition-grace-secs`, 5 minutes) has passed since its last successful check, and new logins are refused. `ortam-ssh` checks every open session with Control every 4 seconds.
- Control pushes a revocation to the owning node, which hands it to `ortam-ssh`. `ortam-ssh` closes the connection and has the guest kill the connection's cgroup. The answer reports the closed connection (`revocation_delivered`) apart from the ended processes (`processes_ended`), because root in the guest can resist.
- `ortam ssh`, and `ssh <name>.ortam` through the configuration `ortam ssh-config` writes (which runs the hidden `ortam ssh-resolve` before each connection), look a Sandbox up by name through the API, start it if needed, and point OpenSSH directly at the owning node's `ortam-ssh` ([cli.md](cli.md)). No DNS server is involved.

## Sandbox network

[ADR 0006](decisions/0006-unprivileged-ch-jail-and-ufw-coexistence.md) has the design and [networking](operations/networking.md) the operator's side.

- A node owns one slot per VM it can run: online CPUs × 3 / 2, from `--tap-base-idx`. Slot `n` fixes a VM's interface `otap<n>`, its `/30` in `10.200.0.0/16`, its MAC, its vsock CID and its user.
- The node keeps one `nftables` table of its own, `ortam_<base>`, in the `inet` and `arp` families, rendered from its slots, the egress interface and the host's networks. No rule changes when a VM starts or stops. The table drops, from a VM: IPv6, a source that is not the slot's address and MAC, IP fragments (before the kernel reassembles them, in one pool for the whole host), the host's own addresses, broadcast and multicast, and the blocked ranges (private, link-local, metadata and the host's networks); packets connection tracking finds invalid or does not track, which NAT would leave with the Sandbox's own address, and ICMP errors about a connection that is not the VM's own; traffic between Sandboxes; and anything to a VM that is not a reply. A last chain after NAT drops anything still leaving the egress interface from a Sandbox address: a connection that began while the table was missing is never NATed.
- The table also drops a Sandbox's TCP to the cluster's own endpoints: Control's internal port, at the address in the node's `--control-url`, and every server's RPC port, from the list of enrolled and joining servers that Control sends in every heartbeat answer; the node resolves names. A node starts no Sandbox with a network before it has had Control's first answer and looked up what it names ([networking](operations/networking.md), [Expose Control](operations/expose-control.md)).
- A second table, `ortam_<base>_caps`, limits each Sandbox's new connections and its share of the connection-tracking table. A thread deletes closed TCP connections every 10 seconds, because the kernel's count ignores them.
- When the node cannot load its tables or run the sweep, it takes every VM interface down and reports `network_fault`. It keeps the table in place: on every change to the host's ruleset, every 10 seconds, and before each Start.
- IPv4 forwarding is turned on per interface, not host-wide. The node adds allowances to UFW and Docker's `DOCKER-USER` chain when they exist.

## Control outages and node failures

### Nodes never stop VMs because Control is away

When Control restarts, is upgraded or is unreachable, every node keeps every VM and Execution running. Execution output stays on the node. Open SSH sessions last for the partition grace. Saves wait for links up to their deadline ([above](#saves-and-restores-through-signed-links)).

### When a node is lost

If a node sends no heartbeat for `--node-timeout-secs` (60), Control marks it `unreachable` and its `Running`, `Starting` and `Stopping` Sandboxes `Lost`, keeping their activations open. It refuses to start them elsewhere until the old VM is known to be gone: the node reports again, or the operator confirms that the server is off (`ortam fence-confirm <node>`). A fenced node returns only by enrolling again, and then quarantines every disk it holds before Control uses it. While it waits for Control's first answer after an enrollment, while a quarantine that Control asked for is not done in full, and while a restore fence is not acknowledged, the node refuses with `409` every request that starts, stops, saves, promotes, discards or deletes a Sandbox, or runs or cancels an Execution in it ([ADR 0025](decisions/0025-local-disks-and-captures.md), [ADR 0011](decisions/0011-restore-quarantine-control-authority-and-lock-order.md), [contract](contract.md#a-fenced-or-revoked-server)).

When the node reports again without a fence, a Sandbox whose VM still runs there is `Running` again, because its activation stayed open. Each disk without a VM is decided by the table in [What Control does with a reported local disk](#what-control-does-with-a-reported-local-disk): a `Lost` Sandbox's own disk is adopted, and the Sandbox can start from it. A `Lost` Sandbox is rolled back to its restore point only when a Start asks for that.

A Sandbox's `(epoch, generation)` only increases and is checked inside PostgreSQL transactions, so a node that returns late cannot overwrite a newer restore point.

### A drive that does not answer

The Sandboxes on a drive that does not answer wait, as they would without saves. A save that waits on it keeps its lane. The node names the drive in `storage_fault` after 10 seconds, and Control places nothing new on the server. If LVM itself stops answering, the heartbeat stops, and the server is handled as a lost node.

### Database restore

The operator stops the old Control, restores PostgreSQL, and runs `ortam-control mark-restored` ([disaster recovery](operations/disaster-recovery.md), [contract](contract.md#database-restore)). Control refuses to serve on a restored PostgreSQL timeline until then. `mark-restored` starts a new cluster epoch and marks every Sandbox `Lost` with a rollback to its restore point. No Sandbox starts until every known node has stopped its VMs, quarantined its local disks and reported in, or has been fence-confirmed since the restore ([contract](contract.md#database-restore)). A save committed in the WAL tail that was not archived is missing from the restored database; its disk is quarantined if the node survived.

## Telemetry

Ortam sends nothing to its authors: no metrics, logs or crash reports. The programs connect only to each other, to PostgreSQL and to the object storage. For an SSH port forward, `ortam-guest` connects from inside the Sandbox to the host and port the SSH user asked for.

## Qualification Ledger

This ledger says what runs on bare metal show for each area, with the receipts. It names only receipts of the current storage design ([ADR 0025](decisions/0025-local-disks-and-captures.md)) or, where the code that a run exercised is outside storage, the latest receipt there is, with its commit.

The release's product code is at `588b6fa`. The [release qualification](evidence/README.md#release-qualification) ran at `273ffaf`, and layout 2's upgrade and the cross-machine checks after it at `7e029ca` and `2ce1a60`. `588b6fa` differs from `2ce1a60` in three ways. In `crates/node/src/main.rs`, inside its `#[cfg(test)] mod tests`, which a release build does not compile. In a patch bump of dependencies (`0e75b01`): serde_json 1.0.154 to 1.0.157 for RUSTSEC-2026-0649, -0650 and -0659, and serde 1.0.229 to 1.0.230, pin-project-lite 0.2.18 to 0.2.19 and ecdsa 0.17.0 to 0.17.1 in place of yanked versions; at `9314d4a` on bm-a the node's tests ran as root and 332 passed; the only failures were two jail tests that assume they do not run as root, and all 11 jail tests passed unprivileged ([`node-suite-root-9314d4a-bm-a`](evidence/node-suite-root-9314d4a-bm-a.json)). `exp14` ran again at `9314d4a`, its 15 gates split over bm-a, bm-b and bm-c, and each passed ([`bm-a`](evidence/exp14-9314d4a-bm-a.json), [`bm-b`](evidence/exp14-9314d4a-bm-b.json), [`bm-b` again](evidence/exp14-9314d4a-bm-b-rerun.json), [`bm-c`](evidence/exp14-9314d4a-bm-c.json), [`bm-c` again](evidence/exp14-9314d4a-bm-c-rerun.json)); `14F` ran three times there and failed once, in one check that depends on timing (its row below). And in the license (`588b6fa`), whose only effect on the programs is the license string in Control's API document: the `exp14` runs at `9314d4a` ran the release's programs but for that string. No build of `9314d4a` and `588b6fa` was compared. After `273ffaf`, `7e029ca` adds the node's drop of the cluster's endpoints and Control's heartbeat answer that names them, and `2ce1a60` a Start's wait for them. Of the items those changes touch, these ran again after them, on layout 2: the upgrade (D, `qual-d-final` at `2ce1a60`), what a Sandbox reaches across machines (N, `qual-n-fixed` at `7e029ca`, `qual-n-final` at `2ce1a60`), and the certificates and the pushed SSH revocation across machines (X, `qual-x-fixed` at `7e029ca`, `qual-x-final` at `2ce1a60`). The partition drill (P, `qual-p-final`) and a server reboot (F, `qual-f-final3` and `qual-f-final4`) ran again at `2ce1a60` on layout 2, and `exp14` ran at `2ce1a60` on bm-a, two nodes on one host, all 15 gates ([`exp14-2ce1a60-bm-a`](evidence/exp14-2ce1a60-bm-a.json)). The restore onto a new machine ran at `2ce1a60` on layout 2 (C, [`qual-c`](evidence/qual-c-273ffaf-1.json)), and a fresh install of the release on one server, which covers a node's join and its first Start, at `2ce1a60` ([`qual-a-fresh-fixed`](evidence/qual-a-fresh-fixed-273ffaf-1.json)). A, B, E and G ran at `273ffaf`. The changes touch A and B (a node's first Start waits for the cluster's endpoints, and the list names servers that are joining), not E or G. B is not run again; its join path is covered at `2ce1a60` in pieces: enrolment with the list on, open join tokens included, by `exp14` at `2ce1a60` (it enrols `node-1`, `node-2` and, in `14K`, `node-3`, on one host), the list crossing machines in heartbeat answers by `qual-d-final`, `qual-n-final` and `qual-x-final` on layout 2, a server enrolled again across machines with a join token by `qual-p-final`, and a node's join and first Start on a fresh install by [`qual-a-fresh-fixed`](evidence/qual-a-fresh-fixed-273ffaf-1.json). The other current-design runs are at `e3f2591`, `57bc6bb`, `e088e98`, `2f78cda`, `7b0f0d7`, `6b9d9e9` and `75144f8` (`exp16` on bm-b, `exp36` on bm-c, and `exp40`'s G1 load on bm-b and a heavy-writer sandwich on bm-a), and the fresh-2 heavy-writer sandwiches with product code as at `6b9d9e9`. After `75144f8` the product changed in the saves (`5c5dbf0`: a last copy with nothing to copy no longer holds its save's drives for a moment), and in the cluster's endpoints of `7e029ca` and `2ce1a60` above. After `6b9d9e9` the code changed in `crates/capture` and the node's saves (marks of 4 KiB, the estimate of a last copy, one save in flight per Sandbox, which `exp46` measured on a lab build), in Control (heartbeats, indexes, the save loops, database pools, the schema check, the trust store), in the guest (the memory watch, which `exp37` measured), in the CLI, in `crates/storage` and `crates/pki` (the number of chunks per object recorded per pack, upload checks from listings, retries), in the node's restore fence pass, its blocked gateways, the drop of the cluster's endpoints and a Start's wait for them, and the saves' turns at each drive, in garbage collection (bounded passes, DeleteObjects), in the database schema (`migrations/0001_init.sql`) and in `deploy/` (`setup.sh upgrade`, the machine's record, `ortam-doctor`, swap off in `host-prepare.sh`, the backup bucket and daily full backups). Every `exp14` and `exp16` run had both nodes on one machine, each with its volume group on a loop file; the qualification's servers each gave their volume group one partition of one drive, and the `exp40` runs at `75144f8` a partition of each of two drives.

| Area | What the bare-metal runs show | Receipts |
|---|---|---|
| Lifecycle, SSH, fencing, database restore and quarantine (`exp14` gates `14A` to `14E`, `14I`) | Two nodes enroll over mutual TLS; Executions with live output; OpenSSH with a PTY, `sftp`, `-L` and 32 `ControlMaster` channels; VMs survive a node restart and SSH sessions a Control outage; a cold restore on the other node with matching data; a lost node excluded until `fence-confirm`; quarantine, promote and discard after `mark-restored`; a fenced node's return | [`exp14-2ce1a60-bm-a`](evidence/exp14-2ce1a60-bm-a.json) |
| Autosave of running disks (`14F`) | Passed at `2ce1a60`: 10 of 10 autosaves of a writer at 3,000 IOPS converged, longest pause 25 ms; idle Sandboxes skipped by the write counter. At `9314d4a` on bm-b it failed once, in its check of a Stop during an autosave: the Stop took 339 ms and found no upload to cancel, while the last restore point was kept, no save was left in flight and the data was intact. Run again on bm-b and on bm-c it passed: the Stop took 7,023 and 18,523 ms and cancelled the upload | [`exp14-2ce1a60-bm-a`](evidence/exp14-2ce1a60-bm-a.json), [`exp14-9314d4a-bm-b`](evidence/exp14-9314d4a-bm-b.json), [`exp14-9314d4a-bm-b-rerun`](evidence/exp14-9314d4a-bm-b-rerun.json), [`exp14-9314d4a-bm-c-rerun`](evidence/exp14-9314d4a-bm-c-rerun.json) |
| Saves under load (gate G1, `spike/exp40_disks.py`) | With 64 KiB marks at `6b9d9e9`: 48 disks at 300 IOPS, every save converged, pauses at most 22 ms, and at most 37 ms with every guest's vCPUs busy. 47 such disks while one save held a lane for 536 s (at `e088e98`): all 327 light saves converged. One writer at 3,000 IOPS among 47 light ones kept its rate and showed `save_behind` truthfully; whether the light writers waited longer was undecidable in every run, because their latency was slow for the first 30 minutes after the node took its group (`exp49`), so `heavy_gate` failed. 24 and 48 writers at 3,000 IOPS: 78 of 118 and 189 of 318 saves converged. With the 4 KiB marks of this release, on a lab build on fresh-1: 24 writers at 3,000 IOPS, every save converged, pauses at most 25 ms; the heavy writer of G1 wrote at 0.67 to 0.69 of its rate without saves, with 64 KiB marks too | [`exp40-g1-48x300-fresh-2-6b9d9e9`](evidence/exp40-g1-48x300-fresh-2-6b9d9e9.json); at `75144f8` 18 disks under a CPU burn, every save converged ([`exp40-g1-18x300-bm-b-cpuburn-75144f8`](evidence/exp40-g1-18x300-bm-b-cpuburn-75144f8.json)), and a heavy-writer sandwich whose light saves converged and whose latency verdict was undecidable ([`exp40-g1-17x300-heavy1x3000-bm-a-sandwich-75144f8`](evidence/exp40-g1-17x300-heavy1x3000-bm-a-sandwich-75144f8.json)); [`exp40-g1-48x300-fresh-2-cpuburn-6b9d9e9`](evidence/exp40-g1-48x300-fresh-2-cpuburn-6b9d9e9.json), [`exp40-g1-47x300-heavy1x3000-fresh-2-sandwich-67ecd7f`](evidence/exp40-g1-47x300-heavy1x3000-fresh-2-sandwich-67ecd7f.json), [`exp46-marks-4k-2026-12-05`](evidence/exp46-marks-4k-2026-12-05.json), [`exp49-slow-start-after-take-2026-12-06`](evidence/exp49-slow-start-after-take-2026-12-06.json), [`exp40-g1-47x300-stall4g-fresh-2-e088e98`](evidence/exp40-g1-47x300-stall4g-fresh-2-e088e98.json), [`exp40-g1-47x300-heavy1x3000-fresh-2-e088e98`](evidence/exp40-g1-47x300-heavy1x3000-fresh-2-e088e98.json), [`exp40-g1-0x300-heavy24x3000-fresh-2-57bc6bb`](evidence/exp40-g1-0x300-heavy24x3000-fresh-2-57bc6bb.json), [`exp40-g1-48x3000-fresh-2-e3f2591`](evidence/exp40-g1-48x3000-fresh-2-e3f2591.json) |
| Install and layouts (qualification A, B, H) | [Install](operations/install.md) as written on reinstalled servers: at `2ce1a60`, layout 1 of the release on a reinstalled server, its pool partition taken out of the delivered RAID 1 in step 2 with the mirror still running on the other drive; at `273ffaf`: layout 3 (Control on its own machine) at the release build, layout 1 (Control and a node on one server) at the previous build, then a second server joining layout 1, which made layout 2. On each server the volume group was wiped, and none of the markers written on the drive before was found on it or in a Sandbox's disk; a stopped Sandbox started from its own disk with its bytes, also on the server with less free memory; `ortam-doctor` passed on every machine | [`qual-a-fresh-fixed`](evidence/qual-a-fresh-fixed-273ffaf-1.json), [`qual-a-layout3`](evidence/qual-a-layout3-273ffaf-1.json), [`qual-a-layout1`](evidence/qual-a-layout1-273ffaf-1.json), [`qual-b`](evidence/qual-b-273ffaf-1.json) |
| Upgrade, and moves between servers (qualification D, B) | `setup.sh upgrade` on layout 2, Control's machine first, from the previous build to `7e029ca`, and again from `7e029ca` to `2ce1a60`: 5.0 to 9.1 s per machine; an SSH session and an Execution stayed open across Control's upgrade; afterwards both servers reported the new build, ran its programs and passed doctor, their Sandboxes kept their VMs and bytes, Snapshots and saves worked, and each Sandbox started on the other server from storage with its bytes | [`qual-d`](evidence/qual-d-273ffaf-1.json), [`qual-d-final`](evidence/qual-d-final-273ffaf-1.json) |
| Reboot of a server (qualification F) | At `2ce1a60`, `node-2` of layout 2 with a Sandbox left running, twice (the second run also read the Sandbox while the server was away, and saw no save retry error): heartbeats at most 66.6 and 68.9 s apart, and cluster status never left `online`; it reported from the new boot 77.5 and 71.5 s after the reboot began, `/health` `200` throughout. The Sandbox was `Lost` with `local_disk_intact`, then `Stopped` with `vm_lost` once Control's save of its disk ended; it started from its own disk with its bytes; a Snapshot, `ortam-resume` and doctor worked. At `273ffaf`, layout 3's server was `unreachable` 64.3 s after its reboot began and its Sandbox started from its own disk the same way | [`qual-f-final4`](evidence/qual-f-final4-273ffaf-1.json), [`qual-f-final3`](evidence/qual-f-final3-273ffaf-1.json), [`qual-f`](evidence/qual-f-273ffaf-1.json) |
| Across machines (qualification N, X) | From Sandboxes on layout 3's server and on both servers of layout 2: nothing on their own host answered; on the other machine `8443` and `2222` answered where they run and `5432` was not reached. At `273ffaf` Sandboxes reached Control's internal port `8081` and the node port `9101` on the other machine, a defect the receipt records; on layout 2 at `7e029ca` and `2ce1a60` neither answered on the machine that runs it. Layout 3 was not probed again after the fix. On layout 2 at all three commits, a node's certificate calling the other node got `403`, and removing an SSH key ended a session into a Sandbox within 0.3 s | [`qual-n`](evidence/qual-n-273ffaf-1.json), [`qual-n-fixed`](evidence/qual-n-fixed-273ffaf-1.json), [`qual-n-final`](evidence/qual-n-final-273ffaf-1.json), [`qual-x`](evidence/qual-x-273ffaf-1.json), [`qual-x-fixed`](evidence/qual-x-fixed-273ffaf-1.json), [`qual-x-final`](evidence/qual-x-final-273ffaf-1.json) |
| A server cut off from Control (qualification P) | At `273ffaf` and again at `2ce1a60` on layout 2, with the traffic between Control and `node-2` dropped on that server: `node-2` `unreachable` after 63 and 67.5 s; a Start with no server named landed on `node-1`; `start --recover` answered `409` until the server was powered off and fence-confirmed, then brought the Sandbox up on `node-1` from storage with its last save. Powered on, `node-2` quarantined its disk while fenced and came back online after joining again; its copy, promoted, started with the writes made after that save | [`qual-p-final`](evidence/qual-p-final-273ffaf-1.json), [`qual-p`](evidence/qual-p-273ffaf-1.json) |
| Room, wiping and eviction (`14K`) | On a 90 GiB group: a Start evicts the oldest saved disk; a new disk over an evicted disk's extents holds none of its pattern; a Start answers `503` while its room is wiped and starts once it is; an unsaved disk is not evicted and the Start gets `507`; the background loop evicts the least recently used disk; idle auto-stop; the per-VM disk limit | [`exp14-2ce1a60-bm-a`](evidence/exp14-2ce1a60-bm-a.json) |
| `ortam-resume` (gate G2) | A prototype of the design, not product code: 0 failures in 640 runs, idle and with almost no free memory, with the node killed, stopped and stuck; the slowest resume took 1.76 s outside the case where the test pauses the helper itself | [`exp41-resume-2026-12-04`](evidence/exp41-resume-2026-12-04.json) |
| Wiping beside busy neighbours (gate G3) | Prototypes of the wipe: on a Samsung MZVL22T0, 20 GiB wiped by discard in 21.5 s with 40 neighbours' fsync p99 at 0.93 to 1.18 times idle, but 1.34 to 1.79 times their own 30 s before the wipe. On that drive and a PM9A3 the read-back found 0 non-zero bytes and found a planted byte | [`exp43-wipe-rate-2026-12-04`](evidence/exp43-wipe-rate-2026-12-04.json), [`exp39-wipe-2026-12-04`](evidence/exp39-wipe-2026-12-04.json) |
| The marker on other kernels (gate G4) | A prototype of the marker on 6.8, 6.11, 6.14, 6.17 and 7.0 (x86_64): 0 missed runs in 1,000 cuts, 300 saves each (1,500 on 7.0) restored with 0 differing blocks, the self-test exact; the VM jail refused the NVMe passthrough calls root may make | [`exp38-kernels-2026-12-04`](evidence/exp38-kernels-2026-12-04.json) |
| md mirrors refused | Overlapping writes and write-zeroes left an md RAID 1's halves different in 6 of 8 runs | [`exp44-md-divergence-2026-12-04`](evidence/exp44-md-divergence-2026-12-04.json) |
| Size and disk ([ADR 0027](decisions/0027-size-and-disk.md)) | Warm, cold and cloned Starts of a grown disk with the node killed during 8 growing Starts; an 80 GiB disk filled, saved and restored cold | [`exp36-resize-fresh-2-6b9d9e9`](evidence/exp36-resize-fresh-2-6b9d9e9.json), [`exp36-resize-fresh-2-full-6b9d9e9`](evidence/exp36-resize-fresh-2-full-6b9d9e9.json); at `75144f8` on bm-c every step without the full disk ([`exp36-resize-bm-c-75144f8`](evidence/exp36-resize-bm-c-75144f8.json)), and with it every step but the cold Start of the full disk, which answered `502` at 300 s ([`exp36-resize-bm-c-full-75144f8`](evidence/exp36-resize-bm-c-full-75144f8.json)) |
| Disaster recovery onto a new machine (qualification C) | At `2ce1a60` on layout 2: after PostgreSQL had archived the WAL of the last change, Control's machine (an Intel Xeon E-2176G that was also `node-1`) was powered off, and [disaster recovery](operations/disaster-recovery.md) was done onto an AMD Ryzen 5 3600 that never held an install. The qualification's scripts ran steps 1 to 11 in the page's order, with no person at the terminal, steps 10 and 11 through the API the `ortam` commands call (the receipt's `operator_steps`: scripted from the docs). A full backup was reported after the restore, and the surviving server reported to the new Control and came online; `node-1` was fence-confirmed, the running Sandbox's quarantined disk promoted, and every quarantined disk discarded; one garbage collection run was answered without a pause. A stopped Sandbox from the lost server (with `--recover`, from storage), the running one (from its promoted disk) and a clone of a Snapshot each started with the bytes it had; SSH into one worked; `ortam-doctor` passed on the new Control machine and the surviving server | [`qual-c`](evidence/qual-c-273ffaf-1.json) |
| Recovery ([ADR 0012](decisions/0012-postgres-is-the-only-control-state.md)) | The restore drill, all 9 items: pgBackRest restore, `mark-restored`, cold starts with matching data, a lost WAL tail, repeated and earlier restores, an old Control refused, a missing node, stale upload links, the GC backup horizon; loss window 3.0 s at `6b9d9e9` and 4.4 s at `75144f8`. On the server that held the nodes, with the GC loop off and the pgBackRest repository in a local directory on that server | [`exp16-restore-drill-6b9d9e9-fresh-2`](evidence/exp16-restore-drill-6b9d9e9-fresh-2.json); at `75144f8`, all 9 items again: [`exp16-restore-drill-75144f8-bm-b`](evidence/exp16-restore-drill-75144f8-bm-b.json) |
| Host privileges (`14M`) | Every VM process as its own user with no capability, in its own network and mount namespaces; inside the jail it reads its own disk and not another's, a physical volume, a lane or `probe` | [`exp14-2ce1a60-bm-a`](evidence/exp14-2ce1a60-bm-a.json) |
| Kernel, guest program, base image (`14H`, `14N`) | Both nodes fetch and verify the base image and the kernel; the guest runs a kernel other than the host's and keeps its data across a kernel move; a wrong local hash and a wrong archive are refused | [`exp14-2ce1a60-bm-a`](evidence/exp14-2ce1a60-bm-a.json) |
| Sandbox network (`14J`) | From guests on two nodes: the internet reachable; the host, its ports, metadata, private ranges and sibling Sandboxes blocked; the cluster's endpoints dropped, an open join token's address included, from 3.0 s after the token was made until 1.0 s after it was revoked | [`exp14-2ce1a60-bm-a`](evidence/exp14-2ce1a60-bm-a.json) |
| Unattended work and reported facts (`14G`, `14L`, `14O`) | Execute wakes a Stopped Sandbox; cancel; a Stop during a storage outage saved by the retry 16.8 s after storage came back; revocation answered in 35 ms; cluster status and `/health` | [`exp14-2ce1a60-bm-a`](evidence/exp14-2ce1a60-bm-a.json) |
| Object stores (the signing code is Control's; all but qualification G ran before the current storage design) | `exp15_s3_probe decision3-links`: RustFS 1.0.7, SeaweedFS 4.56, and Hetzner Object Storage with the deny policy on `x-amz-copy-source`, pass; in that run Control's key was refused a change of the bucket policy; Garage fails because it ignores `If-None-Match: *`. Qualification G passed the probe on Hetzner again at `273ffaf`, with Control's own key and install's policy; it did not try a policy change. Links refuse a body of another length than signed, on all three stores; that second run had no policy on the Hetzner bucket, so a copy went through there and its Hetzner result reads `passed: false` | [`exp15-decision3-de7c7aa`](evidence/exp15-decision3-de7c7aa.json), [`exp15-upload-length-d456344`](evidence/exp15-upload-length-d456344.json), [`qual-g`](evidence/qual-g-273ffaf-1.json) |
| Execution output bound ([ADR 0026](decisions/0026-execution-output-bound.md)) | At `42b0541`, before the current storage design: 270 Executions printing at once, the node killed meanwhile, a disk nearly filled | [`exp34-output-bound-fresh-2-42b0541`](evidence/exp34-output-bound-fresh-2-42b0541.json) |
| VS Code (qualification E) | At `273ffaf` on layout 1: VS Code's server in a Sandbox, its window in a browser on the operator's computer through an SSH tunnel: a folder opened, a file edited and saved, the language server answered, a terminal and a build ran, the connection held; at least 5,345 of 7,941 MiB stayed available and no process was killed | [`qual-e`](evidence/qual-e-273ffaf-1.json) |
| Guest memory watch ([ADR 0028](decisions/0028-guest-memory-low.md)) | On a 2 GiB guest, loads that thrash stay under 10 % available memory for at most 4 to 13 s at a time; an 8 GiB guest holding all but 330 MiB, a kernel build and an agent loop lose nothing; VS Code at 4 GiB loses a process at most 3 times in a run and goes on answering; Executions that lose a process end `resource_exhausted`. All `exp14` gates pass with the watch in every Sandbox, on the storage design before ADR 0025 | [`exp37-guest-memory-lab1-e973459`](evidence/exp37-guest-memory-lab1-e973459.json), [`exp14-de699a0-lab1`](evidence/exp14-de699a0-lab1.json) |
| Control at scale | Recorded reports of 17 to 75 servers with 48 running Sandboxes each, replayed to one Control: 99% answered within 86 to 93 ms at every size ([capacity](operations/capacity.md#how-many-servers-one-control-runs)) | [`exp47-control-scale-2026-12-06`](evidence/exp47-control-scale-2026-12-06.json) |

### What has not run

- The `exp14` gates with nodes on two machines, or with Control on a machine of its own: they run on one host, and the qualification covers what crosses machines (N, X, P).
- The restore drill with the GC loop on.
- A second physical server joining a running cluster at the release: B ran at `273ffaf`, and its pieces at `2ce1a60` are named above.
- `exp16` and `exp40` at `2ce1a60`: they last ran at `75144f8` ([`exp16`](evidence/exp16-restore-drill-75144f8-bm-b.json); `exp40` with [18 disks under a CPU burn](evidence/exp40-g1-18x300-bm-b-cpuburn-75144f8.json) and a [sandwich](evidence/exp40-g1-17x300-heavy1x3000-bm-a-sandwich-75144f8.json) of 17 light disks and one heavy, its latency verdict undecidable), before `5c5dbf0` in the saves and the cluster's endpoints of `7e029ca` and `2ce1a60`. [`exp14` at `2ce1a60`](evidence/exp14-2ce1a60-bm-a.json) exercises the endpoints, not `exp16`'s or `exp40`'s loads. Gate G1 itself (47 disks and a stalled upload) last ran at `e088e98`, 48 disks at 300 IOPS at `6b9d9e9`.
- N on layout 3 after the fix of `7e029ca`: only layout 2 was probed again.
- A reboot of the Control machine: F rebooted a server that runs only a node.
- An upgrade across a change of the database schema or the protocol version, an upgrade of layout 3, and a restore of layout 1 or 3: the qualification upgraded layout 2 between builds of one schema and one protocol version, and C restored layout 2.
- A fresh install of layout 3 at `2ce1a60`: `qual-a-layout3` ran at `273ffaf`; the fresh install at `2ce1a60` is of layout 1.
- A person following [install](operations/install.md) or [disaster recovery](operations/disaster-recovery.md) at a terminal, and the `ortam` commands of disaster recovery's steps 10 and 11: the qualification's scripts ran both pages, and those two steps through the API.
- The fault suite of [ADR 0025](decisions/0025-local-disks-and-captures.md) ("Tests and gates"): the node killed at each step of a Start, a save and a wipe, power resets and `sysrq-b` at each flush, a lost or full state directory, a hostile guest. `spike/exp40_disks.py` has only the G1 load (`g1`).
- `ortam-resume` of the product under node failures on bare metal; G2 ran on a prototype.
- A volume group on a whole NVMe drive, and one on two drives outside `exp40`: every current-design `exp14` and `exp16` run used a loop file, the qualification one partition of one drive, and only `exp40`'s two runs at `75144f8` a partition of each of two drives.
- The VS Code desktop app over Remote-SSH, and an agent CLI's task in a Sandbox: qualification E ran VS Code's server in the Sandbox with its window in a browser.
- The listener limits and the throttling of `/v1` on bare metal: `exp14` reaches `/v1` over loopback HTTP; the qualification's CLI reached it over TLS.
- The gates other than `14A`, `14C`, `14D`, `14F` and `14K` on a server with an Intel CPU, and every gate on an arm64 server, on a distribution other than Ubuntu 24.04 and under nested KVM. On an Intel CPU, a Xeon E-2176G, ran only `14A`, `14C`, `14D`, `14F` and `14K` of `exp14` (at `9314d4a` on bm-c), `exp50`'s load run of the saves, the `exp36` runs on bm-c, and Control and `node-1` of the qualification's layouts 1 and 2.

The gates for the first public release are in the [release checklist](release-checklist.md).

### Open risks

- **The privilege layout.** `ortam-node` and `ortam-resume` run as root: whoever takes over the node has the server. What is deliberately not confined is listed in [ADR 0020](decisions/0020-host-privilege-model.md).
- **The write marker rests on a kernel tracepoint that is not a stable interface.** The node runs it only on the kernels a qualification run passed, and its self-test refuses others. After a kernel update to a series outside the list, that server reports a `storage_fault`: its running disks are not saved and Control places no Start there until a run qualifies the kernel.
- **A hostile guest's write-zeroes.** The guest cannot discard, but its WRITE_ZEROES are not refused. What a guest that sends them at full rate does to its neighbours is not measured ([ADR 0025](decisions/0025-local-disks-and-captures.md), point 4).
- **Compares beside busy neighbours.** After a node restart or upgrade every running disk is read whole once. Their effect on neighbours' I/O is not measured.
- **Staging wear.** A save writes what it saves into a lane first, in whole slots. The wear this adds to a full server's drives is not measured.
- **Power loss.** A cut of power at each flush point of the volume group's changes has not been run on bare metal.
- **Wiping on other drives.** The wipe's effect on neighbours was measured on one drive model, at 20 GiB, without heavy writes just before; the zeros fallback was not measured beside busy neighbours.
- **Heavy writers.** A writer whose saves cannot converge falls behind and says so (`save_behind`). With 64 KiB marks, 48 writers at 3,000 IOPS saturated one drive and 41% of their saves did not converge; the 4 KiB marks of this release converged every save of 24 such writers on a lab build. On fresh-1 the heavy writer of G1 wrote at 0.67 to 0.69 of its rate without saves while its saves read about 740 MB/s from the drive, with either marks; G1 asks for 95%.
- **Slow writes after a take.** On one drive, the light writers of a node that had just taken and wiped its volume group wrote slower for about their first 30 minutes (mean latency about 6.5 ms instead of about 320 µs). Why, and whether other drives do it, is not known ([`exp49`](evidence/exp49-slow-start-after-take-2026-12-06.json)).
- **Cold restore of large disks.** The restore downloads every stored slot before boot: an 80 GiB disk with 73 GiB of random data took 108.9 s to start cold, with object storage on the same host ([`exp36`](evidence/exp36-resize-fresh-2-full-6b9d9e9.json)); on bm-c, also with its object storage on its own drives and a wipe running, it restored at 193 MiB/s and took 387 s, past its caller's 300 s ([`exp36`](evidence/exp36-resize-bm-c-full-75144f8.json); the cause is inferred). Over a real link it is not measured.
- **Garbage collection on a self-hosted store.** Deletes are as fast as the store: one RustFS host deleted 46 to 59 keys a second, enough for about 30 servers whose Sandboxes are worked 2 hours a day, fewer than the bucket's other limits allow on Hetzner ([capacity](operations/capacity.md#how-many-servers-one-bucket-holds)).
- **Objects a database restore forgets.** An object uploaded through a link issued before a restore, whose allocation row is not in the restored database, is never deleted by GC.
