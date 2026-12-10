# Capacity

How much a server runs, what Ortam does so that a server does not fill up, and the settings you have. The promises behind this page are in the [contract](../contract.md#limits-and-defaults); why the design is so is in [ADR 0025](../decisions/0025-local-disks-and-captures.md) (points 4 and 9) and [ADR 0016](../decisions/0016-capacity-eviction-idle-stop-disk-limits.md).

A Start goes to a server that has the disk room, the vCPUs and the memory for it. Disk is the only one of the three that Ortam can free on its own, by evicting the saved disks of Stopped Sandboxes, and of `Lost` ones that hold nothing newer than storage.

## Disk: the room rule

Every Sandbox disk is a volume of its full size in the server's volume group, made before its virtual machine starts ([host requirements](host-requirements.md#the-volume-group)). A disk takes all of its size from its Start on, written or not.

A Start needs this much room in the group:

```
the disks of all Sandboxes starting, running or stopping there, its own among them
+ for each save lane: the largest of those disks (or the lane as it is, if it is larger)
+ 1 GiB
```

A save lane is where a save copies a running disk while the Sandbox runs. A server has two (`ortam-node --lanes`, from `1` to `4`). The room to compare with is the group less what base images, the disks of Stopped Sandboxes, quarantined disks, volumes being wiped and volumes of somebody else's hold.

- On a server that does not hold the Sandbox's base image yet, the Start also needs the image's size: 4 GiB for the base image this release pins.
- On the server that holds the Sandbox's own stopped disk, the Start does not need the room that disk holds a second time.
- Growing a stopped Sandbox's disk, and downloading a base image, need room by the same rule.

Control checks the rule when it picks a server, and the server checks it again when it makes the disk; the server's check decides. A full group hurts no running Sandbox: a running Sandbox writes only into its own volume, and a save only into its lane. Full means only that Starts, grows and downloads are refused.

### How many Sandboxes fit

With `G` the size of the group, `B` what base images hold, `L` lanes and every disk of size `D`, a server runs `n` Sandboxes where `n` is the largest number with:

```
n × D + L × D + 1 GiB ≤ G − B
```

Disks of Stopped Sandboxes also hold room, but Ortam evicts them when a Start needs it ([below](#stopped-sandboxes-are-a-cache)). With two lanes and two base images (8 GiB):

| Group `G` | 20 GiB disks | 50 GiB disks |
|---|---|---|
| 860 GiB | 40 | 15 |
| 1,750 GiB | 85 | 32 |
| 3,500 GiB | 172 | 67 |

CPU and memory limit a server too ([below](#cpu)). A server with 16 hardware threads runs 32 vCPUs of Sandboxes at the default ratio: 16 Sandboxes of 2 vCPUs, whose 20 GiB disks need 16 × 20 + 2 × 20 + 1 = 361 GiB. Size the drives so that CPU, not disk, is the limit, and add what you want to keep of stopped Sandboxes for fast Starts.

A disk that runs alone needs its size once for itself and once for each lane: with two lanes, an 80 GiB disk needs 241 GiB. When it stops, a lane larger than any disk still running is given up and made again at the size needed, so its room comes back after a wipe.

`GET /v1/nodes` and cluster status show per server `free_disk_mib`, the room the rule compares with, and `available_disk_mib`, what is left of it once the Sandboxes there and their lanes have theirs. `ortam nodes` and `ortam cluster status` show `available_disk_mib` as `FREE DISK`.

### When a Start lacks room

If no server has the room, Control has servers evict saved stopped disks ([below](#stopped-sandboxes-are-a-cache)) and tries the Start again, up to four times. If that cannot make the room, the Start answers `507`. An operator key gets the words `insufficient_disk_capacity` and the figures per server; an organization key gets only `the cluster is out of capacity`. The figures are `total`, `free_disk`, `being_wiped`, `live_reserved`, `quarantined`, `storage_fault`, `need`, `base_image` and `needs_free`. What holds the room is then one of these:

- running Sandboxes: each needs its disk, and the lanes as large as the largest of them;
- Sandboxes whose last save failed (`save_status: "failed"`): check object storage; their disks become evictable once the retry succeeds;
- quarantined disks: `GET /v1/quarantined-disks`, then promote or discard each ([disaster recovery](disaster-recovery.md)). A promotion keeps the disk on its server: discard a promoted disk too, to free its room;
- drives that are too small: add a server ([add a server](add-a-server.md)).

Room that is being wiped counts as room to come. A Start whose room is free or being wiped is sent to the server, which waits for the wipe up to two minutes. If the wipe takes longer, the Start answers `503` with a `Retry-After` header (with the words `space_being_cleared` for an operator key; an organization key gets a fixed message): the server's estimate of when the room is wiped, from 5 seconds to 10 minutes. Ask again then. Nothing more is evicted for such a Start.

## The disks Sandboxes may have

```
ortam-control ... --default-disk-gib 20 --max-disk-gib 50
```

A Sandbox gets the disk it was created with (`disk_gib`), or `--default-disk-gib` without one. It can grow its disk while it is stopped. `--max-disk-gib` is at most `80`; `--default-disk-gib` is from `10` to `--max-disk-gib`. Both apply to Creates and grows from then on: a disk that is larger already stays.

`50` is what a server with 1 Gbit/s to its object storage can save when nothing else uses its link (a cold Start of that much incompressible data takes longer than its caller waits; see below): a save has 9 minutes to upload what changed, and a disk can be rewritten whole with data that does not compress. Raise it only when your servers have more bandwidth, and count the other saves on that link (`--autosave-max-per-node`). Where a disk and its save lane are on one drive, the copy into the lane counts too: a 50 GiB disk rewritten whole with data that does not compress needs about 535 of its 540 s alone (calculated from the copy rate of a PM983 drive; on a consumer Samsung MZVL2 drive 536 to 539 s), and can miss them when anything else adds a few seconds, such as another save's upload from that drive. The save then fails and is tried again; until one succeeds, the newest files are on that server only. Data that compresses as usual saves in time ([ADR 0025](../decisions/0025-local-disks-and-captures.md), *Caveat of D = 2*). A cold Start is bounded too, by the restore, which goes at the slower of the link and the server: its caller waits 300 s, which on 1 Gbit/s carry about 29 GiB that do not compress. On a faster link a larger disk fits only if the server keeps up: 80 GiB needs about 300 MiB/s, and one test server, its object store on its own drives, restored 73 GiB at 193 MiB/s and took 387 s. A larger cold Start of such data answers `502`, and the Sandbox comes up later. Why these limits: [ADR 0027](../decisions/0027-size-and-disk.md) and [Size and disk](../contract.md#size-and-disk).

## Stopped Sandboxes are a cache

A Sandbox's files live in object storage. The copy on a server's drives makes a Start fast: a Stopped Sandbox whose disk is still on its server starts warm, from that disk; any other starts cold, after the server restores the disk from object storage. `GET /v1/sandboxes/{id}` says which in `next_start`, and Control prefers the server that holds the disk.

Control evicts a stopped disk, that is, has its server delete it, only when all of these hold (`capacity::evictable`):

- the Sandbox is `Stopped`, or `Lost` with nothing newer than its restore point, on the server that reports the disk, and nothing is starting, stopping or saving it;
- its last save succeeded (`save_status: "current"`) and nothing newer is only on the server;
- no quarantined copy of it waits for your promote or discard;
- the disk is the unwritten copy of exactly its newest restore point, from the current restore epoch.

So these are never evicted: anything of a running Sandbox, the disk of a Sandbox whose last save failed (it is the only copy of its newest files; Ortam retries the save on its own), and quarantined disks. An evicted Sandbox stays `Stopped` with nothing lost; its next Start is cold, on any server. An evicted `Lost` Sandbox stays `Lost` and recovers from object storage.

### When it evicts

- **For a Start that lacks room.** Control names a server's evictable disks, the one stopped longest ago first and those of `Lost` Sandboxes last, and the room it wants. The server deletes them in that order until its free room and the room it is wiping are enough. If all the named disks together could not make the room, it deletes none. It looks again before each disk, and skips one whose Sandbox is busy. A server deletes at most 64 disks per request, so one Start evicts at most 256. A server that does not answer within two minutes counts as having no room.
- **In the background.** Every 20 seconds, Control looks for online servers below the free-space target and has each evict until it is back:

  ```
  ortam-control ... --disk-free-target-pct 10
  ```

  The target is room, by the rule above, for one more Start with the default disk, or this percentage of the group beyond what the running Sandboxes need, whichever is more. Where evicting every evictable disk could not reach it, Control tries the smaller of the two, and else evicts nothing: on a server that is small for its Sandboxes, the disks of stopped ones stay and their Starts stay fast. Room being wiped counts as free. `10` is the default, from `0` to `99`; `0` turns the background eviction off, and a Start that lacks room still evicts. A higher target means fewer warm Starts and more Starts that need no eviction first.

Control decides which disks go. The server checks each one against its own record before it deletes it, and keeps a disk that was started, written or saved again in the meantime.

## Wiping before reuse

Every free extent of the group reads zero. When a volume ends (an eviction, a Delete, a failed Start, a lane given up), the server renames it to `trash_<id>`, wipes all of it, reads all of it back, and only then removes it. Until then its room is `wipe_debt_mib` in cluster status ([monitoring](monitoring.md)).

- **How.** Where every physical volume is NVMe and a discard of the node's test volume reads back zero, the wipe is discards of 1 GiB back to back. Otherwise the server writes zeros, at 400 MB/s at most. A drive that refuses a discard, or does not read zero after one, switches the node to zeros until it restarts.
- **Read-back.** Then one reader reads the whole volume at 1 GB/s at most. After discards, a byte that is not zero switches the node to zeros until it restarts, and the same wipe writes zeros and reads back again. After zeros, a byte that is not zero fails the wipe, as do an I/O error and a write to the volume during the read-back.
- **Order.** One volume at a time, the smallest first, so room comes in small steps.
- **Pace.** `wipe_eta_secs` estimates how long wiping all the debt takes on drives that are not busy otherwise: by discard, 21.5 s per 20 GiB, as measured on a busy NVMe drive (`exp43`, [receipt](../evidence/exp43-wipe-rate-2026-12-04.json)); by zeros, about 75 s per 20 GiB at the two rate limits. The measurements, and what was not measured, are in [ADR 0025](../decisions/0025-local-disks-and-captures.md), point 4.
- **Failure.** A wipe that fails keeps its volume as debt and is tried again 10 seconds later. `wipe_fault` then says `failed: ` and why, or `stalled: ` when the wipe did nothing for two minutes.
- **A new group.** When the node takes a new group, it cuts all of it into volumes of 16 GiB (on a group larger than 1 TiB, a sixty-fourth of it each) and wipes them one by one, so its room comes in steps.

Sandboxes are not offered discard: `fstrim` in a Sandbox frees nothing on the server.

## CPU

A server carries at most `--vcpus-per-thread` vCPUs of running Sandboxes per hardware thread:

```
ortam-control ... --vcpus-per-thread 2.0
```

`2.0` is the default; it can be set from `1.0` to `3.0`. A Start that would take a server over it goes to another server, or answers `503`: `insufficient_cpu_capacity` with the figures per server (`threads`, `vcpus_per_thread`, `vcpu_limit`, `live_vcpus`, `need_vcpus`), or `no online compute node has the memory and CPU capacity` when no server has the memory either. These words reach operator keys only. A change applies to Starts from then on; nothing running is stopped.

Each virtual machine also takes one of the server's VM slots: its network interface, addresses and user. A server has 1.5 slots per hardware thread, enough for Sandboxes of 2 vCPUs at `3.0` vCPUs per thread, so the vCPU limit always comes first. A Start can get `503 insufficient_vm_slots` for a short time after a Delete, while the server still stops the old VM; it is retried after `Retry-After`. If it lasts, report it.

## Memory

Memory is not overcommitted. A server keeps the larger of 4 GiB and 10% of its RAM for itself. A Start reserves the Sandbox's memory and what its virtual machine may use beyond it: 128 MiB and a sixty-fourth of the memory. The server must have that much both unreserved and available (`MemAvailable`, less what other Starts are reserving). Without it the Start goes to another server. If no server has it, the Start answers `503` with `no online compute node has the memory and CPU capacity` and the figures per server, or `insufficient_ram_capacity` when the Start must run on one server. There is no setting. The words and the figures of a `503` reach operator keys only; an organization key gets a fixed message and `Retry-After`.

### The SSH service

`ortam-ssh` serves at most 256 connections and runs with `MemoryMax=1G`, inside what the server keeps for itself, so it can never take the Sandboxes' memory. The kernel's socket buffers are charged to it too. What a client or its guest can make it hold in its own memory is bounded:

| Per connection | At most |
|---|---|
| Client input not yet consumed by the guest: each of up to 32 channels has a window of 32 KiB of its own | 1 MiB |
| Output not yet taken by the client, the connection's own floor: one channel's whole output credit (256 KiB) and 64 bytes for each of 1,024 queued pieces; more pieces wait for room like more output (in memory a piece takes up to 96 bytes, and pieces merged in the queue up to twice their size) | 320 KiB |
| One frame from the guest being read | 64 KiB |
| Environment set on channels before they start (16 KiB each) | 512 KiB |
| `russh`'s buffers and queues | about 1.1 MiB |
| The connection to the guest, in the kernel | about 0.2 MiB |
| Output the kernel holds unsent (`TCP_NOTSENT_LOWAT`) | 256 KiB |

That is about 3.5 MiB per connection, 0.9 GiB for 256; output merged in the queues can take up to twice what it counts. Above their floors, a channel doubles its window, up to 1 MiB, by borrowing from an input pool of 64 MiB each time the guest has consumed a whole window of its input, and gives it back when the channel ends (a window granted cannot be taken back under SSH); a connection whose client reads slowly queues output from an output pool of 64 MiB. A connection within its floors waits only for its own client; one above them waits until the pool has room or its own client takes output, and only its own guest is held up. A guest that takes no input for 60 seconds while its connection's input queue is full ends the connection. While the connection waits for an answer from its guest (to open a channel), it reads its guest without waiting for room, so the answer is never stuck behind output. It still takes room from its floor or the pool when they have it; output it reads without room is at most its channels' output credit, 256 KiB each, and 1,024 pieces per channel (a channel with more is ended): about 10 MiB for 32 channels. With the pools and merged output, every one of 256 connections driven to its bounds comes to about 1.1 GiB, over the cap, and the service then restarts as described below.

Outside these bounds, the kernel holds data that the SSH windows do not count. A client that has not logged in may send 256 KiB, a few dozen times what key exchange and a login with an agent full of keys take; past that the connection is closed and logged with its address (`event="pre_login_bytes_exceeded"`). That keeps the kernel from growing a large receive buffer for it. Measured on bm-a over a link with 50 ms round trips, with clients that send SSH ignore messages as fast as they can and never log in, connecting again whenever they are closed, for 30 seconds:

| Clients that never log in | Socket memory at most | `ortam-ssh` memory at most | Largest receive queue |
| --- | --- | --- | --- |
| 64 connections from 1 address, before the limit | 392 MB | 402 MB | 6.1 MB |
| 1 connection | 0 | 2.5 MB | 0 |
| 64 connections from 1 address | 0.3 MB | 17 MB | 0.26 MB |
| 256 connections from 4 addresses, under `MemoryMax=1G` (two runs) | 3.5 and 7.4 MB | 50 and 57 MB | 0.26 MB |

The service stayed up through each run with the limit, with no memory event. A client that has logged in to a running Sandbox with a key on its access list can still make the kernel hold more: its receive buffer (up to 6 MiB) by sending faster than `ortam-ssh` reads, its send buffers (up to 4 MiB) by withholding its reads and TCP acknowledgements, and, by opening a channel while its others hold output, its channels' whole output credit (about 10 MiB, twice that in memory if merged). With 64 connections, the most one source address may have, such a client can bring `ortam-ssh` near or over its cap: the kernel then ends the service, systemd starts it again in about 2 seconds, and that server's SSH sessions drop. The Sandboxes and the server are not affected. Clients with 4 addresses can, without logging in, keep everyone out by holding all 256 connection slots for 30 seconds at a time. `ortam-ssh` logs every login with the Sandbox, the key's fingerprint and the client's address (`event="ssh_login"`); taking that key off the Sandbox's access list ends its sessions and keeps it out.

Measured on a lab server with the service's code in a test server (`crates/ssh/tests/memory_pressure.rs`), over loopback:

- 200 clients that stop reading their TCP sockets, and 40 that download 256 MiB each: peak 190 MB, of which socket buffers 58 MB; every download complete. Without the bound on unsent output the socket buffers reached 760 MB, and under a 300 MB cap the kernel ended the service.
- 200 connections with 8 channels each whose guests stop reading input after 2 MiB: peak 151 MB, of which socket buffers 61 MB.
- Speed over a link with a 50 ms round trip is the same as without these bounds: one download 9.1 MiB/s, one upload 9.3 MiB/s, 8 uploads on one connection 51.1 MiB/s together (8.9, 9.4 and 51.7 without them). A channel that grew keeps its window until it closes, also while idle; while 64 MiB of input window is lent out, a new channel's uploads stay at their 32 KiB window until others close. A few keystrokes never grow a window.

#### Logins while others offer keys

A key a client offers is checked with Control on the node's 3 login turns, one check at a time per connection, so clients that never log in can keep checks queued in front of honest logins. Measured on bm-a with Control and PostgreSQL as installed (exp14's gate 14A, `df8a716e`): 240 connections from 4 addresses offered refused keys without pause, about 2,070 checks a second, 32 per connection before it was disconnected, reconnecting at once. Five OpenSSH logins of each kind, seconds:

| Login | Quiet | Under those offers |
| --- | --- | --- |
| One key | 0.07 to 0.13 | 0.35 to 0.36 |
| An agent with 29 refused keys before the granted one | 0.18 | 3.65 to 3.69 |

Control answered `ssh/verify` in 3.1 ms (median of 100, a new mutual-TLS connection each, as the node asks) when quiet and 3.7 ms under the offers. The 240 connections left 16 of the 256 slots for the honest logins; clients that hold all 256 keep everyone out regardless, as above.

## Idle auto-stop

What idle means, and what a Sandbox's owner sets, is in the [contract](../contract.md#idle-auto-stop). An idle Stop saves the Sandbox like any Stop and leaves its disk on the server as a warm cache.

You set two things:

- **The cluster default** for Sandboxes created without `idle_stop_secs`. `0`, the default, means never; otherwise at least `60`.

  ```
  ortam-control ... --idle-stop-default-secs 1800
  ```

  A process that only waits (a long `sleep`, an agent waiting for a person) looks unused, so a default other than `0` stops such Sandboxes. An agent can wait several minutes for an answer: a time under 10 minutes is too short for agents.

- **What counts as use.** A minute in which the virtual machine used more than any one of these is use:

  ```
  ortam-control ... --idle-busy-cpu-ms-per-min 3000 --idle-busy-net-bytes-per-min 256 \
      --idle-busy-disk-read-bytes-per-min 4194304 --idle-busy-disk-written-bytes-per-min 1048576
  ```

  CPU time is over all its vCPUs; network bytes count both directions. The defaults are above what an unused Sandbox does, measured in [ADR 0019](../decisions/0019-idle-means-no-activity.md). A Sandbox that keeps its CPU, network or disk busy while doing nothing useful (a service that polls) is never stopped for being idle; raise the limits if that costs you.

A Sandbox is not stopped for being idle while an autosave of its run has failed and none has succeeded since, while its server has not reported for 15 seconds, could not tell which SSH sessions are open, or has watched it for less than a minute, and during a database restore.

## Disk I/O limits

Every Sandbox may read and write 150 MiB per second and do 3,000 I/O operations per second, over all its disks together. A Sandbox that was quiet for a second may use up to twice that for one second. Cloud Hypervisor enforces the limit, so nothing inside the Sandbox can lift it. A save reads the disk on the server, outside this limit. Its copies and its upload take turns at each drive instead, at most 2 MiB of I/O at a drive at once ([architecture](../architecture.md#saves-of-running-disks)).

The limits are set per server:

```
ortam-node ... --disk-mib-per-sec 150 --disk-iops 3000
```

`0` turns a limit off. A change applies to Sandboxes started after the node restarts; running ones keep the limit they started with.

## How many servers one Control runs

These figures are from [`exp47`](../evidence/exp47-control-scale-2026-12-06.json), on one host with 16 cores and 32 threads that ran Control, PostgreSQL, the object store and one server. Recorded reports of 17 to 75 servers, each with 48 running Sandboxes, were replayed to Control:

- 99% of the reports were answered within 86 to 93 ms, the same at every size. At 75 servers (3,600 Sandboxes) Control used 0.43 cores and PostgreSQL 1.16.
- A report of a server with 48 running Sandboxes, sent every 3 seconds, costs about 17 ms of Control's CPU and 46 ms of PostgreSQL's. Each committed save costs about 73 ms and 76 ms more (estimated).
- Sandboxes that write a lot reach the limits of object storage before the Control host's ([below](#object-storage)).

Not measured: reports of servers with fewer Sandboxes (each server was counted as one with 48), autosaves of many servers together with their reports, several Starts at once (a Start locks every server's row for its admission, up to 42 ms at 1 to 75 servers), and a Control on a host of its own. The internal listener's 16 database connections fill at about 650 servers' reports.

## Object storage

Hetzner Object Storage allows [50,000,000 objects, 100 TB (10^14 bytes), 750 requests a second and 10 Gbit/s per bucket, and 750 requests a second and 256 parallel TCP sessions per source IP](https://docs.hetzner.com/storage/object-storage/overview). Other stores have other limits; RustFS and SeaweedFS were not measured past one server.

What Ortam sends to the Sandboxes' bucket:

- **A save.** The server uploads the save's pack objects and its manifest through Control's links, at most 8 objects at once per save. In exp47, each committed save of a writer that rewrote its 1 GiB at random stored 137 objects and made 277 requests ([receipt](../evidence/exp47-control-scale-2026-12-06.json)); that Control still checked each object with a HEAD. Control now checks a save with about 4 requests: one listing per 1,000 objects of the pack, which gives each object's size and ETag, the manifest's HEAD and GET, and the previous manifest's GET. On Hetzner an object's ETag is its MD5, so Control downloads no pack object to check it ([exp47 list probe](../evidence/exp47-list-probe-2026-12-06.json)). On a store whose ETag is not the MD5, Control downloads the object and compares its SHA-256.
- **Control's requests.** Control's object storage client sends at most 64 requests at once, of which background work (autosaves, idle Stops, garbage collection) takes at most 48. Its database backups go out from the same address. A server's uploads and restores have no such limit as a whole: each save sends at most 8 objects at once, and each restore fetches at most 64 chunks' worth of objects at once.
- **Retries.** A request that the store throttles (`503 SlowDown`, `429`), or that fails with another `5xx` or in transit, is tried up to four more times, after a random 100 to 200 ms, then 200 to 400, 400 to 800 and 800 to 1,600 ms. Control and servers retry alike.
- **Autosaves spread out.** Each Sandbox's next autosave is due 0.9 to 1.1 intervals after the last one, so Sandboxes that started together, or whose saves failed together, do not save together ([ADR 0013](../decisions/0013-periodic-autosave.md)).
- **Garbage collection.** It lists each unused pack's prefix, four listings at a time, and deletes the pack's objects and the manifests with DeleteObjects of up to 250 keys, one request at a time. It deletes in bounded passes, one after another while more is due, beside an upkeep every `--gc-interval-secs` ([contract](../contract.md#limits-and-defaults)). With Control's client from bm-b, 24 ms from Hetzner nbg1, on objects of 4 KiB to 8 MiB, DeleteObjects removed 521 to 609 keys a second on Hetzner, 46 to 59 on RustFS 1.0.7 however many requests were sent at once, and 1,237 to 1,425 on SeaweedFS 4.56 ([gc-delete-sweep](../evidence/gc-delete-sweep-2026-12-09.json)).

### How long unused objects stay

An unused pack or manifest stays in the bucket until it has been unused for `--gc-grace-secs` (7 days by default) and since before the oldest database backup that the repository keeps was started ([contract](../contract.md#the-control-database)). With a full backup every day and seven kept, that backup is about 7 days old, so unused objects stay about 7 days. Each daily backup that fails adds a day. While no backup was reported for `--backup-max-age-secs` (2 days), garbage collection deletes nothing, and the bucket grows by everything saved meanwhile. The backup bucket is not counted here.

### How many servers one bucket holds

These are estimates, not runs. Real use in [exp33](../evidence/exp33-real-use-2026-12-04.json), over the hours Sandboxes were worked in (25 hours of agents, VS Code, Docker, builds and browsers, with each session's first installs), stored 1,397 objects and 3.01 GiB an hour per Sandbox ([computed in exp47 pack size](../evidence/exp47-pack-size-2026-12-09.json)). The table also assumes that each Sandbox keeps 10 GiB stored (about 4,600 objects), which was not measured across a fleet, a 7-day window, and servers of 48 Sandboxes. In brackets: at 80% of the limit, the level to plan for.

| Worked per Sandbox and day | Servers by objects | Servers by bytes |
|---|---|---|
| 2 hours | 43 (35) | 37 (30) |
| 8 hours | 12.6 (10) | 10.9 (8.7) |

Of these two, the bytes bind first. They scale with what a Sandbox keeps stored: at 3.3 GiB instead of 10, the bytes allow 43 servers at 2 hours a day and 11 at 8 hours, at 100%.

Two more limits depend on how many Sandboxes are worked at the same time. If every Sandbox of every server is worked at once, a server's saves send about 345 Mbit/s, so 10 Gbit/s carries about 29 servers (23 at 80%). They also make about 20 requests a second, so 750 a second carry about 38 servers. Restores come on top of both.

Garbage collection does not bind first on Hetzner. A server's Sandboxes make about 1.6 objects a second, averaged over the day, at 2 hours of work a day, and 6.2 at 8 hours, and each of them must be deleted once it leaves the window. At the measured DeleteObjects rates, Hetzner keeps up with about 335 such servers at 2 hours a day and 84 at 8 hours, before the listings. On a self-hosted store the store's own rate is the limit: the one RustFS host measured kept up with about 30 such servers at 2 hours a day and 7 at 8 hours, SeaweedFS with about 800 and 200. Beyond what garbage collection keeps up with, unused objects stay longer than the window, until the bucket reaches its limits.

More servers than one bucket holds need another cluster with a bucket of its own.

### When the bucket is full

A bucket at its provider's limit of objects or bytes refuses new objects. Then:

- **Saves fail, and nothing committed is lost.** Control commits a save only after it found every object of the save in the bucket as the server reported it. A save that the bucket cuts short leaves the Sandbox on its previous restore point. A failed autosave is tried again after a minute, and after a whole interval when that fails too. A Stop whose save fails leaves the Sandbox `Stopped` with its newest data on its server, and Ortam retries the save. Both show in `saves.attention` ([monitoring](monitoring.md)). The VMs run on.
- **What a failed save stored is deleted** by garbage collection, about an hour after the save failed, once no link to upload to it can still be used. Ortam makes no multipart uploads, so it leaves no parts behind.
- **Garbage collection, Starts and restores go on.** They read, list and delete, and write nothing to the bucket. The backups are in the backup bucket, so they go on, and garbage collection, which waits for them, keeps freeing room.

The test `a_full_bucket_fails_saves_and_loses_nothing_while_gc_and_restores_go_on` in `crates/control/tests/lifecycle.rs` runs this against a store that refuses uploads.

Cluster status warns before that (`bucket.level`, [monitoring](monitoring.md)), and so does `ortam-doctor`: `warning` from 80% of the bucket's limit of objects or of bytes, `critical` from 90%. Nothing is refused at either level. Set the limits with `--bucket-max-objects` and `--bucket-max-bytes` of `ortam-control`: Hetzner's 50,000,000 and 100 TB by default, `0` for a store without a limit. The figures are what Control's database knows it stored: committed packs and manifests not yet deleted, and one object for each base image and kernel archive, whose bytes are not counted. They leave out uploads in flight, the objects of failed saves until garbage collection deletes them (these add up while saves keep failing), and objects the database does not know: another program's, and those that a database restore forgets ([disaster recovery](disaster-recovery.md)).

At a warning:

1. Check that backups and garbage collection run: `backup_late`, `oldest_backup_too_old` and `gc_paused_reason` in cluster status. Each of them keeps unused objects longer.
2. Delete the Sandboxes and Snapshots you no longer need. Their objects go after the window, about 7 days later.
3. Move the cluster to a bucket with more room (below), or put further servers in another cluster with a bucket of its own.

### Move the cluster to another bucket

No stored reference names the bucket. Objects are stored under `packs/`, `manifests/` and `bases/` keys, the database holds keys and no bucket, endpoint or link, links are signed for each request from Control's settings, and servers hold no storage settings. So a cluster moves by copying every object and changing Control's settings. Move only to a bucket with more room than the full one. At 10 Gbit/s, copying 100 TB takes at least 22 hours.

With a copy tool such as `rclone`, on a machine with the bandwidth and the memory to list the bucket:

1. Create the new bucket with the same [bucket policy](install.md#the-bucket-policy), no lifecycle rule that expires objects, and versioning and Object Lock off ([install](install.md#what-you-need)). Wait until it answers every request. Copy with a key that the policy does not deny: a copy within one endpoint may use the store's own copy, which sends `x-amz-copy-source`.
2. Pause garbage collection: add `--gc-interval-secs 0` to `ORTAM_CONTROL_ARGS` in `/etc/ortam/control.env`, restart `ortam-control` (Sandboxes run on), and do not call `POST /v1/gc/run`. Nothing is then deleted from the old bucket while you copy it, so the new bucket gets no object that the database no longer knows. Do not run `ortam-control base add` or `kernel add` until the end.
3. Copy every object while Control serves: `rclone copy --size-only old:<bucket> new:<bucket>`. Objects never change, so their sizes tell what is there.
4. Stop `ortam-control`, and wait until the upload links it handed out have expired (`--presign-put-ttl-secs`, 5 minutes by default). Sandboxes keep running, but logins and Starts are refused until step 6, and open SSH sessions end 5 minutes after the stop ([contract](../contract.md#when-control-or-a-server-restarts)).
5. Copy again the same way; only what was stored since step 3 is new. Then check that the new bucket has every object of the old one at its size: `rclone check --one-way --size-only old:<bucket> new:<bucket>`.
6. In `/etc/ortam/control.env`, change `ORTAM_S3_BUCKET`, and `ORTAM_S3_ENDPOINT` and `ORTAM_S3_REGION` if they change. An `--s3-bucket`, `--s3-endpoint` or `--s3-region` in `ORTAM_CONTROL_ARGS` comes before them, so change it there too. Set the new bucket's limits (`--bucket-max-objects`, `--bucket-max-bytes`) and remove `--gc-interval-secs 0`. If the keys change, replace `/etc/ortam/control/s3.credentials` (two lines, owner `ortam-control`, mode `0400`). Start `ortam-control`.
7. Run `sudo ortam-doctor`: Control writes, reads, lists and deletes an object in the bucket it now uses, and finds the default base image and kernel there. Take a Snapshot of a running Sandbox and check that its manifest, `manifests/<node id>/<restore point id>.bin.enc`, is in the new bucket and not in the old one. Start a Stopped Sandbox on a server that does not hold its disk: it restores from the new bucket.
8. Delete the old bucket once you no longer want to go back to it.

The backup bucket stays as it is.
