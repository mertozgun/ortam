# ADR 0027: A Sandbox's compute size and its disk are chosen separately, and both can change while it is Stopped

- **Status:** Accepted. Built; unit tests, lifecycle tests on real PostgreSQL with fake nodes, mutation tests, and runs on bare metal: see Measured.
- **Date:** 2026-12-03
- **Replaces:** the catalog of three sizes that fixed compute and disk together, for life ([ADR 0016](0016-capacity-eviction-idle-stop-disk-limits.md) and earlier).

## Context

A size fixed vCPUs, memory and disk for life: 2 vCPUs, 2 GiB and 20 GiB, 4, 4 and 40, 4, 8 and 60. What a Sandbox needs of each is not known at Create and they do not grow together: a repository with many images needs disk, a test suite needs memory. Whoever guessed wrong had to make a new Sandbox from a Snapshot. `size` and `disk_gib` are promises of the API, so they are settled before the first release.

A disk cannot be as free as the format allows. The stored format goes to 1 TiB ([ADR 0024](0024-stored-format.md)); saves and Starts are bounded by their progress and an hour (below), so what limits a disk is how long they take.

## Decision

### 1. What a Sandbox has

`size` names compute, from a catalog in the code; `disk_gib` is a whole number of GiB. Both are in one place, `ortam_proto::sizing`:

| Size | vCPUs | Memory |
|---|---|---|
| `small` | 2 | 2 GiB |
| `medium` (default) | 2 | 4 GiB |
| `large` | 4 | 8 GiB |

`medium` was 4 vCPUs and 4 GiB. Memory is not overcommitted and vCPUs are (2 per thread), so on servers with 3 to 4 GiB of memory per thread a 4/4 Sandbox takes the CPU of 8 GiB and the memory of 4. A 2/4 fits agents whose need is memory: in [`size-fit-2026-12-02`](../evidence/size-fit-2026-12-02.json) a fat-LTO build of this repository ran out of memory in 2/2 and finished in 4 GiB held to two CPUs. With it the catalog is a ladder: each step has at least as much of everything. A Sandbox created without a size gets `medium`: in exp33 (`exp33-real-use-2026-12-04.json`) VS Code with its language servers did not fit `small`. `small` is for work without an editor, `large` for VS Code with an agent beside it.

| Constant | Value | Where it comes from |
|---|---|---|
| `SMALLEST_DISK_GIB` | 10 | measured (exp33); a base image is 4 GiB |
| `DEFAULT_DISK_GIB` | 20 | measured (exp33) |
| `LARGEST_DISK_GIB` | 100 | the default of `--max-disk-gib`: two such disks rewritten whole save at once over one 1 Gbit/s link within a save's hour, with 40% to spare (calculated from exp50's copy rate and 1 Gbit/s) |
| `LARGEST_DISK_GIB_ALLOWED` | 100 | the most `--max-disk-gib` may be: the largest disk measured end to end, rewritten whole, saved by a Stop and started cold over 1 Gbit/s, each well within its hour (measured, exp53). A Snapshot of a larger disk, which unlike a Stop copies the disk into its lane first, was measured too, with no receipt (see Measured) |

`MOST_DISK_GIB` (1,024) is the stored format's and no policy. Operators set the default and the largest (`ortam-control --default-disk-gib`, `--max-disk-gib`); neither goes above `LARGEST_DISK_GIB_ALLOWED` or below `SMALLEST_DISK_GIB`, and the default not above the largest. They apply to Creates and grows from then on; an existing disk is never refused for its size. Any whole GiB is allowed (no steps): nothing in the code prefers one, and a step is a rule to learn that buys nothing.

**The two bounds.** A save and a cold Start are both bounded by their progress and an hour, not by a fixed time, so a disk's size decides how long they take, not whether they can finish.

- *A save* (an autosave, a Snapshot, a Stop's, the save of a stopped disk, a promote) gives up when it has moved nothing for 150 s while it works (`PROGRESS_STALL_SECS`, the Start's bound and for the same reason: one request to object storage times out at 60 s and is retried, so one connection that hangs does not end a save that goes on), and at the latest 3,600 s after the node received it (`PROGRESS_CEILING_SECS`). Moving is a slot read from the disk or the save's lane, a write to the lane, an object or the manifest stored, told by each upload as its PUT ends, and the manifest it builds on downloaded. A save that waits for a lane or for the one whole-disk compare at a time goes on while what holds that turn moves, and stalls with it: not while a drive of its own disk is stuck. Control waits for a node's answer to a save 3,660 s (`SAVE_RPC_TIMEOUT_SECS`), so the node gives up first, and no longer once the node is not online. A save the Control that asked no longer waits for (it closed the connection: it restarted or gave up) is cancelled, as only that Control commits it. A save that stalls or reaches the hour fails as one past 540 s did: an autosave is tried again, a Stop answers `final_uploaded: false` and its disk is saved again in the background. The previous manifest is downloaded before a save waits, while the link Control signed for it is fresh. At 1 Gbit/s (about 110 MiB/s of data that does not compress) and a staging copy of about 700 MiB/s per drive (exp50, D = 2), a disk rewritten whole takes about 10.8 s per GiB to save: 100 GiB in about 18 minutes, two such saves at once on one link in about 34 to 36 minutes, 200 GiB alone in about 36 minutes; two of 200 GiB at once on one 1 Gbit/s link do not fit the hour (about 67 to 72 minutes, arithmetic). The hour counts from when the node received the save, its wait for a lane included. Real content compresses 2.9 times (ADR 0024).
- *A cold Start* is bounded by its progress, not by time. The node fails a restore that writes nothing to the new disk for 150 s (`PROGRESS_STALL_SECS`: two whole attempts of one download, 60 s each, and the wait between them, so one connection that hangs does not stop a restore that goes on), counting every slot written, also while it waits for Control's links. It then gives the unfinished disk up and answers `503 restore_stalled`, and Control takes the Start back: the Sandbox is `Stopped`. Each heartbeat says how long ago each Start under way last went forward (`start_idle_ms`, put in right before the heartbeat is sent). Control waits for the node's answer at least 300 s (all that a node which does not report gets), then while the last progress is less than 240 s old (`START_SILENT_SECS`: the node's 150 s, and the steps of a Start that write nothing, such as the wait for wipes, 120 s, and the boot, up to 140 s), and 3,600 s at most (`PROGRESS_CEILING_SECS`, 200 GiB at about 57 MiB/s); past those the caller gets `502` and the Start goes on, as any Start whose outcome Control does not know. A Start that waits for one of the node's two turns to fill a disk goes forward as the fills under way do. A Start that gets its disk ready when its server begins to shut down gives up what it waits for and its restore (within about a second; what the restore wrote is synced first) and answers `server_shutting_down`, which Control takes to another server, so that a long restore does not hold up the drain. An Execute that finds the Sandbox `Starting` waits on the same watch. Control stops waiting for a Start 4,200 s after it was asked, at the latest (`START_ANSWERED_WITHIN_SECS`): the hour, and time for what it does before it sends the Start (eviction, other servers); its wait for the node ends by then whatever those took, and a Start that would have less than the least wait left is not sent (`503`), so that no Start is given up before its request has gone out. An SSH login and the CLI wait that long and a little more (30 and 60 s), for the answer to reach them; an SSH login whose client leaves ends its question to the node. A cold Start writes the disk at 300 MiB/s (measured); on bm-c (`exp36` at `75144f8`, its object storage on the same drives, a background wipe running) 73 GiB of random data restored at 193 MiB/s, which is put down to the shared drives and the wipe (inferred). At either rate the caller now gets the Sandbox. Not covered: a download of a base image or kernel during a Start reports no progress until it ends, so a download that outlasts the bounds above gets the caller a `502` (servers fetch the default ones ahead); and a drive that stops answering holds the restore's last writes, and so its answer, until it answers (the restore returns only once nothing writes to the disk).

So what limits a disk is how long its save and its Start may take, the hour of each, at the link a server has, and what was measured of it: 100 GiB, the largest disk saved and started cold end to end on the lab (Measured). A larger disk also costs room three times its size while it runs (the disk and two lanes, ADR 0025 point 9), a compare of it after a node restart (about 50 s for 100 GiB at 2 GB/s), and its wipe once released (about 110 s by discard, about 375 s by zeros, for 100 GiB). During an upgrade, Control (upgraded first) starts a disk above 80 GiB only on a server of protocol 2 or later (`protocol::SAVES_BY_PROGRESS`): a server of the release before gives a save up at 540 s. Nothing else in the path stops below 1 TiB (ADR 0024).

### 2. Create

`disk_gib` is optional (`null` is the same as leaving it out): the default, or for a Sandbox made from a Snapshot the Snapshot's disk (rounded up to a GiB). It must be at least `SMALLEST_DISK_GIB` and the base image's size, at most the operator's largest (`400`), and never smaller than the Snapshot's disk (`409 disk_cannot_shrink`); a clone may be larger. A Snapshot can be cloned at its own size whatever the limits are now. A clone's `size` is its own (`medium` by default).

Create, `GET` of one Sandbox, the list and `PATCH` answer with `size`, `vcpus`, `ram_mib` and `disk_gib`, so that no client needs the catalog.

### 3. Change

`PATCH /v1/sandboxes/{id}` with `size`, `disk_gib`, or both, next to the settings it has: one transaction, all or nothing.

- **In this order:** values that can be refused alone (`400`); the row's lock; `Deleted` (`409`); what equals the row is no change; a smaller disk (`409`) and one outside the limits (`400`), because stopping would not help; then the state.
- **Only while `Stopped`,** without an open activation (a Promote): `409 sandbox_not_stopped`. A `Running` Sandbox keeps what it started with, so `size` and `disk_gib` are always what it runs with (or would start with), and there is no second, "requested" value. A value equal to the current one is no change and is accepted in every state but `Deleted`, also when the operator's largest is below it by now. So a request that is repeated right after it succeeded does not fail; one that is repeated after a later grow does.
- **`disk_gib` only grows:** smaller is `409 disk_cannot_shrink`, above the operator's largest `400`.
- **It takes effect at the next Start.** PATCH changes the row and nothing else: no node call. It reserves nothing, as a Stopped Sandbox never does; the Start reserves.
- **No new generation.** `(epoch, generation)` names a run and the disk a run left; neither changes. With a new one the saved local disk would no longer be the one Control names and every grow would cost a cold Start.
- **Order with everything else.** PATCH takes the Sandbox's row lock, which Start, Stop, Delete, Promote and every commit take. Start reads size and disk, admits by them, writes the activation's reservations and sets `Starting` in one transaction under that lock and the nodes' locks; what it sends to the node is what it reserved. So a PATCH is wholly before a Start (it is admitted with the new values, on whichever server) or it is refused. A Start that is taken back leaves `Stopped`; its next attempt reads the row again.

### 4. Saves, Snapshots, restore, promote

- A manifest says how large the disk was that it saved. `disk_gib` is at least that, always: it never shrinks, and grows only at rest. A save of a run is of exactly the disk the run has: no larger than `disk_gib` and no smaller than the run's disk, which its activation keeps (`activations.disk_gib`), so a node that leaves out the end of a grown disk is not believed. A save of a stopped disk is of at least its last run's and at most `disk_gib`: a Start that was refused after the node grew the disk leaves it anywhere in between. What a manifest's upload link allows is fixed when the save is allocated (`allocated_manifests.max_slots`). A grown disk's first save builds on the smaller manifest; its new slots are the base's, which past the base image reads zero, until written.
- A restore point and a Snapshot have the size of the disk that was saved: a grow that no Start has applied yet is not in it.
- A restore onto a larger disk restores the smaller manifest; the rest reads zero.
- **Promote** of a quarantined disk larger than the row says (the database was restored to before the grow): the Sandbox's `disk_gib` becomes the promoted disk's, in the commit. While the Promote uploads, its bounds are the larger of the two. The size a node reports of a quarantined disk is its word: nothing, or more than `LARGEST_DISK_GIB_ALLOWED`, is refused (`409`). A smaller one is promoted as it is and grows at the next Start.

### 5. The node

Before anything is done for it, a Start is refused when its vCPUs or memory are not positive, `disk_gib` is not 1 to 1,024, or the manifest it would restore is of a larger disk (the manifest is then opened as one of at most that size). A local disk that is larger is refused before the VM exists and stays the saved disk it is. The node does not repeat Control's policy (the catalog, 100 GiB): a newer Control may allow more during an upgrade, and a disk above it breaks nothing on the node. The same `(epoch, generation)` sent again with another size than the VM runs with is an error that does not count as "not started". One function, `Volumes::start_disk` (`crates/node/src/volumes.rs`), makes a disk at rest the size Control names, before the VM is launched: larger is an error, equal is nothing, smaller is `lvextend`, which cannot shrink. LVM commits the new size to its metadata and then loads it into the kernel. A crash before the commit leaves the old size, and the next Start grows again. A crash between the two leaves a device that is not what LVM says: the function compares them, makes the device again as LVM has it (`lvchange -an`, then `-ay`) and compares again. A saved disk that was grown for a Start that is refused before its VM exists is larger and has the same content: it still is the unwritten copy of its restore point. From the launch of the VM on, nothing is different from any other Start.

`disk_gib` is the size of the block device. `ortam-guest early` grows the filesystem online at every boot when it is smaller than its disk (the same code that grows a new Sandbox's from the base image). If that fails the Sandbox starts with the filesystem it has and the guest's journal says why: a Sandbox that does not start would be worse. This point was first written for the thin pool, which [ADR 0025](0025-local-disks-and-captures.md) (local disks) replaced; the grow's contract above did not change.

### 6. Capacity

Admission is unchanged ([ADR 0025](0025-local-disks-and-captures.md#9-room), point 9, which replaced ADR 0021): the activation reserves `disk_gib`, all of it, from the moment Start commits. The background eviction aimed at room for a Start of the largest size; it aims at the operator's default disk now, because the largest anybody may ask for is not what the next Start needs.

### 7. CLI

`ortam create --disk <GiB>`, `ortam set <sandbox> [--size <size>] [--disk <GiB>] [--idle-stop <time>]` (at least one). `show` prints vCPUs, memory and disk. `set` exists for what PATCH changes; a `resize` command would be a second name for the same request.

## Measured

On fresh-2 (EPYC 8124P, 32 threads, the pool on one NVMe, RustFS on a RAID 1 over that one and a second), [`exp36-resize-fresh-2-abddc95`](../evidence/exp36-resize-fresh-2-abddc95.json) and [`exp36-resize-fresh-2-full-abddc95`](../evidence/exp36-resize-fresh-2-full-abddc95.json) (the same again without disk limits, and a full disk), `spike/exp36_resize.py`. Every check passes in both. The table has the first run's numbers, and the second's in brackets.

| What | Result |
|---|---|
| 20 to 40 GiB and `small` to `large`, warm Start | boot 1.32 s; filesystem 39.3 GiB, 4 vCPUs, 7,940 MiB; the files as they were |
| 20 to 80 GiB, warm Start | 1.77 s in all, boot 1.39 s (1.38 s); a warm boot without a grow 1.32 s (1.28 s), the first boot of a new disk 1.37 s (1.44 s) |
| What the guest writes after that grow | 1,192 MiB (1,094 MiB) in the next five minutes: ext4 zeroes the new inode tables in the background |
| A Snapshot right after the grow, 48 MiB written past the old end | 49 MiB stored; the Stop after it less than 1 MiB |
| Cold Start of the 40 GiB disk, and of its save onto 50 GiB | restore 1.88 s and 1.85 s, boot 1.22 s and 1.27 s, the files the same |
| A clone with its Snapshot's 40 GiB, and with 60 | the filesystem 39.3 GiB and 59.0 GiB, the files the same |
| LVM grown to 52 GiB, the kernel's table still 50 | the next Start is warm and has 52 GiB, boot 1.48 s |
| The node killed (`SIGKILL`) 0.41 to 1.16 s into a Start that grows, 8 times | each time the next Start has the grown disk and the files. In all 8 the volume was grown already when the node died, so a kill in the middle of `lvextend` was not hit; the row above is that case, made by hand |
| 73 GiB of random data on 80 GiB, no disk limits | Stop 169 s, all of it saved (442 MiB/s); cold Start 195.5 s, of which 194.0 s restore (385 MiB/s); the same bytes |

On bm-a (a node's group on a loop file, its object store on the same host), [`exp52-start-progress-bm-a-2e2521b`](../evidence/exp52-start-progress-bm-a-2e2521b.json), and again after the review fixes in [`exp52-start-progress-bm-a-585db9c`](../evidence/exp52-start-progress-bm-a-585db9c.json), `spike/exp52_start_progress.py`: a Start bounded by its progress. Every check passes in both. The table has the first run's numbers. The second had 434.9 s, 424.4 s, 1.27 s and 150.2 s, and its last Start answered in 134 s.

| What | Result |
|---|---|
| A cold Start of 20 GiB of random data on a 24 GiB disk, the object store's answers held to 400 Mbit/s | `200` after 435.2 s (restore 432.8 s, boot 1.9 s), the files whole; an Execute sent 10 s into the Start waited 424.7 s for it and was launched |
| The longest time between two writes of that restore | 1.3 s in 432 s, against the bound of 150 s |
| The object store stopped (`SIGSTOP`) 15 s into a cold Start | `503 restore_stalled` 150.3 s after the stop; the Sandbox `Stopped`; once the store answered again the next Start answered `200` in 163 s with the files whole |

On bm-b (its node's group on a partition of an NVMe drive, real object storage over the server's 1 Gbit/s link), `spike/exp53_save_progress.py`: a save bounded by its progress and an hour. [`exp53-save-progress-large-bm-b-100-eefeb89`](../evidence/exp53-save-progress-large-bm-b-100-eefeb89.json) is the largest allowed disk end to end, and [`exp53-save-progress-stall-bm-b-eefeb89`](../evidence/exp53-save-progress-stall-bm-b-eefeb89.json) a store that stops answering (its object store the local one, one lane). Every check passes in both.

| What | Result |
|---|---|
| A 100 GiB disk: its filesystem 105,591,279,616 bytes, 100,244,889,600 free to the user; 88 GiB (94,489,280,512 bytes) of random data written into it, then a Stop (its save reads the disk itself: no copy into a lane) | saved in 912.6 s on the node (about 99 MiB/s), the Stop answered `200` after 913.9 s; the longest time without moving 1.5 s, against the bound of 150 s |
| A cold Start of that disk from object storage | `200` after 863.5 s (restore 862.0 s, about 105 MiB/s; boot 1.0 s), the files the same |
| The object store stopped (`SIGSTOP`) during a Snapshot's upload, one lane | `502` with `stalled: nothing moved for 150 s` 150.1 s after the pause; the save let go of the lane while the store was still paused; once it answered, the next Snapshot was saved |

On bm-c (the same kind of server), `exp53` at `5982c09`, which allowed 200 GiB, toward a larger limit later: a 200 GiB disk (its filesystem 185.8 GiB free to the user, measured on an empty filesystem of that size) with 176 GiB of random data written, then a Snapshot (its save copies the disk into its lane first, then uploads from there): saved in 1,913.8 s on the node (about 94 MiB/s), answered `201` after 1,916.0 s, the longest time without moving 824 ms. Its cold Start was not measured end to end: the run was stopped before its check (its node logged the restore's end after 1,842 s, the files not compared), so there is no receipt. 200 GiB is not allowed until a run of it passes whole.

The zeroes of the new inode tables count as use for idle auto-stop (more than 1 MiB written a minute, [ADR 0019](0019-idle-means-no-activity.md)) until they are written, and are not stored by a save.

**Mutation tests**, by hand with a script that changes one line at a time: 60 changes to what decides sizes, disks, saves of them, promotes, the node's checks and the CLI. Two were caught by nothing at first and have a test each since.

## What is given up

- A change needs a Stop. Online change of memory, vCPUs or disk is not built.
- A disk never shrinks. A smaller one is a new Sandbox and a copy.
- A save that moves slowly holds its lane for up to an hour (it was 540 s): two such saves hold every lane of a server, and its other saves wait and age. A stalled save lets go of its lane after 150 s instead, unless a read or write of it is stuck in a drive, which keeps the lane until it ends (ADR 0025 point 7).
- A save that waits for a lane stalls when the saves holding the lanes do, in the same second, though a lane comes free moments later (a holder lets go of it within `LET_GO`, 30 s, of its own stall). So when every lane of a server is held by a save stalled for a reason of its own (its uploads hang, not the store), the saves queued behind fail with them: an autosave is tried again an interval later, a Snapshot answers `502` and is asked again. Nothing is lost or committed wrongly.
- A disk above 100 GiB waits until a save and a cold Start of it are measured end to end within their hour. A Snapshot of 176 GiB written in a 200 GiB disk was measured, with no receipt (Measured).
- A larger disk takes more room at Start even when little of it is written.

## Rejected

| Alternative | Why not |
|---|---|
| A change while `Running`, applied at the next Start | Two values of everything, in the API, in status and for the user to compare; the save bounds and admission would each have to pick one. `409` with "stop it first" says the same in one step |
| Applying the grow on the server at the PATCH | A Stopped Sandbox may be on no server; a second node call with its own failures, for a disk that grows before boot anyway |
| A generation per change | Above |
| `POST .../resize` | PATCH already changes settings with one answer and one set of errors |
| Steps of 10 GiB | No part needs them |
| Keeping `medium` at 4/4 and a fourth name for 2/4 | Nothing between `small` and `medium` has a name that says which is larger |
| Names made of numbers (`2x4`) | Exact, but says nothing about which to pick and fixes the numbers in every client |
| Free vCPUs and memory | Memory is the scarce resource and is not overcommitted; three sizes pack, any pair does not |
| Reserving a grown disk while `Stopped` | A Stopped Sandbox reserves nothing; its next Start is admitted or refused like any other |
| Refusing a clone without `disk_gib` when the default is smaller than the Snapshot | The only value that always works is the Snapshot's |
| The node refuses what is above `LARGEST_DISK_GIB_ALLOWED` too | It would refuse what a newer Control allows, until it is upgraded, and protect nothing: the limit is about what saves can promise |
| A `409` for the same Start with another size | Control takes it as "did not happen" and gives the Sandbox back as `Stopped` while its VM runs |
| Reading the disk's size for upload links from the Sandbox's row | It can have changed since the save was asked for, and a Promote's is not in the row yet |
| A `GET` of the limits | The refusal names them |
| Raising `disk_gib` when a Promote starts | A Promote that fails would leave a larger disk nobody asked for |

## Falsification trigger and cheapest test

- **Falsifier:** a VM that runs with other values than its activation reserved; a disk smaller than its restore point; a saved disk that a grow made unbootable; a Start of a resized Sandbox on a server without the room.
- **Test:** `cargo test -p ortam-control --test lifecycle sizes::` (10 s); `spike/exp36_resize.py` on one server.
