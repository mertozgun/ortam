# ADR 0027: A Sandbox's compute size and its disk are chosen separately, and both can change while it is Stopped

- **Status:** Accepted. Built; unit tests, lifecycle tests on real PostgreSQL with fake nodes, mutation tests, and runs on bare metal: see Measured.
- **Date:** 2026-12-03
- **Replaces:** the catalog of three sizes that fixed compute and disk together, for life ([ADR 0016](0016-capacity-eviction-idle-stop-disk-limits.md) and earlier).

## Context

A size fixed vCPUs, memory and disk for life: 2 vCPUs, 2 GiB and 20 GiB, 4, 4 and 40, 4, 8 and 60. What a Sandbox needs of each is not known at Create and they do not grow together: a repository with many images needs disk, a test suite needs memory. Whoever guessed wrong had to make a new Sandbox from a Snapshot. `size` and `disk_gib` are promises of the API, so they are settled before the first release.

A disk cannot be as free as the format allows. The stored format goes to 1 TiB ([ADR 0024](0024-stored-format.md)); a save has 540 s on the node and a Start's caller waits 300 s, and nothing makes these limits follow a disk's size yet.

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
| `LARGEST_DISK_GIB` | 50 | provisional: the save bound below |
| `LARGEST_DISK_GIB_ALLOWED` | 80 | provisional: the Start bound below |

`MOST_DISK_GIB` (1,024) is the stored format's and no policy. Operators set the default and the largest (`ortam-control --default-disk-gib`, `--max-disk-gib`); neither goes above `LARGEST_DISK_GIB_ALLOWED` or below `SMALLEST_DISK_GIB`, and the default not above the largest. They apply to Creates and grows from then on; an existing disk is never refused for its size. Any whole GiB is allowed (no steps): nothing in the code prefers one, and a step is a rule to learn that buys nothing.

**The two bounds.** Calculated from measured rates. A full disk of 80 GiB was saved and restored within both, against object storage on the same host (Measured); no run had a link of 1 Gbit/s.

- *A save* has 540 s on the node to move everything that changed since the last one, or never completes (the next attempt starts over), and then the newest data is on one server only. A disk may be rewritten whole with data that does not compress. 1 Gbit/s carries about 110 MiB/s of it (94% of the line); 540 s less 30 s for the sync, the comparison, the manifest and what compaction adds move 54 GiB. **50 GiB is the largest disk whose every save can finish on a server with 1 Gbit/s to its object storage**, with nothing else on the link; two such saves at once need twice that. Since [ADR 0025](0025-local-disks-and-captures.md) a save first copies what changed to its lane, on the server's drives, and uploads after, so this holds only where that copy is fast enough: where the disk and the lane are one drive, a 50 GiB disk rewritten whole needs it at 1,149 MiB/s to keep these 30 s, more than one PM983 copies (about 840 MiB/s, exp50). At D = 2 (737 to 741 MiB/s on a PM983), such a save leaves only about 5 s of its 540 s alone (about 535 s, arithmetic; 536 to 539 s on a consumer MZVL2) and can miss 540 s when anything else uses that drive or link meanwhile; it is then retried (ADR 0025, *Caveat of D = 2*). Real content compresses 2.9 times (measured, ADR 0024) and the limit is then reading the disk at 320 MiB/s: 160 GiB.
- *A cold Start* writes the disk at 300 MiB/s (measured), so on a link that is not slower its caller's 300 s are 88 GiB, and 80 GiB leave 27 s for the rest. That is the most an operator may allow, for servers with 2.5 Gbit/s or more. A restore goes at the slower of the link and the server's own rate: on 1 Gbit/s the caller's 300 s, less 30 s for the rest, carry about 29 GiB that do not compress (270 s × 110 MiB/s, arithmetic), and a server that restores slower than its link carries less. On bm-c (`exp36` at `75144f8`, its object storage on the same drives, a background wipe running) a cold Start of 73 GiB of random data on an 80 GiB disk restored at 193 MiB/s: its caller got `502` at 300 s and the Sandbox was `Running` at 387 s; the slower restore is put down to the shared drives and the wipe, which were not measured apart (inferred). This bound is softer than the other: the Start goes on and the Sandbox runs, but its caller got `502`, an Execute or an SSH login that started it fails at 300 s too (Control's call to the node; `ortam-ssh` itself waits up to 330 s). It is no guarantee either way: a restore downloads whole objects, and one with a single chunk in use costs eight chunks (compaction keeps what is stored at about twice what is in use, ADR 0024).

So this is what can be promised of a disk today, and it is refused above that. Both bounds end when saves and Starts are bounded by progress. Nothing else in the path stops below 1 TiB (ADR 0024).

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

Before anything is done for it, a Start is refused when its vCPUs or memory are not positive, `disk_gib` is not 1 to 1,024, or the manifest it would restore is of a larger disk (the manifest is then opened as one of at most that size). A local disk that is larger is refused before the VM exists and stays the saved disk it is. The node does not repeat Control's policy (the catalog, 80 GiB): a newer Control may allow more during an upgrade, and a disk above it breaks nothing on the node. The same `(epoch, generation)` sent again with another size than the VM runs with is an error that does not count as "not started". One function, `LvmThin::grow_to_gib`, makes a disk at rest the size Control names, before the VM is launched: larger is an error, equal is nothing, smaller is `lvextend`, which cannot shrink. It commits the new size to LVM's metadata and then loads it into the kernel. A crash before the commit leaves the old size, and the next Start grows again. A crash between the two leaves a device that is smaller than LVM says: the function compares them, reloads (`lvchange --refresh`) and compares again. A saved disk that was grown for a Start that is refused before its VM exists is larger and has the same content: it still is the unwritten copy of its restore point. From the launch of the VM on, nothing is different from any other Start.

`disk_gib` is the size of the block device. `ortam-guest early` grows the filesystem online at every boot when it is smaller than its disk (the same code that grows a new Sandbox's from the base image). If that fails the Sandbox starts with the filesystem it has and the guest's journal says why: a Sandbox that does not start would be worse. The draft ADR 0025 (local disks) replaces the pool and keeps this one function's contract.

### 6. Capacity

Admission is unchanged (ADR 0021): the activation reserves `disk_gib`, all of it, from the moment Start commits. The background eviction aimed at room for a Start of the largest size; it aims at the operator's default disk now, because the largest anybody may ask for is not what the next Start needs.

### 7. CLI

`ortam create --disk <GiB>`, `ortam set <sandbox> [--size <size>] [--disk <GiB>] [--idle-stop <time>]` (at least one). `show` prints vCPUs, memory and disk. `set` exists for what PATCH changes; a `resize` command would be a second name for the same request.

## Measured

On fresh-2 (EPYC 8124P, 32 threads, the pool on one NVMe, RustFS on a RAID 1 over that one and a second), [`exp36-resize-fresh-2-abddc95`](../evidence/exp36-resize-fresh-2-abddc95.json) and [`exp36-resize-fresh-2-full-abddc95`](../evidence/exp36-resize-fresh-2-full-abddc95.json) (the same again without disk limits, and a full disk), `spike/exp36_resize.py`. Every check passes in both. The first run's numbers; in brackets the second's.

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

The zeroes of the new inode tables count as use for idle auto-stop (more than 1 MiB written a minute, [ADR 0019](0019-idle-means-no-activity.md)) until they are written, and are not stored by a save.

**Mutation tests**, by hand with a script that changes one line at a time: 60 changes to what decides sizes, disks, saves of them, promotes, the node's checks and the CLI. Two were caught by nothing at first and have a test each since.

## What is given up

- A change needs a Stop. Online change of memory, vCPUs or disk is not built.
- A disk never shrinks. A smaller one is a new Sandbox and a copy.
- A disk above 50 GiB (80 with the flag) waits for saves and Starts bounded by progress.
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
