# ADR 0024: The stored format: compressed chunks, a versioned binary manifest, links for what was sealed

- **Status:** Accepted. Built; unit, property and mutation tests, lifecycle tests on real PostgreSQL with fake nodes, and runs on bare metal: see Measured.
- **Date:** 2026-12-03
- **Replaces:** the fixed-length chunks and the JSON manifest of [ADR 0009](0009-versioned-packs-s3-manifests-recovery-outbox.md) and [ADR 0010](0010-linear-restore-stop-vms-presigned-uploads.md), and the full-save rule of [ADR 0013](0013-periodic-autosave.md) point 8. No data in the old format exists, so nothing reads it.

## Context

What a release writes to object storage must stay readable, so the format of the first release is a one-way door. Before it, a chunk was always 1 MiB plus a 16-byte tag, and real disk content compresses to 26 to 40% of its size. The manifest was JSON with a fixed cap of 16 MiB and no version. It named its base image by version only. And three paths had sizes they could run into on a large or fragmented disk: a Start carried one download link for every object of every pack in one 32 MiB request, a manifest referred to any number of packs, and compaction uploaded the whole disk again in one autosave.

## Decision

### Chunks

A slot is 1 MiB of the disk. A slot that is all zeros is not stored. Any other slot becomes one chunk: compressed with zstd, or kept raw when that is not smaller, then sealed with AES-256-GCM under the key of its pack.

- **Additional data** authenticated with a chunk: `"ortam:chunk:"`, the pack id (16 bytes), the chunk number (u32), the slot (u32), the codec (u8: 0 raw, 1 zstd) and the raw length (u32, 1,048,576). All integers in the format are big-endian.
- **Nonce** (12 bytes): 8 random bytes, drawn anew for every upload and stored in the manifest, then the chunk number. Control makes a new random key for every pack it allocates and hands it out in one request. Within an upload one object owns the key and the counter, so a chunk number is sealed once, and sealed bytes are only ever sent again, never sealed again. A request that is executed twice, or after it was cancelled, draws another prefix: the same (key, nonce) then occurs with a probability of about `n² / 2^65` for `n` executions with one key. None of this depends on a chunk's length; a message has at most 2^20 bytes, far below GCM's limit, and at most 2^32 are sealed under one key.
- **Decoding is bounded.** A chunk is authenticated first. A raw payload must be exactly 1 MiB. A zstd payload must be exactly one frame of RFC 8878 (by its magic number, and zstd is built without the decoders of older formats) and shorter than 1 MiB, and is decompressed in one call into a buffer of 1 MiB that must come out exactly full. No length in the data decides an allocation or a write.
- **Slot in the additional data.** Control and the manifest already tie a chunk to its slot; with the slot authenticated, a mistake in either makes a restore fail instead of writing a block to the wrong place.
- **zstd level 1.** Measured below: level 3 stores 5 to 10% less for 1.5 to 1.8 times the CPU time.

### Objects

A pack's chunks are stored in order, a fixed number to an object (the last object can have fewer), one after the other with nothing in between. The number is the pack's own: Control chooses it when it allocates the pack (8 for every pack now, `DEFAULT_CHUNKS_PER_OBJECT`), the node seals by it, and the pack's entry in every manifest records it, 1 to 32; whatever reads, restores, checks or collects a pack takes it from there (see [Object size](#object-size)). An object of `k` chunks has 17 to `k` × 1,048,592 bytes (8,388,736 at 8), and object `i` of a pack is stored at `<the pack's prefix>/<i, 16 hex digits>`. Objects are created once and never changed. The manifest has offset and length of every chunk, and each chunk authenticates itself, so a later version can read ranges of an object; nothing does now.

### Links

- **A node seals first, then asks.** The length of an object is known once it is sealed. The node asks for links for as many consecutive objects as it has on their way (8 of 8 chunks) with their lengths (`POST /internal/v1/uploads/presign-batch`); Control signs one create-only PUT link per length, for the key it derives from its own records. Stop, Snapshot and Promote no longer carry upload links.
- **What a hostile node can make Control sign:** links to at most `max_objects` distinct keys under the pack's own prefix (the disk's size in objects), each for a length an object of the pack can have, as many per request as a save of the pack has objects on their way (8 at 8 chunks), only while the allocation is open; and a manifest link of at most what the Sandbox's disk can need. Several links for one key are possible, but only one upload can create it. In bytes that is what it was before: the disk's size plus tags per allocation.
- **A restore asks as it goes** (`POST /internal/v1/restores/presign-objects`, 32 objects per request). Start carries the manifest's link and key and the keys of its packs. Control signs an object only while the activation of that Start is open on the node that asks, for the same epoch and generation, when the Sandbox is not ahead of storage, and only of a pack the restore point refers to. So a restore may take longer than a link lives, and what a Start carries does not grow with the disk.
- **Round trips.** A save of `n` objects of 8 chunks makes `⌈n / 8⌉` requests and one for the manifest: one per 64 MiB of changed disk, two for a small save (as before). A restore makes `⌈n / 32⌉`. A request that fails in transit or with a `5xx` is repeated with waits of up to 10 s: by a save of any kind (autosave, Snapshot, Stop, stopped disk, Promote; one code path) until it stalls or reaches its hour ([ADR 0027](0027-size-and-disk.md)), and by a Start for as long as it goes on. A refusal (`4xx`) is final, and an operation that a restore fence or a new epoch has overtaken stops asking, because the fence waits for the Sandbox's lock. A node that is `unreachable` gets `503`, one that is fenced `403`. What was uploaded is not uploaded again, and what was sealed is kept until it is. Those bounds hold for the whole upload. The process of Control that asked for a save is the only one that commits it: one that was cut off for less than `--node-timeout-secs` (60 s by default) does, as Control writes a save off once its server is `unreachable`; after a restart nobody does, so a save ends as failed when the connection of its Control closes (keepalive probes notice a Control host that is gone within about four minutes), and an autosave or Snapshot that had already finished stays pending. Finishing would serve nothing, and a Stop or Promote holds the Sandbox's lock (before, a Stop in that case made an uncommitted upload "last saved", and the next save was a full one). If Control does not come back within the stall bound (150 s with nothing moved), or writes the save off first, the save fails. Each of these ends is clean: no commit, the capture closed, the disk and the node's record of the last and the pending save as they were, the next save incremental. An autosave holds its place among its server's `--autosave-max-per-node` no longer than its hour and the 30 s it then has to let go, and 150 s once it stalls, unless a read or write of it is stuck in a drive: then until the drive answers ([ADR 0025](0025-local-disks-and-captures.md), point 7). An operation that ended is refused (`403`) also to a node that is `unreachable`, so that its node does not wait for it.
- **An error ends it.** When an upload or a request fails, the other uploads are aborted. When an object of a restore fails, the other downloads are, and writes under way are waited for, so nothing is written after a restore returned.
- **Memory.** A save or a restore has 64 chunks' worth of objects on their way at once (`CHUNKS_IN_FLIGHT`), whatever the object size: 8 objects of 8 chunks. A save of such a pack has at most 8 objects being uploaded, 8 waiting for a link or a turn, one in the channel and one handed on, and the reader keeps a buffer for the next: 152 MiB when nothing compresses (144 MiB before). A restore counts each object as its pack's chunks per object, so whatever packs a disk has it holds at most 64 chunks' worth of objects and 2 MiB of buffers for each (80 MiB with objects of 8 chunks), the manifest, and a list of the objects to fetch (at 1 TiB about 60 MiB, or about 130 MiB when every chunk is alone in its object, calculated). What the process takes in all is in the measurements below; the allocator keeps more than is in use.
- **CPU.** At most a quarter of the server's threads compress and seal chunks at a time in one node process, whatever the number of saves; a save's manifest, at most 18 MB, is compressed and sealed beside them. `nice` would not help the Sandboxes: the node and the virtual machines are in different slices, which share the CPU half and half when there is none to spare.

### Manifest

```text
object  magic "ORTAMMAN" | format version u16 = 1 | nonce [12] | sealed body
body    codec u8 | table length u32 | encoded table
table   slot bytes u32 = 1048576 | base SHA-256 [32] | base version length u8 | base version
        | slot count u32 | pack count u32
        | per pack, ids ascending: id [16] | nonce prefix [8] | chunks per object u8 (1 to 32)
          | stored bytes u64
        | per slot: 0 base, 1 zeros, 2 raw chunk, 3 zstd chunk
        | per chunk, in slot order: pack u32 | chunk number u32 | offset u32 | length u32
```

- **Sealed** with AES-256-GCM under the manifest's own key and a random nonce. Additional data: `"ortam:manifest:"`, the header (magic, version, nonce), the manifest's id, the base image's SHA-256 and its version. The table names the base too, so the base is authenticated by what is checked and by what is stored.
- **One encoding.** A table is accepted only if encoding what it says gives the same bytes: packs ascending and all used; every slot exactly one kind; lengths a chunk of that codec can have; no chunk in two slots; each pack of 1 to 32 chunks per object; within an object (of its pack's chunks per object), chunks follow each other exactly, and a chunk no slot refers to any more leaves a gap it can have had. Slots cannot be listed twice, be missing or lie outside the disk, and no field is optional. The encoded form of the table is not unique (another zstd version may compress differently); it is authenticated and bounded.
- **Bounded.** The reader knows the disk's size (Control) or the largest disk (a node) and refuses a longer object, a longer table, a larger slot count or more packs before it allocates for them.
- **No parent.** Every manifest is complete.
- **Versions.** The one version field is how a later release changes the format, adds recovery without the database (which needs key envelopes, heads and tombstones that do not exist), larger slots or disks, or another codec. A reader refuses a version it does not know.
- **The base image.** Control sends the registered SHA-256 with every Stop, Snapshot, Promote and Start. A node compares a disk with the base only when its copy is recorded under that hash, and a Start refuses a manifest of another base and a local base recorded under another hash before it restores onto it.

### Compaction

Saves build on each other, so a pack stays referenced while one of its chunks is in use. Instead of one full save when the packs hold too much, each save moves some chunks of old packs into its own pack (`crates/storage/src/compact.rs`), decided from the previous manifest alone:

- **Packs.** From 192 packs on, each save folds up to 8 small packs of similar size into its own, at most 256 slots: the first run of packs, smallest first, in which each is no larger than those before it together. So a chunk is folded again only into a pack that is larger in proportion (6,000 saves of one slot each fold fewer than 18,000 slots in all, tested), and packs larger than that are left alone. The format's limit is 1,024 packs, which a disk reaches only with more than 192 packs of over 128 slots each, and then a save folds the smallest pack whatever its size. Control refuses a manifest with more.
- **Dead bytes.** While the packs hold more than twice the bytes in use, a save empties the packs that release the most dead bytes per slot moved, up to as many slots as it found changed (or 64). This is optional: it comes after everything else, and 30 s later the save reads no more for it (what it has read is still stored: at most the 64 slots, or as many as it found changed). A pack that is emptied in part is the first to be emptied further.
- A save that found nothing changed moves nothing.

As long as saves have the time to do it, the packs hold about twice the bytes in use, and at most a disk's worth of dead bytes beyond that when the content in use compresses far better than what it replaced. A disk that changes faster than a save can move data in 30 s holds more until it changes less. Nothing is uploaded whole, so the size of a disk no longer decides whether compaction can finish.

### What Control checks before it commits

1. The objects under the pack's prefix: exactly those expected, each with the reported size, which its number of chunks allows, and with the reported MD5 as ETag or the reported SHA-256.
2. The manifest: size, SHA-256, authenticity, base image, every rule of the table, no larger than the Sandbox's disk and no smaller than it was in the predecessor, also when nothing is inherited (for a Promote, no smaller than the quarantined disk).
3. The new pack's chunks in the manifest are all its chunks and fill its objects exactly.
4. Every other chunk is in the same slot, with the same pack entry and place, as in the manifest the save was to build on. By induction each committed reference was covered by point 3 when its pack was committed.

Control does not open chunks: that would double the traffic and put every node's decompression on it. A commit proves that what is stored is what the node sealed, not that the node sealed what the disk held.

### What sizes reveal

Whoever can list the bucket sees the size of every object: how well its blocks (eight now) compress together, and of a manifest roughly how many slots are written. Content of the attacker's choosing next to a secret in one 1 MiB block could reveal something about the secret through its size, to someone who can both write in the Sandbox and list the bucket. Before, every full object had the same size. `uploaded_bytes` shows the size of a save's pack to the Sandbox's organization.

### Accounting

`autosave` shows `changed_bytes`, the disk bytes the save found changed, in whole 1 MiB blocks and zeroed ones included, and `uploaded_bytes`, what it stored; `delta_bytes` is gone. A Snapshot's `disk_bytes` stays the size of the disk. `packs.packed_bytes` is what a pack's objects take. `packs.object_digests`, which nothing read, and `restore_points.data_chunks` are gone.

## Sizes and limits

| Disk, fully written | Objects | Table | Manifest object | Requests: save / restore |
|---|---|---|---|---|
| 20 GiB | 2,560 | 348 KB | about 0.17 MB | 321 / 80 |
| 80 GiB | 10,240 | 1.4 MB | about 0.7 MB | 1,281 / 320 |
| 200 GiB | 25,600 | 3.5 MB | about 1.8 MB | 3,201 / 800 |
| 1 TiB (the largest) | 131,072 | 17.9 MB | 10.0 MB (random lengths, 1,024 packs) | 16,385 / 4,096 |

The table is for objects of 8 chunks. Every chunk alone in its object, the worst a disk can come to, is 8 times the objects and requests of a restore and not a larger manifest.

What one request carries at the cap: Start 1,024 pack keys (under 256 KiB, tested); a link request or answer 8 or 32 links. Before, a Start carried about 600 bytes per object and 250 per pack: 3 MB for an unfragmented 20 GiB disk with twice its data stored and 31 MB for 200 GiB, so the 32 MiB limit was reached at about 210 GiB; with every slot in a pack of its own at about 38 GiB, after which the Sandbox could never start cold.

The largest disk the whole path supports is 1 TiB. It is tested at the cap in parts: the manifest (encoded, sealed, opened, checked), the pack limit (a restore point of 1,024 packs, a cold Start from it and saves on it, on real PostgreSQL with fake nodes), the bounds of requests. A save or restore of 1 TiB of data was not run. What remains is throughput, not a size: a save is bounded by its progress and an hour on the node from when it was asked for, which bounds what one save can move; a Start is bounded by its progress, not by time ([ADR 0027](0027-size-and-disk.md)); at the measured 300 MiB/s of disk a restore moves about 18 GiB a minute, less on a slower link or disk; slots of zeros count, they are written.

## Object size

Each pack records how many chunks its objects hold, so the number can change for new packs without a second format: packs of any size in the bound are read the same way, and a disk's manifest can refer to packs of different sizes. Control sets it for every new pack from one default: 8 (decided after exp47, 2026-12-09). Larger objects make fewer objects and requests (over exp33's real-use saves an estimated 34,902 pack objects at 8 chunks per object, 17,551 at 16, 8,883 at 32), but a save holds every object it seals until it is stored, so at one memory budget larger objects mean fewer on their way, and one PUT stream is slower than the link: from a server on a 1 Gbit/s link 24 ms from Hetzner Object Storage, with 64 chunks on their way, objects of 8 chunks 8 at once moved 108 MiB/s (the link's speed), of 16 chunks 4 at once 104 MiB/s (about 26 MiB/s a stream: a body is hashed before it is sent, 20 ms per 16 MiB, while its stream sends nothing, which 8 streams on a full link hide and 4 do not; inferred) and of 32 chunks 2 at once 84 MiB/s. Objects of 16 chunks match 8 only with 8 on their way, twice the memory (304 MiB per upload, about 4.2 GiB per server at worst, against 152 MiB and 2.1 GiB). At 8 a 50 GiB first save that does not compress takes about 474 s of its 540 ([`exp47-pack-size`](../evidence/exp47-pack-size-2026-12-09.json); measured, the times computed). Larger objects also read more on a restore (medians over its saves of 1.12 to 1.13, 1.22 to 1.24 and 1.34 to 1.38 times the bytes in use of a modelled developer's working set at 8, 16 and 32; p90 up to 1.15, 1.27 and 1.45). Because each pack records its number, a later default changes nothing that reads packs. The bound is 32: an object of 32 raw chunks (33,554,944 bytes) is well within what one GET reads (64 MiB). A sealed object is held whole until it is stored (its link signs its length, the node reports its SHA-256 and MD5), so a save has `CHUNKS_IN_FLIGHT / k` objects of `k` chunks on their way and asks for that many links at once, which keeps the bytes in flight and the link requests per byte the same at any size; Control signs at most that many per request for the pack. A restore and Control's checks count every object in chunks of its pack's size: 64 chunks' worth on their way for a restore, 128 for all of Control's downloads (96 for background saves'), at least one object each.

Rejected: objects filled to a byte size (up to `k` × 1,048,592 bytes, an object index in each chunk record). Over exp33's real-use saves they make fewer objects on compressible data than a fixed number of chunks (2,651 to 2,715 against 8,883 at 32 chunks; [`exp47-pack-size`](../evidence/exp47-pack-size-2026-12-09.json)), at the cost of object boundaries in the manifest, other checks in Control and an uploader that asks for links by bytes.

## Measured

On lab-2 (EPYC 7232P, 16 threads, kernel `6.8.0-151`), [`exp31-stored-format-lab2.json`](../evidence/exp31-stored-format-lab2.json), `spike/exp31_stored_format.sh`. Content: an Ubuntu 24.04 root, what `apt` adds for a developer (compilers, PostgreSQL, Go, Node), the `node_modules` of a web application, the unpacked layers of four Docker images, a debug `target` directory of this repository; each as an ext4 image, and all together.

| Content | MiB that are not zeros | Ratio, level 1 | Ratio, level 3 | Compress, CPU s per GiB, level 1 | level 3 | Decompress, CPU s per GiB | Chunks stored raw |
|---|---|---|---|---|---|---|---|
| Ubuntu root | 157 | 2.52 | 2.66 | 1.69 | 2.84 | 0.59 | 6% |
| `apt` | 1,890 | 2.54 | 2.69 | 2.16 | 3.51 | 0.77 | 11% |
| `node_modules` | 1,198 | 2.73 | 2.86 | 1.93 | 3.03 | 0.67 | 13% |
| Docker layers | 2,944 | 2.91 | 3.24 | 2.61 | 4.31 | 0.95 | 0% |
| Rust `target` | 2,381 | 3.79 | 4.10 | 2.45 | 3.68 | 0.96 | 0% |
| All together | 11,374 | 2.92 | 3.17 | 2.49 | 4.38 | 0.90 | 3% |

Sealing 1 GiB costs 0.35 s of CPU time uncompressed, and about a third of that after compression.

Save and cold restore of a pack through links, against RustFS on the same host (two runs each, the range when they differ). The manifest is sealed but not uploaded or fetched: one request and at most 82 KB more. "Before" is `bdb7093`.

| | 2 GiB before | 2 GiB after | 10 GiB before | 10 GiB after |
|---|---|---|---|---|
| Stored | 2,048 MiB | 959 MiB | 10,240 MiB | 3,575 MiB |
| Save, wall | 6.4 to 6.6 s | 6.3 to 6.4 s | 33.4 to 36.0 s | 29.0 to 29.1 s |
| Save, CPU of the whole process | 13.0 to 13.1 s | 12.0 to 12.1 s | 64.5 to 65.9 s | 52.0 to 52.6 s |
| Save, requests for links | 1 | 32 | 9 | 160 |
| Save, peak memory | 151 MiB | 159 to 168 MiB | 160 MiB | 167 to 168 MiB |
| Cold restore, wall | 7.5 s | 6.9 s | 35.1 to 35.5 s | 33.2 to 33.3 s |
| Cold restore, CPU | 9.8 to 9.9 s | 10.7 to 10.8 s | 46.0 to 46.4 s | 50.4 to 51.3 s |
| Cold restore, peak memory | 198 to 205 MiB | 179 to 289 MiB | 209 to 212 MiB | 222 to 225 MiB |

The save is bound by reading the image (one thread, 320 to 350 MiB/s here), the restore by writing the thin volume (about 300 MiB/s of disk); neither by the local store. On a link slower than that, the time falls with the bytes (not measured: a save of the 10 GiB moves 2.9 times fewer). CPU time of a save goes down although it compresses, because SHA-256 and MD5 of every stored byte and the kernel's network path cost more than zstd level 1 saves them: the neighbours pay no more than before, and at most a quarter of the threads at a time for compressing and sealing. A restore costs 10% more CPU.

The whole path on bare metal, lab-2, at `c494af5`: [`exp14`](../evidence/exp14-c494af5-lab2.json) passes all 15 gates and [`exp16`](../evidence/exp16-restore-drill-c494af5-lab2.json), the restore drill, passes. A cold Start that restores a 512 MiB delta took 3.7 s (gate `14C`; 3.3 s before, at `572244b`), the restore after 2 GiB were written 11.1 s (gate `14K`; 11.5 s before, at `9d7bd06`). The first autosave of a Sandbox had 44 MiB changed and uploaded 1.4 MB; 512 MiB of random bytes were saved at 292 MiB/s (gate `14F`).

**Mutation tests**, run by hand with a script that changes one line at a time: 59 changes to `crates/storage` (additional data, nonces, every rule of the table, bounds, compaction, links, Control's checks) and, after review changed some of that code, 22 more; 8 to the node's retry and deadline (none, after a refusal, past a fence, past the deadline, an upload nobody waits for), all caught; 14 to Control (the limits of signing, the authorization of restore links, what it passes to the checks). Three changes to `crates/storage` were first caught by nothing and now have a test each. Two of Control's are caught by nothing because another check refuses the same: the largest disk is checked again in the commit, and an open activation has the Sandbox's epoch and generation.

## Rejected

| Alternative | Why not |
|---|---|
| Objects of one fixed length, filled with the chunk stream or padded, so that links can be signed ahead | A chunk would lie in two objects, or a pack would waste up to a chunk per object |
| Links without a length, or a POST policy with a length range | Nothing bounds the body; no `If-None-Match` with a POST policy |
| Several links per object, one per size class | Padding, more links, and still not the length that was sealed |
| A nonce from the chunk number alone, with a durable record of keys that were used | State that has to survive a node's restart, to prevent what a random prefix makes improbable |
| An object table with the lengths of all eight chunks, offsets implied | Carries the lengths of dead chunks; the place per slot is what a ranged read needs |
| A table sorted by column, or without compression | 1.2 to 1.6 times smaller for a second layout; 2.1 times larger |
| The base image in the clear header | Nothing reads it before it has the key, and it would show which Sandbox is on which base |
| Offsets of every object in PostgreSQL | 131,072 entries for a 1 TiB disk, for what the predecessor's manifest proves |
| Control opens every chunk before it commits | Above |
| A full save when there is too much dead data | Cannot finish on a large disk; never ran at Stop or Snapshot |
| Signing every link of a restore at Start, with a larger request limit | A limit again, and links that expire during a long restore |

## What is given up

- **A save needs Control every 64 MiB** instead of every 1 GiB, and a restore needs it at all. A node that has lost Control does not finish a save on its own any more: it waits. Gate `14F` of `exp14` checked the old behaviour: it killed Control and required the node to finish the save with Control gone. The gate now starts Control again right after it is killed and requires the same of the node then; its assertions are the same.
- **A hostile node can keep dead data referenced**, up to 1,024 packs of the disk's size per Sandbox: compaction is its own work. Before, Control ended this with a full autosave. It costs the operator storage and reaches no other Sandbox.
- **A save that lost its local baseline is still whole**: it compares with the base image and stores everything that differs.
- **Compaction in a clone** stores again what the Snapshot keeps too, and replaced packs wait for GC (about a week with the reference backup schedule).
- **A slot that is half zeros** is one chunk; discarded ranges smaller than 1 MiB are stored as the zeros they read as, which compress away.

## Falsification trigger and cheapest test

- **Falsifier:** a manifest table that is accepted and does not encode to the same bytes; a chunk that opens to other than 1 MiB or under another pack, number, slot or codec; a committed restore point whose restore fails for a missing or misplaced chunk; a Start on another base image than its manifest names; a disk of at most 1 TiB that cannot start cold because of its size in requests.
- **Test:** `cargo test -p ortam-storage` (under a minute), and `exp14` gates `14C` and `14K` for a save and a cold restore on bare metal.
