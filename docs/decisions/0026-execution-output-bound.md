# ADR 0026: The node counts Execution output, so that it stays within a hard bound

- **Status:** Accepted. Built; unit tests in `crates/node/src/spool.rs` and `exec.rs`, mutation-checked. Run on bare metal at `42b0541` with `spike/exp34_output_bound.py` ([receipt](../evidence/exp34-output-bound-fresh-2-42b0541.json), and [the same load before](../evidence/exp34-output-bound-baseline-fresh-2-d2ade73.json)).
- **Date:** 2026-12-03
- **Builds on:** [ADR 0009](0009-versioned-packs-s3-manifests-recovery-outbox.md) (the outbox of completions).

## Context

What Executions print is kept on the server's system disk, beside the node's journals and, on a one-server install, PostgreSQL. Each Sandbox could hold 30 running Executions of 128 MiB and 512 MiB of ended ones, 4.25 GiB in all, and nothing bounded the node. A full system disk stops journals, SSH and Control, so one Sandbox could harm all.

The quota that there was could also delete output that was needed: that of an Execution being launched, and that of one whose end is `unknown` and which Control counts as running.

## Decision

`ortam-node` is the only writer below `<state dir>/output`. It counts what is there, takes room under one lock before it writes, and gives room back only after the files are gone and closed. At start it counts anew from the disk.

| Limit | Value |
|---|---|
| A Sandbox's own room (the floor) | 8 MiB |
| Room all Sandboxes share, for what they hold beyond the floor | 4 GiB |
| One Sandbox | 512 MiB and 100 Executions, running and ended |
| Sandboxes with output on one node | 256, or one per VM slot if there are more slots |
| One stream | 64 MiB |

The streams of a node with up to 256 VM slots are then at most `256 × 8 MiB + 4 GiB = 6 GiB`; each slot above 256 adds 8 MiB. An Execution's directory and small files (at most four at rest, two more while they are replaced) and the rounding of its streams up to blocks are under 32 KiB on ext4 with 4 KiB blocks, so 0.8 GiB more at the limit of 25,600 Executions. Nothing is reserved: an idle node uses nothing.

Output also leaves about 1 GiB of the disk it is on to everything else there: a write that would leave less is dropped and its stream cut. That is looked up before each write, so writes at the same moment can go a few MiB below.

- **A command never notices.** What has no room is read from the guest and dropped, and the stream is cut from there on: `stdout_truncated` or `stderr_truncated`. A cut stream takes no more when room comes back, so what is kept is the beginning without a hole. A write that fails cuts the stream in the same way; it used to end the Execution as `machine_lost`. The launch makes its small files before the guest is asked, and fails (`launch_failed`) when the disk cannot take those.
- **What may be evicted.** Only output of an Execution that has ended and whose completion Control has recorded. Whole Executions go, and an Execution whose end Control has recorded and whose output is gone answers `410 not_kept`.
- **Whose.** A Sandbox at its own limit evicts its own, the oldest first. When the shared room is used up, the Sandbox that holds the most gives way, the oldest first, if it holds more than the one that needs the room. Of that Sandbox, the newest ended outputs that together are within 8 MiB stay. Otherwise the Sandbox in need evicts its own. Running output is never evicted; when it fills the shared room, every other Sandbox still has its 8 MiB.
- **One output larger than the floor is not protected by it.** Output goes whole, so to protect it, up to 128 MiB per Sandbox would have to be pinned: about 35 Sandboxes that each printed that much once would use up the shared room until they are deleted. It goes only to a Sandbox that holds less.
- **More than 256 Sandboxes.** The output of the Sandbox whose last Execution ended first goes, if none of its Executions is unfinished or unreported. The floor holds for the Sandboxes that ran Executions last.
- **`unknown` Executions** end with their activation. When the VM of the activation no longer runs on the node, the node reports `machine_lost` for them; Control keeps the recorded outcome and stops counting them as running. Only then is their output evictable. Until now the only report was the one at a node restart.
- **A spool is removed at once for readers.** It is renamed away, then deleted when no read has it open. A read on the node gets all of a spool or `410`.

## Measured

On fresh-2 (32 threads, ext4 on NVMe), 270 Executions of nine Sandboxes printing 256 MiB each at the same time, three rounds:

| | Before | With the bound |
|---|---|---|
| Most disk space used | 21,158 MiB | 4,187 MiB (bound for ten Sandboxes: 4,207 MiB) |
| A small command in a tenth Sandbox meanwhile, median / 95th percentile / slowest | 0.12 / 4.1 / 5.8 s | 0.12 / 1.9 / 2.3 s |

Alone, the small command takes 0.12 s. The load still shows in the slowest ones: stream writes wait for the disk and for the CPU, as before.

The tenth Sandbox kept its 6 MiB that were within its floor, and lost an older output of 20 MiB beyond it.

## Alternatives

| Option | Bound | Why not |
|---|---|---|
| A filesystem of fixed size for output (a loop file, or a volume) | by the kernel | Takes its size from the disk for good; a loop device and a mount unit for `host-prepare`, `doctor` and upgrades; depends on the disk layout. It has no share per Sandbox, so the node still has to count |
| Project quotas on the host's filesystem | by the kernel | The root filesystem needs the `project` and `quota` features, which ext4 gets only while it is not mounted; differs on XFS. The node still evicts |
| **Counting in the node** | by the single writer | The bound is the code's: it holds as long as nothing else writes there |

## Limits of it

- The count is of one node. Two nodes on one host have a bound each.
- The bound is on file sizes and their rounding to blocks. A filesystem that allocates ahead of the end of a file, as XFS does, can use more for a while.
- The bound does not keep room free: when other things fill the disk, output is cut, and on a disk with no room at all launches fail.
- A Sandbox can have 100 Executions that Control has not recorded the end of only if answers to completions keep getting lost while launches go through. The next launch is then refused (`launch_failed`).
- A node restarted with fewer VM slots removes the output of what is then too many Sandboxes, except what Control has not recorded the end of; that goes when its room is needed.
- A node killed between a write that failed and the mark that the stream is cut does not know of it afterwards.
- The sizes are chosen, not derived. An operator cannot change them.
