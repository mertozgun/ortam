# ADR 0019: Idle means no activity, as the server measures it

- **Status:** Accepted. Built; the decision is a pure function under unit tests (`crates/control/src/idle.rs`, `crates/node/src/activity.rs`) and a lifecycle test on real PostgreSQL. **Measured on bare metal:** `spike/exp19_idle_signals.py` ([raw per-minute data](../evidence/exp19-idle-signals-572244b.json); with disk reads and local work, [`753d4e4`](../evidence/exp19-idle-signals-753d4e4.json)). Amended 2026-12-03: disk reads and writes count, and the node checks an idle Stop once more (see the end). Amended 2026-12-04: a heartbeat held up by another Sandbox's work is not use.
- **Date:** 2026-12-02
- **Changes:** Decision 4 of [ADR 0016](0016-capacity-eviction-idle-stop-disk-limits.md), which called a Sandbox idle when it had no open SSH session and no running Execution, whatever ran inside.

## Context

Under ADR 0016 an agent left running in a detached `tmux`, or a build started with `nohup`, was "idle", and the Sandbox was stopped under it. The only way around that was to turn idle auto-stop off for the Sandbox. A stop that kills work is worse than a Sandbox that runs too long: a missed stop costs money, a wrong stop costs work.

The question was whether the server can tell, from outside the VM, a Sandbox nobody uses from one that works with nobody connected.

## Measured

Six `small` Sandboxes (2 vCPU, 2 GiB) ran side by side for 30 minutes with no SSH session and no Execution. Every 10 s the host read, per Sandbox, the CPU time of the VM's systemd unit (`cpu.stat`), the bytes on its TAP interface, and the write counters of its disk. Per minute:

| Sandbox | CPU time, ms (min / median / max) | Network bytes, both directions (min / median / max) | Disk writes, KiB (median / max) |
|---|---|---|---|
| left alone (Ubuntu, `dockerd`, no container) | 247 / 271 / 322 | 0 / 0 / 70 | 0 / 168 |
| left alone with an idle PostgreSQL and an idle Redis container | 642 / 667 / 720 | 0 / 0 / 70 | 0 / 628 |
| a detached `tmux` with an idle shell and a `sleep` | 246 / 274 / 318 | 0 / 0 / 70 | 0 / 140 |
| agent loop: one HTTPS request held open 30 to 90 s, then 5 s of CPU work | 287 / 5279 / 10312 | 0 / 5689 / 10598 | 48 / 220 |
| agent loop: one HTTPS request every 5 minutes, no CPU work | 252 / 286 / 383 | 0 / 70 / 5482 | 0 / 204 |
| build loop (`make -j2` of zstd) | 115037 / 117075 / 118316 | 0 / 0 / 70 | 21568 / 27412 |

What it shows:

- **CPU** separates a build from everything else by a factor of 160, and an unused Sandbox stays under 0.8 s a minute also with idle services in it.
- **Network** separates a process that talks to an API from an unused Sandbox: an unused one sent at most one 70-byte packet a minute and received nothing; the quietest minute in which a request began or ended carried 292 bytes, a whole request 5,000 or more.
- **Neither sees a process that only waits.** In the minutes between two requests the slow agent looks exactly like the `tmux` with a `sleep`. No signal from outside the VM can tell them apart. What does tell them apart is time: the longest run of quiet minutes was 1 for the fast agent and 3 for the slow one.
- **Disk writes add nothing.** An unused Sandbox writes now and then (up to 628 KiB in a minute), and a guest that writes a lot also uses CPU. (Wrong for work that writes or reads with little CPU: see the amendment.)

## Decision

A running Sandbox is in use when any of these holds:

- it has an open SSH session or a running Execution (as before; these alone still keep it running);
- in the last minute its VM used **more than 3,000 ms of CPU time** (all vCPUs together), or its network interface carried **more than 256 bytes** (both directions together).

It is idle otherwise, and stopped once it has been idle for its `idle_stop_secs`.

**Where.** The node reads the two counters of every running VM with each heartbeat and reports what the VM did in the last minute (`last_minute` in its activation report). It decides nothing. Control compares the report with the two limits and, when it is over either, records the report as a sign of use, the same way it records one that shows an SSH session (`idle::report_shows_use`). The idle loop and the Stop's second look under the row lock are unchanged.

**Not knowing counts as use.** A node that has watched a VM for less than a minute (after a Start, or after the node restarted), or cannot read a counter, reports nothing for it, and Control then takes the Sandbox as in use. So the idle time of a Sandbox starts about two minutes after its Start: one minute the node cannot speak for, and one that still holds the end of the boot.

**The limits** are Control settings, the same for every Sandbox:

```
ortam-control ... --idle-busy-cpu-ms-per-min 3000 --idle-busy-net-bytes-per-min 256
```

| Limit | Highest unused minute measured | Lowest working minute measured |
|---|---|---|
| 3,000 ms CPU | 720 ms (4.2 times under) | 115,037 ms for the build (38 times over) |
| 256 bytes network | 70 bytes (3.7 times under) | 292 bytes for a request that began or ended |

Applied to the measured minutes, the limits call 0 of 90 unused minutes busy, 30 of 30 build minutes, 29 of 30 minutes of the fast agent and 13 of 30 of the slow one.

## What the default idle time should be

The limits decide whether a minute counts as use. `idle_stop_secs` decides how many quiet minutes in a row end a Sandbox, and that is what protects a process that waits. With the measured loops a Sandbox would have needed more than 3 quiet minutes to be stopped wrongly. Requests to model APIs can stay silent for up to about 10 minutes.

**Recommended default: 1800 s (30 minutes)**, three times the longest silence expected of a working agent. The default itself (`--idle-stop-default-secs`) is set elsewhere; this ADR only says what the signals support. A shorter default than 10 minutes would stop agents that wait for a slow answer.

## Consequences

- A build, a test run, a download or an agent that talks to an API keeps its Sandbox running with nobody connected.
- A Sandbox with a service that polls the network, or that uses more than 5% of one CPU while doing nothing useful, is never stopped for being idle. That costs money, not work. The limits can be raised.
- A process that neither computes nor talks for longer than `idle_stop_secs` (a `sleep 3600 && deploy`, an agent waiting for a person) is still stopped. Such a Sandbox needs a longer `idle_stop_secs` or `null`.
- The first minute after a Start, and after a node restart, counts as use.

## Amendment 2026-12-03: disk I/O, and the node's last word

Two holes were found in review. A job that works on local data with little CPU and no network (a SQLite writer, a reader that waits on the disk) was stopped as idle. And Control decided on a report up to 15 s old: work that began after it was stopped anyway.

**Measured** (`exp19` at [`753d4e4`](../evidence/exp19-idle-signals-753d4e4.json), 30 minutes, the six workloads above and three more, read and written bytes of the VM's disk per minute):

| Sandbox | CPU ms (median / max) | Disk read per minute (max) | Disk written per minute (median / max) |
|---|---|---|---|
| left alone | 337 / 373 | 1.0 MiB, once | 0 / 180 KiB |
| idle PostgreSQL and Redis | 651 / 734 | 1.1 MiB, once | 0 / 640 KiB |
| detached `tmux` | 296 / 320 | 1.1 MiB, once | 0 / 156 KiB |
| SQLite, a 1 KiB row committed every 0.5 s | 872 / 943 | 1.1 MiB, once | 8.0 / 8.1 MiB |
| the same in WAL mode, `synchronous=NORMAL` | 423 / 473 | 1.1 MiB, once | 0.99 / 2.2 MiB |
| a random 64 KiB `O_DIRECT` read every 20 ms | 1,686 / 1,821 | 182 MiB (median 181) | 0 / 188 KiB |

The one read of about 1 MiB came in every Sandbox around its fifth minute, at the server's first save of its disk, with no CPU in the guest: the host reads the volume when it first snapshots it (inferred from the timing; later saves read a few KiB or nothing). It is not the guest's.

- **Reads count.** The paced reader stays under the CPU limit (1.8 s a minute) and sends nothing: without its reads it is the same as an unused Sandbox for all 30 minutes.
- **Writes count.** The SQLite writer stays under 1 s of CPU a minute and sends nothing. Unused Sandboxes wrote at most 640 KiB in a minute.
- **The limits are 4 MiB read and 1 MiB written a minute** (`--idle-busy-disk-read-bytes-per-min 4194304`, `--idle-busy-disk-written-bytes-per-min 1048576`). Reads get the higher one because the host's own read at the first save (1.1 MiB) must not count as use. The reader is 45 times over it. Writes: the WAL writer writes about 1.0 MiB in most minutes and more when a save syncs the guest; at 1 MiB its longest quiet run is 4 minutes, at 2 MiB 12, at 4 MiB it looks unused throughout. It is at the edge: a writer a little slower looks unused, like a process that waits. So does work below an unused Sandbox's background (a log line, a few small commits a minute).

**Decision.**

- The node reports the bytes its VM read from and wrote to its thin volume (`/sys/block/dm-N/stat`, the counters the autosave skip reads; discards are not writes) with CPU and network, and Control counts a minute over any of the four limits as use.
- An idle Stop is conditional. Control sends the limits and, on its own clock, when the report it decided on came in and when it decided. The node, under the Sandbox lock, refuses it when an Execution runs, an SSH session is open or the sessions are not known, the guest does not sync, the minute up to now (read without changing the heartbeats' readings) shows use or cannot be read, or it comes more than 45 s after the report (its one-minute reading would no longer hold all that followed) or 10 s after the decision (Control's clock, bounded from above by the node from its heartbeat answers). After journaling Stopping it looks once more (logins it handed over in the last minute, open sessions, a guest sync, the VM's last minute, the time) and only then stops the VM; once Stopping is journaled it hands over no SSH login, so a login and an idle Stop never both go ahead. A refused Stop is undone by Control at once: the Sandbox is `Running`, counted as used now, with its save status, and the Final upload's allocations are let go. A refusal says that the VM runs. When no VM of the Sandbox runs on the node, the node says that instead, and the Sandbox stays `Stopping` until the node's heartbeats say what became of the VM. A journal left at `Running` by a write that failed is settled with the next heartbeat after it can be written, once no process of the VM is left.
- A heartbeat puts a `Stopping` Sandbox back to `Running` only on reports the node put together more than 15 s after the Stop began (their Control time, `unwritten_at`), so a delayed report from before the Stop reached the node cannot.

**Left open.** A job that starts in the milliseconds between the node's last reading and the VM's stop is stopped. A job below the limits is not seen.

## Amendment 2026-12-04: a held-up heartbeat is not use

**Found.** In `exp33` (28 runs on lab-2), Sandboxes left alone were counted as used 8 times although their own counters showed an unused VM (CPU 200 to 400 ms a minute, no network, no disk). 7 of the 8 came within 6 s of another Sandbox's Start, Stop or Delete on the same node.

**Cause.** The heartbeat read the VMs' counters first, then measured the thin pool under the pool's lock, which another Sandbox's Start, Stop, Delete or save comparison holds for up to tens of seconds (`exp33`: an autosave waited 45.8 s for it). A report that took more than 5 s to put together then said nothing about any VM's last minute, and readings more than 30 s apart started every VM's readings over, so for a minute no VM's last minute was known. Not knowing counts as use, so every Sandbox on the node counted as used. `exp35` holds the pool's lock for 45 s on a node with two unused Sandboxes: on `main` Control recorded a new use of each 25 times (sampled once a second; the burst of heartbeats right after the lock counts as fewer), from the moment the lock was let go until a minute later, while each used about 290 ms of CPU a minute ([receipt](../evidence/exp35-idle-heartbeat-stall-main-lab1-92f73bf.json)).

**Decision.**

- The heartbeat measures the pool (the volume group, [ADR 0025](0025-local-disks-and-captures.md)) first and then, right before the report goes out, each VM's counters and the open SSH sessions side by side. A VM's reading older than 5 s when the report goes out is dropped for that VM alone.
- A gap between two readings no longer starts the readings over. The counters only grow, so the reading after the gap holds what the VM did in it; for up to a minute after a gap, the reported span can be up to a minute plus that gap. That is more rather than less: a Sandbox that does a little in the background (an idle database writes up to 640 KiB a minute) may count as used for that minute, never a busy one as unused.
- What stays unknown, and so use, is a VM's own: watched for less than a minute, a counter it cannot read, counters that went back, a run that changed.
- A held-up heartbeat used to count as use of every Sandbox, and that also covered a use that ended while the node did not report. Such a use now counts on its own. Control keeps, per Sandbox, whether an SSH session may be open: the last report showed one, could not tell which were open, had no Control time, or was put together less than 15 s (of Control's time) after the last login, whose answer may not have reached the node yet. The node counts a login it handed to `ortam-ssh` in the last 15 s as an open session too, until `ortam-ssh` lists it. While a session may be open the Sandbox is not stopped, and the first report that shows none counts as use. An Execution counts as use until it ends (when Control records its end), not until the last report that showed it.

With this, the same `exp35` run counts no use of either Sandbox ([receipt](../evidence/exp35-idle-heartbeat-stall-fix-lab1-7983ff6.json)). Neither run saw a use while a third Sandbox was started, stopped and deleted: on lab-1 those took at most 7 s and held the lock too briefly. The lifecycle tests cover the per-Sandbox rules (`one_vms_unknown_minute_keeps_its_own_sandbox_running_and_no_other`, `a_use_that_ends_while_the_node_does_not_report_counts_until_its_end_is_known`).

**Left open.** An SSH login whose answer reaches the node more than 15 s after Control recorded it, followed by a held-up heartbeat longer than the idle time during which its session both opens and ends, can still shorten the idle time after that session; a session that is open is never stopped (the node asks `ortam-ssh` before every idle Stop).

**Not changed.** A node that cannot ask `ortam-ssh` which sessions are open (`ssh_sessions_unknown`) still counts as use for every Sandbox on it: then no Sandbox's sessions are known. `exp33` does not show it happening.

## Open

- **Measured on one size.** All six Sandboxes were `small`. A VM with more vCPUs may idle higher; the 4-fold margin under the CPU limit is the room for that, and it was not measured.
- **One run of 30 minutes on one host.** Rare periodic work in an unused guest (a weekly timer, a log rotation) was not seen. It would be a missed stop for that minute, not a wrong one.
- **A person waiting is not seen.** A Sandbox whose agent waits for a human looks unused, and is. Whether that is wanted depends on the product; today it stops after `idle_stop_secs`.
