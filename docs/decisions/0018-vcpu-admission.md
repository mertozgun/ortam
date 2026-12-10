# ADR 0018: vCPUs are admitted like memory

- **Status:** Accepted. Built; a lifecycle test on real PostgreSQL with fake nodes (`a_start_is_refused_above_the_vcpu_ratio_and_concurrent_starts_never_exceed_it` in `crates/control/tests/lifecycle.rs`); the guard and the reservation are mutation-checked. Not a bare-metal measurement: what the ratio costs was measured earlier (`exp13d`).
- **Date:** 2026-12-02

## Context

The contract discloses a ratio of vCPUs to hardware threads (2.0 by default, from 1.0 to 3.0), and nothing enforced it: a Start reserved memory and disk only. A server could be given any number of vCPUs.

## Decision

Each activation reserves its vCPUs (`activations.reserved_vcpus`). In the Start's transaction, which holds every node's row, the vCPUs of a node's open activations plus the new Sandbox's must not exceed `--vcpus-per-thread` times the hardware threads the node reports (`capacity::vcpu_limit`, rounded down).

- Placement skips a node that is over the limit, as it skips one without memory.
- When no node is left, the Start is refused with `503 insufficient_cpu_capacity` and each node's numbers (`threads`, `vcpus_per_thread`, `vcpu_limit`, `live_vcpus`, `need_vcpus`), the way a Start without memory is refused.
- Two Starts racing for the last vCPUs cannot both get them: the sum is read and the reservation written under the same node locks as memory and disk.
- A Stop gives the vCPUs back with the activation.

`--vcpus-per-thread` is a Control setting (default 2.0; values outside 1.0 to 3.0 are refused at startup). A change applies to Starts from then on; nothing running is stopped.

## Consequences

- A server with 16 threads carries at most 32 vCPUs of running Sandboxes at the default: 16 `small` or `medium`, or 8 `large` (sizes of [ADR 0027](0027-size-and-disk.md)).
- What a ratio means for a build is in the contract (`exp13d`: 1.65 times slower at 1.0, 3.17 times at 2.0, 4.73 times at 3.0, all VMs compiling at once).

## Open

- The limit counts vCPUs, not use. Per-Sandbox CPU ceilings and weights on the VM unit are a separate piece of work.
