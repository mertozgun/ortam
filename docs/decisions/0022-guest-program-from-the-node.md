# ADR 0022: The guest program comes from the node at every Start

- **Status:** Accepted. Built; unit tests in `crates/node/src/guest.rs`, `vm.rs` and the VM unit's golden file, mutation-checked. **Run on bare metal:** `spike/exp14_vertical_slice_2node.py` gate `14H`, latest at `6b5a213` on lab-2 ([receipt](../evidence/exp14-6b5a213-lab2.json), all 15 gates pass) and first at `79f8b9d` on lab-1 ([receipt](../evidence/exp14-79f8b9d.json)). Boot time with `spike/exp18_boot_time.py` (below).
- **Date:** 2026-12-02
- **Changed by:** [ADR 0023](0023-base-image-contract.md): the disk is found by its serial and no longer as `/dev/vdc`, the mount is not in `/etc/fstab`, and the program is statically linked.
- **Builds on:** [ADR 0017](0017-kernel-artifact.md) (a read-only disk that comes with each Start, not with the Sandbox's disk), [ADR 0020](0020-host-privilege-model.md) (the VM's jail).

## Context

`ortam-guest`, the program in every Sandbox that runs Executions and SSH channels for the node, was installed in the base image. A fix to it needed a new base image, and a Sandbox never changes base: existing Sandboxes kept the guest they were created with for good. The base image's version also depended on how this repository's Rust code was built (the same source built with `-p ortam-guest` gave another binary than with `--workspace`).

## Decision

Each node delivers its own `ortam-guest` to every VM it starts, on a read-only disk, the way the kernel's modules come (ADR 0017).

- The node is installed with an `ortam-guest` binary: `--guest-bin`, by default `ortam-guest` next to `ortam-node`. At startup it reads it, refuses a file without an ELF header, and makes `<state dir>/guest/ortam-guest.img`: a filesystem that holds `/ortam-guest` (root, `0755`), made with `mke2fs -d` from the host's e2fsprogs without the host's `/etc/mke2fs.conf` (so an ext2 filesystem with e2fsprogs' built-in features only, which the guest kernel's ext4 driver mounts whatever the host's defaults), written under another name and renamed over the last image when complete. The image is `0644` in a `0755` directory whatever the node's umask, because each VM's user reads it. The node logs the program's SHA-256. Anything else an earlier node left in the directory is removed first; a node that cannot make the image does not start.
- Every VM attaches the image read-only as its third disk (`/dev/vdc`), in the same disk rate limit group as the other two; the VM's unit binds it into the jail read-only like the kernel and the modules image.
- The base image has no `ortam-guest`. Its `/etc/fstab` mounts `/dev/vdc` at `/run/ortam-guest` (`ro,nosuid,nodev`), and `ortam-guest.service` requires that mount and runs `/run/ortam-guest/ortam-guest`. `images/build-base.sh` no longer takes a guest binary, and the manifest no longer names one.

So an upgrade of `ortam-node` with its `ortam-guest` gives every Sandbox the new guest at its next Start on that server. A running VM keeps the image it booted: its unit's bind and Cloud Hypervisor's open file hold the old file after the restarted node renamed a new one over it.

### Where the guest could have come from

| Option | Upgrade | What it adds | Checked by |
|---|---|---|---|
| In the base image (before) | only for new Sandboxes, on a new base | nothing | the base image's hash |
| In the kernel artifact | a new kernel artifact per release, registered and moved by the operator; the kernel would no longer be "built once, kept across releases" (ADR 0017) | nothing new, but ties two release cycles together | the kernel's registered hash |
| A third registered artifact kind | `guest add`, `default`, `move` per release; a node could run a guest of another release than its own | a kind, defaults, moves, GC | its registered hash |
| **Built by the node from the binary it is installed with** | upgrading the node is the whole step | one small module and `mke2fs` at startup | nothing at runtime: the node hashes the program at startup and logs it; `exp14` compares that hash with the one inside the guest |
| An initramfs that starts the guest before the Sandbox's own system | as above | a static stage-one program and a boot path of its own | as above |

The guest and the node are one release and speak one protocol, so they ship together. Registering the guest with Control would let the two drift apart and gives nothing the node's own binary does not.

### What a Sandbox's root can and cannot do

Root in a Sandbox cannot write to the image: the disk is read-only to the VM (`blockdev --getro` is `1`, a write to the device and a remount read-write fail, `exp14` gate `14H`), and the image is rebuilt from the node's binary, not from anything in the Sandbox. Nothing written to the Sandbox's disk changes the program a Start delivers.

The unit and the mount that start the guest are part of the Sandbox's own system, on its disk. Root can change them, so that a later boot starts something else, or nothing, on vsock port 500. That is no more than root can do to the running guest at any time (stop it, replace it in memory), and the host does not trust the guest for anything ([trust model](../architecture.md#trust-model)). Taking the start out of the Sandbox's reach would need the initramfs of the last row above, and it would still not stop root from replacing the guest one second later.

## Measured

On lab-1 (EPYC 7232P, host kernel `6.8.0-151`), one `small` Sandbox, `boot_ms` as the node measures it (launch to the guest agent's first answer), `spike/exp18_boot_time.py`, 20 warm Starts:

| | First boot | 20 warm Starts, median (min to max) |
|---|---|---|
| Guest in the base image, before (`89e4d05`, [receipt](../evidence/exp18-boot-time-baseline-lab1-89e4d05.json)) | 1658 ms | 1504 ms (1421 to 2308) |
| Guest from the node, after (`79f8b9d`, [receipt](../evidence/exp18-boot-time-guest-from-node-lab1-79f8b9d.json)) | 1639 ms | 1548.5 ms (1492 to 2304) |

Both runs on the same server, the same evening, with the same kernel artifact. The median is 44.5 ms (3%) later with the guest on a disk of its own; the likely cost, not measured apart, is one more device for the guest kernel to find and one more mount before the guest starts. The earlier run at `31f947a` ([ADR 0017](0017-kernel-artifact.md)) measured 1527 ms on this server.

On lab-2 (EPYC 7232P, host kernel `6.8.0-146`), the same measurement with the final code of this change (the ext2 image, the machine id on the kernel command line) against `main` at `ed622f3`, the same morning. `ed622f3` is not this branch's merge base: `main` had moved on by changes to Control, the node, the node protocol and the schema (idle signals, kernels, saves of lost disks), so the pair does not isolate this change alone:

| | First boot | 20 warm Starts, median (min to max) |
|---|---|---|
| Guest in the base image, before (`ed622f3`, [receipt](../evidence/exp18-boot-time-baseline-lab2-ed622f3.json)) | 1648 ms | 1546 ms (1441 to 2260) |
| Guest from the node, after (`6b5a213`, [receipt](../evidence/exp18-boot-time-guest-from-node-lab2-6b5a213.json)) | 1602 ms | 1597.5 ms (1463 to 2388) |

The median is 51.5 ms (3.3%) later, as on lab-1.

## Consequences

- A node runs `mke2fs` at startup (e2fsprogs, the package of the `debugfs` it already needs) and needs its `ortam-guest` next to it or named by `--guest-bin`.
- A new base image is needed to move to this layout: a base built before it starts the guest from its own disk and has no mount for `/dev/vdc`.
- The base image no longer depends on how this repository is built.
- `ortam-guest` runs on the Sandbox's own C library, as before, but is now built with the node and not with the base: it must be built against a glibc no newer than the base image's (Ubuntu 24.04's 2.39). A statically linked guest would remove this; it was not tried.
- Every node must be upgraded before a base image with the guest mount becomes the default.
- The node reports the guest's hash only in its log; neither `GET /v1/nodes` nor a Sandbox's status shows which guest it runs.

## Falsification trigger and cheapest test

- **Falsifier:** a Sandbox on a base with the guest mount runs a guest whose SHA-256 is not that of the `ortam-guest` its node was installed with when the Sandbox last started, or root in a Sandbox changes the content of `/dev/vdc`.
- **Test:** `exp14` gate `14H` (about 2 minutes of the run): it checks the guest's hash on a new Sandbox, on a running clone after its node was upgraded to another guest, and on the next Start on the upgraded node, and tries the writes as root.
