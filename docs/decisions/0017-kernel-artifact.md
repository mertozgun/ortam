# ADR 0017: The guest kernel is a registered artifact, not the host's kernel

- **Status:** Accepted. Built; unit and lifecycle tests on real PostgreSQL with fake nodes (`crates/control/tests/lifecycle.rs`, `crates/node/src/kernel.rs`, `base.rs`). **Run on bare metal:** `spike/exp14_vertical_slice_2node.py` gate `14N` ([`exp14-31f947a`](../evidence/exp14-31f947a.json)) and `spike/exp18_boot_time.py`; receipts under [`../evidence/`](../evidence/README.md).
- **Date:** 2026-12-02
- **Replaces:** the part of [ADR 0001](0001-cloud-hypervisor-and-stock-ubuntu-kernel.md) that took the kernel and its modules from the host. What ADR 0001 measured still holds and is kept: an unmodified Ubuntu kernel, booted directly without an initrd, with its modules on a read-only disk of their own.

## Context

A Sandbox booted the host's running kernel (`/boot/vmlinuz-$(uname -r)`), with a modules image each node built from its own `/lib/modules`. Three things followed:

- A kernel bug that affects guests could be fixed only by updating and rebooting every host.
- Two servers with different host kernels gave the same Sandbox different kernels when it moved between them.
- What a Sandbox ran depended on what the operator's distribution had installed, which no release of Ortam could test.

## Decision

### 1. One artifact per kernel, built like the base image

`images/build-kernel.sh` builds a **kernel artifact**: one read-only ext4 image that holds `/vmlinuz` and `/<release>/`, the modules directory of that kernel. The guest mounts it at `/lib/modules`, as before. The kernel is one stock Ubuntu 24.04 kernel: the packages `linux-image-<abi>-generic`, `linux-modules-<abi>-generic` and `linux-modules-extra-<abi>-generic`, from the same pinned archive snapshot the base image is built from (`images/common.sh`), downloaded by `apt` and checked against the snapshot's signed index. The pinned kernel is `6.8.0-151`; `--abi` builds another one of the snapshot.

The build follows the base image's rules: the same inputs give the same bytes, the version is `linux-<release>-<first 12 hex digits of the image's SHA-256>`, and a manifest is written next to the archive. Two builds from scratch gave the same archive, byte for byte. The script refuses a kernel that does not have `virtio-pci`, `virtio-blk` and `ext4` built in, because a Sandbox boots without an initrd (ADR 0001).

| Measured | |
|---|---|
| Image (raw / archive) | 211 MiB / 145 MiB |
| Build, packages cached | 17 s |
| Two builds from scratch | identical archive and manifest |

### 2. Registered beside base images, with one set of machinery

Two artifacts, not one: a base image is the content of a disk and a Sandbox never changes it; a kernel is not on the disk and must be replaceable under existing Sandboxes. Making them one "platform" version would tie a kernel fix to a new base, which existing Sandboxes cannot move to.

They share everything else. A kernel is a row in the same table (`bases`, with a `kind`), archived under the same key scheme, linked for download by the same endpoint, reported by nodes in the same heartbeat field, and retired by the same garbage collection step, under the same rule: only after nothing has used it for longer than the backup retention window. Each kind has its own default.

```
ortam-control kernel add <manifest> <image>     # the first one becomes the default
ortam-control kernel default <version>          # what new Sandboxes boot
ortam-control kernel move <from> <to>           # existing Sandboxes, at their next Start
ortam-control kernel list                       # with how many Sandboxes are on each, and how many run on it
```

`base add` refuses a kernel manifest and `kernel add` refuses a base manifest.

### 3. A Sandbox has a kernel of its own, separate from its disk

Each Sandbox records the kernel it boots (`sandboxes.kernel_version`): the default one when the Sandbox was created, also when it was created from a Snapshot. It keeps that kernel until the operator moves it: `kernel move <from> <to>` records `<to>` for every Sandbox that was on `<from>`. A Sandbox boots the recorded kernel at its next Start. One that is running when it is moved keeps the kernel it booted until then; each run records what it booted (`activations.kernel_version`), `GET /v1/sandboxes/{id}` shows both (`kernel_version`, `running_kernel_version`), and `kernel list` counts both, so an operator sees which Sandboxes still run a kernel that should go.

Nothing on the disk changes with the kernel: the modules come on the read-only image of the kernel that is booted. That is what makes a guest kernel fix a matter of `kernel add`, `kernel default`, `kernel move`, with no host reboot and no new base.

The kernel is tied neither to the base nor to the server. A kernel is in use while it is the default, a Sandbox is recorded on it, or a Sandbox runs on it.

### 4. Nodes fetch and verify kernels like base images

A node keeps kernels as files in `--kernel-dir` (default: `kernels` in the node's state directory; a directory of one node alone): `<version>.img`, `<version>.vmlinuz` (copied out of the image with `debugfs`, because the hypervisor takes the kernel as a file) and `<version>.sha256`, which is written last and marks a verified kernel. The download, the check of size and SHA-256, the single download shared by Starts at the same time, the fetch of the default ahead of use and the refusal of a copy recorded under another hash are the base image code, used over files instead of volumes (`base::Bases` over `kernel::KernelDir`). There is no second fetch path.

Every Start names its kernel with the registered hash. The node fetches a kernel it does not hold before it touches the Sandbox's disk; a Start refused for its kernel leaves the disk as it was.

### 5. The host kernel path is gone

The node no longer reads `/boot` or `/lib/modules` and builds no modules image. There is no fallback to the host kernel. A host needs KVM and what the node itself uses (`dm_thin_pool`, `nf_tables`, `nf_conntrack`); see [host requirements](../operations/host-requirements.md).

## Measured

On the lab server (EPYC 7232P, host kernel `6.8.0-151`), one `small` Sandbox, `boot_ms` as the node measures it (launch to the guest agent's first answer), `spike/exp18_boot_time.py`:

| | First boot | 20 warm Starts, median (min to max) |
|---|---|---|
| Host kernel `6.8.0-151`, before ([receipt](../evidence/exp18-boot-time-host-kernel-572244b.json)) | 1619 ms | 1426 ms (1355 to 1570) |
| Kernel artifact `6.8.0-151`, after ([receipt](../evidence/exp18-boot-time-kernel-artifact-09293a9.json)) | 1483 ms | 1434 ms (1331 to 2224) |
| Kernel artifact `6.8.0-151`, with every VM jailed as a user of its own ([ADR 0020](0020-host-privilege-model.md); [receipt](../evidence/exp18-boot-time-kernel-artifact-jailed-31f947a.json)) | 1572 ms | 1527 ms (1462 to 2320) |

The same kernel release from the artifact boots in the same time. The third row was measured after the jail arrived; the host kernel was not measured under the jail, so the 93 ms between the last two rows are not attributed. Gate `14N` runs the Sandboxes on an artifact of another release than the host's kernel, so a guest that reports the artifact's release cannot have booted the host's.

## Consequences

- A Sandbox runs the same kernel on every server, and the one Ortam's gates ran.
- Creating a Sandbox needs a registered kernel as it needs a registered base (`409` until then).
- A node's first Start of a kernel it does not hold waits for a 145 MiB download; the default kernel is fetched ahead of use.
- `ortam-node --modules-dir` is replaced by `--kernel-dir`. `mkfs.ext4` is no longer run by the node; `debugfs` is.
- Kernel updates no longer arrive with host updates. The operator builds or obtains a new artifact, adds it and moves the Sandboxes.

## Open

- **Moving is all or nothing per kernel.** `kernel move` moves every Sandbox on a kernel. Moving one Sandbox, or holding one back, needs an API field that does not exist.
- **One kernel family.** Only Ubuntu 24.04 `generic` kernels of the pinned snapshot are built and were booted (`6.8.0-149`, `6.8.0-151`). A newer series (HWE) has to pass the gates before it is pinned (ADR 0001's falsifier still applies).
- **`linux-modules-extra` is included** so that guests keep the modules they had from a host with it installed. Whether Sandboxes need it was not looked at.
