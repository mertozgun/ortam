# ADR 0001: Cloud Hypervisor, the stock Ubuntu `vmlinuz` without an initrd, and `/lib/modules` read-only from the host

- **Status:** Accepted. Amended after an audit: `/lib/modules` moved off the guest disk, and the statement about nested KVM on AWS EC2 was corrected. **Amended by [ADR 0017](0017-kernel-artifact.md):** the `vmlinuz` and the modules disk no longer come from the host; both are one registered kernel artifact. Booting a stock Ubuntu kernel directly without an initrd, with read-only modules, is unchanged.
- **Evidence rating:** Proven on Ubuntu 24.04 x86-64 KVM with the patched kernel `6.8.0-151-generic`. Mechanism-only for the transient `.service` unit: a VM survives its launcher, but rehydration after a full `ortam-node` restart is still Unverified. Unverified for latency and I/O under nested KVM on AWS EC2.
- **Date:** 2026-11-30
- **Evidence:** [`../evidence/exp1-vmm-kernel.json`](../evidence/exp1-vmm-kernel.json), [`../evidence/exp11-rigor-audit.json`](../evidence/exp11-rigor-audit.json) (`11c`), [`../evidence/exp12-falsification-20261130T224107Z.json`](../evidence/exp12-falsification-20261130T224107Z.json) (`12d`, `12e`), [`../evidence/exp13-hardening-20261130T230648Z.json`](../evidence/exp13-hardening-20261130T230648Z.json)

## Decision

Use Cloud Hypervisor (`v55.0+`, `--seccomp true`, `image_type=Raw`, `direct=on`). Boot the unmodified stock Ubuntu 24.04 `vmlinuz` directly, with no initrd. Do not put kernel modules on the guest disk: attach `/lib/modules/<kver>` as a read-only ext4 block device that the host owns (`/dev/vdb`, mounted at `/lib/modules`). Run each VM in its own transient systemd `.service` unit (`ortam-vm-<id>.service`), so that an `ortam-node` restart leaves the VMs running.

## Measured evidence

- **VMM and kernel (`exp1`).** Cloud Hypervisor with the stock Ubuntu 6.8 `vmlinuz` and no initrd booted in `1.256s` (median). It passed `3/3` runs of the checks: `systemd`, `sudo`, Docker `overlay2`, Compose, `bubblewrap`, HTTPS. That is 34% faster than Firecracker (`1.898s`), which also needs a 66 MB ELF extraction. Trimmed microVM kernels broke `dockerd`.
- **Read-only `/lib/modules` from the host, and a kernel upgrade without rebuilding the guest disk (`exp11c`, `exp12d`, `exp13`).** The test wiped `/lib/modules` from an existing `6.8.0-146` base disk. It then booted that disk on the RefluXFS-patched `6.8.0-151-generic` kernel with the host's read-only `modules-6.8.0-151-generic.ext4`, still without an initrd. The VM booted in `1.370s`, `uname -r == 6.8.0-151-generic`, and Docker `overlay2` and `vsock` worked. `touch /lib/modules/evil` failed with `Read-only file system`, also as guest root.
- **Independent systemd unit (`exp12e`).** A VM launched with `systemd-run --unit=...` (a transient `.service`) survived the exit of its launcher process. Afterwards it accepted a new `vsock` `exec`, and `pause` and `resume` on `api.sock`. Rehydration of live Executions and `--net fd=` after a full `ortam-node` restart remains a Phase 1 qualification gate.

## What changes in other environments

- **Standard AWS EC2 instances.** Earlier drafts wrongly stated that non-metal `c8i` instances lack `/dev/kvm`. This is corrected per the [AWS EC2 nested virtualization documentation](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/amazon-ec2-nested-virtualization.html). AWS now supports L1 KVM nested virtualization at no extra fee on virtual Intel 7th and 8th generation families (`C7i`/`C8i`, `M7i`/`M8i`, `R7i`/`R8i`, `I7i` and variants). It must be enabled with `--cpu-options "NestedVirtualization=enabled"`, at launch or while the instance is stopped. When `/dev/kvm` is missing on EC2, `ortam-doctor` and `deploy/setup.sh node` say to enable `NestedVirtualization` in the instance's CPU options. The boot and I/O overhead of nested KVM on EC2 has not been benchmarked (Unverified).
- **Non-Ubuntu kernels.** If a distribution compiles `VIRTIO_BLK=m` or `EXT4_FS=m`, a minimal initrd is required.

## Falsification trigger and cheapest test

- **Falsifier:** The stock Ubuntu 24.04 HWE kernel (`6.14`/`7.0`) fails to boot without an initrd, or nested KVM on AWS EC2 `c8i` degrades boot or I/O beyond acceptable bounds.
- **Test (<30m):** Install `linux-image-generic-hwe-24.04`, package `modules-<hwe>.ext4`, and re-run `exp12d`. Benchmark `exp1` and `exp13d` on a `c8i.4xlarge` with `NestedVirtualization=enabled`.
