# ADR 0023: What a base image may rely on and must provide

- **Status:** Accepted. Built; unit tests in `crates/guest/src/boot.rs`, `crates/node/src/{vm,guest}.rs`, `images/test_check_base.py` and `crates/control/tests/lifecycle.rs`, mutation-checked. **Run on bare metal:** `exp29`, `exp18` and `exp30` at `32c0fe7` on lab-1 ([Measured](#measured)).
- **Date:** 2026-12-03
- **Builds on:** [ADR 0017](0017-kernel-artifact.md) (kernel and modules from a registered artifact), [ADR 0022](0022-guest-program-from-the-node.md) (the guest program from the node).

## Context

A Sandbox keeps its base image for life. Whatever the base image assumes about the platform, every later release has to keep true for the Sandboxes created on it. The kernel and `ortam-guest` are delivered at each Start and can change; the base cannot.

The base image assumed more than it needed. Its `/etc/fstab` mounted `/dev/vdb` and `/dev/vdc`, so a node that attached one more disk before them would have mounted the wrong ones in every existing Sandbox. The resolvers and the network setup were a script on the Sandbox's disk. And the delivered guest ran on the Sandbox's C library, so it could never be built on a newer distribution than the oldest base still in use.

## Decision

**The base image reaches the delivered guest program, and nothing else. Everything past that is done by the program.** This is contract number 1.

### Disks have names

The Sandbox's disk is the first (`root=/dev/vda`; without an initrd the kernel can be told nothing better). The node gives every other disk a virtio serial, and whoever needs a disk finds it by that serial in `/sys/block/*/serial`. Letters mean nothing: a disk can be added anywhere after the first.

| Serial | What it is | Mounted at | By |
|---|---|---|---|
| `ortam-guest` | the node's `ortam-guest` | `/run/ortam-guest`, read-only | the base image |
| `ortam-kernel` | the modules of the booted kernel | `/lib/modules`, read-only | `ortam-guest early` |
| `ortam-tools` | reserved: tools a server delivers | `/run/ortam-tools`, read-only | not built |
| `ortam-scratch` | reserved: a disk that is not saved | decided when it is built | not built |

Serials start with `ortam-` and have at most 20 bytes. A delivered disk `ortam-<x>` is mounted at `/run/ortam-<x>`, the modules excepted. A label or a UUID would have come from the content, which a user can copy; only the node sets a serial.

### What the base image runs

Three units in `/usr/lib/systemd/system`, where `systemctl disable` and a rewritten `/etc` do not reach:

| Unit | When | Runs |
|---|---|---|
| `ortam-early.service` | before udev starts and before any module is loaded | `/usr/lib/ortam/early`: finds the disk `ortam-guest`, mounts it, runs `ortam-guest early` |
| `ortam-network.service` | after local filesystems, before `network.target` and Docker | `ortam-guest network` |
| `ortam-guest.service` | with `multi-user.target`, always restarted | `ortam-guest` |

`early` mounts the modules, loads the vsock transport and grows the Sandbox's filesystem to its disk; later releases mount what they attach there. A disk that is not attached is not found, and nothing waits for it: the kernel has found every disk before it starts the first process. `network` writes the resolvers to `/run/ortam/resolv.conf` (the base's `/etc/resolv.conf` is a link to it, so a file the user puts there stays) and sets the address from the kernel command line.

**The interface is `eth0`.** The node boots every VM with `net.ifnames=0`, so udev leaves the one network interface the name the kernel gave it. `network` runs while udev is still starting. Without the argument udev renamed the interface under it, sometimes after `ortam-guest` had answered: on `main` at `7bfe43d`, in all of 60 boots, 5 times after the first command ([receipt](../evidence/exp32-interface-name-main-lab1-7bfe43d.json)). With it, in 100 boots the name was `eth0` at the first command and 30 s later, and the kernel logged no rename ([receipt](../evidence/exp32-interface-name-lab1-a8a14b1.json)). The boot takes as long as before (`exp18` on lab-1, median of 20: 1385.0 ms on `main`, 1384.5 ms with it).

A Sandbox created before starts with `eth0` too. Its networks, a container that starts by itself on a Docker network, and its egress worked as before (same receipt). `ens4`, the name of before, is now an alternative name of the interface: `ip` still takes it, but a firewall rule on it (`nft iifname`, UFW) compares the real name, `eth0`, and no longer applies. Nothing in the base renames an interface: systemd-networkd, NetworkManager and netplan are not there or not running, `/etc/systemd/network` is empty, and `biosdevname` and `ifupdown` are not installed. A link file or udev rule of the user's still can, so `network` starts over when the name changes under it.

Each hook may take 15 s, may run again in a Sandbox that is up, and must not wait for an ordinary service. A hook that fails does not keep `ortam-guest` from starting: what is mandatory is the program's decision. `ortam-guest` starts after `network`, so a command run right after a Start has the network. A hook name the delivered program does not know is an error. Unit settings such as `RestartSec=` can be changed by the program, with a drop-in below `/run/systemd/system` and a reload of systemd.

**Why the modules are not mounted by the base.** They can be mounted by the delivered program early enough: `/usr/lib/ortam/early` needs no udev, so it runs before `systemd-udevd`, `systemd-modules-load` and `kmod-static-nodes`. That is earlier than the fstab entry was, which needed udev to announce the disk and so came after udev had already asked for the modules of every device and found none.

### What a base image must provide

`images/check_base.py` checks a root filesystem against this list (what it cannot check is marked \*), `images/build-base.sh` refuses to make an image that fails it and writes `"contract": 1` into the manifest, and `ortam-control base add` refuses a manifest with another number or none. The check reads files and finds mistakes; it proves nothing. The manifest is the builder's word: someone who edits it can register an image that breaks the contract.

- **Boot.** systemd as `/sbin/init`, which takes `systemd.machine_id=` and, for udev, `net.ifnames=0` from the kernel command line\*; nothing else that renames network interfaces\*; a default target that reaches `multi-user.target`. No initrd. One ext4 filesystem on the whole disk\*, which `ortam-guest` grows. `/etc/fstab` names nothing but `/`. `/etc/machine-id` is an empty file, `/etc/resolv.conf` a link to `/run/ortam/resolv.conf`; no SSH host keys.
- **The three units, `/usr/lib/ortam/early`** and their start links, exactly as in `images/rootfs`, with nothing that masks or changes them. `/usr/lib/ortam/contract` holds the number, for the program to read.
- **Programs the platform runs:** `sh`, `bash`, `mkdir`, `mount`, `mountpoint`, `systemctl`, `modprobe` (which reads the compressed modules of Ubuntu's kernels\*), `ip`, `sudo`, `sftp-server` at `/usr/lib/openssh/sftp-server`, `systemd-udevd`.
- **Users.** `developer`, UID and GID 1000, home `/home/developer`, shell `/bin/bash`, `sudo` without a password. Supplementary groups come from `/etc/group`.
- **Filesystems.** An empty `/lib/modules`; `/run` a tmpfs\*; cgroup v2 at `/sys/fs/cgroup` with `cgroup.kill`\*.
- **The `PATH` hooks** below.

### What a base image may rely on

- A VM with virtio disks, whose first is the Sandbox's own, and a vsock device. It has a network device only when `ortam_ip=` is on the kernel command line; that argument is for `ortam-guest`, not for the base.
- The disk `ortam-guest` is always attached, read-only, with a filesystem the booted kernel has built in, and holds an executable `/ortam-guest` for x86-64 that needs no library and knows `early` and `network`.
- The kernel has virtio-blk, virtio-net, ext4 (also for ext2), procfs, sysfs, devtmpfs, tmpfs and cgroups built in (`images/build-kernel.sh` refuses another one).

Not part of the contract, because it is between the node and the program it delivers: the vsock port (500) and protocol, the rest of the kernel command line, the resolvers, every disk but the first and `ortam-guest`. The base has no SSH server, cloud-init or DHCP client and reads no metadata service.

### Reserved paths and the PATH

`/run/ortam-tools/bin` holds tools a server may deliver; `/run/ortam/<client>` (tmpfs, directories `0700`) holds credentials it may deliver; `/run/ortam/profile.sh` is sourced by login shells, and by nothing else, when it exists. Nothing delivers any of them now.

The tools directory comes last, so a copy installed in the Sandbox wins:

| How a command is run | Set by |
|---|---|
| API Executions | `ortam-guest` (with `~/.local/bin` first) |
| SSH and other login shells | `/etc/profile.d/zz-ortam.sh`, the last of those Ubuntu's `/etc/profile` reads, and `~/.profile` after it |
| systemd services | `DefaultEnvironment=` in `/usr/lib/systemd/system.conf.d/ortam.conf` |
| `sudo` | `secure_path` in `/etc/sudoers.d/developer` |

Not covered: a service or a crontab that sets its own `PATH`, containers, and a directory that a user appends to the end of `PATH` in `~/.profile`, which then comes after the tools.

### The guest program is static

`deploy/build-release.sh` builds `ortam-guest` for `x86_64-unknown-linux-musl`, and a node refuses at startup a guest program that names a dynamic loader. Contributors who run `cargo test` need nothing new; release builds and lab servers need one more rustup target, which the scripts install. What changes with musl: names of port forwards (`ssh -L`) and the developer's groups come from `/etc/resolv.conf`, `/etc/hosts` and `/etc/group` alone; NSS modules (LDAP, mDNS) are not asked. musl's `execvp` does not run a script without a `#!` line, so `ortam-guest` hands one to `/bin/sh` itself; musl's allocator made SSH downloads a quarter slower, so the program uses `dlmalloc`. Tools delivered later must bring their own libraries in the same way, or be tied to a range of bases.

## Security updates

Existing Sandboxes keep their base, and the base's apt timers are off on purpose (`images/build-base.sh`): an unattended upgrade restarts services under running work and writes to every Sandbox's disk at once.

1. Who patches what, as the [contract](../contract.md#base-images) says: the operator patches the kernel (`kernel add`, `kernel move`) and `ortam-guest` (node upgrade) of every Sandbox; the packages in an existing Sandbox are its user's, with `sudo apt-get update && sudo apt-get upgrade`, which works because `/etc/apt` points at the live archive.
2. Who is behind: `ortam-control base list` counts the Sandboxes on each base, as `kernel list` does.
3. Bases do not change under Sandboxes, and the timers stay off.

## Measured

On lab-1 (EPYC 7232P, host kernel `6.8.0-151`), one `small` Sandbox, `main` at `bdb7093` and this change at `32c0fe7`, the same afternoon:

| `boot_ms` (launch to the guest agent's first answer), `exp18` | First boot | 20 warm Starts, median (min to max) |
|---|---|---|
| Disks by letter, before ([receipt](../evidence/exp18-boot-time-baseline-lab1-bdb7093.json)) | 1694 ms | 1547.5 ms (1412 to 2354) |
| Contract 1, after ([receipt](../evidence/exp18-boot-time-base-contract-lab1-32c0fe7.json)) | 1550 ms | 1384.5 ms (1321 to 1510) |

Finding the first disk without udev is what makes it faster; nothing waits for a device unit any more.

**A disk added later** ([`exp29`](../evidence/exp29-extra-disk-lab1-32c0fe7.json), every check passes). A Sandbox created on a node of this release was started by a later node (the same code with a patch) with one more read-only disk before the two delivered ones, between them and after them, and without it again. Every Start mounted both by their serials at their places (`vdb` was the new disk, `vdc` and `vdd` the delivered ones), with the modules, network, Docker, the disk's size and the user's files as before. Ten Starts with the disk had a median of 1401.5 ms, ten without 1425 ms. The new disk carried the filesystem label `ortam-kernel`, which confused nothing. The base before this change did not start with the disk in either of the first two places (no answer within the node's 45 s).

The same run: the first command after each of 20 Starts had its route and resolvers; root could write to, remount or overwrite neither disk; a resolver file of the user and an emptied `/etc/fstab` outlived a restart; every way to run a command found a delivered tool last and a copy in `/usr/local/bin` first. A Start without the modules disk failed after 45.8 s, as it must.

**The guest program** ([`exp30`](../evidence/exp30-guest-throughput-static-dlmalloc-lab1-32c0fe7.json), medians of 5 runs of 1 GiB a session; [glibc](../evidence/exp30-guest-throughput-glibc-main-lab1-bdb7093.json), [musl's allocator](../evidence/exp30-guest-throughput-static-musl-allocator-lab1-5745a1d.json)):

| | Dynamic, glibc (before) | Static, musl's allocator | Static, `dlmalloc` (built) |
|---|---|---|---|
| SSH download, 1 session | 278 MiB/s | 216 MiB/s | 261 MiB/s |
| SSH download, 4 sessions together | 517 MiB/s | 367 MiB/s | 529 MiB/s |
| SSH upload | 209 MiB/s | 174 MiB/s | 219 MiB/s |
| Memory of the program afterwards | 7.2 MiB | 2.4 MiB | 3.9 MiB |

**Reproducible.** Two builds of the base image from scratch gave the same archive and manifest, `ubuntu-24.04-e6bc099fef6b` ([receipt](../evidence/base-image-repro-32c0fe7-lab1.json)); the release pins it.

**The whole suite** ([`exp14`](../evidence/exp14-32c0fe7-lab1.json) on lab-1): 14 of 15 gates pass, among them `14H` (base image, guest program, kernel) and `14J` (network). Gate `14F` fails at one check, whether a node keeps the snapshot of a save that Control was killed in (`pending_snapshot_lv_kept`). `main` at `bdb7093` fails the same check, and only that one, on the same server the same evening ([receipt](../evidence/exp14-bdb7093-lab1.json)).

## Open

- **A broken `/etc/fstab` locks the user out.** A line the user adds that cannot be mounted and has no `nofail` keeps `ortam-guest` from starting, as before this change. There is no console.
- **A second contract.** When one is needed, Control has to accept both numbers: existing Sandboxes stay on contract 1.

## Falsification trigger and cheapest test

- **Falsifier:** a node attaches one more disk anywhere after the first, or none of the optional ones, and a Sandbox on a contract 1 base does not start, mounts something else at `/lib/modules` or `/run/ortam-guest`, or starts more slowly.
- **Test:** `spike/exp29_extra_disk.py` (about 8 minutes) and `spike/exp18_boot_time.py`.
