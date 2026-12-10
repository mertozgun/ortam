# Host requirements

What a server needs before it can run Sandboxes, why, and how to check each item. `deploy/host-prepare.sh` sets it all up and then checks it; with `--check` it only checks. It is step 2 of the [install](install.md).

```
sudo deploy/host-prepare.sh --pool-device /dev/nvme1n1
sudo deploy/host-prepare.sh --check
```

The script is safe to run again. Give every later run, with or without `--check`, the `--vg` and `--vm-slots` the server was prepared with, if any: without them it looks for `ortam_vg` and the default slots. It never picks a drive by itself, holds no secret and starts no Ortam service; `deploy/setup.sh` does the rest. Its checks are functions of `deploy/doctor.sh`, which [`ortam-doctor`](doctor.md) runs on a machine that is set up.

## Every server

A server that runs Sandboxes runs `ortam-node`, `ortam-resume@<group>` and `ortam-ssh`.

| Requirement | Why | How to check |
|---|---|---|
| Ubuntu 24.04, x86-64 | `host-prepare.sh` and `setup.sh` refuse any other system. | `. /etc/os-release; echo $VERSION_ID`; `uname -m` |
| Hardware virtualization, and `/dev/kvm` owned by `root:kvm` with mode `0660` | Cloud Hypervisor runs every Sandbox as a KVM virtual machine ([ADR 0001](../decisions/0001-cloud-hypervisor-and-stock-ubuntu-kernel.md)); on a cloud VM this needs nested KVM. Every VM process is in the group `kvm`, and nobody else may open the device ([ADR 0020](../decisions/0020-host-privilege-model.md)). `ortam-node` refuses to start otherwise. | `grep -cE 'svm\|vmx' /proc/cpuinfo`; `stat -c %U:%G:%a /dev/kvm` prints `root:kvm:660` |
| A kernel as described [below](#kernel) | | `uname -r` |
| No XFS mount on a kernel before `6.8.0-147` | Those kernels corrupt reflinked XFS files (CVE-2026-64600, [ADR 0002](../decisions/0002-lvm-thin-and-pause-only-snapshots.md)). Sandbox disks are not affected; the script refuses only a server that mounts XFS. | `findmnt -t xfs` |
| Kernel modules `kvm_amd` or `kvm_intel`, `dm_mod`, `nf_tables` and `nf_conntrack`, loaded at boot | The VMs, the Sandbox disks, and the node's firewall table. The node derives each Sandbox's connection limit from `nf_conntrack_max`, which exists only once `nf_conntrack` is loaded. The script writes `/etc/modules-load.d/ortam.conf`. | `ls /sys/module` |
| KSM off | Merged memory pages let one tenant learn about another's memory. `ortam-node` refuses to start while it is on. The script keeps it off across reboots. | `cat /sys/kernel/mm/ksm/run` prints `0` |
| No swap | A save holds a Sandbox's disk still for a moment, and the memory that save reads must stay in RAM; the code relies on the host having no swap (`crates/capture/src/pinned.rs`). The script switches swap off and masks `swap.target`, so that none is switched on at boot (undo: `sudo systemctl unmask swap.target`); it refuses when the swap in use and 1 GiB more do not fit in the available memory. Swap that other software switches on itself, such as `zram-config` or `cloud-init`, is not stopped by the script. | `swapon --show` prints nothing |
| Packages `lvm2`, `nftables`, `conntrack`, `iptables`, `iproute2`, `e2fsprogs`, `kmod` | The programs `ortam-node` runs: `lvm` and its commands, `dmsetup`, `udevadm`, `nft`, `conntrack`, `ip`, `iptables` (with its nftables backend, Ubuntu's default), `debugfs` (to copy a kernel out of its image), `mke2fs` (to make the guest image, [ADR 0022](../decisions/0022-guest-program-from-the-node.md)) and `systemd-run`. The script also installs `curl`, `ca-certificates`, `jq`, `openssl` and `openssh-client`. Other software with its own firewall rules and routing tables, such as a VPN client, may run on the server ([networking](networking.md#other-network-software-on-the-server)). | `command -v lvm dmsetup nft conntrack iptables ip debugfs mke2fs` |
| Cloud Hypervisor `v55.0` at `/usr/local/bin/cloud-hypervisor` | The default of `ortam-node --ch-bin`. The script installs the static release binary after it checks its SHA-256. | `sha256sum` against `CH_SHA256` in `deploy/doctor.sh` |
| A volume group of the node's own | See [The volume group](#the-volume-group). | `vgs -o vg_name,vg_extent_size,vg_tags ortam_vg` |
| `/etc/udev/rules.d/59-ortam-<group>.rules` | udev neither probes nor watches the node's volumes: `blkid` waits for a suspended volume, and would link a filesystem a guest wrote into the host's `/dev`. The number puts it after Ubuntu's `56-lvm.rules`, which names the volume, and before `60-persistent-storage-dm.rules`, which probes it. | `ortam-doctor` compares the file with what the script writes; `ortam-node` checks it at its start and at each heartbeat, and reports a `storage_fault` while it is missing or differs |
| LVM scans no logical volumes (`devices/scan_lvs = 0`, Ubuntu's default) | A scan would read what guests wrote, and wait for a suspended volume. | `lvmconfig --type full devices/scan_lvs` |
| The user `ortam-ssh` | `ortam-ssh` faces the internet and runs without privilege (ADR 0020). It is a system user without a login or a home directory. | `getent passwd ortam-ssh` |
| The users `ortam-vm<slot>`, uid `70000 + slot`, group `kvm`, one per VM slot of the node | Every VM runs as the user of its slot, so that no two VMs share a user (ADR 0020). A node has 1.5 slots per online CPU, rounded down, from its `--tap-base-idx` (default `170`) on: `170` to `193` on 16 CPUs. The script writes `/etc/sysusers.d/ortam-vm.conf`; `--vm-slots <first>-<last>` sets another range. | `getent passwd 70170` |
| `/run/ortam` (`root:root 0755`) and `/run/ortam-ssh` (`ortam-ssh:ortam-ssh 0750`), made again at every boot | The node's socket for `ortam-ssh` (`/run/ortam/node.sock`), its slot claims and its network records; `ortam-ssh`'s own socket (`/run/ortam-ssh/ssh.sock`). | `stat -c %U:%G:%a /run/ortam /run/ortam-ssh` |
| `/var/lib/ortam` (`root:root 0700`) and `/var/lib/ortam-ssh` (`root:ortam-ssh 0750`) | The node's state, its identity (`/var/lib/ortam/identity`), the kernels it downloads (the pinned kernel's image is 211 MiB) and the output of Executions, which takes up to about 7 GiB with 256 VM slots or fewer ([ADR 0026](../decisions/0026-execution-output-bound.md)). `/var/lib/ortam-ssh` holds the SSH host key, `ortam-ssh`'s own file with mode `0400`, and the certificate the node writes next to it. | `stat -c %U:%G:%a /var/lib/ortam /var/lib/ortam-ssh` |

`ortam-node` runs as root: LVM, `nft`, TAP devices and `systemd-run` need it. `ortam-ssh` and every VM do not. The unit files are in [`deploy/systemd/`](../../deploy/systemd/); `ortam-node` and `ortam-resume@<group>` run with `LimitMEMLOCK=infinity`.

## How small a server can be

What one `medium` Sandbox with the default disk needs, calculated from Control's admission rules ([capacity](capacity.md)); no run has tried a server this small.

- **Memory: about 8.2 GiB.** A server keeps the larger of 4 GiB and 10% of its memory for itself, and a Start reserves the Sandbox's memory, 128 MiB and a sixty-fourth of that memory ([memory](capacity.md#memory)). For `medium` (4 GiB) that is 4,288 MiB, so the server needs a `MemTotal` (in `/proc/meminfo`) of at least 8,384 MiB, and 4,288 MiB available when the Sandbox starts. `MemTotal` is a little less than the memory installed, so a server with 8 GiB installed takes `small` Sandboxes only. In layouts 1 and 2, Control and PostgreSQL use the same memory.
- **Volume group: a drive or partition of 66 GiB.** A Start needs room for its disk, for each of the two save lanes as large as that disk, and 1 GiB more, and the first Start on a server also downloads the 4 GiB base image into the group ([the room rule](capacity.md#disk-the-room-rule)): 20 + 2 × 20 + 1 + 4 = 65 GiB. The node also keeps a volume of 16 MiB in the group (its probe), and LVM a little of each physical volume. A Sandbox created with the smallest disk, 10 GiB, needs 35 GiB of room: a drive or partition of 36 GiB.
- **CPU: one hardware thread.** At the default of 2 vCPUs per hardware thread, one thread runs one Sandbox of 2 vCPUs ([CPU](capacity.md#cpu)).

## Kernel

The host's kernel runs KVM, device-mapper, the node's firewall table and the write marker that saves a running disk ([ADR 0025](../decisions/0025-local-disks-and-captures.md), point 5). It is not what Sandboxes boot: they boot a kernel registered with Control ([platform artifacts](platform-artifacts.md)).

- Ubuntu's generic kernel, 6.8 or later, with `CONFIG_TMPFS_QUOTA=y`. The node keeps each VM's run directory on a tmpfs with a quota per user. Check: `grep CONFIG_TMPFS_QUOTA=y /boot/config-$(uname -r)`.
- One of the kernels the write marker was qualified on: an x86-64 kernel whose release starts with `6.8.0-`, `6.11.0-`, `6.14.0-`, `6.17.0-` or `7.0.0-`. The list is `QUALIFIED_KERNELS` in `crates/capture/src/selftest.rs`, and `deploy/doctor.sh` has the same list.
- BTF type information at `/sys/kernel/btf/vmlinux`: the marker loads with it. The kernels on the list have it, and `ortam-doctor` checks it.

On any other kernel, or when the marker's self-test at the node's start fails, the node reports a `storage_fault` ([monitoring](monitoring.md)): Sandboxes keep running, no running disk is saved, Control places no new Sandbox on the server, and stopped disks are still saved. `ortam-doctor` fails on a kernel that is not on the list.

## The volume group

Every Sandbox disk is a volume of its own in an LVM volume group, as large as the disk ([ADR 0025](../decisions/0025-local-disks-and-captures.md), point 1). The group's name is the default of `ortam-node --vg`, `ortam_vg`. Lower-case letters, digits and `_` are allowed. To use another name, give `--vg <name>` to `host-prepare.sh`, and run setup as `sudo ORTAM_VG=<name> deploy/setup.sh node ...`: `setup.sh node` takes no `--vg`, and writes the name it was given into `/etc/ortam/node.env`.

- **Extents of 4 MiB.** The node refuses any other size.
- **Whole drives or partitions of them.** Give one `--pool-device` per drive: `--pool-device /dev/nvme1n1 --pool-device /dev/nvme2n1`. Two drives are two physical volumes; no RAID is needed. The write marker takes at most 16 physical volumes in a group. A lost drive loses the disks on it, and their Sandboxes go back to their restore points in object storage.
- **No stacked devices.** The node refuses md (whose halves can differ after a guest's overlapping writes), device-mapper (which includes LUKS and LVM), loop, nbd, zram, rbd, drbd and bcache devices, and so do `host-prepare.sh` and `ortam-doctor`.
- **Drives that can be told apart.** The node knows a drive by what the kernel says of it: its wwid, or else its serial. Check with `cat /sys/block/<drive>/wwid /sys/block/<drive>/device/wwid /sys/block/<drive>/serial 2>/dev/null`: one of them must print a value. The node refuses to start, and does not take a new group, when a drive of it has neither. In a group it has taken, such a drive is a `storage_fault`, and so is a physical volume that is now on another drive than it was.
- **NVMe for a fast wipe.** When every physical volume is an NVMe namespace or a partition of one, and a discard of the node's test volume reads back zero, the node wipes with discards; otherwise it writes zeros, which takes longer ([Capacity](capacity.md#wiping-before-reuse)).
- **The node's alone.** At its first start the node takes the group (tag `ortam.binding=`, `volumes.json` in its state directory) and wipes all of it before it uses any; room comes as the wipe goes on. The node refuses to start, and changes nothing, with a state directory that is not the group's.

`host-prepare.sh` refuses a device that carries a filesystem, a partition table or any other signature, unless you give `--force`. With `--force` it wipes a filesystem or a partition table. It always refuses a device that is mounted, used as swap, or part of a RAID array or a volume group, itself or through one of its partitions. To give Ortam a partition of a drive that the installer put into a RAID 1, take the partition out of the array first ([install](install.md)).

A drive or extents you add to the group with `vgextend` are used only after the node's next start has wiped them. `lvremove`, `lvreduce`, `pvmove` and `lvconvert` by hand on the group are not supported. Neither is giving a new drive an old physical volume's identity (`pvcreate --uuid`, `vgcfgrestore`). A volume of a name the node does not use is kept, and its room is left alone; `ortam-doctor` warns about it.

### A lab group on a file

For a test machine without a free drive, `--pool-file /var/lib/ortam/group.img --pool-size 100G` makes a sparse file and attaches it as a loop device at every boot (`ortam-group-loop-<group>.service`). The group gets the tag `ortam.lab`, and the node takes loop devices only in such a group. Cluster status shows `lab_group: true` for the server, and `ortam-doctor` warns. Do not run real work on it: every write also goes through the file's filesystem, and a full filesystem under the file loses data.

## The Control machine

`deploy/setup.sh control` sets up Control on a server prepared as above, or on a machine of its own without KVM. It too needs Ubuntu 24.04 on x86-64. It installs PostgreSQL 16 (Control's only state, [ADR 0012](../decisions/0012-postgres-is-the-only-control-state.md)) and pgBackRest for the backups and the WAL archive, and creates the user `ortam-control` that Control runs as. With `--build-images` it also installs what builds the base image and the kernel. It writes the secret files under `/etc/ortam/control` (`database.url`, `master.key`, `s3.credentials`, `api.key`), each `ortam-control`'s with mode `0400`, and `/etc/pgbackrest.conf` (owner `postgres`, mode `0640`), which names the repository in the backup bucket. See [install](install.md).
