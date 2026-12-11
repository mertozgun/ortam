# Check a machine with ortam-doctor

`ortam-doctor` checks that the machine it runs on can do its part of Ortam, and says how to fix what fails. `deploy/setup.sh` installs it as `/usr/local/sbin/ortam-doctor` on every machine it sets up and runs it at the end.

```console
$ sudo ortam-doctor
$ sudo ortam-doctor --json
```

It looks only at the machine it runs on. It checks what setup made of that machine: a server that runs Sandboxes if `/etc/ortam/node.env` exists, the Control machine if `/etc/ortam/control.env` exists, or both. On a machine with neither, it fails one check, `this machine is set up`. Whenever anything of Ortam is on the machine, it also checks the machine's release against setup's record of it ([below](#this-machines-release)).

`ortam-doctor` does not see what only Control knows about the cluster, such as whether each server holds the default kernel and base image (`GET /v1/nodes`). For that, see [Watch a cluster](monitoring.md).

## Read the output

The first line names the machine and what it is set up as. On a machine with neither file, the failed check `this machine is set up` comes before it. A line `== node`, `== control` or `== release` starts each part's checks. Then each check prints one line:

```
   ok    the clock is synchronized (NTP)
   FAIL  ortam-node is enabled and running
         fix: journalctl -u ortam-node
   warn  not so: the newest installed kernel is the one running
         fix: reboot into it when it suits (docs/operations/reboot-a-server.md): until then the host runs without its fixes
```

- `ok`: the check passed.
- `FAIL`: the check failed. The lines under it say what was found, if there is more to say, and the fix.
- `warn`: something for you to do that stops nothing from running. A warning does not fail the run. The lines under it are as under `FAIL`.

The last line is `Every check passed.`, `No check failed; <n> warning(s).`, or `<n> check(s) failed.`

The exit status is `0` when no check failed, warnings or not, and `1` when at least one failed. It is `2` when you run it without root or with an unknown option.

### JSON

`--json` prints one object and nothing else:

```json
{"ok": false, "checks": [
  {"check": "the clock is synchronized (NTP)", "ok": true},
  {"check": "ortam-node is enabled and running", "ok": false, "fix": "journalctl -u ortam-node"},
  {"check": "the newest installed kernel is the one running", "ok": false, "warning": true, "fix": "reboot into it when it suits ..."}
]}
```

`check` is the text of the line. A failed check and a warning have `fix`. `detail` is there when the check has one: the `Control:` lines have one also when they pass. A warning has `"ok": false` and `"warning": true`. The report's own `ok` is `true` when no check failed: warnings do not count. Some check texts carry values of the machine, such as the kernel release or the volume group's name, so match on them with care.

## Checks on a server that runs Sandboxes

These are the [host requirements](host-requirements.md). `deploy/host-prepare.sh --check` runs the checks of the first table, with the same functions. `<vg>` is the node's volume group (`--vg`, default `ortam_vg`); `<base>` is its `--tap-base-idx` (default `170`). Where a fix says `sudo deploy/host-prepare.sh`, run it in the release directory, with the `--vg` and `--vm-slots` the server was prepared with, if any.

### The host

| Line | What it means | Fix |
|---|---|---|
| `kernel <release> is at least 6.8` | The running kernel is 6.8 or later. | Install Ubuntu 24.04's generic kernel and reboot. |
| `kernel <release> has CONFIG_TMPFS_QUOTA built in` | `/boot/config-<release>` has `CONFIG_TMPFS_QUOTA=y`. The node puts each VM's run directory on a tmpfs with a quota per user. | Use Ubuntu's generic kernel. |
| `kernel <machine> <release> is one the write marker was qualified on (...)` | The machine and kernel are on the list in [host requirements](host-requirements.md#kernel). On another kernel the node saves no running disk. | Install one of those Ubuntu kernels and reboot. |
| `kernel <release> has BTF type information (/sys/kernel/btf/vmlinux)` | The file exists and is not empty. The write marker loads with it; without it the node saves no running disk. | Use Ubuntu's generic kernel. |
| `no XFS mount on a kernel before 6.8.0-147 (CVE-2026-64600)` | Either the kernel is `6.8.0-147` or later, or nothing is mounted as XFS. | Install the current kernel and reboot. |
| `/dev/kvm is there, for the group kvm alone (root:kvm 0660)` | `/dev/kvm` exists with owner `root`, group `kvm` and mode `0660`. | Turn on SVM or VT-x in the firmware; on a cloud VM, use a type with nested KVM (on EC2, the line names the instance setting). If the device has another group: `sudo udevadm trigger --action=add /dev/kvm`. |
| `kernel modules loaded: dm_mod nf_tables nf_conntrack` | Each module is in `/sys/module`. | `sudo deploy/host-prepare.sh` |
| `KSM is off` | `/sys/kernel/mm/ksm/run` is `0`, or the file does not exist. | `echo 0 \| sudo tee /sys/kernel/mm/ksm/run`. `host-prepare.sh` keeps it off across reboots. |
| `no swap is in use (swapon --show prints nothing)` | `/proc/swaps` lists no swap. A save holds a running disk while it reads memory that must stay in RAM ([host requirements](host-requirements.md#every-server)). | `sudo deploy/host-prepare.sh` switches swap off and masks `swap.target`, so that none is switched on at boot (undo: `sudo systemctl unmask swap.target`). Swap that something else switches on, such as `zram-config`, `cloud-init`, a script or a `.swap` unit enabled under another target (`systemctl list-units --type swap`), must be stopped there. |
| `node tools: lvm lvs lvcreate dmsetup udevadm nft conntrack iptables ip debugfs mke2fs systemd-run` | Each program is on the `PATH`. | `sudo deploy/host-prepare.sh` |
| `/usr/local/bin/cloud-hypervisor is Cloud Hypervisor v55.0 (SHA-256)` | The file is executable and has the pinned SHA-256. | `sudo deploy/host-prepare.sh` |
| `the volume group <vg> exists` | `vgs <vg>` finds it. | `sudo deploy/host-prepare.sh --pool-device <device>` |
| `<vg> has extents of 4 MiB` | The group's extent size is 4 MiB. The node refuses any other. | The group was made by hand, and the node never ran on it, so it holds no Sandbox disk. Remove it with `sudo vgremove <vg>` and `sudo pvremove <device>` for each device, then run `sudo deploy/host-prepare.sh --pool-device <device>` (with `--vg <vg>` for another name). |
| `<vg> is on plain disks or their partitions (no md, device-mapper or loop)` | Every physical volume is a whole drive or a partition of one. Loop devices pass only in a lab group. | The node refuses such a group. If a device was added to it later with `vgextend`, take it out again with `sudo vgreduce <vg> <device>` (the node has put nothing on it) and restart `ortam-node`. If the group was made that way, the node never ran on it: remove it with `sudo vgremove <vg>` and `sudo pvremove <device>` for each device (for md, also `mdadm --stop` and `mdadm --zero-superblock`), then run `sudo deploy/host-prepare.sh --pool-device <device>` on plain disks. |
| `<vg> has every drive it had (no physical volume missing)` | LVM reports no missing physical volume. | Replace the drive. Until then the node serves whole volumes and makes none. |
| `LVM scans no logical volumes (devices/scan_lvs = 0)` | `lvmconfig --type full devices/scan_lvs` prints `scan_lvs=0`. | Set `scan_lvs = 0` in `/etc/lvm/lvm.conf`. |
| `/etc/udev/rules.d/59-ortam-<vg>.rules keeps udev off the node's volumes` | The file holds exactly the rule `host-prepare.sh` writes. | `sudo deploy/host-prepare.sh` |
| `the user ortam-ssh exists` | | `sudo deploy/host-prepare.sh` |
| `the VM slots <first>-<last> have their users (ortam-vm<slot>, uid 70000 + slot)` | Each slot of the node has its user. The check reads the node's slot count from `/run/ortam/slots/<base>`, or takes 1.5 per online CPU when that file is missing. | `sudo deploy/host-prepare.sh --vm-slots <first>-<last>` |
| `/run/ortam is root's and open to read (root:root 0755)` | | `sudo deploy/host-prepare.sh` |
| `/run/ortam-ssh is ortam-ssh's alone (ortam-ssh:ortam-ssh 0750)` | | `sudo deploy/host-prepare.sh` |
| `/var/lib/ortam is root's alone (root:root 0700)` | | `sudo deploy/host-prepare.sh` |
| `/var/lib/ortam-ssh is root's, readable by ortam-ssh (root:ortam-ssh 0750)` | | `sudo deploy/host-prepare.sh` |

### The node as set up

| Line | What it means | Fix |
|---|---|---|
| `<vg> is no lab group` (warning) | The group has no `ortam.lab` tag. A lab group sits on loop files and is not for production. | Make the group on plain disks. |
| `<vg> is ortam-node's (tagged ortam.binding=)` | The node took the group. | Start `ortam-node`: it takes an empty group as it starts (`journalctl -u ortam-node`). |
| `<vg> is the group of the node's state directory (<state dir>/volumes.json)` | The group's binding tag and UUID are the ones in `volumes.json`. The node refuses a group its state directory does not name. | Give the node the state directory it ran with, or take the group over ([Add a server](add-a-server.md)). |
| `no device of <vg> is suspended` | `dmsetup` shows no suspended device of the group. | `journalctl -u ortam-node`. A node that starts puts right what a dead one left. |
| `the kernel counts the I/O of <vg>'s volumes (queue/iostats = 1)` | Every device of the group counts its I/O. The node refuses to save or wipe a volume whose writes it cannot count. | A udev rule or a tuning tool turned it off: undo that. |
| `no volume of <vg> is somebody else's` (warning) | Every volume has a name the node uses. The node keeps other volumes and leaves their room alone (`foreign_disk_mib` in cluster status). | Remove them; their room is the node's after its next start. `lvremove` by hand on the group is not supported otherwise. |
| `<vg> has nothing left to wipe` (warning) | No `trash_` volume is left. | Nothing: the node wipes in the background, and a Start that needs the room waits for it ([Capacity](capacity.md#wiping-before-reuse)). |
| `the newest installed kernel is the one running` (warning) | No newer kernel is installed in `/boot`. An unattended upgrade installs one at any time, also right after a fresh install; the server runs Sandboxes as before. | [Reboot the server](reboot-a-server.md) when it suits: until then it runs without the new kernel's fixes. |
| `the clock is synchronized (NTP)` | `timedatectl` says the clock is synchronized. Right after boot, before the first time sync, it fails. | `sudo timedatectl set-ntp true`; check `systemd-timesyncd`. |
| `ortam-node is enabled and running` | | `journalctl -u ortam-node` |
| `ortam-resume@<vg> is enabled and running` | Without it the node saves no running disk, and a disk that a dead node left suspended stays so. | `sudo systemctl enable --now ortam-resume@<vg>.service`; `journalctl -u ortam-resume@<vg>` |
| `the ortam-guest the node delivers to its VMs (<path>) is a program` | The file named by the node's `--guest-bin`, by default `/usr/local/bin/ortam-guest`, is an ELF program. The node refuses to start without it. | Install the `ortam-guest` of the node's release there. |
| `ortam-ssh is enabled and running` | | `journalctl -u ortam-ssh` |
| `the node's nftables table inet ortam_<base> is loaded` | | `journalctl -u ortam-node` |
| `the node's key and certificate are root's alone (0400)` | `/var/lib/ortam/identity/identity.pem` | Enroll the server again ([Add a server](add-a-server.md)). |
| `the cluster CA certificate the node trusts is root's alone (0400)` | `/var/lib/ortam/identity/ca.pem` | Enroll the server again. |
| `the node's certificate is valid for 7 days more` | Control renews a node's certificate in its heartbeats once less than 30 of its 90 days are left, so one this close to its end is not being renewed. | It renews through Control. If it expired, enroll the server again. |
| `the SSH host key is ortam-ssh's alone (0400)` | `/var/lib/ortam-ssh/ssh_host_ed25519` | `sudo chown ortam-ssh:ortam-ssh` and `sudo chmod 0400` on that file. |
| `the SSH host certificate is valid for 6 hours more` | It lasts a day and comes with the node's heartbeats. | `journalctl -u ortam-node` |

## Checks on the Control machine

| Line | What it means | Fix |
|---|---|---|
| `PostgreSQL 16/main is running` | | `journalctl -u postgresql@16-main` |
| `ortam-control is enabled and running` | | `journalctl -u ortam-control` |
| `the daily full backup timer is enabled and waiting` | `ortam-backup-full.timer` | `sudo systemctl enable --now ortam-backup-full.timer` |
| `/etc/ortam/control is ortam-control's alone (0700)` | | `sudo chown ortam-control:ortam-control /etc/ortam/control` and `sudo chmod 0700 /etc/ortam/control`. The fix line `ortam-doctor` prints names only the `chmod`. |
| `/etc/pgbackrest.conf, with the storage keys and the backup passphrase, is postgres's (0640)` | | `sudo chown postgres:postgres` and `sudo chmod 0640` on the file. |
| `/etc/ortam/control/<file> is ortam-control's alone (0400)` | One line each for `database.url`, `master.key`, `s3.credentials` and `api.key`. | `sudo chown ortam-control:ortam-control` and `sudo chmod 0400` on the file. |
| `the API certificate /etc/ortam/api.crt is valid for 7 days more` | | Put a new certificate and key in place ([Expose Control](expose-control.md)) and restart `ortam-control`. |
| `the API answers on its address with that certificate` | `GET /health` at `ORTAM_API_URL`, sent to this machine, succeeds within 10 seconds and the certificate is trusted. | `journalctl -u ortam-control` |
| `the database backups go to object storage (repo1-type=s3)` | pgBackRest's `repo1-type` for the stanza is `s3`. A repository on this machine dies with it. | See [Disaster recovery](disaster-recovery.md). |
| `the database backups go to a bucket of their own, not the Sandboxes' bucket` | For backups and for the WAL archive, pgBackRest's bucket is not the Sandboxes' bucket at the same endpoint. It compares names: another name of the same store is not seen. | Move the repository: [A bucket of their own](disaster-recovery.md#a-bucket-of-their-own). |
| `Control's internal listener is on the one address the servers reach it at (--internal-listen in /etc/ortam/control.env)` (warning) | `--internal-listen` names one address; or it is `0.0.0.0` on a machine with one IPv4 address (loopback and Sandboxes' interfaces left out), or as setup was told with `--internal-address 0.0.0.0` (`ORTAM_INTERNAL_ADDRESS=0.0.0.0` in `control.env`). On `0.0.0.0` with more addresses, a Sandbox of another server reaches the listener at an address its server does not keep it from. | Move it as [Expose Control](expose-control.md#the-internal-listeners-on-one-address) says; if the servers reach Control through NAT, add `ORTAM_INTERNAL_ADDRESS=0.0.0.0` to `/etc/ortam/control.env`. |
| `pgBackRest keeps seven full backups or more (repo1-retention-full in /etc/pgbackrest.conf)` (warning) | `repo1-retention-full` is set to 7 or more. Fewer leave fewer days to restore from. | Set `repo1-retention-full=7`. |
| `the newest backup in the repository is less than 2 days old` | pgBackRest's newest backup without an error ended less than 2 days ago. | `sudo systemctl start ortam-backup@full.service`; `journalctl -u 'ortam-backup@*'` |
| `an off-server copy of the Master Key and the backup passphrase was confirmed` | You confirmed the copy for the Master Key and the backup passphrase as they are now. A changed key or passphrase needs a new confirmation. | `sudo deploy/setup.sh control` at a terminal, in the directory of the installed release: it asks for the copy. |

Then `ortam-doctor` runs `ortam-control check` as the user `ortam-control`, with the settings in `/etc/ortam/control.env`, and prints each of its results as a line that starts with `Control:`. If that command prints no report (for example, it cannot connect to the database), one line fails: `ortam-control check ran`, with the command to run it by hand.

### ortam-control check

`ortam-control check` goes through the code the service itself uses, with the service's settings, so a pass means the service can do the same now. It does not migrate the database and changes no data in it. It prints `{"checks": [...]}`, one entry per check with `name`, `ok`, `detail` and, when it did not pass, `fix`. A warning has `"ok": false` and `"warning": true`, and `ortam-doctor` shows it as a warning. The exit status is `1` when a check failed; a warning alone does not count.

| Name | What passes | Fix |
|---|---|---|
| `database` | The database has every migration of this binary, and the cluster is bootstrapped. | Setup creates and bootstraps the database: run it again. If the schema is older, start `ortam-control`: it migrates as it starts. |
| `restore` | The database is not a restored one that is still to be marked restored. | Follow [Disaster recovery](disaster-recovery.md#5-mark-the-database-restored): `mark-restored`, then a new full backup. |
| `master_key` | The Master Key opens the cluster CA and the SSH host CA in the database. | Put back the Master Key from your off-server copy, as `ortam-control`'s file with mode `0400`. |
| `object_storage` | Under `packs/.doctor/` in the bucket: a create-only write, a second create-only write that must not replace the first, a read that returns the first bytes, a listing that shows the object at its size, and a delete. | Check the storage endpoint, region, bucket and credentials Control is given. If the detail says that a create-only write replaced the object, the store ignores `If-None-Match`, which Ortam's create-only writes need. If this machine does not trust the store's certificate authority, add it on Control and on every server: copy it as a `.crt` file to `/usr/local/share/ca-certificates/`, run `sudo update-ca-certificates`, then restart `ortam-control` (and `ortam-node` on each server). If the system's trust store has no usable certificate, install `ca-certificates` or fix the files of `/etc/ssl/certs`, then restart `ortam-control`. |
| `wal_archive` | PostgreSQL archives a new WAL segment within 10 seconds. It fails when `archive_mode` is off. After `mark-restored` it also fails until a backup taken since then is reported. | After a restore: `sudo systemctl start ortam-backup@full.service`. Otherwise: `sudo -u postgres pgbackrest --stanza=ortam check`, and read `pg_stat_archiver`. |
| `backup` | The backup job reported a backup less than 26 hours ago. Between 26 hours and `--backup-max-age-secs` (2 days) it is a warning: the daily backup did not run or failed. After that it fails, and garbage collection is paused. | `sudo systemctl start ortam-backup@full.service`, and read `journalctl -u ortam-backup@full.service`. |
| `oldest_backup` | The oldest backup the repository keeps was started at most 8 days ago, or none was reported yet. Older is a warning: daily full backups failed, pgBackRest keeps the older ones until seven new ones succeed, and garbage collection keeps unused objects as long ([capacity](capacity.md#how-long-unused-objects-stay)). | Read `journalctl -u ortam-backup@full.service`. |
| `bucket` | What Control stored in the Sandboxes' bucket is below 80% of the bucket's limits (`--bucket-max-objects`, `--bucket-max-bytes`). From 80% it is a warning, from 90% it fails. The detail gives both figures and what they leave out. | [When the bucket is full](capacity.md#when-the-bucket-is-full). |
| `platform_artifacts` | A default base image and a default kernel are registered, and the archive of each is in the bucket. | Build and register them: [Platform artifacts](platform-artifacts.md). |

## This machine's release

`deploy/setup.sh` records the machine's release in `/etc/ortam/installed`: the release, the version of its programs, the parts whose setup finished (`parts=`), and the SHA-256 of every file it installed ([Upgrade](upgrade.md)). Every check below that fails has the same fix: [When ortam-doctor finds a release that does not match](upgrade.md#when-ortam-doctor-finds-a-release-that-does-not-match).

| Line | What it means |
|---|---|
| `this machine's record of its release (/etc/ortam/installed) exists` | Fails when the file is missing. |
| `this machine's record of its release (/etc/ortam/installed) is whole` | Its `release=`, `version=` and `parts=` lines are there, and its last line is `end`. |
| `every file of release <release> (version <version>) is as installed (/etc/ortam/installed)` | Every file the record names exists and has the recorded SHA-256. The detail lists the files changed since and the files missing. |
| `the setup of a part finished on this machine (...)` | Fails when the record names no finished part and neither settings file exists. |
| `systemd runs <units> as their files are (no daemon-reload is due)` | For each finished part: no unit of it waits for `systemctl daemon-reload`. |
| `<unit> runs <program> of release <release> (version <version>), as installed` | For each finished part: each service that runs is running the recorded build of its program (`ortam-control`; or `ortam-resume`, `ortam-node` and `ortam-ssh`). |
| `the setup of <part> finished (the record's parts: ...)` | Fails for a part whose settings file exists and whose setup did not finish. |
| `the settings of <part> exist, as its setup finished` | Fails for a finished part whose settings file is gone. |
| `nothing of <part> is enabled, running or enrolled without its settings` | Fails for a part without its settings file whose services are enabled or running, or, on a server, whose node identity is there. |
