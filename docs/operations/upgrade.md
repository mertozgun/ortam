# Upgrade

A machine has one release, whichever parts it runs: Control, a server that runs Sandboxes, or both. `deploy/setup.sh` installs the whole release on every machine it sets up: the programs `ortam-control`, `ortam-node`, `ortam-resume`, `ortam-guest`, `ortam-ssh` and the `ortam` CLI in `/usr/local/bin` (its `NODE_PROGRAMS`, with `ortam-control` and the CLI), `ortam-doctor` (`deploy/doctor.sh`, as `/usr/local/sbin/ortam-doctor`), the backup script and the systemd units from `deploy/systemd`. It records them in `/etc/ortam/installed`: the release, the parts whose setup finished (`parts=`), and the SHA-256 of every file.

`sudo deploy/setup.sh upgrade`, run in the new release's directory, replaces all of them on that machine and restarts the services of each part the machine runs. Upgrade the Control machine first, then the servers one at a time. On a machine that runs both, one upgrade does both, Control first. Sandboxes keep running throughout.

The order of the protocols and a server ahead of Control were rehearsed on a lab server with one Control and one server, upgraded to a build of the next protocol and release ([`exp22-upgrade-2e96ba7-lab2`](../evidence/exp22-upgrade-2e96ba7-lab2.json)). That rehearsal replaced the programs by hand, before `setup.sh upgrade` existed, on the storage design from before [ADR 0025](../decisions/0025-local-disks-and-captures.md) and before `ortam-resume` existed. `setup.sh upgrade` itself ran in the release qualification, on two servers that both run Sandboxes, Control's machine first: from `273ffaf` as `0.1.0-previous` to `7e029ca` as `0.1.0`, then to `2ce1a60`, also `0.1.0` (told apart by the programs' SHA-256), all three of one database schema and one protocol version, each machine in 5.0 to 9.1 seconds, with a Sandbox running on each server and an SSH session and an Execution open across Control's upgrade; afterwards both servers reported the new release, ran its programs and passed `ortam-doctor`, and the Sandboxes kept their VMs and bytes ([`qual-d`](../evidence/qual-d-273ffaf-1.json), [`qual-d-final`](../evidence/qual-d-final-273ffaf-1.json)).

## Upgrades go forward

Upgrade Control first, then the servers one at a time. An upgrade cannot be undone in this release: a problem is fixed forward, with the next release. Setup refuses a release older than the database. A database backup is for [disaster recovery](disaster-recovery.md), which restores the latest state; it is not a way back to the release before.

## Why this order

Each release has one protocol number for what Control and servers send each other. Control serves servers of its own protocol and of the one before. An upgraded Control therefore still serves the servers that are not upgraded yet, and you upgrade a server only once Control is upgraded. A Control and a server that do not work together refuse each other's requests with `412` and a message that names both protocols and which side to upgrade. A server two protocols behind Control is refused: upgrade through the release in between.

`ortam cluster status` shows each part's release and protocol (`version`, `protocol`), and `protocol_supported: false` for a server Control does not serve ([Watch a cluster](monitoring.md)).

## Before you start

Run no `ortam-control` host command of the new release before Control is upgraded: every `ortam-control` command except `check` and `openapi` first applies its release's database migrations.

`setup.sh upgrade` stops before it stops or writes anything when:

- the machine's record `/etc/ortam/installed` is missing or cut short, or the setup of a part the machine has did not finish ([below](#when-ortam-doctor-finds-a-release-that-does-not-match));
- the new release's `ortam-control check --schema`, which reads the database and nothing else, does not take the database as it is or migrate it: one a newer release migrated, one still recovering from a restore, or one not marked restored yet;
- on a server, a host check of the new release fails. A release can ask more of a server than the one before.

Read the release notes for two things:

- **The database changes.** Control applies the new release's migrations when it starts. An older `ortam-control` then refuses that database: `the database was migrated by a newer release (migration <n>); install that release or newer`.
- **The server's state files change.** A server keeps a record of each running VM. A node that cannot read one refuses to start and names the file: `the VM record <file> is damaged or was written by a release of ortam-node that this one does not read`. A release that changes these records keeps running VMs working across the node's upgrade, or its upgrade refuses while VMs run on that server ([release checklist](../release-checklist.md)). Only the VM records are checked this way; the node's other records (of saved disks, of each Sandbox's runs) are not.

## Upgrade Control

In the new release's directory, on the Control machine:

1. Run the upgrade:
   ```console
   $ sudo deploy/setup.sh upgrade
   ```
   It stops `ortam-control`, puts the release's files in place, reloads systemd, starts `ortam-control` and waits until the API answers, then restarts the backup timer and a backup that is running. While Control's internal listener is on every address (`--internal-listen 0.0.0.0:8081`) of a machine with more than one IPv4 address, and setup was not told to keep it so (`--internal-address 0.0.0.0`), it says so and leaves it: [expose Control](expose-control.md#the-internal-listeners-on-one-address) says how to move it. In layouts 1 and 2 the Control machine is also a server: the same run then upgrades it as a server, as below. Last, it writes the record and runs `ortam-doctor`.
2. Check: `GET /health` answers `200`, and `ortam cluster status` shows the new `control.version` and `control.protocol`, and every server `online`, its `PROTOCOL` column without `(not served)`.

Until every server is upgraded, a server of protocol 1 gives each save at most 540 s, as v0.1.1 did, and Control starts disks above 80 GiB only on servers of protocol 2 or later. The upgraded Control allows disks up to 100 GiB by default (`--max-disk-gib`), where v0.1.1's default was 50. A disk between 50 and 80 GiB created before its server is upgraded can therefore land on a protocol-1 server, whose save of a disk rewritten whole may not finish in its 540 s and is retried until that server is upgraded; nothing is lost. To avoid it, set `--max-disk-gib` to its old value in `/etc/ortam/control.env` for the upgrade, and raise it once every server reports protocol 2.

While Control is away, Sandboxes and Executions keep running, and new logins and Starts are refused ([contract](../contract.md#when-control-or-a-server-restarts)). In the rehearsal Control was away for 0.21 s, and an Execution that ran across the restart ended normally with all its output.

## Upgrade a server

One server at a time:

1. Let the Executions on the server finish, or accept that they end. When `ortam-node` stops, the guest closes the input and the output of the command an Execution runs, but does not kill it. A command that then writes output gets `SIGPIPE`, and one that reads its input gets end of file. A command that does neither keeps running in the Sandbox until it ends or its timeout kills it. In the rehearsal the API then showed that Execution with outcome `unknown` and `finished: false` until its Sandbox was stopped. Open SSH sessions to this server end when `ortam-ssh` stops; users reconnect.
2. In the new release's directory, run `sudo deploy/host-prepare.sh --check`, and do what a failed check says before you go on. Give it the `--vm-slots` and `--vg` the server was prepared with, if any. The upgrade runs the same checks and refuses while one fails.
3. Run the upgrade:
   ```console
   $ sudo deploy/setup.sh upgrade
   ```
   It puts the release's udev rule of the group in place and has udev look at the group's volumes again under it ([host requirements](host-requirements.md)). When the node listens on every address (`--listen 0.0.0.0:<port>` in `/etc/ortam/node.env`), it asks Control which address the node is enrolled at and, when that is an IPv4 address of the server at that port, changes `--listen` to it ([expose Control](expose-control.md#the-internal-listeners-on-one-address)); otherwise it says why and goes on. It stops `ortam-ssh`, then `ortam-node`, and puts the release's files in place. `ortam-resume@<group>` keeps running meanwhile: it ends any hold that the stopped node left on a disk ([ADR 0025](../decisions/0025-local-disks-and-captures.md), point 6). Then it restarts `ortam-resume@<group>` (it stops it and starts it again), starts `ortam-node`, waits until the node listens and has its SSH host certificate from Control, and starts `ortam-ssh`. An upgrade that stops part way can leave some of these services stopped and the record at either release: do what its error or `ortam-doctor`'s failed check says (the upgrade ends with a doctor run, whose failure is not repaired by running the upgrade again), then run the upgrade again from the same release ([When ortam-doctor finds a release that does not match](#when-ortam-doctor-finds-a-release-that-does-not-match)). The group is `ortam_vg` unless the node's `/etc/ortam/node.env` names another with `--vg`. Last, it writes the record and runs `ortam-doctor`.

   The node gives the new `ortam-guest` to each VM it starts from then on; running Sandboxes keep the agent they booted with until their next Start. In the rehearsal the server was away for 0.58 s.
4. Check: `ortam cluster status` shows the server `online` with the new `version` and `protocol`.

The Sandboxes' VMs keep running across the restart: each runs in a systemd unit of its own. In the rehearsal the guest kept its boot id and its files.

## When ortam-doctor finds a release that does not match

`sudo ortam-doctor` compares the machine with its record ([ortam-doctor](doctor.md#this-machines-release)). Setup writes the record before it installs a file, without the part it sets up, and adds the part when that part's setup finished; it also leaves out the other part when files of that part were missing, because their services are not restarted with them. `setup.sh upgrade` writes the record last. A part is set up once its settings file exists (`/etc/ortam/control.env`, `/etc/ortam/node.env`).

- **A setup that did not finish:** run `sudo deploy/setup.sh control` (or `node`) again, from the release that started it, which the record names. It goes on from where it stopped.
- **An upgrade that did not finish** (the record names the release before, and the files are of both): run `sudo deploy/setup.sh upgrade` again, from the release you were upgrading to.
- **A file you changed:** setup refuses it. Remove the file and run setup again, which puts back the release's copy. Make local changes with a systemd drop-in (`sudo systemctl edit <unit>`) instead.
- **A unit systemd has not loaded, or a program running another build:** run `sudo deploy/setup.sh upgrade` from the release the record names. It reloads systemd and restarts every Ortam service of the machine in order.
- **Files of the other part missing:** setup of one part puts them back but does not restart the other part's services, so the other part's setup is then not finished. Run that part's setup too.
- **The record lost or cut short:** run setup for every part the machine has, from the release whose files are on it. On a machine with both parts, `ortam-doctor` at the end of the first setup reports the other part as not finished until its setup has run too. If the files are of two releases (an upgrade stopped, then the record was lost), stop the services, remove the files that are not of the release you are moving to, and run setup for each part from that release.
- **Giving up a setup that did not finish** (only one that did not finish: a finished part is upgraded, not given up): stop and disable its services, then remove its settings file. For Control: `sudo systemctl disable --now ortam-control.service ortam-backup-full.timer` and `sudo systemctl stop 'ortam-backup@*.service'`. For a server: `sudo systemctl disable --now ortam-node.service ortam-ssh.service ortam-resume@<group>.service`, then remove the node's identity (`/var/lib/ortam/identity`), and if it enrolled, revoke it on Control with `ortam-control node revoke <id>`.

Setup and upgrade refuse what is unsafe and say why, before they change anything it concerns:

- Upgrade refuses all of the cases under [Before you start](#before-you-start) before it stops a service or writes a file.
- Setup refuses a machine set up at another release, or files that are not its release's, before it writes anything. It refuses a release older than the database, or a database still recovering from a restore, before it installs a file of the release or starts a service of Ortam.
- `setup.sh upgrade` refuses a part whose settings are gone while its setup finished, its services are enabled or running, or its node identity is there. `setup.sh control` and `setup.sh node` refuse the same for the other part.

On a machine where nothing is set up yet, such as one whose first setup stopped early, setup of any release removes the files and the record left there and installs its own.

## When the order was wrong

Control refuses a server that is ahead of it. The server's log says `heartbeat returned 412 Precondition Failed: … the node speaks protocol 2 and Control speaks protocol 1: upgrade Control first, then the nodes`, Control logs `node_protocol_refused`, and cluster status shows the server's protocol with `protocol_supported: false`. Its VMs keep running. Upgrade Control.

If that lasts longer than `--node-timeout-secs` (60 s by default), Control marks the server `unreachable` and its running Sandboxes `Lost`, as for a server that stopped reporting; the VMs still run. Once Control serves the server again and the server reports them, they are `Running` again in the same VM, with nothing lost.
