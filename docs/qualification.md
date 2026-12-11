# Qualification of a release

The last runs before a release is tagged. They install the release commit on machines nobody prepared by hand and do what an operator does: install, add a server, upgrade, lose the Control machine, connect an editor, set the bucket policy. They look for what can still be wrong at release, not for what the bare-metal runs already show at the same commit: `exp14` (the gates), `exp16` (the restore drill) and `exp40 g1` (the local disks under load) are not repeated here.

The scripts are in [`qualification/`](../qualification/qual.py). They run on the operator's computer and reach the machines over SSH. Each item writes one receipt into [`docs/evidence/`](evidence/README.md).

## Items

| Item | What it shows | Receipt |
|---|---|---|
| A | [Install](operations/install.md) as written on fresh machines: Control with a node on one server (layout 1, the previous release), and, after C, Control on its own machine with a server apart (layout 3, the release, which must be the fixed release). A stopped Sandbox, started with no server named, starts from its own disk. Before C, the server that becomes `dr-1` is installed with the fixed release only (layout 1, its own buckets and keys), then reinstalled for C: the run's fresh install of the release shipped, Control and node | `qual-a-layout1`, `qual-a-layout3`, `qual-a-fresh-fixed` |
| H | On each fresh server: the pool partition taken out of the root mirror (install.md step 2) and wiped, `host-prepare.sh`, the node taking and wiping its volume group. A marker written on the drive before is found neither on the drive nor in a Sandbox's disk | in A's and B's receipts |
| B | A second server joins layout 1, at the previous release, which is then layout 2; a stopped Sandbox on the server with less free memory starts there, from its own disk, with no server named. After D, on the fixed release, [add a server](operations/add-a-server.md) again: `node-2` revoked ("Remove a node's access") and enrolled again with a new token ("Enroll a node again"), which runs the fixed release's join; then a Sandbox on each server is stopped and started on the other server from storage with the same bytes | `qual-b`; `qual-b-fixed` |
| D | [Upgrade](operations/upgrade.md) from the previous release to the fixed release (`fixed_commit`, the release shipped; built here as install.md's step 1) with `setup.sh upgrade` from its tarball, on the Control machine (also `node-1`) first, then on `fresh-2`: each exits 0, then Control and every server report the release and `ortam-doctor` passes on each machine; a Sandbox running on each server, and an SSH session and an Execution on `node-2` open across the Control upgrade (the session for 7 minutes, past the 5 minutes `ortam-ssh` keeps a session open without answers from Control); after each server's upgrade the release reported, doctor passing and `ortam-resume` running, and after both the same VMs and bytes and every program the build's; a Snapshot of each running disk, then B's move | `qual-d` |
| F | A server set up by the scripts is rebooted: layout 3's, which runs only a node, first through systemd (`systemctl reboot`, [reboot a server](operations/reboot-a-server.md)), then by a hard reset (`f-reset`: sysrq `b`, no stop and no sync, the path of a power cut or a crash). After the systemd reboot a Sandbox left running is `Stopped` with `stop_reason` `server_shutdown`, its save `current` at the first `Stopped` read (its 64 MiB save ends well inside the 120 s the shutdown gives saves), and no read through the reboot shows it `Lost`. After the hard reset: a Sandbox left running is `Lost` once the server reports (`rollback_to_restore_point` while the server is away longer than `--node-timeout-secs`; `local_disk_intact` at its first heartbeat back after such an absence, its second after a shorter one), and `Stopped` with `stop_reason` `vm_lost` once the background save ends. Both read the Sandbox through the whole reboot; `qual-f-reset` holds the last `Lost` read's recovery state, whether any read carried a save retry error, and the stop reason and save status it ended with; F waits for that save before it starts the Sandbox, and fails if a save retry reports an error or the Sandbox stays `Lost`. A plain Start boots its local disk. What cluster status shows while it does not report (how long until `unreachable`, the largest gap between two heartbeats Control recorded, `/health`; a reboot shorter than Control's node timeout plus its sweep is not marked `unreachable`), and after it ([install](operations/install.md#after-a-reboot)): the Sandbox starts from its own disk with its bytes, a Snapshot of it succeeds, `ortam-resume` runs, doctor (once the clock is synchronized) and status are clean | `qual-f`, `qual-f-reset` |
| E | On layout 2 at the fixed release: VS Code in a `large` Sandbox (the size the API gives VS Code with an agent), driven by the exp33 driver over an SSH tunnel ([`vscode.py`](../qualification/vscode.py)): a repository opened, a file edited and saved, go to definition, a terminal, a build; only a memory sampler runs beside it | `qual-e` |
| N | From a Sandbox on each server of layout 2 at the fixed release, and from one on layout 3's server: one connection to each port of [networking](operations/networking.md) on the other machine and on its own host (its address and the Sandbox's gateway). `8081` gets TLS without a client certificate and then a node's heartbeat (`POST /internal/v1/nodes/heartbeat`), `9101` a TLS handshake. Its own host answers nothing; on the other machine `8443` and `2222` answer where they run, `5432` is not reached, and Control's internal port `8081` and the node port `9101` give no answer | `qual-n-fixed`, `qual-n-layout3` |
| X | On layout 2 at the fixed release: `node-1`'s certificate calling `node-2`'s RPC, and `node-2`'s calling `node-1`'s exec, are each answered 403; an SSH key revoked while a session into a Sandbox on `node-2` is open ends that session | `qual-x-fixed` |
| P | On layout 2 at the fixed release, the last item there: traffic between Control and `node-2` dropped on `node-2` (an nftables table of the drill's own, on that host only). `node-2` goes `unreachable`, a Start with no server named lands on `node-1`, `fresh-2` is then powered off (an operator confirms only a server that is off), `fence-confirm` and `start --recover` bring a Sandbox of `node-2` up on `node-1` from storage; powered on, without the drop, `node-2` comes back through quarantine, a new join and promotion as [add a server](operations/add-a-server.md) says | `qual-p` |
| post-publish | The [release checklist](release-checklist.md#publication)'s step 9, after the publish: [install](operations/install.md) layout 1 on `fresh-2`, reinstalled, as a person follows the page. Step 1 clones the public repository at the published tag. The inventory's `published_release` names the repository, the tag and the published commit. The clone and the tag must both be at that commit, and its files must be the release commit's as `export.sh` changes them: each receipt as `scrub.py` makes it with the commit's `labels.tsv`, and `deploy/artifacts/url` naming the tag's release. Otherwise nothing is built. Setup runs with its own download location (no `--artifacts-url`: the images come from the release's assets on GitHub) and two new buckets, then the smoke (no server named, SSH, stop with the save current, start with the same bytes, doctor, status). This computer's CLI is built from the same tag (install.md step 5) and must report its version | `qual-post-publish-<tag>` |
| C | The Control machine is powered off; [disaster recovery](operations/disaster-recovery.md) onto a machine that never held an install: steps 1 to 11 of the page run by the scripts in the page's order, with no person at the terminal, steps 10 and 11 through the API the `ortam` commands call. Then one garbage collection run on the restored database, and every Sandbox starts with the bytes it had: stopped, running (its disk promoted from quarantine), and a clone of a Snapshot; SSH into one works | `qual-c` |

Every step the plan once had a person do (setup's prompts at install and at the restore, VS Code, disaster recovery) runs from a script that follows the page; the receipts say `operator_steps: scripted from the docs`.

"The previous release" is the release before this one as a person gets it: a clone of the public repository at its tag (the inventory's `previous_release`: the repository, the tag and the commit the tag names), built with its own `deploy/build-release.sh`. Layout 1 is installed with it, B joins at it, and D upgrades from it, across whatever the release changed in the database, the node's records and the protocol.

## Receipts

A receipt holds facts and nothing else: each has a name listed in [`receipt.py`](../qualification/receipt.py) and a value of a fixed kind (a number, yes or no, one of a few words, a version), per machine or Sandbox where it says (`fresh-2`, `d-1`). No command, output, error message or stderr reaches it. Where a fact has an expected value, a different one, or one that could not be kept, is listed under `unexpected`; where a person must judge (E's answers and memory, the times), the receipt holds the fact and no verdict. Times are wall time on this computer, SSH included. Before a receipt is written it passes the repository's check for private details and is searched for every value of the inventory. Everything the commands print goes to `run.log` in the state directory, outside the repository; setup's terminal in step 3, which shows the Master Key, is not recorded at all.

Each receipt records the SHA-256 of the programs and tarballs it built or ran, per build (`p-release-<program>`, `t-release`) and per machine (`p-fresh-2-<program>`), so a later commit that differs from the release only in the scripts can be shown to hold the same bytes. `qual-a-layout1` also holds the previous release's commit (`previous_commit`).

## Machines

Three Hetzner servers and no other machine, each reinstalled from scratch by [`reinstall.py`](../qualification/reinstall.py) (Robot's rescue system, both drives emptied, `installimage` with Ubuntu 24.04 as Hetzner installs it by default: swap, `/boot` and `/` each a RAID 1 of both drives). It and [`qual.py`](../qualification/qual.py) read the Robot account from `$ORTAM_QUAL_ROBOT` (by default `~/.config/ortam-qual/robot.json`); `reinstall.py` reads the object storage keys from `$ORTAM_QUAL_S3` (by default `~/.config/ortam-qual/s3.json`). The labels are roles; one server can have two at different times, reinstalled between them:

| Label | Server | Used |
|---|---|---|
| `fresh-1` | an AMD Ryzen 5 3600 (12 threads), 64 GB, 2 × 512 GB Samsung client NVMe | Control and `node-1` of layout 1, then of layout 2; lost in C |
| `fresh-2` | the other AMD Ryzen 5 3600 | `node-2` of layout 2, the server that stays in C; reinstalled: `node-1` of layout 3, rebooted in F |
| `dr-1` | the Intel Xeon E-2176G (12 threads), 64 GB, 2 × 960 GB Samsung PM983 | the fresh install of the fixed release (layout 1); reinstalled: C's new Control machine |
| `l3-control` | the same server as `dr-1`, reinstalled after C | Control of layout 3 |

C restores an AMD Control machine's database onto the Intel one. `reinstall.py` leaves each with the login user `qual` with `sudo` without a password and root's SSH keys (install.md builds as a normal user; a name starting `ortam` would be taken for one of Ortam's users by the check for an earlier install), the qualification's object storage keys in a file of root's alone (`/etc/ortam-qual/s3.env`), and the lab's egress guard (`ortam-lab-egress-guard.service`, which that check accepts). The volume group takes the second drive's partition 3, a member of the root mirror, which install.md's step 2 takes out of it (`raid` in the inventory). `reinstall.py` refuses a server that holds a receipt this computer does not, or whose system it cannot read ([`host_receipts.py`](../qualification/host_receipts.py); `--discard-receipts` overrides). `reinstall.py --dry-run` changes nothing and says what it would do.

No firewall, or the ports of [install](operations/install.md#what-you-need) open between the machines and to the operator's computer. Six empty buckets (two more for `post-publish`, after the publish) in Hetzner Object Storage `nbg1`, made with [`remote/s3.py`](../qualification/remote/s3.py) on one of the servers, with the storage keys there: per install, the Sandboxes' bucket, with install.md's bucket policy, and the backup bucket (`--backup-bucket`, which setup refuses to be the same). The release candidate's two archives are those the previous release published, when `deploy/artifacts/` pins the same ones: `artifacts_url` is that release's download address; otherwise they are in a seventh bucket, under a path of random letters that `artifacts_url` names.

## Before the run

- The release commit holds the local disks (ADR 0025) and the release's work. This checkout is at it, or at a later commit that differs from it only in `qualification/`, `spike/`, `.github/publish/`, `docs/` and `README.md`, with no change of its own: every command refuses otherwise, and each receipt names both (`git_commit`, the release; `harness_commit`, the scripts it ran with). The CLI for the operator's computer is built from a clean checkout of the release commit (`cargo build --release -p ortam-cli`).
- The two archives `deploy/artifacts/` pins are downloadable at an address of the release candidate (`artifacts_url`): until the release is published, setup gets it with `--artifacts-url`, as [install](operations/install.md#1-build-a-release-once) allows.
- `setup.sh` has its `upgrade` mode, and [upgrade](operations/upgrade.md) tells the operator to run it and names the machine's record `/etc/ortam/installed` (its release, the parts whose setup finished, the SHA-256 of every file setup installed), against which `ortam-doctor` fails on a changed or missing file, a unit systemd has not loaded, or `ortam-control`, `ortam-node`, `ortam-ssh` or `ortam-resume` running another build: D relies on that. [Disaster recovery](operations/disaster-recovery.md) has no `pending` marker and its steps under the numbers and headings C prints, and says what `setup.sh` does on a restored database (its first run leaves `ortam-control` off; its second finishes the setup and must not be skipped); [install](operations/install.md) gives the bucket policy. `preflight` refuses to start without the `upgrade` mode, the pages' names and headings, and no `pending` marker; what each page says is read by a person.
- The inventory, outside the repository:

```json
{
  "state_dir": "~/.ortam-qual",
  "release_commit": "<40 characters>",
  "attempt": 1,
  "ortam_cli": "<the CLI built at the release commit>",
  "ssh_identity": "~/.ssh/id_ed25519",
  "playwright_python": "~/.ortam-qual/pw/bin/python",
  "artifacts_url": "https://<address of the release candidate's archives>",
  "previous_release": {"repository": "https://github.com/<owner>/<repository>", "tag": "<vX.Y.Z>", "commit": "<40 characters>"},
  "fixed_commit": "<40 characters: the release shipped, which D upgrades layout 2 to: the release commit>",
  "s3": {"endpoint": "https://nbg1.your-objectstorage.com", "region": "nbg1",
         "bucket_layout3": "<bucket>", "bucket_layout1": "<bucket>", "backup_layout3": "<bucket>", "backup_layout1": "<bucket>",
         "bucket_fresh": "<bucket>", "backup_fresh": "<bucket>", "bucket_post": "<bucket>", "backup_post": "<bucket>"},
  "published_release": {"repository": "https://github.com/<owner>/<repository>", "tag": "<vX.Y.Z>", "commit": "<40 characters: published_commit>"},
  "machines": {
    "fresh-1":    {"ssh": "qual@<address>", "pool_devices": ["/dev/nvme1n1p3"], "raid": {"array": "/dev/md2", "member": "/dev/nvme1n1p3"}},
    "fresh-2":    {"ssh": "qual@<address>", "pool_devices": ["/dev/nvme1n1p3"], "raid": {"array": "/dev/md2", "member": "/dev/nvme1n1p3"}},
    "l3-control": {"ssh": "qual@<address>"},
    "dr-1":       {"ssh": "qual@<the same address>", "pool_devices": ["/dev/nvme1n1p3"], "raid": {"array": "/dev/md2", "member": "/dev/nvme1n1p3"}}
  }
}
```

`pool_devices` are wiped by the installs: name only devices Ortam may have. `raid` names the partition to take out of the delivered RAID 1 with install.md's commands (it must be one of `pool_devices`); leave it out when the device is free. The device names are examples: read them from `lsblk` and `/proc/mdstat` after `installimage` (`reinstall.py` prints the mirrors). `playwright_python` is a Python with Playwright and its Chromium, for E.

## Order

Commands on different machines may run at the same time; each runs once its items are done (`NEEDS` in [`items.py`](../qualification/items.py)):

```console
$ python3 -m unittest discover -s qualification -p 'test_*.py'
$ qualification/qual.py plan                                     # every step, no machine touched
# fresh-1 and fresh-2:
$ qualification/reinstall.py <address> --hostname <name>          # --dry-run first; each, then reinstalled <label>
$ qualification/qual.py preflight --inventory <file>               # the machines not reinstalled yet are named
$ qualification/qual.py a-layout1 --inventory <file>               # layout 1 on fresh-1, the previous release
$ qualification/qual.py b --inventory <file>                       # fresh-2 joins layout 1: layout 2
$ qualification/qual.py d --inventory <file>                       # layout 2 upgraded to the fixed release
$ qualification/qual.py b-fixed --inventory <file>                 # node-2 enrolled again; B's moves
$ qualification/qual.py n-fixed --inventory <file>
$ qualification/qual.py x-fixed --inventory <file>
$ qualification/qual.py g --inventory <file>
$ qualification/qual.py e-start --inventory <file>                 # VS Code through the driver
$ qualification/qual.py e-finish --inventory <file>
$ qualification/qual.py p --inventory <file>                       # powers fresh-2 off and on: last on layout 2
# dr-1, beside the lane above, after reinstalled fresh-1 and before C: reinstall.py for dr-1; reinstalled dr-1
$ qualification/qual.py a-fresh-fixed --inventory <file>           # layout 1 of the fixed release; its keys' copy on fresh-1
# reinstall.py for dr-1; reinstalled dr-1
$ qualification/qual.py c-prepare --inventory <file>               # disaster-recovery.md steps 1 to 8
$ qualification/qual.py c-login --inventory <file>                 # step 9
$ qualification/qual.py c-verify --inventory <file>                # steps 10 and 11, then the checks
# after C: reinstall.py for l3-control (dr-1's server) and fresh-2; reinstalled l3-control, fresh-2
$ qualification/qual.py a-layout3 --inventory <file>
$ qualification/qual.py n-layout3 --inventory <file>
$ qualification/qual.py f --inventory <file>                       # reboots fresh-2
$ qualification/qual.py f-reset --inventory <file>                 # resets fresh-2 (sysrq b)
# after the publish (release checklist step 9): reinstall.py for fresh-2; reinstalled fresh-2; the
# inventory's published_release, bucket_post and backup_post; ortam_cli built from the published tag
$ qualification/qual.py post-publish --inventory <file>
```

`--dry-run` after any of them prints its steps and touches nothing. A command exits 0 when it ran to its end with no unexpected fact, 1 when it stopped or a fact is unexpected, 2 when it is void, and 3 when it is blocked and changed nothing.

## One shot

An item either ends and writes its receipt, passed or failed, or it is void: interrupted, killed, timed out on this computer, or crashed. A void item writes nothing (exit 2).

Before it changes anything, each item checks what this section asks of an attempt and refuses (exit 3) otherwise: the machines it installs on reinstalled in this attempt (`reinstalled` marks each), no resync of their mirror waiting to run (`resync=DELAYED`; right after a reinstall the item waits up to 30 minutes for it to run), its two buckets empty, for C the copy of the keys on `fresh-2`, and this computer's CLI and SSH key. When setup fails at an install or a restore, its terminal, with the Master Key and the passphrase replaced (`answer_setup.py` keeps that text in a file of root's on the machine), is copied to the run's directory as `setup-<install>.tail`, only if neither value is in it.

The scripts are run once, by one operator, each command once, in the order above, commands on different machines at the same time; they do not guard against two runs of one command. A command runs only after the one before it ended with no unexpected fact, and an install (`a-layout3`, `a-layout1`, `b`, `c-prepare` for `dr-1`, `a-fresh-fixed`, and `post-publish`) first checks that its machines hold nothing of an earlier install: no `/etc/ortam`, `/var/lib/ortam`, `/var/lib/postgresql` or the other files an install writes, no user or unit named `ortam*`. Otherwise it is refused, says what it found, and changes nothing (exit 3); a check that cannot run makes it void. Before step 2 it wipes the pool devices the inventory names (`wipefs -a`, `blkdiscard`), so nothing on them needs checking, and nothing else: a device that is mounted, backs `/`, or has any child or holder (a partition, an old volume group still active, an array) makes the item void. Clear such a device by reinstalling the machine, or by hand (`vgchange -an` the old group, then `wipefs -a` the device), and start the phase again.

After a failure or a void item there is no resuming, with one exception: a void that the harness alone caused, after a product step that did what the documentation says, is idempotent and was verified, leaves a defined state, and the item may run again in the same attempt once the harness is fixed (`--rerun-after-void <fix commit>`, which the receipt records as `rerun_after_harness_void`); the release record names the deviation. Otherwise: A command looks for the receipts it needs (`NEEDS`) in its own attempt only, so a new attempt starts the whole run again: reinstall with `reinstall.py` every machine the run used (`--reset-type power` for a server Robot powered off: `fresh-1` after C, `fresh-2` if P stopped while it was off; such a server cannot be checked for receipts, so `reinstall.py` also needs `--discard-receipts` there: the qualification writes its receipts on this computer), empty the buckets, raise `attempt` in the inventory, then run `reinstalled` for each (new host keys; it marks the machine reinstalled in the new attempt), and start from `a-layout1`. The receipts of a failed attempt stay: one that stopped names the step in `stopped_at`, one that ran to its end lists its unexpected facts.

## Time and cost

Inferred, not measured, from the receipts of the release before: a build takes about 3 minutes, `reinstall.py` about 4, a node's wipe about 9 minutes on the 512 GB drives and 17 on the 960 GB ones; `d` about 15 minutes with its 7-minute session, `p` about 10, C about an hour. One lane on fresh-1 and fresh-2 from `a-layout1` to `p`, about 2.5 hours; C, about 1 hour; then layout 3 and F, about 1 hour: about 4.5 hours from the first reinstall. `a-fresh-fixed` runs beside the first lane, on dr-1's server, once fresh-1 is reinstalled. The servers are rented by the month already, so the run adds only the buckets' storage. A failure costs the run's hours again (One shot).

## Not covered

- **What `exp14`, `exp16` and `exp40 g1` show** at the merged commit: the gates, eviction, many Sandboxes under load, the restore drill to older backups (with the garbage collection loop on, a run of its own in the [release checklist](release-checklist.md)).
- **The fault suite of ADR 0025**: the node killed at each step of a Start, a save and a wipe, power resets at each flush, a lost or full state directory, a hostile guest. No run has it yet ([What has not run](architecture.md#what-has-not-run)), and this qualification does not either.
- **`exp14`'s gates on more than one machine.** They act on their own host; what crosses machines (a Sandbox reaching another machine's ports, a node's certificate calling another node, an SSH key revoked across machines, a server cut off from Control) is N, X and P.
- **Control at a DNS name**, a firewall, a split between the two servers that leaves both talking to Control, a storage outage, load.
- **What a fourth machine would add.** D and C run on layout 2, two servers that both run Sandboxes, because the third machine must stay clean for C: an upgrade and a restore with Control on a machine of its own (layout 3, installed and tried in A only), a cluster of more than two servers, and a restore that more than one server survives are not shown. There is no spare: a fault on any of the three stops the run until it is repaired.
- **That Control's key cannot change the bucket policy.** G checks the policy's effect, not who may change it.
- **Which files `setup.sh upgrade` replaced, and the order it restarts the services.** D relies on `ortam-doctor`, the machine's record and the installed programs' SHA-256 against the fixed release's build, which see only what differs between the builds: a missed replacement or reload of the units, `ortam-doctor`, the backup script, or a program that comes out the same in both builds (`ortam-resume` and `ortam-ssh` may), does not show. The order is for `setup.sh upgrade`'s own tests.
- **Keys stored off the server before setup's confirmation.** install.md asks for the Master Key and passphrase to be stored outside the server before Enter; the script writes them to a root-only file on the Control machine, answers Enter, and copies that file to another machine minutes later (`b` for layout 1, to fresh-1 right after setup in `a-fresh-fixed`; layout 3's copy never leaves its Control machine, which no item restores).
- **Going back.** This release does not support it ([upgrade](operations/upgrade.md#upgrades-go-forward)).
- **An agent CLI's task in E, and the VS Code desktop app.** A logged-in agent needs a person's credentials, so that answer is left out of `qual-e`; the driver runs VS Code's own server in the Sandbox with its window in a browser here, over the SSH tunnel Remote-SSH would use, not the desktop app.
- **A reboot of the Control machine.** F reboots a server that runs only a node.
- **A volume group on a whole drive, or on two drives.** Each server gives the group one partition, the second drive's partition 3, out of the root mirror.
- **That the first autosave after a node's restart compares the disk** (ADR 0025, point 8): D checks the bytes a save after the upgrade restores, not how the save found them.
- **An install by someone who did not write the installer:** its own item of the [release checklist](release-checklist.md). `post-publish` follows the published pages with a script, as the release is published, and is not that person's reading of them.

## Afterwards

Remove install.md's `pending` marker for a second server; say in the README's Status that the qualification ran; name the receipts in [layouts](operations/layouts.md), the [Qualification Ledger](architecture.md#qualification-ledger) and the [evidence index](evidence/README.md) (whose `fresh-1` and `fresh-2` are other machines: these receipts describe their own), and in every page that says what they show has no receipt or run yet (`grep -rnE 'receipt yet|No run has|has not run|untested|exp22-|Intel CPUs|Useful now' docs README.md`: the receipts, the contract's tested hardware and storage, the reboot pages, the roadmap, the README). A commit after the qualification may change only `docs/` and the README, as the [release checklist](release-checklist.md) allows: `git diff --stat <qualified commit> <release commit> -- . ':!docs' ':!README.md'` prints nothing, and disaster-recovery.md keeps the steps C followed. Delete the seven buckets, and `post-publish`'s two once it ran (`remote/s3.py empty-delete`, then `gone`) and the copies of the Master Keys and backup passphrases, and give the three servers back to the lab.
