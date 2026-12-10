# Qualification of a release

The last runs before a release is tagged. They install the release commit on machines nobody prepared by hand and do what an operator does: install, add a server, upgrade, lose the Control machine, connect an editor, set the bucket policy. They look for what can still be wrong at release, not for what the bare-metal runs already show at the same commit: `exp14` (the gates), `exp16` (the restore drill) and `exp40 g1` (the local disks under load) are not repeated here.

The scripts are in [`qualification/`](../qualification/qual.py). They run on the operator's computer and reach the machines over SSH. Each item writes one receipt into [`docs/evidence/`](evidence/README.md).

## Items

| Item | What it shows | Receipt |
|---|---|---|
| A | [Install](operations/install.md) as written on fresh machines: Control on its own machine with a server apart (layout 3, the release), and Control with a node on one server (layout 1, the previous build). A stopped Sandbox, started with no server named, starts from its own disk. At the end, once C has powered it off, `fresh-1` is reinstalled and installed again with the fixed release only (layout 1, its own buckets and keys): the run's fresh install of the release shipped, Control and node | `qual-a-layout3`, `qual-a-layout1`, `qual-a-fresh-fixed` |
| H | On each fresh server: the pool partition taken out of the root mirror (install.md step 2) and wiped, `host-prepare.sh`, the node taking and wiping its volume group. A marker written on the drive before is found neither on the drive nor in a Sandbox's disk | in A's and B's receipts |
| B | A second server joins layout 1, which is then layout 2; a stopped Sandbox on the server with less free memory starts there, from its own disk, with no server named; after the upgrade, each Sandbox is stopped and started on the other server from storage with the same bytes | join in `qual-b`; move in `qual-d` |
| G | Control's bucket has the policy the docs ask for on Hetzner (deny `PutObject` with `x-amz-copy-source`), and `exp15_s3_probe decision3-links` passes with Control's own key | `qual-g` |
| D | [Upgrade](operations/upgrade.md) from the previous build to the fixed release (`fixed_commit`, the release shipped; built here as install.md's step 1) with `setup.sh upgrade` from its tarball, on the Control machine (also `node-1`) first, then on `fresh-2`: each exits 0, then Control and every server report the release and `ortam-doctor` passes on each machine; a Sandbox running on each server, and an SSH session and an Execution on `node-2` open across the Control upgrade (the session for 7 minutes, past the 5 minutes `ortam-ssh` keeps a session open without answers from Control); after each server's upgrade the release reported, doctor passing and `ortam-resume` running, and after both the same VMs and bytes and every program the build's; a Snapshot of each running disk, then B's move. When `fixed_commit` moves after D, `d-final` upgrades layout 2 again, from the fixed release D installed to the new one, with the same checks (both builds may carry one version: the programs' SHA-256 tell them apart), and N and X run again on it (`n-final`, `x-final`). When it moves, P and F run again on it too (`p-final`, `f-final`, `f-final2`, `f-final3`) | `qual-d`, `qual-d-final`, `qual-n-final`, `qual-x-final` |
| F | A server set up by the scripts is rebooted. A Sandbox left running is `Lost` once the server reports (`rollback_to_restore_point` while the server is away longer than `--node-timeout-secs`; `local_disk_intact` at its first heartbeat back after such an absence, its second after a shorter one), and `Stopped` with `stop_reason` `vm_lost` once the background save ends. F reads the Sandbox after the server is back, and through the whole reboot for a save retry error (from `qual-f-final4`; `qual-f-final3` read it after the return only); the receipt holds the first `Lost` read's recovery state after the return, whether any read carried a save retry error, and the stop reason and save status it ended with; F waits for that save before it starts the Sandbox, and fails if a save retry reports an error or the Sandbox stays `Lost`. A plain Start boots its local disk. What cluster status shows while it does not report (how long until `unreachable`, the largest gap between two heartbeats Control recorded, `/health`; a reboot shorter than Control's node timeout plus its sweep is not marked `unreachable`, as in `f-final`, `f-final2` and `f-final3`, whose largest gap between heartbeats was 66.6 s against a 60 s timeout swept every 10 s), and after it ([install](operations/install.md#after-a-reboot)): the Sandbox starts from its own disk with its bytes, a Snapshot of it succeeds, `ortam-resume` runs, doctor (once the clock is synchronized) and status are clean | `qual-f`, `qual-f-final`, `qual-f-final2`, `qual-f-final3`, `qual-f-final4` |
| E | VS Code in a `large` Sandbox (the size the API gives VS Code with an agent), driven by the exp33 driver over an SSH tunnel ([`vscode.py`](../qualification/vscode.py)): a repository opened, a file edited and saved, go to definition, a terminal, a build; only a memory sampler runs beside it | `qual-e` |
| N | From a Sandbox on layout 3's server, and before D on each server of layout 2 (the previous build, which has the release's code): one connection to each port of [networking](operations/networking.md) on the other machine and on its own host (its address and the Sandbox's gateway). `8081` gets TLS without a client certificate and then a node's heartbeat (`POST /internal/v1/nodes/heartbeat`), `9101` a TLS handshake. Its own host answers nothing; on the other machine `8443` and `2222` answer where they run, `5432` is not reached, and Control's internal port `8081` and the node port `9101` must not be reached. On the previous build they answered (`8081` the heartbeat with 401, `9101` with a refused TLS handshake): `qual-n` records that as the known defect (`reachable (defect, fix pending)`), not as a failure. With the fix, those connections are dropped and give no answer: N runs again, strict, once layout 2 runs the fixed release (`n-fixed`), and again on the final one (`n-final`) | `qual-n`, `qual-n-fixed`, `qual-n-final` |
| X | On layout 2, on the previous build: `node-1`'s certificate calling `node-2`'s RPC, and `node-2`'s calling `node-1`'s exec, are each answered 403; an SSH key revoked while a session into a Sandbox on `node-2` is open ends that session. Again on the fixed release, after N's second run | `qual-x`, `qual-x-fixed`, `qual-x-final` |
| P | On layout 2, on the previous build, before D (the fix changes neither this failover path nor what it checks): traffic between Control and `node-2` dropped on `node-2` (an nftables table of the drill's own, on that host only). `node-2` goes `unreachable`, a Start with no server named lands on `node-1`, `fresh-2` is then powered off (an operator confirms only a server that is off), `fence-confirm` and `start --recover` bring a Sandbox of `node-2` up on `node-1` from storage; powered on, without the drop, `node-2` comes back through quarantine and promotion as [add a server](operations/add-a-server.md) says. Again on the final fixed release, whose node start and readiness changed | `qual-p`, `qual-p-final` |
| C | The Control machine is powered off; [disaster recovery](operations/disaster-recovery.md) onto a machine that never held an install: steps 1 to 11 of the page run by the scripts in the page's order, with no person at the terminal, steps 10 and 11 through the API the `ortam` commands call. Then one garbage collection run on the restored database, and every Sandbox starts with the bytes it had: stopped, running (its disk promoted from quarantine), and a clone of a Snapshot; SSH into one works | `qual-c` |

Every step the plan once had a person do (setup's prompts at install and at the restore, VS Code, disaster recovery) runs from a script that follows the page; the receipts say `operator_steps: scripted from the docs`.

"The previous build" is the release commit with its version set to `<version>-previous` ([`remote/previous.sh`](../qualification/remote/previous.sh)): the first release has no release before it, and an earlier commit's database schema could not be upgraded from. The protocol stays the same.

## Receipts

A receipt holds facts and nothing else: each has a name listed in [`receipt.py`](../qualification/receipt.py) and a value of a fixed kind (a number, yes or no, one of a few words, a version), per machine or Sandbox where it says (`fresh-2`, `d-1`). No command, output, error message or stderr reaches it. Where a fact has an expected value, a different one, or one that could not be kept, is listed under `unexpected`; where a person must judge (E's answers and memory, the times), the receipt holds the fact and no verdict. Times are wall time on this computer, SSH included. Before a receipt is written it passes the repository's check for private details and is searched for every value of the inventory. Everything the commands print goes to `run.log` in the state directory, outside the repository; setup's terminal in step 3, which shows the Master Key, is not recorded at all.

Each receipt records the SHA-256 of the programs and tarballs it built or ran, per build (`p-release-<program>`, `t-release`) and per machine (`p-fresh-2-<program>`), so a later commit that differs from the release only in the scripts can be shown to hold the same bytes. `qual-a-layout1` of attempt 1 ran with scripts from before the per-build qualifiers: it holds both tarballs' SHA-256 but only the previous build's programs, which overwrote the release's; `qual-a-layout3` holds the release's programs at the release commit, and that is what the comparison uses.

## Machines

Three Hetzner servers and no other machine, each reinstalled from scratch by [`reinstall.py`](../qualification/reinstall.py) (Robot's rescue system, both drives emptied, `installimage` with Ubuntu 24.04 as Hetzner installs it by default: swap, `/boot` and `/` each a RAID 1 of both drives). It and [`qual.py`](../qualification/qual.py) read the Robot account from `$ORTAM_QUAL_ROBOT` (by default `~/.config/ortam-qual/robot.json`); `reinstall.py` reads the object storage keys from `$ORTAM_QUAL_S3` (by default `~/.config/ortam-qual/s3.json`). The labels are roles; one server can have two at different times, reinstalled between them:

| Label | Server | Used |
|---|---|---|
| `fresh-1` | the Intel Xeon E-2176G (12 threads), 64 GB, 2 × 960 GB Samsung PM983 | Control and `node-1` of layout 1, then of layout 2; lost in C; reinstalled: the fresh install of the fixed release |
| `fresh-2` | an AMD Ryzen 5 3600 (12 threads), 64 GB, 2 × 512 GB Samsung client NVMe | `node-1` of layout 3, rebooted in F; reinstalled: `node-2` of layout 2, the server that stays in C |
| `l3-control` | the other AMD Ryzen 5 3600 | Control of layout 3 |
| `dr-1` | the same server as `l3-control`, reinstalled right before C | C's new Control machine |

The Intel server runs Control and Sandboxes beside an AMD one in layout 2, so B's moves and D's upgrade go between both makes of CPU and both kinds of drive, and C restores an Intel Control machine's database onto an AMD one. `reinstall.py` leaves each with the login user `qual` with `sudo` without a password and root's SSH keys (install.md builds as a normal user; a name starting `ortam` would be taken for one of Ortam's users by the check for an earlier install), the qualification's object storage keys in a file of root's alone (`/etc/ortam-qual/s3.env`), and the lab's egress guard (`ortam-lab-egress-guard.service`, which that check accepts). The volume group takes the second drive's partition 3, a member of the root mirror, which install.md's step 2 takes out of it (`raid` in the inventory). `reinstall.py --dry-run` changes nothing and says what it would do.

No firewall, or the ports of [install](operations/install.md#what-you-need) open between the machines and to the operator's computer. Six empty buckets in Hetzner Object Storage `nbg1`, made with [`remote/s3.py`](../qualification/remote/s3.py) on one of the servers, with the storage keys there: per install, the Sandboxes' bucket, with install.md's bucket policy, and the backup bucket (`--backup-bucket`, which setup refuses to be the same). The release candidate's two archives are in a seventh, under a path of random letters that `artifacts_url` names.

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
  "fixed_commit": "<40 characters: the release that fixes N's defect, the release shipped; d and after need it>",
  "s3": {"endpoint": "https://nbg1.your-objectstorage.com", "region": "nbg1",
         "bucket_layout3": "<bucket>", "bucket_layout1": "<bucket>", "backup_layout3": "<bucket>", "backup_layout1": "<bucket>",
         "bucket_fresh": "<bucket>", "backup_fresh": "<bucket>"},
  "machines": {
    "fresh-1":    {"ssh": "qual@<address>", "pool_devices": ["/dev/nvme1n1p3"], "raid": {"array": "/dev/md2", "member": "/dev/nvme1n1p3"}},
    "fresh-2":    {"ssh": "qual@<address>", "pool_devices": ["/dev/nvme1n1p3"], "raid": {"array": "/dev/md2", "member": "/dev/nvme1n1p3"}},
    "l3-control": {"ssh": "qual@<address>"},
    "dr-1":       {"ssh": "qual@<the same address>"}
  }
}
```

`pool_devices` are wiped by the installs: name only devices Ortam may have. `raid` names the partition to take out of the delivered RAID 1 with install.md's commands (it must be one of `pool_devices`); leave it out when the device is free. The device names are examples: read them from `lsblk` and `/proc/mdstat` after `installimage` (`reinstall.py` prints the mirrors). `playwright_python` is a Python with Playwright and its Chromium, for E.

## Order

Commands on different machines may run at the same time; each runs once its items are done (`NEEDS` in [`items.py`](../qualification/items.py)):

```console
$ python3 -m unittest discover -s qualification -p 'test_*.py'
$ qualification/qual.py plan                                     # every step, no machine touched
# l3-control and fresh-2:
$ qualification/reinstall.py <address> --hostname <name>          # --dry-run first; each, then reinstalled <label>
$ qualification/qual.py preflight --inventory <file>               # the machines not reinstalled yet are named
$ qualification/qual.py a-layout3 --inventory <file>
$ qualification/qual.py n-layout3 --inventory <file>
$ qualification/qual.py f --inventory <file>                       # reboots fresh-2; the l3-control server is free after it
# fresh-1, beside the above:
$ qualification/reinstall.py ...                                   # then reinstalled fresh-1
$ qualification/qual.py a-layout1 --inventory <file>               # layout 1 on fresh-1, the previous build
$ qualification/qual.py e-start --inventory <file>                 # VS Code through the driver
$ qualification/qual.py e-finish --inventory <file>
# after F: reinstall.py for fresh-2; reinstalled fresh-2
$ qualification/qual.py b --inventory <file>                       # fresh-2 joins layout 1: layout 2
$ qualification/qual.py g --inventory <file>
$ qualification/qual.py n-layout2 --inventory <file>               # the previous build
$ qualification/qual.py x --inventory <file>
$ qualification/qual.py p --inventory <file>
$ qualification/qual.py d --inventory <file>                       # layout 2 on the fixed release
$ qualification/qual.py n-fixed --inventory <file>
$ qualification/qual.py x-fixed --inventory <file>
$ qualification/qual.py d-final --inventory <file>                 # only when fixed_commit moved after D
$ qualification/qual.py n-final --inventory <file>
$ qualification/qual.py x-final --inventory <file>
$ qualification/qual.py p-final --inventory <file>                 # P again, on the final fixed release
$ qualification/qual.py f-final --inventory <file>                 # F on layout 2's node-2 (fresh-2)
$ qualification/qual.py f-final2 --inventory <file>                # F again: f-final's watch missed "unreachable"
$ qualification/qual.py f-final3 --inventory <file>                # F again, waiting for the save after the reboot
$ qualification/qual.py f-final4 --inventory <file>                # F again, reading the Sandbox through the whole reboot
# reinstall.py for dr-1 (the server that was l3-control); reinstalled dr-1
$ qualification/qual.py c-prepare --inventory <file>               # disaster-recovery.md steps 1 to 8
$ qualification/qual.py c-login --inventory <file>                 # step 9
$ qualification/qual.py c-verify --inventory <file>                # steps 10 and 11, then the checks
# beside C, once c-prepare has confirmed fresh-1 powered off (its step lose; a-fresh-fixed is blocked
# until then): reinstall.py --reset-type power for fresh-1; reinstalled fresh-1. C needs nothing from
# fresh-1 after the power-off, and the new install has its own CA and keys. C's own fence-confirm of
# node-1 stays where disaster-recovery.md has it.
$ qualification/qual.py a-fresh-fixed --inventory <file>
```

`--dry-run` after any of them prints its steps and touches nothing. A command exits 0 when it ran to its end with no unexpected fact, 1 when it stopped or a fact is unexpected, 2 when it is void, and 3 when it is blocked and changed nothing.

## One shot

An item either ends and writes its receipt, passed or failed, or it is void: interrupted, killed, timed out on this computer, or crashed. A void item writes nothing (exit 2).

The scripts are run once, by one operator, each command once, in the order above, commands on different machines at the same time; they do not guard against two runs of one command. A command runs only after the one before it ended with no unexpected fact, and an install (`a-layout3`, `a-layout1`, `b`, `c-prepare` for `dr-1`, and `a-fresh-fixed`) first checks that its machines hold nothing of an earlier install: no `/etc/ortam`, `/var/lib/ortam`, `/var/lib/postgresql` or the other files an install writes, no user or unit named `ortam*`. Otherwise it is refused, says what it found, and changes nothing (exit 3); a check that cannot run makes it void. Before step 2 it wipes the pool devices the inventory names (`wipefs -a`, `blkdiscard`), so nothing on them needs checking, and nothing else: a device that is mounted, backs `/`, or has any child or holder (a partition, an old volume group still active, an array) makes the item void. Clear such a device by reinstalling the machine, or by hand (`vgchange -an` the old group, then `wipefs -a` the device), and start the phase again.

After a failure or a void item there is no resuming. A command looks for the receipts it needs (`NEEDS`) in its own attempt only, and `b` needs both early lanes (`f` and E), so a new attempt starts the whole run again: reinstall with `reinstall.py` every machine the run used (`--reset-type power` for a server Robot powered off: `fresh-1` after C, `fresh-2` if P stopped while it was off), run `reinstalled` for each (new host keys), empty the buckets, raise `attempt` in the inventory, and start from `a-layout3` and `a-layout1`. The receipts of a failed attempt stay: one that stopped names the step in `stopped_at`, one that ran to its end lists its unexpected facts.

## Time and cost

Inferred, not measured: from the earlier install receipts (2 minutes to build, 5 of install commands), the node's wipe pace (about 1 GB/s of read-back, so about 15 minutes for 860 GiB if the drive's discard reads back zero, about 50 by zeros), and `reinstall.py`, measured at about 4 minutes on these servers. Two lanes run at once until B:

| Lane | Commands | Hours |
|---|---|---|
| `l3-control`, `fresh-2` | reinstalls, `a-layout3`, `n-layout3`, `f` | 1.5 |
| `fresh-1` | reinstall, `a-layout1` (two builds), `e-start`, `e-finish` | 1.5 |
| then | reinstall `fresh-2`; `b`, `g`, `n-layout2`, `x`, `p` | 1.5 |
| then | `d` (a build and the upgrade), `n-fixed`, `x-fixed`; when `fixed_commit` moved: `d-final`, `n-final`, `x-final`, `p-final`, `f-final` | 1.25 |
| then | reinstall `dr-1`; `c-prepare` (the restore), `c-login`, `c-verify`; beside it, reinstall `fresh-1` and `a-fresh-fixed` (a build and an 860 GiB wipe) | 1.25 |

About 5.5 hours from the first reinstall; `d` waits for the fixed release. The servers are rented by the month already, so the run adds only the buckets' storage. A failure costs the run's hours again (One shot).

## Not covered

- **A real earlier release.** The previous build differs from the release only in its version; a release that changes the database, the node's records or the protocol is upgraded by the next release's own qualification.
- **What `exp14`, `exp16` and `exp40 g1` show** at the merged commit: the gates, eviction, many Sandboxes under load, the restore drill to older backups (with the garbage collection loop on, a run of its own in the [release checklist](release-checklist.md)).
- **The fault suite of ADR 0025**: the node killed at each step of a Start, a save and a wipe, power resets at each flush, a lost or full state directory, a hostile guest. No run has it yet ([What has not run](architecture.md#what-has-not-run)), and this qualification does not either.
- **`exp14`'s gates on more than one machine.** They act on their own host; what crosses machines (a Sandbox reaching another machine's ports, a node's certificate calling another node, an SSH key revoked across machines, a server cut off from Control) is N, X and P.
- **Control at a DNS name**, a firewall, a split between the two servers that leaves both talking to Control, a storage outage, load.
- **What a fourth machine would add.** D and C run on layout 2, two servers that both run Sandboxes, because the third machine must stay clean for C: an upgrade and a restore with Control on a machine of its own (layout 3, installed and tried in A only), a cluster of more than two servers, and a restore that more than one server survives are not shown. There is no spare: a fault on any of the three stops the run until it is repaired.
- **That Control's key cannot change the bucket policy.** G checks the policy's effect, not who may change it.
- **Which files `setup.sh upgrade` replaced, and the order it restarts the services.** D relies on `ortam-doctor`, the machine's record and the installed programs' SHA-256 against the fixed release's build, which see only what differs between the builds: a missed replacement or reload of the units, `ortam-doctor`, the backup script, or a program that comes out the same in both builds (`ortam-resume` and `ortam-ssh` may), does not show. The order is for `setup.sh upgrade`'s own tests.
- **Keys stored off the server before setup's confirmation.** install.md asks for the Master Key and passphrase to be stored outside the server before Enter; the script writes them to a root-only file on the Control machine, answers Enter, and copies that file to another machine minutes later (`b` for layout 1, right after setup in `a-fresh-fixed`; layout 3's copy never leaves its Control machine, which no item restores).
- **Going back.** This release does not support it ([upgrade](operations/upgrade.md#upgrades-go-forward)).
- **An agent CLI's task in E, and the VS Code desktop app.** A logged-in agent needs a person's credentials, so that answer is left out of `qual-e`; the driver runs VS Code's own server in the Sandbox with its window in a browser here, over the SSH tunnel Remote-SSH would use, not the desktop app.
- **A reboot of the Control machine.** F reboots a server that runs only a node.
- **A volume group on a whole drive, or on two drives.** Each server gives the group one partition, the second drive's partition 3, out of the root mirror.
- **That the first autosave after a node's restart compares the disk** (ADR 0025, point 8): D checks the bytes a save after the upgrade restores, not how the save found them.
- **An install by someone who did not write the installer:** its own item of the [release checklist](release-checklist.md).

## Afterwards

Remove install.md's `pending` marker for a second server; say in the README's Status that the qualification ran; name the receipts in [layouts](operations/layouts.md), the [Qualification Ledger](architecture.md#qualification-ledger) and the [evidence index](evidence/README.md) (whose `fresh-1` and `fresh-2` are other machines: these receipts describe their own), and in every page that says what they show has no receipt or run yet (`grep -rnE 'receipt yet|No run has|has not run|untested|exp22-|Intel CPUs|Useful now' docs README.md`: the receipts, the contract's tested hardware and storage, the reboot pages, the roadmap, the README). A commit after the qualification may change only `docs/` and the README, as the [release checklist](release-checklist.md) allows: `git diff --stat <qualified commit> <release commit> -- . ':!docs' ':!README.md'` prints nothing, and disaster-recovery.md keeps the steps C followed. Delete the seven buckets (`remote/s3.py empty-delete`, then `gone`) and the copies of the Master Keys and backup passphrases, and give the three servers back to the lab.
