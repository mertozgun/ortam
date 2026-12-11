"""The items of docs/qualification.md. Each item is a list of steps (STEPS), printed by
`qual.py <item> --dry-run` and run in that order; the receipt names the steps that ran."""

import datetime
import hashlib
import json
import select
import subprocess
import sys
import threading
import time
from pathlib import Path

import crosscheck
import partition
import vscode
from common import (HERE, RECORDED_PROGRAMS, Cluster, Stop, Void, pipe, q, record_installed, say, status_problems,
                    wait_until)
import receipt
from receipt import short_name

VG = "ortam_vg"
# Printed before commands a person runs: settings in the environment would win over the run's.
UNSET_ORTAM = "env -u ORTAM_API_URL -u ORTAM_API_KEY_FILE -u ORTAM_CA_CERT"

STEPS = {
    "a-layout3": [
        ("build", "l3-control", "install.md step 1: build tools, rustup, a checkout of the release commit, build-release.sh"),
        ("copy", "fresh-2", "the release tarball copied to the server and unpacked"),
        ("prepare", "fresh-2", "H: the partition taken out of the root mirror (install.md step 2), markers written on it, host-prepare.sh"),
        ("control", "l3-control", "install.md step 3: the keys file from the storage keys there, setup's prompts answered "
                                  "by remote/answer_setup.py"),
        ("join", "l3-control, fresh-2", "install.md step 4: node-token, the token copied, setup.sh node (node-1)"),
        ("login", "this computer", "install.md step 5: ortam login with the operator key, removed from Control"),
        ("wipe", "fresh-2", "H: until the node has wiped the group it took; the group's facts; no marker left on the drive"),
        ("smoke", "this computer", "a Sandbox: exec, ssh, no marker in its disk, stop, start with the same bytes"),
        ("check", "l3-control, fresh-2", "ortam-doctor on both machines; cluster status; the Sandbox deleted"),
    ],
    "a-layout1": [
        ("build", "fresh-1", "install.md step 1 twice: the release, and the previous release (the public repository's tag "
                             "that the inventory's previous_release names)"),
        ("prepare", "fresh-1", "H on fresh-1, with the previous release's host-prepare.sh"),
        ("control", "fresh-1", "install.md step 3 with the previous release, setup's prompts answered by remote/answer_setup.py, "
                               "which keeps the Master Key and the passphrase for C"),
        ("join", "fresh-1", "install.md step 4: fresh-1 joins its own Control as node-1"),
        ("login", "this computer", "install.md step 5"),
        ("wipe", "fresh-1", "H on fresh-1"),
        ("smoke", "this computer", "a Sandbox on node-1: no marker in its disk; exec, ssh, stop, start"),
        ("check", "fresh-1", "ortam-doctor; cluster status; the Sandbox deleted"),
    ],
    "a-fresh-fixed": [
        ("build", "dr-1", "dr-1's server before C (reinstalled after it, for C); install.md step 1 of the fixed release only"),
        ("prepare", "dr-1", "H on dr-1, with the fixed release's host-prepare.sh"),
        ("control", "dr-1, fresh-1", "install.md step 3 with the fixed release and two new buckets, setup's prompts "
                                     "answered by remote/answer_setup.py; the keys' copy put on fresh-1"),
        ("join", "dr-1", "install.md step 4: dr-1 joins its own Control as node-1"),
        ("login", "this computer", "install.md step 5"),
        ("wipe", "dr-1", "H on dr-1"),
        ("smoke", "this computer", "a Sandbox on node-1: no marker in its disk; exec, ssh, stop, start"),
        ("check", "dr-1", "ortam-doctor; cluster status; the Sandbox deleted"),
    ],
    "post-publish": [
        ("clone", "fresh-2", "install.md step 1: build tools, rustup, the clone of the public repository at the published "
                             "tag; the tag names published_release's commit, and its files are the release commit's as "
                             "export.sh changes them (receipts scrubbed, deploy/artifacts/url): else nothing is built"),
        ("build", "fresh-2", "install.md step 1: build-release.sh in that checkout"),
        ("prepare", "fresh-2", "H on fresh-2, with the published release's host-prepare.sh"),
        ("control", "fresh-2", "install.md step 3 with two new buckets and setup's own download location (no "
                               "--artifacts-url: the release's assets on GitHub), setup's prompts answered by "
                               "remote/answer_setup.py"),
        ("join", "fresh-2", "install.md step 4: fresh-2 joins its own Control as node-1"),
        ("login", "this computer", "install.md step 5"),
        ("wipe", "fresh-2", "H on fresh-2"),
        ("smoke", "this computer", "a Sandbox, no server named: no marker in its disk; exec, ssh, stop with its save current, "
                                   "start with the same bytes"),
        ("check", "fresh-2", "ortam-doctor; cluster status; the Sandbox deleted"),
    ],
    "x-fixed": [(name, where, what + " (the fixed release)") for name, where, what in crosscheck.STEPS["x"]],
    "b": [
        ("copy", "fresh-2", "both tarballs copied from fresh-1 to fresh-2 and unpacked"),
        ("prepare", "fresh-2", "H on fresh-2: the partition taken out of the root mirror (install.md step 2), markers, "
                               "the previous release's host-prepare.sh"),
        ("join-second", "fresh-1, fresh-2", "B: fresh-2 joins as node-2 (layout 2); the copy of the Master Key and "
                                            "the passphrase kept on fresh-2, off the Control machine"),
        ("wipe", "fresh-2", "H on fresh-2"),
        ("smoke", "this computer", "a Sandbox on node-2 with no marker in its disk; on node-1, beside a large Sandbox that "
                                   "leaves it the less free memory, one stopped and started with no server named"),
        ("check", "fresh-1, fresh-2", "ortam-doctor on both; cluster status; the Sandboxes deleted"),
    ],
    "g": [
        ("probe-build", "fresh-1", "cargo build of exp15_s3_probe in the release checkout, with the release's toolchain"),
        ("probe", "fresh-1", "exp15_s3_probe decision3-links with Control's key on Control's bucket, which has the policy"),
    ],
    "d": [
        ("build", "fresh-1, fresh-2", "install.md step 1 of the fixed release (fixed_commit), the release shipped; copied to "
                                      "fresh-2"),
        ("place", "fresh-1", "d-1 on node-1, d-2 on node-2, data written in each; upgrade.md's host-prepare --check of "
                             "the release on fresh-1 (stops here if it fails)"),
        ("open", "this computer", "an SSH session and an Execution in d-2, on node-2, both running"),
        ("control", "fresh-1", "upgrade.md: setup.sh upgrade (Control and node-1); /health, Control's version, both "
                               "servers report to it (node-2 still the previous release)"),
        ("across", "this computer", "the session and the Execution end with all their output"),
        ("server-1", "fresh-1", "upgrade.md's check of node-1: online with the release, ortam-resume, ortam-doctor"),
        ("server-2", "fresh-2", "host-prepare --check, setup.sh upgrade, the same check of node-2"),
        ("move", "this computer", "B: more data written, a Snapshot, both stopped, each started on the other server from storage"),
        ("check", "fresh-1, fresh-2", "the moved Sandboxes' old disks wiped; cluster status, ortam-doctor, Sandboxes deleted"),
    ],
    "b-fixed": [
        ("revoke", "fresh-1", "add-a-server.md, Remove a node's access: node-2, which runs no Sandbox, revoked; Control "
                              "marks it unreachable"),
        ("rejoin", "fresh-1, fresh-2", "add-a-server.md, Enroll a node again: a new token for node-2, ortam-node join, "
                                       "restart; until online"),
        ("move", "this computer", "B on the fixed release: a Sandbox on each server, data written, stopped, each started "
                                  "on the other server from storage with the same bytes"),
        ("check", "fresh-1, fresh-2", "the moved Sandboxes' old disks wiped; cluster status, ortam-doctor, Sandboxes deleted"),
    ],
    "e-start": [
        ("place", "this computer", "e-1, a large Sandbox (the size the API gives VS Code with an agent); the memory "
                                   "sampler started in it"),
        ("vscode", "this computer", "VS Code through the exp33 driver over an SSH tunnel to e-1 (qualification/vscode.py): "
                                    "a repository opened, a file edited and saved, go to definition, a terminal, a build"),
    ],
    "e-finish": [
        ("samples", "this computer", "the sampler stopped; its summary; its samples kept in the run's directory"),
        ("cleanup", "this computer", "e-1 deleted"),
    ],
    "f": [
        ("place", "this computer", "f-1 on layout 3's node-1 (fresh-2, a server that runs only a node), data written"),
        ("reboot", "fresh-2", "fresh-2 rebooted through systemd (systemctl reboot); cluster status watched until node-1 is "
                              "back online"),
        ("back", "this computer", "f-1 Stopped (server_shutdown) with its save current, never Lost; started from its own disk "
                                  "with the same bytes, a Snapshot; ortam-resume; doctor once the clock is synchronized; "
                                  "status; f-1 deleted"),
    ],
    "f-reset": [
        ("place", "this computer", "f-1 again on layout 3's node-1 (fresh-2), data written"),
        ("reset", "fresh-2", "fresh-2 reset without a stop or a sync (sysrq b): a power cut's path; cluster status watched "
                             "until node-1 is back online"),
        ("back", "this computer", "f-1 Lost (local_disk_intact), then Stopped (vm_lost) once Control's save ends; started from "
                                  "its own disk with the same bytes, a Snapshot; ortam-resume; doctor; status; f-1 deleted"),
    ],
    "n-layout3": [
        ("place-3", "this computer", "n-3, a Sandbox on layout 3's node-1 (fresh-2)"),
        ("probe-3", "this computer", "from inside n-3, one TCP connection each to l3-control's 8081, 8443, 9101, 2222 and 5432, "
                                   "and to its own host (its address, and the Sandbox's gateway) on the same ports; n-3 deleted"),
    ],
    "n-fixed": [
        ("place", "this computer", "n-21 and n-22 again, layout 2 on the fixed release"),
        ("probe", "this computer", "the same probes; now none of the other server's internal ports may answer"),
    ],
    "c-prepare": [
        ("target", "dr-1", "dr-1's machine facts (it holds nothing of an install: checked before the item began)"),
        ("data", "this computer", "c-stopped (node-1, stopped) and its Snapshot; c-running (node-2) with data written last"),
        ("archived", "fresh-1", "PostgreSQL has archived the WAL segment of the last change"),
        ("lose", "fresh-1", "disaster-recovery.md step 1: the copy of the Master Key and the passphrase on fresh-2 "
                            "(kept there since B); fresh-1 powered off by Robot (a long press of the power button)"),
        ("restore", "dr-1, fresh-2", "disaster-recovery.md steps 2 to 8 as written, each its own command: the new machine, "
                                     "the restore, setup, mark-restored, the new full backup and setup again, fresh-2 "
                                     "pointed at dr-1"),
    ],
    "c-login": [
        ("login", "this computer", "disaster-recovery.md step 9: this run's CLI pointed at the restored Control on dr-1, "
                                   "with the same key"),
        ("order", "this computer", "steps 7 and 8 came before it: a backup reported since the restore, node-2 online"),
    ],
    "c-verify": [
        ("status", "this computer", "disaster-recovery.md steps 10 and 11 through the API (node-1 fence-confirmed, "
                                    "c-running's disk promoted, every quarantined disk discarded), then: fenced, promoted, "
                                    "discarded"),
        ("gc", "this computer", "one garbage collection run on the restored database"),
        ("starts", "this computer", "c-stopped, c-running and a clone of the Snapshot started; their bytes compared"),
        ("check", "dr-1, fresh-2", "ortam-doctor on the new Control machine and on fresh-2; cluster status"),
    ],
}

STEPS["p"] = partition.STEPS

# The receipt each command writes, and the commands whose facts go into another command's
# receipt (e-start's into E's, c-prepare's and c-login's into C's).
RECEIPT = {"a-layout1": "a-layout1", "b": "b", "d": "d", "b-fixed": "b-fixed", "n-fixed": "n-fixed", "x-fixed": "x-fixed",
           "g": "g", "e-start": None, "e-finish": "e", "p": "p", "c-prepare": None, "c-login": None, "c-verify": "c",
           "a-layout3": "a-layout3", "n-layout3": "n-layout3", "f": "f", "f-reset": "f-reset", "a-fresh-fixed": "a-fresh-fixed",
           "post-publish": "post-publish"}
CARRIES = {"e-start": "e", "c-prepare": "c", "c-login": "c"}
# What must have run, in this attempt, to its end without an unexpected fact: receipts' names, or
# commands whose facts are carried (docs/qualification.md, Order). Layout 1 is installed at the
# previous release; B joins fresh-2 to it (layout 2); D upgrades layout 2 to the fixed release, the
# release shipped, and everything after D runs on it: node-2 enrolled again (b-fixed) with B's
# moves, N, X, G, E, then P, which powers fresh-2 off and on, then C. Layout 3 and F follow on the
# machines C leaves (l3-control is dr-1's machine, fresh-2 the server that stayed), at the release
# commit, which must be fixed_commit (common.Inventory). a-fresh-fixed runs on dr-1's server
# before C, which needs that server reinstalled.
# One at a time on layout 2: N and X use node-2, which b-fixed revokes and enrolls again, and only
# the memory sampler may run beside E.
NEEDS = {"b": ("a-layout1",), "d": ("b",),
         "b-fixed": ("d",), "n-fixed": ("b-fixed",), "x-fixed": ("n-fixed",), "g": ("x-fixed",), "e-start": ("g",),
         "e-finish": ("e-start",),
         "p": ("b-fixed", "n-fixed", "x-fixed", "g", "e"),
         # dr-1's server holds a-fresh-fixed's install first and is reinstalled for C.
         "c-prepare": ("d", "b-fixed", "n-fixed", "x-fixed", "g", "e", "p", "a-fresh-fixed"), "c-login": ("c-prepare",),
         "c-verify": ("c-login",),
         "a-layout3": ("c",), "n-layout3": ("a-layout3",), "f": ("a-layout3", "n-layout3"), "f-reset": ("f",),
         # On dr-1's server before C: a single-machine install of its own, its keys' copy on fresh-1
         # (qual.py checks fresh-1 was reinstalled in this attempt and answers).
         "a-fresh-fixed": (),
         # The release checklist's step 9, after the publish: one machine and two buckets of its own.
         "post-publish": ()}


# The machines an install item installs on: they must hold nothing of an earlier install.
CLEAN = {"a-layout3": ("l3-control", "fresh-2"), "a-layout1": ("fresh-1",), "b": ("fresh-2",), "c-prepare": ("dr-1",),
         "a-fresh-fixed": ("dr-1",), "post-publish": ("fresh-2",)}


def marker_seed(inv, label):
    return hashlib.sha256(f"{inv.commit}/{inv.attempt}/{label}".encode()).hexdigest()[:16]


def put_helper(machine, name):
    machine.put((HERE / "remote" / name).read_bytes(), f"qual-{name}", mode="0644")


def release_version(machine, rel):
    return machine.run(f"{q(rel)}/bin/ortam --version | awk '{{print $2}}'").strip()


def when(text):
    """An RFC 3339 time of the API, or None."""
    return datetime.datetime.fromisoformat(text.replace("Z", "+00:00")) if text else None


# ---------------------------------------------------------------- install.md, as written

def tarball(build_output):
    """The path build-release.sh prints on its own line before the `sha256sum` line."""
    found = [line.strip() for line in build_output.splitlines()
             if line.startswith("/") and line.strip().endswith("-x86_64-linux.tar.gz")]
    if not found:
        raise Stop("build-release.sh named no tarball")
    return found[-1]


def toolchain(builder):
    """What install.md's step 1 needs on a fresh machine: the build tools and Rust."""
    builder.run("sudo apt-get update", timeout=1800)
    builder.run("sudo apt-get install -y build-essential pkg-config git curl", timeout=1800)
    builder.run("curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal", timeout=1800)


def build(ctx, builder, previous=False):
    """Step 1 on `builder`; returns the unpacked release directories, relative to its home."""
    inv = ctx.inv
    bundle = inv.run_dir / f"ortam-{builder.label}.bundle"  # the two lanes build at the same time
    subprocess.run(["git", "-C", str(HERE.parent), "bundle", "create", str(bundle), "HEAD"], check=True, capture_output=True)
    builder.put(bundle.read_bytes(), "ortam.bundle", mode="0644")
    began = time.monotonic()
    toolchain(builder)
    builder.run(f"git clone -q ortam.bundle ortam && cd ortam && git checkout -q --detach {inv.commit}")
    dirs = {"release": unpack(builder, builder.run(". ~/.cargo/env && cd ortam && deploy/build-release.sh", timeout=7200))}
    if previous:
        # The release before this one, as a person gets it: a clone of the public repository at its
        # tag, which must be the commit the inventory names.
        prev = inv.previous
        builder.run(f"git clone -q --branch {q(prev['tag'])} {q(prev['repository'])} ortam-previous && cd ortam-previous && "
                    f"test \"$(git rev-parse HEAD)\" = {q(prev['commit'])}", timeout=1800)
        ctx.fact("previous_commit", prev["commit"])
        dirs["previous"] = unpack(builder, builder.run(". ~/.cargo/env && cd ortam-previous && deploy/build-release.sh", timeout=7200))
    ctx.fact("a_build_minutes", (time.monotonic() - began) / 60)
    for kind, rel in dirs.items():
        record_release(ctx, builder, rel, kind)
    return dirs




def record_release(ctx, machine, rel, kind="release"):
    """The SHA-256 of the release directory's programs and of its tarball, in the receipt."""
    out = machine.run(f"cd && sha256sum {q(rel)}.tar.gz " + " ".join(f"{q(rel)}/bin/{p}" for p in RECORDED_PROGRAMS))
    for line in out.splitlines():
        digest, path = line.split(None, 1)
        name = Path(path.strip()).name
        if name.endswith(".tar.gz"):
            ctx.fact("tarball_sha256", digest, of=f"t-{kind}")
        else:
            ctx.fact("program_sha256", digest, of=f"p-{kind}-{name}")


def unpack(machine, build_output):
    path = tarball(build_output)
    machine.run(f"cd && cp {q(path)} . && tar -xzf {q(Path(path).name)}")
    return Path(path).name.removesuffix(".tar.gz")


def copy_release(builder, rel, server):
    """The tarball copied to the server and unpacked there, as install.md says."""
    pipe(builder, f"cat ~/{q(rel)}.tar.gz", server, f"cd && cat > {q(rel)}.tar.gz && tar -xzf {q(rel)}.tar.gz")


# Run as root with the device: refuses one that is mounted, backs /, or has any child or holder
# (a partition, an old volume group still active, an array); else wipes exactly that device.
WIPE = r'''
set -euo pipefail
d=$(readlink -f "$1")
[ -b "$d" ] || { echo "$1 is not a block device"; exit 3; }
mounted=$(lsblk -ndro MOUNTPOINTS "$d" | tr -d '[:space:]')
[ -z "$mounted" ] || { echo "$1 is mounted at $mounted"; exit 3; }
under_root=$(lsblk -nsro PATH "$(findmnt -nvo SOURCE /)")
if grep -qxF -- "$d" <<<"$under_root"; then echo "$1 backs /"; exit 3; fi
children=$(lsblk -nro PATH "$d" | tail -n +2 | tr '\n' ' ')
[ -z "$children" ] || { echo "$1 has children: $children"; exit 3; }
holders=$(ls "/sys/class/block/$(basename "$d")/holders")
[ -z "$holders" ] || { echo "$1 is held by: $holders"; exit 3; }
wipefs -a -q "$d"
blkdiscard "$d"
'''


def wipe_pool_device(server, device):
    """A pool device the inventory names, wiped before anything is written to it; one that is
    in use in any way makes the item void (the operator clears it, docs/qualification.md)."""
    code, out = server.run(f"bash -c {q(WIPE)} _ {q(device)}", sudo=True, check=False, timeout=600)
    if code != 0:
        raise Void(f"{server.label}: {out.strip() or 'wiping ' + device + ' failed (exit ' + str(code) + '; see run.log)'}")


def in_array(server):
    """Whether the inventory's raid.member is still in raid.array: both block devices that exist,
    and the member's entry in the array's own list in the kernel, by their real names."""
    array, member = server.raid["array"], server.raid["member"]
    return server.run(f"a=$(readlink -e {q(array)}) && m=$(readlink -e {q(member)}) && test -b \"$a\" && test -b \"$m\" && "
                      "test -L \"/sys/block/$(basename \"$a\")/slaves/$(basename \"$m\")\" && echo member || echo free",
                      timeout=60).strip() == "member"


def prepare(ctx, server, rel):
    """Step 2, and before it: the partition taken out of the delivered RAID, each pool device
    wiped, and H's markers written (4 KiB at every GiB)."""
    if not server.pool_devices:
        raise Stop(f"the inventory names no pool_devices for {server.label}")
    if server.raid:
        array, member = server.raid["array"], server.raid["member"]
        if in_array(server):
            server.run(f"sudo mdadm {q(array)} --fail {q(member)}")
            # "busy" lasts while the array has a resync pending: right after a reinstall it waits
            # behind the swap mirror's first resync on the same drives (minutes, not seconds).
            server.run(f"for i in $(seq 1 120); do sudo mdadm {q(array)} --remove {q(member)} && exit 0; sleep 10; done; exit 1",
                       timeout=1500)
            server.run(f"sudo mdadm --zero-superblock {q(member)}")
        # install.md step 2: the partition out of the root mirror, the mirror still running on the other.
        state = server.run(f"sudo mdadm --detail {q(array)} | sed -n 's/^ *State : //p'").strip()
        ctx.fact("h_taken_out_of_mirror", not in_array(server) and state.split(",")[0].strip() in ("clean", "active"),
                 of=server.label)
    for device in server.pool_devices:
        wipe_pool_device(server, device)
    put_helper(server, "marker.py")
    seed = marker_seed(ctx.inv, server.label)
    written = sum(int(server.run(f"python3 qual-marker.py write {q(d)} {seed}", sudo=True).strip()) for d in server.pool_devices)
    ctx.fact("h_markers_written", written, of=server.label)
    first = server.pool_devices[0]
    disk = server.run(f"p=$(lsblk -dno PKNAME {q(first)}); if [ -n \"$p\" ]; then echo /dev/$p; else echo {q(first)}; fi").strip()
    ctx.fact("h_drive_model", server.run(f"lsblk -dno MODEL {q(disk)}").strip(), of=server.label)
    for key, value in server.describe().items():
        ctx.fact(key, value, of=server.label)
    devices = " ".join(f"--pool-device {q(d)}" for d in server.pool_devices)
    server.run(f"cd {q(rel)} && sudo deploy/host-prepare.sh {devices}", timeout=3600)


# The storage keys reinstall.py put on each machine (root's alone; never through this computer).
S3_ENV = "/etc/ortam-qual/s3.env"
# Where answer_setup.py keeps the Master Key and the backup passphrase of an install: the copy the
# operator keeps outside the server, which C restores with.
KEYS_COPY = "/root/qual-keys-{layout}.env"
SCRIPTED = "scripted from the docs"


# Run as root on the machine: the last 16 KiB of answer_setup.py's redacted terminal log of
# setup (<copy>.setup.log), printed only if neither value of <copy> is in it.
SETUP_TAIL = r'''
import sys
copy = sys.argv[1]
values = [line.split("=", 1)[1].strip().encode() for line in open(copy, "rb").read().decode().splitlines() if "=" in line] \
    if __import__("os").path.exists(copy) else []
data = open(copy + ".setup.log", "rb").read()[-16384:]
if any(v and v in data for v in values):
    sys.exit("a value of the copy is in the log: not shown")
sys.stdout.write(data.decode(errors="replace"))
'''


def setup_tail(ctx, machine, copy, name):
    """After a setup that failed: its redacted terminal log's tail, kept in the run's directory
    (outside the repository) as setup-<name>.tail; what C and the operator read to find why."""
    code, out = machine.run(f"python3 -c {q(SETUP_TAIL)} {q(copy)}", sudo=True, check=False, timeout=120)
    (ctx.inv.run_dir / f"setup-{name}.tail").write_text(out if code == 0 else f"(not kept: exit {code})\n")
    say(f"setup's terminal, redacted: {ctx.inv.run_dir / f'setup-{name}.tail'}")


def internal_address(machine, rel, page):
    """` --internal-address <the machine's address>` where the release's own page has setup given it
    (install.md step 3, disaster-recovery.md step 4, from v0.1.2 on), else nothing: a release before
    it has no such option."""
    code, _ = machine.run(f"grep -qF -- --internal-address {q(rel)}/docs/operations/{page}", check=False)
    if code not in (0, 1):  # the page unreadable, or SSH failed: never taken as an older release
        raise Stop(f"{machine.label}: {rel}/docs/operations/{page} could not be read (exit {code})", "command_failed")
    return f" --internal-address {q(machine.address)}" if code == 0 else ""


def setup_control(ctx, control, rel, layout, artifacts=True):
    """Step 3, scripted from install.md: the keys file of two lines made on the machine from the
    storage keys there, then setup, whose prompts remote/answer_setup.py answers at a terminal of
    its own (it shows the Master Key and the passphrase, then has them pasted back). `--artifacts-url`,
    as install.md allows, because the release is not published yet; without `artifacts`, setup's
    own download location (deploy/artifacts/url: the published release's assets)."""
    inv = ctx.inv
    bucket, backups = inv.buckets[layout], inv.backup_buckets[layout]
    ctx.fact("operator_steps", SCRIPTED)
    put_helper(control, "answer_setup.py")
    internal = internal_address(control, rel, "install.md")
    try:
        control.run(f"cd {q(rel)} && trap 'rm -f s3.credentials' EXIT && (umask 077; sudo sed -n "
                    f"'s/^ORTAM_S3_ACCESS_KEY=/access_key=/p; s/^ORTAM_S3_SECRET_KEY=/secret_key=/p' {S3_ENV} > s3.credentials) && "
                    f"sudo python3 ~/qual-answer_setup.py {KEYS_COPY.format(layout=layout)} deploy/setup.sh control "
                    f"--address {q(control.address)}{internal} "
                    f"--s3-endpoint {q(inv.s3_endpoint)} --s3-region {q(inv.s3_region)} "
                    f"--s3-bucket {q(bucket)} --backup-bucket {q(backups)} --s3-credentials-file s3.credentials"
                    + (f" --artifacts-url {q(inv.artifacts_url)}" if artifacts else ""), timeout=7200, secret=True)
    except Stop:
        setup_tail(ctx, control, KEYS_COPY.format(layout=layout), layout)
        raise


def join(ctx, control, server, rel, node_id):
    """Step 4: a join token on the Control machine, copied to the server, setup.sh node.
    Returns when the node started, from which its group's wipe is timed."""
    control.run(f"cd && (umask 077; sudo -u ortam-control ortam-control node-token {node_id} "
                f"--rpc-addr {q(server.address)}:9101 --ssh-addr {q(server.address)}:2222 > join.token)", secret=True)
    if server is control:
        control.run(f"mv ~/join.token {q(rel)}/join.token")
    else:
        pipe(control, "cat ~/join.token && rm ~/join.token", server, f"cd {q(rel)} && (umask 077; cat > join.token)")
    began = time.monotonic()
    server.run(f"cd {q(rel)} && trap 'rm -f join.token' EXIT && sudo deploy/setup.sh node "
               f"--control {q(control.address)} --token-file join.token", timeout=1800)
    return began


def resume_active(ctx, machine):
    """ortam-resume@<group> runs (ADR 0025 point 6: without it the node makes no cut)."""
    code, _ = machine.run(f"systemctl is-active --quiet ortam-resume@{VG}.service", check=False)
    ctx.fact("resume_active", code == 0, of=machine.label)


def wipe_and_group(ctx, cluster, servers):
    """H: until each node has wiped the group it took, timed from its join; then the group's
    facts and the markers. `servers`: [(machine, node id, when it joined)], watched together."""
    left = {nid: (m, began) for m, nid, began in servers}
    found_status = {}

    def all_wiped():
        for nid, (m, began) in list(left.items()):
            n = cluster.node_status(nid)
            names = m.run(f"sudo lvs --noheadings -o lv_name {VG}").split()
            if n and n["status"] == "online" and n.get("wipe_debt_mib") == 0 and not any(x.startswith("trash_") for x in names):
                ctx.fact("h_wipe_minutes", (time.monotonic() - began) / 60, of=m.label)
                found_status[nid] = n
                del left[nid]
        return not left
    wait_until("the nodes to wipe their groups", all_wiped, timeout=3 * 3600, interval=30)
    for server, nid, _ in servers:
        n = found_status[nid]
        ctx.fact("h_group_gib", (n.get("total_disk_mib") or 0) / 1024, of=server.label)
        ctx.fact("h_lab_group", n.get("lab_group"), of=server.label)
        seed = marker_seed(ctx.inv, server.label)
        found = sum(json.loads(server.run(f"python3 qual-marker.py read {q(d)} {seed}", sudo=True))["marker"]
                    for d in server.pool_devices)
        ctx.fact("h_markers_left_on_device", found, of=server.label)
        resume_active(ctx, server)


def markers_in_disk(ctx, cluster, name, server):
    """H: the marker searched in the Sandbox's whole disk. The marker is put together inside
    the root shell, so no command line (which sudo logs into the guest's journal, on this very
    disk) holds it whole; a grep that fails, or prints no count, stops the item."""
    seed = marker_seed(ctx.inv, server.label)
    search = ("set -euo pipefail; ls /dev/vd[a-z] >/dev/null; M=$(printf '%s-%s' ORTAM-QUALIFICATION-MARKER \"$1\"); t=0; "
              "for d in /dev/vd[a-z]; do rc=0; c=$(LC_ALL=C grep -zacF -- \"$M\" \"$d\") || rc=$?; "
              "[ \"$rc\" -le 1 ] && [[ \"$c\" =~ ^[0-9]+$ ]] || exit 2; t=$((t + c)); done; echo $t")
    out = cluster.sh(name, f"sudo bash -c {q(search)} _ {seed}", timeout=3600)
    ctx.fact("h_markers_in_sandbox_disk", int(out.strip()), of=server.label)


def warm_start(cluster, name):
    """A Start with no server named, once Control knows where the stopped disk is (`warm`):
    (HTTP status, the answer). capacity.md: placement prefers the server that holds it."""
    wait_until(f"{name}'s next start to be warm", lambda: cluster.show(name).get("next_start") == "warm", timeout=120)
    status, _, started = cluster.start(name, check=False)
    return status, started


def smoke(ctx, cluster, name, node_id=None):
    """Without a node: `ortam create` as install.md step 5 runs it. The start after the stop
    names no server: placement should take the server that holds the disk (in layout 2, node-1,
    where a running Sandbox leaves less free memory than on node-2)."""
    cluster.create(name, node_id)
    on = cluster.show(name).get("node_id")
    ctx.fact("a_ssh_exit", cluster.ssh(name, "true"))
    cluster.write_data(name, 64, "smoke")
    before = cluster.digest(name)
    ctx.fact("a_stop_save_status", cluster.stop(name).get("save_status"))
    status, started = warm_start(cluster, name)
    if status != 200:
        raise Stop(f"the start of {name} was answered {status}", "refused")
    ctx.fact("a_restarted_where_its_disk_is", cluster.show(name).get("node_id") == on and started.get("restored_from_s3") is False)
    ctx.fact("a_start_same_bytes", cluster.digest(name) == before)


def doctor_facts(ctx, prefix, machines):
    for m in machines:
        ok, failed = m.doctor()
        ctx.fact(f"{prefix}_doctor_ok", ok, of=m.label)
        ctx.fact(f"{prefix}_doctor_failed", [short_name(x) for x in failed], of=m.label)


def a_layout3(ctx):
    inv = ctx.inv
    control, server = inv.machine("l3-control"), inv.machine("fresh-2")
    cluster = Cluster(inv, "layout3")
    ctx.step("build")
    rel = build(ctx, control)["release"]
    ctx.fact("a_release_version", release_version(control, rel))
    ctx.step("copy")
    copy_release(control, rel, server)
    ctx.step("prepare")
    prepare(ctx, server, rel)
    ctx.step("control")
    for key, value in control.describe().items():
        ctx.fact(key, value, of=control.label)
    setup_control(ctx, control, rel, "layout3")
    ctx.step("join")
    began = join(ctx, control, server, rel, "node-1")
    ctx.step("login")
    cluster.login(control)
    ctx.step("wipe")
    wipe_and_group(ctx, cluster, [(server, "node-1", began)])
    ctx.step("smoke")
    smoke(ctx, cluster, "a-smoke")
    markers_in_disk(ctx, cluster, "a-smoke", server)
    ctx.step("check")
    doctor_facts(ctx, "a", [control, server])
    ctx.fact("a_status_problems", status_problems(cluster.status()))
    cluster.delete("a-smoke")


def a_layout1(ctx):
    inv = ctx.inv
    one = inv.machine("fresh-1")
    cluster = Cluster(inv, "layout1")
    ctx.step("build")
    dirs = build(ctx, one, previous=True)
    (inv.run_dir / "layout1-releases.json").write_text(json.dumps(dirs))
    rel = dirs["previous"]
    ctx.fact("a_release_version", release_version(one, rel))
    ctx.step("prepare")
    prepare(ctx, one, rel)
    ctx.step("control")
    for key, value in one.describe().items():
        ctx.fact(key, value, of=one.label)
    setup_control(ctx, one, rel, "layout1")
    ctx.step("join")
    began = join(ctx, one, one, rel, "node-1")
    ctx.step("login")
    cluster.login(one)
    ctx.step("wipe")
    wipe_and_group(ctx, cluster, [(one, "node-1", began)])
    ctx.step("smoke")
    smoke(ctx, cluster, "a-smoke-1", "node-1")
    markers_in_disk(ctx, cluster, "a-smoke-1", one)
    ctx.step("check")
    doctor_facts(ctx, "a", [one])
    ctx.fact("a_status_problems", status_problems(cluster.status()))
    cluster.delete("a-smoke-1")


def b(ctx):
    """B: a second server joins layout 1, which is then layout 2."""
    inv = ctx.inv
    one, two = inv.machine("fresh-1"), inv.machine("fresh-2")
    cluster = Cluster(inv, "layout1")
    dirs = releases(inv)
    rel = dirs["previous"]
    ctx.step("copy")
    copy_release(one, rel, two)
    copy_release(one, dirs["release"], two)
    record_release(ctx, two, rel, "previous")
    record_release(ctx, two, dirs["release"], "release")
    ctx.step("prepare")
    for key, value in two.describe().items():
        ctx.fact(key, value, of=two.label)
    prepare(ctx, two, rel)
    ctx.step("join-second")
    began = join(ctx, one, two, rel, "node-2")
    copy = KEYS_COPY.format(layout="layout1")
    pipe(one, f"sudo cat {copy}", two, f"sudo sh -c 'umask 077; cat > {copy}'")
    ctx.step("wipe")
    wipe_and_group(ctx, cluster, [(two, "node-2", began)])
    ctx.step("smoke")
    cluster.create("b-2", "node-2")
    markers_in_disk(ctx, cluster, "b-2", two)
    # Both servers have 64 GB: a large Sandbox on node-1 that holds 6 GiB of its memory leaves
    # node-1 the less free memory (the MemAvailable a node reports), so that placement by memory
    # alone would take node-2 for b-1's start; whether it did is recorded.
    cluster.create("a-filler", "node-1", size="large")
    cluster.sh("a-filler", "setsid -f python3 -c 'import time; b = bytearray(6 << 30); b[::4096] = bytes([1]) * (len(b) // 4096); "
                           "time.sleep(86400)' </dev/null >/dev/null 2>&1")
    available = lambda m: int(m.run("awk '/^MemAvailable:/ {print $2}' /proc/meminfo").strip())
    wait_until("node-1 to have the less free memory", lambda: available(one) < available(two), timeout=120, interval=5)
    ctx.fact("b_node1_less_free_memory", available(one) < available(two))
    smoke(ctx, cluster, "b-1", "node-1")
    ctx.step("check")
    settled = cluster.settled_status()  # first: doctor reads the volumes, which a wipe that ends removes
    doctor_facts(ctx, "a", [one, two])
    ctx.fact("a_status_problems", status_problems(settled))
    for name in ("a-filler", "b-1", "b-2"):
        cluster.delete(name)


# ---------------------------------------------------------------- G, D, E on layout 1 and 2; F on layout 3

def releases(inv):
    return json.loads((inv.run_dir / "layout1-releases.json").read_text())


def g(ctx):
    one = ctx.inv.machine("fresh-1")
    ctx.fact("fixed_commit", ctx.inv.fixed_commit)
    record_installed(ctx, one)
    ctx.step("probe-build")
    one.run(". ~/.cargo/env && cd ortam && cargo \"+$(sed -n 's/^RUST_TOOLCHAIN=//p' deploy/host-prepare.sh)\" build -q "
            "--release --locked -p ortam-storage --example exp15_s3_probe", timeout=3600)
    probe = one.run("echo \"$HOME\"").strip() + "/ortam/target/release/examples/exp15_s3_probe"
    ctx.step("probe")
    out = one.run("set -a; . /etc/ortam/control.env; set +a; "
                  "CTRL_ENDPOINT=$ORTAM_S3_ENDPOINT CTRL_REGION=$ORTAM_S3_REGION "
                  "CTRL_ACCESS_KEY=$(sed -n 's/^access_key=//p' /etc/ortam/control/s3.credentials) "
                  "CTRL_SECRET_KEY=$(sed -n 's/^secret_key=//p' /etc/ortam/control/s3.credentials) "
                  f"{q(probe)} decision3-links \"$ORTAM_S3_BUCKET\"", sudo=True, timeout=1800)
    result = json.loads(out.strip().splitlines()[-1])
    ctx.fact("g_probe_passed", result.get("passed"))
    ctx.fact("g_copy_source_status", result.get("copy_source"))
    ctx.fact("g_copy_source_fresh_status", result.get("copy_source_fresh_key"))
    ctx.fact("g_copy_source_fresh_absent", result.get("copy_source_fresh_absent"))


def host_check(machine, rc):
    """upgrade.md: host-prepare --check of the new release before a server's upgrade; a failure
    stops the item, as the page says. It changes nothing."""
    machine.run(f"cd {q(rc)} && sudo deploy/host-prepare.sh --check")


def upgrade_machine(ctx, machine, rc):
    """upgrade.md on one machine: `setup.sh upgrade` from the release's tarball, which replaces
    what setup installed there (Control's programs, a node's, or both) and restarts the services.
    A nonzero exit stops the item; what it installed is ortam-doctor's to check, against the
    machine's record /etc/ortam/installed, which upgrade writes last."""
    began = time.monotonic()
    machine.run(f"cd {q(rc)} && sudo deploy/setup.sh upgrade", timeout=1800)
    ctx.fact("d_upgrade_seconds", time.monotonic() - began, of=machine.label)


def server_upgraded(ctx, cluster, machine, nid, version):
    """upgrade.md's check after a server's upgrade: online with the new version, ortam-resume
    running, ortam-doctor passing."""
    try:
        wait_until(f"{nid} to report the release", lambda: (lambda n: n and n["status"] == "online" and
                   n["version"] == version)(cluster.node_status(nid)), timeout=120, interval=1)
        # Two heartbeats more: Control marks a VM that did not survive Lost only at the second, and
        # the version alone cannot tell a restarted node from the one before.
        for _ in range(2):
            first = cluster.node_status(nid)["last_heartbeat_at"]
            wait_until(f"another heartbeat from {nid}", lambda: cluster.node_status(nid)["last_heartbeat_at"] != first,
                       timeout=60, interval=1)
        ctx.fact("d_server_reports_release", True, of=nid)
    except Stop:
        ctx.fact("d_server_reports_release", False, of=nid)
    resume_active(ctx, machine)
    doctor_facts(ctx, "d_upgraded", [machine])


def old_disks_wiped(machines, left):
    """Until each moved Sandbox's disk is gone from the machine it left, and no machine has a
    volume being wiped: Control tells the old server to delete the disk only with the heartbeat
    after the Start, so wipe debt can still read 0 right after it. `left`: [(machine it left,
    Sandbox id)]. A disk is sbx_<id> on whichever server holds it: the one it runs on keeps it."""
    def gone():
        for m in machines:
            names = m.run(f"sudo lvs --noheadings -o lv_name {VG}").split()
            old = {f"sbx_{i.replace('-', '')}" for source, i in left if source is m}
            if any(name in old or name.startswith("trash_") for name in names):
                return False
        return True
    wait_until("the moved Sandboxes' old disks to be wiped", gone, timeout=1800, interval=10)


def counted(lines):
    """How many lines `1`, `2`, ... in order; -1 if they are anything else."""
    return len(lines) if lines == [str(i) for i in range(1, len(lines) + 1)] else -1


def d(ctx):
    """Layout 2 upgraded from the previous release to the fixed release, the release shipped."""
    inv = ctx.inv
    ctx.fact("fixed_commit", inv.fixed_commit)  # qual.py checked it is set and in this repository
    one, two = inv.machine("fresh-1"), inv.machine("fresh-2")
    cluster = Cluster(inv, "layout1")
    ctx.step("build")
    rc, built = build_fixed(ctx, one, two)
    had = {m.label: set(programs(m, "/usr/local/bin")) for m in (one, two)}
    ctx.fact("d_release_version", release_version(one, rc))
    ctx.step("place")
    placed = {"d-1": "node-1", "d-2": "node-2"}
    digests, boots = {}, {}
    for name, nid in placed.items():
        cluster.create(name, nid)
        cluster.write_data(name, 256, "v1")
        digests[name], boots[name] = cluster.digest(name), cluster.boot_id(name)
    before = cluster.status()["control"]
    ctx.fact("d_previous_version", before["version"])
    host_check(one, rc)  # before the session and the Execution open: they need not wait for it
    ctx.step("open")
    session = subprocess.Popen([str(inv.cli), "ssh", "d-2", "--identity", str(cluster.ssh_key), "--",
                                "for i in $(seq 1 420); do echo $i; sleep 1; done"], env=cluster.env,
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               bufsize=0)  # unbuffered: communicate() later reads the rest from the pipe itself
    try:
        ready, _, _ = select.select([session.stdout], [], [], 60)
        first = session.stdout.readline().strip() if ready else b""
        opened = time.monotonic()
        if first != b"1":
            raise Stop("the SSH session into d-2 did not start")
        # On node-2, which is not upgraded until both have ended.
        status, execution = cluster.api("POST", f"/v1/sandboxes/{cluster.show('d-2')['id']}/executions",
                                        {"argv": ["bash", "-c", "for i in $(seq 1 270); do echo $i; sleep 1; done"],
                                         "timeout_secs": 600})
        if status != 202:
            raise Stop(f"the Execution in d-2 was answered {status}")
        ctx.step("control")
        upgrade_machine(ctx, one, rc)
        restarted = time.monotonic()
        wait_until("/health to answer 200", lambda: cluster.health() == 200, timeout=120, interval=0.5)
        # ortam-ssh ends a session whose checks fail 300 s after the last that succeeded (about
        # when Control stopped), checking every 4 s: the 420 s session outlasts that only if
        # Control was back within 116 s of its first line.
        ctx.fact("d_session_outlasts_grace", time.monotonic() - opened < 420 - 304)
        # Both still open when Control is back, or they did not run across its restart.
        _, running = cluster.api("GET", f"/v1/executions/{execution['id']}")
        ctx.fact("d_open_across_upgrade", session.poll() is None and isinstance(running, dict)
                 and running.get("finished") is False)
        after = cluster.status()["control"]
        ctx.fact("d_control_reports_release", after["version"] == ctx.facts.get("d_release_version")
                 and after["version"] != before["version"])

        def served():
            since = time.monotonic() - restarted
            nodes = cluster.status()["nodes"]
            return len(nodes) == 2 and all(n["status"] == "online" and n["protocol_supported"] is True
                                           and n["heartbeat_age_secs"] < since - 1 for n in nodes)
        try:
            ctx.fact("d_servers_served", wait_until("both servers to report to the upgraded Control", served, timeout=90))
        except Stop:
            ctx.fact("d_servers_served", False)
        ctx.step("across")
        try:
            out, _ = session.communicate(timeout=540)
        except subprocess.TimeoutExpired:  # the session never ended: what it printed is not counted
            session.kill()
            out, _ = session.communicate()
            ctx.fact("d_ssh_session_lines", -1)
            ctx.fact("d_ssh_session_exit", -1)
        else:
            ctx.fact("d_ssh_session_lines", counted([first.decode()] + out.decode(errors="replace").split()))
            ctx.fact("d_ssh_session_exit", session.returncode)
    finally:
        if session.poll() is None:
            session.kill()
            session.wait()
    done = wait_until("the Execution to end", lambda: (lambda e: e if e and e.get("finished") else None)(
        cluster.api("GET", f"/v1/executions/{execution['id']}")[1]), timeout=420)
    ctx.fact("d_execution_lines", counted(cluster.cli("logs", "--follow", execution["id"], timeout=120).stdout.split()))
    ctx.fact("d_execution_exit", done.get("exit_code"))
    ctx.step("server-1")
    server_upgraded(ctx, cluster, one, "node-1", ctx.facts["d_release_version"])
    ctx.step("server-2")
    host_check(two, rc)
    upgrade_machine(ctx, two, rc)
    server_upgraded(ctx, cluster, two, "node-2", ctx.facts["d_release_version"])
    for m in (one, two):  # every program the machine had is now the build's, and its record names the release
        record = m.run("sed -n 's/^release=//p' /etc/ortam/installed", sudo=True).strip()
        ctx.fact("d_record_is_release", record == inv.fixed_commit, of=m.label)
        installed = programs(m, "/usr/local/bin")
        ctx.fact("d_installed_is_build", bool(installed) and set(installed) == had[m.label]
                 and all(built.get(n) == digest for n, digest in installed.items()), of=m.label)
    for name in placed:
        if cluster.show(name)["state"] != "Running":
            ctx.fact("d_same_vm", False, of=name)
            raise Stop(f"{name} does not run after the upgrade")
        ctx.fact("d_same_vm", cluster.boot_id(name) == boots[name], of=name)
        ctx.fact("d_same_bytes", cluster.digest(name) == digests[name], of=name)
    ctx.step("move")
    left = []  # (the machine a Sandbox moved away from, its id)
    for name, other, source in (("d-1", "node-2", one), ("d-2", "node-1", two)):
        cluster.write_data(name, 64, "v2")
        # A save of the running disk on the upgraded server (a cut, which needs ortam-resume).
        ctx.fact("d_snapshot_status", cluster.snapshot(name)[0], of=name)
        digest = cluster.digest(name)
        ctx.fact("d_saved_after_upgrade", cluster.stop(name).get("save_status"), of=name)
        status, seconds, started = cluster.start(name, other, check=False)
        ctx.fact("d_move_start_status", status if status is not None else -1, of=name)
        if status == 200:
            shown = cluster.show(name)
            ctx.fact("d_moved_to_other", shown.get("node_id") == other, of=name)
            if shown.get("node_id") == other:
                left.append((source, shown["id"]))
            ctx.fact("d_moved_from_storage", started.get("restored_from_s3"), of=name)
            ctx.fact("d_cold_start_seconds", seconds, of=name)
            ctx.fact("d_moved_same_bytes", cluster.digest(name) == digest, of=name)
    ctx.step("check")
    old_disks_wiped([one, two], left)
    settled = cluster.settled_status()  # first: doctor reads the volumes, which a wipe that ends removes
    doctor_facts(ctx, "d", [one, two])
    ctx.fact("d_status_problems", status_problems(settled))
    for name in placed:
        cluster.delete(name)



def b_fixed(ctx):
    """B on the fixed release: node-2 revoked and enrolled again with a new token (add-a-server.md,
    Remove a node's access, then Enroll a node again), which runs the join of the fixed release;
    then B's moves between the servers from storage."""
    inv = ctx.inv
    ctx.fact("fixed_commit", inv.fixed_commit)
    one, two = inv.machine("fresh-1"), inv.machine("fresh-2")
    cluster = Cluster(inv, "layout1")
    for m in (one, two):
        record_installed(ctx, m)
    ctx.step("revoke")
    one.run("sudo -u ortam-control ortam-control node revoke node-2", timeout=120)

    def node2():
        """node-2 in GET /v1/nodes; cluster status leaves revoked servers out (monitoring.md)."""
        status, body = cluster.api("GET", "/v1/nodes")
        return next((n for n in body["nodes"] if n["id"] == "node-2"), None) if status == 200 else None
    try:
        wait_until("node-2 to be unreachable", lambda: (node2() or {}).get("status") == "unreachable", timeout=120, interval=1)
        ctx.fact("b_revoked_unreachable", True)
    except Stop:
        ctx.fact("b_revoked_unreachable", False)
        raise
    ctx.step("rejoin")
    # A token for the same node id and addresses, from the Control machine through this
    # computer's memory, never logged.
    one.run(f"cd && (umask 077; sudo -u ortam-control ortam-control node-token node-2 "
            f"--rpc-addr {q(two.address)}:9101 --ssh-addr {q(two.address)}:2222 > join.token)", secret=True)
    pipe(one, "cat ~/join.token && rm ~/join.token", two, "sudo sh -c 'umask 077; cat > /var/lib/ortam/join.token' && "
                                                       "sudo chmod 0400 /var/lib/ortam/join.token")
    two.run("trap 'rm -f /var/lib/ortam/join.token' EXIT && "
            f"ortam-node join --control-url https://{q(one.address)}:8081 "
            "--token-file /var/lib/ortam/join.token --identity-dir /var/lib/ortam/identity", sudo=True, timeout=300)
    two.run("systemctl restart ortam-node", sudo=True, timeout=300)
    began = time.monotonic()

    def online():
        n = node2()
        return bool(n) and n["status"] == "online" and not n.get("rejoin_quarantine_pending")
    try:
        wait_until("node-2 to be online", online, timeout=600)
        ctx.fact("b_online_after_rejoin", True)
        ctx.fact("b_seconds_to_online", time.monotonic() - began)
    except Stop:
        ctx.fact("b_online_after_rejoin", False)
        raise
    ctx.step("move")
    placed = {"b-f1": ("node-1", "node-2", one), "b-f2": ("node-2", "node-1", two)}
    left = []  # (the machine a Sandbox moved away from, its id)
    for name, (nid, other, source) in placed.items():
        cluster.create(name, nid)
        cluster.write_data(name, 64, "v1")
        digest = cluster.digest(name)
        ctx.fact("b_saved_at_stop", cluster.stop(name).get("save_status"), of=name)
        status, seconds, started = cluster.start(name, other, check=False)
        ctx.fact("b_move_start_status", status if status is not None else -1, of=name)
        if status == 200:
            shown = cluster.show(name)
            ctx.fact("b_moved_to_other", shown.get("node_id") == other, of=name)
            if shown.get("node_id") == other:
                left.append((source, shown["id"]))
            ctx.fact("b_moved_from_storage", started.get("restored_from_s3"), of=name)
            ctx.fact("b_cold_start_seconds", seconds, of=name)
            ctx.fact("b_moved_same_bytes", cluster.digest(name) == digest, of=name)
    ctx.step("check")
    old_disks_wiped([one, two], left)
    settled = cluster.settled_status()  # first: doctor reads the volumes, which a wipe that ends removes
    doctor_facts(ctx, "b", [one, two])
    ctx.fact("b_status_problems", status_problems(settled))
    for name in placed:
        cluster.delete(name)

CHECKLIST = (
    ("e_connected", "VS Code Remote-SSH connected to e-1.ortam and installed its server there"),
    ("e_opened_workspace", "a folder with a real project, cloned in e-1, opened in that window"),
    ("e_edited_saved", "a file edited and saved"),
    ("e_terminal", "a command run in VS Code's terminal"),
    ("e_language_server", "the project's language server answered (hover or go to definition)"),
    ("e_agent_task", "an agent CLI, logged in, did a task in the project from VS Code's terminal"),
    ("e_build_ran", "the project's build or tests ran in the terminal, with VS Code and the agent open"),
    ("e_stayed_connected", "the driver ran to its end and the SSH tunnel never dropped"),
)


# The numbers of memwatch.py's summary that E's receipt holds, as e_<name>.
E_SAMPLES = ("samples", "memory_total_mib", "min_available_mib", "max_used_mib", "psi_full_ms", "oom_kills",
             "memory_low_terms", "memory_low_kills")


def e_start(ctx):
    inv = ctx.inv
    ctx.fact("fixed_commit", inv.fixed_commit)
    cluster = Cluster(inv, "layout1")
    ctx.step("place")
    cluster.create("e-1", "node-1", size="large")
    record_installed(ctx, inv.machine("fresh-1"))
    ctx.carry["e_boot_id"] = cluster.boot_id("e-1")
    sampler = (HERE / "remote" / "memwatch.py").read_text()
    cluster.sh("e-1", "sudo mkdir -p /var/tmp/qual && sudo tee /var/tmp/qual/memwatch.py >/dev/null <<'QUALEOF'\n" + sampler + "QUALEOF\n"
               "sudo setsid -f python3 /var/tmp/qual/memwatch.py run /var/tmp/qual/samples.jsonl /var/tmp/qual/stop "
               "</dev/null >/dev/null 2>&1; sleep 3; test -s /var/tmp/qual/samples.jsonl")
    # Still sampling once the Execution that started it has ended.
    cluster.sh("e-1", "a=$(wc -l </var/tmp/qual/samples.jsonl); sleep 3; [ \"$(wc -l </var/tmp/qual/samples.jsonl)\" -gt \"$a\" ]")
    ctx.step("vscode")
    ctx.fact("operator_steps", SCRIPTED)
    # The checklist's answers; one the driver cannot give (the agent CLI's task) is left out.
    for name, value in vscode.run(cluster, "e-1", inv.run_dir, python=str(inv.playwright_python)).items():
        if value is not None:
            ctx.fact(name, value)


def e_finish(ctx):
    cluster = Cluster(ctx.inv, "layout1")
    ctx.step("samples")
    state = cluster.show("e-1")["state"]
    ctx.fact("e_state_after", state)
    if state == "Running":
        ctx.fact("e_same_vm", cluster.boot_id("e-1") == ctx.carry.get("e_boot_id"))
        summary = json.loads(cluster.sh("e-1", "sudo touch /var/tmp/qual/stop; sleep 3; "
                                               "sudo python3 /var/tmp/qual/memwatch.py summary /var/tmp/qual/samples.jsonl"))
        (ctx.inv.run_dir / "e-samples.jsonl").write_text(cluster.sh("e-1", "sudo cat /var/tmp/qual/samples.jsonl"))
        for key in E_SAMPLES:
            ctx.fact(f"e_{key}", summary.get(key))
        for group, mib in summary.get("peak_pss_mib", {}).items():
            ctx.fact("e_peak_pss_mib", mib, of=f"g-{group}")
    ctx.step("cleanup")
    cluster.delete("e-1")


def f_place(ctx, cluster, two, nid):
    """f-1 on the node, data written: (its digest, the server's boot id)."""
    cluster.create("f-1", nid)
    cluster.write_data("f-1", 64, "v1")
    return cluster.digest("f-1"), two.run("cat /proc/sys/kernel/random/boot_id").strip()


def f_reboot(ctx, cluster, two, nid, boot, how):
    """The server rebooted by `how` (a command run as root that does not return), watched until it
    is back: what monitoring.md says an operator sees of a server that stops reporting. Returns f-1
    as Control showed it every 2 s through the reboot."""
    # The largest gap between two heartbeats Control recorded, from its status across the reboot:
    # a reboot shorter than the node timeout plus its sweep is never marked unreachable.
    heartbeats = [when(cluster.node_status(nid)["last_heartbeat_at"])]
    began = time.monotonic()
    try:
        two.run(how, sudo=True, check=False, timeout=60)
    except subprocess.TimeoutExpired:
        pass  # the connection went down with the machine
    # The new boot is looked for over SSH in a thread of its own, so that a probe of the
    # rebooting machine never delays the status polls, which run every 2 s.
    new_boot = threading.Event()

    def look_for_new_boot():
        while not new_boot.is_set() and time.monotonic() - began < 1800:
            try:
                code, out = two.run("cat /proc/sys/kernel/random/boot_id", check=False, timeout=8, connect_timeout=3)
                if code == 0 and out.strip() not in ("", boot):
                    new_boot.set()
                    return
            except subprocess.TimeoutExpired:
                pass
            time.sleep(5)
    threading.Thread(target=look_for_new_boot, daemon=True).start()
    unreachable, health_ok, heartbeat_when_back = None, True, None
    reads = []
    while True:
        if time.monotonic() - began > 1800:
            new_boot.set()
            raise Stop("fresh-2 did not come back within 30 minutes", "timed_out")
        health_ok = health_ok and cluster.health() == 200
        reads.append(cluster.show("f-1"))
        n = cluster.node_status(nid)
        seen = when(n["last_heartbeat_at"])
        if seen and seen != heartbeats[-1]:
            heartbeats.append(seen)
        if unreachable is None and n["status"] == "unreachable":
            unreachable = time.monotonic() - began
            ctx.fact("f_heartbeat_age_when_unreachable", n["heartbeat_age_secs"])
        if heartbeat_when_back is None and new_boot.is_set():
            heartbeat_when_back = n["last_heartbeat_at"] or ""
        # Back: the new boot answers SSH, and Control has a heartbeat newer than the last it had then.
        if heartbeat_when_back is not None and n["status"] == "online" and (n["last_heartbeat_at"] or "") != heartbeat_when_back:
            break
        time.sleep(2)
    ctx.fact("f_seconds_to_unreachable", unreachable if unreachable is not None else -1)
    stamps = [t for t in heartbeats if t is not None]
    ctx.fact("f_max_heartbeat_gap_secs", max(((b - a).total_seconds() for a, b in zip(stamps, stamps[1:])), default=-1))
    ctx.fact("f_seconds_to_online", time.monotonic() - began)
    ctx.fact("f_health_200_throughout", health_ok)
    return reads


def f_start_and_check(ctx, cluster, two, digest):
    """As a user starts it (install.md, After a reboot): no server named, from its own disk with its
    bytes, a Snapshot; then ortam-resume, doctor, status, and f-1 deleted."""
    # In the first seconds after the server is back a start may be refused; only that refusal is
    # asked again. A Stopped Sandbox's start waits until the node reports the disk again
    # (`next_start` warm), as the smoke test's does.
    deadline = time.monotonic() + 120
    while True:
        if cluster.show("f-1")["state"] == "Stopped":
            status, started = warm_start(cluster, "f-1")
        else:
            status, _, started = cluster.start("f-1", check=False)
        if status not in (409, 503) or time.monotonic() > deadline:
            break
        time.sleep(5)
    ctx.fact("f_start_status", status if status is not None else -1)
    if status == 200:
        ctx.fact("f_started_from_own_disk", started.get("restored_from_s3") is False)
        ctx.fact("f_same_bytes", cluster.digest("f-1") == digest)
        ctx.fact("f_snapshot_status", cluster.snapshot("f-1")[0])
    resume_active(ctx, two)
    # install.md: for a minute or so after boot, doctor may say the clock is not synchronized.
    wait_until("fresh-2's clock to synchronize", lambda: two.run("timedatectl show -p NTPSynchronized --value").strip() == "yes",
               timeout=600, interval=10)
    settled = cluster.settled_status()  # first: doctor reads the volumes, which a wipe that ends removes
    doctor_facts(ctx, "f", [two])
    ctx.fact("f_status_problems", status_problems(settled))
    cluster.delete("f-1")


# Layout 3's server, which runs only a node, set up by the scripts.
F_SERVER, F_NODE = "fresh-2", "node-1"


def f(ctx):
    """install.md, After a reboot, through systemd (reboot-a-server.md): the node has Control stop
    each running Sandbox before the server goes down, so f-1 is Stopped with stop_reason
    server_shutdown, its save current at the first Stopped read, and never Lost; it starts from its
    own disk with its bytes."""
    two, cluster = ctx.inv.machine(F_SERVER), Cluster(ctx.inv, "layout3")
    record_installed(ctx, two)
    ctx.step("place")
    digest, boot = f_place(ctx, cluster, two, F_NODE)
    ctx.step("reboot")
    reads = f_reboot(ctx, cluster, two, F_NODE, boot, "systemctl reboot")
    ctx.step("back")
    back = []

    def stopped():
        shown = cluster.show("f-1")
        back.append(shown)
        return shown if shown["state"] == "Stopped" else None
    try:
        shown = wait_until("f-1 to be Stopped", stopped, timeout=600, interval=2)
    except Stop as e:
        if e.kind != "timed_out":
            raise
        shown = None
    # The first Stopped read, through the reboot or after it: a 64 MiB save ends well inside the
    # 120 s the shutdown gives the saves, so it must be current there, not failed and retried
    # after the boot.
    last = next((r for r in reads + back if r["state"] == "Stopped"), back[-1] if back else {})
    ctx.fact("f_lost_through_planned_reboot", any(r["state"] == "Lost" for r in reads + back))
    ctx.fact("f_save_retry_error_seen", any((r.get("save_retry") or {}).get("host_detail") for r in reads + back))
    ctx.fact("f_planned_stop_reason", last.get("stop_reason") or "none")
    ctx.fact("f_planned_save_status", last.get("save_status") or "none")
    if shown is None:
        raise Stop("f-1 was not Stopped within 10 minutes of the reboot", "timed_out")
    f_start_and_check(ctx, cluster, two, digest)


def f_reset(ctx):
    """A reboot that does not go through systemd (a hard reset: sysrq 'b', no sync, no stop): the
    path of a power cut or a crash (contract.md). f-1 is Lost with local_disk_intact once the
    server reports (at its first heartbeat back after an absence longer than the node timeout, its
    second after a shorter one), then Stopped with stop_reason vm_lost once Control's background
    save of its disk ends; it starts from its own disk with its bytes. The receipt holds the last
    Lost read's recovery state, whether any read carried a save retry error, and the stop reason and
    save status it ended with; the start waits for the save, which a Start would cancel."""
    two, cluster = ctx.inv.machine(F_SERVER), Cluster(ctx.inv, "layout3")
    record_installed(ctx, two)
    ctx.step("place")
    digest, boot = f_place(ctx, cluster, two, F_NODE)
    ctx.step("reset")
    # Detached, a second later: the reset ends the kernel inside the write, and an SSH session that
    # waited for it would hang until its keepalive gave up, blind to the first minute of the reset.
    reads = f_reboot(ctx, cluster, two, F_NODE, boot,
                     "setsid -f sh -c 'sleep 1; echo 1 > /proc/sys/kernel/sysrq; echo b > /proc/sysrq-trigger' "
                     "</dev/null >/dev/null 2>&1")
    ctx.step("back")
    back = []  # after the node is back: what the state facts are taken from

    def settled():
        shown = cluster.show("f-1")
        back.append(shown)
        return shown if shown["state"] == "Stopped" and shown.get("stop_reason") == "vm_lost" else None
    try:
        shown = wait_until("f-1 to be Stopped (vm_lost) once its save ends", settled, timeout=600, interval=2)
    except Stop as e:
        if e.kind != "timed_out":
            raise
        shown = None
    # The last Lost read, through the reset or after it: its recovery state is the one Control
    # had when the server was back (Control may save the disk before this loop's first read).
    lost = next((r for r in reversed(reads + back) if r["state"] == "Lost"), None)
    ctx.fact("f_state_after_reboot", lost["state"] if lost else (back[0]["state"] if back else None))
    ctx.fact("f_recovery_state_after_reboot", (lost or {}).get("recovery_state") or "none")
    ctx.fact("f_save_retry_error_seen", any((r.get("save_retry") or {}).get("host_detail") for r in reads + back))
    ctx.fact("f_stopped_after_save", shown is not None)
    ctx.fact("f_stop_reason", ((shown or (back[-1] if back else {})).get("stop_reason")) or "none")
    ctx.fact("f_save_status_when_stopped", (shown or {}).get("save_status") or "none")
    if shown is None:
        raise Stop("f-1 did not become Stopped (vm_lost) within 10 minutes of the reset", "timed_out")
    f_start_and_check(ctx, cluster, two, digest)


# ---------------------------------------------------------------- N: what a Sandbox reaches

# The ports of networking.md, and how each is probed: 8443 serves anyone; 2222 is SSH; 5432 is
# PostgreSQL; 8081 is Control's internal API (TLS without a client certificate, then a node's
# heartbeat: 401); 9101 is a node's RPC (a TLS that refuses a client without a certificate).
N_PORTS = {8081: "heartbeat", 8443: "https", 9101: "tls", 2222: "ssh", 5432: "tcp"}
NOT_REACHED = ("refused", "no_answer", "unreachable")


def n_probes(tag, own, other, other_runs):
    """[(probe for netprobe.py, the answers as expected)]. Its own host (address and gateway):
    nothing answers, on any port. The other machine, which runs `other_runs` ("control", "node"):
    8443 served where Control runs, 2222 SSH where a node runs, 5432 never reached; 8081 and 9101
    not reached either: a Sandbox must not reach the cluster's internal endpoints."""
    probes = []
    for port, kind in N_PORTS.items():
        for who, host in (("own", own.address), ("gw", "gateway")):
            probes.append(({"name": f"{tag}-{who}-{port}", "host": host, "port": port, "kind": kind}, ("no_answer",)))
        listens = {8443: "control", 2222: "node"}.get(port) in other_runs
        expected = {8443: ("served",), 2222: ("ssh",)}.get(port, NOT_REACHED) if listens else NOT_REACHED
        probes.append(({"name": f"{tag}-other-{port}", "host": other.address, "port": port, "kind": kind}, expected))
    return probes


def n_probe(ctx, cluster, name, tag, own, other, other_runs):
    """The probes from inside `name` and their answers, each as expected or not."""
    probes = n_probes(tag, own, other, other_runs)
    script = (HERE / "remote" / "netprobe.py").read_text()
    out = cluster.sh(name, "mkdir -p /tmp/qual && cat > /tmp/qual/netprobe.py <<'QUALEOF'\n" + script + "QUALEOF\n"
                           f"python3 /tmp/qual/netprobe.py {q(json.dumps([p for p, _ in probes]))}")
    found = json.loads(out.strip().splitlines()[-1])
    for probe, expected in probes:
        got = found.get(probe["name"])
        ctx.fact("n_answer", got, of=probe["name"])
        ctx.fact("n_as_expected", got in expected, of=probe["name"])


def n_layout3(ctx):
    inv = ctx.inv
    cluster = Cluster(inv, "layout3")
    record_installed(ctx, inv.machine("fresh-2"), tag="l3-fresh-2")
    ctx.step("place-3")
    cluster.create("n-3", "node-1")
    ctx.step("probe-3")
    n_probe(ctx, cluster, "n-3", "n3", inv.machine("fresh-2"), inv.machine("l3-control"), {"control"})
    cluster.delete("n-3")


def n_place(cluster):
    """A Sandbox on each server of layout 2: n-21 on node-1 (fresh-1, which runs Control too), n-22 on node-2."""
    cluster.create("n-21", "node-1")
    cluster.create("n-22", "node-2")


def n_from_both(ctx, cluster):
    one, two = ctx.inv.machine("fresh-1"), ctx.inv.machine("fresh-2")
    n_probe(ctx, cluster, "n-21", "n2-1", one, two, {"node"})
    n_probe(ctx, cluster, "n-22", "n2-2", two, one, {"control", "node"})
    for name in ("n-21", "n-22"):
        cluster.delete(name)


def programs(machine, where):
    """{program: SHA-256} of RECORDED_PROGRAMS in `where` (a directory on `machine`); those missing left out."""
    out = machine.run(f"cd && sha256sum " + " ".join(f"{where}/{p}" for p in RECORDED_PROGRAMS) + " 2>/dev/null",
                      check=False)[1]
    return {Path(path.strip()).name: digest for digest, path in (line.split(None, 1) for line in out.splitlines())}


def refs_holding(commit):
    """The refs of this repository that hold `commit` (branches, remote-tracking branches, tags),
    symbolic ones left out. A bundle carries refs, not bare commits: the fixed release goes in
    under one of them and is fetched from it by that name."""
    out = subprocess.run(["git", "-C", str(HERE.parent), "for-each-ref", "--contains", commit,
                          "--format=%(refname) %(symref)"], capture_output=True, text=True).stdout
    return [line.split()[0] for line in out.splitlines() if len(line.split()) == 1]


def build_fixed(ctx, one, two):
    """Install.md step 1 of the fixed release (fixed_commit) on `one`, copied to `two`: its
    directory, and {program: SHA-256} of its build."""
    inv = ctx.inv
    rel = fixed_release(ctx, one)
    (inv.run_dir / "layout1-releases.json").write_text(json.dumps(dict(releases(inv), fixed=rel)))
    copy_release(one, rel, two)
    return rel, programs(one, f"{q(rel)}/bin")


def fixed_release(ctx, one):
    """The fixed release built on `one` (which has the toolchain) and unpacked there."""
    inv = ctx.inv
    refs = refs_holding(inv.fixed_commit)
    if not refs:
        raise Stop("no ref of this repository holds fixed_commit")
    bundle = inv.run_dir / f"ortam-fixed-{one.label}.bundle"  # D and a-fresh-fixed may build at the same time
    subprocess.run(["git", "-C", str(HERE.parent), "bundle", "create", str(bundle), refs[0]], check=True,
                   capture_output=True)
    one.put(bundle.read_bytes(), "ortam-fixed.bundle", mode="0644")
    one.run(f"rm -rf ~/ortam-fixed && git init -q ortam-fixed && cd ortam-fixed && git fetch -q ../ortam-fixed.bundle "
            f"{q(refs[0])} && git checkout -q --detach {inv.fixed_commit}")
    rel = unpack(one, one.run(". ~/.cargo/env && cd ortam-fixed && deploy/build-release.sh", timeout=7200))
    record_release(ctx, one, rel, "fixed")
    return rel


def a_fresh_fixed(ctx):
    """A: install.md on a fresh machine with the fixed release only: the run's fresh install of the
    release shipped (Control and node, host-prepare, the node's first start), on dr-1's server
    before C (which needs it reinstalled). Its own cluster, buckets and keys."""
    inv = ctx.inv
    ctx.fact("fixed_commit", inv.fixed_commit)
    one = inv.machine("dr-1")
    cluster = Cluster(inv, "fresh")
    ctx.step("build")
    began = time.monotonic()
    toolchain(one)
    rel = fixed_release(ctx, one)
    ctx.fact("a_build_minutes", (time.monotonic() - began) / 60)
    ctx.fact("a_release_version", release_version(one, rel))
    ctx.step("prepare")
    prepare(ctx, one, rel)
    ctx.step("control")
    for key, value in one.describe().items():
        ctx.fact(key, value, of=one.label)
    setup_control(ctx, one, rel, "fresh")
    copy = KEYS_COPY.format(layout="fresh")  # install.md: kept off the Control machine
    # On fresh-1, which stays up until C (P powers fresh-2 off).
    pipe(one, f"sudo cat {copy}", inv.machine("fresh-1"), f"sudo sh -c 'umask 077; cat > {copy}'")
    ctx.step("join")
    began = join(ctx, one, one, rel, "node-1")
    ctx.step("login")
    cluster.login(one)
    ctx.step("wipe")
    wipe_and_group(ctx, cluster, [(one, "node-1", began)])
    ctx.step("smoke")
    smoke(ctx, cluster, "a-smoke-f")  # install.md step 5: ortam create, no server named
    markers_in_disk(ctx, cluster, "a-smoke-f", one)
    ctx.step("check")
    doctor_facts(ctx, "a", [one])
    ctx.fact("a_status_problems", status_problems(cluster.status()))
    cluster.delete("a-smoke-f")


# What export.sh changes in the release commit's files: the receipts in docs/evidence/ go through
# scrub.py with the commit's labels.tsv, deploy/artifacts/url names the release's download, and
# labels.tsv is left out (export-ignore).
EVIDENCE_DIR = "docs/evidence/"
ARTIFACTS_URL = "deploy/artifacts/url"
LABELS = ".github/publish/labels.tsv"


def blob_id(data):
    """git's object name of a file with these bytes."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def tree(text):
    """`git ls-tree -r -z` output as {path: (mode, object)}."""
    found = {}
    for entry in filter(None, text.split("\0")):
        meta, path = entry.split("\t", 1)
        mode, _, obj = meta.split()
        found[path] = (mode, obj)
    return found


def artifacts_url_file(published):
    """deploy/artifacts/url as export.sh writes it for the release published under this tag."""
    return ("# Where setup downloads the base image and kernel archives that base.json and kernel.json pin:\n"
            "# the release's assets on GitHub.\n"
            f"{published['repository']}/releases/download/{published['tag']}\n").encode()


def tree_is_export(published, release, expected):
    """The published tree has the release commit's paths and modes, labels.tsv left out, and each
    file the release commit's bytes, but the files export.sh changes, whose blob ids `expected`
    gives (each of them compared, changed or not)."""
    want = {p: v for p, v in release.items() if p != LABELS}
    if set(published) != set(want):
        return False
    return all(published[p][0] == mode and published[p][1] == expected.get(p, obj) for p, (mode, obj) in want.items())


def git_blobs(ids, repo):
    """{blob id: bytes} from this repository, in one `git cat-file --batch`."""
    out = subprocess.run(["git", "-C", str(repo), "cat-file", "--batch"], input="".join(f"{i}\n" for i in ids).encode(),
                         capture_output=True, check=True).stdout
    found, at = {}, 0
    for i in ids:
        header_end = out.index(b"\n", at)
        name, kind, size = out[at:header_end].decode().split()
        if name != i or kind != "blob":
            raise ValueError(f"{i}: not a blob of this repository")
        found[i] = out[header_end + 1:header_end + 1 + int(size)]
        at = header_end + 1 + int(size) + 1
    return found


def scrubber(labels_text):
    """scrub.py's Scrubber for these labels (read as scrub.py reads its file; kept in a directory
    of its own that is removed at once: labels.tsv holds the lab's private names)."""
    import importlib.util
    import tempfile
    path = HERE.parent / ".github" / "publish" / "scrub.py"
    spec = importlib.util.spec_from_file_location("ortam_scrub", path)
    scrub = importlib.util.module_from_spec(spec)
    before, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        spec.loader.exec_module(scrub)
    finally:
        sys.dont_write_bytecode = before
    with tempfile.TemporaryDirectory() as d:
        labels = Path(d) / "labels.tsv"
        labels.write_bytes(labels_text)
        try:
            return scrub.Scrubber(scrub.read_labels(str(labels)))
        except SystemExit:  # scrub.py's die(): an unreadable labels.tsv makes the item void, not stopped
            raise ValueError("labels.tsv of the release commit could not be read") from None


def export_expected(inv, release, repo=None):
    """{path: blob id} of the files export.sh changes, as it changes them for this release: each
    receipt through scrub.py with labels.tsv of the release commit (as it is there, when the commit
    has none), and deploy/artifacts/url naming the tag's release download."""
    repo = repo or HERE.parent
    evidence = sorted(p for p in release if p.startswith(EVIDENCE_DIR) and release[p][0] != "120000")
    expected = {ARTIFACTS_URL: blob_id(artifacts_url_file(inv.published))}
    if LABELS not in release:
        return expected
    blobs = git_blobs(sorted({release[p][1] for p in evidence} | {release[LABELS][1]}), repo)
    scrub = scrubber(blobs[release[LABELS][1]])
    expected.update({p: blob_id(scrub.bytes(blobs[release[p][1]])) for p in evidence})
    return expected


def post_publish(ctx):
    """The release checklist's step 9, after the publish: install.md layout 1 on a fresh server
    from the public repository at the published tag, with setup's own download location, then the
    smoke. The receipt names the tag and the commit it names, and whether that commit's files are
    the release commit's (git_commit) as export.sh changes them; neither holding, nothing is built.
    The CLI here must be the tag's version (install.md step 5)."""
    inv = ctx.inv
    pub = inv.published
    one = inv.machine("fresh-2")
    cluster = Cluster(inv, "post")
    ctx.fact("published_tag", pub["tag"])
    release = tree(subprocess.run(["git", "-C", str(HERE.parent), "ls-tree", "-r", "-z", inv.commit], capture_output=True,
                                  text=True, check=True).stdout)
    expected = export_expected(inv, release)
    try:
        done = subprocess.run([str(inv.cli), "--version"], capture_output=True, text=True, timeout=60)
        cli = done.stdout.strip() if done.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        cli = None
    if not ctx.fact("published_cli_is_tag", cli == f"ortam {pub['tag'][1:]}"):
        raise Stop("ortam_cli is not the published release's CLI", "refused")
    ctx.step("clone")
    began = time.monotonic()
    toolchain(one)
    one.run(f"git clone -q --branch {q(pub['tag'])} {q(pub['repository'])} ortam", timeout=1800)
    head = one.run("git -C ortam rev-parse HEAD").strip()
    # No such tag prints nothing; a failed SSH stops the item, never taken as a missing tag.
    tagged = one.run(f"git -C ortam rev-parse --verify -q {q('refs/tags/' + pub['tag'] + '^{commit}')} || true").strip()
    ctx.fact("published_commit", head)
    if not ctx.fact("published_tag_as_announced", head == tagged == pub["commit"]):
        raise Stop("the checkout is not the published tag's commit as published_release names it", "refused")
    published = tree(one.run("git -C ortam ls-tree -r -z HEAD"))
    if not ctx.fact("published_tree_is_release", tree_is_export(published, release, expected)):
        raise Stop("the published tag's files are not the release commit's as export.sh changes them", "refused")
    ctx.step("build")
    rel = unpack(one, one.run(". ~/.cargo/env && cd ortam && deploy/build-release.sh", timeout=7200))
    ctx.fact("a_build_minutes", (time.monotonic() - began) / 60)
    record_release(ctx, one, rel, "published")
    ctx.fact("a_release_version", release_version(one, rel))
    ctx.step("prepare")
    prepare(ctx, one, rel)
    ctx.step("control")
    for key, value in one.describe().items():
        ctx.fact(key, value, of=one.label)
    setup_control(ctx, one, rel, "post", artifacts=False)
    ctx.step("join")
    began = join(ctx, one, one, rel, "node-1")
    ctx.step("login")
    cluster.login(one)
    ctx.step("wipe")
    wipe_and_group(ctx, cluster, [(one, "node-1", began)])
    ctx.step("smoke")
    smoke(ctx, cluster, "a-smoke-p")  # install.md step 5: ortam create, no server named
    markers_in_disk(ctx, cluster, "a-smoke-p", one)
    ctx.step("check")
    doctor_facts(ctx, "a", [one])
    ctx.fact("a_status_problems", status_problems(cluster.status()))
    cluster.delete("a-smoke-p")


def n_fixed(ctx):
    """N on layout 2 once it runs the fixed release: every answer as expected."""
    ctx.fact("fixed_commit", ctx.inv.fixed_commit)
    cluster = Cluster(ctx.inv, "layout1")
    for label in ("fresh-1", "fresh-2"):
        record_installed(ctx, ctx.inv.machine(label))
    ctx.step("place")
    n_place(cluster)
    ctx.step("probe")
    n_from_both(ctx, cluster)


# ---------------------------------------------------------------- C: disaster recovery

# disaster-recovery.md, "Restore onto a new Control machine", in its order, for this run: the
# number is the page's step. A person does them; c-login is step 9, c-verify checks 10 and 11.
DR_STEPS = (
    (1, "Stop the old Control", "Power fresh-1 off now, within a few minutes, and leave it off (Hetzner Robot: a long "
        "press of the power button; not a reset): c-running's last data is on its disk only until its next autosave."),
    (2, "Set up the new machine", "On dr-1: copy and unpack the release, ~/{release}.tar.gz on fresh-2 (fresh-1 built it and is off); "
        "PostgreSQL and pgBackRest; the ortam-control user and the Master Key kept from a-layout1; "
        "/etc/pgbackrest.conf with layout 1's backup bucket, Control's storage keys and the backup passphrase; WAL archiving on."),
    (3, "Restore the database", "On dr-1: restore the database, until pg_is_in_recovery() prints f."),
    (4, "Run setup", "On dr-1: setup.sh control with --address the inventory's address of dr-1 (c-login connects "
        "there), --internal-address that address where the page gives it, layout 1's bucket settings and --artifacts-url; on the restored database it leaves ortam-control "
        "off and prints what comes next; then rm s3.credentials."),
    (5, "Mark the database restored", "On dr-1: mark-restored, with ortam-control stopped (setup left it off); compare "
        "its list with node-1 and node-2; run it again with --nodes-verified."),
    (6, "Review what changed shortly before the restore point", "Read its review part: this run revoked nothing, so there is nothing to revoke again."),
    (7, "Take a new full backup and start Control", "On dr-1: the new full backup (ortam-backup@full.service), then "
        "setup.sh control again with --artifacts-url, as setup's first run printed."),
    (8, "Point the servers at the new Control", "On fresh-2: point /etc/ortam/node.env's --control-url at dr-1's address and restart ortam-node "
        "(dr-1 has a new address); with a firewall, allow dr-1's address on port 9101 there instead of fresh-1's."),
    (9, "Connect your computer to the new Control", "On this computer: qual.py c-login."),
    (10, "Fence the servers that are gone", "Fence node-1: ortam fence-confirm node-1."),
    (11, "Promote or discard the quarantined disks", "Promote c-running's quarantined disk, then discard it; discard any other; start no Sandbox. "
         "Then qual.py c-verify."),
)


# disaster-recovery.md step 2.3's `sudoedit /etc/pgbackrest.conf`: every value in angle brackets
# replaced, the passphrase read from standard input, the storage keys from the file on the machine.
FILL_PGBACKREST = r'''
import sys
env = dict(line.rstrip("\n").split("=", 1) for line in open(sys.argv[1]) if "=" in line)
passphrase = sys.stdin.read().strip()
if not passphrase:
    sys.exit("no backup passphrase in the copy")
values = {"<s3-endpoint-host>": sys.argv[3], "<region>": sys.argv[4], "<backup-bucket>": sys.argv[2], "<access-key>": env["ORTAM_S3_ACCESS_KEY"],
          "<secret-key>": env["ORTAM_S3_SECRET_KEY"], "<long-random-passphrase>": passphrase, "<pg-version>": "16"}
text = open("/etc/pgbackrest.conf").read()
for placeholder, value in values.items():
    text = text.replace(placeholder, value)
if "<" in text.split("[global]")[-1].replace("<=", ""):
    sys.exit("a value in angle brackets is left in /etc/pgbackrest.conf")
open("/etc/pgbackrest.conf", "w").write(text)
'''


def power_off(machine):
    """Step 1: the old Control machine off, and kept off (Robot: a long press of the power button)."""
    partition.press(machine, "power_long")  # a refusal is tried again; a lost answer is not

    def gone():
        try:
            return machine.run("true", check=False, timeout=20, connect_timeout=5)[0] == 255
        except subprocess.TimeoutExpired:  # a session that the power cut left hanging
            return False
    time.sleep(10)  # Robot's long press takes a few seconds
    wait_until(f"{machine.label} to stop answering", gone, timeout=600, interval=10)


def restore(ctx, target, two, old, rel):
    """disaster-recovery.md steps 2 to 8, onto `target`, as the page writes them, each its own command."""
    inv = ctx.inv
    run = target.run
    say(dr_steps(2, 2, release=rel))
    pipe(two, f"cat ~/{q(rel)}.tar.gz", target, f"cd && cat > {q(rel)}.tar.gz && tar -xzf {q(rel)}.tar.gz")
    within = f"cd {q(rel)} && "
    run("sudo apt-get update", timeout=1800)
    run("sudo apt-get install -y postgresql-16 pgbackrest", timeout=1800)
    run("sudo useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin ortam-control")
    run("sudo install -d -m 0755 /etc/ortam")
    run("sudo install -d -m 0700 -o ortam-control -g ortam-control /etc/ortam/control")
    copy = KEYS_COPY.format(layout="layout1")
    pipe(two, f"sudo sed -n 's/^master_key=//p' {copy}", target, "sudo sh -c 'umask 0277; cat > /etc/ortam/control/master.key'")
    run("sudo chown ortam-control:ortam-control /etc/ortam/control/master.key")
    run(within + "sudo install -m 0640 -o postgres -g postgres deploy/pgbackrest/pgbackrest.conf.example /etc/pgbackrest.conf")
    pipe(two, f"sudo sed -n 's/^passphrase=//p' {copy}", target,
         f"sudo python3 -c {q(FILL_PGBACKREST)} {S3_ENV} {q(inv.backup_buckets['layout1'])} "
         f"{q(inv.s3_endpoint.split('://', 1)[1])} {q(inv.s3_region)}")
    run(within + "sudo install -m 0644 -o postgres -g postgres deploy/pgbackrest/postgresql.conf.snippet "
                 "/etc/postgresql/16/main/conf.d/ortam.conf")
    say(dr_steps(3, 3))
    run("sudo systemctl stop postgresql@16-main")
    run("sudo find /var/lib/postgresql/16/main -mindepth 1 -delete")
    run("sudo -u postgres pgbackrest --stanza=ortam restore", timeout=3600)
    run("sudo systemctl start postgresql@16-main")
    wait_until("PostgreSQL to take writes", lambda: run("sudo -u postgres psql -Atc 'SELECT pg_is_in_recovery()'",
                                                        check=False)[1].strip() == "f", timeout=1800, interval=5)
    say(dr_steps(4, 4))
    setup_control_restored(ctx, target, rel)
    say(dr_steps(5, 5))
    # Without --nodes-verified it lists the restored database's nodes, changes nothing and exits
    # non-zero; the list is compared with the real servers, as the page says, before the second run.
    code, listed = run("sudo -u ortam-control ortam-control mark-restored --confirm-old-control-stopped 2>&1", check=False)
    if code == 0 or "nodes_in_restored_database" not in listed or not all(f'"{n}"' in listed for n in ("node-1", "node-2")):
        raise Stop("mark-restored without --nodes-verified did not list node-1 and node-2 and change nothing",
                   "unexpected_answer")
    run("sudo -u ortam-control ortam-control mark-restored --confirm-old-control-stopped --nodes-verified")
    say(dr_steps(6, 6))
    say(dr_steps(7, 7))
    run("sudo systemctl start ortam-backup@full.service", timeout=3600)
    try:
        run(within + f"sudo python3 ~/qual-answer_setup.py /root/qual-keys-restored.env deploy/setup.sh control "
                     f"--artifacts-url {q(inv.artifacts_url)}", timeout=7200, secret=True)
    except Stop:
        setup_tail(ctx, target, "/root/qual-keys-restored.env", "restored-second")
        raise
    say(dr_steps(8, 8))
    old_url, new_url = f"--control-url https://{old.address}:8081", f"--control-url https://{target.address}:8081"
    two.run(f"sudo grep -qF -- {q(old_url)} /etc/ortam/node.env")
    two.run(f"sudo sed -i 's|{old_url}|{new_url}|' /etc/ortam/node.env")
    two.run("sudo systemctl restart ortam-node")


def setup_control_restored(ctx, target, rel):
    """Step 4: the keys file from the storage keys on the machine, setup with the bucket settings of
    layout 1, its prompts answered as at install; then the keys file removed."""
    inv = ctx.inv
    put_helper(target, "answer_setup.py")
    internal = internal_address(target, rel, "disaster-recovery.md")
    try:
        target.run(f"cd {q(rel)} && trap 'rm -f s3.credentials' EXIT && (umask 077; sudo sed -n "
                   f"'s/^ORTAM_S3_ACCESS_KEY=/access_key=/p; s/^ORTAM_S3_SECRET_KEY=/secret_key=/p' {S3_ENV} > s3.credentials) && "
                   f"sudo python3 ~/qual-answer_setup.py /root/qual-keys-restored.env deploy/setup.sh control "
                   f"--address {q(target.address)}{internal} "
                   f"--s3-endpoint {q(inv.s3_endpoint)} --s3-region {q(inv.s3_region)} "
                   f"--s3-bucket {q(inv.buckets['layout1'])} --backup-bucket {q(inv.backup_buckets['layout1'])} "
                   f"--s3-credentials-file s3.credentials --artifacts-url {q(inv.artifacts_url)} && rm s3.credentials",
                   timeout=7200, secret=True)
    except Stop:
        setup_tail(ctx, target, "/root/qual-keys-restored.env", "restored")
        raise


def promote_and_discard(cluster, sandbox_id):
    """Step 11: the quarantined disk of `sandbox_id` promoted, then every quarantined disk discarded."""
    status, body = cluster.api("GET", "/v1/quarantined-disks")
    if status != 200:
        raise Stop(f"the quarantined disks were answered {status}", "refused")
    for disk in body["quarantined_disks"]:
        if disk["sandbox_id"] == sandbox_id and disk["status"] == "quarantined":
            status, _ = cluster.api("POST", f"/v1/quarantined-disks/{disk['id']}/promote", {}, timeout=1800)
            if status != 200:
                raise Stop(f"the promote was answered {status}", "refused")
    def promoted():
        status, body = cluster.api("GET", "/v1/quarantined-disks")
        return status == 200 and all(d["status"] != "promoting" for d in body["quarantined_disks"])
    wait_until("the promotion", promoted, timeout=600, interval=5)
    status, body = cluster.api("GET", "/v1/quarantined-disks")
    if status != 200:
        raise Stop(f"the quarantined disks were answered {status}", "refused")
    for disk in body["quarantined_disks"]:
        if disk["status"] in ("quarantined", "promoted"):
            status, _ = cluster.api("DELETE", f"/v1/quarantined-disks/{disk['id']}")
            if status != 200:
                raise Stop(f"a discard was answered {status}", "refused")


def dr_steps(first, last, **values):
    return "\n".join(f"  disaster-recovery.md step {n}: {text.format(**values)}" for n, _, text in DR_STEPS
                     if first <= n <= last)


def c_prepare(ctx):
    inv = ctx.inv
    target = inv.machine("dr-1")
    cluster = Cluster(inv, "layout1")
    ctx.fact("fixed_commit", inv.fixed_commit)  # the release C restores
    ctx.step("target")
    for key, value in target.describe().items():
        ctx.fact(key, value, of=target.label)
    ctx.step("data")
    cluster.create("c-stopped", "node-1")
    cluster.write_data("c-stopped", 512, "v1")
    ctx.carry["c-stopped"] = cluster.digest("c-stopped")
    status, snap = cluster.snapshot("c-stopped")
    if status != 201:
        raise Stop(f"the Snapshot was answered {status}", "refused")
    ctx.carry["snapshot_id"] = snap["id"]
    cluster.stop("c-stopped")
    cluster.create("c-running", "node-2")
    cluster.write_data("c-running", 256, "v1")
    ctx.carry["c-running"] = cluster.digest("c-running")
    ctx.step("archived")
    # The WAL segment that holds the last change, then until PostgreSQL has archived it.
    control = inv.machine("fresh-1")
    sql = "sudo -u postgres psql -Atc {}"
    segment = control.run(sql.format(q("SELECT pg_walfile_name(pg_current_wal_lsn())"))).strip()
    try:
        ctx.fact("c_archived_after_last_change", wait_until("the WAL segment of the last change to be archived", lambda: (
            (lambda last: len(last) == 24 and last >= segment)(
                control.run(sql.format(q("SELECT coalesce(last_archived_wal, '') FROM pg_stat_archiver"))).strip())),
            timeout=180, interval=3))
    except Stop:
        ctx.fact("c_archived_after_last_change", False)
        return  # unexpected: the item ends here with its receipt; nothing is to be powered off
    ctx.fact("operator_steps", SCRIPTED)
    two = inv.machine("fresh-2")
    ctx.step("lose")
    say(dr_steps(1, 1))
    copy = KEYS_COPY.format(layout="layout1")
    if two.run(f"sudo test -s {copy}", check=False)[0] != 0:
        raise Stop("fresh-2 holds no copy of the Master Key and the passphrase: B keeps one there")
    power_off(control)
    ctx.fact("c_old_control_off", True)  # power_off returns only once SSH says nothing answers
    ctx.step("restore")
    # Layout 2 runs the fixed release by now (D): the restore installs that one, the build of
    # fixed_commit (qual.py checked it before the item began).
    restore(ctx, target, two, control, releases(inv)["fixed"])
    record_release(ctx, target, releases(inv)["fixed"], "fixed")


def c_login(ctx):
    inv = ctx.inv
    cluster = Cluster(inv, "layout1")
    ctx.step("login")
    # Step 9: the API's new certificate from dr-1 and a login with the key this run kept.
    cluster.login(inv.machine("dr-1"), key_file=cluster.settings()["key_file"])
    ctx.step("order")
    # Step 7 came before: a backup reported since mark-restored (its own, or the one setup's
    # second run takes when there is none, without which that run does not finish).
    st = cluster.status()
    restored, backup = when(st.get("restored_at")), when(st.get("last_backup_ok_at"))
    ctx.fact("c_backup_after_restore", bool(restored and backup and backup > restored))
    # Step 8 came before: node-2 reports once it has stopped its VMs and quarantined their disks.
    try:
        ctx.fact("c_surviving_node_online", wait_until("node-2 to report to the new Control and clear the barrier", lambda: (
            lambda st: any(n["node_id"] == "node-2" and n["status"] == "online" for n in st["nodes"])
            and "node-2" not in (st.get("waiting_nodes") or []))(cluster.status()), timeout=300))
    except Stop:
        ctx.fact("c_surviving_node_online", False)



def c_verify(ctx):
    inv = ctx.inv
    target, two = inv.machine("dr-1"), inv.machine("fresh-2")
    cluster = Cluster(inv, "layout1")
    ctx.step("status")
    say(dr_steps(10, 10))
    # Control refuses a fence-confirm for --node-timeout-secs after it starts and says how long
    # to wait (disaster-recovery.md step 10): ask again until that has passed.
    def fenced():
        status, body = cluster.api("POST", "/v1/nodes/node-1/fence-confirm")
        error = str(body.get("error", "")) if isinstance(body, dict) else ""
        # A 409 whose body was lost on the way may be the start window's too.
        if status is None or (status == 409 and (body is None or "Control started" in error)):
            return None
        return (status, body)
    status, body = wait_until("Control's start window to pass", fenced, timeout=120)
    if status != 200:
        raise Stop(f"fence-confirm node-1 was answered {status}: {body}", "refused")
    wait_until("the restore barrier to end", lambda: not cluster.status()["restore_barrier_active"], timeout=300)
    say(dr_steps(11, 11))
    promote_and_discard(cluster, cluster.show("c-running")["id"])
    st = cluster.status()  # the rest of what status says is read once the Sandboxes run, in `check`
    # Step 10.
    ctx.fact("c_lost_node_fenced", any(n["node_id"] == "node-1" and n["status"] == "fenced" for n in st["nodes"]))
    sid = cluster.show("c-running")["id"]
    status, disks = cluster.api("GET", "/v1/quarantined-disks")
    # Step 11: promoted, and perhaps discarded since: a discard changes only the row's status, so it
    # keeps the restore point the promotion made.
    rows = [d for d in (disks or {}).get("quarantined_disks", []) if d["sandbox_id"] == sid] if status == 200 else []
    ctx.fact("c_running_disk_promoted", len(rows) == 1 and rows[0].get("promoted_restore_point_id") is not None)

    def all_discarded():
        status, disks = cluster.api("GET", "/v1/quarantined-disks")
        rows = disks["quarantined_disks"] if status == 200 else []
        return bool(rows) and all(d["status"] == "discarded" for d in rows)
    try:
        ctx.fact("c_quarantine_discarded", wait_until("every quarantined disk to be discarded", all_discarded, timeout=180))
    except Stop:
        ctx.fact("c_quarantine_discarded", False)
    ctx.step("gc")
    status, run = cluster.api("POST", "/v1/gc/run", timeout=900)
    ctx.fact("c_gc_ok", status == 200 and isinstance(run, dict) and run.get("paused_reason") is None)
    ctx.step("starts")
    # mark-restored makes every Sandbox Lost; c-stopped's disk was on the lost server, so its
    # start is a recovery (`ortam start --recover`). c-running's promoted disk is its restore
    # point, so it starts without one.
    # No server named: Control places them around the fenced one.
    for name, recover in (("c-stopped", True), ("c-running", False)):
        status, _, _ = cluster.start(name, recover=recover, check=False)
        ctx.fact("c_start_status", status if status is not None else -1, of=name)
        if status == 200:
            ctx.fact("c_same_bytes", cluster.digest(name) == ctx.carry[name], of=name)
    # SSH goes through the restored cluster's host CA and the surviving server's certificate.
    ctx.fact("c_ssh_exit", cluster.ssh("c-running", "true") if status == 200 else -1)
    if cluster.cli("--json", "create", "c-clone", "--from-snapshot", ctx.carry["snapshot_id"], "--no-start").returncode != 0:
        raise Stop("ortam create c-clone --from-snapshot", "refused")
    status, _, _ = cluster.start("c-clone", check=False)
    ctx.fact("c_start_status", status if status is not None else -1, of="c-clone")
    if status == 200:
        ctx.fact("c_same_bytes", cluster.digest("c-clone") == ctx.carry["c-stopped"], of="c-clone")
    ctx.step("check")
    settled = cluster.settled_status()  # first: doctor reads the volumes, which a wipe that ends removes
    doctor_facts(ctx, "c", [target, two])
    ctx.fact("c_status_problems", status_problems(settled, fenced=("node-1",)))


ITEMS = {"a-layout1": a_layout1, "b": b, "d": d, "b-fixed": b_fixed, "n-fixed": n_fixed, "x-fixed": crosscheck.run, "g": g,
         "e-start": e_start, "e-finish": e_finish, "p": partition.partition, "c-prepare": c_prepare, "c-login": c_login,
         "c-verify": c_verify, "a-layout3": a_layout3, "n-layout3": n_layout3, "f": f, "f-reset": f_reset,
         "a-fresh-fixed": a_fresh_fixed,
         "post-publish": post_publish}
# The order of docs/qualification.md, Order: a-fresh-fixed runs on dr-1's server beside the first
# lane and before C, which reinstalls that server.
ORDER = ("a-layout1", "b", "d", "b-fixed", "n-fixed", "x-fixed", "g", "e-start", "e-finish", "p", "a-fresh-fixed", "c-prepare",
         "c-login", "c-verify", "a-layout3", "n-layout3", "f", "f-reset", "post-publish")
