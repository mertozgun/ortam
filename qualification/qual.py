#!/usr/bin/env python3
"""The release qualification of docs/qualification.md, run from the operator's computer.

    qual.py plan                                    the whole order, step by step
    qual.py preflight   --inventory <file>          what must hold before the run; changes nothing
    qual.py reinstalled <machine> --inventory <file>
                                                    after an OS reinstall: learns the new host key
                                                    and prints its fingerprint
    qual.py <item>      --inventory <file> [--dry-run]

Commands, in order: a-layout1 on fresh-1 (the previous release), b (fresh-2 joins: layout 2), d
(layout 2 upgraded to the fixed release), b-fixed, n-fixed, x-fixed, g, e-start, e-finish, p; then
(dr-1 reinstalled) c-prepare (disaster-recovery.md steps 1 to 8), c-login (step 9), c-verify
(steps 10 and 11, then the checks); then (l3-control and fresh-2 reinstalled) a-layout3,
n-layout3, f, f-reset; a-fresh-fixed on dr-1's server, once fresh-1 is reinstalled and before C (dr-1
reinstalled after it); after the publish, post-publish on fresh-2 (reinstalled);
docs/qualification.md, Order.
`--dry-run` prints the item's steps and touches nothing. Each runs once, by one operator, after
what it needs (items.NEEDS); commands on different machines may run at the same time.

An item either ends and writes its receipt, or it is void: interrupted, killed, timed out on
this computer or crashed. A void item writes nothing; reinstall the run's machines and start
the run again (docs/qualification.md, One shot). An install item first checks that its machines
hold nothing of an earlier install.

Exit status: 0 the item ran to its end and every fact with an expected value had it; 1 it
stopped, or a fact is unexpected (the receipt lists them); 2 void, no receipt; 3 blocked,
nothing changed.
"""

import argparse
import http.client
import json
import re
import subprocess
import sys
import time
import traceback
from pathlib import Path

import items
import reinstall
from common import REPO, Blocked, Inventory, Stop, Void, q, say
from receipt import EVIDENCE, Receipt, vocabulary

DOC_CHECKS = (
    # (file, text that must be there or "!" + text that must not, why the run needs it)
    # The marker spelled in two pieces: the release checklist's own grep must not find it here.
    ("docs/operations/disaster-recovery.md", "!<!-- " + "pending:", "item C follows the page as written: its steps must be written"),
    ("docs/operations/install.md", "x-amz-copy-source", "item G checks the bucket policy the install page has the operator set"),
    ("docs/operations/upgrade.md", "/etc/ortam/installed",
     "item D relies on ortam-doctor checking the machine's record of its release, as the upgrade page says"),
)

# Run as root on a machine an install item is about to use: prints what an earlier install left
# there (nothing on a machine as the provider delivers it).
# What an earlier install leaves outside the pool devices (those the install wipes itself). Any
# command that fails makes the script fail, and the item void: never taken as clean.
LEFTOVERS = r'''
set -euo pipefail
home=$(getent passwd "${SUDO_USER:-root}" | cut -d: -f6)
for p in /etc/ortam /var/lib/ortam /var/lib/ortam-ssh /var/lib/postgresql /etc/pgbackrest.conf /etc/modules-load.d/ortam.conf \
         /usr/local/bin/cloud-hypervisor /usr/local/bin/ortam* "$home"/ortam "$home"/ortam.bundle "$home"/ortam-* "$home"/qual-*; do
    if [ -e "$p" ]; then echo "$p"; fi
done
getent passwd | awk -F: '$1 ~ /^ortam/ {print "user " $1}'
# Every unit file, filtered here: with a pattern that matches none, systemctl exits 1. The lab's
# egress guard is the reinstall's (qualification/reinstall.py), not an install's.
systemctl list-unit-files --no-legend | awk '$1 ~ /^ortam/ && $1 != "ortam-lab-egress-guard.service" {print "unit " $1}'
'''


def upgrade_problems():
    """Item D runs `setup.sh upgrade` on each machine: setup.sh must have that mode, and
    upgrade.md must tell the operator to run it."""
    problems = []
    if not re.search(r"^\s*upgrade\)", (REPO / "deploy/setup.sh").read_text(), re.M):
        problems.append("deploy/setup.sh has no `upgrade` mode, which item D runs")
    if "setup.sh upgrade" not in (REPO / "docs/operations/upgrade.md").read_text():
        problems.append("docs/operations/upgrade.md does not name `setup.sh upgrade`, which item D runs")
    return problems


def recovery_problems():
    """Item C prints disaster-recovery.md's steps from items.DR_STEPS: the page must still have
    each step under the same number and heading."""
    page = (REPO / "docs/operations/disaster-recovery.md").read_text()
    return [f"docs/operations/disaster-recovery.md has no heading '### {n}. {title}', which item C prints as step {n}"
            for n, title, _ in items.DR_STEPS if f"\n### {n}. {title}\n" not in page]


class Ctx:
    """What an item's code sees: the inventory, its receipt, and what an earlier command of the
    same item left (`carry`, private, in the run's directory)."""

    def __init__(self, inv, item, rec):
        self.inv, self.item, self.rec = inv, item, rec
        self.planned = [name for name, _, _ in items.STEPS[item]]
        self.carry_path = carry_path(inv, items.CARRIES.get(item) or items.RECEIPT[item])
        carried = load_carry(self.carry_path)
        self.carry, self.commands = carried["values"], carried["commands"]
        for name, value, of in carried["facts"]:
            rec.fact(name, value, of)
        for name in carried["steps"]:
            rec.step(name)
        self._carried_facts = carried["facts"]

    @property
    def facts(self):
        return self.rec.facts

    def step(self, name):
        done = [s for s in self.rec.steps if s in self.planned]
        if self.planned[len(done):len(done) + 1] != [name]:
            raise RuntimeError(f"step {name} is not the next of {self.item}")
        self.rec.step(name)
        where, what = next((w, t) for n, w, t in items.STEPS[self.item] if n == name)
        say(f"{self.item} / {name} [{where}]: {what}")

    def fact(self, name, value, of=None):
        self._carried_facts.append([name, value, of])
        return self.rec.fact(name, value, of)

    def save_carry(self):
        """Once the command ran to its end with nothing unexpected: what the next one needs."""
        self.carry_path.write_text(json.dumps({"facts": self._carried_facts, "steps": self.rec.steps, "values": self.carry,
                                               "commands": self.commands + [self.item]}))


def load_carry(path):
    return json.loads(path.read_text()) if path.exists() else {"facts": [], "steps": [], "values": {}, "commands": []}


def carry_path(inv, receipt_name):
    return inv.run_dir / f"{receipt_name}-carried.json"


def receipt_path(inv, name):
    return EVIDENCE / f"qual-{name}-{inv.commit[:7]}-{inv.attempt}.json"


def prerequisite_problem(inv, item):
    """Why `item` cannot run now in this attempt, or None: a command runs only after the one
    before it ran to its end with nothing unexpected."""
    if item in items.CARRIES and item in load_carry(carry_path(inv, items.CARRIES[item]))["commands"]:
        return f"{item} ran in this attempt"
    if item in FIXED_ITEMS:
        problem = fixed_release_problem(inv)
        if problem:
            return problem
    for need in items.NEEDS.get(item, ()):
        if need in items.CARRIES:
            if need not in load_carry(carry_path(inv, items.CARRIES[need]))["commands"]:
                return f"{need} has not run to its end in this attempt"
            continue
        path = receipt_path(inv, need)
        if not path.exists():
            return f"{path.name} does not exist: {need} has not run in this attempt"
        body = json.loads(path.read_text())
        if body.get("outcome") != "completed" or body.get("unexpected"):
            return f"{path.name} stopped or holds unexpected facts: start over (docs/qualification.md, One shot)"
    problem = installed_problem(inv, item)
    if problem:
        return problem
    if item == "a-fresh-fixed":
        return fresh_install_problem(inv)
    if item == "post-publish" and not (inv.published and "post" in inv.buckets):
        return "the inventory names no published_release, bucket_post and backup_post (post-publish's own buckets)"
    return None


def installed_fixed(inv):
    """The fixed release layout 2 runs, as D's receipt names it, or None before D."""
    path = receipt_path(inv, "d")
    return json.loads(path.read_text()).get("facts", {}).get("fixed_commit") if path.exists() else None


def installed_problem(inv, item):
    """What runs on layout 2's fixed release, or restores or installs it, must name the commit
    layout 2 runs: a receipt never names a commit other than the one that ran."""
    if item not in FIXED_ITEMS or item == "d":
        return None
    running = installed_fixed(inv)
    if running and running != inv.fixed_commit:
        return f"layout 2 runs {running[:12]}, the inventory's fixed_commit is {inv.fixed_commit[:12]}"
    if item == "c-prepare":
        try:
            built = str(items.releases(inv).get("fixed") or "")
        except (OSError, ValueError, AttributeError):
            built = ""
        if inv.fixed_commit[:12] not in built:
            return "the fixed release built last is not fixed_commit's: C restores what layout 2 runs"
    return None


# The commands that run the fixed release (inventory fixed_commit).
FIXED_ITEMS = ("d", "b-fixed", "n-fixed", "x-fixed", "g", "e-start", "e-finish", "p", "c-prepare", "a-fresh-fixed")


def fixed_release_problem(inv):
    """Why the fixed release cannot be built from this repository, or None."""
    if not inv.fixed_commit:
        return "the inventory names no fixed_commit (the release shipped, which D upgrades layout 2 to)"
    if not items.refs_holding(inv.fixed_commit):
        return "no branch or tag of this repository holds fixed_commit: fetch the branch that has it"
    return None


def fresh_install_problem(inv):
    """Why a-fresh-fixed cannot start yet, or None: its two buckets, and fresh-1, where it keeps its
    keys' copy, reinstalled with its host key learned."""
    if "fresh" not in inv.buckets:
        return "the inventory names no bucket_fresh and backup_fresh (a-fresh-fixed's own buckets)"
    if not (inv.run_dir / REINSTALLED.format(label="fresh-1")).exists():
        return ("fresh-1, where a-fresh-fixed keeps its keys' copy, is not marked reinstalled in this attempt: once it is "
                "reinstalled, run qual.py reinstalled fresh-1")
    if inv.machine("fresh-1").run("sudo -n true", check=False, timeout=60)[0] != 0:
        return "fresh-1, where a-fresh-fixed keeps its keys' copy, does not answer over SSH"
    return None


# What may differ from the release commit in the checkout the scripts run from: the scripts, the
# documentation and the experiments; nothing the release builds or installs.
HARNESS_PATHS = ("qualification", "spike", ".github/publish", "docs", "README.md")


def head_is_release(inv):
    """The checkout is the release commit, or a later commit that differs from it only in
    HARNESS_PATHS, with no change of its own; returns its commit (the receipt's harness_commit)."""
    def git(*args):
        return subprocess.run(["git", "-C", str(REPO), *args], capture_output=True, text=True)
    head = git("rev-parse", "HEAD").stdout.strip()
    if git("status", "--porcelain", "--untracked-files=no").stdout.strip():
        raise Blocked("the checkout has changes: commit them, or check out the release's scripts")
    if head != inv.commit:
        if git("merge-base", "--is-ancestor", inv.commit, "HEAD").returncode != 0:
            raise Blocked(f"this checkout ({head[:12]}) does not contain the release commit {inv.commit[:12]}")
        changed = git("diff", "--name-only", inv.commit, "HEAD", "--", ".", *(f":!{p}" for p in HARNESS_PATHS))
        if changed.returncode != 0 or changed.stdout.strip():
            raise Blocked(f"this checkout differs from the release commit {inv.commit[:12]} outside "
                          f"{', '.join(HARNESS_PATHS)}: {len(changed.stdout.split())} files")
    return head


def fresh_machines_problem(inv, item):
    """For an install item: what an earlier install left on the machines it installs on, outside
    the pool devices (which the install wipes, items.wipe_pool_devices), or None. The scripts are
    run once, by one operator, one item at a time; this only keeps an install off a machine that
    was not reinstalled."""
    found = []
    for label in items.CLEAN.get(item, ()):
        code, out = inv.machine(label).run(f"bash -c {q(LEFTOVERS)}", sudo=True, check=False, timeout=60)
        if code != 0:
            raise Void(f"{label} could not be checked for an earlier install (exit {code}; see run.log)")
        found += [f"{label}: {line.strip()}" for line in out.splitlines() if line.strip()]
    return f"not as reinstalled, reinstall: {'; '.join(found)}" if found else None


# The buckets an install item installs with: each must be empty (a new attempt empties them).
INSTALL_BUCKETS = {"a-layout1": "layout1", "a-layout3": "layout3", "a-fresh-fixed": "fresh", "post-publish": "post"}


def buckets_problem(inv, item):
    """For an install item: which of its two buckets holds something, or None. Asked from the
    install's machine, with the storage keys there; s3.py goes on the command's input."""
    layout = INSTALL_BUCKETS.get(item)
    if layout is None or layout not in inv.buckets:
        return None
    machine, script = inv.machine(items.CLEAN[item][0]), (items.HERE / "remote" / "s3.py").read_text()
    full = [kind for kind, bucket in (("the Sandboxes' bucket", inv.buckets[layout]), ("the backup bucket", inv.backup_buckets[layout]))
            if machine.run(f"python3 - empty {q(bucket)}", sudo=True, stdin=script, check=False, timeout=600)[0] != 0]
    return f"{' and '.join(full)} of {layout} not empty: empty them for a new attempt (docs/qualification.md, One shot)" if full else None


def resync_waits(mdstat, array):
    """`DELAYED` or `PENDING` when the array's resync waits to run, else None. A waiting resync
    keeps a failed member busy; a running one ends when the member fails (install.md step 2)."""
    lines, inside = [], False
    for line in mdstat.splitlines():
        if re.match(r"^md\S* :", line):
            inside = line.startswith(f"{array} :")
        elif inside:
            lines.append(line)
    found = re.search(r"resync=(DELAYED|PENDING)", "\n".join(lines))
    return found.group(1) if found else None


# Right after a reinstall md resyncs the mirrors that share a drive one after the other; the pool's
# waits behind the swap mirror's for minutes (install.md step 2). An item waits that long, not more.
RESYNC_WAIT_SECS, RESYNC_POLL_SECS = 1800, 15


def resync_wait(machine):
    """None once the pool's mirror has no resync waiting to run, polled for up to RESYNC_WAIT_SECS;
    else what /proc/mdstat says (DELAYED, PENDING, or unreadable)."""
    deadline = time.monotonic() + RESYNC_WAIT_SECS
    while True:
        # The array by its kernel name (md2), also when the inventory names it by a link (/dev/md/2).
        try:
            code, out = machine.run(f"basename \"$(readlink -e {q(machine.raid['array'])})\"; cat /proc/mdstat", check=False, timeout=60)
        except subprocess.TimeoutExpired:
            code, out = 1, ""
        name, _, mdstat = out.partition("\n")
        waiting = resync_waits(mdstat, name.strip()) if code == 0 and name.strip() else "unreadable"
        if not waiting or waiting == "unreadable" or time.monotonic() >= deadline:
            return waiting
        say(f"{machine.label}: {machine.raid['array']} resync {waiting}; waiting for it to run (install.md step 2)")
        time.sleep(RESYNC_POLL_SECS)


def attempt_problem(inv, item):
    """What One shot asks before an item, checked as it starts, or None: an install's machines
    reinstalled in this attempt (`reinstalled` marks them), their mirror's resync over (install.md
    step 2 cannot take the partition out before), its buckets empty, the keys' copy C restores
    with, and this computer's CLI and SSH key."""
    problems = []
    if not inv.cli.is_file():
        problems.append("ortam_cli does not exist")
    if not inv.identity.is_file():
        problems.append("ssh_identity does not exist")
    mirrored = []
    for label in items.CLEAN.get(item, ()):
        if not (inv.run_dir / REINSTALLED.format(label=label)).exists():
            problems.append(f"{label} is not marked reinstalled in this attempt: reinstall it, then qual.py reinstalled {label}")
            continue
        if inv.machine(label).raid:
            mirrored.append(inv.machine(label))
    if item == "c-prepare":
        copy = items.KEYS_COPY.format(layout="layout1")
        if inv.machine("fresh-2").run(f"sudo test -s {copy}", check=False, timeout=60)[0] != 0:
            problems.append(f"fresh-2 holds no {copy}: C restores with it (B keeps it there)")
    problem = buckets_problem(inv, item)
    problems += [problem] if problem else []
    # Last, and only if nothing else stands in the way: the wait for a resync can take minutes.
    for m in mirrored if not problems else []:
        waiting = resync_wait(m)
        if waiting:
            problems.append(f"{m.label}: {m.raid['array']} resync {waiting}: the take-out is refused until it runs "
                            "(install.md step 2; /proc/mdstat)")
    return "\n  ".join(problems) or None


def machines_problem(inv, item):
    """An install item's machines as preflight checks them: each was reinstalled (and dr-1 only
    once the run is under way), so each is checked again here."""
    problems = [p for label in items.CLEAN.get(item, ()) for p in machine_problems(inv, label)]
    return "\n  ".join(problems) if problems else None


def preflight(inv):
    head_is_release(inv)
    problems = []
    for path, needle, why in DOC_CHECKS:
        text = (REPO / path).read_text()
        if (needle.startswith("!") and needle[1:] in text) or (not needle.startswith("!") and needle not in text):
            problems.append(f"{path}: {why}")
    problems += upgrade_problems() + recovery_problems()
    try:
        cli_ok = subprocess.run([str(inv.cli), "--version"], capture_output=True).returncode == 0
    except OSError:
        cli_ok = False
    if not cli_ok:
        problems.append("ortam_cli does not run: build it with `cargo build --release -p ortam-cli` at the release commit")
    if subprocess.run([sys.executable, str(REPO / ".github/publish/release-assets.py"), "--download", inv.artifacts_url]).returncode != 0:
        problems.append("the archives at artifacts_url are not the ones deploy/artifacts/ pins")
    launch = ("from playwright.sync_api import sync_playwright\n"
              "with sync_playwright() as p:\n    p.chromium.launch().close()")
    try:  # -I, as vscode.py runs it
        launched = inv.playwright_python.is_file() and subprocess.run(
            [str(inv.playwright_python), "-I", "-c", launch], capture_output=True, timeout=120).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        launched = False
    if not launched:
        problems.append("playwright_python does not launch Playwright's Chromium (E's browser runs with it)")
    try:
        robot = reinstall.Robot(reinstall.load(reinstall.ROBOT_CREDENTIALS, ("username", "password", "ssh_fingerprint")))
        for label in ("fresh-1", "fresh-2"):  # C powers fresh-1 off; P powers fresh-2 off and on
            types = robot.call("GET", f"/reset/{robot.server_number(inv.machine(label).address)}")["reset"]["type"]
            if not {"power", "power_long"} <= set(types):
                problems.append(f"{label}: Robot offers no power and power_long reset for it")
    except (SystemExit, OSError, KeyError, TypeError, ValueError, http.client.HTTPException):
        problems.append("Robot's reset types for fresh-1 and fresh-2 could not be read with the credentials")
    later = [label for label in inv.machines if not host_key_known(inv, label)]
    # A machine an item already installed on (the lanes run at once) is that item's to check.
    in_use = [label for label in inv.machines if label not in later and holds_install(inv, label)]
    for label in inv.machines:
        if label not in later and label not in in_use:
            problems += machine_problems(inv, label)
    if problems:
        raise Blocked("\n  ".join(["preflight:"] + problems))
    say("preflight: every check holds"
        + (f"; not reinstalled yet, checked before their first item: {', '.join(later)}" if later else "")
        + (f"; in use by an item, not checked: {', '.join(in_use)}" if in_use else ""))


def holds_install(inv, label):
    """The machine holds an install: LEFTOVERS ran and found one. A check that cannot run is
    machine_problems' to report."""
    code, out = inv.machine(label).run(f"bash -c {q(LEFTOVERS)}", sudo=True, check=False, timeout=60)
    return code == 0 and bool(out.strip())


def host_key_known(inv, label):
    """`qual.py reinstalled <label>` has learned the machine's host key since its reinstall."""
    return subprocess.run(["ssh-keygen", "-F", inv.machine(label).address, "-f", str(inv.known_hosts)],
                          capture_output=True).returncode == 0


def machine_problems(inv, label):
    """What the machine must be before an item uses it, as the reinstall leaves it."""
    m, problems = inv.machine(label), []
    code, out = m.run(". /etc/os-release && echo \"$VERSION_ID $(uname -m)\" && sudo -n true", check=False, timeout=60)
    if code != 0 or out.split()[:2] != ["24.04", "x86_64"]:
        return [f"{label}: needs Ubuntu 24.04 on x86-64 and sudo without a password, and its host key (qual.py reinstalled {label})"]
    if label != "l3-control" and not m.pool_devices:  # Control alone: no group (dr-1 has one for a-fresh-fixed)
        problems.append(f"{label}: the inventory names no pool_devices")
    for device in m.pool_devices:
        if m.run(f"test -b {device}", check=False, timeout=60)[0] != 0:
            problems.append(f"{label}: {device} is not a block device")
    # The partition is still in the array the inventory names (a free one is named without `raid`).
    if m.raid:
        try:
            member = items.in_array(m)
        except Stop:
            member = False
        if not member:
            problems.append(f"{label}: {m.raid['member']} is not in {m.raid['array']}: read both from lsblk")
    return problems


# Written by `reinstalled` in the attempt's directory: the machine was reinstalled in this attempt.
REINSTALLED = "reinstalled-{label}"


def reinstalled(inv, label):
    """After the provider reinstalled the machine: its new host key, shown to compare."""
    m = inv.machine(label)
    subprocess.run(["ssh-keygen", "-R", m.address, "-f", str(inv.known_hosts)], capture_output=True)
    if subprocess.run(m.ssh_command(accept_new=True) + ["true"], stdin=subprocess.DEVNULL).returncode != 0:
        raise Blocked(f"{label} does not answer over SSH")
    (inv.run_dir / REINSTALLED.format(label=label)).write_text(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()) + "\n")
    found = subprocess.run(["ssh-keygen", "-l", "-F", m.address, "-f", str(inv.known_hosts)], capture_output=True, text=True).stdout
    print("\n".join(line for line in found.splitlines() if line and not line.startswith("#")))
    print("Compare it with the machine's console before you go on.")


def receipt_name(inv, item):
    """The receipt `item` writes, or None (its facts are carried): post-publish's names the
    published tag, qual-post-publish-<tag>-<commit>-<attempt>."""
    name = items.RECEIPT[item]
    if item == "post-publish" and inv is not None and inv.published:
        name += f"-{inv.published['tag']}"
    return name


def print_steps(item, inv=None):
    name = receipt_name(inv, item)
    print(f"{item}: receipt {'qual-' + name if name else '(none; facts go to ' + items.CARRIES.get(item, '-') + ')'}"
          + (f" docs/evidence/qual-{name}-{inv.commit[:7]}-{inv.attempt}.json" if inv and name else ""))
    for i, (name, where, what) in enumerate(items.STEPS[item], 1):
        print(f"  {i}. {name} [{where}]: {what}")


def run_item(inv, item, rerun_after_void=None):
    """Runs the item. It ends with its receipt, or (a carried command that ended well) with its
    carry file; anything else that leaves it, an interruption or a crash, makes it void.
    `rerun_after_void`: the item runs again in this attempt after a void the harness alone caused
    (docs/qualification.md, One shot); the receipt says so and names the harness fix."""
    rec = Receipt(receipt_name(inv, item) or items.CARRIES[item], inv.commit, inv.attempt, inv.private_values())
    if rec.path.exists():
        raise Blocked(f"{rec.path.name} exists: this attempt ran it. Start over (docs/qualification.md, One shot)")
    rec.harness = head_is_release(inv)
    inv.prepare()  # first: the checks' output goes to run.log too
    problem = (prerequisite_problem(inv, item) or machines_problem(inv, item) or fresh_machines_problem(inv, item)
               or attempt_problem(inv, item))
    if problem:
        raise Blocked(problem)
    ctx = Ctx(inv, item, rec)
    if rerun_after_void:
        ctx.fact("rerun_after_harness_void", rerun_after_void)
    try:
        items.ITEMS[item](ctx)
        if items.RECEIPT[item] is None and not rec.unexpected():
            ctx.save_carry()
            return 0
        if items.RECEIPT[item] is None:
            rec.stop("unexpected_answer")
    except Stop as e:
        rec.stop(e.kind)
        why = str(e)
    else:
        why = None
    unexpected = rec.write()
    if why:
        say(f"STOPPED: {why}")
    say(f"receipt: docs/evidence/{rec.path.name}" + (f"; unexpected: {', '.join(unexpected)}" if unexpected else ""))
    return 1 if rec.stopped_at or unexpected else 0


def vocabulary_problem(inv):
    """An inventory value inside a word every receipt may hold could not be left out of one."""
    names = [name for steps in items.STEPS.values() for name, _, _ in steps] + list(items.ITEMS)
    names += [f"qual-{r}" for r in {*items.CARRIES.values(), *(r for r in items.RECEIPT.values() if r)}]
    names += [f"qual-{receipt_name(inv, item)}" for item in items.ITEMS if receipt_name(inv, item)]
    words = vocabulary(names) + "\n" + inv.commit
    clash = [v for v in inv.private_values() if v and v in words]
    return f"inventory values that receipts cannot leave out (choose others): {len(clash)}" if clash else None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("plan", "preflight", "reinstalled", *items.ORDER))
    parser.add_argument("machine", nargs="?", help="reinstalled: fresh-1, fresh-2, l3-control or dr-1")
    parser.add_argument("--inventory", help="the inventory JSON, outside the repository")
    parser.add_argument("--dry-run", action="store_true", help="print the item's steps; touch nothing")
    parser.add_argument("--rerun-after-void", metavar="FIX_COMMIT",
                        help="run the item again in this attempt after a void the harness alone caused, after a step that is "
                             "idempotent and was verified; the commit of the harness fix goes into the receipt (One shot)")
    args = parser.parse_args(argv)
    if args.command == "plan":
        for item in items.ORDER:
            print_steps(item)
        return 0
    if not args.inventory:
        parser.error("--inventory is needed")
    try:
        inv = Inventory(args.inventory)
    except (ValueError, KeyError, TypeError, OSError) as e:
        parser.error(f"inventory: {type(e).__name__}: {e}")
    if vocabulary_problem(inv):
        parser.error(vocabulary_problem(inv))
    if args.dry_run:
        if args.command in items.ITEMS:
            print_steps(args.command, inv)
        else:
            print(f"{args.command}: changes nothing on the machines")
        return 0
    try:
        if args.command == "preflight":
            preflight(inv)
            return 0
        if args.command == "reinstalled":
            if args.machine is None:
                parser.error("reinstalled needs the machine's label")
            inv.prepare()
            reinstalled(inv, args.machine)
            return 0
        if args.rerun_after_void and not re.fullmatch(r"[0-9a-f]{40}", args.rerun_after_void):
            parser.error("--rerun-after-void: the harness fix's full commit")
        return run_item(inv, args.command, args.rerun_after_void)
    except Blocked as e:
        say(f"BLOCKED: {e}")
        return 3
    except (KeyboardInterrupt, Exception) as e:  # noqa: BLE001: whatever it was, the item is void
        if isinstance(e, Void):
            say(str(e))
        else:
            traceback.print_exc()
        say(f"VOID: {args.command} wrote no receipt. Reinstall the run's machines and start the run again "
            "(docs/qualification.md, One shot)")
        return 2


if __name__ == "__main__":
    sys.exit(main())
