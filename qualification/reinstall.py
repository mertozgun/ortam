#!/usr/bin/env python3
"""Reinstalls one server of the qualification (docs/qualification.md, Machines) from whatever
state it is in, on Hetzner: the rescue system (Robot API, then a hardware reset), both drives
emptied, installimage with Ubuntu 24.04 as Hetzner installs it by default (swap, /boot and / on the
rest, each a RAID 1 of both drives: partition 3 of each drive is a member of the root mirror, which
install.md's step 2 takes out for the volume group), and what the run needs there: the storage
keys, the lab's egress guard (deploy/host-prepare.sh, lab_egress_guard) and the login user `qual`
with sudo.

    reinstall.py <address> --hostname <name> [--deploy-from <git ref>] [--reset-type hw|power]
                 [--kept DIR]... [--discard-receipts] [--dry-run]

--reset-type power turns on a server that is off (item C powers the lost Control machine off);
hw, the default, resets one that runs.

It refuses, before it changes anything, while the server holds a receipt this computer does not
(host_receipts.py: the lab's receipt directories, each file held here as a blob of this repository or
by its SHA-256 in docs/evidence/), or when the system on its drives cannot be read (it is off, or in
the rescue system). Copy them first (host_receipts.py fetch root@<address> <dir>, then --kept <dir>), or give
--discard-receipts.

--dry-run changes nothing on the server: it reads the server and its rescue state from Robot,
the drives of the system that runs now, whether the egress guard of --deploy-from can be sourced
there, and whether the storage keys there are the ones it would write; then prints the steps.

Secrets come from files and go to the server on SSH's standard input, never on a command line,
in a log or on this terminal: the Robot account ($ORTAM_QUAL_ROBOT, by default ~/.config/ortam-qual/robot.json:
username, password, ssh_fingerprint) and the storage keys ($ORTAM_QUAL_S3, by default
~/.config/ortam-qual/s3.json: S3_ENDPOINT, S3_REGION, S3_ACCESS_KEY_ID, S3_SECRET_ACCESS_KEY), written
on the server as /etc/ortam-qual/s3.env, root's alone.
"""

import argparse
import base64
import hashlib
import io
import json
import os
import shlex
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import host_receipts

REPO = Path(__file__).resolve().parent.parent
ROBOT = "https://robot-ws.your-server.de"
ROBOT_CREDENTIALS = os.environ.get("ORTAM_QUAL_ROBOT", "~/.config/ortam-qual/robot.json")
S3_CONFIG = os.environ.get("ORTAM_QUAL_S3", "~/.config/ortam-qual/s3.json")
DRIVES = ("/dev/nvme0n1", "/dev/nvme1n1")
IMAGE = "/root/.oldroot/nfs/images/Ubuntu-2404-noble-amd64-base.tar.zst"
INSTALLIMAGE = "/root/.oldroot/nfs/install/installimage"
S3_ENV = "/etc/ortam-qual/s3.env"
# The env file's names, from the storage config's.
S3_NAMES = (("ORTAM_S3_ENDPOINT", "S3_ENDPOINT"), ("ORTAM_S3_REGION", "S3_REGION"),
            ("ORTAM_S3_ACCESS_KEY", "S3_ACCESS_KEY_ID"), ("ORTAM_S3_SECRET_KEY", "S3_SECRET_ACCESS_KEY"))
LOGIN = "qual"
# Which system answers (the rescue system has its install tree), and which boot of it.
WHERE = "(test -d /root/.oldroot/nfs/install && echo rescue || echo system); cat /proc/sys/kernel/random/boot_id"

# In the rescue system before installimage: nothing of what the drives held stays active or
# written (an earlier run's volume group, arrays, signatures), so the new system finds none.
DEACTIVATE = "for vg in $(vgs --noheadings -o vg_name 2>/dev/null); do vgchange -q -an \"$vg\"; done"
# mdadm --stop --scan may answer non-zero with nothing to stop; an array it left running makes the
# wipefs of its member fail, which stops the step.
# udev assembles an array again from the members still holding a superblock while others are
# wiped (measured on a second reinstall): each wipe stops every array first, and tries again.
WIPE_ONE = ('wipe_one() { n=0; until mdadm --stop --scan >/dev/null 2>&1; udevadm settle; wipefs -a -q "$1"; do '
            'n=$((n+1)); [ "$n" -lt 5 ] || return 1; sleep 2; done; }')
EMPTY = (DEACTIVATE + "; " + WIPE_ONE + "; for d in " + " ".join(DRIVES) + "; do "
         'for p in "$d"p*; do if [ -b "$p" ]; then wipe_one "$p" || exit 1; fi; done; '
         'wipe_one "$d" || exit 1; blkdiscard "$d" || exit 1; done')

def say(message):
    print(f"[{time.strftime('%H:%M:%S')}] {message}", flush=True)


def load(path, keys):
    """A JSON object of strings with these keys; an error names the file and the key, not a value."""
    file = Path(path).expanduser()
    try:
        data = json.loads(file.read_text())
    except (OSError, ValueError) as e:
        sys.exit(f"{path}: {type(e).__name__}")
    missing = [k for k in keys if not isinstance(data.get(k), str) or not data[k] or "\n" in data[k]]
    if missing:
        sys.exit(f"{path}: no single-line value for {', '.join(missing)}")
    return data


def installimage_config(hostname, layout="qual"):
    """qual: Hetzner's default install, swap, /boot and / each a RAID 1 of both drives (/ takes the
    rest, partition 3). lab: /boot and a 60 GB / as RAID 1, the rest of each drive left for
    partition 3, outside any array (the lab's experiments, exp14 among them, take both)."""
    parts = (["PART swap swap 32G", "PART /boot ext3 1024M", "PART / ext4 all"] if layout == "qual"
             else ["PART /boot ext3 1024M", "PART / ext4 60G"])
    return "\n".join([f"DRIVE1 {DRIVES[0]}", f"DRIVE2 {DRIVES[1]}", "SWRAID 1", "SWRAIDLEVEL 1",
                      f"HOSTNAME {hostname}", *parts, f"IMAGE {IMAGE}", ""])


# The lab layout: partition 3 appended on each drive after installimage's two, and emptied, held
# by nothing (the lab's layout before the qualification's).
PARTITION3 = ("for d in " + " ".join(DRIVES) + "; do "
              '[ "$(sfdisk --dump "$d" | grep -c "^${d}p")" = 2 ] || { echo "$d: not the two partitions of installimage" >&2; exit 1; }; '
              "printf ',,\\n' | sfdisk --append --no-reread --wipe-partitions always --quiet \"$d\"; "
              'partx -a --nr 3 "$d" || partx -u --nr 3 "$d"; done; '
              "udevadm settle; " + DEACTIVATE + "; for d in " + " ".join(DRIVES) + "; do "
              'test -b "${d}p3"; [ -z "$(ls "/sys/class/block/$(basename "${d}p3")/holders")" ] || '
              '{ echo "${d}p3 is held" >&2; exit 1; }; wipefs -a -q "${d}p3"; blkdiscard "${d}p3"; done')


def s3_env(config):
    return "".join(f"{name}={config[key]}\n" for name, key in S3_NAMES)


def guard_files(ref):
    """deploy/host-prepare.sh and the doctor.sh it sources, at <ref>, as a tar on stdin."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        for name in ("host-prepare.sh", "doctor.sh"):
            data = subprocess.run(["git", "-C", str(REPO), "show", f"{ref}:deploy/{name}"], capture_output=True, check=True).stdout
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o644
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


# Sources host-prepare.sh in a directory of its own, as its tests do (its main part does not run),
# next to the doctor.sh it sources, then runs <what>.
GUARD = 'd=$(mktemp -d); trap \'rm -rf "$d"\' EXIT; tar -x -C "$d"; cd "$d"; bash -c ". ./host-prepare.sh; {what}"'


class Refused(SystemExit):
    """Robot answered with an HTTP 4xx: the request was not carried out."""


class Robot:
    def __init__(self, credentials):
        token = f"{credentials['username']}:{credentials['password']}".encode()
        self.auth = "Basic " + base64.b64encode(token).decode()

    def call(self, method, path, form=None):
        data = urllib.parse.urlencode(form, doseq=True).encode() if form is not None else None
        request = urllib.request.Request(ROBOT + path, data=data, method=method, headers={"Authorization": self.auth})
        try:
            with urllib.request.urlopen(request, timeout=60) as answer:
                body = answer.read()
                return json.loads(body) if body.strip() else {}
        except urllib.error.HTTPError as e:
            # Its body is not printed: it can echo the request. A 5xx may come after the work was done.
            if 400 <= e.code < 500:
                raise Refused(f"Robot {method} {path}: HTTP {e.code}") from None
            sys.exit(f"Robot {method} {path}: HTTP {e.code}")
        except urllib.error.URLError as e:
            sys.exit(f"Robot {method} {path}: {e.reason}")

    def server_number(self, address):
        for row in self.call("GET", "/server"):
            if row["server"]["server_ip"] == address:
                return row["server"]["server_number"]
        sys.exit(f"Robot: no server of this account has the address {address}")


def ssh(address, script, known_hosts=None, stdin=None, check=True, timeout=600):
    """`script` with bash on the server as root; `known_hosts` None: the operator's own."""
    options = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=4"]
    if known_hosts is not None:
        options += ["-o", f"UserKnownHostsFile={known_hosts}", "-o", "StrictHostKeyChecking=accept-new"]
    done = subprocess.run(["ssh", *options, f"root@{address}", "bash -euo pipefail -c " + shlex.quote(script)],
                          # Without input, an empty one: never this terminal's, nor a loop's that runs it.
                          **({"input": stdin} if stdin is not None else {"stdin": subprocess.DEVNULL}),
                          capture_output=True, timeout=timeout)
    if check and done.returncode != 0:
        output = (done.stdout + done.stderr).decode(errors="replace")
        sys.exit(f"{address}: exit {done.returncode}: {script[:100]}\n{output[-1500:]}")
    return done.returncode, done.stdout.decode(errors="replace")


def answer(address, known):
    """(rescue or system, boot id) of what answers now, or None."""
    try:
        code, out = ssh(address, WHERE, known, check=False, timeout=30)
    except subprocess.TimeoutExpired:
        return None
    words = out.split()
    return (words[0], words[1]) if code == 0 and len(words) == 2 else None


def wait_for(address, want, workdir, timeout, not_boot=None):
    """Until the server answers as `want` (rescue or system) from a boot other than `not_boot`
    (the one before a reset, still answering for a moment after it); returns its known_hosts file
    and boot id. Each try starts from an empty known_hosts: the system before, the rescue and the
    new system each have a key of their own."""
    deadline = time.monotonic() + timeout
    tries = 0
    while time.monotonic() < deadline:
        tries += 1
        known = Path(workdir) / f"known_hosts-{want}-{tries}"
        found = answer(address, known)
        if found and found[0] == want and found[1] != not_boot:
            return known, found[1]
        time.sleep(10)
    sys.exit(f"{address}: not in the {want} after {timeout} s")


def receipts_problem(address, known, before, kept=()):
    """Why the reinstall would lose receipts, or None: the system on the drives answers and holds
    none this computer does not (host_receipts.py)."""
    if before is None or before[0] != "system":
        return "its system does not answer over SSH (off, or in the rescue system): its receipts cannot be checked"
    try:
        missing = host_receipts.unkept(host_receipts.listing(
            lambda command, stdin: ssh(address, command, known, stdin=stdin, check=False)), [Path(k) for k in kept])
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as e:
        return f"its receipts could not be checked: {e}"
    if missing:
        return (f"it holds {len(missing)} receipts this computer does not, among them {missing[0]['path']}: "
                f"host_receipts.py fetch root@{address} <directory>, then --kept <directory>")
    return None


def dry_run(args, robot, s3, guard):
    number = robot.server_number(args.address)
    rescue = robot.call("GET", f"/boot/{number}/rescue")["rescue"]
    say(f"Robot: server {number} has the address; rescue active now: {rescue.get('active')}")
    with tempfile.TemporaryDirectory() as workdir:
        # Whatever system answers now, with whatever key (a reinstall gave it a new one): it is
        # only read, and nothing secret is sent to it.
        known = Path(workdir) / "known_hosts"
        code, out = ssh(args.address, f"hostname; {WHERE}; lsblk -dno NAME,SIZE,MODEL {' '.join(DRIVES)}", known, check=False)
        say("now: " + (out.strip().replace("\n", " | ") if code == 0 else "does not answer over SSH (off, or in a reset)"))
        if code == 0:
            code, _ = ssh(args.address, GUARD.format(what="declare -F lab_egress_guard >/dev/null"), known, stdin=guard, check=False)
            say(f"the egress guard of {args.deploy_from} can be sourced there: {code == 0}")
            code, out = ssh(args.address, f"if [ -e {S3_ENV} ]; then sha256sum < {S3_ENV} | cut -d' ' -f1; else echo absent; fi",
                            known, check=False)
            theirs = out.strip() if code == 0 else "not readable"
            ours = hashlib.sha256(s3_env(s3).encode()).hexdigest()
            say(f"the storage keys there: {'same' if theirs == ours else theirs if theirs in ('absent', 'not readable') else 'differ'}")
        before = answer(args.address, known)
        problem = receipts_problem(args.address, known, before, args.kept)
        say("receipts: " + (("refused: " + problem + ("; --discard-receipts given" if args.discard_receipts else ""))
                            if problem else "none there that this computer does not hold"))
    say(f"would: Robot rescue (linux, the account's SSH key), a reset ({args.reset_type}); volume groups and arrays "
        "stopped, both drives' signatures wiped and the drives discarded; installimage with:\n  "
        + installimage_config(args.hostname, args.layout).strip().replace("\n", "\n  ")
        + ("\n  partition 3 appended on each drive and emptied, outside any array" if args.layout == "lab" else "")
        + f"\n  reboot; {S3_ENV}; the egress guard; "
        + (f"no user {LOGIN} (root's SSH keys only)" if args.layout == "lab" else f"the user {LOGIN} with sudo and root's SSH keys"))


def reinstall(args, robot, credentials, s3, guard):
    with tempfile.TemporaryDirectory() as workdir:
        # Before anything is asked of Robot.
        before = answer(args.address, Path(workdir) / "known_hosts-before")
        problem = receipts_problem(args.address, Path(workdir) / "known_hosts-before", before, args.kept)
        if problem and not args.discard_receipts:
            sys.exit(f"{args.address}: not reinstalled: {problem}; or give --discard-receipts")
        if problem:
            say(f"receipts: {problem}; discarded (--discard-receipts)")
        number = robot.server_number(args.address)
        if robot.call("GET", f"/boot/{number}/rescue")["rescue"].get("active"):
            robot.call("DELETE", f"/boot/{number}/rescue")  # one set by an earlier try: set again, with this key
        say(f"Robot: rescue for server {number}, then a reset ({args.reset_type})")
        # Every key of the account, this computer's among them: the credentials name one key, which
        # need not be the one this computer logs in with. installimage carries them into the new system.
        keys = [row["key"]["fingerprint"] for row in robot.call("GET", "/key")] or [credentials["ssh_fingerprint"]]
        for path, form in ((f"/boot/{number}/rescue", {"os": "linux", "authorized_key[]": keys}),
                           (f"/reset/{number}", {"type": args.reset_type})):
            try:
                robot.call("POST", path, form)
            except ValueError:  # a 2xx whose body does not parse: Robot carried it out
                pass
        rescue, rescue_boot = wait_for(args.address, "rescue", workdir, timeout=900, not_boot=before and before[1])
        ssh(args.address, f"test -f {IMAGE}; for d in {' '.join(DRIVES)}; do test -b $d; done", rescue)
        say("both drives emptied")
        ssh(args.address, EMPTY, rescue, timeout=1800)
        say("installimage (a few minutes)")
        ssh(args.address, f"cat > /tmp/qual-install.conf; {INSTALLIMAGE} -a -c /tmp/qual-install.conf >/tmp/qual-installimage.log 2>&1 "
                          "|| { tail -n 30 /tmp/qual-installimage.log; exit 1; }",
            rescue, stdin=installimage_config(args.hostname, args.layout).encode(), timeout=3600)
        if args.layout == "lab":
            say("partition 3 on each drive, emptied, outside any array")
            ssh(args.address, f"{DEACTIVATE}; {PARTITION3}", rescue, timeout=1800)
        try:
            ssh(args.address, "reboot", rescue, check=False, timeout=30)
        except subprocess.TimeoutExpired:
            pass  # the connection can end without a word as the rescue system goes down
        system, _ = wait_for(args.address, "system", workdir, timeout=900, not_boot=rescue_boot)
        say("the storage keys, the egress guard, the login user")
        ssh(args.address, f"install -d -m 0700 {Path(S3_ENV).parent}; (umask 077; cat > {S3_ENV}.new); mv {S3_ENV}.new {S3_ENV}",
            system, stdin=s3_env(s3).encode())
        ssh(args.address, GUARD.format(what="lab_egress_guard"), system, stdin=guard)
        if args.layout == "lab":  # a lab server: root's keys only, nothing of the qualification
            ssh(args.address, f"if id {LOGIN} >/dev/null 2>&1; then userdel -r {LOGIN} 2>/dev/null; fi; rm -f /etc/sudoers.d/{LOGIN}", system)
        else:
            ssh(args.address, f"id {LOGIN} >/dev/null 2>&1 || useradd -m -s /bin/bash {LOGIN}; "
                          f"install -d -m 0700 -o {LOGIN} -g {LOGIN} /home/{LOGIN}/.ssh; "
                          f"install -m 0600 -o {LOGIN} -g {LOGIN} /root/.ssh/authorized_keys /home/{LOGIN}/.ssh/authorized_keys; "
                          f"echo '{LOGIN} ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/{LOGIN}; chmod 0440 /etc/sudoers.d/{LOGIN}; "
                          f"visudo -cqf /etc/sudoers.d/{LOGIN}", system)
        _, out = ssh(args.address, "hostname; grep -A1 '^md' /proc/mdstat | tr -s ' ' | grep -v '^--'; "
                     "systemctl is-active ortam-lab-egress-guard.service; ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub", system)
        say("done: " + out.strip().replace("\n", " | "))
        if args.layout == "qual":
            say(f"next: qual.py reinstalled <label> --inventory <file> (as {LOGIN}@{args.address}), and compare that fingerprint")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("address", help="the server's IPv4 address, as Robot lists it")
    parser.add_argument("--hostname", required=True)
    parser.add_argument("--deploy-from", default="HEAD", help="the git ref whose deploy/host-prepare.sh has the egress guard")
    parser.add_argument("--reset-type", choices=("hw", "power"), default="hw")
    parser.add_argument("--layout", choices=("qual", "lab"), default="qual",
                        help="qual: the qualification's (Hetzner's default); lab: partition 3 of each drive left free")
    parser.add_argument("--kept", action="append", default=[], metavar="DIR",
                        help="a directory whose files count as held (host_receipts.py fetch put them there)")
    parser.add_argument("--discard-receipts", action="store_true",
                        help="reinstall even if the server holds receipts this computer does not, or cannot be checked")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    credentials = load(ROBOT_CREDENTIALS, ("username", "password", "ssh_fingerprint"))
    s3 = load(S3_CONFIG, [key for _, key in S3_NAMES])
    guard = guard_files(args.deploy_from)
    robot = Robot(credentials)
    (dry_run(args, robot, s3, guard) if args.dry_run else reinstall(args, robot, credentials, s3, guard))


if __name__ == "__main__":
    main()
