#!/usr/bin/env python3
"""Receipts on a lab or qualification server that this computer does not hold yet. Run it before
anything that removes them: a reinstall (reinstall.py runs it itself), or a lab prep that replaces
/srv/ortam-bm-slice. Receipts were lost that way three times (v0.1.0 twice, v0.1.1's exp16 run
with the garbage collection loop on).

    host_receipts.py check <user@host> [--kept DIR]...   exit 0 when every receipt there is held
                                                         here; 1 lists those that are not
    host_receipts.py fetch <user@host> DIR               copies those not held here into DIR

A receipt is a regular file in one of RECEIPT_DIRS on the server. It is held here when this
repository has it as a blob (a receipt committed on any branch), or when a file with the same
SHA-256 is in this checkout's docs/evidence/ or in a --kept directory. `fetch` never replaces a
file: a name taken by other bytes stops it. Nothing on the server changes.
"""

import argparse
import hashlib
import json
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
# Where the lab's scripts write receipts (spike/README.md) and where a run's copies are kept.
RECEIPT_DIRS = ("/srv/ortam-bm-slice/docs/evidence", "/srv/ortam-spike/evidence", "/root/*evidence*")

# Run with python3 on the server: one JSON line per receipt there, {path, sha256, blob}.
LIST = r'''
import fnmatch, hashlib, json, os, stat, sys

def fail(error):
    raise error  # an unreadable directory is never taken as an empty one

def mode(path):
    """lstat's mode, or None when the path does not exist; any other error stops the listing
    (os.path.exists, isfile and islink would take it for absence)."""
    try:
        return os.lstat(path).st_mode
    except FileNotFoundError:
        return None

def tops(pattern):
    """The paths a pattern names; a wildcard only in its last part. A missing parent names none,
    one that cannot be read stops the listing."""
    parent, name = os.path.split(pattern)
    if not any(c in name for c in "*?["):
        return [pattern] if mode(pattern) is not None else []
    try:
        names = os.listdir(parent)
    except FileNotFoundError:
        return []
    return [os.path.join(parent, n) for n in sorted(names) if fnmatch.fnmatchcase(n, name)]

def files(top):
    m = mode(top)
    if m is None or stat.S_ISLNK(m):
        return
    if stat.S_ISREG(m):
        yield top
        return
    for where, dirs, names in os.walk(top, onerror=fail):
        dirs.sort()
        for name in sorted(names):
            path = os.path.join(where, name)
            if stat.S_ISREG(mode(path) or 0):
                yield path

for pattern in sys.argv[1:]:
    for top in tops(pattern):
        for path in files(top):
            data = open(path, "rb").read()
            blob = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
            print(json.dumps({"path": path, "sha256": hashlib.sha256(data).hexdigest(), "blob": blob}))
'''


def listing(run):
    """The receipts on the server; `run(command, stdin)` runs a shell command there and returns
    (exit status, stdout bytes). A listing that fails raises RuntimeError: never taken as empty."""
    code, out = run("python3 - " + " ".join(shlex.quote(d) for d in RECEIPT_DIRS), LIST.encode())
    if code != 0:
        raise RuntimeError(f"the receipts could not be listed (exit {code})")
    return [json.loads(line) for line in (out.decode() if isinstance(out, bytes) else out).splitlines() if line.strip()]


def held_sha256(dirs):
    found = set()
    for d in dirs:
        for path in Path(d).rglob("*"):
            if path.is_file() and not path.is_symlink():
                found.add(hashlib.sha256(path.read_bytes()).hexdigest())
    return found


def held_blobs(blobs, repo=REPO):
    """The blob ids among `blobs` that a commit of this repository holds (any branch or tag; an
    object nothing reaches would go at the next gc)."""
    if not blobs:
        return set()
    done = subprocess.run(["git", "-C", str(repo), "rev-list", "--objects", "--all"], capture_output=True, text=True, check=True)
    wanted = set(blobs)
    return {line[:40] for line in done.stdout.splitlines() if line[:40] in wanted}


def unkept(receipts, kept=(), repo=REPO):
    """The receipts this computer does not hold."""
    sha = held_sha256([repo / "docs" / "evidence", *kept])
    blobs = held_blobs(sorted({r["blob"] for r in receipts}), repo)
    return [r for r in receipts if r["sha256"] not in sha and r["blob"] not in blobs]


def ssh_runner(target):
    """`run(command, stdin=b"")` on `target`: (exit status, stdout bytes), with a known_hosts of its
    own (a lab server's key changes at each reinstall; nothing secret goes to it)."""
    workdir = tempfile.TemporaryDirectory()
    known = Path(workdir.name) / "known_hosts"

    def run(command, stdin=b""):
        run.workdir = workdir  # removed with the function
        done = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=15",
                               "-o", "ServerAliveCountMax=4", "-o", f"UserKnownHostsFile={known}",
                               "-o", "StrictHostKeyChecking=accept-new", "-o", "LogLevel=ERROR", target, command],
                              input=stdin, capture_output=True)
        return done.returncode, done.stdout
    return run


def fetch(run, receipts, into):
    """Copies each receipt into `into` under its own name and checks its SHA-256."""
    into.mkdir(parents=True, exist_ok=True)
    for r in receipts:
        target = into / Path(r["path"]).name
        if target.is_symlink() or (target.exists() and not target.is_file()):
            sys.exit(f"{target} is not a plain file: copy {r['path']} by hand")
        if target.exists():
            if hashlib.sha256(target.read_bytes()).hexdigest() != r["sha256"]:
                sys.exit(f"{target} exists with other bytes than {r['path']}: copy it by hand")
            continue
        code, data = run(f"cat -- {shlex.quote(r['path'])}")
        if code != 0:
            sys.exit(f"{r['path']}: could not be read (exit {code})")
        if hashlib.sha256(data).hexdigest() != r["sha256"]:
            sys.exit(f"{r['path']} changed while it was copied")
        target.write_bytes(data)
        print(f"copied {r['path']} -> {target}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("check", "fetch"))
    parser.add_argument("target", help="user@host")
    parser.add_argument("into", nargs="?", help="fetch: the directory to copy into")
    parser.add_argument("--kept", action="append", default=[], help="a directory whose files count as held")
    args = parser.parse_args(argv)
    if args.command == "check" and args.into:
        parser.error("check takes no directory: give it with --kept")
    if args.command == "fetch" and not args.into:
        parser.error("fetch needs the directory to copy into")
    run = ssh_runner(args.target)
    try:
        missing = unkept(listing(run), [Path(k) for k in args.kept])
    except RuntimeError as e:
        sys.exit(f"{args.target}: {e}")
    if args.command == "check":
        for r in missing:
            print(f"not held here: {r['path']}")
        print(f"{len(missing)} receipts on {args.target} not held here")
        return 1 if missing else 0
    fetch(run, missing, Path(args.into))
    return 0


if __name__ == "__main__":
    sys.exit(main())
