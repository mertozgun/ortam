"""python3 -m unittest discover -s deploy"""
import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest

DEPLOY = os.path.dirname(os.path.abspath(__file__))

# setup.sh sourced in a release directory of the test's, with every path it installs to below
# $ROOT, and what only root on a server can do stubbed. The system commands it runs are the
# stubs in $ROOT/stubs: systemctl records each call, and keeps which units run which program.
SETUP = """
set -euo pipefail
. "$RELEASE/deploy/setup.sh"
ETC=$ROOT/etc/ortam CONTROL_ENV=$ROOT/etc/ortam/control.env NODE_ENV=$ROOT/etc/ortam/node.env INSTALLED=$ROOT/etc/ortam/installed
UNIT_DIR=$ROOT/units RUNTIME_UNIT_DIR=$ROOT/run-units BIN=$ROOT/bin SBIN=$ROOT/sbin PROC=$ROOT/proc
CONTROL_SECRETS=$ROOT/etc/ortam/control API_CA=$ROOT/etc/ortam/api-ca.crt API_CERT=$ROOT/etc/ortam/api.crt
API_KEY=$ROOT/etc/ortam/control/api.key KEY_COPY_MARK=$ROOT/etc/ortam/key-copy.confirmed IDENTITY_DIR=$ROOT/var/lib/ortam/identity
PGBACKREST_CONF=$ROOT/etc/pgbackrest.conf PG_ORTAM_CONF=$ROOT/etc/postgresql/ortam.conf PG_DATA=$ROOT/pgdata JOIN_TOKEN=$ROOT/var/lib/ortam/join.token
UDEV_RULES_DIR=$ROOT/etc/udev/rules.d
SSH_HOST_KEY=$ROOT/var/lib/ortam-ssh/ssh_host_ed25519 IMAGE_OUT=$ROOT/images/out PINNED=$ROOT/images/pinned
preflight() { :; }
lock() { :; }
host_checks() { echo host_checks >>"$ROOT/calls"; echo "${OLD_UDEV_RULE_WARNS:-0}" >"$ROOT/old-udev-rule-warns"; [ "${HOST_FAILS:-0}" = 0 ] || FAILED=1; }
wait_for_api() { echo api >>"$ROOT/calls"; [ "${API_FAILS:-0}" = 0 ] || die "the API does not answer"; }
# An upgrade that stops (a kill, a full disk) right before it replaces the file named.
if [ -n "${STOP_BEFORE:-}" ]; then
    eval "real_$(declare -f install_file)"
    install_file() { [ "$2" != "$ROOT/$STOP_BEFORE" ] || die "stopped before $2"; real_install_file "$@"; }
fi
finish() { echo doctor >>"$ROOT/calls"; }
"$@"
"""

# A unit's state is a file in $ROOT/running holding its pid; its program, $ROOT/proc/<pid>/exe.
SYSTEMCTL = """#!/bin/bash
set -eu
case "$1" in
    is-active) [ -f "$ROOT/running/$3" ]; exit ;;
    # As systemd: a unit file without an [Install] section (a template's, for an instance) is
    # "static", and is-enabled succeeds for it.
    is-enabled)
        unit=${!#} file=${!#}
        case "$file" in *@*.*) file=${file%%@*}@.${file##*.} ;; esac
        if [ -f "$ROOT/enabled/$unit" ]; then state=enabled
        elif [ -f "$ROOT/units/$file" ] && ! grep -q '^\\[Install\\]' "$ROOT/units/$file"; then state=static
        else echo disabled; exit 1; fi
        [ "$2" = -q ] || echo "$state"
        exit ;;
    show)
        case "$3" in
            MainPID) cat "$ROOT/running/$5" 2>/dev/null || echo 0 ;;
            # Loaded from its file, the template's for an instance.
            LoadState)
                file=$5
                case "$file" in *@*.*) file=${file%%@*}@.${file##*.} ;; esac
                [ -f "$ROOT/units/$file" ] && echo loaded || echo not-found ;;
            ActiveState)
                if [ -f "$ROOT/activating/$5" ]; then echo activating
                elif [ -f "$ROOT/running/$5" ]; then echo active
                else echo inactive; fi ;;
            NeedDaemonReload) [ -f "$ROOT/reload-due/$5" ] && echo yes || echo no ;;
        esac
        exit ;;
    # The running units whose names match the last argument.
    # As systemd: a header without --no-legend; the units in the states named by --state=.
    list-units)
        case " $* " in *" --no-legend "*) ;; *) echo "UNIT LOAD ACTIVE SUB DESCRIPTION" ;; esac
        states=$(printf '%s\\n' "$@" | sed -n 's/^--state=//p' | tr , ' ')
        for state in active activating; do
            [[ " $states " == *" $state "* ]] || continue
            dir=running; [ "$state" = active ] || dir=activating
            for f in "$ROOT"/$dir/${!#}; do [ ! -f "$f" ] || echo "${f##*/} loaded $state running"; done
        done
        exit ;;
esac
unit=${2:-}
case "$1" in
    daemon-reload) rm -f "$ROOT"/reload-due/*; echo daemon-reload >>"$ROOT/calls" ;;
    enable | try-restart) echo "$*" >>"$ROOT/calls" ;;
    disable) rm -f "$ROOT/running/$4"; echo "$*" >>"$ROOT/calls" ;;
    stop) rm -f "$ROOT/running/$unit"; echo "stop $unit" >>"$ROOT/calls" ;;
    start|restart)
        # Timers and the backup run no program of the test's.
        case "$unit" in *.timer | ortam-backup@*) echo "$*" >>"$ROOT/calls"; exit ;; esac
        # As systemd: start leaves a running service as it is.
        if [ "$1" = start ] && [ -f "$ROOT/running/$unit" ]; then
            echo "start $unit: running already" >>"$ROOT/calls"
            exit
        fi
        if [ "$unit" = ortam-node.service ] && [ -n "${NODE_FAILS:-}" ]; then
            echo "$1 $unit: failed" >>"$ROOT/calls"
            exit 1
        fi
        case "$unit" in
            ortam-resume@*) program=ortam-resume ;;
            *) program=${unit%.service} ;;
        esac
        pid=$((1000 + $(ls "$ROOT/proc" | wc -l)))
        mkdir -p "$ROOT/proc/$pid"
        cp "$ROOT/bin/$program" "$ROOT/proc/$pid/exe"
        echo "$pid" >"$ROOT/running/$unit"
        echo "$1 $unit with $(sed -n 2p "$ROOT/bin/$program" | cut -c3-)" >>"$ROOT/calls" ;;
    *) echo "unexpected: systemctl $*" >&2; exit 1 ;;
esac
"""

# PostgreSQL and ortam-control check --schema, as setup runs them through runuser: whether the
# database has a cluster, and what the program answers (db/schema; db/refused, what it says when it
# exits 1), are files in $ROOT/db; $ROOT/db/down, PostgreSQL does not answer. The program asked is
# kept in $ROOT/checked-program, with the arguments it was given in $ROOT/checked-args.
RUNUSER = """#!/bin/sh
case "$*" in
    "-u postgres -- env -i PATH="*" pgbackrest "*) shift 3; exec "$@" ;;
    "-u postgres -- pgbackrest "*) shift 3; exec "$@" ;;
    "-u ortam-control -- "*" check --schema")
        cp "$4" "$ROOT/checked-program"
        ls -l "$4" | cut -c1-10 >"$ROOT/checked-mode"
        echo "$*" >"$ROOT/checked-args"
        if [ -e "$ROOT/db/refused" ]; then cat "$ROOT/db/refused" >&2; exit 1; fi
        cat "$ROOT/db/schema"
        # Its logs go to stderr, also after its answer.
        echo "INFO ortam_control: closing the database pool" >&2
        exit ;;
esac
[ ! -e "$ROOT/db/down" ] || { echo "psql: error: connection refused" >&2; exit 2; }
case "$*" in
    *to_regclass*) cat "$ROOT/db/cluster" ;;
    *pg_is_in_recovery*) echo 'could not change directory to "/home/someone/ortam": Permission denied' >&2; cat "$ROOT/db/recovering" ;;
    *last_backup_ok_at*) cat "$ROOT/db/backed-up" ;;
    *) echo "unexpected: runuser $*" >&2; exit 1 ;;
esac
"""

# install, for the directories below $ROOT; one elsewhere (/var/lib/ortam/node) is left alone.
INSTALL = """#!/bin/sh
for last; do :; done
case "$last" in "$ROOT"/*) exec /usr/bin/install "$@" ;; esac
"""

# GNU stat's -c %a:%U:%G, the only form setup uses, for files of the test's user.
STAT = """#!/usr/bin/env python3
import os, sys
assert sys.argv[1:3] == ["-c", "%a:%U:%G"], sys.argv
try:
    print(f"{os.stat(sys.argv[3]).st_mode & 0o7777:o}:root:root")
except OSError:
    sys.exit(1)
"""

# `ip -4 -o addr show [scope global]`, for the addresses in $ROOT/addresses, each with its
# interface; loopback's are of scope host.
IP = """#!/bin/sh
case "$*" in "-4 -o addr show" | "-4 -o addr show scope global") ;; *) echo "unexpected: ip $*" >&2; exit 1 ;; esac
n=1
while read -r a dev; do
scope=global
case "$a" in 127.*) scope=host ;; esac
[ "$scope" = global ] || [ "$*" = "-4 -o addr show" ] || continue
echo "$n: $dev    inet $a/24 brd 0.0.0.0 scope $scope $dev\\       valid_lft forever preferred_lft forever"
n=$((n + 1))
done <"$ROOT/addresses"
"""

PROGRAMS = ["ortam-control", "ortam", "ortam-node", "ortam-resume", "ortam-guest", "ortam-ssh"]
UNITS = ["ortam-control.service", "ortam-backup@.service", "ortam-backup-full.timer",
         "ortam-resume@.service", "ortam-node.service", "ortam-ssh.service", "ortam-vm.slice",
         "ortam-vm-.service.d/shutdown.conf"]
# Every file of a release on a machine, below $ROOT, and where the release has it.
FILES = ([(f"bin/{p}", f"release/bin/{p}") for p in PROGRAMS] + [(f"units/{u}", f"release/deploy/systemd/{u}") for u in UNITS]
         + [("sbin/ortam-doctor", "release/deploy/doctor.sh"), ("sbin/ortam-backup", "release/deploy/pgbackrest/backup-and-report.sh")])


class Harness(unittest.TestCase):
    """A release directory, and a machine below $ROOT for setup.sh to act on."""

    def setUp(self):
        dir = tempfile.TemporaryDirectory()
        self.addCleanup(dir.cleanup)
        self.root = dir.name
        self.release = os.path.join(self.root, "release")
        shutil.copytree(DEPLOY, os.path.join(self.release, "deploy"), ignore=shutil.ignore_patterns("__pycache__", "test_*"))
        os.makedirs(os.path.join(self.release, "bin"))
        for program in PROGRAMS:
            self.write(f"release/bin/{program}", self.program(program, "new"), 0o755)
        self.write("release/VERSION", "new\n")
        for d in ("units", "bin", "sbin", "proc", "running", "enabled", "reload-due", "etc/udev/rules.d"):
            os.makedirs(os.path.join(self.root, d))
        self.write("stubs/systemctl", SYSTEMCTL, 0o755)
        # One address of its own, besides loopback's (Listeners gives others).
        self.write("stubs/ip", IP, 0o755)
        self.write("addresses", "127.0.0.1 lo\n192.0.2.10 eth0\n")
        # Its calls kept apart from systemctl's: only an upgrade of a node makes them.
        self.write("stubs/udevadm", '#!/bin/sh\necho "udevadm $*" >>"$ROOT/udevadm"\n', 0o755)
        self.write("stubs/stat", STAT, 0o755)
        self.write("stubs/chown", '#!/bin/sh\necho "$*" >>"$ROOT/chowns"\n', 0o755)
        self.write("stubs/runuser", RUNUSER, 0o755)
        self.write("stubs/install", INSTALL, 0o755)
        # GNU sync syncs the files named; the test's needs none.
        self.write("stubs/sync", "#!/bin/sh\n", 0o755)
        self.write("db/cluster", "t\n")
        self.write("db/schema", "current: this release serves the database as it is\n")
        self.write("stubs/ss", "#!/bin/sh\necho 'LISTEN 0 4096 0.0.0.0:9101 0.0.0.0:*'\n", 0o755)
        # `pgbackrest --stanza=ortam help backup <option>`: the option's value in the test's file.
        self.write("stubs/pgbackrest", f'#!/bin/sh\nvalue=$(sed -n "s/^$4=//p" "{self.root}/etc/pgbackrest.conf" 2>/dev/null | tail -n 1)\n'
                                       '[ -z "$value" ] || echo "current: $value"\n', 0o755)

    @staticmethod
    def program(name, release):
        """A program of a release: it says its version as the release's programs do. ortam-node
        enrollment answers what $ROOT/enrolled holds, as Control would, or fails without it."""
        enrollment = ('[ "$1" != enrollment ] || { echo "enrollment by $0: $*" >>"$ROOT/calls"; '
                      '[ -e "$ROOT/enrolled" ] || { echo "Error: Control refused (404 Not Found): " >&2; exit 1; }; '
                      'cat "$ROOT/enrolled"; exit; }\n') if name == "ortam-node" else ""
        return f"#!/bin/sh\n# {name} {release}\n{enrollment}echo '{name} 0.1.0-{release}'\n"

    def write(self, path, text, mode=0o644):
        path = os.path.join(self.root, path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, mode)

    def read(self, path):
        with open(os.path.join(self.root, path)) as f:
            return f.read()

    def exists(self, path):
        return os.path.exists(os.path.join(self.root, path))

    def remove(self, path):
        os.remove(os.path.join(self.root, path))

    def setup(self, *command, **env):
        env = {**os.environ, "ROOT": self.root, "RELEASE": self.release, "PATH": f"{self.root}/stubs:{os.environ['PATH']}", **env}
        # $0 names a file next to setup.sh, so that it finds its release, and is not setup.sh,
        # so that sourcing it runs nothing.
        return subprocess.run(["bash", "-c", SETUP, f"{self.release}/deploy/test", *command], env=env, text=True, capture_output=True)

    def old_file(self, path):
        """What a machine of the release before holds at <path>."""
        name = path.split("/")[-1]
        return self.program(name, "old") if path.startswith("bin/") else f"{name} of the release before\n"

    def installed(self, control, node, old="old", parts=None):
        """A machine set up with the release before: its whole file set, the settings of its parts,
        their services running it, and its record (parts: those set up, unless given)."""
        # Nothing left of a machine set up before in the same test.
        for d in ("running", "enabled"):
            for name in os.listdir(os.path.join(self.root, d)):
                self.remove(f"{d}/{name}")
        for path in ("etc/ortam/control.env", "etc/ortam/node.env"):
            if self.exists(path):
                self.remove(path)
        if control:
            self.write("etc/ortam/control.env", "ORTAM_API_URL=https://control.example:8443\nORTAM_CONTROL_ARGS=\"--listen 0.0.0.0:8443\"\n")
        if node:
            self.write("etc/ortam/node.env", 'ORTAM_NODE_ARGS="--node-id node-1 --listen 0.0.0.0:9101 --vg ortam_vg"\n')
            self.write("var/lib/ortam-ssh/ssh_host_ed25519-cert.pub", "the node's SSH host certificate\n")
        for path, _ in FILES:
            self.write(path, self.old_file(path), 0o755 if path.startswith(("bin/", "sbin/")) else 0o644)
        running = (["ortam-control.service"] if control else []) + (["ortam-resume@ortam_vg.service", "ortam-node.service", "ortam-ssh.service"] if node else [])
        for unit in running:
            subprocess.run([f"{self.root}/stubs/systemctl", "start", unit], env={**os.environ, "ROOT": self.root}, check=True)
            self.write(f"enabled/{unit}", "")
        if self.exists("calls"):
            self.remove("calls")
        if parts is None:
            parts = (["control"] if control else []) + (["node"] if node else [])
        self.write("etc/ortam/installed", f"release={old}\nversion=0.1.0-{old}\nparts={' '.join(parts)}\n" + "".join(
            f"{self.sha256(path)}  {self.root}/{path}\n" for path, _ in FILES) + "end\n")

    def record(self):
        """The record: its fields, and its files with their hashes."""
        lines = self.read("etc/ortam/installed").splitlines()
        self.assertEqual(lines[-1], "end")
        fields = dict(line.split("=", 1) for line in lines if "=" in line and not line.startswith("#"))
        files = dict(reversed(line.split("  ")) for line in lines if "  /" in line)
        return fields, files

    def sha256(self, path):
        with open(os.path.join(self.root, path), "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()

    def calls(self):
        path = os.path.join(self.root, "calls")
        lines = self.read("calls").splitlines() if os.path.exists(path) else []
        os.path.exists(path) and os.remove(path)
        return lines


class Upgrade(Harness):
    ORDER = [
        "host_checks",
        "stop ortam-control.service",
        "daemon-reload",
        "start ortam-control.service with ortam-control new",
        "api",
        "restart ortam-backup-full.timer",
        "try-restart ortam-backup@full.service",
        "stop ortam-ssh.service",
        "stop ortam-node.service",
        "daemon-reload",
        "restart ortam-resume@ortam_vg.service with ortam-resume new",
        "start ortam-node.service with ortam-node new",
        "start ortam-ssh.service with ortam-ssh new",
        "doctor",
    ]

    def assert_release_new(self, parts):
        """Every file of the set is the release's, and the record says so, with <parts>."""
        for path, source in FILES:
            self.assertEqual(self.read(path), self.read(source), path)
        fields, files = self.record()
        self.assertEqual((fields["release"], fields["version"], fields["parts"]), ("new", "0.1.0-new", parts))
        self.assertEqual(sorted(files), sorted(f"{self.root}/{path}" for path, _ in FILES))
        for path, sha in files.items():
            with open(path, "rb") as f:
                self.assertEqual(hashlib.sha256(f.read()).hexdigest(), sha, path)

    def test_a_machine_without_a_record_is_refused(self):
        # Nothing set up: how to set it up; a part set up (its record lost): the way back.
        ran = self.setup("upgrade_main")
        self.assertEqual(ran.returncode, 1)
        self.assertIn("this machine has no record of its release", ran.stderr)
        self.assertIn("set it up with setup.sh control or setup.sh node (docs/operations/install.md)", ran.stderr)
        self.installed(control=False, node=True)
        self.remove("etc/ortam/installed")
        ran = self.setup("upgrade_main")
        self.assertEqual(ran.returncode, 1)
        self.assertIn("this machine has no record of its release", ran.stderr)
        self.assertIn("see docs/operations/upgrade.md, When ortam-doctor finds a release that does not match", ran.stderr)
        self.assertEqual(self.calls(), [])

    def test_control_then_the_node_and_one_record(self):
        self.installed(control=True, node=True)
        ran = self.setup("upgrade_main")
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertEqual(self.calls(), self.ORDER)
        self.assertTrue(ran.stdout.endswith("This machine runs release new.\n"), ran.stdout)
        self.assert_release_new("control node")
        # Again: the same steps, and the same record.
        record = self.read("etc/ortam/installed")
        ran = self.setup("upgrade_main")
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertEqual(self.calls(), self.ORDER)
        self.assertEqual(self.read("etc/ortam/installed"), record)

    def test_a_machine_with_one_part_gets_the_whole_set(self):
        # Control alone: its steps, then the node's files with nothing to stop.
        self.installed(control=True, node=False)
        ran = self.setup("upgrade_main")
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertEqual(self.calls(), self.ORDER[1:7] + ["daemon-reload", "doctor"])
        self.assert_release_new("control")

    def test_a_node_alone_gets_the_whole_set(self):
        self.installed(control=False, node=True)
        ran = self.setup("upgrade_main")
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertEqual(self.calls(), ["host_checks"] + self.ORDER[7:])
        self.assert_release_new("node")

    def test_the_udev_rule_is_put_in_place_and_applied_on_every_run(self):
        # Release 0.1.0 wrote 12-ortam-<group>.rules, which never matched.
        self.installed(control=False, node=True)
        self.write("etc/udev/rules.d/12-ortam-ortam_vg.rules", "SUBSYSTEM==\"block\"\n")
        ran = self.setup("upgrade_main")
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertEqual(self.read("etc/udev/rules.d/59-ortam-ortam_vg.rules"), self.setup("udev_rule", "ortam_vg").stdout)
        self.assertEqual(os.stat(os.path.join(self.root, "etc/udev/rules.d/59-ortam-ortam_vg.rules")).st_mode & 0o777, 0o644)
        self.assertFalse(self.exists("etc/udev/rules.d/12-ortam-ortam_vg.rules"))
        applied = [
            "udevadm control --reload",
            "udevadm trigger --action=change --subsystem-match=block --property-match=DM_VG_NAME=ortam_vg*",
        ]
        self.assertEqual(self.read("udevadm").splitlines(), applied)
        # Its host checks take release 0.1.0's rule file as a warning: it writes the new rule.
        self.assertEqual(self.read("old-udev-rule-warns"), "1\n")
        # A run after one that stopped once the file was in place still has udev look again.
        self.remove("udevadm")
        self.write("etc/udev/rules.d/12-ortam-ortam_vg.rules", "SUBSYSTEM==\"block\"\n")
        self.assertEqual(self.setup("upgrade_main").returncode, 0)
        self.assertEqual(self.read("udevadm").splitlines(), applied)
        self.assertFalse(self.exists("etc/udev/rules.d/12-ortam-ortam_vg.rules"))
        # A machine without a node has no rule.
        self.remove("udevadm")
        self.remove("etc/udev/rules.d/59-ortam-ortam_vg.rules")
        self.installed(control=True, node=False)
        self.assertEqual(self.setup("upgrade_main").returncode, 0)
        self.assertEqual(os.listdir(os.path.join(self.root, "etc/udev/rules.d")), [])
        self.assertFalse(self.exists("udevadm"))

    def test_an_upgrade_from_a_release_without_the_drop_in_of_the_vm_units_installs_it(self):
        # The release before had no drop-in for the VM units, nor its directory.
        self.installed(control=True, node=True)
        drop_in = "units/ortam-vm-.service.d/shutdown.conf"
        self.remove(drop_in)
        os.rmdir(os.path.join(self.root, "units/ortam-vm-.service.d"))
        self.write("etc/ortam/installed", "".join(f"{line}\n" for line in self.read("etc/ortam/installed").splitlines() if not line.endswith(drop_in)))
        ran = self.setup("upgrade_main")
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertEqual(self.read(drop_in), self.read("release/deploy/systemd/ortam-vm-.service.d/shutdown.conf"))
        self.assert_release_new("control node")

    def test_an_interrupted_upgrade_is_finished_from_the_release_it_was_upgrading_to(self):
        self.installed(control=True, node=True)
        before = self.read("etc/ortam/installed")
        # This release's Control does not come up; the next run stops half way through the files.
        self.assertEqual(self.setup("upgrade_main", API_FAILS="1").returncode, 1)
        self.assertEqual(self.setup("upgrade_main", STOP_BEFORE="bin/ortam-node").returncode, 1)
        self.calls()
        # The record is the one before; the files are of both releases.
        self.assertEqual(self.read("etc/ortam/installed"), before)
        self.assertEqual(self.read("bin/ortam-control"), self.program("ortam-control", "new"))
        self.assertEqual(self.read("bin/ortam-node"), self.program("ortam-node", "old"))
        # Setup refuses, and says how to go on: from this release, as the record names the one
        # before; from that one, as the files are of both.
        ran = self.setup("machine_takes_this_release", "control")
        self.assertEqual(ran.returncode, 1)
        self.assertIn("if an upgrade to this release was interrupted, or to move the machine to it, run sudo deploy/setup.sh upgrade from this release", ran.stderr)
        self.write("release/VERSION", "old\n")
        ran = self.setup("machine_takes_this_release", "node")
        self.assertIn("If an upgrade was interrupted, run sudo deploy/setup.sh upgrade from the release you were upgrading to", ran.stderr)
        self.write("release/VERSION", "new\n")
        # Upgrade from the release it was upgrading to finishes it.
        ran = self.setup("upgrade_main")
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertEqual(self.calls(), self.ORDER)
        self.assert_release_new("control node")

    def test_a_part_set_up_and_not_finished_is_refused_before_anything_changes(self):
        for parts, said in ((["control"], "the setup of node on this machine did not finish: finish it with setup.sh node from release old first"),
                            (["node"], "the setup of control on this machine did not finish: finish it with setup.sh control from release old first")):
            self.installed(control=True, node=True, parts=parts)
            ran = self.setup("upgrade_main")
            self.assertEqual(ran.returncode, 1, parts)
            self.assertIn(said, ran.stderr)
            self.assertIn("or give it up (docs/operations/upgrade.md", ran.stderr)
            self.assertEqual(self.calls(), [])
            self.assertEqual(self.read("bin/ortam-control"), self.program("ortam-control", "old"))

    def test_a_finished_part_without_its_settings_is_refused(self):
        # Removed while its services run: they read it.
        for env, part in (("etc/ortam/node.env", "node"), ("etc/ortam/control.env", "control")):
            self.installed(control=True, node=True)
            self.remove(env)
            ran = self.setup("upgrade_main")
            self.assertEqual(ran.returncode, 1, env)
            self.assertIn(f"the settings of {part} are missing", ran.stderr)
            self.assertEqual(self.calls(), [])

    def test_traces_of_a_part_without_its_settings_are_refused(self):
        # A setup given up by removing its settings while its services still run, or an enrolled
        # node without node.env: upgrade would leave them on the release before.
        self.installed(control=False, node=True)
        self.write("enabled/ortam-control.service", "")
        ran = self.setup("upgrade_main")
        self.assertEqual(ran.returncode, 1)
        self.assertIn("the services of control are enabled or running, or the node's identity is there, without its settings", ran.stderr)
        # The node's identity; a resume of a group running; Control restarting after a crash.
        for trace in ("var/lib/ortam/identity/identity.pem", "running/ortam-resume@ortam_vg.service", "activating/ortam-control.service"):
            part = "control" if "control" in trace else "node"
            self.installed(control=part == "node", node=part == "control")
            self.write(trace, "")
            ran = self.setup("upgrade_main")
            self.assertEqual(ran.returncode, 1, trace)
            self.assertIn(f"the services of {part} are enabled or running, or the node's identity is there", ran.stderr)
            self.assertEqual(self.calls(), [])
            self.remove(trace)

    def test_a_record_cut_short_or_without_a_finished_part_is_refused(self):
        self.installed(control=True, node=True)
        whole = self.read("etc/ortam/installed")
        for cut in (whole[:whole.index("end")], whole.replace("parts=control node\n", "")):
            self.write("etc/ortam/installed", cut)
            ran = self.setup("upgrade_main")
            self.assertEqual(ran.returncode, 1)
            self.assertIn("is cut short: see docs/operations/upgrade.md", ran.stderr)
        # A first setup that stopped early: a record, nothing set up.
        self.installed(control=False, node=False)
        ran = self.setup("upgrade_main")
        self.assertEqual(ran.returncode, 1)
        self.assertIn("no part's setup finished on this machine (release old)", ran.stderr)
        self.assertEqual(self.calls(), [])

    def test_a_unit_file_that_is_gone_is_put_back(self):
        # Deleted while it runs: it is stopped all the same, and starts again as this release.
        self.installed(control=True, node=True)
        self.remove("units/ortam-control.service")
        ran = self.setup("upgrade_main")
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertEqual(self.calls(), self.ORDER)
        self.assertEqual(self.read("units/ortam-control.service"), self.read("release/deploy/systemd/ortam-control.service"))
        # Deleted, and not running (after a reboot): systemd has no such unit, nothing to stop.
        self.remove("units/ortam-control.service")
        self.remove("running/ortam-control.service")
        ran = self.setup("upgrade_main")
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertEqual(self.calls(), self.ORDER[:1] + self.ORDER[2:])

    def test_the_release_s_ortam_control_decides_whether_it_takes_the_database(self):
        # Asked before anything is stopped, as this release's program (a copy that its user can
        # reach): anything but "current" or "older" stops the upgrade with what it says.
        newer = "Error: the database was migrated by a newer release (migration 3); install that release or newer"
        for refused, answer, said in (
            (newer, None, newer),
            ("Error: PostgreSQL is still recovering (a restore that has not finished)", None, "PostgreSQL is still recovering"),
            ("Error: error communicating with database: Connection refused", None, "Connection refused"),
            (None, "restored: the database was restored and is not marked restored: mark it restored first", "setup: restored: the database was restored"),
        ):
            self.installed(control=True, node=True)
            if refused:
                self.write("db/refused", refused)
            else:
                os.path.exists(os.path.join(self.root, "db/refused")) and os.remove(os.path.join(self.root, "db/refused"))
                self.write("db/schema", answer)
            ran = self.setup("upgrade_main")
            self.assertEqual(ran.returncode, 1, said)
            self.assertIn(said, ran.stderr)
            self.assertEqual(self.calls(), [])
            self.assertEqual(self.read("bin/ortam-control"), self.program("ortam-control", "old"))
            self.assertEqual(self.read("checked-program"), self.program("ortam-control", "new"))
            self.assertFalse([f for f in os.listdir(os.path.join(self.root, "bin")) if ".ortam-setup." in f])
        # Current or older (what the upgrade migrates), also with no ORTAM_CONTROL_ARGS in
        # control.env (the defaults): the upgrade goes on.
        for answer in ("older: this release migrates the database when it starts", "current: this release serves the database as it is"):
            self.write("db/schema", answer)
            self.write("etc/ortam/control.env", "ORTAM_API_URL=https://control.example:8443\n")
            ran = self.setup("upgrade_main")
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertEqual(self.calls(), self.ORDER)
            self.assertEqual(self.read("checked-args").split()[-2:], ["check", "--schema"])
        self.assertFalse([f for f in os.listdir(os.path.join(self.root, "bin")) if ".ortam-setup." in f])

    def test_a_release_that_lacks_a_file_changes_nothing(self):
        self.installed(control=True, node=True)
        os.remove(os.path.join(self.release, "bin/ortam-ssh"))
        ran = self.setup("upgrade_main")
        self.assertEqual(ran.returncode, 1)
        self.assertIn("bin/ortam-ssh is missing from the release", ran.stderr)
        self.assertEqual(self.calls(), [])
        self.assertEqual(self.read("bin/ortam-control"), self.program("ortam-control", "old"))

    def test_a_server_that_fails_a_host_check_is_left_as_it_is(self):
        self.installed(control=True, node=True)
        ran = self.setup("upgrade_main", HOST_FAILS="1")
        self.assertEqual(ran.returncode, 1)
        self.assertIn("this server does not meet what this release needs", ran.stderr)
        self.assertEqual(self.calls(), ["host_checks"])
        self.assertEqual(self.read("bin/ortam-control"), self.program("ortam-control", "old"))
        # Nor is the udev rule put in place.
        self.assertEqual(os.listdir(os.path.join(self.root, "etc/udev/rules.d")), [])
        self.assertFalse(self.exists("udevadm"))


class MachineRelease(Harness):
    """What setup takes, and what it installs: the machine has one release."""

    def takes(self, part="control"):
        return self.setup("machine_takes_this_release", part)

    def test_a_machine_with_nothing_set_up_is_taken_over(self):
        # Nothing of Ortam, not even /etc/ortam: setup makes it, with the whole set and a record of
        # no finished part.
        self.assertFalse(self.exists("etc/ortam"))
        ran = self.setup("eval", "machine_takes_this_release node; install_release node")
        self.assertEqual(ran.returncode, 0, ran.stderr)
        for path, source in FILES:
            self.assertEqual(self.read(path), self.read(source), path)
        self.assertEqual(self.record()[0]["parts"], "")
        # A first setup of another release that stopped early (its record and files, no part set
        # up, nothing running), also one that then stopped half way through taking it over: what
        # is left is removed first, and this release installed whole.
        self.installed(control=False, node=False)
        ran = self.setup("eval", "machine_takes_this_release node; exit 1")
        self.assertIn(f"removed {self.root}/bin/ortam-node, which nothing on this machine was set up with", ran.stdout)
        self.assertFalse(self.exists("etc/ortam/installed"))
        self.assertFalse(self.exists("bin/ortam-node"))
        self.write("bin/ortam", self.program("ortam", "old"), 0o755)
        ran = self.setup("eval", "machine_takes_this_release control; install_release control")
        self.assertEqual(ran.returncode, 0, ran.stderr)
        for path, source in FILES:
            self.assertEqual(self.read(path), self.read(source), path)
        fields, _ = self.record()
        self.assertEqual((fields["release"], fields["parts"]), ("new", ""))

    def test_a_setup_refused_before_its_files_can_be_run_again_from_another_release(self):
        # Setup of Control on a new machine wrote its settings, then the release's ortam-control
        # refused the database (a newer release's): no file of it and no record yet, so setup from
        # that newer release takes the machine.
        self.write("etc/ortam/control.env", "ORTAM_API_URL=https://control.example:8443\n")
        ran = self.takes("control")
        self.assertEqual(ran.returncode, 0, ran.stderr)

    def test_setup_refuses_while_the_other_part_runs_without_its_settings(self):
        # Its services would go on as files are put under them.
        for trace, part, setting_up in (("enabled/ortam-ssh.service", "node", "control"),
                                        ("running/ortam-resume@ortam_vg.service", "node", "control"),
                                        ("units/multi-user.target.wants/ortam-resume@ortam_vg.service", "node", "control"),
                                        ("var/lib/ortam/identity/identity.pem", "node", "control"),
                                        ("activating/ortam-control.service", "control", "node")):
            self.write(trace, "")
            ran = self.takes(setting_up)
            self.assertEqual(ran.returncode, 1, trace)
            self.assertIn(f"the services of {part} are enabled or running, or the node's identity is there, without its settings", ran.stderr)
            # Traces of the part being set up are its own unfinished setup: on.
            ran = self.takes(part)
            self.assertNotIn("without its settings", ran.stderr)
            self.remove(trace)
        # Enabled until the next boot; a backup running, as during a first setup's first backup.
        for trace, part in (("run-units/multi-user.target.wants/ortam-resume@g.service", "node"),
                            ("activating/ortam-backup@full.service", "control")):
            self.write(trace, "")
            self.assertIn(f"the services of {part} are enabled or running", self.takes("node" if part == "control" else "control").stderr, trace)
            self.remove(trace)
        # The other part's setup finished, its settings gone: they are put back first.
        self.installed(control=True, node=True, old="new")
        for path, source in FILES:
            self.write(path, self.read(source))
        self.remove("etc/ortam/node.env")
        ran = self.takes("control")
        self.assertEqual(ran.returncode, 1)
        self.assertIn("the settings of node are missing, and its setup finished (its services read them): put them back first", ran.stderr)

    def test_a_machine_set_up_at_another_release_is_refused(self):
        self.installed(control=True, node=False)
        ran = self.takes()
        self.assertEqual(ran.returncode, 1)
        self.assertIn("this machine is release old", ran.stderr)
        self.assertIn("run sudo deploy/setup.sh upgrade from this release; otherwise run setup.sh from release old", ran.stderr)

    def test_files_not_of_this_release_are_refused_with_both_ways_out(self):
        # The machine is this release; a unit was changed by hand, a program is another build.
        self.installed(control=True, node=True, old="new")
        for path, source in FILES:
            self.write(path, self.read(source))
        self.write("units/ortam-node.service", "an edit\n")
        self.write("bin/ortam", self.program("ortam", "other"), 0o755)
        ran = self.takes()
        self.assertEqual(ran.returncode, 1)
        said = ran.stderr
        self.assertIn(f"these files are not this release's: {self.root}/bin/ortam {self.root}/units/ortam-node.service.", said)
        interrupted = said.index("If an upgrade was interrupted, run sudo deploy/setup.sh upgrade from the release you were upgrading to.")
        edited = said.index("If you changed a file yourself, remove it so setup puts back the release's copy, and make local changes with a systemd drop-in (systemctl edit) instead")
        self.assertLess(interrupted, edited)
        # Without a record: where to go when the record is lost.
        record = self.read("etc/ortam/installed")
        self.remove("etc/ortam/installed")
        ran = self.takes()
        self.assertEqual(ran.returncode, 1)
        self.assertIn("and the record of the machine's release is missing or cut short: see docs/operations/upgrade.md", ran.stderr)
        # This release's files: on, with the record of this release or without one.
        for path, source in FILES:
            self.write(path, self.read(source))
        ran = self.takes()
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.write("etc/ortam/installed", record)
        ran = self.takes()
        self.assertEqual(ran.returncode, 0, ran.stderr)

    def test_setup_installs_the_missing_files_and_a_part_whose_files_it_put_back_is_not_finished(self):
        self.installed(control=True, node=True, old="new")
        for path, source in FILES:
            self.write(path, self.read(source))
        record = self.read("etc/ortam/installed")
        # The part set up is not finished from before its files are put back (a file of its own,
        # a shared one), also when setup stops there, until its services are restarted with them.
        self.remove("units/ortam-control.service")
        self.remove("bin/ortam")
        ran = self.setup("eval", "machine_takes_this_release control; put() { die stopped; }; install_release control")
        self.assertEqual(ran.returncode, 1)
        self.assertEqual(self.record()[0]["parts"], "node")
        ran = self.setup("eval", "machine_takes_this_release control; install_release control")
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertEqual(self.read("units/ortam-control.service"), self.read("release/deploy/systemd/ortam-control.service"))
        self.assertEqual(self.read("bin/ortam"), self.read("release/bin/ortam"))
        self.assertEqual(self.record()[0]["parts"], "node")
        # A file of the node, which is set up: put back, and the node's services not restarted
        # with it, so the node is not finished either until its own setup runs; also when setup
        # stops before the file is back.
        self.write("etc/ortam/installed", record)
        self.remove("units/ortam-node.service")
        ran = self.setup("eval", "machine_takes_this_release control; put() { die stopped; }; install_release control")
        self.assertEqual(ran.returncode, 1)
        self.assertEqual(self.record()[0]["parts"], "")
        self.write("etc/ortam/installed", record)
        ran = self.setup("eval", "machine_takes_this_release control; install_release control")
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertIn("files of the node are missing: run setup.sh node after this, to restart it with them", ran.stdout)
        self.assertEqual(self.read("units/ortam-node.service"), self.read("release/deploy/systemd/ortam-node.service"))
        self.assertEqual(self.record()[0]["parts"], "")
        self.assertEqual(self.calls(), [])
        # Nothing of the node missing: it stays finished.
        self.write("etc/ortam/installed", record)
        ran = self.setup("eval", "machine_takes_this_release control; install_release control")
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertNotIn("files of the node", ran.stdout)
        self.assertEqual(self.record()[0]["parts"], "node")
        # The node not set up (given up: its services off, its settings removed): its files are
        # put back.
        for unit in ("ortam-resume@ortam_vg.service", "ortam-node.service", "ortam-ssh.service"):
            self.remove(f"running/{unit}")
            self.remove(f"enabled/{unit}")
        self.remove("etc/ortam/node.env")
        self.write("etc/ortam/installed", record.replace("parts=control node", "parts=control"))
        self.remove("units/ortam-node.service")
        ran = self.setup("eval", "machine_takes_this_release control; install_release control")
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertNotIn("files of the node", ran.stdout)
        self.assertTrue(self.exists("units/ortam-node.service"))
        self.assertEqual(self.record()[0]["parts"], "")

    def test_the_record_lists_its_parts_and_is_rewritten_whole(self):
        self.installed(control=True, node=True, old="new", parts=[])
        for path, source in FILES:
            self.write(path, self.read(source))
        steps = (("record_with node", "node"), ("record_with control", "control node"), ("record_with node", "control node"),
                 ("install_release control", "node"), ("install_release node", ""))
        for command, parts in steps:
            ran = self.setup(*command.split())
            self.assertEqual(ran.returncode, 0, ran.stderr)
            fields, files = self.record()
            self.assertEqual(fields["parts"], parts, command)
            self.assertEqual(len(files), len(FILES))
        # A record cut short is no record: its parts are not read, and setup writes a whole one.
        whole = self.read("etc/ortam/installed")
        self.write("etc/ortam/installed", whole[:whole.index("end")])
        self.assertEqual(self.setup("recorded_parts").stdout, "")
        ran = self.setup("eval", "machine_takes_this_release node; install_release node")
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertEqual(self.record()[0]["parts"], "")



class SetupSteps(Harness):
    """Steps of setup.sh control and setup.sh node."""

    def test_setup_control_asks_the_release_s_ortam_control_before_it_installs_its_files(self):
        self.write("etc/ortam/control.env", "ORTAM_API_URL=https://control.example:8443\n")
        for answer in ("current: this release serves the database as it is",
                       "restored: the database was restored and is not marked restored: mark it restored first"):
            self.write("db/schema", answer)
            ran = self.setup("eval", 'control_programs; echo "SCHEMA_ANSWER=$SCHEMA_ANSWER"')
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            # Its answer, not the log line after it; asked as a program its user can run.
            self.assertTrue(ran.stdout.endswith(f"SCHEMA_ANSWER={answer}\n"), ran.stdout)
            self.assertEqual(self.read("checked-mode").strip(), "-rwxr-xr-x")
            self.assertEqual(self.read("checked-program"), self.program("ortam-control", "new"))
            self.assertEqual(self.read("bin/ortam-control"), self.program("ortam-control", "new"))
            self.assertFalse([f for f in os.listdir(os.path.join(self.root, "bin")) if ".ortam-setup." in f])
            self.remove("bin/ortam-control")
        # A refusal, or an answer setup does not know: nothing installed.
        for refused, answer, said in (("Error: the database was migrated by a newer release (migration 3)", None, "migrated by a newer release"),
                                      (None, "something else", "answered what setup does not know: something else")):
            if refused:
                self.write("db/refused", refused)
            else:
                self.remove("db/refused")
                self.write("db/schema", answer)
            ran = self.setup("eval", "control_programs")
            self.assertEqual(ran.returncode, 1, said)
            self.assertIn(said, ran.stderr)
            self.assertFalse(self.exists("bin/ortam-control"))
        # A release whose ortam-control is not executable is not asked.
        self.remove("db/schema")
        os.chmod(os.path.join(self.release, "bin/ortam-control"), 0o644)
        ran = self.setup("eval", "control_programs")
        self.assertIn("bin/ortam-control is missing from the release, or not executable", ran.stderr)


    def test_a_secret_put_back_by_hand_becomes_its_owner_s(self):
        # The Master Key copied back before setup made its user: kept, made its owner's, 0400.
        self.write("etc/ortam/control/master.key", "the key\n", 0o644)
        ran = self.setup("eval", 'new_secret "$CONTROL_SECRETS/master.key" ortam-control </dev/null')
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertEqual(self.read("etc/ortam/control/master.key"), "the key\n")
        self.assertEqual(os.stat(os.path.join(self.root, "etc/ortam/control/master.key")).st_mode & 0o777, 0o400)
        self.assertIn(f"ortam-control:ortam-control {self.root}/etc/ortam/control/master.key", self.read("chowns").splitlines())
        # A link there is not taken.
        os.remove(os.path.join(self.root, "etc/ortam/control/master.key"))
        os.symlink("/etc/passwd", os.path.join(self.root, "etc/ortam/control/master.key"))
        ran = self.setup("eval", 'new_secret "$CONTROL_SECRETS/master.key" ortam-control </dev/null')
        self.assertEqual(ran.returncode, 1)
        self.assertIn("is not a file: put the file itself there", ran.stderr)

    def test_setup_changes_nothing_of_postgresql_while_it_recovers(self):
        unit = "postgresql@16-main"
        def state(running=False, starting=False, recovering=None, down=False, signal=None):
            for path in ("running/" + unit, "activating/" + unit, "db/recovering", "db/down", "pgdata/recovery.signal", "pgdata/standby.signal"):
                full = os.path.join(self.root, path)
                if os.path.exists(full):
                    os.remove(full)
            if running:
                self.write(f"running/{unit}", "1\n")
            if starting:
                self.write(f"activating/{unit}", "")
            if recovering is not None:
                self.write("db/recovering", f"{recovering}\n")
            if down:
                self.write("db/down", "")
            if signal:
                self.write(f"pgdata/{signal}", "")
            return self.setup("postgresql_not_recovering", unit)
        # A fresh install (not running, no signal file), and one running that takes writes: on.
        for ran in (state(), state(running=True, recovering="f")):
            self.assertEqual(ran.returncode, 0, ran.stderr)
        # Fail closed: a signal file (running or not), recovering, not answering, starting.
        for kwargs, said in (
            ({"signal": "recovery.signal"}, "PostgreSQL is set to recover"),
            ({"signal": "standby.signal", "running": True, "recovering": "f"}, "PostgreSQL is set to recover"),
            ({"running": True, "recovering": "t"}, "PostgreSQL is still recovering"),
            ({"running": True, "down": True}, "PostgreSQL does not answer (psql's error is above)"),
            ({"starting": True}, "PostgreSQL is starting or stopping"),
        ):
            ran = state(**kwargs)
            self.assertEqual(ran.returncode, 1, kwargs)
            self.assertIn(said, ran.stderr)


    def pgbackrest_config(self, backup_bucket, sandbox_bucket="sandboxes"):
        """setup's pgBackRest step, with the Sandboxes' bucket as recorded and --backup-bucket as given."""
        return self.setup("eval", f'S3_ENDPOINT=https://fsn1.example.com S3_REGION=fsn1 S3_BUCKET={sandbox_bucket} '
                                  f'BACKUP_BUCKET="{backup_bucket}"; pgbackrest_config')

    def test_the_backups_go_to_a_bucket_of_their_own_kept_for_seven_days(self):
        self.write("stubs/dpkg-query", "#!/bin/sh\necho ' /etc/pgbackrest.conf 00000000000000000000000000000000'\n", 0o755)
        self.write("etc/ortam/control/s3.credentials", "access_key=AK\nsecret_key=SK\n")
        # None, a name that is not one, or the Sandboxes' bucket: nothing written.
        for given, said in (("", "the first run needs --backup-bucket"),
                            ("Not_A_Bucket", "--backup-bucket Not_A_Bucket is not a bucket name"),
                            ("sandboxes", "--backup-bucket must be another bucket than --s3-bucket")):
            ran = self.pgbackrest_config(given)
            self.assertEqual(ran.returncode, 1, given)
            self.assertIn(said, ran.stderr)
            self.assertFalse(self.exists("etc/pgbackrest.conf"), given)
        ran = self.pgbackrest_config("backups")
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        conf = self.read("etc/pgbackrest.conf").splitlines()
        for line in ("repo1-s3-bucket=backups", "repo1-s3-endpoint=fsn1.example.com", "repo1-path=/pgbackrest",
                     "repo1-retention-full=7", "repo1-s3-key=AK", "repo1-s3-key-secret=SK"):
            self.assertIn(line, conf)
        self.assertFalse(any("sandboxes" in line for line in conf), conf)
        # Run again: the file is the record, kept; another bucket given is refused.
        for given in ("", "backups"):
            ran = self.pgbackrest_config(given)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("is in place", ran.stdout)
        ran = self.pgbackrest_config("elsewhere")
        self.assertEqual(ran.returncode, 1)
        self.assertIn(f"--backup-bucket elsewhere differs from the recorded backups: setup does not change a setting; see {self.root}/etc/pgbackrest.conf", ran.stderr)
        self.assertIn("repo1-s3-bucket=backups", self.read("etc/pgbackrest.conf").splitlines())

    def test_a_backup_bucket_that_holds_a_repository_already_is_refused_before_the_keys_are_shown(self):
        self.write("stubs/dpkg-query", "#!/bin/sh\necho ' /etc/pgbackrest.conf 00000000000000000000000000000000'\n", 0o755)
        self.write("etc/ortam/control/s3.credentials", "access_key=AK\nsecret_key=SK\n")
        # `repo-ls <path>` with the configuration it is given: what $ROOT/repo/<bucket>/<path> lists, or
        # its exit code in $ROOT/repo-ls-fails. The configuration is kept to be looked at. Run
        # with `env -i`: $ROOT is written in.
        self.write("stubs/pgbackrest", f'#!/bin/sh\nROOT={self.root}\n'
                   'case "$*" in *repo-ls*) ;; *) exit 0 ;; esac\n'
                   'cp "${1#--config=}" "$ROOT/repo-ls-config"\n'
                   'ls -l "${1#--config=}" | cut -c1-10 >"$ROOT/repo-ls-mode"\n'
                   '[ ! -e "$ROOT/repo-ls-fails" ] || { echo "ERROR: [039]: no answer" >&2; exit "$(cat "$ROOT/repo-ls-fails")"; }\n'
                   'for last; do :; done\n'
                   'bucket=$(sed -n "s/^repo1-s3-bucket=//p" "${1#--config=}")\n'
                   'cat "$ROOT/repo/$bucket/$last" 2>/dev/null || true\n', 0o755)
        self.write("repo/backups/archive/ortam", "16-1\narchive.info\narchive.info.copy\n")
        ran = self.setup("eval", 'S3_ENDPOINT=https://fsn1.example.com S3_REGION=fsn1 S3_BUCKET=sandboxes BACKUP_BUCKET=backups; '
                                 'pgbackrest_config; key_copy() { echo "shown"; }; key_copy', ROOT=self.root)
        self.assertEqual(ran.returncode, 1, ran.stdout + ran.stderr)
        self.assertIn("setup: the backup bucket backups already holds a pgBackRest repository of stanza ortam", ran.stderr)
        self.assertIn("Give --backup-bucket an empty bucket of its own", ran.stderr)
        self.assertNotIn("shown", ran.stdout)
        self.assertEqual([f for f in os.listdir(os.path.join(self.root, "etc")) if f.startswith("pgbackrest.conf")], [])
        # It asked with the configuration that would have been written, keys and all, in a file
        # only postgres reads (made so before the keys went in).
        self.assertIn("repo1-s3-bucket=backups", self.read("repo-ls-config").splitlines())
        self.assertIn("repo1-s3-key=AK", self.read("repo-ls-config").splitlines())
        self.assertEqual(self.read("repo-ls-mode"), "-rw-r-----\n")
        self.assertRegex(self.read("chowns"), r"^postgres:postgres \S+/etc/pgbackrest\.conf\.\S+$")
        # Another bucket: on.
        ran = self.pgbackrest_config("other")
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertIn("repo1-s3-bucket=other", self.read("etc/pgbackrest.conf").splitlines())
        # A run again, or a restore, has the configuration: the repository is its own, and
        # the bucket is not listed.
        self.write("repo/other/archive/ortam", "16-1\narchive.info\n")
        self.remove("repo-ls-config")
        ran = self.pgbackrest_config("")
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertIn("is in place", ran.stdout)
        self.assertFalse(self.exists("repo-ls-config"))
        self.remove("etc/pgbackrest.conf")
        self.remove("repo/backups/archive/ortam")
        self.write("repo/backups/backup/ortam", "backup.info\nbackup.info.copy\n")
        ran = self.pgbackrest_config("backups")
        self.assertEqual(ran.returncode, 1, ran.stdout + ran.stderr)
        self.assertIn("already holds a pgBackRest repository", ran.stderr)
        self.assertFalse(self.exists("etc/pgbackrest.conf"))
        # A bucket that cannot be listed: stanza-create will say why.
        self.write("repo-ls-fails", "39")
        ran = self.pgbackrest_config("backups")
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertIn("repo1-s3-bucket=backups", self.read("etc/pgbackrest.conf").splitlines())
        # Empty: written.
        self.remove("etc/pgbackrest.conf")
        self.remove("repo-ls-fails")
        self.remove("repo/backups/backup/ortam")
        ran = self.pgbackrest_config("backups")
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertIn("repo1-s3-bucket=backups", self.read("etc/pgbackrest.conf").splitlines())

    def test_a_stanza_that_does_not_match_is_named_and_what_pgbackrest_decrypted_is_shown_escaped(self):
        self.write("etc/pgbackrest.conf", "[global]\nrepo1-s3-bucket=backups\n[ortam]\npg1-path=/x\n")
        garbage = "printf 'ERROR: [029]: unable to load info file: key/value found outside of section at line 1: \\273\\033[2J\\001\\n' >&2"
        for code, said in ((29, "setup: pgBackRest could not create the stanza ortam (exit 29; its error is above). This usually means that the repository in the backup bucket backups was not made with this server's database and the passphrase in"),
                           (95, "(exit 95; its error is above). This usually means"),
                           (28, "(exit 28; its error is above). This usually means"),
                           (56, "setup: pgBackRest could not create the stanza ortam (exit 56; its error is above)\n")):
            self.write("stubs/pgbackrest", f'#!/bin/sh\ncase "$*" in\n'
                       f'  *stanza-create*) {garbage}; exit {code} ;;\n'
                       f'  *help*) echo "current: backups" ;;\n'
                       f'  *) echo "unexpected: pgbackrest $*" >&2; exit 1 ;;\nesac\n', 0o755)
            ran = subprocess.run(["bash", "-c", SETUP, f"{self.release}/deploy/test", "pgbackrest_stanza"],
                                 env={**os.environ, "ROOT": self.root, "RELEASE": self.release, "PATH": f"{self.root}/stubs:{os.environ['PATH']}"},
                                 capture_output=True)
            stderr = ran.stderr.decode("ascii")
            self.assertEqual(ran.returncode, 1, stderr)
            self.assertIn("key/value found outside of section at line 1: \\xbb\\x1b[2J\\x01", stderr)
            self.assertIn(said, stderr)
            self.assertEqual("This usually means" in stderr, code != 56, stderr)
            self.assertNotIn("archiving works", ran.stdout.decode())
        self.write("stubs/pgbackrest", '#!/bin/sh\necho "pgbackrest $*" >>"$ROOT/pgbackrest-calls"\n', 0o755)
        ran = self.setup("pgbackrest_stanza")
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertIn("archiving works", ran.stdout)
        self.assertEqual([line.split()[-1] for line in self.read("pgbackrest-calls").splitlines()], ["stanza-create", "check"])

    def test_a_backup_bucket_given_is_another_than_the_sandboxes(self):
        # Checked with the other settings, before anything is written. Not given, only where a
        # pgBackRest configuration of the stanza is there (a restore's).
        first = 'ADDRESS=control.example S3_ENDPOINT=https://fsn1.example.com S3_REGION=fsn1 S3_BUCKET=sandboxes S3_CREDENTIALS=c'
        for given in ("sandboxes", "Not_A_Bucket", ""):
            ran = self.setup("eval", f'{first} BACKUP_BUCKET="{given}"; control_settings')
            self.assertEqual(ran.returncode, 1, given)
            self.assertIn("--backup-bucket", ran.stderr)
            self.assertFalse(self.exists("etc/ortam/control.env"))
        for given, conf in (("backups", None), ("", "[global]\nrepo1-s3-bucket=backups\n[ortam]\npg1-path=/x\n")):
            if conf:
                self.write("etc/pgbackrest.conf", conf)
            ran = self.setup("eval", f'{first} BACKUP_BUCKET="{given}"; control_settings')
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("ORTAM_S3_BUCKET=sandboxes", self.read("etc/ortam/control.env").splitlines())
            self.remove("etc/ortam/control.env")


class SetupServices(Harness):
    """The steps of setup.sh node and setup.sh control that start what they installed."""

    NODE = ["daemon-reload", "enable -q ortam-resume@ortam_vg.service ortam-node.service ortam-ssh.service",
            "stop ortam-ssh.service", "stop ortam-node.service", "restart ortam-resume@ortam_vg.service with ortam-resume new",
            "start ortam-node.service with ortam-node new", "start ortam-ssh.service with ortam-ssh new"]

    def setUp(self):
        super().setUp()
        # A machine of this release with both parts set up.
        self.installed(control=True, node=True, old="new")
        for path, source in FILES:
            self.write(path, self.read(source))
        self.calls()

    def node_units(self, **env):
        return self.setup("eval", "node_id() { echo node-1; }; wipe_progress() { :; }; CONTROL_ADDRESS=control.example; install_release node; node_units", **env)

    def test_the_node_s_services_start_again_in_upgrade_s_order_and_its_part_is_recorded(self):
        self.write("etc/ortam/installed", self.read("etc/ortam/installed").replace("parts=control node", "parts=control"))
        ran = self.node_units()
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertEqual(self.calls(), self.NODE)
        self.assertEqual(self.record()[0]["parts"], "control node")

    def test_a_node_that_does_not_start_is_not_recorded_and_control_still_is(self):
        ran = self.node_units(NODE_FAILS="1")
        self.assertEqual(ran.returncode, 1)
        self.assertEqual(self.calls()[-1], "start ortam-node.service: failed")
        self.assertEqual(self.record()[0]["parts"], "control")

    def test_the_backup_timer_starts_again(self):
        # A backup reported within the day; then none.
        for backed_up, backup in (("t", []), ("f", ["start ortam-backup@full.service"])):
            self.write("db/backed-up", f"{backed_up}\n")
            ran = self.setup("first_backup")
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertEqual(self.calls(), backup + ["enable -q ortam-backup-full.timer",
                                                     "restart ortam-backup-full.timer",
                                                     "try-restart ortam-backup@full.service"])

    def services(self, answer):
        # What ortam-control check --schema answered, before the files (control_main).
        return self.setup("eval", f'SCHEMA_ANSWER="{answer}"; install_release control; control_units; echo "RESTORED=$RESTORED"')

    def test_a_restored_database_leaves_control_stopped_and_not_recorded(self):
        ran = self.services("restored: the database was restored and is not marked restored")
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertIn("the database was restored: ortam-control is not started until it is marked restored", ran.stdout)
        self.assertTrue(ran.stdout.endswith("RESTORED=1\n"), ran.stdout)
        calls = self.calls()
        self.assertNotIn("api", calls)
        self.assertIn("disable -q --now ortam-control.service", calls)
        self.assertFalse(self.exists("running/ortam-control.service"))
        # Its setup has not finished: control is not among the parts (upgrade refuses it); the
        # node still is.
        self.assertEqual(self.record()[0]["parts"], "node")

    def test_any_other_database_starts_control_on_every_run(self):
        for answer in ("current: this release serves the database as it is", "older: this release migrates the database when it starts",
                       "current: this release serves the database as it is"):
            ran = self.services(answer)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertTrue(ran.stdout.endswith("RESTORED=0\n"), ran.stdout)
            self.assertEqual(self.calls()[-4:], ["daemon-reload", "enable -q ortam-control.service",
                                                 "restart ortam-control.service with ortam-control new", "api"])
            # Not recorded until the run that restarts it finished (control_main, at its end).
            self.assertEqual(self.record()[0]["parts"], "node")
            self.setup("record_with", "control")


class Listeners(Harness):
    """Control's internal listener and a node's RPC listener are put on the address the servers
    know them by, when it is an IPv4 address of the machine; on every address otherwise, said."""


    NODE_ENV = 'ORTAM_NODE_ARGS="--node-id node-1 --listen 0.0.0.0:9101 --control-url https://10.0.0.9:8081 --vg ortam_vg"\n'
    EVERY = "listens on every address of this machine"

    def setUp(self):
        super().setUp()
        # A Sandbox's interface's address too, which goes with its VM.
        self.write("addresses", "127.0.0.1 lo\n192.0.2.10 eth0\n10.0.0.5 eth1\n10.200.2.169 otap170\n")

    def control_settings(self, internal):
        return self.setup("eval", f"ADDRESS=control.example S3_ENDPOINT=https://s3.example S3_REGION=r1 S3_BUCKET=sandboxes "
                                  f"BACKUP_BUCKET=backups S3_CREDENTIALS=creds INTERNAL_ADDRESS={internal}; control_settings")

    def test_control_s_internal_listener_is_put_on_the_address_given(self):
        ran = self.control_settings("10.0.0.5")
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertIn(" --internal-listen 10.0.0.5:8081 ", self.read("etc/ortam/control.env"))
        self.assertNotIn(self.EVERY, ran.stdout)
        # Run again: the same, or none, is taken; another is refused, as every setting recorded.
        for internal in ("10.0.0.5", ""):
            ran = self.control_settings(internal)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        ran = self.control_settings("192.0.2.10")
        self.assertEqual(ran.returncode, 1)
        self.assertIn("--internal-address 192.0.2.10 differs from the recorded 10.0.0.5", ran.stderr)
        self.assertIn(" --internal-listen 10.0.0.5:8081 ", self.read("etc/ortam/control.env"))

    def test_an_internal_address_not_of_this_machine_is_refused(self):
        for internal in ("198.51.100.7", "control.example", "10.0.0.50", "10.200.2.169"):
            ran = self.control_settings(internal)
            self.assertEqual(ran.returncode, 1, internal)
            self.assertIn(f"--internal-address {internal} is not an IPv4 address of this machine", ran.stderr)
            self.assertIn("or 0.0.0.0 if they reach it through NAT", ran.stderr)
            self.assertFalse(self.exists("etc/ortam/control.env"))

    def test_a_machine_with_more_than_one_address_needs_an_internal_address(self):
        ran = self.control_settings("")
        self.assertEqual(ran.returncode, 1)
        self.assertIn("this machine has more than one IPv4 address (192.0.2.10 10.0.0.5): give --internal-address", ran.stderr)
        self.assertFalse(self.exists("etc/ortam/control.env"))
        # Every address, when told so: recorded, and taken again.
        for internal in ("0.0.0.0", "0.0.0.0", ""):
            ran = self.control_settings(internal)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn(" --internal-listen 0.0.0.0:8081 ", self.read("etc/ortam/control.env"))
            self.assertIn("\nORTAM_INTERNAL_ADDRESS=0.0.0.0\n", self.read("etc/ortam/control.env"))
        ran = self.control_settings("10.0.0.5")
        self.assertEqual(ran.returncode, 1)
        self.assertIn("--internal-address 10.0.0.5 differs from the recorded 0.0.0.0", ran.stderr)

    def test_a_machine_with_one_address_listens_on_every_address_without_one(self):
        # Every address is that one: no Sandbox reaches the listener at another.
        self.write("addresses", "127.0.0.1 lo\n192.0.2.99 lo\n192.0.2.10 eth0\n10.200.2.169 otap170\n")
        ran = self.control_settings("")
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertIn(" --internal-listen 0.0.0.0:8081 ", self.read("etc/ortam/control.env"))
        self.assertNotIn(self.EVERY, ran.stdout)

    def first_node_setup(self):
        self.installed(control=False, node=True, old="new")
        for path, source in FILES:
            self.write(path, self.read(source), 0o755 if path.startswith(("bin/", "sbin/")) else 0o644)
        self.remove("etc/ortam/node.env")
        self.calls()
        return self.setup("eval", "node_id() { echo node-1; }; wipe_progress() { :; }; CONTROL_ADDRESS=10.0.0.9; node_units")

    def test_a_new_node_listens_on_the_address_it_is_enrolled_at(self):
        self.write("enrolled", "10.0.0.5:9101\n")
        ran = self.first_node_setup()
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertIn('"--node-id node-1 --listen 10.0.0.5:9101 --control-url https://10.0.0.9:8081 --vg ortam_vg"', self.read("etc/ortam/node.env"))
        self.assertNotIn(self.EVERY, ran.stdout)
        # Asked with the node's identity, before the node starts.
        calls = self.calls()
        self.assertEqual(calls[0], f"enrollment by {self.root}/bin/ortam-node: enrollment --node-id node-1 "
                                   f"--control-url https://10.0.0.9:8081 --identity-dir {self.root}/var/lib/ortam/identity")
        self.assertLess(0, calls.index("start ortam-node.service with ortam-node new"))
        # Settings written are kept: Control is not asked again.
        ran = self.setup("eval", "node_id() { echo node-1; }; wipe_progress() { :; }; CONTROL_ADDRESS=10.0.0.9; node_units")
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertFalse([c for c in self.calls() if c.startswith("enrollment")])

    def test_a_new_node_not_enrolled_at_an_address_of_this_machine_listens_on_every_address(self):
        for enrolled, said in (("198.51.100.7:9101", "the node is enrolled at 198.51.100.7:9101, which is not port 9101 of an IPv4 address of this machine"),
                               ("node-1.example.com:9101", "the node is enrolled at node-1.example.com:9101, which is not port 9101 of an IPv4 address of this machine"),
                               (None, "Control did not say the address it calls the node at (Error: Control refused (404 Not Found): )")):
            if enrolled:
                self.write("enrolled", enrolled + "\n")
            elif self.exists("enrolled"):
                self.remove("enrolled")
            ran = self.first_node_setup()
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn(" --listen 0.0.0.0:9101 ", self.read("etc/ortam/node.env"))
            self.assertIn(f"ortam-node {self.EVERY} (0.0.0.0:9101): {said}", ran.stdout)

    def upgrade(self, node_env):
        self.installed(control=False, node=True)
        self.write("etc/ortam/node.env", node_env)
        ran = self.setup("upgrade_main")
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        return ran

    def test_upgrade_puts_a_node_on_every_address_on_the_one_it_is_enrolled_at(self):
        self.write("enrolled", "10.0.0.5:9101\n")
        ran = self.upgrade(self.NODE_ENV)
        self.assertEqual(self.read("etc/ortam/node.env"), self.NODE_ENV.replace("--listen 0.0.0.0:9101", "--listen 10.0.0.5:9101"))
        self.assertNotIn(self.EVERY, ran.stdout)
        # Asked with this release's ortam-node, before the node stops; started again with it.
        calls = self.calls()
        asked = [c for c in calls if c.startswith("enrollment")]
        self.assertEqual(asked, [f"enrollment by {self.release}/bin/ortam-node: enrollment --node-id node-1 "
                                 f"--control-url https://10.0.0.9:8081 --identity-dir {self.root}/var/lib/ortam/identity"])
        self.assertLess(calls.index(asked[0]), calls.index("stop ortam-node.service"))
        self.assertIn("start ortam-node.service with ortam-node new", calls)
        # The option's other spelling too, and a port of the operator's, kept.
        ran = self.upgrade(self.NODE_ENV.replace("--listen 0.0.0.0:9101", "--listen=0.0.0.0:9101"))
        self.assertIn(" --listen=10.0.0.5:9101 ", self.read("etc/ortam/node.env"))
        ran = self.upgrade(self.NODE_ENV.replace("--listen 0.0.0.0:9101", "--listen\t0.0.0.0:9101"))
        self.assertIn(" --listen\t10.0.0.5:9101 ", self.read("etc/ortam/node.env"))
        ran = self.upgrade('ORTAM_NODE_ARGS=--listen 0.0.0.0:9101 --node-id node-1 --control-url https://10.0.0.9:8081\n')
        self.assertEqual(self.read("etc/ortam/node.env"), 'ORTAM_NODE_ARGS=--listen 10.0.0.5:9101 --node-id node-1 --control-url https://10.0.0.9:8081\n')
        self.write("enrolled", "10.0.0.5:19101\n")
        ran = self.upgrade(self.NODE_ENV.replace("0.0.0.0:9101", "0.0.0.0:19101"))
        self.assertIn(" --listen 10.0.0.5:19101 ", self.read("etc/ortam/node.env"))
        # Single quotes, as systemd takes them too; and the port setup waits on is the one in it.
        ran = self.upgrade("ORTAM_NODE_ARGS='--listen 0.0.0.0:19101 --node-id node-1 --control-url https://10.0.0.9:8081'\n")
        self.assertEqual(self.read("etc/ortam/node.env"), "ORTAM_NODE_ARGS='--listen 10.0.0.5:19101 --node-id node-1 --control-url https://10.0.0.9:8081'\n")
        self.assertEqual(self.setup("node_port").stdout, "19101\n")

    def test_upgrade_leaves_a_node_on_an_address_of_its_own_or_when_it_cannot_learn_one(self):
        self.write("enrolled", "10.0.0.5:9101\n")
        own = self.NODE_ENV.replace("--listen 0.0.0.0:9101", "--listen 192.0.2.10:9101")
        self.upgrade(own)
        self.assertEqual(self.read("etc/ortam/node.env"), own)
        self.assertFalse([c for c in self.calls() if c.startswith("enrollment")])
        for enrolled, said in (("198.51.100.7:9101", "the node is enrolled at 198.51.100.7:9101, which is not port 9101 of an IPv4 address of this machine"),
                               ("10.0.0.5:19101", "the node is enrolled at 10.0.0.5:19101, which is not port 9101 of an IPv4 address of this machine"),
                               ("10.200.2.169:9101", "the node is enrolled at 10.200.2.169:9101, which is not port 9101 of an IPv4 address of this machine"),
                               (None, "Control did not say the address it calls the node at (Error: Control refused (404 Not Found): ); "
                                      "when it answers, run sudo deploy/setup.sh upgrade from this release")):
            if enrolled:
                self.write("enrolled", enrolled + "\n")
            else:
                self.remove("enrolled")
            ran = self.upgrade(self.NODE_ENV)
            self.assertEqual(self.read("etc/ortam/node.env"), self.NODE_ENV)
            self.assertIn(f"ortam-node {self.EVERY} (0.0.0.0:9101): {said}", ran.stdout)
            # Said again at the end, after what the doctor prints.
            self.assertIn(f"\nNote: ortam-node {self.EVERY} (0.0.0.0:9101): {said}", ran.stdout.split("run this release")[1])
            self.assertTrue(ran.stdout.endswith("This machine runs release new.\n"), ran.stdout)
        # Once Control answers, the upgrade run again puts it there.
        self.write("enrolled", "10.0.0.5:9101\n")
        ran = self.setup("upgrade_main")
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertEqual(self.read("etc/ortam/node.env"), self.NODE_ENV.replace("--listen 0.0.0.0:9101", "--listen 10.0.0.5:9101"))

    def test_upgrade_leaves_control_s_internal_listener_and_says_when_it_is_on_every_address(self):
        one = "127.0.0.1 lo\n192.0.2.10 eth0\n10.200.2.169 otap170\n"
        two = "127.0.0.1 lo\n192.0.2.10 eth0\n10.0.0.5 eth1\n"
        for listen, accepted, addresses, said in (("0.0.0.0:8081", "", two, True), ("'0.0.0.0:8081'", "", two, True), ("10.0.0.5:8081", "", two, False),
                                                  ("0.0.0.0:8081", "0.0.0.0", two, False), ("0.0.0.0:8081", "", one, False)):
            self.installed(control=True, node=False)
            self.write("addresses", addresses)
            # A control.env of a release before this one has no ORTAM_INTERNAL_ADDRESS, and the
            # caller's environment does not stand in for it.
            accepted_line = f"ORTAM_INTERNAL_ADDRESS={accepted}\n" if accepted else ""
            env = (f'ORTAM_API_URL=https://control.example:8443\n{accepted_line}'
                   f'ORTAM_CONTROL_ARGS="--listen 0.0.0.0:8443 --internal-listen {listen}"\n')
            self.write("etc/ortam/control.env", env)
            ran = self.setup("upgrade_main", ORTAM_INTERNAL_ADDRESS="0.0.0.0")
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertEqual(self.read("etc/ortam/control.env"), env)
            self.assertEqual(f"Control's internal listener {self.EVERY} (0.0.0.0:8081): setup does not move it" in ran.stdout, said, (listen, accepted, ran.stdout))


class StaleTemporaries(Harness):
    def test_a_run_removes_what_a_killed_run_left_and_nothing_else(self):
        self.write("bin/ortam-resume.ortam-setup.Ab12Cd", "half a program")
        self.write("units/ortam-node.service.ortam-setup.x1Y2z3", "half a unit")
        self.write("etc/ortam/api-certificate.ortam-setup.QwErTy/api.key", "a key")
        self.write("images/out/ubuntu.img.zst.ortam-setup.Zz9Yy8", "half an archive")
        self.write("etc/udev/rules.d/59-ortam-data.rules.ortam-setup.Ab12Cd", "half a rule")
        # Not setup's: a name setup writes no file under, a longer suffix, mktemp's plain pattern.
        kept = ["bin/ortam-resume", "bin/notes.ortam-setup.toolong7", "bin/ortam-node.XyZ123", "units/other.service",
                "etc/backup.ortam-setup.Ab12Cd/keep", "bin/mine.ortam-setup.Ab12Cd", "etc/udev/rules.d/60-other.rules.ortam-setup.Ab12Cd"]
        for path in kept:
            self.write(path, "somebody's")
        ran = self.setup("remove_stale_temps")
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertEqual(ran.stdout.count("left by a run that was stopped"), 5, ran.stdout)
        for gone in ("bin/ortam-resume.ortam-setup.Ab12Cd", "units/ortam-node.service.ortam-setup.x1Y2z3", "etc/ortam/api-certificate.ortam-setup.QwErTy",
                     "images/out/ubuntu.img.zst.ortam-setup.Zz9Yy8", "etc/udev/rules.d/59-ortam-data.rules.ortam-setup.Ab12Cd"):
            self.assertFalse(os.path.exists(os.path.join(self.root, gone)), gone)
        for path in kept:
            self.assertEqual(self.read(path), "somebody's", path)
        # What put makes is named so.
        ran = self.setup("eval", 'temp_next_to "$BIN/ortam"; echo "$TMP"')
        self.assertRegex(ran.stdout.strip(), r"/bin/ortam\.ortam-setup\.[A-Za-z0-9]{6}$")


if __name__ == "__main__":
    unittest.main()
