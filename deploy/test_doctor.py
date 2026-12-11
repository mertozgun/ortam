"""python3 -m unittest discover -s deploy"""
import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest

DOCTOR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "doctor.sh")

# doctor.sh on a node, as root, where every check but the kernel's has the result $OTHERS, and
# every other warning passes.
NODE = """
set -uo pipefail
. "$1"
NODE_ENV=$2/node.env
CONTROL_ENV=$2/no-control.env
UDEV_RULES_DIR=$2/udev
read_node_env() { NODE_TAP_BASE=170 NODE_GUEST_BIN=/usr/local/bin/ortam-guest NODE_STATE_DIR=${NODE_ENV%/*}/state; }
check() { record "$OTHERS" "$1" "" "$2"; }
release_checks() { :; }
eval "real_$(declare -f warn_unless)"
warn_unless() {
    if [ "$1" = "the newest installed kernel is the one running" ]; then real_warn_unless "$@"; else record 1 "$1" "" ""; fi
}
shift 2
doctor_main "$@"
"""


class NewestKernel(unittest.TestCase):
    def setUp(self):
        dir = tempfile.TemporaryDirectory()
        self.addCleanup(dir.cleanup)
        self.dir = dir.name
        open(os.path.join(self.dir, "node.env"), "w").close()
        self.stub("id", "echo 0")
        self.stub("uname", "echo 6.8.0-9-generic")
        self.stub("hostname", "echo server")

    def stub(self, name, body):
        path = os.path.join(self.dir, name)
        with open(path, "w") as f:
            f.write(f"#!/bin/sh\n{body}\n")
        os.chmod(path, stat.S_IRWXU)

    def doctor(self, *args, installed, others_pass=True, **extra):
        self.stub("find", "printf '%s\\n' " + " ".join(f"vmlinuz-{kernel}" for kernel in installed))
        env = {**os.environ, "PATH": f"{self.dir}:{os.environ['PATH']}", "OTHERS": "1" if others_pass else "0", **extra}
        return subprocess.run(["bash", "-c", NODE, "doctor", DOCTOR, self.dir, *args], env=env, text=True, capture_output=True)

    def test_a_kernel_that_waits_for_a_reboot_is_a_warning(self):
        installed = ["6.8.0-9-generic", "6.8.0-10-generic"]
        ran = self.doctor(installed=installed)
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        warning = ran.stdout[ran.stdout.index("   warn  "):]
        self.assertIn("the newest installed kernel is the one running", warning.splitlines()[0])
        self.assertIn("reboot into it", warning.splitlines()[1])
        self.assertNotIn("FAIL", ran.stdout)
        self.assertEqual(ran.stdout.splitlines()[-1], "No check failed; 1 warning(s).")

        report = json.loads(self.doctor("--json", installed=installed).stdout)
        self.assertTrue(report["ok"])
        said = [check for check in report["checks"] if not check["ok"]]
        self.assertEqual([(check["check"], check["warning"]) for check in said], [("the newest installed kernel is the one running", True)])
        self.assertIn("reboot into it", said[0]["fix"])

    def test_the_newest_kernel_running_is_ok(self):
        ran = self.doctor(installed=["6.8.0-9-generic", "6.8.0-8-generic"])
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertIn("   ok    the newest installed kernel is the one running\n", ran.stdout)
        self.assertEqual(ran.stdout.splitlines()[-1], "Every check passed.")
        report = json.loads(self.doctor("--json", installed=["6.8.0-9-generic"]).stdout)
        self.assertTrue(report["ok"] and all(check["ok"] and "warning" not in check for check in report["checks"]))

    def test_a_failed_check_fails_with_or_without_the_warning(self):
        for installed in (["6.8.0-9-generic"], ["6.8.0-9-generic", "6.8.0-10-generic"]):
            ran = self.doctor(installed=installed, others_pass=False)
            self.assertEqual(ran.returncode, 1, ran.stdout + ran.stderr)
            self.assertRegex(ran.stdout.splitlines()[-1], r"^\d+ check\(s\) failed")
            self.assertFalse(json.loads(self.doctor("--json", installed=installed, others_pass=False).stdout)["ok"])

    def test_a_node_checks_its_resume_helper_and_says_how_to_start_it(self):
        report = json.loads(self.doctor("--json", installed=["6.8.0-9-generic"], others_pass=False).stdout)
        helper = [check for check in report["checks"] if check["check"] == "ortam-resume@ortam_vg is enabled and running"]
        self.assertEqual(len(helper), 1, report["checks"])
        self.assertIn("systemctl enable --now ortam-resume@ortam_vg.service", helper[0]["fix"])

    def test_a_missing_udev_rule_fails_unless_an_upgrade_finds_release_0_1_0s(self):
        rule = f"{self.dir}/udev/59-ortam-ortam_vg.rules keeps udev off the node's volumes"
        os.makedirs(os.path.join(self.dir, "udev"))

        def checked(**extra):
            # `check` here records every check as failed: what matters is whether the rule's is one.
            report = json.loads(self.doctor("--json", installed=["6.8.0-9-generic"], others_pass=False, **extra).stdout)
            return [check for check in report["checks"] if check["check"] == rule]

        # Neither file: the check, which fails without the rule, also before an upgrade.
        for extra in ({}, {"OLD_UDEV_RULE_WARNS": "1"}):
            self.assertEqual([c.get("warning", False) for c in checked(**extra)], [False], extra)
        # Release 0.1.0's file alone: the check for ortam-doctor and setup.sh node, where the node
        # has a storage fault without the rule; before an upgrade, a warning that it writes the rule.
        old = os.path.join(self.dir, "udev/12-ortam-ortam_vg.rules")
        open(old, "w").close()
        self.assertEqual([c.get("warning", False) for c in checked()], [False])
        [warning] = checked(OLD_UDEV_RULE_WARNS="1")
        self.assertTrue(warning["warning"], warning)
        self.assertIn("12-ortam-ortam_vg.rules is there instead", warning["detail"])
        self.assertIn("sudo deploy/setup.sh upgrade", warning["fix"])
        # The new rule in place: the check again, which passes with it.
        subprocess.run(["bash", "-c", '. "$1"; VG=ortam_vg; udev_rule ortam_vg >"$2"', "-", DOCTOR,
                        os.path.join(self.dir, "udev/59-ortam-ortam_vg.rules")], check=True)
        self.assertEqual([c.get("warning", False) for c in checked(OLD_UDEV_RULE_WARNS="1")], [False])


# doctor.sh's facts, with the files they read put elsewhere: fact <function> <variable=path>...
FACT = """
set -uo pipefail
. "$1"
fact=$2
shift 2
for setting in "$@"; do printf -v "${setting%%=*}" %s "${setting#*=}"; done
"$fact"
"""


class HostFacts(unittest.TestCase):
    def setUp(self):
        dir = tempfile.TemporaryDirectory()
        self.addCleanup(dir.cleanup)
        self.dir = dir.name

    def file(self, name, text):
        path = os.path.join(self.dir, name)
        with open(path, "w") as f:
            f.write(text)
        return path

    def holds(self, fact, **paths):
        settings = [f"{name}={path}" for name, path in paths.items()]
        return subprocess.run(["bash", "-c", FACT, "fact", DOCTOR, fact, *settings], capture_output=True).returncode == 0

    def test_swap_in_use_fails_and_none_passes(self):
        header = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
        self.assertTrue(self.holds("no_swap", SWAPS=self.file("none", header)))
        self.assertFalse(self.holds("no_swap", SWAPS=self.file("one", header + "/swap.img  file  8388604  0  -2\n")))
        self.assertFalse(self.holds("no_swap", SWAPS=os.path.join(self.dir, "unreadable")))

    def test_a_kernel_without_btf_fails(self):
        self.assertTrue(self.holds("kernel_has_btf", KERNEL_BTF=self.file("vmlinux", "\x9f\xeb\x01\x00")))
        self.assertFalse(self.holds("kernel_has_btf", KERNEL_BTF=self.file("empty", "")))
        self.assertFalse(self.holds("kernel_has_btf", KERNEL_BTF=os.path.join(self.dir, "missing")))

    def counts_io(self, volumes):
        """volumes_count_io over volumes of (name, minor or None when gone before it is looked
        at, iostats or None when its sysfs entry cannot be read, still there at the end)."""
        dm = os.path.join(self.dir, "dm")
        sys_block = os.path.join(self.dir, "sys-block")
        shutil.rmtree(dm, ignore_errors=True)
        shutil.rmtree(sys_block, ignore_errors=True)
        os.makedirs(dm)
        # The first listing has every volume; a later one those still there.
        listing = later = ""
        for name, minor, iostats, there in volumes:
            listing += f"{name}\t(252:{minor or 0})\n"
            later += f"{name}\t(252:{minor or 0})\n" if there else ""
            if minor is not None:
                self.file(f"dm/minor-{name}", f"  {minor}\n")
                if iostats is not None:
                    os.makedirs(os.path.join(sys_block, f"dm-{minor}", "queue"))
                    self.file(f"sys-block/dm-{minor}/queue/iostats", f"{iostats}\n")
        self.file("dm/ls", listing)
        self.file("dm/ls-later", later)
        stub = self.file("dmsetup", f"""#!/bin/sh
case "$1" in
    ls) if [ -e {dm}/listed ]; then cat {dm}/ls-later; else touch {dm}/listed; cat {dm}/ls; fi ;;
    info) eval "name=\\${{$#}}"
          cat "{dm}/minor-$name" 2>/dev/null || {{ echo "Device does not exist." >&2; exit 1; }} ;;
esac
""")
        os.chmod(stub, stat.S_IRWXU)
        env = {**os.environ, "PATH": f"{self.dir}:{os.environ['PATH']}"}
        settings = [f"SYS_BLOCK={sys_block}", "VG=ortam_vg"]
        return subprocess.run(["bash", "-c", FACT, "fact", DOCTOR, "volumes_count_io", *settings], env=env, capture_output=True).returncode == 0

    def test_a_volume_removed_while_the_io_check_looks_is_gone_not_uncounted(self):
        counted = ("ortam_vg-a", 1, 1, True)
        self.assertTrue(self.counts_io([counted, ("other_vg-x", 9, 0, True)]))
        # Removed by a wipe after the listing: before its number was asked, or after.
        self.assertTrue(self.counts_io([("ortam_vg-trash_0123456789abcdef", None, None, False), counted]))
        self.assertTrue(self.counts_io([("ortam_vg-trash_0123456789abcdef", 2, None, False), counted]))
        # Still there: not counted, or not readable, is a fault.
        self.assertFalse(self.counts_io([counted, ("ortam_vg-b", 2, 0, True)]))
        self.assertFalse(self.counts_io([("ortam_vg-b", 2, None, True), counted]))
        self.assertFalse(self.counts_io([counted, ("ortam_vg-b", None, None, True)]), "its number cannot be asked, and it is there")
        # Still there at the head of a long listing (one that fills a pipe).
        others = [(f"other_vg-volume-{i:05}", None, None, True) for i in range(5000)]
        self.assertFalse(self.counts_io([("ortam_vg-b", 2, 0, True)] + others), "at the head of a long listing")

    def test_every_server_is_checked_for_both(self):
        report = json.loads(self.runner().doctor("--json", installed=["6.8.0-9-generic"], others_pass=False).stdout)
        checks = [check["check"] for check in report["checks"]]
        self.assertIn("kernel 6.8.0-9-generic has BTF type information (/sys/kernel/btf/vmlinux)", checks)
        self.assertIn("no swap is in use (swapon --show prints nothing)", checks)

    def runner(self):
        runner = NewestKernel()
        runner.setUp()
        self.addCleanup(runner.doCleanups)
        return runner


# doctor_main on a machine of the test's, as root, saying whether it ran the release checks.
GATE = """
set -uo pipefail
. "$1"
NODE_ENV=$2/node.env CONTROL_ENV=$2/control.env BIN=$2/bin INSTALLED=$2/installed IDENTITY_DIR=$2/identity UNIT_DIR=$2/units RUNTIME_UNIT_DIR=$2/run-units
node_checks() { :; }
control_checks() { :; }
release_checks() { echo "release checks ran"; }
doctor_main
"""


class ReleaseGate(unittest.TestCase):
    def doctor(self, files):
        with tempfile.TemporaryDirectory() as dir:
            os.makedirs(os.path.join(dir, "bin"))
            for name in files:
                os.makedirs(os.path.dirname(os.path.join(dir, name)), exist_ok=True)
                open(os.path.join(dir, name), "w").close()
            # A unit is enabled when the test leaves enabled/<unit>; none runs.
            for name, body in (("id", "echo 0"), ("hostname", "echo server"),
                               ("systemctl", f'case $1 in is-enabled) if [ -e {dir}/enabled/$2 ]; then echo enabled; else echo disabled; exit 1; fi ;; show) echo inactive ;; esac')):
                path = os.path.join(dir, name)
                with open(path, "w") as f:
                    f.write(f"#!/bin/sh\n{body}\n")
                os.chmod(path, stat.S_IRWXU)
            env = {**os.environ, "PATH": f"{dir}:{os.environ['PATH']}"}
            return subprocess.run(["bash", "-c", GATE, "doctor", DOCTOR, dir], env=env, text=True, capture_output=True).stdout

    def test_the_release_checks_run_whenever_anything_of_ortam_is_there(self):
        # A part's settings, the record alone (a first setup that stopped early), a program alone,
        # a part's service enabled, the node's identity.
        for files in (["node.env"], ["control.env"], ["installed"], ["bin/ortam"], ["bin/ortam-node"],
                      ["enabled/ortam-ssh.service"], ["identity/identity.pem"]):
            self.assertIn("release checks ran", self.doctor(files), files)
        self.assertNotIn("release checks ran", self.doctor([]))


# release_checks on a machine of the test's (its record, settings, programs, units, /proc and the
# node's identity, below $2), as JSON lines.
RELEASE = """
set -uo pipefail
. "$1"
D=$2
INSTALLED=$D/installed CONTROL_ENV=$D/control.env NODE_ENV=$D/node.env BIN=$D/bin PROC=$D/proc IDENTITY_DIR=$D/identity UNIT_DIR=$D/units RUNTIME_UNIT_DIR=$D/run-units VG=ortam_vg OUTPUT=json
release_checks
printf '%s\\n' "${JSON_LINES[@]}"
"""

# A running service's process: its pid, and the program it runs.
SERVICES = {"ortam-control.service": (40, "ortam-control"), "ortam-resume@ortam_vg.service": (41, "ortam-resume"),
            "ortam-node.service": (42, "ortam-node"), "ortam-ssh.service": (43, "ortam-ssh")}


class Release(unittest.TestCase):
    """ortam-doctor's checks of this machine's release: its record, its files, and its parts."""

    FIX = "see docs/operations/upgrade.md, When ortam-doctor finds a release that does not match"

    def setUp(self):
        dir = tempfile.TemporaryDirectory()
        self.addCleanup(dir.cleanup)
        self.dir = dir.name
        self.files = [self.file(f"bin/{program}", f"the {program}") for _, program in SERVICES.values()]
        self.files.append(self.file("units/ortam-node.service", "its unit"))
        # A template without an [Install] section: its instances are "static".
        self.files.append(self.file("units/ortam-backup@.service", "[Service]\nType=oneshot\n"))
        for name in ("control.env", "node.env"):
            self.file(name, "")
        for pid, program in SERVICES.values():
            self.file(f"proc/{pid}/exe", f"the {program}")
        self.write_record("control node")
        # A unit runs when the test leaves running/<unit> (every service, here), starts when it
        # leaves activating/<unit>, is enabled when it leaves enabled/<unit>; its reload is due
        # when it leaves reload-due/<unit>.
        pids = " ".join(f"{unit}) echo {pid} ;;" for unit, (pid, _) in SERVICES.items())
        stub = self.file("stubs/systemctl", f"""#!/bin/bash
case $1 in
    is-active) [ -e {self.dir}/running/$3 ] ;;
    is-enabled)
        unit=${{!#}} file=${{!#}}
        case $file in *@*.*) file=${{file%%@*}}@.${{file##*.}} ;; esac
        if [ -e {self.dir}/enabled/$unit ]; then state=enabled
        elif [ -e {self.dir}/units/$file ] && ! grep -q '^\\[Install\\]' {self.dir}/units/$file; then state=static
        else echo disabled; exit 1; fi
        [ "$2" = -q ] || echo $state ;;
    list-units)
        case " $* " in *" --no-legend "*) ;; *) echo "UNIT LOAD ACTIVE SUB DESCRIPTION" ;; esac
        states=$(printf '%s\\n' "$@" | sed -n 's/^--state=//p' | tr , ' ')
        for state in active activating; do
            [[ " $states " == *" $state "* ]] || continue
            dir=running; [ $state = active ] || dir=activating
            for f in {self.dir}/$dir/${{!#}}; do [ ! -e "$f" ] || echo "${{f##*/}} loaded $state running"; done
        done ;;
    show)
        case $3 in
            MainPID) case $5 in {pids} esac ;;
            ActiveState)
                if [ -e {self.dir}/activating/$5 ]; then echo activating
                elif [ -e {self.dir}/running/$5 ]; then echo active
                else echo inactive; fi ;;
            *) if [ -e {self.dir}/reload-due/$5 ]; then echo yes; else echo no; fi ;;
        esac ;;
esac
""")
        for unit in SERVICES:
            self.file(f"running/{unit}", "")
        os.chmod(stub, stat.S_IRWXU)

    def write_record(self, parts):
        self.file("installed", f"# Written by setup\nrelease=abc\nversion=0.1.0\nparts={parts}\n" + "".join(
            f"{self.sha256(p)}  {p}\n" for p in self.files) + "end\n")

    @staticmethod
    def sha256(path):
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()

    def file(self, name, text):
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        return path

    def checks(self):
        env = {**os.environ, "PATH": f"{self.dir}/stubs:{os.environ['PATH']}"}
        ran = subprocess.run(["bash", "-c", RELEASE, "release", DOCTOR, self.dir], env=env, text=True, capture_output=True)
        self.assertEqual(ran.stderr, "")
        return {c["check"]: c for c in (json.loads(line) for line in ran.stdout.splitlines())}

    def failed(self):
        return {name: c.get("fix") for name, c in self.checks().items() if not c["ok"]}

    def test_a_machine_as_installed_passes_every_check_of_each_part(self):
        checks = self.checks()
        self.assertTrue(all(c["ok"] for c in checks.values()), checks)
        self.assertIn(f"every file of release abc (version 0.1.0) is as installed ({self.dir}/installed)", checks)
        self.assertIn("systemd runs ortam-control.service ortam-backup-full.timer ortam-backup@full.service as their files are (no daemon-reload is due)", checks)
        self.assertIn("systemd runs ortam-resume@ortam_vg.service ortam-node.service ortam-ssh.service ortam-vm.slice as their files are (no daemon-reload is due)", checks)
        for unit, (_, program) in SERVICES.items():
            self.assertIn(f"{unit} runs {self.dir}/bin/{program} of release abc (version 0.1.0), as installed", checks)

    def test_a_changed_or_missing_file_fails_and_names_it(self):
        self.file("units/ortam-node.service", "edited")
        os.remove(f"{self.dir}/bin/ortam-ssh")
        files = self.checks()[f"every file of release abc (version 0.1.0) is as installed ({self.dir}/installed)"]
        self.assertFalse(files["ok"])
        self.assertEqual(files["detail"], f"changed since: {self.dir}/units/ortam-node.service; missing: {self.dir}/bin/ortam-ssh")
        self.assertEqual(files["fix"], self.FIX)

    def test_a_program_that_runs_another_build_fails(self):
        self.file("proc/42/exe", "the node of the release before")
        self.assertEqual(self.failed(), {f"ortam-node.service runs {self.dir}/bin/ortam-node of release abc (version 0.1.0), as installed": self.FIX})

    def test_a_unit_file_not_loaded_fails(self):
        self.file("reload-due/ortam-vm.slice", "")
        self.assertEqual(list(self.failed()), ["systemd runs ortam-resume@ortam_vg.service ortam-node.service ortam-ssh.service ortam-vm.slice as their files are (no daemon-reload is due)"])

    def test_no_record_or_one_cut_short_fails_alone(self):
        with open(f"{self.dir}/installed") as f:
            whole = f.read()
        for record in (None, "", whole[:whole.index("end")], whole.replace("parts=control node\n", ""), whole.replace("release=abc\n", "")):
            if record is None:
                os.remove(f"{self.dir}/installed")
            else:
                self.file("installed", record)
            checks = self.checks()
            self.assertEqual(len(checks), 1, (record, checks))
            (only,) = checks.values()
            self.assertEqual((only["ok"], only["fix"]), (False, self.FIX))

    def test_each_part_set_up_and_finished_or_neither(self):
        # Set up, not finished.
        self.write_record("control")
        self.assertEqual(list(self.failed()), ["the setup of node finished (the record's parts: control)"])
        # Finished, its settings gone.
        self.write_record("control node")
        os.remove(f"{self.dir}/control.env")
        self.assertEqual(list(self.failed()), ["the settings of control exist, as its setup finished"])
        # Neither set up nor finished, and traces of it: its service enabled, running or starting
        # again after a crash; a resume of a group running; the node's identity.
        self.write_record("node")
        self.assertEqual(list(self.failed()), ["nothing of control is enabled, running or enrolled without its settings"])
        os.remove(f"{self.dir}/running/ortam-control.service")
        for trace in ("enabled/ortam-control.service", "activating/ortam-control.service"):
            self.file(trace, "")
            self.assertEqual(list(self.failed()), ["nothing of control is enabled, running or enrolled without its settings"], trace)
            os.remove(f"{self.dir}/{trace}")
        self.assertEqual(self.failed(), {})
        for unit in ("ortam-node.service", "ortam-ssh.service"):
            os.remove(f"{self.dir}/running/{unit}")
        os.remove(f"{self.dir}/node.env")
        self.write_record("")
        self.assertEqual(list(self.failed()), ["the setup of a part finished on this machine (its files are release abc (version 0.1.0))",
                                               "nothing of node is enabled, running or enrolled without its settings"])
        os.remove(f"{self.dir}/running/ortam-resume@ortam_vg.service")
        self.write_record("")
        self.file("identity/identity.pem", "a certificate")
        self.assertEqual(list(self.failed()), ["the setup of a part finished on this machine (its files are release abc (version 0.1.0))",
                                               "nothing of node is enabled, running or enrolled without its settings"])


# Control's own check, as ortam-doctor reads it: ortam-control (a stub runuser) prints report.json.
SELF_CHECK = """
set -uo pipefail
. "$1"
CONTROL_ENV=$2/control.env
OUTPUT=${3:-human}
control_self_check
[ "$OUTPUT" != json ] || printf '%s\\n' "${JSON_LINES[@]}"
echo "failed=$FAILED warned=$WARNED"
"""


# The checks control_checks makes, one line each: check or warn_unless, and the fact's function.
WIRING = """
. "$1"
check() { shift 2; echo "check $*"; }
warn_unless() { shift 2; echo "warn_unless $*"; }
control_self_check() { :; }
control_checks
"""


class ControlChecks(unittest.TestCase):
    def setUp(self):
        dir = tempfile.TemporaryDirectory()
        self.addCleanup(dir.cleanup)
        self.dir = dir.name

    def file(self, name, text):
        path = os.path.join(self.dir, name)
        with open(path, "w") as f:
            f.write(text)
        return path

    def pgbackrest(self, **current):
        """pgBackRest, as doctor asks it: `pgbackrest --stanza=ortam help backup <option>` says
        `current: <value>` of each option set (the values are the test's)."""
        os.makedirs(os.path.join(self.dir, "stubs", "current"), exist_ok=True)
        shutil.rmtree(os.path.join(self.dir, "stubs", "current"))
        os.makedirs(os.path.join(self.dir, "stubs", "current"))
        # The same for both commands, unless an option names its command (archive_push__...).
        for option, value in current.items():
            commands, option = (["archive-push"], option.split("__")[1]) if "__" in option else (["backup", "archive-push"], option)
            for command in commands:
                os.makedirs(os.path.join(self.dir, "stubs", "current", command), exist_ok=True)
                self.file(f"stubs/current/{command}/{option.replace('_', '-')}", f"{value}\n")
        stub = self.file("stubs/pgbackrest", f"""#!/bin/sh
[ "$1 $2" = "--stanza=ortam help" ] || exit 2
echo "pgBackRest 2.50 - '$3' command - '$4' option help"
[ ! -f "{self.dir}/stubs/current/$3/$4" ] || echo "current: $(cat "{self.dir}/stubs/current/$3/$4")"
""")
        os.chmod(stub, stat.S_IRWXU)
        # As postgres, with an environment of PATH alone.
        runuser = self.file("stubs/runuser", '#!/bin/sh\n[ "$1 $2 $3 $4 $5" = "-u postgres -- env -i" ] || exit 2\nshift 3; exec "$@"\n')
        os.chmod(runuser, stat.S_IRWXU)

    def fact(self, fact, **settings):
        # The caller's environment does not stand in for what control.env lacks.
        env = {**os.environ, "PATH": f"{self.dir}/stubs:{os.environ['PATH']}",
               "ORTAM_S3_BUCKET": "elsewhere", "ORTAM_S3_ENDPOINT": "https://elsewhere.example.com"}
        given = [f"{name}={value}" for name, value in settings.items()]
        return subprocess.run(["bash", "-c", FACT, "fact", DOCTOR, fact, *given], env=env, capture_output=True).returncode == 0

    def own_bucket(self, args="", env="ORTAM_S3_ENDPOINT=https://fsn1.example.com\nORTAM_S3_BUCKET=sandboxes\n", **current):
        self.file("control.env", f"{env}ORTAM_CONTROL_ARGS=\"{args}\"\n")
        self.pgbackrest(**current)
        return self.fact("repository_in_own_bucket", CONTROL_ENV=f"{self.dir}/control.env")

    def test_the_backups_must_not_be_in_the_sandboxes_bucket(self):
        here = {"repo1_s3_endpoint": "fsn1.example.com"}
        self.assertTrue(self.own_bucket(repo1_s3_bucket="backups", **here))
        self.assertTrue(self.own_bucket(repo1_s3_bucket="sandboxes", repo1_s3_endpoint="nbg1.example.com"), "another endpoint")
        for endpoint, bucket in (("fsn1.example.com", "sandboxes"), ("https://FSN1.example.com/", "sandboxes"), ("fsn1.example.com", "Sandboxes")):
            self.assertFalse(self.own_bucket(repo1_s3_bucket=bucket, repo1_s3_endpoint=endpoint), (endpoint, bucket))
        self.assertFalse(self.own_bucket(), "no bucket at all")
        # The WAL archive's own setting counts too.
        self.assertFalse(self.own_bucket(repo1_s3_bucket="backups", archive_push__repo1_s3_bucket="sandboxes", **here))
        self.assertFalse(self.own_bucket(repo1_s3_bucket="backups"), "no endpoint")
        # Control's own options come before its environment.
        self.assertFalse(self.own_bucket(args="--listen 0.0.0.0:8443 --s3-bucket backups", repo1_s3_bucket="backups", **here))
        self.assertFalse(self.own_bucket(args="--s3-endpoint=https://nbg1.example.com", repo1_s3_bucket="sandboxes", repo1_s3_endpoint="nbg1.example.com"))
        self.assertFalse(self.own_bucket(args="--listen 0.0.0.0:8443\n--s3-bucket backups", repo1_s3_bucket="backups", **here))
        # Control's side unknown: not proven apart.
        self.assertFalse(self.own_bucket(env="ORTAM_S3_BUCKET=sandboxes\n", repo1_s3_bucket="backups", **here))
        self.assertFalse(self.own_bucket(env="ORTAM_S3_ENDPOINT=https://fsn1.example.com\n", repo1_s3_bucket="backups", **here))
        # pgBackRest connects to its storage host and port: they are part of the endpoint.
        internal = "ORTAM_S3_ENDPOINT=https://s3.internal:9000\nORTAM_S3_BUCKET=sandboxes\n"
        for endpoint, port in (("s3.internal", "9000"), ("https://s3.internal/", "9000"), ("s3.internal:9000", "9000"), ("s3.internal:1", "9000")):
            self.assertFalse(self.own_bucket(env=internal, repo1_s3_bucket="sandboxes", repo1_s3_endpoint=endpoint, repo1_storage_port=port), endpoint)
        self.assertTrue(self.own_bucket(env=internal, repo1_s3_bucket="sandboxes", repo1_s3_endpoint="s3.internal", repo1_storage_port="9001"))
        self.assertFalse(self.own_bucket(env=internal, repo1_s3_bucket="sandboxes", repo1_s3_endpoint="s3.example.com",
                                         repo1_storage_host="s3.internal", repo1_storage_port="9000"))
        self.assertFalse(self.own_bucket(env="ORTAM_S3_ENDPOINT=https://s3.internal\nORTAM_S3_BUCKET=sandboxes\n",
                                         repo1_s3_bucket="sandboxes", repo1_s3_endpoint="s3.internal:443", repo1_storage_port="443"))
        # An IPv6 address, in brackets or not.
        v6 = "ORTAM_S3_ENDPOINT=https://[2001:db8::1]:9000\nORTAM_S3_BUCKET=sandboxes\n"
        for endpoint in ("[2001:db8::1]", "2001:db8::1"):
            self.assertFalse(self.own_bucket(env=v6, repo1_s3_bucket="sandboxes", repo1_s3_endpoint=endpoint, repo1_storage_port="9000"), endpoint)
            self.assertTrue(self.own_bucket(env=v6, repo1_s3_bucket="sandboxes", repo1_s3_endpoint=endpoint, repo1_storage_port="9001"), endpoint)

    def test_control_s_internal_listener_on_every_address_of_a_machine_with_two_is_a_warning(self):
        # `ip -4 -o addr show scope global`, for the addresses in the test's file.
        os.makedirs(os.path.join(self.dir, "stubs"), exist_ok=True)
        ip = self.file("stubs/ip", f"""#!/bin/sh
[ "$*" = "-4 -o addr show scope global" ] || exit 2
n=1; while read -r a dev; do echo "$n: $dev    inet $a/24 scope global $dev"; n=$((n + 1)); done <"{self.dir}/addresses"
""")
        os.chmod(ip, stat.S_IRWXU)

        def bound(args, addresses, accepted=""):
            self.file("addresses", addresses)
            self.file("control.env", f"ORTAM_INTERNAL_ADDRESS={accepted}\nORTAM_CONTROL_ARGS=\"--listen 0.0.0.0:8443 {args}\"\n")
            return self.fact("internal_listener_bound", CONTROL_ENV=f"{self.dir}/control.env")

        two = "192.0.2.10 eth0\n10.0.0.5 eth1\n"
        self.assertFalse(bound("--internal-listen 0.0.0.0:8081", two))
        self.assertFalse(bound("--internal-listen=0.0.0.0:8081", two))
        self.assertFalse(bound('--internal-listen \\"0.0.0.0:8081\\"', two), "quoted, as systemd takes it")
        self.assertTrue(bound("--internal-listen 10.0.0.5:8081", two))
        self.assertTrue(bound("", two), "Control's default, loopback")
        self.assertTrue(bound("--internal-listen 0.0.0.0:8081", two, accepted="0.0.0.0"), "every address, as setup was told")
        # Its own setting only: not one of the caller's, when control.env has none.
        self.file("addresses", two)
        self.file("control.env", "ORTAM_CONTROL_ARGS=\"--internal-listen 0.0.0.0:8081\"\n")
        self.assertFalse(self.fact("internal_listener_bound", CONTROL_ENV=f"{self.dir}/control.env", ORTAM_INTERNAL_ADDRESS="0.0.0.0"))
        # One address, and a Sandbox's interface's, which goes with its VM.
        self.assertTrue(bound("--internal-listen 0.0.0.0:8081", "192.0.2.10 eth0\n10.200.2.169 otap170\n"))
        # An address of scope global on loopback is not reached from other machines either.
        self.assertTrue(bound("--internal-listen 0.0.0.0:8081", "192.0.2.10 eth0\n192.0.2.99 lo\n"))
        # ip that fails says nothing about the addresses: not a pass.
        self.file("stubs/ip", "#!/bin/sh\nexit 1\n")
        self.assertFalse(bound("--internal-listen 0.0.0.0:8081", two))
        listed = subprocess.run(["bash", "-c", WIRING, "doctor", DOCTOR], capture_output=True, text=True)
        self.assertIn("warn_unless internal_listener_bound\n", listed.stdout, listed.stderr)

    def test_the_repository_is_off_the_server_and_keeps_a_week(self):
        self.pgbackrest(repo1_type="s3")
        self.assertTrue(self.fact("repository_off_server"))
        for kind in ("posix", None):
            self.pgbackrest(**({"repo1_type": kind} if kind else {}))
            self.assertFalse(self.fact("repository_off_server"), kind)
        for kept, holds in (("7", True), ("14", True), ("2", False), (None, False)):
            self.pgbackrest(**({"repo1_retention_full": kept} if kept else {}))
            self.assertEqual(self.fact("repository_keeps_a_week"), holds, kept)

    def test_control_checks_the_backups_bucket_and_retention(self):
        listed = subprocess.run(["bash", "-c", WIRING, "doctor", DOCTOR], capture_output=True, text=True)
        self.assertIn("check repository_in_own_bucket\n", listed.stdout, listed.stderr)
        self.assertIn("warn_unless repository_keeps_a_week\n", listed.stdout)
        self.assertIn("check repository_off_server\n", listed.stdout)
        self.assertIn("check unit_runs ortam-backup-full.timer\n", listed.stdout)
        self.assertNotIn("diff", listed.stdout)

    def self_check(self, checks, output="human"):
        self.file("control.env", "ORTAM_CONTROL_ARGS=\n")
        os.makedirs(os.path.join(self.dir, "stubs"), exist_ok=True)
        self.file("report.json", json.dumps({"checks": checks}))
        runuser = self.file("stubs/runuser", f"#!/bin/sh\ncat {self.dir}/report.json\n")
        os.chmod(runuser, stat.S_IRWXU)
        env = {**os.environ, "PATH": f"{self.dir}/stubs:{os.environ['PATH']}"}
        return subprocess.run(["bash", "-c", SELF_CHECK, "doctor", DOCTOR, self.dir, output], env=env, text=True, capture_output=True)

    def test_a_warning_of_control_is_a_warning_with_its_detail(self):
        checks = [
            {"name": "database", "ok": True, "detail": "reachable"},
            {"name": "bucket", "ok": False, "warning": True, "detail": "41 objects of 50 (82%)", "fix": "make room"},
            {"name": "backup", "ok": False, "detail": "no backup was ever reported", "fix": "take one"},
        ]
        ran = self.self_check(checks)
        self.assertEqual(ran.stdout.splitlines()[-1], "failed=1 warned=1", ran.stdout + ran.stderr)
        self.assertIn("   warn  not so: Control: bucket\n         41 objects of 50 (82%)\n         fix: make room\n", ran.stdout)
        self.assertIn("   FAIL  Control: backup\n", ran.stdout)
        lines = [json.loads(line) for line in self.self_check(checks, "json").stdout.splitlines()[:-1]]
        self.assertEqual(lines[1], {"check": "Control: bucket", "ok": False, "warning": True, "detail": "41 objects of 50 (82%)", "fix": "make room"})
        self.assertNotIn("warning", lines[2])


if __name__ == "__main__":
    unittest.main()
