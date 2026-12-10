"""python3 -m unittest discover -s deploy"""
import os
import stat
import subprocess
import tempfile
import unittest

DEPLOY = os.path.dirname(os.path.abspath(__file__))

# host-prepare.sh's swap step, with /proc/swaps, /proc/meminfo and the commands it runs the test's:
# systemctl and swapoff record each call in $DIR/calls.
SWAP_OFF = """
set -euo pipefail
shopt -s inherit_errexit
. "$DEPLOY/host-prepare.sh"
SWAPS=$DIR/swaps MEMINFO=$DIR/meminfo
swap_off
"""

SYSTEMCTL = """#!/bin/sh
echo "systemctl $*" >>"$DIR/calls"
case "$1" in
    # As systemd: the state, and a status other than 0 for a masked unit.
    is-enabled) cat "$DIR/swap.target"; [ "$(cat "$DIR/swap.target")" != masked ] ;;
    mask) [ ! -e "$DIR/mask-fails" ] ;;
esac
"""

HEADER = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"


class SwapOff(unittest.TestCase):
    def setUp(self):
        dir = tempfile.TemporaryDirectory()
        self.addCleanup(dir.cleanup)
        self.dir = dir.name
        self.write("stubs/systemctl", SYSTEMCTL, 0o755)
        self.write("stubs/swapoff", '#!/bin/sh\necho "swapoff $*" >>"$DIR/calls"\n', 0o755)
        # It runs as root.
        self.write("stubs/id", "#!/bin/sh\necho 0\n", 0o755)
        self.write("swap.target", "enabled\n")

    def write(self, name, text, mode=0o644):
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, mode)

    def swap_off(self, used_kib, available_kib):
        """swap_off with <used_kib> of swap in use (None: no swap on) and <available_kib> of memory available."""
        self.write("swaps", HEADER + (f"/swap.img\tfile\t8388604\t{used_kib}\t-2\n" if used_kib is not None else ""))
        self.write("meminfo", f"MemTotal: 16000000 kB\nMemAvailable: {available_kib} kB\nSwapTotal: 8388604 kB\nSwapFree: {8388604 - (used_kib or 0)} kB\n")
        env = {**os.environ, "DIR": self.dir, "DEPLOY": DEPLOY, "PATH": f"{self.dir}/stubs:{os.environ['PATH']}"}
        # $0 names a file next to host-prepare.sh, so that it finds doctor.sh, and is not
        # host-prepare.sh, so that sourcing it runs nothing.
        ran = subprocess.run(["bash", "-c", SWAP_OFF, f"{DEPLOY}/test"], env=env, text=True, capture_output=True)
        calls = os.path.join(self.dir, "calls")
        with open(calls) as f:
            ran.calls = f.read().splitlines()
        os.remove(calls)
        return ran

    def test_masks_swap_target_once(self):
        ran = self.swap_off(None, 8000000)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertEqual(ran.calls, ["systemctl is-enabled swap.target", "systemctl mask -q swap.target"])
        self.assertIn("masked swap.target", ran.stdout)
        self.write("swap.target", "masked\n")
        ran = self.swap_off(None, 8000000)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertEqual(ran.calls, ["systemctl is-enabled swap.target"])
        # Swap on but nothing in it, as on a fresh Ubuntu: switched off all the same.
        ran = self.swap_off(0, 8000000)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertEqual(ran.calls[-1], "swapoff -a")

    def test_swap_in_use_goes_off_only_with_1_gib_of_memory_left(self):
        self.write("swap.target", "masked\n")
        # 512 MiB in use, 1.5 GiB available: exactly 1 GiB left.
        ran = self.swap_off(524288, 1572864)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertEqual(ran.calls[-1], "swapoff -a")
        self.assertIn("switched swap off", ran.stdout)
        # One KiB more does not fit.
        ran = self.swap_off(524289, 1572864)
        self.assertEqual(ran.returncode, 1)
        self.assertNotIn("swapoff -a", ran.calls)
        self.assertIn("the swap in use (512 MiB) and 1 GiB more do not fit in the memory available (1536 MiB)", ran.stderr)
        # Counts of a million KiB and more, which awk prints as 2e+06 unless told otherwise.
        ran = self.swap_off(2000000, 4000000)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertEqual(ran.calls[-1], "swapoff -a")
        ran = self.swap_off(3500000, 4000000)
        self.assertEqual(ran.returncode, 1)
        self.assertIn("the swap in use (3417 MiB) and 1 GiB more do not fit in the memory available (3906 MiB)", ran.stderr)

    def test_a_mask_that_fails_says_where_to_look(self):
        self.write("mask-fails", "")
        ran = self.swap_off(None, 8000000)
        self.assertEqual(ran.returncode, 1)
        self.assertIn("cannot mask swap.target: if /etc/systemd/system/swap.target is a file of its own", ran.stderr)


# host-prepare.sh's checks and summary, with doctor.sh's host checks the test's: they record the
# OLD_UDEV_RULE_WARNS they were given and, with $WARN, one warning.
CHECKS = """
set -euo pipefail
shopt -s inherit_errexit
check_only=$1 lab=$2
set --
. "$DEPLOY/host-prepare.sh"
CHECK_ONLY=$check_only LAB=$lab
host_checks() { echo "OLD_UDEV_RULE_WARNS=${OLD_UDEV_RULE_WARNS:-0}"; [ -z "${WARN:-}" ] || record_warning "a warning" "" "a fix"; }
check() { :; }
checks
summary
"""


class Checks(unittest.TestCase):
    def setUp(self):
        dir = tempfile.TemporaryDirectory()
        self.addCleanup(dir.cleanup)
        self.dir = dir.name
        os.makedirs(os.path.join(self.dir, "stubs"))
        with open(os.path.join(self.dir, "stubs/id"), "w") as f:
            f.write("#!/bin/sh\necho 0\n")
        os.chmod(os.path.join(self.dir, "stubs/id"), stat.S_IRWXU)

    def checks(self, check_only, lab, **env):
        env = {**os.environ, "DEPLOY": DEPLOY, "PATH": f"{self.dir}/stubs:{os.environ['PATH']}", **env}
        return subprocess.run(["bash", "-c", CHECKS, f"{DEPLOY}/test", str(check_only), str(lab)], env=env, text=True, capture_output=True)

    def test_release_0_1_0s_udev_rule_warns_only_in_a_servers_check(self):
        for check_only, lab, warns in ((1, 0, 1), (0, 0, 0), (1, 1, 0), (0, 1, 0)):
            ran = self.checks(check_only, lab)
            self.assertIn(f"OLD_UDEV_RULE_WARNS={warns}\n", ran.stdout, (check_only, lab, ran.stderr))

    def test_a_warning_is_no_pass_of_every_check(self):
        ran = self.checks(1, 0, WARN="1")
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertIn("No check failed; 1 warning(s).", ran.stdout)
        self.assertNotIn("Every check passed.", ran.stdout)
        self.assertIn("Every check passed.", self.checks(1, 0).stdout)


# host-prepare.sh's write_file <path> <mode> with stdin $CONTENT; then what it recorded as changed.
# sync records what it flushed; $FAIL_MV makes mv fail.
WRITE_FILE = """
set -euo pipefail
shopt -s inherit_errexit
path=$1 mode=$2
set --
. "$DEPLOY/host-prepare.sh"
if write_file "$path" "$mode" <<<"$CONTENT"; then echo "status=0"; else echo "status=1"; fi
printf 'changed=%s\\n' "${CHANGES[@]}"
"""


class WriteFile(unittest.TestCase):
    def setUp(self):
        dir = tempfile.TemporaryDirectory()
        self.addCleanup(dir.cleanup)
        self.dir = dir.name
        stubs = {
            "id": "echo 0",
            "sync": 'echo "sync $*" >>"$DIR/synced"',
            "mv": '[ -z "${FAIL_MV:-}" ] || exit 1; exec /bin/mv "$@"',
        }
        os.makedirs(os.path.join(self.dir, "stubs"))
        for name, body in stubs.items():
            with open(os.path.join(self.dir, "stubs", name), "w") as f:
                f.write(f"#!/bin/sh\n{body}\n")
            os.chmod(os.path.join(self.dir, "stubs", name), stat.S_IRWXU)
        self.path = os.path.join(self.dir, "etc/conf.d/ortam.conf")

    def write_file(self, content, mode="644", **env):
        env = {**os.environ, "DEPLOY": DEPLOY, "DIR": self.dir, "CONTENT": content, "PATH": f"{self.dir}/stubs:{os.environ['PATH']}", **env}
        return subprocess.run(["bash", "-c", WRITE_FILE, f"{DEPLOY}/test", self.path, mode], env=env, text=True, capture_output=True)

    def left(self):
        return sorted(name for name in os.listdir(os.path.dirname(self.path)) if name != "ortam.conf")

    def test_a_new_content_is_flushed_and_renamed_over_the_file(self):
        ran = self.write_file("one")
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertEqual(ran.stdout, f"   wrote {self.path}\nstatus=0\nchanged=wrote {self.path}\n")
        with open(self.path) as f:
            self.assertEqual(f.read(), "one\n")
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o644)
        # A reader that has the old file open reads all of it: the new one is another file.
        before = open(self.path)
        os.remove(os.path.join(self.dir, "synced"))
        ran = self.write_file("two", mode="755")
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertEqual(before.read(), "one\n")
        before.close()
        with open(self.path) as f:
            self.assertEqual(f.read(), "two\n")
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o755)
        # The temporary before the rename, then the directory after it.
        with open(os.path.join(self.dir, "synced")) as f:
            synced = f.read().split("\n")
        self.assertRegex(synced[0], rf"^sync {self.path}\.ortam-prepare\.[A-Za-z0-9]{{6}}$")
        self.assertEqual(synced[1:], [f"sync {os.path.dirname(self.path)}", ""])
        self.assertEqual(self.left(), [])

    def test_the_same_content_changes_nothing(self):
        self.write_file("one")
        ran = self.write_file("one")
        self.assertEqual(ran.stdout, "status=1\nchanged=\n")

    def test_a_write_that_fails_leaves_the_old_file_whole(self):
        self.write_file("one")
        ran = self.write_file("two", FAIL_MV="1")
        self.assertNotEqual(ran.returncode, 0)
        self.assertIn(f"cannot write {self.path}", ran.stderr)
        with open(self.path) as f:
            self.assertEqual(f.read(), "one\n")
        self.assertEqual(self.left(), [])

    def test_an_existing_directory_keeps_its_mode(self):
        os.makedirs(os.path.dirname(self.path))
        os.chmod(os.path.dirname(self.path), 0o750)
        self.assertEqual(self.write_file("one").returncode, 0)
        self.assertEqual(os.stat(os.path.dirname(self.path)).st_mode & 0o777, 0o750)

    def test_a_temporary_a_killed_run_left_is_removed(self):
        os.makedirs(os.path.dirname(self.path))
        with open(self.path + ".ortam-prepare.Ab12Cd", "w") as f:
            f.write("half")
        self.assertEqual(self.write_file("one").returncode, 0)
        self.assertEqual(self.left(), [])


if __name__ == "__main__":
    unittest.main()
