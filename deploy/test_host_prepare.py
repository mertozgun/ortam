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


if __name__ == "__main__":
    unittest.main()
