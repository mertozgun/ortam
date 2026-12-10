"""Starts Ortam's services for the harnesses the way an installation runs them: each in a systemd
unit that carries the settings of its unit file in `deploy/systemd/`. The harness chooses the
command line; who the service runs as and what it is kept from comes from the unit file, so a
run tests the files an installation uses.

`Unit` is used like a `subprocess.Popen`."""

import signal
import subprocess
import time
from pathlib import Path

UNIT_DIR = Path(__file__).resolve().parent.parent / "deploy/systemd"
# What a harness sets itself: the command line, where the settings come from, and that a
# service it stops stays stopped.
NOT_TAKEN = ("ExecStart", "EnvironmentFile", "Restart", "RestartSec", "Type")
# The account each harness service's files belong to, as its unit file says.
SSH_USER = "ortam-ssh"
CONTROL_USER = "ortam-control"


def unit_settings(unit_file: str) -> list[str]:
    """The `[Service]` settings of `deploy/systemd/<unit_file>` that a harness unit takes over."""
    settings, in_service, continued = [], False, False
    for raw in (UNIT_DIR / unit_file).read_text().splitlines():
        line = raw.strip()
        if continued:
            continued = line.endswith("\\")
            continue
        if line.startswith("["):
            in_service = line == "[Service]"
            continue
        if not in_service or not line or line.startswith("#"):
            continue
        continued = line.endswith("\\")
        if line.split("=", 1)[0] not in NOT_TAKEN:
            settings.append(line)
    assert settings, f"{unit_file} has no [Service] settings"
    return settings


def as_user(user: str) -> list[str]:
    """The prefix that runs a command as `user`, for the commands an operator runs as that user."""
    return ["setpriv", f"--reuid={user}", f"--regid={user}", "--init-groups", "--"]


def _systemctl(*args) -> str:
    return subprocess.run(["systemctl", *args], capture_output=True, text=True).stdout


# A host setting of deploy/host-prepare.sh --lab, not a harness service: it stays.
KEEP = ("ortam-lab-egress-guard.service",)


def stop_all():
    """Stops every harness service an earlier run left behind."""
    listed = _systemctl("list-units", "--all", "--plain", "--no-legend", "ortam-lab-*.service").split()
    units = [u for u in listed if u.startswith("ortam-lab-") and u.endswith(".service") and u not in KEEP]
    if units:
        subprocess.run(["systemctl", "stop", *units], capture_output=True)
        subprocess.run(["systemctl", "reset-failed", *units], capture_output=True)


def kill_nodes():
    """Kills every `ortam-node` on the host, also one a harness started outside a unit (exp16),
    and waits until they are gone: a node holds its volume group's devices open."""
    subprocess.run(["bash", "-c", "pkill -CONT -x ortam-node; pkill -9 -x ortam-node; "
                    "for _ in $(seq 100); do pgrep -x ortam-node >/dev/null || exit 0; sleep 0.2; done; exit 1"],
                   capture_output=True)


# The timers that run unattended upgrades. One that upgraded PostgreSQL restarted it under a
# run (fresh-2, 2026-12-04 06:20Z): Control stops when its database connection goes.
APT_TIMERS = ("apt-daily.timer", "apt-daily-upgrade.timer")


def hold_apt(timeout=1800):
    """Stops the timers of unattended upgrades for a run, once an upgrade already running has
    ended. Returns the timers to start again (`release_apt`)."""
    deadline = time.monotonic() + timeout
    while any(_systemctl("is-active", unit).strip() in ("active", "activating") for unit in ("apt-daily.service", "apt-daily-upgrade.service")):
        assert time.monotonic() < deadline, "an unattended upgrade is still running"
        time.sleep(10)
    held = [unit for unit in APT_TIMERS if _systemctl("is-active", unit).strip() == "active"]
    if held:
        subprocess.run(["systemctl", "stop", *held], check=True, capture_output=True)
    return held


def release_apt(held):
    """Starts again the timers `hold_apt` stopped, once: later calls do nothing."""
    if held:
        subprocess.run(["systemctl", "start", *held], capture_output=True)
        held.clear()


def unmount_below(directory):
    """Unmounts what is mounted below `directory`: each node keeps its VMs' run directories on
    a small filesystem of its own, which stays when the node stops."""
    mounted = [line.split()[1] for line in Path("/proc/mounts").read_text().splitlines() if line.split()[1].startswith(f"{directory}/")]
    for mount in sorted(mounted, reverse=True):
        subprocess.run(["umount", "-l", mount], capture_output=True)


class Unit:
    """A harness service in a transient systemd unit `ortam-lab-<name>.service`."""

    @staticmethod
    def active(name: str) -> bool:
        """Whether the harness service `name` runs."""
        return _systemctl("is-active", f"ortam-lab-{name}.service").strip() == "active"

    def __init__(self, name: str, argv, unit_file: str, log: Path, env=None, settings=()):
        self.unit = f"ortam-lab-{name}.service"
        self.args = [str(a) for a in argv]
        self.returncode = None
        _systemctl("stop", self.unit)
        _systemctl("reset-failed", self.unit)
        cmd = ["systemd-run", "--quiet", "--unit", self.unit, "--service-type=exec",
               f"--property=StandardOutput=append:{log}", f"--property=StandardError=append:{log}"]
        cmd += [f"--setenv={key}={value}" for key, value in (env or {}).items()]
        cmd += [f"--property={setting}" for setting in [*unit_settings(unit_file), *settings]]
        started = subprocess.run(cmd + ["--", *self.args], capture_output=True, text=True)
        assert started.returncode == 0, f"{self.unit} did not start: {started.stderr.strip()}"
        self.pid = int(_systemctl("show", "-p", "MainPID", "--value", self.unit).strip() or 0)

    def poll(self):
        if self.returncode is not None:
            return self.returncode
        shown = dict(line.split("=", 1) for line in _systemctl(
            "show", "-p", "ActiveState", "-p", "ExecMainCode", "-p", "ExecMainStatus", self.unit).splitlines() if "=" in line)
        if shown.get("ActiveState") in ("active", "activating", "deactivating", "reloading"):
            return None
        # A unit that ended well is forgotten at once and shows no status: that is exit code 0.
        status = int(shown.get("ExecMainStatus") or 0)
        # ExecMainCode 2 is CLD_KILLED: the status is the signal.
        self.returncode = -status if shown.get("ExecMainCode") == "2" else status
        return self.returncode

    def wait(self, timeout=None):
        deadline = None if timeout is None else time.monotonic() + timeout
        while self.poll() is None:
            if deadline is not None and time.monotonic() > deadline:
                raise subprocess.TimeoutExpired(self.args, timeout)
            time.sleep(0.05)
        return self.returncode

    def send_signal(self, sig):
        # The service's own process only: what it started (VMs are units of their own) is not
        # the harness's to signal.
        _systemctl("kill", "--kill-whom=main", f"--signal={signal.Signals(sig).name}", self.unit)

    def terminate(self):
        self.send_signal(signal.SIGTERM)

    def kill(self):
        self.send_signal(signal.SIGKILL)
