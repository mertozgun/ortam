"""exp37: what keeps a Sandbox that runs out of memory from thrashing ([ADR 0028](../docs/decisions/0028-guest-memory-low.md)).

Runs one Sandbox per variant side by side on a lab host, prepares the variant inside it, runs a
workload, and records inside the guest once a second (MemAvailable, memory PSI, OOM kills, file
refaults) and four times a second as the guest's memory watch reads (MemAvailable, the memory PSI and
the file refault counter), on the host once a second (bytes the VM read from its
disk), and every 5 s how long a new SSH login and an Execution take. Afterwards it reads the
guest's journal for kills (the kernel's, earlyoom's, systemd-oomd's and `ortam-guest`'s). From the
four-a-second trace it works out what each candidate memory rule would have done (`rules`): on a
guest program without the watch, every action on a healthy load is a false kill.

Workloads: `steady` holds anonymous memory at MemTotal - 250 MiB and reads a 512 MiB file it has
mapped, and is started again 3 s after it dies (as an editor restarts its language server).
`steady330` holds MemTotal - 330 MiB. `hog-restart` grows past the memory. `stubborn` is `steady`
with SIGTERM ignored. `exec` runs `steady`'s load as one Execution after another and records how
each ended, and `docker` in a Docker container (`python:3.12-slim`, pulled before the work starts;
the load is the container's PID 1, as in most containers; the kernel ignores SIGTERM to a PID
namespace's init that has no handler, so SIGKILL is expected to end it). `hold` holds MemTotal -
330 MiB and reads no file: work close to the memory that does not thrash (7,612 MiB of an 8 GiB
Sandbox). `vscode` is exp33's VS Code workload: work.sh prepares the projects, then exp33's driver
works in them in VS Code's web client (the driver's root is built by
`exp33_workloads/driver_root.sh` into `DRIVER_ROOT`). `kernel` and `agent` are exp33's kernel
build and agent loop (`exp33_workloads/work.sh`), heavy work that must not be ended.

Variants: `guest` (nothing added: what the delivered `ortam-guest` does), `oomd` (systemd-oomd with
Ubuntu's defaults), `earlyoom` (Ubuntu's package with its defaults), `limit` (memory.high and
memory.max on the cgroups of SSH sessions and Executions: MemTotal - 384 MiB and - 256 MiB),
`limitmax` (memory.max alone). From ADR 0028 on, `ortam-guest` watches memory in every variant:
the other variants then measure their remedy together with it, not alone.

    python3 spike/exp37_guest_memory.py --git-commit <sha> --runs guest:steady:2048,guest:kernel:2048,guest:agent:4096 \
        --minutes 25 --out DIR [--label L]
    python3 spike/exp37_guest_memory.py --git-commit <sha> --summarize DIR [--label L]

Both write a receipt with the summary of every run in DIR.
"""

import argparse
import bisect
import collections
import json
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

SLICE = Path("/srv/ortam-bm-slice")
sys.path.insert(0, str(SLICE / "spike"))
import lab_images  # noqa: E402
import lab_stack  # noqa: E402
from exp14_vertical_slice_2node import STATE_ROOT, http_json, run_cmd, run_exec_and_wait  # noqa: E402
from lab_stack import API, SSH_PORT, Stack  # noqa: E402

HERE = Path(__file__).resolve().parent
WORKLOADS = {"sampler.py": HERE / "exp37_workloads/sampler.py", "hog.py": HERE / "exp37_workloads/hog.py", "work.sh": HERE / "exp33_workloads/work.sh"}
KEY = STATE_ROOT / "x36_key"
# The root exp33's VS Code driver runs in (spike/exp33_workloads/driver_root.sh builds it).
DRIVER_ROOT = Path("/srv/ortam-idle-exp/driver")

# The workloads `Run.live` knows.
WORKLOAD_NAMES = ("hog-restart", "steady", "stubborn", "exec", "docker", "steady330", "kernel", "agent", "hold", "vscode")

# Each runs under `set -e`: a step that fails fails the run. What follows `|| true` is only shown.
VARIANTS = {
    "guest": "true",
    "oomd": "apt-get update -q >/dev/null; DEBIAN_FRONTEND=noninteractive apt-get install -qy systemd-oomd >/dev/null;"
            " systemctl enable --now systemd-oomd; sleep 2; systemctl is-active systemd-oomd; oomctl;"
            " { systemctl cat systemd-oomd | head -40; ls /usr/lib/systemd/system/*.d/ | grep -i oomd;"
            " grep -r ManagedOOM /usr/lib/systemd/system/ /etc/systemd/; } 2>/dev/null || true",
    "earlyoom": "apt-get update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -qy earlyoom >/dev/null"
                " && systemctl is-active earlyoom && cat /etc/default/earlyoom && systemctl show earlyoom -p ExecStart",
    "limitmax": "t=$(awk '/MemTotal/{print $2}' /proc/meminfo); for g in ortam-ssh ortam-exec; do"
                " echo $(( (t-262144)*1024 )) > /sys/fs/cgroup/$g/memory.max; done; grep . /sys/fs/cgroup/ortam-*/memory.max",
    "limit": "t=$(awk '/MemTotal/{print $2}' /proc/meminfo); for g in ortam-ssh ortam-exec; do"
             " echo $(( (t-393216)*1024 )) > /sys/fs/cgroup/$g/memory.high; echo $(( (t-262144)*1024 )) > /sys/fs/cgroup/$g/memory.max; done;"
             " cat /sys/fs/cgroup/cgroup.subtree_control; grep . /sys/fs/cgroup/ortam-*/memory.high /sys/fs/cgroup/ortam-*/memory.max",
}


def psql(query):
    return run_cmd(["su", "-", "postgres", "-c", f'psql -qAt ortam_slice -c "{query}"']).stdout.strip()


def ssh(sandbox, *options):
    return ["ssh", "-p", str(SSH_PORT), "-i", str(KEY), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "LogLevel=ERROR", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=60", *options, f"{sandbox}@127.0.0.1"]


def put(sandbox, local, remote):
    with open(local, "rb") as f:
        subprocess.run([*ssh(sandbox), f"cat > {remote}"], stdin=f, check=True, timeout=120)


def remote(sandbox, command, timeout=900):
    done = subprocess.run([*ssh(sandbox), command], capture_output=True, text=True, timeout=timeout)
    return done.returncode, done.stdout + done.stderr


def journal(which, pattern, grep_options=""):
    """A command that prints the journal's lines matching `pattern` and fails only if the journal cannot be read."""
    return (f"j=$(sudo journalctl {which} -o short-unix --no-pager) || exit 1; "
            f"printf '%s\\n' \"$j\" | grep {grep_options} -E {shlex.quote(pattern)} || true")


def disk_read_bytes(sandbox):
    dev = Path(f"/dev/{lab_stack.VG}/{lab_stack.lv_of(sandbox)}").resolve().name
    fields = (Path("/sys/block") / dev / "stat").read_text().split()
    return int(fields[2]) * 512


class ExecLoop(threading.Thread):
    """`steady`'s load as one Execution after another until `end`; each line of `log` is how one ended."""

    def __init__(self, sandbox, end, log):
        super().__init__(daemon=True)
        self.sandbox, self.end, self.log = sandbox, end, open(log, "w")
        self.stopped = False
        self.start()

    def run(self):
        try:
            _, total = remote(self.sandbox, "awk '/MemTotal/{print $2}' /proc/meminfo")
            argv = ["python3", "/home/developer/hog.py", str(int(total) // 1024 - 250), "512"]
        except Exception as e:  # noqa: BLE001
            self.log.write(f"error {json.dumps(repr(e)[:300])}\n")
            self.log.flush()
            return
        # The load needs about 13 s to fill 2 GiB and be picked: none starts later than 30 s before the end.
        while not self.stopped and time.time() < self.end - 30:
            try:
                info, _ = run_exec_and_wait(self.sandbox, argv, timeout_secs=max(10, int(self.end - time.time())))
                ended = {k: info.get(k) for k in ("exit_code", "outcome")}
                # The load ends when it is picked (resource_exhausted) or at its timeout; any other
                # outcome means it did not run as it should.
                if ended["outcome"] not in ("resource_exhausted", "timed_out"):
                    self.log.write(f"error {json.dumps(ended)} at {round(time.time())}\n")
                    self.log.flush()
                    time.sleep(3)
                    continue
            except Exception as e:  # noqa: BLE001
                self.log.write(f"error {json.dumps(repr(e)[:300])} at {round(time.time())}\n")
                self.log.flush()
                time.sleep(3)
                continue
            self.log.write(f"exit {json.dumps(ended)} at {round(time.time())}\n")
            self.log.flush()
            time.sleep(3)

    def poll(self):
        return None if self.is_alive() else 0

    def kill(self):
        self.stopped = True


class VscodeRun(threading.Thread):
    """exp33's VS Code workload: work.sh prepares the projects, then exp33's driver opens them in VS
    Code's web client through an SSH tunnel and works in them for `seconds`."""

    def __init__(self, run, seconds, log):
        super().__init__(daemon=True)
        self.r, self.seconds, self.log, self.adapter = run, seconds, open(log, "w", buffering=1), None
        self.start()

    def run(self):
        import types
        import exp33_real_use as exp33
        exp33.DRIVER_ROOT = DRIVER_ROOT
        sid = self.r.id
        try:
            rc, out = remote(sid, f"cd ~ && bash work.sh vscode {self.seconds} 1 > ~/vscode-setup.log 2>&1", timeout=2400)
            self.log.write(f"setup exited {rc}\n")
            assert rc == 0, f"work.sh vscode exited {rc}"
            self.adapter = types.SimpleNamespace(
                id=sid, name=self.r.dir.name, dir=self.r.dir, tap="", workload="vscode", work_s=self.seconds, procs=[],
                event=self.r.event, ssh=lambda *options: ssh(sid, *options), sh=lambda script, timeout=120: remote(sid, script, timeout=timeout)[1])
            self.adapter.start_vscode_server = lambda server: exp33.Run.start_vscode_server(self.adapter, server)
            exp33.Run.vscode(self.adapter)
            closed = [e for e in self.r.result["events"] if e["what"] == "vscode closed"]
            assert closed and str(closed[-1].get("rc")) == "0", f"the VS Code driver exited {closed[-1].get('rc') if closed else 'without a word'}"
            self.log.write("vscode over\n")
        except Exception as e:  # noqa: BLE001
            self.log.write(f"error {json.dumps(repr(e)[:300])}\n")
        self.log.flush()

    def poll(self):
        return None if self.is_alive() else 0

    def kill(self):
        # The tunnel to VS Code, and the driver, which would otherwise try again until its own end.
        for proc in getattr(self.adapter, "procs", []):
            proc.kill()
        subprocess.run(["pkill", "-f", f"vscode_driver.py .* /home/driver/{self.r.dir.name} "], check=False)
        self.log.write("error \"stopped at the deadline\"\n")


class Run(threading.Thread):
    def __init__(self, stack, variant, args, out, name=None):
        super().__init__(daemon=True)
        self.stack, self.variant, self.args = stack, variant, args
        self.dir = out / (name or variant)
        # A fresh directory: what an earlier attempt left must not stand for this one.
        self.dir.mkdir(parents=True, exist_ok=False)
        self.result = {"variant": variant, "workload": args.workload, "ram_mib": args.ram, "events": []}

    def event(self, what, **more):
        self.result["events"].append({"t": round(time.time(), 2), "what": what, **more})
        print(self.variant, what, {k: str(v)[:200] for k, v in more.items()}, flush=True)

    def run(self):
        try:
            self.live()
        except Exception as e:  # noqa: BLE001
            self.event("failed", error=repr(e)[:500])
        # Written whole or not at all.
        (self.dir / "result.json.tmp").write_text(json.dumps(self.result, indent=1) + "\n")
        (self.dir / "result.json.tmp").replace(self.dir / "result.json")

    def live(self):
        a = self.args
        self.id = self.stack.create(f"x37-{self.dir.name}", size="large")
        psql(f"UPDATE sandboxes SET vcpus=2, ram_mib={a.ram}, disk_gib=32, size_name='exp37' WHERE id='{self.id}'")
        st, _ = http_json("PUT", f"{API}/v1/sandboxes/{self.id}/ssh-access",
                          {"keys": [{"user_id": "x36", "public_key": (STATE_ROOT / "x36_key.pub").read_text().strip()}]})
        assert st == 200
        self.stack.start(self.id)
        self.event("started")
        for name, path in WORKLOADS.items():
            put(self.id, path, f"/home/developer/{name}")
        rc, out = remote(self.id, "sudo mkdir -p /run/x36 /run/x33 && sudo chown developer /run/x33 && "
                                  "sudo systemd-run --unit x36-sampler -p MemoryMin=16M -p OOMScoreAdjust=-900 python3 /home/developer/sampler.py")
        assert rc == 0, out
        rc, out = remote(self.id, "sudo bash -c " + shlex.quote("set -e; " + VARIANTS[self.variant]))
        self.event("variant applied", rc=rc, out=out[-3000:])
        self.result["variant_out"] = out
        assert rc == 0, f"the variant could not be set up: {out[-500:]}"
        workload = {
            "hog-restart": f"end=$(($(date +%s)+{a.minutes * 60})); while [ $(date +%s) -lt $end ]; do python3 hog.py {a.ram + 300} 512; echo exit $? at $(date +%s); sleep 3; done",
            "steady": f"end=$(($(date +%s)+{a.minutes * 60})); while [ $(date +%s) -lt $end ]; do python3 hog.py $(($(awk '/MemTotal/{{print $2}}' /proc/meminfo)/1024 - 250)) 512; echo exit $? at $(date +%s); sleep 3; done",
            "stubborn": f"end=$(($(date +%s)+{a.minutes * 60})); while [ $(date +%s) -lt $end ]; do python3 hog.py $(($(awk '/MemTotal/{{print $2}}' /proc/meminfo)/1024 - 250)) 512 ignore-term; echo exit $? at $(date +%s); sleep 3; done",
            "exec": None,
            "docker": f"end=$(($(date +%s)+{a.minutes * 60})); while [ $(date +%s) -lt $end ]; do docker run --rm -e HOME=/w -v /home/developer:/w public.ecr.aws/docker/library/python:3.12-slim python3 /w/hog.py $(($(awk '/MemTotal/{{print $2}}' /proc/meminfo)/1024 - 250)) 512; echo exit $? at $(date +%s); sleep 3; done",
            "steady330": f"end=$(($(date +%s)+{a.minutes * 60})); while [ $(date +%s) -lt $end ]; do python3 hog.py $(($(awk '/MemTotal/{{print $2}}' /proc/meminfo)/1024 - 330)) 512; echo exit $? at $(date +%s); sleep 3; done",
            "kernel": f"bash work.sh kernel {a.minutes * 60} 1",
            "agent": f"bash work.sh agent {a.minutes * 60} 1",
            "hold": f"end=$(($(date +%s)+{a.minutes * 60})); while [ $(date +%s) -lt $end ]; do python3 hog.py $(($(awk '/MemTotal/{{print $2}}' /proc/meminfo)/1024 - 330)) 0; echo exit $? at $(date +%s); sleep 3; done",
            "vscode": None,
        }
        assert set(workload) == set(WORKLOAD_NAMES)
        workload = workload[a.workload]
        host_log, probes = open(self.dir / "host.jsonl", "w"), open(self.dir / "probes.jsonl", "w")
        if a.workload == "docker":
            rc, out = remote(self.id, "for i in $(seq 60); do docker info >/dev/null 2>&1 && break; sleep 1; done; "
                                      "for i in 1 2 3; do docker pull -q public.ecr.aws/docker/library/python:3.12-slim && exit 0; sleep 5; done; exit 1")
            assert rc == 0, out
        began = time.time()
        self.event("work")
        if a.workload == "vscode":
            work = VscodeRun(self, a.minutes * 60, self.dir / "work.log")
        elif workload is None:
            work = ExecLoop(self.id, began + a.minutes * 60, self.dir / "work.log")
        else:
            work = subprocess.Popen([*ssh(self.id, "-o", "ServerAliveInterval=15"), f"cd ~ && {workload}"],
                                    stdout=open(self.dir / "work.log", "w"), stderr=subprocess.STDOUT)
        last_probe, probing = 0.0, []
        # VS Code's run is its setup, the work and 10 min of looking around (exp33's driver).
        deadline = began + a.minutes * 60 + (2400 if a.workload == "vscode" else 60)
        while time.time() < deadline and work.poll() is None:
            host_log.write(json.dumps({"t": round(time.time(), 2), "disk_read_bytes": disk_read_bytes(self.id)}) + "\n")
            host_log.flush()
            if time.time() - last_probe >= 5:
                last_probe = time.time()
                probing.append(threading.Thread(target=self.probe, args=(probes,), daemon=True))
                probing[-1].start()
            time.sleep(1)
        ended = work.poll()
        self.event("work over", exit=ended)
        # A workload stopped at the deadline (its last step ran over) is not a failure; one that
        # failed is (255: its SSH connection was lost).
        self.result["work_stopped_at_deadline"] = ended is None
        if ended is None:
            work.kill()
        elif ended != 0:
            self.event("failed", error=f"the workload exited {ended}")
        time.sleep(20)
        # Every probe ends within 120 s for SSH and 135 s for its Execution: all of them are in the receipt.
        joined_by = time.time() + 300
        for t in probing:
            t.join(timeout=max(0, joined_by - time.time()))
        self.result["probes_unfinished"] = sum(1 for t in probing if t.is_alive())
        for name, command in {
            # Every kill line, not the last few: a run can have hundreds. A journal that cannot be
            # read fails the collection; one with no such line does not.
            "kernel_log": journal("-k", "oom|killed process|memory cgroup", "-i"),
            "oomd_log": journal("-u systemd-oomd", "Killed /"),
            "earlyoom_log": journal("-u earlyoom", "sending SIG"),
            "guest_oom_log": journal("-u ortam-guest", "memory_low"),
            "guest_restarts": "systemctl show ortam-guest -p NRestarts -p ActiveEnterTimestamp; systemctl show systemd-journald -p NRestarts; systemctl --failed --no-legend",
            "after": "free -m; cat /proc/pressure/memory; ps -eo pid,rss,comm --sort=-rss | head -8",
        }.items():
            try:
                rc, out = remote(self.id, command, timeout=60)
            except subprocess.TimeoutExpired:
                rc, out = None, "timed out"
            self.result[name] = out
            if rc != 0:
                self.event("failed", error=f"collecting {name}: rc {rc}: {out[-300:]}")
        for remote_path, local in (("/run/x36/guest.jsonl", "guest.jsonl"), ("/run/x36/fast.jsonl", "fast.jsonl"), ("/run/x33/steps.tsv", "steps.tsv")):
            if remote_path.endswith("steps.tsv") and a.workload not in ("kernel", "agent", "vscode"):
                continue
            try:
                with open(self.dir / local, "w") as f:
                    rc = subprocess.run([*ssh(self.id), f"cat {remote_path}"], stdout=f, timeout=300).returncode
            except subprocess.TimeoutExpired:
                rc = None
            self.result[f"fetched_{local}"] = rc == 0
            if rc != 0:
                self.event("failed", error=f"fetching {remote_path}: rc {rc}")
        http_json("POST", f"{API}/v1/sandboxes/{self.id}/stop", {}, timeout=900)
        http_json("DELETE", f"{API}/v1/sandboxes/{self.id}", timeout=300)

    def probe(self, out):
        at = time.time()
        try:
            done = subprocess.run([*ssh(self.id), "true"], capture_output=True, timeout=120)
            ssh_s, ssh_ok = round(time.time() - at, 2), done.returncode == 0
        except subprocess.TimeoutExpired:
            ssh_s, ssh_ok = 120.0, False
        at2 = time.time()
        try:
            info, _ = run_exec_and_wait(self.id, ["true"], timeout_secs=120)
            exec_s, exec_ok = round(time.time() - at2, 2), info.get("exit_code") == 0
        except Exception:  # noqa: BLE001
            exec_s, exec_ok = round(time.time() - at2, 2), False
        with PROBES_WRITE:
            out.write(json.dumps({"t": round(at, 2), "ssh_s": ssh_s, "ssh_ok": ssh_ok, "exec_s": exec_s, "exec_ok": exec_ok}) + "\n")
            out.flush()


# Probes run in threads of their own and write to one file.
PROBES_WRITE = threading.Lock()


def lines(p):
    """The JSON lines of `p`; a line cut short (a fetch that failed) is left out, and the fetch's failure is in the receipt."""
    out = []
    for line in open(p) if p.exists() else []:
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    return out


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))] if xs else None


# What a memory rule would have done, from the guest's 4 Hz trace (fast.jsonl) and its file refaults
# (guest.jsonl). Meaningful on runs where nothing acted (a guest program without the memory watch):
# every action on a healthy load is a false kill. A rule acts when its condition has held for 2 s,
# at most once in 10 s, and after an action its condition must hold for 2 s again (as the watch does).
MIB_KIB = 1024
FLOOR_KIB = 64 * MIB_KIB


REFAULT_OVER_S = 2.0
# A sample stands for the time to the next one, up to this; a longer gap is time not seen.
SAMPLE_COVERS_S = 1.0


def with_rates(fast, slow):
    """Adds to each sample the share of the last 2 s that some task was stalled on memory
    (`some_2s`, %) and the file refaults per second (`refault_mib_s`). The refaults come from the
    sample's own counter when it has one, taken as the watch takes them (over about 2 s, or over a
    gap and what followed it); otherwise from the 1 Hz series, over 2 s or more up to its latest
    second, an approximation."""
    exact = all("refault_file" in x for x in fast)
    j = 0
    for i, x in enumerate(fast):
        while j < i and x["t"] - fast[j + 1]["t"] >= 2:
            j += 1
        y = fast[j]
        dt = x["t"] - y["t"]
        x["some_2s"] = (x["some_total_us"] - y["some_total_us"]) / dt / 1e4 if dt > 0 else 0.0
    if exact:
        # As the watch's `Refaults::rate`.
        window = []
        for x in fast:
            if window and x["refault_file"] < window[-1]["refault_file"]:
                window = []
            window.append(x)
            while len(window) > 2 and x["t"] - window[1]["t"] >= REFAULT_OVER_S:
                window.pop(0)
            dt = x["t"] - window[0]["t"]
            x["refault_mib_s"] = (x["refault_file"] - window[0]["refault_file"]) * 4096 / 2**20 / dt if dt >= REFAULT_OVER_S else 0.0
        return "4 Hz, as the watch"
    slow = [x for x in slow if "workingset_refault_file" in x["vm"]]
    times = [x["t"] for x in slow]
    for x in fast:
        # The latest 1 Hz reading, and the latest at least 2 s before it.
        k = bisect.bisect_right(times, x["t"]) - 1
        k0 = bisect.bisect_right(times, times[k] - REFAULT_OVER_S) - 1 if k >= 0 else -1
        if k0 >= 0:
            a, b = slow[k0], slow[k]
            x["refault_mib_s"] = max(0, b["vm"]["workingset_refault_file"] - a["vm"]["workingset_refault_file"]) * 4096 / 2**20 / (b["t"] - a["t"])
        else:
            x["refault_mib_s"] = 0.0
    return "1 Hz, over 2 s or more up to the latest second (an approximation of the watch's 2 s)"


def cap_kib(x):
    """R2's and R3's MemAvailable bound: min(max(5 % of MemTotal, 100 MiB), 256 MiB)."""
    return min(max(x["total_kib"] // 20, 100 * MIB_KIB), 256 * MIB_KIB)


def r1(x):
    return x["avail_kib"] <= max(x["total_kib"] // 20, 100 * MIB_KIB)


def r2(threshold, with_floor=True):
    def low(x):
        return (x["avail_kib"] <= cap_kib(x) and x["some_avg10"] > threshold) or (with_floor and x["avail_kib"] < FLOOR_KIB)
    return low


def r3(threshold, refault_mib_s=100):
    def low(x):
        return x["avail_kib"] <= cap_kib(x) and (x["some_avg10"] > threshold or x["refault_mib_s"] > refault_mib_s)
    return low


def refaults_alone(refault_mib_s=100):
    def low(x):
        return x["avail_kib"] <= cap_kib(x) and x["refault_mib_s"] > refault_mib_s
    return low


def floor(x):
    return x["avail_kib"] < FLOOR_KIB


def acts(fast, cond, low_for=2.0, every=10.0, across_gaps=False):
    """When a rule would act. A gap between samples longer than `SAMPLE_COVERS_S` breaks the 2 s
    (what happened in it is not known), unless `across_gaps`, which counts as `ortam-guest` does:
    from the first of the readings that met cond, however far apart."""
    times, since, last, before = [], None, None, None
    for x in fast:
        if not across_gaps and before is not None and x["t"] - before > SAMPLE_COVERS_S:
            since = None
        before = x["t"]
        if not cond(x):
            since = None
            continue
        since = x["t"] if since is None else since
        if x["t"] - since >= low_for and (last is None or x["t"] - last >= every):
            times.append(x["t"])
            last, since = x["t"], None
    return times


def seconds(fast, cond):
    """`(seconds seen while cond held, seconds not seen right after such a sample)`, from the samples' times."""
    seen = unseen = 0.0
    for x, y in zip(fast, fast[1:]):
        if cond(x):
            dt = y["t"] - x["t"]
            seen += min(dt, SAMPLE_COVERS_S)
            unseen += max(0.0, dt - SAMPLE_COVERS_S)
    return round(seen, 1), round(unseen, 1)


def longest(fast, cond):
    """The longest stretch in which every sample met cond, gaps between them included."""
    best, since = 0.0, None
    for x in fast:
        if cond(x):
            since = x["t"] if since is None else since
            best = max(best, x["t"] - since)
        else:
            since = None
    return round(best, 1)


def editor_view(fast, editor, start):
    """How the guest looked in the 10 s before each go-to-definition started (the driver logs its
    end; it starts `seconds` earlier, or 60 s for one that gave up)."""
    def before(x):
        began = x["t"] - (x["seconds"] if x.get("moved") else 60)
        return began, [y for y in fast if began - 10 <= y["t"] <= began]

    def look(window):
        under = [y for y in window if y["avail_kib"] <= cap_kib(y)]
        return {"samples": len(window), "least_available_mib": min(y["avail_kib"] for y in window) // MIB_KIB if window else None,
                "samples_under_the_cap": len(under),
                "some_avg10_max": round(max([y["some_avg10"] for y in window] or [0.0]), 1),
                "refault_mib_s_max": round(max([y["refault_mib_s"] for y in window] or [0.0]), 1)}
    quick, middling, slow = [], [], []
    for x in editor:
        if x.get("moved") and x["seconds"] < 1:
            quick.append(x)
        elif x.get("moved") and x["seconds"] <= 5:
            middling.append(x)
        else:
            slow.append(x)
    quick_under = [y for x in quick for y in before(x)[1] if y["avail_kib"] <= cap_kib(y)]
    return {
        "definitions": len(editor), "quick": len(quick), "middling_1_to_5_s": len(middling),
        "quick_with_memory_under_the_cap_before": {"definitions": sum(1 for x in quick if any(y["avail_kib"] <= cap_kib(y) for y in before(x)[1])),
                                                   "some_avg10_max": round(max([y["some_avg10"] for y in quick_under] or [0.0]), 1),
                                                   "refault_mib_s_max": round(max([y["refault_mib_s"] for y in quick_under] or [0.0]), 1)},
        "slow_or_failed": [{"seconds": x["seconds"] if x.get("moved") else "gave up after 60", "began_after_start_s": round(before(x)[0] - start),
                            **look(before(x)[1])} for x in slow],
    }


def windows(fast, slow, editor, start):
    """Every 10 s in which MemAvailable was under 400 MiB: the least available, the most stall, the
    file refaults over the 10 s (1 Hz series) and the go-to-definitions that started in them."""
    slow = [x for x in slow if "workingset_refault_file" in x["vm"]]
    out = []
    t = start
    end = fast[-1]["t"]
    while t < end:
        w = [x for x in fast if t <= x["t"] < t + 10]
        if w and min(x["avail_kib"] for x in w) < 400 * MIB_KIB:
            s_ = [x for x in slow if t <= x["t"] <= t + 10]
            refault = ((s_[-1]["vm"]["workingset_refault_file"] - s_[0]["vm"]["workingset_refault_file"]) * 4096 / 2**20 / (s_[-1]["t"] - s_[0]["t"])
                       if len(s_) > 1 and s_[-1]["t"] > s_[0]["t"] else None)
            began = [x for x in editor if t <= x["t"] - (x["seconds"] if x.get("moved") else 60) < t + 10]
            out.append({"after_start_s": round(t - start), "least_available_mib": min(x["avail_kib"] for x in w) // MIB_KIB,
                        "some_avg10_max": round(max(x["some_avg10"] for x in w), 1),
                        "refault_mib_s": round(refault, 1) if refault is not None else None,
                        "definitions_s": [x["seconds"] if x.get("moved") else "gave up" for x in began]})
        t += 10
    return out


def rules(d, start, end):
    fast = [x for x in lines(d / "fast.jsonl") if start and start <= x["t"] <= (end or 1e12)]
    if not fast:
        return None
    slow = [x for x in lines(d / "guest.jsonl") if start <= x["t"] <= (end or 1e12)]
    source = with_rates(fast, slow)
    onset = next((x["t"] for x in fast if x["avail_kib"] < 0.1 * x["total_kib"]), None)
    candidates = {"R1": r1, "floor 64 MiB": floor}
    for refault in (50, 80, 100):
        candidates[f"refaults alone > {refault} MiB/s"] = refaults_alone(refault)
    for threshold in (10, 20, 25, 30, 40):
        candidates[f"R2 some avg10 > {threshold}"] = r2(threshold)
        candidates[f"R2 without the floor, some avg10 > {threshold}"] = r2(threshold, with_floor=False)
        candidates[f"R3 some avg10 > {threshold} or refaults > 100 MiB/s"] = r3(threshold)
    for refault in (50, 80, 150):
        candidates[f"R3 some avg10 > 25 or refaults > {refault} MiB/s"] = r3(25, refault)

    def under_cap(x):
        return x["avail_kib"] <= cap_kib(x)
    under = [x for x in fast if under_cap(x)]
    refaulted = [x for x in slow if "workingset_refault_file" in x["vm"]]
    out = {"samples": len(fast), "refault_rate_from": source,
           "least_available_mib": min(x["avail_kib"] for x in fast) // MIB_KIB,
           "file_refaults_gib": round((refaulted[-1]["vm"]["workingset_refault_file"] - refaulted[0]["vm"]["workingset_refault_file"]) * 4096 / 2**30, 1) if len(refaulted) > 1 else None,
           "seconds_under_64_mib": dict(zip(("seen", "not_seen_after"), seconds(fast, floor))),
           "longest_under_64_mib_s": longest(fast, floor),
           "seconds_under_the_cap": dict(zip(("seen", "not_seen_after"), seconds(fast, under_cap))),
           "peak_while_under_the_cap": {"some_avg10": round(max([x["some_avg10"] for x in under] or [0.0]), 1),
                                        "some_2s": round(max([x["some_2s"] for x in under] or [0.0]), 1),
                                        "refault_mib_s": round(max([x["refault_mib_s"] for x in under] or [0.0]), 1)},
           "would_act": {}}
    editor = [x for x in lines(d / "vscode.jsonl") if x.get("action") == "definition" and start <= x.get("t", 0) <= (end or 1e12)]
    if editor:
        out["editor"] = editor_view(fast, editor, start)
        out["windows_under_400_mib"] = windows(fast, slow, editor, start)
    for name, cond in candidates.items():
        times = acts(fast, cond)
        out["would_act"][name] = {"times": len(times), "first_after_start_s": round(times[0] - start, 1) if times else None,
                                  "first_after_thrash_onset_s": round(times[0] - onset, 1) if times and onset else None,
                                  "after_start_s": [round(t - start) for t in times[:40]]}
        times = acts(fast, cond, across_gaps=True)
        out.setdefault("would_act_across_gaps", {})[name] = {"times": len(times), "after_start_s": [round(t - start) for t in times[:40]]}
    return out


def steps(d):
    """exp33's workload steps (`kernel`, `agent`): how many of each ran and how many failed."""
    if not (d / "steps.tsv").exists():
        return None
    out = {}
    for line in (d / "steps.tsv").read_text().splitlines():
        fields = line.split("\t")
        if len(fields) == 4:
            n = out.setdefault(fields[3], {"n": 0, "failed": 0, "stopped_by_its_time_limit": 0})
            n["n"] += 1
            # 124: `timeout` ended it, as work.sh does with the kernel build at the run's end.
            if fields[2] == "124":
                n["stopped_by_its_time_limit"] += 1
            else:
                n["failed"] += fields[2] != "0"
    return out


def watch_events(log, start, d, keep=200):
    """`ortam-guest`'s memory events from its journal (the first `keep`), each with its fields and,
    when the run has an editor, the go-to-definitions of the minute around it."""
    editor = [x for x in lines(d / "vscode.jsonl") if x.get("action") == "definition"]
    out = []
    for line in log.splitlines()[:keep]:
        found = re.match(r"(\d+\.\d+) ", line)
        if not found or not start:
            continue
        at = float(found.group(1))
        event = {"after_start_s": round(at - start, 1), **dict(re.findall(r'(\w+)=("[^"]*"|\S+)', line.split(" ", 1)[1]))}
        event = {k: v.strip('"') if isinstance(v, str) else v for k, v in event.items()}
        if editor:
            event["definitions_around"] = [{"after_start_s": round(x["t"] - start, 1), "seconds": x.get("seconds", "gave up"), "to": x.get("to", x.get("at"))}
                                           for x in editor if at - 60 <= x["t"] <= at + 60]
        out.append(event)
    return out


def summarize(d):
    """One run: memory and pressure in the guest, kills, disk reads on the host, SSH and Execution times."""
    try:
        r = json.loads((d / "result.json").read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        r = {}
    ev = {e["what"]: e["t"] for e in r.get("events", [])}
    start, end = ev.get("work"), ev.get("work over")
    g = [x for x in lines(d / "guest.jsonl") if start and start <= x["t"] <= (end or 1e12)]
    h = lines(d / "host.jsonl")
    pr = lines(d / "probes.jsonl")
    total = g[0]["mem_mib"]["MemTotal"] if g else None
    low = [x for x in g if x["mem_mib"]["MemAvailable"] < 0.1 * total] if g else []
    # A thrash episode: MemAvailable under 10 % of the memory, with no more than 10 s above it; its
    # length counts its first and last samples (one a second).
    episodes, cur = [], None
    for x in g:
        if x["mem_mib"]["MemAvailable"] < 0.1 * total:
            cur = [x["t"], x["t"]] if cur is None else [cur[0], x["t"]]
        elif cur is not None and x["t"] - cur[1] > 10:
            episodes.append(round(cur[1] - cur[0]) + 1)
            cur = None
    if cur:
        episodes.append(round(cur[1] - cur[0]) + 1)
    reads = [(b["disk_read_bytes"] - a["disk_read_bytes"]) / (b["t"] - a["t"]) / (1 << 20) for a, b in zip(h, h[1:]) if b["t"] > a["t"]]
    # Only what happened while the work was watched counts (journal lines start with their epoch).
    def within(log):
        return "\n".join(line for line in log.splitlines()
                         if start and re.match(r"\d+\.\d+ ", line) and start <= float(line.split()[0]) <= (end or 1e12))
    kl = within(r.get("kernel_log", ""))
    gl = within(r.get("guest_oom_log", ""))
    return {
        "variant": r.get("variant"), "workload": r.get("workload"), "ram_mib": r.get("ram_mib"),
        "seconds_watched": round(end - start) if start and end else None,
        "mem_total_mib": total,
        "mem_available_mib": {"min": min((x["mem_mib"]["MemAvailable"] for x in g), default=None), "p10": pct([x["mem_mib"]["MemAvailable"] for x in g], 0.1),
                              "median": pct([x["mem_mib"]["MemAvailable"] for x in g], 0.5)},
        "seconds_under_10_percent_available": len(low),
        "episodes_under_10_percent_s": {"count": len(episodes), "longest": max(episodes, default=0), "median": pct(episodes, 0.5)},
        "psi_memory_full_avg10": {"median": pct([x["psi"]["full"]["avg10"] for x in g], 0.5), "max": max((x["psi"]["full"]["avg10"] for x in g), default=None)},
        "disk_read_mib_s": {"median": round(pct(reads, 0.5) or 0, 1), "p90": round(pct(reads, 0.9) or 0, 1)},
        "seconds_reading_over_50_mib_s": sum(1 for x in reads if x > 50),
        "kills": {
            "kernel_oom": (g[-1]["vm"]["oom_kill"] - g[0]["vm"]["oom_kill"]) if g else None,
            "ortam_guest_sigterm": len(re.findall(r"memory_low_term", gl)),
            "ortam_guest_sigkill": len(re.findall(r"memory_low_kill", gl)),
            "earlyoom_sigterm": len(re.findall(r"sending SIGTERM to process", within(r.get("earlyoom_log", "")))),
            "earlyoom_sigkill": len(re.findall(r"sending SIGKILL to process", within(r.get("earlyoom_log", "")))),
            "systemd_oomd": len(re.findall(r"Killed /", within(r.get("oomd_log", "")))),
        },
        "killed": sorted(set(re.findall(r"Killed process \d+ \(([^)]+)\)", kl) + re.findall(r'comm=(\S+)', gl))),
        "watch_events": watch_events(gl, start, d),
        "work_stopped_at_deadline": r.get("work_stopped_at_deadline"),
        "rules": rules(d, start, end),
        "work_restarts": len(re.findall(r"^exit ", (d / "work.log").read_text(), re.M)) if (d / "work.log").exists() else None,
        "work_steps": steps(d),
        "work_exit_codes": dict(collections.Counter(re.findall(r"^exit (-?\d+) at", (d / "work.log").read_text(), re.M))) if (d / "work.log").exists() else {},
        "execution_outcomes": dict(collections.Counter(re.findall(r'"outcome": "(\w+)"', (d / "work.log").read_text()))) if (d / "work.log").exists() else {},
        "ssh_login_s": {"median": pct([p["ssh_s"] for p in pr], 0.5), "max": max((p["ssh_s"] for p in pr), default=None), "count": len(pr), "failed": sum(1 for p in pr if not p["ssh_ok"])},
        "execution_s": {"median": pct([p["exec_s"] for p in pr], 0.5), "max": max((p["exec_s"] for p in pr), default=None), "failed": sum(1 for p in pr if not p["exec_ok"])},
        "ortam_guest_restarts": r.get("guest_restarts", "").split("\n")[0],
        "failed": [e.get("error") for e in r.get("events", []) if e["what"] == "failed"]
        + re.findall(r"^error (.*)", (d / "work.log").read_text() if (d / "work.log").exists() else "", re.M)
        + ([] if r else ["no readable result: the run was stopped before it wrote one"])
        + ([] if start and end else ["no work interval"])
        + (["probes unfinished"] if r.get("probes_unfinished") else [])
        + (["VS Code ran no go-to-definition"] if r.get("workload") == "vscode" and not any(
            x.get("action") == "definition" for x in lines(d / "vscode.jsonl")) else [])
        # The sampler writes once a second: samples must cover the time the work was watched.
        + ([f"guest samples cover {len(g)} of {round(end - start)} s"] if start and end and len(g) < 0.9 * (end - start) else [])
        + [f"workload step {name} failed {v['failed']} of {v['n']}" for name, v in (steps(d) or {}).items() if v["failed"]]
        + (["no workload steps"] if r.get("fetched_steps.tsv") and not steps(d) else [])
        # The load runs until it is ended: 137 (SIGKILL) and 143 (SIGTERM) are its ends; anything
        # else (a crash, 125 to 127: docker run's own errors or a missing command) is a failure.
        + [f"workload exit {c}" for c in sorted(set(re.findall(r"^exit (\d+) at", (d / "work.log").read_text() if (d / "work.log").exists() else "", re.M)) - {"137", "143"})],
    }


def images_of(out):
    """The images the batches in `out` used, as `lab_images` recorded them."""
    try:
        return json.loads((out / "images.json").read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return []


def receipt(out, args):
    # Every run's directory is made before its Sandbox: a run stopped at any point is in the
    # receipt, with what it has and why it failed.
    runs = {d.name: summarize(d) for d in sorted(out.iterdir()) if d.is_dir()}
    images = images_of(out)
    lab_stack.write_receipt(f"exp37-guest-memory-{args.label}", args.git_commit,
                            {"experiment": "exp37-guest-memory", "git_commit": args.git_commit, "note": args.note, "images": images, "runs": runs})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--git-commit", required=True)
    ap.add_argument("--runs", help="variant:workload:ram_mib, comma separated")
    ap.add_argument("--minutes", type=int, default=25)
    ap.add_argument("--out", help="where the runs' data go")
    ap.add_argument("--summarize", help="only write the receipt of the runs in this directory")
    ap.add_argument("--label", default="lab1")
    ap.add_argument("--note", default="", help="put into the receipt as it is")
    args = ap.parse_args()
    if args.summarize:
        receipt(Path(args.summarize), args)
        return
    if not (args.out and args.runs):
        sys.exit("give --out and --runs, or --summarize")
    out = Path(args.out)
    # Every spec is checked before the lab is touched.
    specs = args.runs.split(",")
    for spec in specs:
        parts = spec.split(":")
        if (len(parts) != 3 or parts[0] not in VARIANTS or parts[1] not in WORKLOAD_NAMES
                or not (parts[2].isascii() and parts[2].isdigit() and int(parts[2]) >= 512)):
            sys.exit(f"--runs: {spec!r} is not variant:workload:ram_mib with a known variant and workload and at least 512 MiB")
    if len(set(specs)) != len(specs):
        sys.exit("--runs names a run twice")
    taken = [spec for spec in specs if (out / spec.replace(":", "-")).exists()]
    if taken:
        sys.exit(f"{out} already has runs {taken}: use another --out")
    out.mkdir(parents=True, exist_ok=True)
    if any(spec.split(":")[1] == "vscode" for spec in specs):
        if not (DRIVER_ROOT / "opt/pw/bin/python").exists():
            sys.exit(f"no VS Code driver in {DRIVER_ROOT}: build it with spike/exp33_workloads/driver_root.sh {DRIVER_ROOT}")
        shutil.copy(HERE / "exp33_workloads/vscode_driver.py", DRIVER_ROOT / "home/driver/vscode_driver.py")
    # Every run is one Sandbox with a 32 GiB disk (Run.live), all at once: their disks, two save
    # lanes as large, 1 GiB, the 4 GiB base image and 7 GiB to spare (as lab_stack.group_gib).
    stack = Stack(args.git_commit, control_args=["--idle-stop-default-secs", "0"],
                  group_size_gib=32 * len(specs) + 2 * 32 + 1 + 4 + 7)
    with stack:
        # How this batch's images were obtained (the stack has obtained them), kept beside the
        # runs before they start, for any later receipt of the directory (which can hold several
        # batches). The same image found twice is one entry, whatever each check took.
        kept = images_of(out)
        known = [{k: v for k, v in entry.items() if k != "seconds"} for entry in kept]
        kept += [entry for entry in lab_images.record() if {k: v for k, v in entry.items() if k != "seconds"} not in known]
        (out / "images.json.tmp").write_text(json.dumps(kept, indent=1) + "\n")
        (out / "images.json.tmp").replace(out / "images.json")
        if not KEY.exists():
            run_cmd(["ssh-keygen", "-t", "ed25519", "-N", "", "-q", "-f", str(KEY)])
        runs = []
        for spec in args.runs.split(","):
            variant, workload, ram = spec.split(":")
            runs.append(Run(stack, variant, argparse.Namespace(**{**vars(args), "workload": workload, "ram": int(ram)}), out, f"{variant}-{workload}-{ram}"))
        for r in runs:
            r.start()
            time.sleep(5)
        for r in runs:
            r.join()
    receipt(out, args)


if __name__ == "__main__":
    main()
