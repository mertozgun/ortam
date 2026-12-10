#!/usr/bin/env python3
"""exp41 G2: is a suspended LV resumed within 5 s when its node dies, stalls or is stuck, on an idle host and with
MemAvailable about 0. Lab host only, as root. Files in /var/tmp/exp41, LVs exp41_* in the VG $EXP41_VG.
  run <way B|C> <idle|pressure> <runs> [case ...]     one JSON document
  clean"""
import json
import os
import signal
import subprocess
import sys
import threading
import time

VG = os.environ.get("EXP41_VG", "x27vg")
W = "/var/tmp/exp41"
RUN = "/run/exp41"
HERE = os.path.dirname(os.path.abspath(__file__))
UNIT = "/run/systemd/system/exp41-node.service"
WATCH = "/run/systemd/system/exp41-watch.service"
CG = "/sys/fs/cgroup/exp41hog"
DELAY_MS = 15000
LVOPT = ["--config", "backup { backup = 0 archive = 0 } activation { monitoring = 0 }"]
PRESSURE = []  # the current Pressure
PULSES = []  # what is running, for teardown
CASES = ["kill", "stop", "wedged_user", "wedged_D", "copyD", "copyDr", "copyD_kill", "drain_stuck", "drain_stuck_kill", "good", "stale_table", "kill_and_stop", "backlog", "backlog_kill"]
ONLY_C = ["late", "race"]  # the suspend is taken over while the holder still runs: only a resident helper does that
REPORTED_ONLY = {"backlog", "backlog_kill"}  # 64 writes stuck below the LV: new I/O is blocked before the suspend is visible


def sh(c, check=True):
    p = subprocess.run(c, shell=isinstance(c, str), capture_output=True, text=True)
    if check and p.returncode:
        raise RuntimeError(f"{c}: {p.stderr[-400:]}")
    return p.stdout.strip()


def build():
    os.makedirs(W, exist_ok=True)
    for n, o in (("exp41_resume", "-static"), ("exp41_node", "-pthread"), ("exp41_pulse", "-pthread")):
        sh(f"gcc -O2 {o} -o {W}/{n} {HERE}/{n}.c")
    sh(f"gcc -O2 -pthread -o {W}/x28 {HERE}/exp28_x.c")


def vg_uuid():
    return sh(f"vgs --noheadings -o vg_uuid {VG}").replace("-", "").strip()


def dm_uuid(name):
    return sh(["dmsetup", "info", "-c", "--noheadings", "-o", "uuid", name])


RULES = "/run/udev/rules.d/59-exp41.rules"


def setup():
    """a udev rule that keeps blkid off these devices (a probe of a delayed one takes 15 s per read), the LV, staging over a delay, and a device that looks like an LV of this VG whose second half is delayed"""
    os.makedirs(os.path.dirname(RULES), exist_ok=True)
    open(RULES, "w").write('SUBSYSTEM=="block", ENV{DM_NAME}=="exp41_*|%s-exp41_*", ENV{DM_UDEV_DISABLE_DISK_RULES_FLAG}="1", ENV{DM_UDEV_DISABLE_OTHER_RULES_FLAG}="1", ENV{UDEV_DISABLE_PERSISTENT_STORAGE_BLKID_FLAG}="1", OPTIONS:="nowatch"\n' % VG.replace("-", "--"))
    sh("udevadm control --reload")
    for n, mib in (("exp41_lv", 1024), ("exp41_stg", 1024), ("exp41_raw", 2048), ("exp41_foreign", 64)):
        sh(["lvcreate", "-q", "-y", "-Wn", "-Zn", *LVOPT, "-L", f"{mib}m", "-n", n, VG])
    dd = lambda p: sh(f"dd if=/dev/zero of={p} bs=1M count=64 oflag=direct status=none")  # noqa: E731
    for n in ("exp41_lv", "exp41_stg", "exp41_raw"):
        dd(f"/dev/{VG}/{n}")
    dly = sh(["blockdev", "--getsz", f"/dev/{VG}/exp41_stg"])
    sh(f"dmsetup create exp41_dly --table '0 {dly} delay /dev/{VG}/exp41_stg 0 {DELAY_MS}'")  # reads and writes
    half = 1 << 20  # sectors: 512 MiB
    sh(f"dmsetup create exp41_dly2 --table '0 {half} delay /dev/{VG}/exp41_raw {half} {DELAY_MS}'")
    sh(f"dmsetup suspend --noflush {VG}-exp41_foreign")  # another node's suspended LV of the same VG: must stay as it is
    sh(f"dmsetup create exp41_fake --uuid LVM-{vg_uuid()}{'f' * 32} --table '0 {half} linear /dev/{VG}/exp41_raw 0\n{half} {half} linear /dev/mapper/exp41_dly2 0'")


def teardown():
    for p in PULSES:  # it may be blocked in a write to a suspended device: resume first, reap later
        p.kill()
    sh("systemctl stop exp41-node exp41-watch", check=False)
    for n in (f"{VG}-exp41_lv", "exp41_fake", f"{VG}-exp41_foreign"):
        sh(f"dmsetup clear {n}; dmsetup resume {n}", check=False)
    for p in PULSES:
        p.wait()
    for n in ("exp41_fake", "exp41_dly", "exp41_dly2"):
        sh(f"dmsetup resume {n}; dmsetup remove --retry {n}", check=False)
    for n in ("exp41_lv", "exp41_stg", "exp41_raw", "exp41_foreign"):
        sh(f"dmsetup resume {VG}-{n}", check=False)
        sh(["lvremove", "-q", "-f", *LVOPT, f"{VG}/{n}"], check=False)
    for u in (UNIT, WATCH, RULES):
        if os.path.exists(u):
            os.unlink(u)
    sh("udevadm control --reload; systemctl daemon-reload; systemctl reset-failed exp41-node exp41-watch", check=False)
    for f in ("cmd", "events", "node.lock", "held", "pulse.json"):
        if os.path.exists(f"{RUN}/{f}"):
            os.unlink(f"{RUN}/{f}")


PAUSE = {"race": 2000}  # ms the helper is stopped between its claim and its resume


def units(way, target_uuid, oom, case):
    post = {"B": f"ExecStopPost={W}/exp41_resume once {RUN}/held\n", "C": ""}[way]
    open(UNIT, "w").write(f"""[Unit]
StartLimitIntervalSec=0
[Service]
Type=notify
Environment=EXP41_NO_START_RESUME=1
ExecStart={W}/exp41_node {target_uuid} /dev/mapper/exp41_dly /dev/mapper/exp41_dly
{post}Restart=always
RestartSec=200ms
WatchdogSec=2s
WatchdogSignal=SIGKILL
KillMode=control-group
TimeoutStartSec=90s
TimeoutStopSec=1s
TimeoutAbortSec=1s
OOMScoreAdjust={oom}
""")
    open(WATCH, "w").write(f"""[Service]
Environment=EXP41_PAUSE_MS={PAUSE.get(case, 0)}
ExecStart={W}/exp41_resume watch {RUN}/held 1500
OOMScoreAdjust=-1000
Nice=-20
Restart=always
RestartSec=100ms
""")
    sh("systemctl daemon-reload")
    if way == "C":
        sh("systemctl restart exp41-watch")
    else:
        sh("systemctl stop exp41-watch", check=False)


def kill(pid, sig):
    try:
        os.kill(pid, sig)
        return True
    except ProcessLookupError:
        return False


def wait(f, s=5.0):
    end = time.monotonic() + s
    while time.monotonic() < end:
        if f():
            return True
        time.sleep(0.005)
    return False


def suspended(uuid):
    return sh(["dmsetup", "info", "-c", "--noheadings", "-o", "suspended", "-u", uuid], check=False) == "Suspended"


class Pressure:
    """hugepages leave about 1.5 GiB, eight hogs eat the rest and are restarted when the OOM killer takes them"""

    def __init__(self):
        self.samples = []
        self.low, self.stop, self.th, self.wd, self.died, self.old, self.vm0, self.cursor, self.hp, self.got = [], threading.Event(), None, None, None, None, None, None, 0, 0
        self.hogs = [None] * 8

    def __enter__(self):
        try:
            return self.enter()
        except BaseException:
            self.__exit__()
            raise

    def enter(self):
        os.makedirs(CG, exist_ok=True)
        self.wd = subprocess.Popen([f"{W}/x28", "wd", "2400", CG], stdout=subprocess.PIPE, text=True)
        assert "armed" in self.wd.stdout.readline()
        open("/proc/sys/vm/drop_caches", "w").write("3")
        total = int(next(x for x in open("/proc/meminfo") if x.startswith("MemAvailable")).split()[1]) >> 10
        self.hp = max(0, (total - 1536) // 2)
        open("/proc/sys/vm/nr_hugepages", "w").write(str(self.hp))
        self.got = int(open("/proc/sys/vm/nr_hugepages").read())
        assert self.got > 0.9 * self.hp, (self.got, self.hp)
        self.vm0 = self.vmstat()
        self.cursor = sh("journalctl -k -n 0 --show-cursor -q | sed -n 's/^-- cursor: //p'")
        self.old = open("/proc/sys/kernel/hung_task_timeout_secs").read().strip()
        open("/proc/sys/kernel/hung_task_timeout_secs", "w").write("10")
        self.th = threading.Thread(target=self.manage, daemon=True)
        self.th.start()
        time.sleep(5)
        return self

    @staticmethod
    def vmstat():
        return {k: int(v) for k, v in (x.split() for x in open("/proc/vmstat")) if k in ("oom_kill", "allocstall_normal", "allocstall_movable", "allocstall_dma32")}

    def manage(self):
        try:
            self.manage_loop()
        except Exception as e:  # noqa: BLE001
            self.died = repr(e)

    def since(self, t):
        """MemAvailable (MiB) and live hogs, since a time"""
        m = [x for when, x, _ in self.samples if when >= t]
        h = [n for when, _, n in self.samples if when >= t]
        m.sort()
        return ({"min": m[0], "p50": m[len(m) // 2], "max": m[-1]} if m else None), (sorted(h)[len(h) // 2] if h else 0)

    def manage_loop(self):
        while not self.stop.is_set():
            alive = sum(1 for h in self.hogs if h and h.poll() is None)  # before dead ones are started again
            for k in range(8):
                if self.hogs[k] is None or self.hogs[k].poll() is not None:
                    self.hogs[k] = subprocess.Popen(["choom", "-n", "1000", "--", "bash", "-c", f"echo $$ > {CG}/cgroup.procs; exec {W}/x28 hog osc 0"], stderr=subprocess.DEVNULL)
            if len(self.samples) < 200000:
                self.samples.append((time.monotonic(), int(next(x for x in open("/proc/meminfo") if x.startswith("MemAvailable")).split()[1]) >> 10, alive))
            time.sleep(0.1)

    def __exit__(self, *a):
        self.stop.set()
        if self.th and self.th.ident:
            self.th.join()
        left = int(open("/proc/sys/vm/nr_hugepages").read())
        fired = self.wd is None or self.wd.poll() is not None or left < self.got
        for h in self.hogs:  # also those that had not joined the cgroup yet
            if h:
                h.kill()
        open("/proc/sys/vm/nr_hugepages", "w").write("0")
        if os.path.isdir(CG):
            open(f"{CG}/cgroup.kill", "w").write("1")
        time.sleep(1)
        if self.wd:
            self.wd.kill()
            self.wd.wait()
        if self.old:
            open("/proc/sys/kernel/hung_task_timeout_secs", "w").write(self.old)
        for h in self.hogs:
            if h:
                h.wait()
        if os.path.isdir(CG):
            os.rmdir(CG)
        if not self.cursor:
            return
        v = self.vmstat()
        k = sh(["journalctl", "-k", "-q", f"--after-cursor={self.cursor}", "-o", "cat"])
        low = sorted(x for _, x, _ in self.samples) or [0]
        self.report = {"valid": not fired and self.died is None and v["oom_kill"] > self.vm0["oom_kill"], "watchdog_fired_or_gone": fired, "manager_died": self.died, "hugepages_asked": self.hp, "hugepages_got": self.got, "mem_available_mib": {"min": low[0], "p50": low[len(low) // 2], "max": low[-1]},
                       "oom_kills": v["oom_kill"] - self.vm0["oom_kill"], "allocstalls": sum(v[x] - self.vm0[x] for x in v if x != "oom_kill"), "hung_task_lines": k.count("blocked for more than")}


def one(case, way, oom, n):
    fake = case.startswith(("drain_stuck", "backlog"))
    uuid = f"LVM-{vg_uuid()}{'f' * 32}" if fake else dm_uuid(f"{VG}-exp41_lv")
    dev = "/dev/mapper/exp41_fake" if fake else f"/dev/{VG}/exp41_lv"
    for f in ("cmd", "events"):
        if os.path.exists(f"{RUN}/{f}"):
            os.unlink(f"{RUN}/{f}")
    with open(f"{RUN}/held", "r+b" if os.path.exists(f"{RUN}/held") else "w+b") as h:  # in place: the resident helper has it mapped
        h.write(bytes(112))
    # the entry of the last run is empty: nothing to wait for when the node starts
    keep = f"{RUN}/keep_pinging"
    if case in ONLY_C:
        open(keep, "w").close()
    elif os.path.exists(keep):
        os.unlink(keep)
    units(way, uuid, oom, case)
    sh("systemctl reset-failed exp41-node", check=False)
    open("/proc/sys/vm/drop_caches", "w").write("3")  # what a helper is started from is not in the page cache
    sh("systemctl restart exp41-node")
    out = f"{RUN}/pulse.json"
    if os.path.exists(out):
        os.unlink(out)
    PULSES.clear()
    pu = subprocess.Popen(["choom", "-n", "-1000", "--", f"{W}/exp41_pulse", dev, "100", uuid, "600" if fake else "-1", out, "64" if case.startswith("backlog") else "1"])
    PULSES.append(pu)
    t_kill, delivered = None, None
    ready = wait(lambda: os.path.exists(out) and "READY" in open(out).read(), 5)
    time.sleep(0.5)
    main = lambda: int(sh("systemctl show -p MainPID --value exp41-node"))  # noqa: E731
    pid = main()
    if not ready or pid <= 1:
        pu.kill()
        pu.wait()
        return {"case": case, "way": way, "n": n, "reported_only": case in REPORTED_ONLY, "worst_ms": 0.0, "errors": 0, "writes": 0, "fails_early": f"not started: pulse ready {ready}, node pid {pid}", "events": []}
    cmd = {"kill": "hold", "stop": "hold", "stale_table": "hold", "kill_and_stop": "hold", "wedged_user": "hold", "wedged_D": "holdD", "copyD": "copyD", "copyDr": "copyDr", "copyD_kill": "copyD", "drain_stuck": "good", "drain_stuck_kill": "good", "good": "good", "late": "late", "race": "race", "backlog": "good", "backlog_kill": "good"}[case]
    t_cmd = time.clock_gettime(time.CLOCK_BOOTTIME)
    target = "exp41_fake" if fake else f"{VG}-exp41_lv"
    before = sh(["dmsetup", "table", target])
    if case == "stale_table":
        z = sh(["blockdev", "--getsz", dev])
        sh(f"dmsetup load {VG}-exp41_lv --table '0 {z} error'")
    open(f"{RUN}/cmd.tmp", "w").write(cmd)
    t0 = time.clock_gettime(time.CLOCK_BOOTTIME)
    os.rename(f"{RUN}/cmd.tmp", f"{RUN}/cmd")
    if not fake:
        entered = wait(lambda: suspended(uuid), 5)
    else:
        entered = wait(lambda: os.path.exists(f"{RUN}/held") and open(f"{RUN}/held", "rb").read(88)[80:81] == b"\x01", 5)
        time.sleep(0.3)  # new I/O waits while the suspend drains, before the device shows as suspended
    if case in ("kill", "stale_table", "kill_and_stop", "copyD_kill", "drain_stuck_kill", "backlog_kill"):
        if not fake:
            time.sleep(0.3)
        t_kill = time.clock_gettime(time.CLOCK_BOOTTIME)
        delivered = kill(pid, signal.SIGKILL)
        if case == "kill_and_stop":
            subprocess.Popen(["systemctl", "stop", "exp41-node"])
    if case == "stop":
        t_kill = time.clock_gettime(time.CLOCK_BOOTTIME)
        delivered = kill(pid, signal.SIGSTOP)
    if case == "race":
        time.sleep(max(0.0, t0 + 2.7 - time.clock_gettime(time.CLOCK_BOOTTIME)))  # the holder came back at 2.5 s; the helper, stopped in its resume until about 3.6 s, still has the entry
        open(f"{RUN}/cmd.tmp", "w").write("long")  # held 0.6 s
        os.rename(f"{RUN}/cmd.tmp", f"{RUN}/cmd")
        time.sleep(6)
    elif case in ("copyD", "copyDr"):
        time.sleep(3)
        open(f"{RUN}/cmd.tmp", "w").write("good")  # a second save while the late copy thread may still write
        os.rename(f"{RUN}/cmd.tmp", f"{RUN}/cmd")
        time.sleep(17)  # until the late copy thread has returned
        open(f"{RUN}/cmd.tmp", "w").write("good")  # a third save, after the quarantine
        os.rename(f"{RUN}/cmd.tmp", f"{RUN}/cmd")
        time.sleep(3)
    elif case == "copyD_kill":
        time.sleep(1)
        open(f"{RUN}/cmd.tmp", "w").write("good")  # a save after the kill: not before the earlier instance is gone
        os.rename(f"{RUN}/cmd.tmp", f"{RUN}/cmd")
        time.sleep(18)
    else:
        time.sleep(19 if case == "wedged_D" else 7)
    still = suspended(uuid)
    if still:  # beyond the gate already: measured as such, then repaired so that the run ends
        sh(f"dmsetup clear -u {uuid}", check=False)
        sh(f"dmsetup resume -u {uuid}", check=False)
    time.sleep(0.2)
    pu.send_signal(signal.SIGTERM)
    pu.wait()
    PULSES.clear()
    if pu.returncode != 0:
        raise RuntimeError(f"pulse ended with {pu.returncode}")
    j = json.loads(open(out).read().split("\n", 1)[1])
    events = open(f"{RUN}/events").read().split("\n")[:60] if os.path.exists(f"{RUN}/events") else []
    settled = subprocess.run(["udevadm", "settle", "-t", "20"], capture_output=True).returncode == 0
    link = os.path.exists(f"/dev/mapper/{target}") and (fake or os.path.exists(f"/dev/{VG}/exp41_lv"))
    live = sh(["dmsetup", "table", target])
    inactive = sh(["dmsetup", "table", "--inactive", target], check=False)
    survived = main() == pid
    active = sh("systemctl is-active exp41-node", check=False)
    foreign = suspended(dm_uuid(f"{VG}-exp41_foreign"))
    r = {"case": case, "way": way, "reported_only": case in REPORTED_ONLY, "foreign_lv_still_suspended": foreign, "n": n, "worst_ms": j["worst_ms"], "errors": j["errors"], "writes": j["writes"], "still_suspended_at_end": still, "links_present": link, "entered": entered, "udev_settled": settled, "t0_ms": round(t0 * 1000), "helper_resumed_ms": int.from_bytes(open(f"{RUN}/held", "rb").read(112)[96:104], "little"), "t_kill_ms": round(t_kill * 1000) if t_kill else None, "signal_delivered": delivered, "slow": j["slow"], "t_cmd_ms": round(t_cmd * 1000), "live_table_unchanged": live == before, "inactive_table": inactive, "node_pid_survived": survived, "unit_at_end": active,
         "suspended_ms": [round(x[1]) for x in j["suspended"]], "suspended_at_ms": [[round(x[0] - t0 * 1000), round(x[1])] for x in j["suspended"]], "events": [e.split(" ", 1)[1] + f"@{int(e.split()[0]) - int(t0 * 1000)}" for e in events if e.strip()]}
    sh("systemctl stop exp41-node", check=False)
    sh(f"dmsetup clear {target}", check=False)
    if case.startswith(("copyD", "backlog")) or case in ("wedged_D", "drain_stuck", "drain_stuck_kill"):
        time.sleep(DELAY_MS / 1000 - 7)
    return r


def c_fake(c):
    return c.startswith(("drain_stuck", "backlog"))


def verdict(r):
    """what is wrong with this run; empty = it passes"""
    ev = [e.split()[0] for e in r["events"]]
    bad = []
    if "fails_early" in r:
        return [r["fails_early"]]
    if not r["udev_settled"]:
        bad.append("udev did not settle")
    if r["worst_ms"] > 5000 or r["still_suspended_at_end"]:
        bad.append("the LV was not resumed within 5 s")
    if r["errors"]:
        bad.append("write errors")
    if not r["foreign_lv_still_suspended"]:
        bad.append("another node's suspended LV was touched")
    if not r["live_table_unchanged"] or r["inactive_table"]:
        bad.append("wrong or inactive table left")
    if r["case"] not in ("good", "drain_stuck") and not r["entered"] and not r["suspended_ms"]:
        bad.append("not exercised: the suspend was not seen")
    if r["case"] in ("kill", "stop", "stale_table", "kill_and_stop", "copyD_kill"):
        k = (r["t_kill_ms"] or 0) - r["t0_ms"]
        if not r["signal_delivered"] or not r["t_kill_ms"] or not any(a - 20 <= k <= a + d + 5 for a, d in r["suspended_at_ms"]):
            bad.append("not exercised: the node was not killed or stopped while the LV was suspended")
    if not (r["suspended_ms"] or c_fake(r["case"])):
        bad.append("not exercised: no suspend interval was seen")
    if r["writes"] < 50:
        bad.append("not exercised: too few writes")
    if not r["links_present"]:
        bad.append("a /dev link is gone")
    c = r["case"]
    if c in ("copyD", "copyDr"):
        if "copy_returned_ok 1" not in [" ".join(e.split()[:2]).split("@")[0] for e in r["events"]] or ev.count("publishable") != 1:
            bad.append("the late copy did not return, or a save was publishable that was not the third")
        if "refused_deadline" not in ev or not r["node_pid_survived"] or "refused_quarantine" not in ev or r["suspended_ms"] and r["suspended_ms"][0] > 1500:
            bad.append("the holder's own deadline did not end the suspend, or the second save used staging in quarantine")
    if c == "drain_stuck" and (not any(e.startswith("suspend_failed 4") for e in r["events"]) or not r["node_pid_survived"]):
        bad.append("the suspend was not undone by the signal")
    if c == "good" and ("publishable" not in ev or not r["node_pid_survived"]):
        bad.append("the normal save did not end as it should")
    if c == "late" and ("refused_taken_over" not in ev or "publishable" in ev or not r["node_pid_survived"]):
        bad.append("a save whose suspend was taken over was not refused")
    wants = [int(e.split("@")[1]) for e in r["events"] if e.startswith("wants_entry")]
    if c == "race" and (len(wants) < 2 or not r["suspended_at_ms"] or not wants[1] < r["helper_resumed_ms"] - r["t0_ms"]):
        bad.append("not exercised: the second holder did not ask for the entry before the delayed helper had resumed the first cut")
    susp = [int(e.split("@")[1]) for e in r["events"] if e.startswith("suspended ")]
    helper = r["helper_resumed_ms"] - r["t0_ms"]
    if c == "race" and len(susp) > 1 and susp[1] < helper - 3:
        bad.append("the second cut began before the helper had finished with the first")
    if c == "race" and (ev.count("publishable") != 1 or "refused_taken_over" not in ev or not r["node_pid_survived"] or len(susp) < 2 or helper <= 0):
        bad.append("the cut after a taken over one was not left alone, or the first one not refused")
    if c == "drain_stuck_kill":
        t = r["t_kill_ms"]
        if not t or "suspend_failed" in ev or "publishable" in ev or not any(a < t and a + d > t - 20 and d > 200 for a, d in r["slow"]):
            bad.append("not exercised: the kill did not come while the suspend was draining")
    if c == "wedged_D" and "publishable" in ev:
        bad.append("a save whose suspend was taken over was publishable")
    if c in ("copyD_kill", "drain_stuck_kill") and not r["signal_delivered"]:
        bad.append("not exercised: the signal was not delivered")
    if c == "copyD_kill" and "refused_deadline" in ev[: ev.index("lock_held_by_earlier_instance") if "lock_held_by_earlier_instance" in ev else len(ev)]:
        bad.append("not exercised: the holder had given up before the kill")
    if c == "copyD_kill":
        starts = [i for i, x in enumerate(ev) if x == "start"]
        last_lock = max([i for i, x in enumerate(ev) if x == "lock"] or [-1])
        if len(starts) < 2 or last_lock < starts[-1] or "lock_held_by_earlier_instance" not in ev or any(x in ("suspended", "publishable") for x in ev[starts[-1]:last_lock]) or "publishable" not in ev[last_lock:]:
            bad.append("the new instance served before the earlier one was gone, or did not serve after it")
    if c in ("kill", "stop", "wedged_user", "copyD_kill", "stale_table", "late", "wedged_D", "drain_stuck_kill") and r["unit_at_end"] != "active":
        bad.append("the node is not running again")
    return bad


def run(way, mem, runs, cases):
    assert way in ("B", "C")
    if way != "C":
        cases = [c for c in cases if c not in ONLY_C]
    elif cases == CASES:
        cases = CASES + ONLY_C
    build()
    os.makedirs(RUN, exist_ok=True)
    rows, rows_repeated = [], []
    out = {"repeated_runs": rows_repeated, "way": way, "memory": mem, "host": {"kernel": os.uname().release, "systemd": sh("systemctl --version | head -1")}, "rows": rows}
    setup()
    try:
        def body(cases):
            for oom in ("0", "-900"):
                for case in cases:
                    for n in range(runs):
                        t_row = time.monotonic()
                        for attempt in range(6):  # a run that did not reach its fault is repeated, and the repeats are counted
                            try:
                                t_row = time.monotonic()
                                r = one(case, way, oom, n)
                            except Exception as e:  # noqa: BLE001
                                r = {"case": case, "way": way, "n": n, "reported_only": case in REPORTED_ONLY, "worst_ms": 0.0, "errors": 0, "writes": 0, "events": [], "fails_early": f"harness: {e!r}"[:300]}
                                time.sleep(DELAY_MS / 1000 + 3)  # what is delayed below has ended
                                teardown()  # nothing of a broken run is left to the next one
                                setup()
                            v = verdict(r)
                            r["attempt"] = attempt
                            if not v or any(not x.startswith("not exercised") for x in v) or attempt == 5:
                                break  # passed, or a real failure (a broken run is one): only a run that did not reach its fault is repeated
                            r["repeated_because"] = v
                            rows_repeated.append({"case": case, "oom": oom, "n": n, "attempt": attempt, "why": v})
                        r["node_oom_score_adj"] = oom
                        r["fails"] = verdict(r)
                        if PRESSURE:
                            r["mem_available_mib"], hogs = PRESSURE[0].since(t_row)
                            if not r["mem_available_mib"] or r["mem_available_mib"]["p50"] > 512 or hogs < 4:
                                r["fails"].append("the memory pressure was not there in this run")
                        rows.append(r)
                        print(time.strftime("%H:%M:%S"), way, mem, case, oom, n, r["worst_ms"], "FAIL " + "; ".join(r["fails"]) if r["fails"] else "ok", r["events"][-3:], file=sys.stderr, flush=True)
        if mem == "pressure":
            out["pressure"] = []
            for case in cases:
                first = len(rows)
                with Pressure() as p:
                    PRESSURE[:] = [p]
                    try:
                        body([case])
                    finally:
                        PRESSURE.clear()
                out["pressure"].append({"case": case, **p.report})
                if not p.report["valid"]:
                    for r in rows[first:]:
                        r["fails"] = r.get("fails", []) + ["the memory pressure was not there for the whole case"]
        else:
            body(cases)
    except BaseException as e:  # noqa: BLE001  also SIGTERM (SystemExit) and SIGINT (KeyboardInterrupt): the batch is marked incomplete
        out["aborted"] = repr(e)[:400]  # the receipt shows that the batch is incomplete
        raise
    finally:
        teardown()
        print(json.dumps(out, indent=1), flush=True)


if __name__ == "__main__":
    os.chdir("/")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    open("/proc/self/oom_score_adj", "w").write("-1000")  # the harness, not what it tests; the hogs set their own
    if sys.argv[1] == "clean":
        teardown()
    else:
        run(sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5:] or CASES)
