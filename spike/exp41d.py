#!/usr/bin/env python3
"""exp41 way D: an independent unit (exp41d_poll) that resumes volumes of the node which stay suspended; no shared table, no watchdog, no
ExecStopPost, no TimeoutStopSec settings, no resume code in the node. Same cases as G2 (exp41_g2.py), plus many legitimate cuts (no false
resume), the poller firing in the middle of a cut, and a drive that answers nothing for 20 s. Lab host only, as root.
  run <idle|pressure> <runs> [case ...]     one JSON document
  clean"""
import json
import os
import signal
import subprocess
import sys
import time

import exp41_g2 as g

VG, W, RUN = g.VG, g.W, g.RUN
sh, wait, kill, suspended = g.sh, g.wait, g.kill, g.suspended
g.ARMED = []
UNIT, POLL = g.UNIT, "/run/systemd/system/exp41-poll.service"
BOUND_MS = 2500
CASES = ["kill", "stop", "wedged_user", "wedged_D", "copyD", "copyDr", "copyD_kill", "drain_stuck", "drain_stuck_kill", "good", "stale_table", "kill_and_stop", "late", "race"]
MANY = ["legit1000", "rounds80"]
STALL = ["ds_idle", "ds_cut", "ds_drain", "ds_wedge"]
WORD = {"kill": "hold", "stop": "hold", "stale_table": "hold", "kill_and_stop": "hold", "wedged_user": "hold", "wedged_D": "holdD", "copyD": "copyD", "copyDr": "copyDr", "copyD_kill": "copyD",
        "drain_stuck": "good", "drain_stuck_kill": "good", "good": "good", "late": "late", "race": "race"}
NO_RESUME_EXPECTED = ("good", "copyD", "copyDr", "drain_stuck", "drain_stuck_kill", "legit1000", "rounds80", "ds_idle", "ds_cut", "ds_drain")
XRULES = "/run/udev/rules.d/59-exp41x.rules"


def build():
    g.build()
    sh(f"gcc -O2 -static -pthread -o {W}/exp41d_poll {g.HERE}/exp41d_poll.c")
    sh(f"gcc -O2 -pthread -o {W}/exp41d_node {g.HERE}/exp41d_node.c")


def setup():
    g.setup()
    open(XRULES, "w").write('SUBSYSTEM=="block", ENV{DM_NAME}=="x32*", ENV{DM_UDEV_DISABLE_DISK_RULES_FLAG}="1", ENV{DM_UDEV_DISABLE_OTHER_RULES_FLAG}="1", ENV{UDEV_DISABLE_PERSISTENT_STORAGE_BLKID_FLAG}="1", OPTIONS:="nowatch"\n')
    sh("udevadm control --reload")
    for n, mib in (("exp41_drv", 1024), ("exp41_nb", 1024)):
        sh(["lvcreate", "-q", "-y", "-Wn", "-Zn", *g.LVOPT, "-L", f"{mib}m", "-n", n, VG])
        sh(f"dd if=/dev/zero of=/dev/{VG}/{n} bs=1M count=64 oflag=direct status=none")
    z = sh(["blockdev", "--getsz", f"/dev/{VG}/exp41_drv"])
    sh(f"dmsetup create x32drive --table '0 {z} linear /dev/{VG}/exp41_drv 0'")
    sh(f"dmsetup create exp41_afv --uuid LVM-{g.vg_uuid()}{'a' * 32} --table '0 {z} linear /dev/mapper/x32drive 0'")
    sh(f"dmsetup create -r x32twin --table '0 {z} linear /dev/mapper/x32drive 0'")
    sh(f"truncate -s 64M {W}/neigh.img; dd if=/dev/zero of={W}/neigh.img bs=1M count=64 conv=fsync status=none")


def teardown():
    disarm()
    for p in g.PULSES:
        p.kill()
    if os.path.exists(f"{RUN}/cmd"):
        os.unlink(f"{RUN}/cmd")  # a node that is started again must not find a command
    sh("systemctl kill -s KILL exp41-node", check=False)  # it must not suspend again while the devices are released
    sh("dmsetup resume x32drive; dmsetup clear exp41_afv; dmsetup resume exp41_afv; dmsetup clear exp41_fake; dmsetup resume exp41_fake", check=False)
    sh(f"dmsetup clear {VG}-exp41_nb; dmsetup resume {VG}-exp41_nb; dmsetup clear {VG}-exp41_lv; dmsetup resume {VG}-exp41_lv", check=False)
    sh("systemctl stop exp41-poll exp41-node", check=False)
    for p in g.PULSES:
        p.wait()
    for n in ("exp41_afv", "x32twin", "x32drive"):
        sh(f"dmsetup remove --retry {n}", check=False)
    for n in ("exp41_drv", "exp41_nb"):
        sh(["lvremove", "-q", "-f", *g.LVOPT, f"{VG}/{n}"], check=False)
    g.teardown()
    for f in (f"{W}/neigh.img", f"{RUN}/pulse_nb.json", f"{RUN}/pulse_root.json"):
        if os.path.exists(f):
            os.unlink(f)
    for u in (POLL, XRULES):
        if os.path.exists(u):
            os.unlink(u)
    sh("udevadm control --reload; systemctl daemon-reload; systemctl reset-failed exp41-poll", check=False)
    for f in ("poll.log",):
        if os.path.exists(f"{RUN}/{f}"):
            os.unlink(f"{RUN}/{f}")


def units(uuid, uuid2, dread, oom, case, poller):
    open(UNIT, "w").write(f"""[Unit]
StartLimitIntervalSec=0
[Service]
Type=exec
ExecStart={W}/exp41d_node {uuid} /dev/mapper/exp41_dly {dread} {uuid2}
Restart=always
RestartSec=200ms
OOMScoreAdjust={oom}
""")
    fast = 10
    open(POLL, "w").write(f"""[Unit]
StartLimitIntervalSec=0
[Service]
Environment=EXP41_PAUSE_MS={2000 if case == 'race' else 0}
ExecStart={W}/exp41d_poll 250 1000 {fast} LVM-{g.vg_uuid()} {VG.replace('-', '--')}-exp41_lv exp41_fake exp41_afv {VG.replace('-', '--')}-exp41_nb
StandardError=append:{RUN}/poll.log
OOMScoreAdjust=-1000
Nice=-20
Restart=always
RestartSec=100ms
""")
    sh("systemctl daemon-reload")


def disarm():
    for p in g.ARMED:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.wait()
    g.ARMED.clear()


def send(word):
    wait(lambda: not os.path.exists(f"{RUN}/cmd"), 5)  # the node has taken the one before
    open(f"{RUN}/cmd.tmp", "w").write(word)
    os.rename(f"{RUN}/cmd.tmp", f"{RUN}/cmd")


def events(t0):
    ev = open(f"{RUN}/events").read().split("\n")[:400] if os.path.exists(f"{RUN}/events") else []
    return [(e.split()[1], int(e.split()[2]), int(e.split()[0]) - round(t0 * 1000)) for e in ev if e.strip()]


def pollog(t0):
    """what the poller did since t0: (ms since t0, what, uuid, n)"""
    out = []
    if os.path.exists(f"{RUN}/poll.log"):
        for x in open(f"{RUN}/poll.log"):
            f = x.split()
            if len(f) == 5 and f[0] == "exp41d_poll" and int(f[1]) >= t0 * 1000 - 100:
                out.append([int(f[1]) - round(t0 * 1000), f[2], f[3][-8:], int(f[4])])
    return out


def pulse(dev, off, uuid, stuck, out, nthreads="1"):
    if os.path.exists(out):
        os.unlink(out)
    p = subprocess.Popen(["choom", "-n", "-1000", "--", f"{W}/exp41_pulse", dev, str(off), uuid, str(stuck), out, nthreads])
    g.PULSES.append(p)
    return p


def done(p, out):
    p.send_signal(signal.SIGTERM)
    p.wait()
    if p in g.PULSES:
        g.PULSES.remove(p)
    if p.returncode != 0:
        raise RuntimeError(f"pulse ended with {p.returncode}")
    return json.loads(open(out).read().split("\n", 1)[1])


def one(case, oom, n, poller):
    fake = case.startswith("drain_stuck")
    stall = case.startswith("ds_")
    uuid = f"LVM-{g.vg_uuid()}{'f' * 32}" if fake else f"LVM-{g.vg_uuid()}{'a' * 32}" if stall else g.dm_uuid(f"{VG}-exp41_lv")
    uuid2 = g.dm_uuid(f"{VG}-exp41_nb")
    dev = "/dev/mapper/exp41_fake" if fake else "/dev/mapper/exp41_afv" if stall else f"/dev/{VG}/exp41_lv"
    target = "exp41_fake" if fake else "exp41_afv" if stall else f"{VG}-exp41_lv"
    for f in ("cmd", "events", "poll.log"):
        if os.path.exists(f"{RUN}/{f}"):
            os.unlink(f"{RUN}/{f}")
    units(uuid, uuid2, "/dev/mapper/x32twin" if stall else "/dev/mapper/exp41_dly", oom, case, poller)
    open("/proc/sys/vm/drop_caches", "w").write("3")
    sh("systemctl restart exp41-poll")
    sh("systemctl restart exp41-node")
    out = f"{RUN}/pulse.json"
    pu = pulse(dev, 100, uuid, 600 if fake else -1, out)
    extra = []
    if stall:
        for nm, dv in (("nb", f"/dev/{VG}/exp41_nb"), ("root", f"{W}/neigh.img")):
            extra.append((nm, pulse(dv, 10, uuid2, -1, f"{RUN}/pulse_{nm}.json"), f"{RUN}/pulse_{nm}.json"))
    ok = wait(lambda: all(os.path.exists(o) and "READY" in open(o).read() for o in [out] + [e[2] for e in extra]), 8)
    time.sleep(0.5)
    main = lambda: int(sh("systemctl show -p MainPID --value exp41-node"))  # noqa: E731
    pid = main()
    if not ok or pid <= 1:
        raise RuntimeError(f"not started: pulse {ok}, node pid {pid}")
    before = sh(["dmsetup", "table", target])
    if case == "stale_table":
        z = sh(["blockdev", "--getsz", dev])
        sh(f"dmsetup load {target} --table '0 {z} error'")
    t0 = time.clock_gettime(time.CLOCK_BOOTTIME)
    t_kill, delivered, entered, t_back = None, None, None, None
    if case in MANY:
        send(case)
        n_s = 480  # ceiling
        ended = wait(lambda: "many_done" in (open(f"{RUN}/events").read() if os.path.exists(f"{RUN}/events") else ""), n_s)
        entered = ended
    elif stall:
        send("loop18@2")  # a neighbour's cuts go on
        time.sleep(1)
        if case in ("ds_cut", "ds_wedge"):  # the LV is suspended first, then the drive stalls, then the copy or the cutter reads from it
            send({"ds_cut": "copyDs", "ds_wedge": "holdDs"}[case])
            entered = wait(lambda: suspended(uuid), 5)
        # an independent process ends the stall whatever happens to this one
        armed = subprocess.Popen(["sh", "-c", "sleep 25; dmsetup resume x32drive"], start_new_session=True)
        g.ARMED.append(armed)
        sh("dmsetup suspend --noflush x32drive")
        t_stall = time.clock_gettime(time.CLOCK_BOOTTIME)
        if case == "ds_drain":
            time.sleep(0.3)
            send("good")
        time.sleep(max(0.0, t_stall + 20 - time.clock_gettime(time.CLOCK_BOOTTIME)))
        t_back = time.clock_gettime(time.CLOCK_BOOTTIME)  # the drive answers again from here on
        sh("dmsetup resume x32drive")
        t_back1 = time.clock_gettime(time.CLOCK_BOOTTIME)
        disarm()
        time.sleep(4)
    else:
        send(WORD[case])
        if not fake:
            entered = wait(lambda: suspended(uuid), 5)
        else:
            time.sleep(0.4)
            entered = None  # seen by the pulse's stall
        if case in ("kill", "stale_table", "kill_and_stop", "copyD_kill", "drain_stuck_kill"):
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
            time.sleep(max(0.0, t0 + 2.7 - time.clock_gettime(time.CLOCK_BOOTTIME)))  # the first holder came back at 2.5 s; the poller, stopped between its decision and its resume until about 3.2 s
            send("long")
            time.sleep(4)
        elif case in ("copyD", "copyDr"):
            time.sleep(3)
            send("good")  # a second save while the late copy thread may still write
            time.sleep(17)
            send("good")  # a third one, after the quarantine
            time.sleep(3)
        elif case == "copyD_kill":
            time.sleep(1)
            send("good")  # a save after the kill: not before the earlier instance is gone
            time.sleep(19)
        else:
            time.sleep(19 if case == "wedged_D" else 6)
    still = suspended(uuid)
    if still:
        sh(f"dmsetup clear -u {uuid}", check=False)
        sh(f"dmsetup resume -u {uuid}", check=False)
    if stall and suspended(uuid2):  # a neighbour's volume is not left suspended, its pulse must end
        sh(f"dmsetup resume -u {uuid2}", check=False)
    time.sleep(0.2)
    j = done(pu, out)
    neighbours = {nm: done(p, o) for nm, p, o in extra}
    settled = subprocess.run(["udevadm", "settle", "-t", "20"], capture_output=True).returncode == 0
    ev, pl = events(t0), pollog(t0)
    watching = [int(x.split()[4]) for x in open(f"{RUN}/poll.log") if x.split()[2:3] == ["watching"]] if os.path.exists(f"{RUN}/poll.log") else []
    poll_errors = [x.strip() for x in open(f"{RUN}/poll.log") if any(k in x for k in ("failed", "full"))][:5] if os.path.exists(f"{RUN}/poll.log") else []
    foreign = suspended(g.dm_uuid(f"{VG}-exp41_foreign"))
    r = {"case": case, "n": n, "t0_ms": round(t0 * 1000), "node_oom_score_adj": oom, "poller": poller, "worst_ms": j["worst_ms"], "errors": j["errors"], "writes": j["writes"], "entered": bool(entered), "udev_settled": settled, "foreign_lv_still_suspended": foreign,
         "still_suspended_at_end": still, "suspended_at_ms": [[round(x[0] - t0 * 1000), round(x[1])] for x in j["suspended"]][:60], "t_kill_ms": round((t_kill - t0) * 1000) if t_kill else None, "signal_delivered": delivered,
         "live_table_unchanged": sh(["dmsetup", "table", target]) == before, "inactive_table": sh(["dmsetup", "table", "--inactive", target], check=False), "node_pid_survived": main() == pid,
         "watching": watching[-1] if watching else 0, "poller_errors": poll_errors, "poller_restarts": sh("systemctl show -p NRestarts --value exp41-poll", check=False), "poller_active": sh("systemctl is-active exp41-poll", check=False),
         "unit_at_end": sh("systemctl is-active exp41-node", check=False), "links": os.path.exists(f"/dev/mapper/{target}"), "events": ev, "poller_log": pl, "slow": j["slow"],
         "neighbours": {k: {"worst_ms": v["worst_ms"], "errors": v["errors"], "writes": v["writes"]} for k, v in neighbours.items()}}
    if t_back:
        late = [round(a + d - t_back * 1000) for a, d in j["slow"] if a < t_back * 1000 and a + d >= t_back * 1000 and d >= 5000]  # what hung over the stall
        r["first_write_after_the_drive_ms"] = max(late) if late else None  # every write that hung, the last one to end, from the resume call
        r["resume_call_ms"] = round((t_back1 - t_back) * 1000)
        r["drive_back_ms"] = round((t_back - t0) * 1000)
    if case == "stop":
        kill(pid, signal.SIGKILL)
    sh("systemctl stop exp41-node", check=False)
    sh(f"dmsetup clear {target}", check=False)
    if case.startswith("copyD") or case in ("wedged_D", "drain_stuck", "drain_stuck_kill"):
        time.sleep(max(0, g.DELAY_MS / 1000 - 10))
    r["fails"] = verdict(r)
    return r


def drained(r):
    """the suspend was tried, and ended by the signal (EINTR) after the 1 s limit"""
    t = [e for e in r["events"] if e[0] == "suspend_try"]
    f = [e for e in r["events"] if e[0] == "suspend_failed"]
    return bool(t and f) and f[0][1] == 4 and f[0][2] - t[0][2] >= 900


def verdict(r):
    c, bad = r["case"], []
    ev = [e[0] for e in r["events"]]
    evd = {e[0]: e[1] for e in r["events"]}
    resumed = [p for p in r["poller_log"] if p[1] == "resumed"]
    if r["poller_active"] != "active" or r["poller_restarts"] != "0" or r["watching"] != 4 or r["poller_errors"]:
        bad.append(f"the poller is {r['poller_active']}, restarts {r['poller_restarts']}, watches {r['watching']}, errors {r['poller_errors']}")
    if r["errors"]:
        bad.append("write errors")
    if not r["foreign_lv_still_suspended"]:
        bad.append("another node's suspended LV was touched")
    if not r["live_table_unchanged"] or r["inactive_table"]:
        bad.append("wrong or inactive table left")
    if not r["udev_settled"] or not r["links"]:
        bad.append("udev did not settle or a link is gone")
    if r["still_suspended_at_end"]:
        bad.append("still suspended at the end")
    if c in MANY:
        if r["worst_ms"] > BOUND_MS:
            bad.append(f"the LV hung for more than {BOUND_MS} ms")
        if not r["entered"] or not evd.get("many_done"):
            bad.append("harness: the cuts did not end in time")
        elif evd.get("many_cuts") != (1000 if c.startswith("legit") else 960):
            bad.append(f"{evd.get('many_cuts')} cuts")
        else:
            if evd.get("many_refused"):
                bad.append(f"{evd['many_refused']} of {evd['many_cuts']} cuts were refused (resumed by somebody)")
            if resumed:
                bad.append(f"{len(resumed)} false resumes")
            if evd.get("many_suspend_failed"):
                bad.append("suspends failed")
        return bad
    if c.startswith("ds_"):
        nb = r["neighbours"]
        too_long_early = any(e[0] == "refused_too_long" and e[2] < r["drive_back_ms"] for e in r["events"])
        if c in ("ds_cut", "ds_wedge") and (not r["entered"] or "publishable" in ev or too_long_early):
            return bad + ["not exercised: the stall came too late"]
        if resumed and c != "ds_wedge":
            bad.append("the poller resumed a device it had no reason to touch")
        mine = [p for p in resumed if p[2] == "aaaaaaaa"]
        if c == "ds_wedge" and (len(mine) != 1 or len(resumed) != 1 or not r["suspended_at_ms"] or mine[0][0] - r["suspended_at_ms"][0][0] > BOUND_MS or "refused_resumed_by_somebody" not in ev):
            bad.append("the wedged cut was not resumed within the bound, or its save not refused")
        if any(v["errors"] for v in nb.values()):
            bad.append("write errors at a neighbour")
        if nb["nb"]["worst_ms"] > 1000 or nb["root"]["worst_ms"] > 1000:
            bad.append("a neighbour's write was held up by the stalled drive")
        if evd.get("many_refused") or evd.get("many_suspend_failed") or not evd.get("many_done"):
            bad.append("the neighbour's cuts were disturbed")
        if not r["node_pid_survived"]:
            bad.append("the node did not survive")
        if any(v["writes"] < 50 for v in nb.values()):
            bad.append("not exercised: a neighbour's pulse did not run")
        if c == "ds_cut" and "refused_deadline" not in ev:
            bad.append("the holder's deadline did not end the cut")
        if c == "ds_drain" and not drained(r):
            bad.append("the drain limit did not end the suspend")
        if c == "ds_wedge" and "publishable" in ev:
            bad.append("a save under a stall was publishable")
        if r.get("first_write_after_the_drive_ms") is None:
            bad.append("not exercised: no write hung over the stall")
        elif r["first_write_after_the_drive_ms"] > 2000 + r["resume_call_ms"]:
            bad.append("the affected VM's write came later than 2 s after the drive was back")
        return bad
    if not r["entered"] and not r["suspended_at_ms"] and not c.startswith("drain_stuck"):
        bad.append("not exercised: the suspend was not seen")
    if r["worst_ms"] > BOUND_MS and c != "race":  # race holds 2.5 s by design
        bad.append(f"the LV hung for more than {BOUND_MS} ms")
    if c in ("kill", "stop", "stale_table", "kill_and_stop", "copyD_kill"):
        if not r["signal_delivered"] or not any(a - 30 <= r["t_kill_ms"] <= a + d + 5 for a, d in r["suspended_at_ms"]):
            bad.append("not exercised: the node was not killed or stopped while the LV was suspended")
    if c == "drain_stuck_kill":
        t = (r["t_kill_ms"] or 0) + r["t0_ms"]
        if r["unit_at_end"] != "active":
            bad.append("the node is not running again")
        if not r["signal_delivered"] or "suspend_try" not in ev or "publishable" in ev or "suspend_failed" in ev or not any(a < t and a + d > t - 20 and d > 200 for a, d in r["slow"]):
            bad.append("not exercised: the kill did not come while the suspend was draining")
    if c in NO_RESUME_EXPECTED and resumed:
        bad.append("the poller resumed a device it had no reason to touch")
    if c in ("good",) and ("publishable" not in ev or not r["node_pid_survived"]):
        bad.append("the normal save did not end as it should")
    if c in ("copyD", "copyDr"):
        if "refused_deadline" not in ev or not r["node_pid_survived"] or "refused_quarantine" not in ev or evd.get("copy_returned_ok") != 1 or ev.count("publishable") != 1:
            bad.append("deadline, quarantine or third save did not go as they should")
    if c == "drain_stuck" and (not drained(r) or not r["node_pid_survived"] or not any(d > 200 for _, d in r["slow"])):
        bad.append("the suspend was not undone by the signal")
    if c == "late" and ("refused_resumed_by_somebody" not in ev or "publishable" in ev or not r["node_pid_survived"] or len(resumed) != 1):
        bad.append("a save whose suspend was ended by the poller was not refused")
    if c == "race":
        # cut 1 (2.5 s) is refused as too long; the delayed poller's resume lands in cut 2 (0.6 s), which must be refused as resumed
        by_id = {}
        for what, id_, at in r["events"]:
            if what in ("suspended", "publishable", "refused_resumed_by_somebody", "refused_too_long", "refused_deadline"):
                by_id.setdefault(id_, {})[what] = at
        ids = sorted(by_id)
        fired = resumed[0][0] if resumed else None
        c2 = by_id[ids[1]] if len(ids) > 1 else {}
        end2 = c2.get("refused_resumed_by_somebody") or c2.get("publishable") or 0
        if fired is None or not (c2.get("suspended", 10**9) - 50 <= fired <= end2 + 300) or ("publishable" in c2 and fired >= c2["publishable"] - 5):
            bad.append("not exercised: the delayed resume did not land in the second cut")
        elif "refused_resumed_by_somebody" not in c2 or "publishable" in by_id[ids[0]] or not r["node_pid_survived"]:
            bad.append("the second cut was publishable although the poller resumed it in the middle, or the first was publishable")
    if c == "copyD_kill" and not any(e[0] == "copy_started" and e[2] < r["t_kill_ms"] for e in r["events"]):
        return bad + ["not exercised: the copy thread was not in its write when the node was killed"]
    if c == "copyD_kill" and "publishable" not in [e[0] for e in r["events"] if e[2] > r["t_kill_ms"]]:
        bad.append("the save after the kill was not served")
    if c == "copyD_kill":
        locks = [e[2] for e in r["events"] if e[0] == "lock" and e[2] > r["t_kill_ms"]]
        if not locks or any(e[0] in ("suspended", "publishable") and r["t_kill_ms"] < e[2] < locks[0] for e in r["events"]):
            bad.append("the new instance served before the earlier one was gone")
        if r["unit_at_end"] != "active":
            bad.append("the node is not running again")
    if c == "wedged_D" and ("publishable" in ev or "refused_resumed_by_somebody" not in ev):
        bad.append("a save whose suspend was ended by the poller was not refused")
    if c in ("wedged_user", "wedged_D", "kill", "stop", "stale_table", "kill_and_stop", "copyD_kill") and not resumed:
        bad.append("not exercised: the poller did not resume")
    if c in ("kill", "stale_table") and (not any(e[0] == "start" and e[2] > 0 for e in r["events"]) or r["unit_at_end"] != "active"):
        bad.append("the node is not running again")
    return bad


def run(mem, runs, cases):
    poller = "fast"
    assert open("/proc/sys/kernel/hung_task_panic").read().strip() == "0", "a 20 s stall would panic this host"
    build()
    os.makedirs(RUN, exist_ok=True)
    rows, repeated = [], []
    out = {"way": "D", "memory": mem, "poller": poller, "repeated_runs": repeated, "host": {"kernel": os.uname().release, "systemd": sh("systemctl --version | head -1")}, "rows": rows}
    setup()
    try:
        def body(cs):
            for oom in ("0", "-900"):
                for case in cs:
                    for n in range(1 if case in MANY else runs):
                        for attempt in range(6):
                            t_row = time.monotonic()
                            try:
                                r = one(case, oom, n, poller)
                            except Exception as e:  # noqa: BLE001
                                r = {"case": case, "n": n, "node_oom_score_adj": oom, "poller": poller, "worst_ms": 0.0, "events": [], "poller_log": [], "fails": [f"harness: {e!r}"[:300]]}
                                time.sleep(g.DELAY_MS / 1000 + 3)
                                teardown()
                                setup()
                            if not r["fails"] or any(not x.startswith("not exercised") for x in r["fails"]) or attempt == 5:
                                break
                            repeated.append({"case": case, "oom": oom, "n": n, "attempt": attempt, "why": r["fails"]})
                        r["attempt"] = attempt
                        if g.PRESSURE:
                            r["mem_available_mib"], hogs = g.PRESSURE[0].since(t_row)
                            if not r["mem_available_mib"] or r["mem_available_mib"]["p50"] > 512 or hogs < 4:
                                r["fails"].append("the memory pressure was not there in this run")
                        rows.append(r)
                        print(time.strftime("%H:%M:%S"), "D", mem, case, oom, n, r["worst_ms"], "FAIL " + "; ".join(r["fails"]) if r["fails"] else "ok", [f"{e[0]}:{e[1]}@{e[2]}" for e in r["events"]][-3:], "poller", r["poller_log"][:3], file=sys.stderr, flush=True)
        if mem == "pressure":
            out["pressure"] = []
            for case in cases:
                first = len(rows)
                with g.Pressure() as p:
                    g.PRESSURE[:] = [p]
                    try:
                        body([case])
                    finally:
                        g.PRESSURE.clear()
                out["pressure"].append({"case": case, **p.report})
                if not p.report["valid"]:
                    for r in rows[first:]:
                        r["fails"].append("the memory pressure was not there for the whole case")
        else:
            body(cases)
    except BaseException as e:  # noqa: BLE001  also SIGTERM (SystemExit) and SIGINT (KeyboardInterrupt): the batch is marked incomplete
        out["aborted"] = repr(e)[:400]
        raise
    finally:
        teardown()
        print(json.dumps(out, indent=1), flush=True)


if __name__ == "__main__":
    os.chdir("/")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    open("/proc/self/oom_score_adj", "w").write("-1000")
    if sys.argv[1] == "clean":
        teardown()
    else:
        a = sys.argv[4:]
        run(sys.argv[2], int(sys.argv[3]), a or CASES + MANY + STALL)
