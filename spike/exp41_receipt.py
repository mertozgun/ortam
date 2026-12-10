#!/usr/bin/env python3
"""exp41: the receipt of gate G2 from the run files: exp41_receipt.py <dir with g2_*.json and g2_B_idle_firstcode.err> <out.json>"""
import json
import os
import sys
from collections import defaultdict

src, dst = sys.argv[1], sys.argv[2]


def table(rows):
    t = defaultdict(lambda: {"runs": 0, "failing": 0, "worst_ms": 0.0, "p50_ms": None, "fails": set()})
    vals = defaultdict(list)
    for r in rows:
        k = r["case"] + (" (reported only)" if r.get("reported_only") else "")
        e = t[k]
        e["runs"] += 1
        e["worst_ms"] = max(e["worst_ms"], r["worst_ms"])
        vals[k].append(r["worst_ms"])
        if r["fails"]:
            e["failing"] += 1
            e["fails"].update(r["fails"])
    for k, v in vals.items():
        v.sort()
        t[k]["p50_ms"] = v[len(v) // 2]
        t[k]["fails"] = sorted(t[k]["fails"])
    return dict(t)


def load(n):
    p = os.path.join(src, n)
    if not os.path.exists(p) or not os.path.getsize(p):
        return None
    return json.load(open(p))


out = {
    "experiment": "exp41",
    "gate": "G2: a Sandbox's LV that a save holds suspended is resumed within 5 s whatever happens to the node (product bound for way D: about 2 s)",
    "host": "fresh-1: Ubuntu 24.04, kernel 6.8.0-151-generic, 16 threads, 62 GiB, PM9A3 960 GB NVMe, systemd 255, Cloud Hypervisor 55",
    "ways": {
        "B": "the static helper exp41_resume as ExecStopPost of the node's unit; the node pings WatchdogSec=2s and withholds pings while a suspend is overdue (1.5 s); TimeoutStopSec=TimeoutAbortSec=1s",
        "C": "the same static helper resident in its own unit (OOM -1000, mlocked, nice -20); it takes over an entry of the shared table (exp41_held.h) that has been held for 1.5 s, by compare-and-swap, and resumes; a save whose entry was taken over is refused",
        "D": "an independent static poller (exp41d_poll.c), no shared state: a device of the node seen suspended for 1 s (samples every 10 ms, no gap over 40 ms) is resumed; the node refuses a save whose device is not suspended any more at its check",
    },
    "cases": "exp41_g2.py and exp41d.py: SIGKILL, SIGSTOP, wedged holder (user space and D state), copy thread in D state (write and read) with the holder's own deadline, kill during the copy, suspend draining a stuck write (signal), kill during the drain, normal save, stale inactive table, kill + systemctl stop, a holder that comes back after the takeover, a delayed helper and a second cut; D also 1,000 cuts of 250 ms and 80 x 12 cuts of 200 ms (false resumes), and a drive (a dm device below the LV and its twin) that answers nothing for 20 s. Memory: idle and MemAvailable about 0 (hugepages leave ~1.5 GiB, 8 hogs restarted after the OOM killer). Node oom_score_adj 0 and -900.",
    "decision": "Way C is the product's way: 0 failing runs in 640 (idle and pressure; 560 gating and 80 of the backlog cases, which are reported only and skip their case-specific event checks), worst 1.76 s under pressure (cases other than race, whose 3.5-3.8 s comes from the test's own pause of the helper). Way D: idle 284 runs and 40 drive-stall runs without a failure (worst 1.15 s outside race, whose 2.5 s is the test holding the device by design; neighbours of a drive that answered nothing for 20 s under 60 ms, the affected write ended within milliseconds of the drive's return); under pressure 7 of 280 ordinary runs left the LV suspended over 2.5 s (2.7-4.0 s: the poller's count restarted after gaps over 40 ms between its samples, inferred from its log), the 1,000-cut and 80x12-round runs did not end within the harness's 480 s ceiling under pressure (no resume by the poller while they ran), and only 1 of the 40 planned drive-stall runs under pressure ran before the time limit. Way B misses 5 s when the node has a thread in D state (6.1 s, 10 of 10, first harness version).",
    "C_idle": None, "C_pressure": None, "D": {}, "B_idle_first_code": None,
}
for k, n in (("C_idle", "g2_C_idle.json"), ("C_pressure", "g2_C_pressure.json")):
    d = load(n)
    if d:
        out[k] = {"table": table(d["rows"]), "repeated_runs": len(d.get("repeated_runs", [])), "pressure": d.get("pressure"), "aborted": d.get("aborted")}
for n in ("idle", "idle_stall", "pressure", "pressure_stall"):
    d = load(f"g2_D_{n}.json")
    if d:
        out["D"][n] = {**({"note": "stopped by the operator with a signal at the coordinator's time limit after 1 of 40 runs; the harness of that run skipped the pressure record and the abort mark on a signal (fixed since), so this run's memory pressure is not recorded and it is not a result"}
                          if n == "pressure_stall" else {}),
                       "table": table(d["rows"]), "repeated_runs": len(d.get("repeated_runs", [])), "pressure": d.get("pressure"), "aborted": d.get("aborted"),
                       "stall_rows": [{k: r.get(k) for k in ("case", "n", "node_oom_score_adj", "worst_ms", "first_write_after_the_drive_ms", "neighbours", "fails")} for r in d["rows"] if r["case"].startswith("ds_")],
                       "late_runs": [{k: r.get(k) for k in ("case", "n", "node_oom_score_adj", "worst_ms", "poller_log", "suspended_at_ms")} for r in d["rows"] if r["fails"]]}
    else:
        out["D"][n] = "not finished (stopped by the coordinator's time limit)" if n.endswith("stall") or n == "pressure" else None
p = os.path.join(src, "g2_B_idle_firstcode.err")
if os.path.exists(p):
    lines = [x for x in open(p) if " B idle " in x]
    cases = defaultdict(lambda: {"runs": 0, "failing": 0, "worst_ms": 0.0})
    for x in lines:
        f = x.split()
        c = cases[f[3]]
        c["runs"] += 1
        c["worst_ms"] = max(c["worst_ms"], float(f[6]))
        c["failing"] += "FAIL" in x
    out["B_idle_first_code"] = {"note": "the first harness version (before the review rounds that changed it), stopped after these cases; reported, not gating", "table": dict(cases)}
json.dump(out, open(dst, "w"), indent=1)
print(dst, os.path.getsize(dst))
