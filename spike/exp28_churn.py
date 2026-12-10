#!/usr/bin/env python3
"""exp28 (d): a week of thick-LV churn, metadata only (a sparse-file PV, LVs never activated): how fragmented do
full-size linear LVs get, how big does the VG metadata become, how long does lvcreate/lvremove take.
Policy under test: a stopped disk's LV stays as a best-effort cache; a Start that needs room deletes the
least recently used stopped LVs. Run as root: exp28_churn.py <pv GiB> <events> [seed]. Prints one JSON document."""
import json
import os
import random
import subprocess
import sys
import time

PV_GIB, EVENTS = int(sys.argv[1]), int(sys.argv[2])
R = random.Random(int(sys.argv[3]) if len(sys.argv) > 3 else 1)
W = "/var/tmp/exp28/churn"
VG = "exp28churn_vg"
CFG = "backup { backup = 0 archive = 0 } activation { monitoring = 0 } devices { issue_discards = 0 }"


def sh(*a, check=True):
    p = subprocess.run(a, capture_output=True, text=True)
    if check and p.returncode:
        raise RuntimeError(f"{a}: {p.stderr[-400:]}")
    return p.stdout


def main():
    os.makedirs(W, exist_ok=True)
    img = f"{W}/pv.img"
    sh("truncate", "-s", f"{PV_GIB}G", img)
    loop = sh("losetup", "--show", "-f", img).strip()
    D = ["--devices", loop, "--config", CFG]
    out = {"pv_gib": PV_GIB, "events": EVENTS, "samples": []}
    try:
        sh("pvcreate", "-q", *D, loop)
        sh("vgcreate", "-q", *D, VG, loop)
        free = int(sh("vgs", *D, "--noheadings", "--units", "g", "--nosuffix", "-o", "vg_free_count", VG).strip()) * 4 // 1024
        boxes = {i: R.choices([10, 20, 40], [1, 6, 1])[0] for i in range(200)}  # 200 Sandboxes, 20 GiB typical
        running, cached = [], []  # cached: least recently used first
        t_create, t_remove = [], []
        starts = warm = evictions = refused = 0
        for ev in range(EVENTS):
            # up to 48 running: a Start, with the least recently started one stopped first when at the limit
            if len(running) >= 48 or (running and R.random() < 0.3 and len(running) > 30):
                b = running.pop(R.randrange(min(10, len(running))))
                cached.append(b)
                continue
            b = R.choice([i for i in boxes if i not in running])
            starts += 1
            if b in cached:
                cached.remove(b)
                running.append(b)
                warm += 1
                continue
            need = boxes[b]
            while free < need and cached:
                v = cached.pop(0)
                t = time.monotonic()
                sh("lvremove", "-q", "-f", *D, f"{VG}/d{v}")
                t_remove.append(time.monotonic() - t)
                free += boxes[v]
                evictions += 1
            if free < need:
                refused += 1
                continue
            t = time.monotonic()
            sh("lvcreate", "-q", "-y", "-an", "-Zn", "-Wn", *D, "-L", f"{need}g", "-n", f"d{b}", VG)
            t_create.append(time.monotonic() - t)
            free -= need
            running.append(b)
            if ev % max(1, EVENTS // 12) == 0 or ev == EVENTS - 1:
                segs = [int(x) for x in sh("lvs", *D, "--noheadings", "-o", "seg_count", VG).split()]
                md = sh("vgs", *D, "--noheadings", "--units", "b", "--nosuffix", "-o", "vg_mda_used_count,vg_mda_size,vg_mda_free", VG).split()
                out["samples"].append({"event": ev, "lvs": len(segs), "segs_mean": round(sum(segs) / len(segs), 2), "segs_max": max(segs),
                                       "segs_total": sum(segs), "mda_size": md[1], "mda_free": md[2]})
        s = sorted(t_create)
        r = sorted(t_remove)
        out.update(starts=starts, warm=warm, evictions=evictions, refused=refused, creates=len(s),
                   lvcreate_s={"p50": round(s[len(s) // 2], 3), "p99": round(s[int(len(s) * 0.99)], 3), "max": round(s[-1], 3)},
                   lvremove_s={"p50": round(r[len(r) // 2], 3), "max": round(r[-1], 3)} if r else None)
        # what one create costs at the end, with every LV present
        t = time.monotonic()
        meta = sh("vgcfgbackup", "-q", *D, "-f", f"{W}/md.txt", VG)
        out["metadata_text_bytes"] = os.path.getsize(f"{W}/md.txt")
        out["vgcfgbackup_s"] = round(time.monotonic() - t, 3)
        del meta
    finally:
        sh("vgremove", "-q", "-ff", *D, VG, check=False)
        sh("pvremove", "-q", "-ff", *D, loop, check=False)
        sh("losetup", "-d", loop, check=False)
        os.unlink(img)
    print(json.dumps(out, indent=1))


main()
