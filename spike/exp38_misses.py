#!/usr/bin/env python3
"""exp38 G4: how often the running kernel skips the marker program (bpf prog info recursion_misses), and how many cuts the checks
refuse for it: 1,000 cuts (exp42_lib.c x33_cut, ordinary rounds) of one LV while three writers run at the product's per-VM limits
(4 KiB random at 3,000 op/s; 56 KiB straddling at 150 MiB/s; 1 MiB sequential at 150 MiB/s). Lab host, root. One JSON document."""
import ctypes
import json
import os
import subprocess
import sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import exp42_bpf  # noqa: E402
import exp42_g1 as g  # noqa: E402


def main(cuts=1000):
    g.build()
    cfg = {"gib": 8, "file_mib": 64, "win_mib": 64, "iops": 0, "mix": 0, "mibs": 0, "ram_mib": 512, "vcpus": 1, "limit": 0, "copy_mibs": 0}
    words = ((cfg["gib"] << 30) // g.GRAN + 63) // 64
    words = (words + 511) // 512 * 512
    m = exp42_bpf.Marker(words, f"{g.W}/exp42_mark.bpf.o")
    g._link_fd = exp42_bpf.L.bpf_link__fd(m.link)
    d = None
    fio = None
    try:
        d = g.Disk(0, cfg, m)
        dev = d.path
        jobs = ["--name=a", "--rw=randwrite", "--bs=4k", "--rate_iops=3000", "--iodepth=8", "--offset=0", "--size=2g",
                "--name=s", "--rw=randwrite", "--bs=56k", "--blockalign=4k", "--rate=150m", "--iodepth=8", "--offset=2g", "--size=2g",
                "--name=q", "--rw=write", "--bs=1m", "--rate=150m", "--iodepth=4", "--offset=4g", "--size=2g"]
        fio = subprocess.Popen(["fio", f"--filename={dev}", "--direct=1", "--ioengine=io_uring", "--time_based", "--runtime=3600", "--norandommap", "--group_reporting", "--output-format=json"] + jobs,
                               stdout=subprocess.PIPE, text=True)
        import time
        time.sleep(3)
        before = ctypes.c_uint64(), ctypes.c_uint32(), (ctypes.c_uint32 * 16)()
        assert g.lib.x33_misses(m.progfd, ctypes.byref(before[0]), ctypes.byref(before[1]), before[2]) >= 3 and before[1].value == m.prog_id
        c0 = m.counters(0)
        st, why, closed = Counter(), Counter(), []
        for k in range(cuts):
            r, q = g.ResC(), g.ReqC(first=0, allow_final=0, budget_bytes=0, coop_ns=250_000_000, hard_ns=1_000_000_000, drain_ms=1000, threads=4, out=ctypes.addressof(d.out))
            s = g.lib.x33_cut(ctypes.byref(d.c), ctypes.byref(q), ctypes.byref(r))
            st[g.NAMES[s]] += 1
            if r.why:
                why[r.why] += 1
            if r.t_resumed:
                closed.append((r.t_resumed - r.t_start) / 1e6)
            if r.why == 6:  # the reference count of misses moves on: the next cut is judged on its own interval
                d.c.misses0 = r.misses
            if r.why == 11:  # sectors not conserved: the reference counts cannot be taken again while the writers run, so later cuts are not judged
                break
        after = ctypes.c_uint64(), ctypes.c_uint32(), (ctypes.c_uint32 * 16)()
        assert g.lib.x33_misses(m.progfd, ctypes.byref(after[0]), ctypes.byref(after[1]), after[2]) >= 3 and after[1].value == m.prog_id
        c1 = m.counters(0)
        fio.send_signal(2)
        t = fio.communicate(timeout=120)[0]
        j = json.loads(t[t.index("{"):])["jobs"][0]
        closed.sort()
        out = {"kernel": os.uname().release, "arch": os.uname().machine, "cuts": cuts, "outcomes": dict(st), "refusals_by_check": {str(k): v for k, v in why.items()},
               "recursion_misses": after[0].value - before[0].value, "writes_marked": c1["marks"] - c0["marks"], "lost": c1["lost"] - c0["lost"],
               "fio": {"write_iops": round(j["write"]["iops"]), "write_MiBs": round(j["write"]["bw"] / 1024), "errors": j["error"]},
               "closed_ms": {"p50": closed[len(closed) // 2], "p99": closed[int(len(closed) * .99)], "max": closed[-1]} if closed else None,
               "cuts_run": sum(st.values()), "note": "why 6 = recursion misses moved, 11 = sectors not conserved (the run stops there), 13 = marks moved or a bio inside the program"}
        print(json.dumps(out, indent=1))
    finally:
        if fio and fio.poll() is None:
            fio.kill()
        if d:
            d.destroy()
        m.close()


if __name__ == "__main__":
    os.chdir("/")
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 1000)
