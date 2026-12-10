#!/usr/bin/env python3
"""exp44: do overlapping writes and write-zeroes leave the two halves of an md RAID 1 different? The evidence for ADR 0025's refusal of md.
Per case a fresh RAID 1 (metadata 1.2, no bitmap, --assume-clean over two zeroed 1 GiB files on loop devices), the workload of exp44_md.c
for 20 s, then md's own `check` (mismatch_cnt) and the two halves compared byte by byte from md's data offset. Lab host, root. One JSON."""
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
W = "/var/tmp/exp44"
SIZE = 1 << 30
BLOCKS = 256
CASES = [  # name, writers, zeroers, overlap, serialize_policy
    ("overlapping writes and zero-outs", 16, 4, 1, 0),
    ("overlapping writes only", 16, 0, 1, 0),
    ("overlapping zero-outs with writes, serialize_policy on", 16, 4, 1, 1),
    ("disjoint writes and zero-outs (control)", 16, 4, 0, 0),
]
CASES += [CASES[0], CASES[1], CASES[0], CASES[1], CASES[2], CASES[0], CASES[0], CASES[3], CASES[0], CASES[1], CASES[0], CASES[2], CASES[0]]


def sh(c, check=True):
    p = subprocess.run(c, shell=isinstance(c, str), capture_output=True, text=True)
    if check and p.returncode:
        raise RuntimeError(f"{c}: {p.stderr[-300:]}")
    return p.stdout.strip()


def one(name, writers, zeroers, overlap, serialize):
    files = [f"{W}/leg{i}.img" for i in (0, 1)]
    loops, md = [], None
    try:
        for f in files:
            with open(f, "wb") as h:
                h.truncate(SIZE)
            loops.append(sh(["losetup", "-f", "--show", f]))
        sh(["mdadm", "--create", "/dev/md/exp44", "--run", "--quiet", "--level=1", "--raid-devices=2", "--assume-clean", "--metadata=1.2", "--bitmap=none", *loops])
        md = os.path.basename(os.path.realpath("/dev/md/exp44"))
        q = lambda d, k: open(f"/sys/block/{d}/queue/{k}").read().strip()  # noqa: E731
        mdq = f"/sys/block/{md}/md"
        if serialize:
            open(f"{mdq}/serialize_policy", "w").write("1")
        row = {"case": name, "writers": writers, "zeroers": zeroers, "overlap": bool(overlap), "blocks": BLOCKS,
               "md_write_zeroes_max_bytes": q(md, "write_zeroes_max_bytes"), "loop_write_zeroes_max_bytes": q(os.path.basename(loops[0]), "write_zeroes_max_bytes"),
               "serialize_policy": open(f"{mdq}/serialize_policy").read().strip()}
        off = int(re.search(r"Data Offset : (\d+) sectors", sh(["mdadm", "--examine", loops[0]])).group(1)) * 512
        row["load"] = json.loads(sh([f"{W}/md", "/dev/md/exp44", "20", str(writers), str(zeroers), str(BLOCKS), str(overlap)]))
        open(f"{mdq}/sync_action", "w").write("check")
        time.sleep(1)
        while open(f"{mdq}/sync_action").read().strip() != "idle":
            time.sleep(0.5)
        row["mismatch_cnt_sectors"] = int(open(f"{mdq}/mismatch_cnt").read())
        sh(["mdadm", "--stop", "/dev/md/exp44"])
        md = None
        n = BLOCKS * 4096 + 65536
        # the backing files, not the loop devices: loop writes through the files' page cache, so these are what md wrote
        a, b = (open(f, "rb") for f in files)
        a.seek(off), b.seek(off)
        da, db = a.read(n), b.read(n)
        rest_same = True
        while True:
            x, y = a.read(1 << 24), b.read(1 << 24)
            if x != y:
                rest_same = False
            if not x:
                break
        diff = [i for i in range(0, n, 4096) if da[i:i + 4096] != db[i:i + 4096]]
        row["blocks_different"] = len(diff)
        row["rest_of_halves_same"] = rest_same
        row["examples_leg0_leg1_first_byte"] = [[i // 4096, da[i], db[i]] for i in diff[:5]]
        return row
    finally:
        if md:
            sh(["mdadm", "--stop", "/dev/md/exp44"], check=False)
        for lp in loops:
            sh(["losetup", "-d", lp], check=False)
        for f in files:
            if os.path.exists(f):
                os.unlink(f)


def main():
    os.makedirs(W, exist_ok=True)
    sh(f"gcc -O2 -pthread -o {W}/md {HERE}/exp44_md.c")
    out = {"experiment": "exp44", "kernel": os.uname().release, "mdadm": sh("mdadm --version 2>&1"), "rows": []}
    for c in CASES:
        out["rows"].append(one(*c))
        print(out["rows"][-1], file=sys.stderr, flush=True)
    r = out["rows"]
    by = {}
    for x in r:
        by.setdefault(x["case"], []).append([x["blocks_different"], x["mismatch_cnt_sectors"]])
    out["result"] = {"blocks_different_and_mismatch_cnt_per_case": by,
                     "halves_differ_after_overlapping_writes_and_zero_outs": any(b > 0 for b, _ in by[CASES[0][0]]),
                     "md_check_counts_it": all((x["mismatch_cnt_sectors"] > 0) == (x["blocks_different"] > 0) for x in r),
                     "control_same": all(b == 0 and m == 0 for b, m in by[CASES[3][0]])}
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    os.chdir("/")
    main()
