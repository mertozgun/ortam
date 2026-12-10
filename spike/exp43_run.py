#!/usr/bin/env python3
"""exp43: the read-back rate of a wipe that keeps 40 neighbours' fsync p99 within 1.5x of idle. Lab host, root; LVs exp43_* in $EXP43_VG.
  exp43_run.py setup                 40 neighbour LVs of 4 GiB filled from /dev/urandom (as exp39), one 20 GiB volume exp43_d; builds the tools
  exp43_run.py row idle [secs]       neighbours only
  exp43_run.py row wipe <MB/s|0> <depth> [settle_s [discard piece MiB, ms between pieces]]    fill 10 GiB (exp39's granules), wait settle_s, neighbours 30 s, wipe (discard in 1 GiB
                                     pieces, fsync, read-back of all 20 GiB in 1 MiB O_DIRECT reads), neighbours 30 s more
  exp43_run.py row discard_only [settle_s [piece MiB, gap ms]]   as wipe, without the read-back
  exp43_run.py row zeros <write MB/s> <read MB/s> <depth>   as wipe, zeros written (1 MiB O_DIRECT, paced) instead of the discard
  exp43_run.py row discard_unmapped    the discard alone of a volume that holds no data (no fill)
  exp43_run.py row discard_part <granules>   the discard alone after a fill of only that many granules
  exp43_run.py row discard_big <GiB>   the discard alone (1 GiB pieces, back to back) of a new volume of that size that holds no data, as a
                                     group's first take; neighbours watched for 60 s + 0.75 s per GiB after
  exp43_run.py row readback_only <MB/s|0> <depth>   the read-back alone, of a volume discarded earlier (no fill, no discard)
  exp43_run.py teardown
Each row appends one JSON line to /var/tmp/exp43/rows.jsonl: the wipe's phase times and the neighbours' write p50/p99, fsync p50/p99/max and
IOPS kept over: the 30 s before (pre), the wipe (wipe), the 30 s after (post), and 5 s steps (series)."""
import bisect
import json
import os
import struct
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
VG = os.environ.get("EXP43_VG", "ortam_vg")
W = "/var/tmp/exp43"
DEV = f"/dev/{VG}/exp43_d"
NB = [f"/dev/{VG}/exp43_n{i}" for i in range(40)]
N = 163840
IOPS, SYNC_EVERY = 200, 16
PRE, POST = 30, 30
# issue_discards=0 as the node's commands: an lvremove must not discard (the first session ran without it; see exp43_receipt.py)
LVOPT = ["--config", "devices { issue_discards = 0 } backup { backup = 0 archive = 0 } activation { monitoring = 0 }"]


def sh(c, check=True):
    p = subprocess.run(c, shell=isinstance(c, str), capture_output=True, text=True)
    if check and p.returncode:
        raise RuntimeError(f"{c}: {p.stderr[-300:]}")
    return p.stdout.strip()


def setup():
    os.makedirs(W, exist_ok=True)
    sh(f"gcc -O2 -pthread -o {W}/nb {HERE}/exp43_nb.c")
    sh(f"gcc -O2 -pthread -o {W}/wipe {HERE}/exp43_wipe.c")
    for i in range(40):
        sh(["lvcreate", "-q", "-y", "-Wn", "-Zn", *LVOPT, "-L", "4g", "-n", f"exp43_n{i}", VG])
    errors = []

    def fill(d):
        try:
            sh(f"dd if=/dev/urandom of={d} bs=4M count=1024 oflag=direct status=none")
        except Exception as e:
            errors.append(f"{d}: {e}")
    th = [threading.Thread(target=fill, args=(d,)) for d in NB]
    for k in range(0, 40, 8):
        [t.start() for t in th[k:k + 8]]
        [t.join() for t in th[k:k + 8]]
    if errors:
        raise RuntimeError(f"neighbour fill failed: {errors}")
    sh(["lvcreate", "-q", "-y", "-Wn", "-Zn", *LVOPT, "-L", "20g", "-n", "exp43_d", VG])


def dm():
    return f"/sys/block/dm-{os.minor(os.stat(DEV).st_rdev)}/queue"


def pct(xs, q):
    if not xs:
        return None
    return xs[min(len(xs) - 1, int(q * len(xs)))]


def stats(recs, a, b):
    """recs sorted by start time"""
    part = recs[bisect.bisect_left(recs, (a,)):bisect.bisect_left(recs, (b,))]
    w = sorted(r[1] for r in part if r[2] == 0)
    s = sorted(r[1] for r in part if r[2] == 1)
    secs = (b - a) / 1e9
    return {"secs": round(secs, 2), "write_p50_us": round(pct(w, .5) / 1e3), "write_p99_us": round(pct(w, .99) / 1e3), "fsync_p50_ms": round(pct(s, .5) / 1e6, 2),
            "fsync_p99_ms": round(pct(s, .99) / 1e6, 2), "fsync_max_ms": round(s[-1] / 1e6, 1), "fsyncs": len(s), "iops": round(len(w) / secs),
            "iops_kept": round(len(w) / secs / (IOPS * len(NB)), 3)}


class Neighbours:
    def start(self):
        self.log = f"{W}/nb.bin"
        self.p = subprocess.Popen([f"{W}/nb", "100000", str(IOPS), str(SYNC_EVERY), self.log, *NB], stdout=subprocess.PIPE, text=True)
        time.sleep(0.2)

    def stop(self):
        self.p.send_signal(2)
        out = json.loads(self.p.communicate()[0])
        if self.p.returncode or out["failed"]:
            raise RuntimeError(f"neighbours failed: {out}")
        data = open(self.log, "rb").read()
        os.unlink(self.log)
        return out, sorted(struct.iter_unpack("QQQ", data))


def row(kind, args):
    out = {"kind": kind, "args": args, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "neighbours_staggered": os.environ.get("EXP43_STAGGER") == "1"}
    if kind == "idle":
        secs = float(args[0]) if args else 60
        nb = Neighbours()
        nb.start()
        time.sleep(secs + 5)
        info, recs = nb.stop()
        a = info["t0_ns"] + 5_000_000_000
        out["idle"] = stats(recs, a, a + int(secs * 1e9))
        return out
    if kind == "discard_big":
        global DEV
        sh(["lvcreate", "-q", "-y", "-Wn", "-Zn", *LVOPT, "-L", f"{args[0]}g", "-n", "exp43_big", VG])
        DEV = f"/dev/{VG}/exp43_big"
        try:
            return measured(kind, args, out)
        finally:
            sh(["lvremove", "-q", "-f", *LVOPT, f"{VG}/exp43_big"], check=False)
    return measured(kind, args, out)


def measured(kind, args, out):
    open(f"{dm()}/discard_max_bytes", "w").write(str(1 << 30))
    out["dm_discard_max_bytes"] = open(f"{dm()}/discard_max_bytes").read().strip()
    rate, depth, dis, rb, settle, dpace = "0", "1", "1", "1", 0, []
    if kind == "wipe":
        rate, depth = args[0], args[1]
        settle = int(args[2]) if len(args) > 2 else 0
        dpace = args[3:5]
    elif kind == "discard_only":
        rb = "0"
        settle = int(args[0]) if args else 0
        dpace = args[1:3]
    elif kind == "readback_only":
        rate, depth, dis = args[0], args[1], "0"
    elif kind == "zeros":
        rate, depth, dis, dpace = args[1], args[2], "2", [args[0]]
    elif kind in ("discard_unmapped", "discard_part", "discard_big"):
        rb = "0"
    if kind not in ("readback_only", "discard_unmapped", "discard_big"):
        out["fill"] = json.loads(sh(f"{W}/wipe fill {DEV} {args[0] if kind == 'discard_part' else N} {int(time.time())}"))
        time.sleep(settle)
    out["settle_s"] = settle
    nb = Neighbours()
    nb.start()
    time.sleep(PRE + 5)
    p = subprocess.run([f"{W}/wipe", "wipe", DEV, rate, depth, dis, rb, *dpace], capture_output=True, text=True)
    if p.returncode:
        nb.stop()
        raise RuntimeError(f"wipe failed: {p.returncode} {p.stderr[-300:]} {p.stdout[-300:]}")
    wipe = json.loads(p.stdout)
    time.sleep(POST if rb == "1" else 60 + (int(args[0]) * 3 // 4 if kind == "discard_big" else 0))
    info, recs = nb.stop()
    out["wipe"] = wipe
    out["ok"] = wipe["errors"] == 0 and (rb == "0" or (wipe["nonzero_bytes"] == 0 and wipe["bytes_read"] == 20 << 30))
    s, e = wipe["start_ns"], wipe["end_ns"]
    out["pre"] = stats(recs, s - PRE * 1_000_000_000, s)
    out["wipe_window"] = stats(recs, s, e) if e - s > 1_000_000_000 else None
    out["post"] = stats(recs, e, min(e + POST * 1_000_000_000, info["end_ns"]))
    series, t = [], info["t0_ns"]
    while t + 5_000_000_000 <= recs[-1][0]:
        st = stats(recs, t, t + 5_000_000_000)
        series.append([round((t - s) / 1e9), st["fsync_p99_ms"], st["write_p99_us"], st["iops"]])
        t += 5_000_000_000
    out["series_from_wipe_start_s__fsync_p99_ms__write_p99_us__iops"] = series
    return out


def teardown():
    for i in range(40):
        sh(["lvremove", "-q", "-f", *LVOPT, f"{VG}/exp43_n{i}"], check=False)
    sh(["lvremove", "-q", "-f", *LVOPT, f"{VG}/exp43_d"], check=False)


if __name__ == "__main__":
    os.chdir("/")
    cmd = sys.argv[1]
    if cmd == "setup":
        setup()
    elif cmd == "teardown":
        teardown()
    else:
        r = row(sys.argv[2], sys.argv[3:])
        with open(f"{W}/rows.jsonl", "a") as f:
            f.write(json.dumps(r) + "\n")
        brief = {k: r.get(k) for k in ("kind", "args", "ok", "idle", "pre", "wipe_window", "post")}
        if "wipe" in r:
            brief["wipe_s"] = r["wipe"]["wipe_s"]
        print(json.dumps(brief), flush=True)
