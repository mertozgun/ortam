#!/usr/bin/env python3
"""exp28: cheaper Starts with thick volumes. Lab host, root; LVs exp28_* in ortam_vg. One JSON document.
  used   copy only the base's used ranges (1.25 GiB of 4), rate-limited, 1/2/4 at once through a FIFO of 1-2, with and
         without 40 neighbours that fsync
  wipe   make only the written ranges (2 and 10 GiB of a 20 GiB volume) unreadable: BLKZEROOUT, discard + read back
  lvm    what LVM itself writes into an LV's data, and what a removed LV leaves for the next one
  e2e    Create, cold Start with 2 and 10 GiB restored, eviction then Start, on one volume at a time"""
import ctypes
import fcntl
import json
import mmap
import os
import random
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import exp28_pre as xp  # noqa: E402  (builds libx28)

sys.argv, ARGV = ["x", "none"], sys.argv
VG, MiB, GiB, G = "ortam_vg", 1 << 20, 1 << 30, 65536
BLKDISCARD, BLKZEROOUT = 0x1277, 0x127F
D = ["--devices", "/dev/nvme1n1p3", "--config", "backup { backup = 0 archive = 0 } activation { monitoring = 0 } devices { issue_discards = 0 }"]
now = time.monotonic


def sh(*a, check=True):
    p = subprocess.run(a, capture_output=True, text=True)
    if check and p.returncode:
        raise RuntimeError(f"{a}: {p.stderr[-400:]}")
    return p.stdout


def lv(name, gib, opts=("-Wn", "-Zn")):
    sh("lvcreate", "-q", "-y", *opts, *D, "-L", f"{gib}g", "-n", name, VG)
    return f"/dev/{VG}/{name}"


def rm(name):
    sh("lvremove", "-q", "-f", *D, f"{VG}/{name}", check=False)


def od(dev, fl=os.O_RDWR):
    return os.open(dev, fl | os.O_DIRECT)


def ranges(total, space, seed, mean=8):
    """scattered 64 KiB-aligned ranges that add up to `total` bytes: clusters of about `mean` granules, as a filesystem leaves them"""
    r, free, out, n = random.Random(seed), set(range(space // G)), [], 0
    used = set()
    while n < total // G:
        a = r.randrange(space // G)
        k = min(1 + int(r.expovariate(1 / mean)), total // G - n)
        for g in range(a, min(a + k, space // G)):
            if g not in used:
                used.add(g)
                n += 1
    del free
    return xp.extents_of(sorted(used))


def pieces(ext, step=MiB):
    p = [(o + x, min(step, n - x)) for o, n in ext for x in range(0, n, step)]
    return (ctypes.c_uint64 * len(p))(*[a for a, _ in p]), (ctypes.c_uint64 * len(p))(*[b for _, b in p]), len(p)


def copy(src, dst, ext, threads=8, rate=0.0):
    a, b, n = pieces(ext)
    e = xp.lib.x_copy(src, dst, a, b, n, threads, rate)
    if e:
        raise OSError(e, "copy")


def fill(dev, size, ext=None, seed=1):
    fd = od(dev)
    b = mmap.mmap(-1, MiB)
    b[:] = os.urandom(MiB)
    for o, n in ext or [(0, size)]:
        for x in range(0, n, MiB):
            os.pwrite(fd, memoryview(b)[:min(MiB, n - x)], o + x)
    os.fsync(fd)
    os.close(fd)


def flush(fd):
    os.fsync(fd)


class Neighbours:
    def __init__(self, n=40):
        self.n = n
        self.devs = [lv(f"exp28_w{i}", 4) for i in range(n)]
        th = [threading.Thread(target=lambda k: [fill(d, 4 * GiB) for d in self.devs[k::8]], args=(k,)) for k in range(8)]
        [t.start() for t in th]
        [t.join() for t in th]

    def start(self):
        a = ["fio", "--direct=1", "--ioengine=io_uring", "--rw=randwrite", "--bs=4k", "--iodepth=1", "--rate_iops=200", "--fdatasync=16", "--runtime=3600", "--time_based", "--norandommap",
             "--group_reporting", "--thread", "--output-format=json"]
        for i, d in enumerate(self.devs):
            a += [f"--name=w{i}", f"--filename={d}"]
        self.p = subprocess.Popen(a, stdout=subprocess.PIPE, text=True)
        time.sleep(3)

    def stop(self):
        self.p.send_signal(2)
        t = self.p.communicate()[0]
        j = json.loads(t[t.index("{"):])["jobs"][0]
        w, s = j["write"]["clat_ns"], j["sync"]["lat_ns"]
        return {"write_p50_us": round(w["percentile"]["50.000000"] / 1e3), "write_p99_us": round(w["percentile"]["99.000000"] / 1e3), "fsync_p50_ms": round(s["percentile"]["50.000000"] / 1e6, 1),
                "fsync_p99_ms": round(s["percentile"]["99.000000"] / 1e6, 1), "fsync_max_ms": round(s["max"] / 1e6, 1), "iops": round(j["write"]["iops"])}

    def close(self):
        for i in range(self.n):
            rm(f"exp28_w{i}")


def used(_):
    out = {"used_GiB": 1.25, "rows": []}
    base = lv("exp28_base", 4)
    ext = ranges(int(1.25 * GiB), 4 * GiB, 3)
    fill(base, 4 * GiB, ext)
    out["ranges"] = len(ext)
    nb = Neighbours()
    try:
        nb.start()
        time.sleep(17)
        out["neighbours_idle"] = nb.stop()
        for rate in (0.0, 4e8, 2e8):
            for n, fifo in ((1, 1), (2, 1), (2, 2), (4, 1), (4, 2)):
                for nbr in (False, True):
                    if not nbr and (n, fifo) != (1, 1):
                        continue
                    if nbr:
                        nb.start()
                    sem = threading.Semaphore(fifo)
                    res = []

                    def one(i):
                        t = now()
                        with sem:
                            d = lv(f"exp28_d{i}", 20)
                            s, o = od(base, os.O_RDONLY), od(d)
                            t1 = now()
                            copy(s, o, ext, 8, rate)
                            flush(o)
                            res.append((now() - t, now() - t1))
                            os.close(s)
                            os.close(o)
                    th = [threading.Thread(target=one, args=(i,)) for i in range(n)]
                    t = now()
                    [x.start() for x in th]
                    [x.join() for x in th]
                    wall = now() - t
                    row = {"rate_MBs": rate / 1e6, "starts": n, "fifo": fifo, "neighbours": nbr, "wall_s": round(wall, 2), "each_s_incl_queue": [round(a, 2) for a, _ in res], "copy_s": [round(b, 2) for _, b in res]}
                    if nbr:
                        row["seen_by_neighbours"] = nb.stop()
                    for i in range(n):
                        rm(f"exp28_d{i}")
                    out["rows"].append(row)
                    print(row, file=sys.stderr, flush=True)
    finally:
        nb.close()
        rm("exp28_base")
        [rm(f"exp28_d{i}") for i in range(4)]
    return out


def zero_ranges(fd, ext, req):
    for o, n in ext:
        fcntl.ioctl(fd, req, struct.pack("QQ", o, n))


def readback(fd, ext, threads=8):
    """bytes that are not zero in these ranges"""
    bad = [0] * threads
    allp = [(o + x, min(MiB, n - x)) for o, n in ext for x in range(0, n, MiB)]
    z = bytes(MiB)

    def w(k):
        b = mmap.mmap(-1, MiB)
        for o, n in allp[k::threads]:
            got = os.preadv(fd, [memoryview(b)[:n]], o)
            if got != n:
                raise OSError(f"read {got} of {n} bytes at {o}")
            if b[:n] != z[:n]:
                bad[k] += n
    with ThreadPoolExecutor(threads) as ex:
        list(ex.map(w, range(threads)))  # raises what a worker raised
    return sum(bad)


def wipe(_):
    out = {"rows": []}
    nb = Neighbours(40)
    dev = lv("exp28_d0", 20)
    try:
        for nbr in (False, True):
            for gib in (2, 10):
                for mean in (8, 1):  # about 512 KiB clusters, and single 64 KiB granules
                    ext = ranges(gib * GiB, 20 * GiB, gib * 10 + mean, mean)
                    row = {"GiB": gib, "ranges": len(ext), "neighbours": nbr}
                    for how in ("zeroout", "discard_readback", "discard_merged_whole_volume"):
                        fill(dev, 20 * GiB, ext)
                        fd = od(dev)
                        if nbr:
                            nb.start()
                        t = now()
                        if how == "zeroout":
                            zero_ranges(fd, ext, BLKZEROOUT)
                            flush(fd)
                            row["zeroout_s"] = round(now() - t, 2)
                        elif how == "discard_readback":
                            zero_ranges(fd, ext, BLKDISCARD)
                            flush(fd)
                            row["discard_s"] = round(now() - t, 2)
                            t1 = now()
                            row["not_zero_bytes"] = readback(fd, ext)
                            row["readback_s"] = round(now() - t1, 2)
                        else:
                            fcntl.ioctl(fd, BLKDISCARD, struct.pack("QQ", 0, 20 * GiB))
                            flush(fd)
                            row["discard_whole_20GiB_s"] = round(now() - t, 3)
                        if nbr:
                            row[f"neighbours_{how}"] = nb.stop()
                        os.close(fd)
                    out["rows"].append(row)
                    print(row, file=sys.stderr, flush=True)
    finally:
        nb.close()
        rm("exp28_d0")
    return out


def lvm(_):
    """what LVM writes into data extents (a 1 GiB LV on extents that were filled with a pattern first)"""
    out = {}
    pat = os.urandom(MiB)

    def pattern(dev):
        fd = od(dev)
        b = mmap.mmap(-1, MiB)
        b[:] = pat
        for o in range(0, GiB, MiB):
            os.pwrite(fd, b, o)
        os.fsync(fd)
        os.close(fd)

    def changed(dev):
        fd = od(dev, os.O_RDONLY)
        b = mmap.mmap(-1, MiB)
        bad = []
        for o in range(0, GiB, MiB):
            os.preadv(fd, [b], o)
            if b[:] != pat:
                for x in range(0, MiB, 512):
                    if b[x:x + 512] != pat[x:x + 512]:
                        bad.append((o + x) // 512)
        os.close(fd)
        return bad

    def start_of(name):
        return sh("lvs", *D, "--noheadings", "-o", "devices", f"{VG}/{name}").strip()
    host = ["--devices", "/dev/nvme1n1p3", "--config", "backup { backup = 0 archive = 0 } activation { monitoring = 0 }"]
    for label, opts in (("-Wn -Zn", ("-Wn", "-Zn")), ("default (-Wy -Zy)", ()), ("-Wy -Zn", ("-Wy", "-Zn"))):
        dev = lv("exp28_l", 1)
        e0 = start_of("exp28_l")
        pattern(dev)
        rm("exp28_l")  # issue_discards = 0
        dev = lv("exp28_l", 1, opts)
        bad = changed(dev)
        out[label] = {"same_extents": start_of("exp28_l") == e0, "sectors_changed": len(bad), "first_last": [bad[0], bad[-1]] if bad else None}
        rm("exp28_l")
    # the host's own lvm.conf (issue_discards = 1 on this host)
    dev = lv("exp28_l", 1)
    e0 = start_of("exp28_l")
    pattern(dev)
    t = now()
    subprocess.run(["lvremove", "-q", "-f", *host, f"{VG}/exp28_l"], check=True, capture_output=True)
    out["lvremove_with_the_host_config_s"] = round(now() - t, 3)
    dev = lv("exp28_l", 1)
    fd = od(dev, os.O_RDONLY)
    out["after_lvremove_with_issue_discards_1"] = {"same_extents": start_of("exp28_l") == e0, "not_zero_bytes": readback(fd, [(0, GiB)])}
    os.close(fd)
    rm("exp28_l")
    # lvextend, lvreduce, snapshots of metadata: an LV grown into patterned extents
    a, b = lv("exp28_l", 1), None
    rm("exp28_l")
    del a, b
    out["issue_discards_in_the_host_config"] = sh("lvmconfig", "devices/issue_discards", check=False).strip()
    return out


def e2e(_):
    """one volume at a time on a quiet drive; every step a Start needs on the storage side"""
    out = {}
    base = lv("exp28_base", 4)
    ext = ranges(int(1.25 * GiB), 4 * GiB, 3)
    fill(base, 4 * GiB, ext)
    s = od(base, os.O_RDONLY)
    import exp28_bpf
    m = exp28_bpf.Marker(8192)

    def ready(name, size_gib):
        """register with the marker and make the read twin"""
        t = now()
        st = os.stat(f"/dev/{VG}/{name}").st_rdev
        m.attach_dev(0, os.major(st), os.minor(st), 7, size_gib * GiB // G)
        tb = sh("dmsetup", "table", f"{VG}-{name}").strip()
        subprocess.run(["dmsetup", "create", "--readonly", "-u", "LVM-exp28twin", "exp28twin"], input=tb + "\n", text=True, check=True)
        return now() - t

    def unready():
        sh("dmsetup", "remove", "--retry", "exp28twin")
        m.detach_dev(0)
    rows = out.setdefault("rows", [])
    try:
        for rep in range(3):
            r = {}
            t = now()
            d = lv("exp28_d0", 20)
            r["lvcreate_s"] = now() - t
            o = od(d)
            t1 = now()
            copy(s, o, ext, 8)
            flush(o)
            r["copy_used_base_s"] = now() - t1
            r["register_and_twin_s"] = ready("exp28_d0", 20)
            r["create_total_s"] = now() - t
            unready()
            t = now()
            r["warm_start_register_and_twin_s"] = ready("exp28_d0", 20)
            r["warm_start_total_s"] = now() - t
            unready()
            os.close(o)
            rm("exp28_d0")
            for gib in (2, 10):  # the restored data comes from memory: the network is not part of this
                rext = ranges(gib * GiB, 20 * GiB, 70 + gib)
                t = now()
                d = lv("exp28_d0", 20)
                o = od(d)
                th = []
                allp = [(a + x, min(MiB, n - x)) for a, n in rext for x in range(0, n, MiB)]

                def w(k):
                    b = mmap.mmap(-1, MiB)
                    b[:] = os.urandom(MiB)
                    for a, n in allp[k::8]:
                        os.pwrite(o, memoryview(b)[:n], a)
                th = [threading.Thread(target=w, args=(k,)) for k in range(8)]
                [x.start() for x in th]
                [x.join() for x in th]
                flush(o)
                r[f"cold_restore_{gib}GiB_write_s"] = now() - t
                r[f"cold_start_{gib}GiB_total_s"] = r[f"cold_restore_{gib}GiB_write_s"] + ready("exp28_d0", 20)
                unready()
                # eviction of this volume, then a Create in its place
                t = now()
                zero_ranges(o, rext, BLKZEROOUT)
                flush(o)
                r[f"evict_{gib}GiB_zeroout_s"] = now() - t
                for a, n in rext[:2000]:
                    pass
                fill(d, 20 * GiB, rext[:])
                t = now()
                zero_ranges(o, rext, BLKDISCARD)
                flush(o)
                bad = readback(o, rext)
                r[f"evict_{gib}GiB_discard_readback_s"] = now() - t
                r[f"evict_{gib}GiB_not_zero"] = bad
                os.close(o)
                t = now()
                rm("exp28_d0")
                r[f"evict_{gib}GiB_lvremove_s"] = now() - t
            rows.append({k: (round(v, 3) if isinstance(v, float) else v) for k, v in r.items()})
            print(rows[-1], file=sys.stderr, flush=True)
        # one full pass over a new drive, on a 60 GiB sample: discard, then read it all
        d = lv("exp28_d0", 60)
        o = od(d)
        fcntl.ioctl(o, BLKDISCARD, struct.pack("QQ", 0, 60 * GiB))
        t = now()
        bad = readback(o, [(0, 60 * GiB)], 16)
        out["first_use_readback"] = {"GiB": 60, "s": round(now() - t, 2), "not_zero_bytes": bad}
        os.close(o)
    finally:
        sh("dmsetup", "remove", "--retry", "exp28twin", check=False)
        m.close()
        os.close(s)
        rm("exp28_d0")
        rm("exp28_base")
    return out


print(json.dumps({"used": used, "wipe": wipe, "lvm": lvm, "e2e": e2e}[ARGV[1]](ARGV[2:]), indent=1))
