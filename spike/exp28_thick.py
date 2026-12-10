#!/usr/bin/env python3
"""exp28: thick (linear) volumes for running disks. Lab host only, as root; touches only LVs named exp28_* in ortam_vg.
  facts                 what the drive says about write zeroes and deallocated blocks (NVMe identify)
  erase                 (b) seconds to make 20 GiB unreadable: zero writes, BLKZEROOUT, discard (read back), dm-crypt CPU
  make <parallel> <writers>   (a) lvcreate + copy of a base's used blocks at <parallel> Starts while <writers> write
  storm                 (c) 20 Starts at once, with and without zeroing the rest of the disk
  sustain               sequential write rate over 150 GiB (the drive's cache and steady state)
  cleanup
Prints one JSON document; progress on stderr."""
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

VG = "ortam_vg"
PV = "/dev/nvme1n1p3"
D = ["--devices", PV, "--config", "backup { backup = 0 archive = 0 } activation { monitoring = 0 } devices { issue_discards = 0 }"]
MiB, GiB = 1 << 20, 1 << 30
BLKDISCARD, BLKZEROOUT = 0x1277, 0x127F
libc = ctypes.CDLL("libc.so.6", use_errno=True)


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, file=sys.stderr, flush=True)


def sh(*a, check=True):
    p = subprocess.run(a, capture_output=True, text=True)
    if check and p.returncode:
        raise RuntimeError(f"{a}: {p.stderr[-600:]}")
    return p.stdout


def lv(name, gib):
    t = time.monotonic()
    sh("lvcreate", "-q", "-y", "-Wn", "-Zn", *D, "-L", f"{gib}g", "-n", name, VG)
    return f"/dev/{VG}/{name}", time.monotonic() - t


def lvrm(name):
    sh("lvremove", "-q", "-f", *D, f"{VG}/{name}", check=False)


def abuf(n, rnd=False):
    b = mmap.mmap(-1, n)
    if rnd:
        b[:] = os.urandom(n)
    return b


def par(n, fn):
    err = []

    def w(i):
        try:
            fn(i)
        except Exception as e:  # noqa: BLE001
            err.append(repr(e))
    th = [threading.Thread(target=w, args=(i,)) for i in range(n)]
    [t.start() for t in th]
    [t.join() for t in th]
    if err:
        raise RuntimeError(err[:3])


def write_all(dev, size, qd=8, pattern=None, off=0, rate=0):
    """O_DIRECT 1 MiB writes; pattern None = zeros"""
    def w(i):
        fd = os.open(dev, os.O_WRONLY | os.O_DIRECT)
        buf = abuf(MiB)
        if pattern:
            buf[:] = pattern
        o = off + i * MiB
        while o < off + size:
            os.pwrite(fd, buf, o)
            o += qd * MiB
        os.close(fd)
    t = time.monotonic()
    par(qd, w)
    fd = os.open(dev, os.O_RDWR)
    os.fsync(fd)
    os.close(fd)
    return time.monotonic() - t


def copy(src, dst, size, qd=8):
    def w(i):
        a, b = os.open(src, os.O_RDONLY | os.O_DIRECT), os.open(dst, os.O_WRONLY | os.O_DIRECT)
        buf = abuf(MiB)
        o = i * MiB
        while o < size:
            os.preadv(a, [buf], o)
            os.pwrite(b, buf, o)
            o += qd * MiB
        os.close(a)
        os.close(b)
    t = time.monotonic()
    par(qd, w)
    return time.monotonic() - t


def nonzero_mib(dev, size, qd=8):
    bad = [0] * qd
    z = bytes(MiB)

    def w(i):
        fd = os.open(dev, os.O_RDONLY | os.O_DIRECT)
        buf = abuf(MiB)
        o = i * MiB
        while o < size:
            os.preadv(fd, [buf], o)
            if buf[:] != z:
                bad[i] += 1
            o += qd * MiB
        os.close(fd)
    par(qd, w)
    return sum(bad)


def rng_ioctl(dev, req, off, length):
    fd = os.open(dev, os.O_RDWR)
    t = time.monotonic()
    fcntl.ioctl(fd, req, struct.pack("QQ", off, length))
    os.fsync(fd)
    dt = time.monotonic() - t
    os.close(fd)
    return dt


def cpu():
    f = open("/proc/stat").readline().split()[1:]
    f = list(map(int, f))
    return sum(f) - f[3] - f[4], sum(f)


def identify(cns, nsid):
    # struct nvme_admin_cmd (72 bytes), NVME_IOCTL_ADMIN_CMD = _IOWR('N', 0x41, 72)
    buf = ctypes.create_string_buffer(4096)
    cmd = bytearray(72)
    struct.pack_into("<BBHI", cmd, 0, 0x06, 0, 0, nsid)
    struct.pack_into("<Q", cmd, 24, ctypes.addressof(buf))
    struct.pack_into("<I", cmd, 36, 4096)
    struct.pack_into("<I", cmd, 40, cns)
    fd = os.open("/dev/nvme1n1", os.O_RDONLY)
    fcntl.ioctl(fd, (3 << 30) | (72 << 16) | (ord("N") << 8) | 0x41, cmd)
    os.close(fd)
    return buf.raw


def facts(_):
    c, n = identify(1, 0), identify(0, 1)
    oncs, = struct.unpack_from("<H", c, 520)
    dlfeat = n[33]
    q = "/sys/block/nvme1n1/queue/"
    return {"model": c[24:64].decode().strip(), "firmware": c[64:72].decode().strip(), "oncs": oncs, "write_zeroes_supported": bool(oncs & 8),
            "dsm_supported": bool(oncs & 4), "dlfeat": dlfeat, "deallocated_read": {0: "not reported", 1: "zeros", 2: "ones"}.get(dlfeat & 7),
            "wz_deallocate": bool(dlfeat & 8), "vwc": c[525], "sanitize_caps": struct.unpack_from("<I", c, 328)[0], "fna": c[524],
            "kernel_write_zeroes_max_bytes": int(open(q + "write_zeroes_max_bytes").read()), "discard_max_bytes": int(open(q + "discard_max_bytes").read())}


def erase(_):
    dev, t_lv = lv("exp28_e", 20)
    out = {"lvcreate_s": round(t_lv, 3)}
    pat = os.urandom(MiB)
    try:
        log("fill")
        out["fill_random_20gib_s"] = round(write_all(dev, 20 * GiB, 8, pat), 2)
        c0 = cpu()
        out["zero_write_20gib_s"] = round(write_all(dev, 20 * GiB, 8), 2)
        c1 = cpu()
        out["zero_write_cpu_frac"] = round((c1[0] - c0[0]) / (c1[1] - c0[1]), 3)
        write_all(dev, 20 * GiB, 8, pat)
        log("zeroout")
        c0 = cpu()
        out["blkzeroout_20gib_s"] = round(rng_ioctl(dev, BLKZEROOUT, 0, 20 * GiB), 2)
        c1 = cpu()
        out["blkzeroout_cpu_frac"] = round((c1[0] - c0[0]) / (c1[1] - c0[1]), 3)
        out["nonzero_after_zeroout"] = nonzero_mib(dev, 20 * GiB)
        log("discard")
        out["discard"] = []
        for k in range(6):
            write_all(dev, 20 * GiB, 8, pat)
            s = rng_ioctl(dev, BLKDISCARD, 0, 20 * GiB)
            out["discard"].append({"s": round(s, 3), "nonzero_mib_after": nonzero_mib(dev, 20 * GiB)})
        # small unaligned pieces, as an allocator would see them
        write_all(dev, 2 * GiB, 8, pat)
        R = random.Random(5)
        fd = os.open(dev, os.O_RDWR)
        miss = 0
        for _k in range(4000):
            o, n = R.randrange(0, 2 * GiB // 4096 - 64) * 4096, R.randrange(1, 64) * 4096
            fcntl.ioctl(fd, BLKDISCARD, struct.pack("QQ", o, n))
            b = abuf(n)
            os.close(os.open(dev, os.O_RDONLY))
            f2 = os.open(dev, os.O_RDONLY | os.O_DIRECT)
            os.preadv(f2, [b], o)
            os.close(f2)
            miss += b[:] != bytes(n)
        os.close(fd)
        out["small_discards_4k_256k"] = {"n": 4000, "not_zero": miss}
        # discard while the same drive is busy
        st = threading.Event()

        def busy():
            fd = os.open(dev, os.O_WRONLY | os.O_DIRECT)
            b = abuf(MiB, True)
            o = 0
            while not st.is_set():
                os.pwrite(fd, b, 10 * GiB + o % (8 * GiB))
                o += MiB
            os.close(fd)
        th = [threading.Thread(target=busy) for _k in range(4)]
        write_all(dev, 8 * GiB, 8, pat)
        [t.start() for t in th]
        s = rng_ioctl(dev, BLKDISCARD, 0, 8 * GiB)
        st.set()
        [t.join() for t in th]
        out["discard_8gib_under_writes"] = {"s": round(s, 3), "nonzero_mib_after": nonzero_mib(dev, 8 * GiB)}
        log("crypt")
        key = os.urandom(64).hex()
        sec = 20 * GiB // 512
        for opts in ("", " 2 no_read_workqueue no_write_workqueue"):
            subprocess.run(["dmsetup", "create", "x28crypt"], input=f"0 {sec} crypt aes-xts-plain64 {key} 0 {dev} 0{opts}\n", text=True, check=True, capture_output=True)
            for rw, bs, qd in (("write", "1m", 8), ("randwrite", "4k", 32), ("randread", "4k", 32), ("read", "1m", 8)):
                for tgt, d in (("linear", dev), ("crypt", "/dev/mapper/x28crypt")):
                    r = fio(d, rw, bs, qd, 10)
                    out.setdefault("crypt" + ("_inline" if opts else ""), {})[f"{tgt}_{rw}_{bs}_qd{qd}"] = r
            sh("dmsetup", "remove", "--retry", "x28crypt")
    finally:
        sh("dmsetup", "remove", "x28crypt", check=False)
        lvrm("exp28_e")
    return out


def fio(dev, rw, bs, qd, rt, extra=()):
    c0 = cpu()
    o = json.loads(sh("fio", "--name=a", f"--filename={dev}", "--direct=1", "--ioengine=io_uring", f"--rw={rw}", f"--bs={bs}", f"--iodepth={qd}",
                      f"--runtime={rt}", "--time_based", "--output-format=json", "--norandommap", "--randrepeat=0", *extra))
    c1 = cpu()
    j = o["jobs"][0]["write" if "write" in rw else "read"]
    p = j["clat_ns"].get("percentile", {})
    return {"MiBs": round(j["bw_bytes"] / MiB), "iops": round(j["iops"]), "p50_us": round(p.get("50.000000", 0) / 1e3), "p99_us": round(p.get("99.000000", 0) / 1e3),
            "p999_us": round(p.get("99.900000", 0) / 1e3), "max_ms": round(j["clat_ns"]["max"] / 1e6, 1), "cpus_busy": round((c1[0] - c0[0]) / (c1[1] - c0[1]) * os.cpu_count(), 2)}


class Writers:
    """<n> fio writers, one LV each: 4 KiB random at 200 IOPS and fsync every 16, like quiet Sandboxes with a database"""

    def __init__(self, n):
        self.n = n
        self.devs = [lv(f"exp28_w{i}", 4)[0] for i in range(n)]
        par(8, lambda k: [write_all(d, 4 * GiB, 4, os.urandom(MiB)) for d in self.devs[k::8]])

    def start(self, secs):
        args = ["fio", "--direct=1", "--ioengine=io_uring", "--rw=randwrite", "--bs=4k", "--iodepth=1", "--rate_iops=200", "--fdatasync=16",
                f"--runtime={secs}", "--time_based", "--norandommap", "--group_reporting", "--output-format=json"]
        for i, d in enumerate(self.devs):
            args += [f"--name=w{i}", f"--filename={d}"]
        self.p = subprocess.Popen(args, stdout=subprocess.PIPE, text=True)

    def result(self):
        t = self.p.communicate()[0]
        j = json.loads(t[t.index("{"):])["jobs"][0]
        w, s = j["write"]["clat_ns"], j.get("sync", {}).get("lat_ns", {})
        p, q = w["percentile"], s.get("percentile", {})
        return {"iops": round(j["write"]["iops"]), "write_p50_us": round(p["50.000000"] / 1e3), "write_p99_us": round(p["99.000000"] / 1e3), "write_p999_us": round(p["99.900000"] / 1e3),
                "write_max_ms": round(w["max"] / 1e6, 1), "fsync_p50_us": round(q.get("50.000000", 0) / 1e3), "fsync_p99_us": round(q.get("99.000000", 0) / 1e3), "fsync_max_ms": round(s.get("max", 0) / 1e6, 1)}

    def stop(self):
        for i in range(self.n):
            lvrm(f"exp28_w{i}")


def base_lv(used_gib=4):
    d, _ = lv("exp28_base", 4)
    write_all(d, 4 * GiB, 8, os.urandom(MiB))
    return d


def one_start(i, base, used, zero_rest, size_gib=20, qd=8):
    t = time.monotonic()
    d, t_lv = lv(f"exp28_d{i}", size_gib)
    r = {"lvcreate_s": t_lv}
    if zero_rest == "zero":
        r["zero_s"] = write_all(d, (size_gib * GiB) - used, 4, None, used)
    elif zero_rest == "discard":
        r["discard_s"] = rng_ioctl(d, BLKDISCARD, 0, size_gib * GiB)
    r["copy_s"] = copy(base, d, used, qd)
    fd = os.open(d, os.O_RDWR)
    os.fsync(fd)
    os.close(fd)
    r["total_s"] = time.monotonic() - t
    return r


def run_starts(n, base, used, zero_rest, w, qd=8, floor=20):
    res = []
    w and w.start(3600)
    t0 = time.monotonic()
    time.sleep(2 if w else 0)
    t = time.monotonic()
    par(n, lambda i: res.append(one_start(i, base, used, zero_rest, qd=qd)))
    wall = time.monotonic() - t
    o = {"parallel": n, "used_gib": used / GiB, "rest": zero_rest, "wall_s": round(wall, 2), "each_total_s": [round(x["total_s"], 2) for x in res][:8],
         "copy_s_max": round(max(x["copy_s"] for x in res), 2), "lvcreate_s_max": round(max(x["lvcreate_s"] for x in res), 2)}
    if w:
        w.p.send_signal(2)
        o["writers"] = w.result()
        o["writers_window_s"] = round(time.monotonic() - t0, 1)
    for i in range(n):
        lvrm(f"exp28_d{i}")
    return o


def make(a):
    nw = int(a[0]) if a else 40
    base = base_lv()
    w = Writers(nw)
    out = {"writers": nw, "runs": []}
    try:
        w.start(20)
        out["idle_baseline"] = w.result()
        for used in (2 * GiB, 4 * GiB):
            for n in (1, 4, 8):
                log("make", used / GiB, n)
                out["runs"].append(run_starts(n, base, used, "none", w))
        out["no_writers"] = [run_starts(n, base, 4 * GiB, "none", None) for n in (1, 4, 8)]
    finally:
        w.stop()
        lvrm("exp28_base")
        [lvrm(f"exp28_d{i}") for i in range(20)]
    return out


def storm(a):
    base = base_lv()
    w = Writers(40)
    out = {"runs": []}
    try:
        for rest in ("none", "discard", "zero"):
            log("storm", rest)
            out["runs"].append(run_starts(20, base, 4 * GiB, rest, w))
    finally:
        w.stop()
        lvrm("exp28_base")
        [lvrm(f"exp28_d{i}") for i in range(20)]
    return out


def sustain(_):
    d, _t = lv("exp28_s", 150)
    out = []
    pat = os.urandom(MiB)
    try:
        for g in range(0, 150, 10):
            out.append(round(10 * GiB / MiB / write_all(d, 10 * GiB, 16, pat, g * GiB)))
    finally:
        lvrm("exp28_s")
    return {"MiBs_per_10gib_fsync": out}


def cleanup(_):
    sh("dmsetup", "remove", "x28crypt", check=False)
    for n in sh("lvs", *D, "--noheadings", "-o", "lv_name", VG).split():
        if n.startswith(("exp28_d", "exp28_w", "exp28_base", "exp28_e", "exp28_s")):
            lvrm(n)
    return {}


print(json.dumps({"facts": facts, "erase": erase, "make": make, "storm": storm, "sustain": sustain, "cleanup": cleanup}[sys.argv[1]](sys.argv[2:]), indent=1))
