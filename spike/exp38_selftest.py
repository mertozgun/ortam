#!/usr/bin/env python3
"""exp38 G4: on the running kernel: does the marker's program (the object compiled once, on 6.8) load, attach and mark exactly what each kind of
write touches; is the device's own accounting the same as the program's; is the suspend/resume protocol what it was. Lab host, root.
Uses a fresh 1 GiB LV exp38_lv in $EXP42_VG, the object $EXP42_BIN/exp42_mark.bpf.o. Prints one JSON document."""
import ctypes
import fcntl
import json
import mmap
import os
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
VG = os.environ.get("EXP42_VG", "x27vg")
BIN = os.environ.get("EXP42_BIN", "/tmp")
G, MiB = 65536, 1 << 20
SIZE = 1 << 30
BLKDISCARD, BLKZEROOUT = 0x1277, 0x127F
FALLOC_KEEP, FALLOC_PUNCH, FALLOC_ZERO = 1, 2, 0x10


def sh(c, check=True):
    p = subprocess.run(c, shell=isinstance(c, str), capture_output=True, text=True)
    if check and p.returncode:
        raise RuntimeError(f"{c}: {p.stderr[-300:]}")
    return p.stdout.strip()


def fallocate(fd, mode, off, n):
    libc = ctypes.CDLL(None, use_errno=True)
    libc.fallocate.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_longlong, ctypes.c_longlong]
    r = libc.fallocate(fd, mode, off, n)
    return 0 if r == 0 else ctypes.get_errno()


def main():
    import exp42_bpf
    out = {"kernel": os.uname().release, "btf": os.path.exists("/sys/kernel/btf/vmlinux"), "lockdown": open("/sys/kernel/security/lockdown").read().strip() if os.path.exists("/sys/kernel/security/lockdown") else None, "cases": []}
    sh(["lvcreate", "-q", "-y", "-Wn", "-Zn", "-L", "1g", "-n", "exp38_lv", VG])
    path = f"/dev/{VG}/exp38_lv"
    m = None
    try:
        sh(f"blkdiscard -f {path}", check=False)
        st = os.stat(path)
        minor = os.minor(st.st_rdev)
        q = f"/sys/block/dm-{minor}/queue"
        out["queue"] = {k: open(f"{q}/{k}").read().strip() for k in ("discard_max_bytes", "write_zeroes_max_bytes", "logical_block_size", "iostats")}
        words = (SIZE // G + 63) // 64
        words = (words + 511) // 512 * 512
        m = exp42_bpf.Marker(words, f"{BIN}/exp42_mark.bpf.o")
        nbits = SIZE // G
        m.attach(0, os.major(st.st_rdev), minor, 7, nbits)
        sect = lambda: int(open(f"/sys/block/dm-{minor}/stat").read().split()[6]) + int(open(f"/sys/block/dm-{minor}/stat").read().split()[13])  # noqa: E731

        def bits():
            o = m.bits[0:m.words * 8 * 2]  # both live generations of slot 0
            a, b = o[:m.words * 8], o[m.words * 8:]
            s = set()
            for k in range(nbits):
                if (a[k >> 3] | b[k >> 3]) >> (k & 7) & 1:
                    s.add(k)
            return s

        def clear():
            m.bits[0:m.words * 8 * 2] = bytes(m.words * 8 * 2)

        fd = os.open(path, os.O_RDWR | os.O_DIRECT)
        buf = mmap.mmap(-1, 4 * MiB)

        def wr(off, n):
            assert os.pwrite(fd, memoryview(buf)[:n], off) == n

        def rng(off, n):
            buf_ = fcntl.ioctl  # noqa: F841

        def case(name, do, want, ops=None):
            clear()
            s0, c0 = sect(), m.counters(0)
            err = None
            try:
                do()
            except OSError as e:
                err = f"{e.errno} {e.strerror}"
            sh("sync -f " + path, check=False)
            got = bits()
            c1 = m.counters(0)
            d_dev, d_prog = sect() - s0, c1["sectors"] - c0["sectors"]
            row = {"case": name, "error": err, "granules_marked": len(got), "granules_expected": len(want), "exact": got == set(want), "sectors_device": d_dev, "sectors_program": d_prog, "conserved": d_dev == d_prog,
                   "marks": c1["marks"] - c0["marks"], "write_zeroes_bios": c1["wz"] - c0["wz"], "discard_bios": c1["dis"] - c0["dis"], "lost": c1["lost"] - c0["lost"]}
            out["cases"].append(row)

        rg = lambda off, n: list(range(off // G, (off + n - 1) // G + 1))  # noqa: E731
        case("write_4k", lambda: wr(10 * G + 4096, 4096), rg(10 * G + 4096, 4096))
        case("write_straddle_2_granules", lambda: wr(20 * G - 4096, 8192), rg(20 * G - 4096, 8192))
        case("write_1MiB_unaligned_start", lambda: wr(30 * G + 4096, MiB), rg(30 * G + 4096, MiB))
        case("write_4MiB_multiword", lambda: wr(1000 * G, 4 * MiB), rg(1000 * G, 4 * MiB))

        def ioc(op, off, n):
            fcntl.ioctl(fd, op, struct.pack("QQ", off, n))
        case("BLKZEROOUT_4MiB", lambda: ioc(BLKZEROOUT, 2000 * G, 4 * MiB), rg(2000 * G, 4 * MiB))
        case("BLKZEROOUT_straddle_unaligned_64k_plus", lambda: ioc(BLKZEROOUT, 2100 * G + 4096, 3 * G), rg(2100 * G + 4096, 3 * G))
        case("BLKDISCARD_4MiB", lambda: ioc(BLKDISCARD, 3000 * G, 4 * MiB), rg(3000 * G, 4 * MiB))
        case("BLKDISCARD_100MiB_many_bios", lambda: ioc(BLKDISCARD, 3000 * G, 100 * MiB), rg(3000 * G, 100 * MiB))
        for nm, mode in (("fallocate_punch_hole", FALLOC_PUNCH | FALLOC_KEEP), ("fallocate_zero_range", FALLOC_ZERO), ("fallocate_punch_no_hide_stale", FALLOC_PUNCH | FALLOC_KEEP | 4)):
            def f(mode=mode):
                e = fallocate(fd, mode, 5000 * G, 2 * MiB)
                if e:
                    raise OSError(e, os.strerror(e))
            case(nm, f, rg(5000 * G, 2 * MiB))
        # reads mark nothing
        case("read_4MiB", lambda: os.preadv(fd, [memoryview(buf)[:4 * MiB]], 6000 * G), [])
        # generation handover: writes before a flip stay in their generation and are not lost
        clear()
        wr(7000 * G, 4096)
        g0 = m.counters(0)["gen"] & 1
        exp42_bpf_flip(m)
        wr(7100 * G, 4096)
        live = [m.bits[g * m.words * 8:(g + 1) * m.words * 8] for g in (0, 1)]
        has = lambda g, k: live[g][k >> 3] >> (k & 7) & 1  # noqa: E731
        out["generation_handover"] = {"first_in_old": bool(has(g0, 7000)), "second_in_new": bool(has(1 - g0, 7100)), "first_not_in_new": not has(1 - g0, 7000), "second_not_in_old": not has(g0, 7100)}
        m.detach(minor)
        os.close(fd)
        out["ok"] = judge(out)
        out["errors"] = [r["case"] + ": " + r["error"] for r in out["cases"] if r["error"]]
    finally:
        if m:
            m.close()
        sh(["lvremove", "-q", "-f", f"{VG}/exp38_lv"], check=False)
    print(json.dumps(out, indent=1))


def judge(out):
    """every case ran and was exact, conserved and lost nothing, except the one mode a kernel may not support (EOPNOTSUPP)"""
    unsupported = lambda r: r["case"] == "fallocate_punch_no_hide_stale" and (r["error"] or "").split(" ")[0] == "95"  # noqa: E731  EOPNOTSUPP on Linux; judged off the lab host too
    return all(unsupported(r) or (r["error"] is None and r["exact"] and r["conserved"] and not r["lost"]) for r in out["cases"]) and all(out["generation_handover"].values())


def exp42_bpf_flip(m):
    """the generation word of slot 0, as the cut does it (ctl word 0)"""
    g = struct.unpack_from("Q", m.ctl, 0)[0]
    struct.pack_into("Q", m.ctl, 0, 1 - (g & 1))


if __name__ == "__main__":
    main()
