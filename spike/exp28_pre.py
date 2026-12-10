#!/usr/bin/env python3
"""exp28: pre-copy saves of a running disk (throwaway prototype). Stack per disk, node-built tables only:
  gate (dm-linear) -> dm-era (64 KiB granule, metadata on NVMe or on a RAM disk) -> linear data
A save: close the gate (dm suspend: drains everything in flight), era checkpoint (one commit), read the set of granules
written since the last boundary straight from era's on-disk metadata, open the gate, copy them to staging; repeat; when
the remaining work fits the budget it is copied with the gate still closed and that is the saved point. No metadata
snapshot, no vm.pause, no status call, no child process inside the pause.
Lab host only, as root: everything is carved with dm-linear from ortam_vg/exp28_raw; dm names start with x28p.
  correct <config> <saves> [seed]   byte-for-byte correctness against the true content at the cut (and mutations)
  pause <config.json>               pause lengths and writer latency
  first                             cost of first writes after a roll, NVMe and RAM metadata
  discard                           does a discard through era mark every granule it covers
  cleanup
One JSON document on stdout; progress on stderr."""
import ctypes
import fcntl
import json
import mmap
import os
import random
import signal
import struct
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
W = "/var/tmp/exp28"
RAW = "/dev/ortam_vg/exp28_raw"
MiB, GiB = 1 << 20, 1 << 30
G = 65536
PFX = os.environ.get("X28P", "x28p")
BASE = int(os.environ.get("X28BASE", "4")) << 30
SLOT = MiB
libpath = f"{W}/libx28.so"
subprocess.run(["gcc", "-O2", "-shared", "-fPIC", "-pthread", "-o", libpath, f"{HERE}/exp28_lib.c"], check=True)
subprocess.run(["gcc", "-O2", "-pthread", "-o", f"{W}/exp28_w", f"{HERE}/exp28_w.c"], check=True)
lib = ctypes.CDLL(libpath, use_errno=True)
lib.dmx_events.restype = lib.x_era_since.restype = lib.x_era_current.restype = ctypes.c_long
lib.dmx_load.argtypes = [ctypes.c_char_p, ctypes.c_uint64, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int]
lib.x_era_since.argtypes = [ctypes.c_int, ctypes.c_uint64, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p]
lib.x_copy.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64, ctypes.c_int, ctypes.c_double]
lib.x_copy_dl.argtypes = lib.x_copy.argtypes + [ctypes.c_double]
lib.x_hash.argtypes = [ctypes.c_int, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
now = time.monotonic


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, file=sys.stderr, flush=True)


def sh(c, check=True):
    p = subprocess.run(c, shell=True, capture_output=True, text=True)
    if check and p.returncode:
        raise RuntimeError(f"{c}: {p.stderr[-500:]}")
    return p.stdout


def ck(r, what):
    if r < 0:
        raise OSError(-r, f"{what}: {os.strerror(-r)}")
    return r


def mkdm(name, sectors, typ, params, ro=0):
    ck(lib.dmx_create(name.encode(), f"EXP28-{name}".encode()), f"create {name}")
    try:
        ck(lib.dmx_load(name.encode(), sectors, typ.encode(), params.encode(), ro), f"load {name} {params}")
        ck(lib.dmx_resume(name.encode()), f"resume {name}")
    except OSError:
        lib.dmx_remove(name.encode())
        raise


def devno(name):
    maj = ctypes.c_int()
    m = ck(lib.dmx_minor(name.encode(), ctypes.byref(maj)), f"minor {name}")
    return maj.value, m


def devpath(name):
    p = f"/dev/dm-{devno(name)[1]}"
    for _ in range(200):
        if os.path.exists(p):
            return p
        time.sleep(0.01)
    raise RuntimeError(p)


def rmdm(name):
    for _ in range(200):
        r = lib.dmx_remove(name.encode())
        if r in (0, -6):
            return
        time.sleep(0.05)
    raise RuntimeError(f"remove {name}: {r}")


class Space:
    def __init__(self):
        self.maj, self.min = os.major(os.stat(RAW).st_rdev), os.minor(os.stat(RAW).st_rdev)
        self.next = 0
        self.ramnext = 0
        self.names = []

    def linear(self, name, size, ram=False):
        sec = size // 512
        if ram:
            st = os.stat("/dev/ram0").st_rdev
            mkdm(name, sec, "linear", f"{os.major(st)}:{os.minor(st)} {self.ramnext // 512}")
            self.ramnext += size
        else:
            mkdm(name, sec, "linear", f"{self.maj}:{self.min} {self.next // 512}")
            self.next += (size + MiB - 1) // MiB * MiB
        self.names.append(name)
        return devpath(name)

    def destroy(self):
        for n in reversed(self.names):
            rmdm(n)


def ram_up(mib):
    sh(f"modprobe brd rd_nr=1 rd_size={mib * 1024}; udevadm settle")
    sh(f"dd if=/dev/zero of=/dev/ram0 bs=1M count={mib} oflag=direct status=none")


def ram_down():
    sh("rmmod brd", check=False)


def zero(dev, n):
    fd = os.open(dev, os.O_WRONLY | os.O_DIRECT)
    b = mmap.mmap(-1, MiB)
    for o in range(0, n, MiB):
        os.pwrite(fd, b, o)
    os.fsync(fd)
    os.close(fd)


class Disk:
    marker = None  # exp28_bpf.Marker, shared by the disks that use it

    def __init__(self, sp, i, size, ram=True, meta_mib=32, delay_ms=0, staging=True, era=True, bpf=False):
        self.i, self.size, self.sp, self.bpf, self.delayed = i, size, sp, bpf, bool(delay_ms)
        era = era and not bpf
        self.gname, self.ename = f"{PFX}G{i}", f"{PFX}E{i}"
        self.low = sp.linear(f"{PFX}L{i}", size)  # with the BPF tracker this is the read view: a twin of the running volume
        if era:
            self.meta = sp.linear(f"{PFX}M{i}", meta_mib * MiB, ram)
            zero(self.meta, MiB)
        below = devno(f"{PFX}L{i}")
        self.own = []
        if delay_ms:  # write delay under era (mutation tests): reads and flushes are not delayed
            mkdm(f"{PFX}D{i}", size // 512, "delay", f"{below[0]}:{below[1]} 0 0 {below[0]}:{below[1]} 0 {delay_ms}")
            self.own.append(f"{PFX}D{i}")
            below = devno(f"{PFX}D{i}")
        self.nblk = size // G
        if era:
            m = devno(f"{PFX}M{i}")
            mkdm(self.ename, size // 512, "era", f"{m[0]}:{m[1]} {below[0]}:{below[1]} {G // 512}")
            self.own.append(self.ename)
            below = devno(self.ename)
        if bpf and not delay_ms:  # the running volume itself: the same extents as the twin, no layer in between
            mkdm(self.gname, size // 512, "linear", sh(f"dmsetup table {PFX}L{i}").split(" linear ")[1].strip())
        else:
            mkdm(self.gname, size // 512, "linear", f"{below[0]}:{below[1]} 0")
        self.own.append(self.gname)
        if bpf:
            self.gdev = devno(self.gname)
            buf = ctypes.create_string_buffer(4096)
            ck(lib.dmx_table(self.gname.encode(), buf, 4096), "table")
            self.gtable = buf.value
            Disk.marker.attach_dev(i, *self.gdev, (G // 512).bit_length() - 1, size // G)
        self.dev = devpath(self.gname)
        for n in (self.gname, self.ename) if era else (self.gname,):
            if bpf:
                continue  # discards are marked over their full range: nothing to switch off
            p = f"/sys/block/dm-{devno(n)[1]}/queue/discard_max_bytes"
            open(p, "w").write("0")
            assert open(p).read().strip() == "0"
        self.lfd = os.open(self.low, (os.O_RDONLY if bpf else os.O_RDWR) | os.O_DIRECT)
        self.mfd = os.open(self.meta, os.O_RDONLY | os.O_DIRECT) if era else None
        self.sfd = None
        if staging:
            self.stg = sp.linear(f"{PFX}S{i}", size)
            self.sfd = os.open(self.stg, os.O_RDWR | os.O_DIRECT)
        self.bits = ctypes.create_string_buffer(self.nblk // 8 + 8)
        self.mark = None  # era of the committed boundary
        self.closed = False
        self.cutseq = 0

    def close_gate(self):
        ck(lib.dmx_suspend(self.gname.encode(), 0), "close gate")
        self.closed = True

    def open_gate(self):
        ck(lib.dmx_resume(self.gname.encode()), "open gate")
        self.closed = False

    def cut(self, since):
        """with the gate closed: ends the current interval and puts the set since `since` (era) / since the last commit
        (first cut of a save) or since the last cut (later ones) into self.bits; returns (boundary, size of the set)"""
        if not self.bpf:
            era = self.roll()
            return era, self.since_raw(since)
        n = Disk.marker.take(self.i, self.bits, since == 0)  # 'since' is kept until the commit, across a failed save and a restart
        self.cutseq += 1
        return self.cutseq, n

    def committed(self, boundary):
        """a commit drops 'since' only when no cut was made after the one it stands for"""
        if self.bpf:
            if boundary != self.cutseq:
                return False
            self.marker_commit()
        self.mark = boundary
        return True

    def marker_commit(self):
        """what the saved point did not contain stays marked: only marks made before the final cut are dropped"""
        Disk.marker.clear(self.i, 2)

    def trusted(self):
        """with the device suspended: marks complete, and the device and its read twin are still the ones that were registered"""
        maj, mnr = devno(self.gname)
        buf = ctypes.create_string_buffer(4096)
        ck(lib.dmx_table(self.gname.encode(), buf, 4096), "table")
        if (maj, mnr) != self.gdev or buf.value != self.gtable or lib.dmx_suspended(self.gname.encode()) != 1:
            return False
        if not self.delayed:  # the read twin must still show the very same extents
            ck(lib.dmx_table(f"{PFX}L{self.i}".encode(), buf, 4096), "twin table")
            if buf.value != self.gtable:
                return False
        return Disk.marker.healthy(self.i)

    def roll(self):
        ck(lib.dmx_message(self.ename.encode(), b"checkpoint"), "checkpoint")
        return ck(lib.x_era_current(self.mfd), "current era")

    def since_raw(self, era):
        """reads the set into self.bits, returns its size; call it with the gate closed right after roll()"""
        ctypes.memset(self.bits, 0, len(self.bits))
        reads, tree = ctypes.c_uint64(), ctypes.c_int()
        n = ck(lib.x_era_since(self.mfd, 0, era, self.bits, self.nblk, ctypes.byref(reads), ctypes.byref(tree)), "era since")
        self.reads = reads.value
        return n

    def since(self, era):
        return self.granules(self.since_raw(era))

    def granules(self, n):
        raw = self.bits.raw
        out = []
        if n:
            for w in range(0, self.nblk // 8 + 1, 8):
                v = int.from_bytes(raw[w:w + 8], "little")
                base = w * 8
                while v:
                    lo = v & -v
                    out.append(base + lo.bit_length() - 1)
                    v ^= lo
        assert len(out) == n, (len(out), n)
        return out

    def copy(self, extents, dst=None, threads=16, rate=0.0, limit_s=0.0):
        """raises TimeoutError when limit_s is set and the copy did not finish in it"""
        if not extents:
            return 0
        pieces = []
        for o, n in extents:
            while n > 0:
                k = min(n, MiB)
                pieces.append((o, k))
                o += k
                n -= k
        a = (ctypes.c_uint64 * len(pieces))(*[p[0] for p in pieces])
        b = (ctypes.c_uint64 * len(pieces))(*[p[1] for p in pieces])
        e = lib.x_copy_dl(self.lfd, self.sfd if dst is None else dst, a, b, len(pieces), threads, rate, limit_s)
        if e:
            raise OSError(e, "copy")
        return sum(p[1] for p in pieces)

    def destroy(self):
        if self.closed:
            self.open_gate()
        if self.bpf and self.i in Disk.marker.reg:
            Disk.marker.detach_dev(self.i)
        for fd in (self.lfd, self.mfd, self.sfd):
            if fd is not None:
                os.close(fd)
        for n in reversed(self.own):
            rmdm(n)


def extents_of(granules):
    out = []
    for g in granules:
        if out and out[-1][0] + out[-1][1] == g * G:
            out[-1][1] += G
        else:
            out.append([g * G, G])
    return out


class Save:
    """one save of one disk"""

    def __init__(self, d, fmt, budget_s=0.1, rate_est=1.0e9, max_rounds=8, mutation=None, threads=16, copy_rate=0.0, hold_max=0.25):
        self.d, self.fmt, self.budget, self.rate, self.max_rounds, self.mut = d, fmt, budget_s, rate_est, max_rounds, mutation
        self.threads, self.copy_rate, self.hold_max = threads, copy_rate, hold_max
        self.slots, self.union, self.rounds = set(), set(), []
        self.final_era = None
        self.first_final = 1

    def work(self, gr):
        """extents to copy for this set, whole 1 MiB slots for slots not staged yet when the format needs them"""
        if self.fmt == "64k":
            return extents_of(gr)
        per = SLOT // G
        new = sorted({g // per for g in gr} - self.slots)
        ns = set(new)
        ext = [[s * SLOT, min(SLOT, self.d.size - s * SLOT)] for s in new]
        ext += extents_of([g for g in gr if g // per not in ns])
        return ext

    def run(self, at_cut=None, abort_at=None, total_cap=None):
        try:
            return self.run_(at_cut, abort_at, total_cap)
        finally:
            if self.d.closed:
                self.d.open_gate()

    def run_(self, at_cut, abort_at, total_cap):
        d = self.d
        since = 0 if d.bpf else d.mark if d.mark is not None else 0
        copied = 0
        for rnd in range(self.max_rounds):
            t0 = now()
            gate = self.mut != "nodrain"
            if gate:
                d.close_gate()
            t1 = now()
            t2 = now()
            era, n = d.cut(since)
            t3 = now()
            ext = None
            final = rnd >= self.first_final and n * G / self.rate <= self.budget  # the set alone must fit; slots may still not
            if final:
                gr = d.granules(n)
                ext = self.work(gr)
                todo = sum(e[1] for e in ext)
                final = todo / self.rate <= self.budget
            if not final and d.closed:
                d.open_gate()
                t_open = now()
            if ext is None:
                gr = d.granules(n)
                ext = self.work(gr)
                todo = sum(e[1] for e in ext)
            r = {"round": rnd, "t_close": t0, "granules": len(gr), "copy_bytes": todo, "drain_s": t1 - t0, "roll_s": t3 - t2}
            if final and d.bpf and not d.trusted():
                d.open_gate()
                self.rounds.append({**r, "untrusted": True, "closed_s": now() - t0})
                return False
            if final:
                if not (self.mut == "norefresh"):
                    try:
                        d.copy(ext, threads=self.threads, limit_s=self.hold_max)
                    except TimeoutError:
                        # the drive is slower than expected: open again, this becomes one more ordinary round (what is
                        # rewritten from here on is marked again), and the estimate is corrected
                        r["overran"] = True
                        self.rate = max(1e6, min(self.rate, 0.5 * todo / self.hold_max))
                        final = False
            if final:
                if not (self.mut == "norefresh"):
                    self.slots.update({e[0] // SLOT + k for e in ext for k in range(0, max(1, e[1] // SLOT))} if self.fmt == "1m" else set())
                self.union.update(gr)
                r["final_copy_s"] = now() - t3
                if at_cut:
                    t4 = now()
                    if not d.closed and self.mut == "nodrain":
                        d.close_gate()  # only the oracle needs it
                    at_cut()
                    self.oracle_s = now() - t4
                    t0 += self.oracle_s
                if d.closed:
                    d.open_gate()
                r["closed_s"] = now() - t0
                r["opened_at"] = now()
                self.final_era = era
                self.rounds.append(r)
                if d.sfd is not None:
                    os.fsync(d.sfd)
                if not d.bpf:
                    os.fsync(d.lfd)  # era: the data of the saved point must be durable before the mark is
                return True
            if d.closed:
                d.open_gate()
                t_open = now()
            r["closed_s"] = (t_open if gate else now()) - t0
            r["t_open"] = t_open if gate else now()
            t4 = now()
            if abort_at == rnd:
                self.rounds.append(r)
                return False
            d.copy(ext, threads=self.threads, rate=self.copy_rate)
            if self.fmt == "1m":
                self.slots.update({g // (SLOT // G) for g in gr})
            self.union.update(gr)
            r["copy_s"] = now() - t4
            r["t_copied"] = now()
            copied += todo
            if todo > 64 * MiB and r["copy_s"] > 0.01:
                self.rate = 0.5 * self.rate + 0.5 * todo / r["copy_s"]
            self.rounds.append(r)
            since = era
            if total_cap and copied > total_cap:
                break
        return False

    def staged(self):
        """extents that hold the saved point in staging"""
        if self.fmt == "64k":
            return extents_of(sorted(self.union))
        return [[s * SLOT, min(SLOT, self.d.size - s * SLOT)] for s in sorted({g // (SLOT // G) for g in self.union})]


def hash_dev(fd, size, threads=8):
    out = (ctypes.c_uint64 * (size // G))()
    e = lib.x_hash(fd, size, G, out, threads)
    if e:
        raise OSError(e, "hash")
    return out


WRITERS = {
    "uring": "fio --thread --name=u --filename={dev} --size={size} --direct=1 --ioengine=io_uring --rw=randwrite --bsrange=512-1m --bs_unaligned=0 --blockalign=512 --iodepth=32 --rate={rate} ",
    "small": "fio --thread --name=s --filename={dev} --size={size} --direct=1 --ioengine=io_uring --rw=randwrite --bs=4k --iodepth=8 --rate_iops={iops} ",
    "straddle": "fio --thread --name=x --filename={dev} --size={size} --direct=1 --ioengine=io_uring --rw=randwrite --bs=56k --blockalign=4k --iodepth=8 --rate={rate} ",
    "sync": "fio --thread --name=d --filename={dev} --size={size} --direct=1 --sync=dsync --ioengine=psync --numjobs=2 --rw=randwrite --bsrange=4k-64k --blockalign=4k --rate_iops={iops} ",
    "buffered": "fio --thread --name=b --filename={dev} --size={size} --direct=0 --ioengine=psync --rw=randwrite --bsrange=4k-256k --blockalign=4k --fsync=16 --rate={rate} ",
    "trim": "fio --thread --name=t --filename={dev} --size={size} --direct=1 --ioengine=psync --rw=randtrimwrite --bsrange=64k-4m --blockalign=4k --rate_iops=20 ",
    "seq": "fio --thread --name=q --filename={dev} --size={size} --direct=1 --ioengine=io_uring --rw=write --bs=1m --iodepth=4 --rate={rate} ",
}


class Writers:
    def __init__(self, dev, size, kinds, rate="12m", iops=400, seed=1):
        self.p = []
        for k, kind in enumerate(kinds):
            # buffered and direct writers never share a range: the kernel reports such a collision as EIO on the direct side
            part = size * 3 // 4 if "buffered" in kinds and len(kinds) > 1 else size
            c = WRITERS[kind].format(dev=dev, size=part if kind != "buffered" else size - part if part != size else size, rate=rate, iops=iops)
            if kind == "buffered" and part != size:
                c += f"--offset={part} "
            c += f"--time_based --runtime=100000 --norandommap --refill_buffers --randseed={seed * 100 + k} --allow_mounted_write=1 --group_reporting --output-format=json --output={W}/out/fio_{os.getpid()}_{k}.json"
            self.p.append(subprocess.Popen(["bash", "-c", "exec " + c], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True))

    def alive(self):
        return [p.poll() is None for p in self.p]

    def stop(self):
        res = []
        for p in self.p:
            p.send_signal(signal.SIGINT)
        for k, p in enumerate(self.p):
            _, err = p.communicate(timeout=120)
            f = f"{W}/out/fio_{os.getpid()}_{k}.json"
            try:
                t = open(f).read()
                j = json.loads(t[t.index("{"):])["jobs"][0]
                res.append({"ios": j["write"]["total_ios"], "MiB": j["write"]["io_bytes"] >> 20, "err": j["error"], "stderr": err[-200:]})
            except Exception as e:  # noqa: BLE001
                res.append({"parse": str(e)[:100], "stderr": err[-200:]})
            if os.path.exists(f):
                os.unlink(f)
        return res


CONFIGS = {
    "mix_1m_ram": dict(fmt="1m", ram=True, kinds=["uring", "small", "straddle", "sync", "buffered"]),
    "mix_64k_ram": dict(fmt="64k", ram=True, kinds=["uring", "small", "straddle", "sync", "buffered"]),
    "mix_64k_nvme": dict(fmt="64k", ram=False, kinds=["uring", "small", "straddle", "sync", "buffered"]),
    "fs_64k_ram": dict(fmt="64k", ram=True, kinds=[], ext4=True),
    "delay_64k_ram": dict(fmt="64k", ram=True, kinds=["small", "straddle"], delay_ms=60),
    "mut_nodrain": dict(fmt="64k", ram=True, kinds=["small", "straddle"], delay_ms=60, mutation="nodrain"),
    "mut_nodrain_nodelay": dict(fmt="64k", ram=True, kinds=["uring", "small", "straddle"], mutation="nodrain"),
    "bpf_mix_64k": dict(fmt="64k", ram=False, bpf=True, kinds=["uring", "small", "straddle", "sync", "buffered"]),
    "bpf_mix_1m": dict(fmt="1m", ram=False, bpf=True, kinds=["uring", "small", "straddle", "sync", "buffered"]),
    "bpf_fs_64k": dict(fmt="64k", ram=False, bpf=True, kinds=[], ext4=True, discard=True),
    "bpf_delay_64k": dict(fmt="64k", ram=False, bpf=True, kinds=["small", "straddle"], delay_ms=60),
    "bpf_trim_64k": dict(fmt="64k", ram=False, bpf=True, kinds=["uring", "small", "trim"]),
    "mut_bpf_nodrain": dict(fmt="64k", ram=False, bpf=True, kinds=["small", "straddle"], delay_ms=60, mutation="nodrain"),
    "mut_bpf_norefresh": dict(fmt="64k", ram=False, bpf=True, kinds=["uring", "small", "straddle"], mutation="norefresh"),
    "mut_bpf_skip": dict(fmt="64k", ram=False, bpf=True, kinds=["uring", "small"], skip_every=2000),
    "mut_norefresh": dict(fmt="64k", ram=True, kinds=["uring", "small", "straddle"], mutation="norefresh"),
}


class Ext4:
    """ext4 on the gate device with churn: file create, rewrite, append, fsync, unlink"""

    def __init__(self, dev, seed=1, discard=False):
        self.m = f"{W}/mnt"
        os.makedirs(self.m, exist_ok=True)
        opt = "discard" if discard else "nodiscard"
        sh(f"mkfs.ext4 -q -F -E {opt} {dev}; mount -o {opt} {dev} {self.m}")
        code = f"""
import os,random,sys
r=random.Random({seed}); m={self.m!r}; k=0
while True:
    k+=1; f=f'{{m}}/f{{r.randrange(200)}}'; op=r.random()
    try:
        if op<0.15: os.unlink(f)
        else:
            fd=os.open(f,os.O_RDWR|os.O_CREAT); os.pwrite(fd,os.urandom(r.choice([100,4096,30000,262144,1048576])),r.randrange(0,1<<20)*(op<0.6))
            if op<0.4: os.fsync(fd)
            os.close(fd)
    except FileNotFoundError: pass
    except OSError as e: print(e, file=sys.stderr); break
"""
        self.p = [subprocess.Popen([sys.executable, "-c", code.replace(f"Random({seed})", f"Random({seed + j})")]) for j in range(3)]

    def alive(self):
        return [p.poll() is None for p in self.p]

    def stop(self):
        for p in self.p:
            p.kill()
            p.wait()
        sh(f"umount {self.m}")
        return []


def correct(a):
    name, saves = a[0], int(a[1])
    seed = int(a[2]) if len(a) > 2 else 1
    c = CONFIGS[name]
    R = random.Random(seed)
    size = 1 * GiB
    if c["ram"]:
        ram_up(128)
    sp = Space()
    sp.next = BASE
    out = {"config": name, **{k: v for k, v in c.items()}, "saves": saves, "seed": seed, "committed": 0, "aborted": 0, "refused": 0, "not_converged": 0, "image_mismatch": 0, "missed_marks": 0,
           "bad_examples": [], "rounds_hist": {}, "writers_died": 0}
    d = w = ifd = None
    try:
        if c.get("bpf"):
            import exp28_bpf
            Disk.marker = exp28_bpf.Marker(size // G // 64, skip_every=c.get("skip_every", 0))
        d = Disk(sp, 0, size, ram=c["ram"], delay_ms=c.get("delay_ms", 0), bpf=c.get("bpf", False))
        sh(f"dd if=/dev/urandom of={d.low} bs=4M count={size // (4 * MiB)} oflag=direct status=none")
        img = sp.linear(f"{PFX}I0", size)
        ifd = os.open(img, os.O_RDWR | os.O_DIRECT)
        w = Ext4(d.dev, seed, c.get("discard", False)) if c.get("ext4") else Writers(d.dev, size, c["kinds"], seed=seed)
        # first full save: everything is copied in round 0
        prev = None
        pend_union = set()
        closed_ms = []
        since_base = None
        k = 0
        while k < saves:
            time.sleep(R.choice([0.0, 0.02, 0.1, 0.3]))
            s = Save(d, c["fmt"], mutation=c.get("mutation"), budget_s=R.choice([0.02, 0.06, 0.15]) if prev is not None else 5.0, threads=R.choice([2, 8, 16]), copy_rate=R.choice([0.0, 0.0, 4e8]) if prev is not None else 0.0)
            oracle = {}

            def cut():
                oracle["h"] = hash_dev(d.lfd, size)
            abort = R.choice([0, 0, 1]) if (prev is not None and R.random() < 0.4) else None
            if prev is None:
                # full copy as round 0: every granule
                d.close_gate()
                d.committed(d.cut(0)[0])
                d.open_gate()
                d.copy([[0, size]])
                s.union.update(range(d.nblk))
                s.slots.update(range(size // SLOT))
            ok = s.run(at_cut=cut, abort_at=abort)
            if not ok:
                last = s.rounds[-1]
                out["refused" if last.get("untrusted") else "aborted" if abort is not None and len(s.rounds) == abort + 1 else "not_converged"] += 1
                if last.get("untrusted") and len(out["bad_examples"]) < 5:
                    out["bad_examples"].append({"save": k, "refused": True, "sectors_unseen": Disk.marker.conserved(0) if Disk.marker else None})
                if prev is None:
                    if last.get("untrusted"):
                        out["ended"] = "the first save was refused by the check after the cut"
                        break
                    raise RuntimeError("the first save did not converge")
                k += 1
                continue
            closed_ms += [r["closed_s"] * 1e3 for r in s.rounds]
            out["rounds_hist"][len(s.rounds)] = out["rounds_hist"].get(len(s.rounds), 0) + 1
            # commit: what upload would do, into the restore image
            ext = s.staged()
            pieces = [(o + x, min(MiB, n - x)) for o, n in ext for x in range(0, n, MiB)]
            if pieces:
                A = (ctypes.c_uint64 * len(pieces))(*[p[0] for p in pieces])
                B = (ctypes.c_uint64 * len(pieces))(*[p[1] for p in pieces])
                e = lib.x_copy(d.sfd, ifd, A, B, len(pieces), 16, 0.0)
                assert e == 0, e
            got = hash_dev(ifd, size)
            h = oracle["h"]
            bad = [g for g in range(d.nblk) if got[g] != h[g]]
            if prev is not None:
                miss = [g for g in range(d.nblk) if prev[g] != h[g] and g not in s.union]
                out["missed_marks"] += len(miss)
                if miss and len(out["bad_examples"]) < 5:
                    out["bad_examples"].append({"save": k, "missed": miss[:8]})
            out["image_mismatch"] += len(bad)
            if bad and len(out["bad_examples"]) < 5:
                out["bad_examples"].append({"save": k, "mismatch": bad[:8], "n": len(bad)})
            if bad and not c.get("mutation"):
                break
            if bad:  # a mutation run goes on from a correct image
                d.copy([[0, size]], dst=ifd)
            prev = h
            d.committed(s.final_era)
            out["committed"] += 1
            k += 1
            if k % 50 == 0:
                log(name, k, "committed", out["committed"], "bad", out["image_mismatch"], "missed", out["missed_marks"])
            if not all(w.alive()):
                out["writers_died"] += 1
                break
        if Disk.marker:
            out["marker"] = {**Disk.marker.info(), **Disk.marker.counters(0), "healthy": Disk.marker.healthy()}
        cs = sorted(closed_ms) or [0.0]
        out["gate_closed_ms"] = {"n": len(cs), "p50": round(cs[len(cs) // 2], 1), "p99": round(cs[int(len(cs) * 0.99)], 1), "max": round(cs[-1], 1), "note": "1 GiB disk, the oracle's read is not counted"}
        out["writers"] = w.stop()
        w = None
        if prev is not None and not c.get("mutation") and not c.get("skip_every"):
            s = Save(d, c["fmt"], budget_s=5.0)
            if s.run():
                ext = s.staged()
                p = [(o + x, min(MiB, n - x)) for o, n in ext for x in range(0, n, MiB)]
                if p:
                    A = (ctypes.c_uint64 * len(p))(*[q[0] for q in p])
                    B = (ctypes.c_uint64 * len(p))(*[q[1] for q in p])
                    assert lib.x_copy(d.sfd, ifd, A, B, len(p), 16, 0.0) == 0
                gfd = os.open(d.dev, os.O_RDONLY | os.O_DIRECT)
                a1, a2 = hash_dev(gfd, size), hash_dev(ifd, size)
                os.close(gfd)
                out["image_against_the_running_device"] = {"granules": d.nblk, "different": sum(1 for g in range(d.nblk) if a1[g] != a2[g])}
    finally:
        if w:
            w.stop()
        if ifd is not None:
            os.close(ifd)
        if d:
            d.destroy()
        if Disk.marker:
            Disk.marker.close()
        sp.destroy()
        if c["ram"]:
            ram_down()
    return out


def pause(a):
    """pause.json: {"disks": n, "gib": g, "kinds": "asq..", "rate": MiB/s, "iops": n, "savers": k, "ram": bool, "fmt": "64k"|"1m", "secs": s,
    "dirty_all": bool, "gap_s": s, "budget": s, "copy_rate": B/s, "threads": n, "era": bool, "saves": bool}"""
    c = {"disks": 1, "gib": 20, "kinds": "a", "rate": 150, "iops": 3000, "savers": 1, "ram": True, "fmt": "64k", "secs": 60, "dirty_all": True, "gap_s": 0,
         "budget": 0.1, "copy_rate": 0.0, "threads": 16, "era": True, "saves": True, "wthreads": 32, "phases": False, "unmark": False, "bpf": False, "rate_est": 1.0e9, "meta_mib": 32, "max_rounds": 8}
    c.update(json.loads(a[0]))
    n, size = c["disks"], int(c["gib"] * GiB)
    if c["ram"] and c["era"]:
        ram_up(c["meta_mib"] * n + 16)
    sp = Space()
    sp.next = BASE
    if c["bpf"]:
        c["era"] = False
        import exp28_bpf
        Disk.marker = exp28_bpf.Marker(max(1024, size // G // 64))
    track = c["era"] or c["bpf"]
    ds, out = [], {"config": c}
    w = None
    stop = threading.Event()
    try:
        for i in range(n):
            ds.append(Disk(sp, i, size, ram=c["ram"], staging=False, era=c["era"], meta_mib=c["meta_mib"], bpf=c["bpf"]))
        stg = [os.open(sp.linear(f"{PFX}S{k}", size), os.O_RDWR | os.O_DIRECT) for k in range(c["savers"])] if c["saves"] else []
        pat = os.urandom(MiB)

        def fill(d):
            b = mmap.mmap(-1, MiB)
            b[:] = pat
            fd = os.open(d.dev, os.O_WRONLY | os.O_DIRECT)
            for o in range(0, size, MiB):
                os.pwrite(fd, b, o)
            os.close(fd)
        log("fill")
        for k in range(0, n, 8):
            th = [threading.Thread(target=fill, args=(d,)) for d in ds[k:k + 8]]
            [t.start() for t in th]
            [t.join() for t in th]
        if track and c["saves"]:
            for d in ds:
                d.close_gate()
                e = d.cut(0)[0]
                d.open_gate()
                d.mark = 1 if c["dirty_all"] and not d.bpf else e
                if d.bpf and not c["dirty_all"]:
                    d.marker_commit()
        time.sleep(3)  # digest
        if c["unmark"]:  # the same layers, program not registered for any disk
            for d in ds:
                Disk.marker.detach_dev(d.i)
        logp = f"{W}/out/w_{os.getpid()}.log" if c["phases"] else None
        env = {**os.environ, **({"X28LOG": logp} if logp else {})}
        cpu0, io0, tm0 = host_counters(), None, now()
        w = subprocess.Popen([f"{W}/exp28_w", str(c["secs"]), str(c["rate"]), str(c["iops"]), str(c["wthreads"]), c["kinds"], str(size // MiB)] + [d.dev for d in ds],
                             stdout=subprocess.PIPE, text=True, env=env)
        t_end = now() + c["secs"] - 2
        w_end = tm0 + c["secs"]
        time.sleep(3)
        results, lock, errs = [], threading.Lock(), []
        busy = [threading.Lock() for _ in ds]
        nxt = [0]

        def saver(k):
            try:
                while now() < t_end and not stop.is_set():
                    with lock:
                        i = nxt[0] % n
                        nxt[0] += 1
                    d = ds[i]
                    if not busy[i].acquire(blocking=False):
                        time.sleep(0.05)
                        continue
                    try:
                        d.sfd = stg[k]
                        s = Save(d, c["fmt"], budget_s=c["budget"], rate_est=c["rate_est"], max_rounds=c["max_rounds"], threads=c["threads"], copy_rate=c["copy_rate"])
                        t = now()
                        ok = s.run()
                        if ok:
                            d.committed(s.final_era)
                        results.append({"disk": i, "ok": ok, "total_s": now() - t, "rounds": s.rounds, "live": now() < w_end})
                    finally:
                        busy[i].release()
                    time.sleep(c["gap_s"])
            except Exception as e:  # noqa: BLE001
                errs.append(repr(e))
        th = [threading.Thread(target=saver, args=(k,)) for k in range(c["savers"])] if c["saves"] and track else []
        [t.start() for t in th]
        [t.join() for t in th]
        res = json.loads(w.communicate(timeout=c["secs"] + 120)[0])
        w = None
        cpu1, el = host_counters(), now() - tm0
        out["host"] = {"cpu_threads_busy": round((cpu1["busy"] - cpu0["busy"]) / 100 / el, 2), "nvme_read_MiBs": round((cpu1["rd"] - cpu0["rd"]) / 2048 / el, 1),
                       "nvme_write_MiBs": round((cpu1["wr"] - cpu0["wr"]) / 2048 / el, 1), "nvme_write_iops": round((cpu1["wio"] - cpu0["wio"]) / el), "seconds": round(el, 1)}
        if logp:
            out["phases"] = phases(logp, results)
            os.unlink(logp)
        slow = res.pop("slow")
        out["saves_that_ended_after_the_writers"] = sum(1 for r in results if not r["live"])
        results = [r for r in results if r["live"]]
        ok = [r for r in results if r["ok"]]
        closed = sorted(x["closed_s"] * 1e3 for r in results for x in r["rounds"])
        fin = sorted(r["rounds"][-1]["closed_s"] * 1e3 for r in ok)

        def pc(v, q):
            return round(v[min(len(v) - 1, int(len(v) * q))], 1) if v else None
        out.update(saves=len(results), saves_ok=len(ok), errors=errs,
                   rounds_hist={str(k): sum(1 for r in results if len(r["rounds"]) == k) for k in sorted({len(r["rounds"]) for r in results})},
                   gate_closed_ms={"n": len(closed), "p50": pc(closed, 0.5), "p99": pc(closed, 0.99), "max": pc(closed, 1)},
                   final_closed_ms={"n": len(fin), "p50": pc(fin, 0.5), "p99": pc(fin, 0.99), "max": pc(fin, 1)},
                   save_total_s={"p50": pc(sorted(r["total_s"] for r in results), 0.5), "max": pc(sorted(r["total_s"] for r in results), 1)})
        for key in ("drain_s", "roll_s", "final_copy_s"):
            v = sorted(x[key] * 1e3 for r in results for x in r["rounds"] if key in x)
            out[key.replace("_s", "_ms")] = {"p50": pc(v, 0.5), "p99": pc(v, 0.99), "max": pc(v, 1)}
        out["example_rounds"] = [[{k: (round(v, 4) if isinstance(v, float) else v) for k, v in x.items() if k not in ("opened_at", "t_close", "t_open", "t_copied")} for x in r["rounds"]] for r in sorted(results, key=lambda r: -len(r["rounds"]))[:2]]
        out["copied_GiB"] = round(sum(x["copy_bytes"] for r in results for x in r["rounds"]) / GiB, 2)
        agg = {}
        for d in res["disks"]:
            a = agg.setdefault(d["kind"], {"disks": 0, "MiBs": 0, "iops": 0, "errors": 0, "p50_us": [], "p99_us": [], "p999_us": [], "max_ms": 0})
            a["disks"] += 1
            for k in ("MiBs", "iops", "errors"):
                a[k] += d[k]
            for k in ("p50_us", "p99_us", "p999_us"):
                a[k].append(d[k])
            a["max_ms"] = max(a["max_ms"], d["max_ms"])
        for a in agg.values():
            for k in ("p50_us", "p99_us", "p999_us"):
                a[k] = {"median_disk": sorted(a[k])[len(a[k]) // 2], "worst_disk": max(a[k])}
            a["MiBs"], a["iops"] = round(a["MiBs"], 1), round(a["iops"])
        out["writers"] = agg
        out["writes_over_100ms"], out["writes_over_500ms"] = res["over100"], res["over500"]
    finally:
        stop.set()
        if w:
            w.terminate()
            w.wait()
        for d in ds:
            d.sfd = None
            d.destroy()
        for fd in locals().get("stg", []):
            os.close(fd)
        if Disk.marker:
            out["marker"] = {**Disk.marker.info(), "healthy": Disk.marker.healthy()}
            Disk.marker.close()
        sp.destroy()
        if c["ram"] and c["era"]:
            ram_down()
    return out


def host_counters():
    f = [int(v) for v in open("/proc/stat").readline().split()[1:]]
    d = open("/sys/block/nvme1n1/stat").read().split()
    return {"busy": sum(f) - f[3] - f[4], "rd": int(d[2]), "wr": int(d[6]), "wio": int(d[4])}


def phases(logp, results):
    """what the writer saw: writes that overlap a closed gate, writes while a round is copied, all others"""
    closed, copying = [], []
    for r in results:
        for x in r["rounds"]:
            closed.append((x["t_close"], x.get("t_open", x.get("opened_at", x["t_close"]))))
            if "t_copied" in x:
                copying.append((x["t_open"], x["t_copied"]))
    closed.sort()
    copying.sort()
    import bisect

    def hit(iv, a, b):
        i = bisect.bisect_right(iv, (b, 1e18)) - 1
        return i >= 0 and iv[i][1] >= a

    lat = {"gate_closed": [], "copying": [], "other": []}
    raw = open(logp, "rb").read()
    n = 0.0
    for s_ns, us, _d in struct.iter_unpack("QII", raw):
        a = s_ns / 1e9
        b = a + us / 1e6
        lat["gate_closed" if hit(closed, a, b) else "copying" if hit(copying, a, b) else "other"].append(us)
        n += 1
    out = {}
    tc, tg = sum(b - a for a, b in copying), sum(b - a for a, b in closed)
    for k, v in lat.items():
        v.sort()
        out[k] = {"n": len(v)} if not v else {"n": len(v), "p50_us": v[len(v) // 2], "p99_us": v[int(len(v) * 0.99)], "p999_us": v[min(len(v) - 1, int(len(v) * 0.999))], "max_ms": round(v[-1] / 1e3, 1)}
    out["seconds_copying"], out["seconds_closed"] = round(tc, 2), round(tg, 3)
    if tc:
        out["copying"]["iops"] = round(len(lat["copying"]) / tc)
    return out


def first(a):
    """cost of the first write to a granule after a roll: 4 KiB writes that each hit a granule not yet marked, against writes to marked ones"""
    out = {}
    for ram in (True, False):
        for era in (True, False):
            if not era and ram:
                continue
            if ram:
                ram_up(96)
            sp = Space()
            sp.next = BASE
            d = None
            try:
                d = Disk(sp, 0, 20 * GiB, ram=ram, staging=False, era=era)
                subprocess.run(["fio", "--name=f", f"--filename={d.dev}", "--direct=1", "--rw=write", "--bs=1m", "--iodepth=16", "--ioengine=io_uring", "--output=/dev/null"], check=True)
                for qd in (1, 32):
                    for what in ("first", "again"):
                        if what == "first" and era:
                            d.close_gate()
                            d.roll()
                            d.open_gate()
                            time.sleep(8)  # digest done: it shares the worker with first writes
                        # 60,000 granules once each, in random order (fio's random map); "again" repeats the same order
                        j = json.loads(sh(f"fio --name=f --filename={d.dev} --direct=1 --ioengine=io_uring --rw=randwrite --bs=4k --blockalign=64k --size={size_of(60000)} --iodepth={qd} --randrepeat=1 --runtime=60 --output-format=json"))
                        x = j["jobs"][0]["write"]
                        p = x["clat_ns"]["percentile"]
                        out[f"{'ram' if ram else 'nvme'}{'' if era else '_no_era'}_qd{qd}_{what}"] = {"ios": x["total_ios"], "iops": round(x["iops"]), "p50_us": round(p["50.000000"] / 1e3), "p99_us": round(p["99.000000"] / 1e3),
                                                                                             "p999_us": round(p["99.900000"] / 1e3), "max_ms": round(x["clat_ns"]["max"] / 1e6, 1)}
            finally:
                if d:
                    d.destroy()
                sp.destroy()
                if ram:
                    ram_down()
    return out


def cost(_):
    """what the marker costs per I/O: plain linear volume, registered with the marker, and with the kernel's own run-time statistics on"""
    import exp28_bpf
    out = {"rows": []}
    for rep in range(3):
        for how in ("plain", "loaded_not_registered", "marked", "marked_stats_on"):
            sp = Space()
            sp.next = BASE
            d = None
            Disk.marker = None
            try:
                if how != "plain":
                    Disk.marker = exp28_bpf.Marker(1024)
                d = Disk(sp, 0, 4 * GiB, staging=False, era=False, bpf=how.startswith("marked"), ram=False)
                if rep == 0 and how == "plain":
                    subprocess.run(["fio", "--name=f", f"--filename={d.dev}", "--direct=1", "--rw=write", "--bs=1m", "--iodepth=16", "--ioengine=io_uring", "--output=/dev/null"], check=True)
                sh(f"sysctl -q kernel.bpf_stats_enabled={1 if how == 'marked_stats_on' else 0}")
                for name, opt in (("qd1", "--iodepth=1"), ("qd32", "--iodepth=32"), ("4jobs_qd32", "--iodepth=32 --numjobs=4 --group_reporting")):
                    i0 = Disk.marker.info() if Disk.marker else None
                    c0 = [int(v) for v in open("/proc/stat").readline().split()[1:]]
                    j = json.loads(sh(f"fio --name=c --filename={d.dev if how.startswith('marked') else d.low} --direct=1 --ioengine=io_uring --rw=randwrite --bs=4k {opt} --norandommap --randrepeat=0 --time_based --runtime=6 --output-format=json"))
                    c1 = [int(v) for v in open("/proc/stat").readline().split()[1:]]
                    x = j["jobs"][0]["write"]
                    p = x["clat_ns"]["percentile"]
                    busy = (sum(c1) - c1[3] - c1[4]) - (sum(c0) - c0[3] - c0[4])
                    row = {"rep": rep, "how": how, "load": name, "iops": round(x["iops"]), "p50_us": round(p["50.000000"] / 1e3, 1), "p99_us": round(p["99.000000"] / 1e3, 1), "cpu_us_per_io": round(busy * 1e4 / max(1, x["total_ios"]), 2)}
                    if how == "marked_stats_on":
                        i1 = Disk.marker.info()
                        row["ns_per_run"] = round((i1["run_time_ns"] - i0["run_time_ns"]) / max(1, i1["run_cnt"] - i0["run_cnt"]), 1)
                    out["rows"].append(row)
            finally:
                sh("sysctl -q kernel.bpf_stats_enabled=0")
                if d:
                    d.destroy()
                if Disk.marker:
                    Disk.marker.close()
                sp.destroy()
    return out


def size_of(granules):
    return granules * G


def wr(path, v):
    fd = os.open(path, os.O_WRONLY)
    try:
        os.write(fd, v.encode())
    finally:
        os.close(fd)


def try_range(dev, req, off, n):
    fd = os.open(dev, os.O_RDWR)
    try:
        fcntl.ioctl(fd, req, struct.pack("QQ", off, n))
        return "ok"
    except OSError as x:
        return x.strerror
    finally:
        os.close(fd)


def discard(_):
    ram_up(64)
    sp = Space()
    d = None
    out = {}
    try:
        d = Disk(sp, 0, 1 * GiB, staging=False)
        d.close_gate()
        e = d.roll()
        d.open_gate()
        q = {n: f"/sys/block/dm-{devno(n)[1]}/queue/" for n in (d.gname, d.ename)}
        out["limits"] = {n: {k: open(p + k).read().strip() for k in ("discard_max_bytes", "discard_max_hw_bytes", "write_zeroes_max_bytes", "discard_granularity")} for n, p in q.items()}
        out["through_gate_with_max_0"] = try_range(d.dev, 0x1277, 0, 4 * MiB)
        for size in (1 << 30, 2199023255040):
            try:
                wr(q[d.gname] + "discard_max_bytes", str(size))
                wr(q[d.ename] + "discard_max_bytes", str(size))
                out["allowed_again_with"] = size
            except OSError as x:
                out[f"set_{size}"] = x.strerror
        out["discard_4mib_through_gate"] = {"result": try_range(d.dev, 0x1277, 16 * MiB, 4 * MiB), "granules_covered": 64}
        d.close_gate()
        d.roll()
        out["discard_4mib_through_gate"]["granules_marked"] = d.since(e)
        d.open_gate()
        for n in (d.gname, d.ename):
            wr(q[n] + "discard_max_bytes", "0")
        e = d.roll()
        out["zeroout_4mib_through_gate"] = {"result": try_range(d.dev, 0x127F, 32 * MiB, 4 * MiB), "granules_covered": 64}
        d.close_gate()
        d.roll()
        out["zeroout_4mib_through_gate"]["granules_marked"] = len(d.since(e))
        d.open_gate()
    finally:
        if d:
            d.destroy()
        sp.destroy()
        ram_down()
    return out


def cleanup(_):
    for line in sh("dmsetup ls", check=False).splitlines():
        n = line.split()[0]
        if n.startswith(PFX):
            sh(f"dmsetup resume {n}", check=False)
    for pre in (f"{PFX}G", f"{PFX}E", f"{PFX}D", f"{PFX}L", f"{PFX}M", f"{PFX}S", f"{PFX}I"):
        for line in sh("dmsetup ls", check=False).splitlines():
            n = line.split()[0]
            if n.startswith(pre):
                sh(f"dmsetup remove --retry {n}", check=False)
    ram_down()
    return {"left": [x for x in sh("dmsetup ls").splitlines() if x.startswith(PFX)]}


if __name__ == "__main__":
    if sys.argv[1] in ("correct", "discard", "cleanup", "pause", "first", "cost"):
        print(json.dumps(globals()[sys.argv[1]](sys.argv[2:]), indent=1))
