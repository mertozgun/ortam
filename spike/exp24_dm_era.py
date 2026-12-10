#!/usr/bin/env python3
"""exp24: dm-era over an LVM thin volume as the change tracker for "1x + K" saves.

Throwaway prototype. Runs as root on a lab host; touches only volume groups named era24*_vg
on loop files under /var/tmp/era24 and dm devices named era24*. Every LVM command gets
--devices <its own loop device>, so no command can see another volume group.

Usage (on the lab host): sudo python3 exp24_dm_era.py <q1|q2|q3|q4|q5|cleanup> [args]
Each subcommand prints one JSON document on stdout (progress goes to stderr).
"""
import ctypes
import fcntl
import hashlib
import json
import mmap
import os
import random
import re
import signal
import struct
import subprocess
import sys
import time

W = "/var/tmp/era24"
MiB = 1 << 20
GiB = 1 << 30
SECTOR = 512
BLKDISCARD = 0x1277
BLKZEROOUT = 0x127F
FALLOC_FL_KEEP_SIZE = 0x01
FALLOC_FL_PUNCH_HOLE = 0x02
FALLOC_FL_ZERO_RANGE = 0x10
libc = ctypes.CDLL("libc.so.6", use_errno=True)


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, file=sys.stderr, flush=True)


def sh(cmd, check=True, timeout=1800):
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"{cmd!r} rc={p.returncode}: {p.stderr.strip()[-800:]}")
    return p.stdout if check else (p.returncode, p.stdout, p.stderr)


def now():
    return time.monotonic()


# ---------------------------------------------------------------- pool on a loop file
class Pool:
    def __init__(self, tag, file_gib, pool_gib, discards="ignore", meta_mib=256, zero_fill=False):
        os.makedirs(W, exist_ok=True)
        self.tag = tag
        self.vg = f"era24{tag}_vg"
        self.file = f"{W}/{tag}.img"
        sh(f"rm -f {self.file}")
        if zero_fill:
            sh(f"dd if=/dev/zero of={self.file} bs=16M count={file_gib * 64} oflag=direct status=none")
        else:
            sh(f"truncate -s {file_gib}G {self.file}")
        self.loop = sh(f"losetup --direct-io=on --show -f {self.file}").strip()
        self.dio = open(f"/sys/block/{os.path.basename(self.loop)}/loop/dio").read().strip()
        self.D = f"--devices {self.loop}"
        sh(f"pvcreate -q {self.D} {self.loop}")
        sh(f"vgcreate -q {self.D} {self.vg} {self.loop}")
        sh(f"lvcreate -q {self.D} --type thin-pool -n pool -L {pool_gib}g --poolmetadatasize {meta_mib}m "
           f"--chunksize 64k --zero y --discards {discards} {self.vg}")
        self.tpool = f"{self.vg}-pool-tpool"

    def path(self, lv):
        return f"/dev/{self.vg}/{lv}"

    def thin(self, lv, size_mib):
        sh(f"lvcreate -q {self.D} -V {size_mib}m -T {self.vg}/pool -n {lv}")
        return self.path(lv)

    def snap(self, origin, lv):
        sh(f"lvcreate -q {self.D} -s -kn -n {lv} {self.vg}/{origin}")
        return self.path(lv)

    def linear(self, lv, size_mib):
        sh(f"lvcreate -q {self.D} -L {size_mib}m -n {lv} {self.vg} -Wn -Zn")
        return self.path(lv)

    def remove(self, lv, check=True):
        return sh(f"lvremove -q -f {self.D} {self.vg}/{lv}", check=check)

    def status(self, noflush=False):
        # plain status commits the pool first (dm-thin pool_status); --noflush reads without committing
        s = sh(f"dmsetup status {'--noflush ' if noflush else ''}{self.tpool}").split()
        mu, mt = map(int, s[4].split("/"))
        du, dt = map(int, s[5].split("/"))
        # s[6]: the held (thin-pool) metadata snapshot root, "-" when none is held
        return {"data_used": du, "data_total": dt, "meta_used": mu, "meta_total": mt, "held_metadata_root": s[6]}

    def destroy(self):
        sh(f"vgchange -q -an {self.D} {self.vg}", check=False)
        sh(f"vgremove -q -ff {self.D} {self.vg}", check=False)
        sh(f"pvremove -q -ff {self.D} {self.loop}", check=False)
        sh(f"losetup -d {self.loop}", check=False)
        sh(f"rm -f {self.file}", check=False)


def zero_head(dev, nbytes=MiB):
    sh(f"dd if=/dev/zero of={dev} bs={nbytes} count=1 oflag=direct status=none")


def dev_write_sectors(dev):
    bn = os.path.basename(os.path.realpath(dev))
    return int(open(f"/sys/block/{bn}/stat").read().split()[6])


def dev_sectors(dev):
    return int(sh(f"blockdev --getsz {dev}").strip())


# ---------------------------------------------------------------- the era device
class Era:
    def __init__(self, name, meta, data, block_sectors, fresh=True, sectors=None):
        self.name, self.meta, self.data, self.bs = name, meta, data, block_sectors
        if fresh:
            zero_head(meta)
        self.sectors = sectors or dev_sectors(data)
        self.table = f"0 {self.sectors} era {meta} {data} {block_sectors}"
        sh(f"dmsetup create {name} --table '{self.table}'")
        self.dev = f"/dev/mapper/{name}"

    def status(self):
        s = sh(f"dmsetup status {self.name}").split()
        # 0 <len> era <md block sectors> <used>/<total> <era> <snap root|->
        used, total = map(int, s[4].split("/"))
        return {"meta_used": used, "meta_total": total, "era": int(s[5]), "snap": s[6]}

    def era(self):
        return self.status()["era"]

    def table_type(self):
        return sh(f"dmsetup table {self.name}").split()[2]

    def msg(self, m, check=True):
        return sh(f"dmsetup message {self.name} 0 {m}", check=check)

    def suspend(self):
        # --nolockfs: a paused VM's file system is not frozen either
        sh(f"dmsetup suspend --nolockfs {self.name}")

    def resume(self, udevsync=True):
        # the node need not wait for udev's probe of an existing device to finish before resuming the VM
        sh(f"dmsetup resume {'' if udevsync else '--noudevsync '}{self.name}")

    def written_since(self, era):
        t0 = now()
        self.msg("take_metadata_snap")
        t1 = now()
        out = sh(f"era_invalidate --metadata-snapshot --written-since {era} {self.meta}")
        t2 = now()
        self.msg("drop_metadata_snap")
        t3 = now()
        blocks = parse_invalidate(out)
        return blocks, {"take_s": t1 - t0, "invalidate_s": t2 - t1, "drop_s": t3 - t2, "xml_bytes": len(out)}

    def remove(self, force=False):
        # udev's probe can hold the device for a moment after I/O stops
        for _ in range(20):
            sh("udevadm settle", check=False)
            rc, _, err = sh(f"dmsetup remove {'--force ' if force else ''}{self.name}", check=False)
            if rc == 0:
                return
            time.sleep(0.5)
        raise RuntimeError(f"dmsetup remove {self.name}: {err.strip()[-300:]}")


def parse_invalidate(xml):
    tags = xml.count("<block ") + xml.count("<range ")
    found = len(re.findall(r'<block block\s*=\s*"\d+"', xml)) + len(re.findall(r'<range begin\s*=\s*"\d+"\s+end\s*=\s*"\d+"', xml))
    assert tags == found, f"era_invalidate output not fully parsed: {tags} tags, {found} parsed: {xml[:300]}"
    s = set()
    for m in re.finditer(r'<block block\s*=\s*"(\d+)"', xml):
        s.add(int(m.group(1)))
    for m in re.finditer(r'<range begin\s*=\s*"(\d+)"\s+end\s*=\s*"(\d+)"', xml):
        s.update(range(int(m.group(1)), int(m.group(2))))
    return s


# ---------------------------------------------------------------- reading and comparing
def aligned(n):
    return mmap.mmap(-1, n)


def read_blocks_hash(dev, size, bs):
    """Per-block sha1 of a device, O_DIRECT reads."""
    fd = os.open(dev, os.O_RDONLY | os.O_DIRECT)
    chunk = max(bs, 8 * MiB)
    buf = aligned(chunk)
    out = []
    off = 0
    try:
        while off < size:
            n = min(chunk, size - off)
            got = os.preadv(fd, [memoryview(buf)[:n]], off)
            assert got == n, (dev, off, got)
            mv = memoryview(buf)
            for i in range(0, n, bs):
                out.append(hashlib.sha1(mv[i:i + bs]).digest())
            off += n
    finally:
        os.close(fd)
    return out


def diff_hashes(a, b):
    return {i for i, (x, y) in enumerate(zip(a, b)) if x != y}


# ---------------------------------------------------------------- writers
def blocks_of(off, length, bs):
    return set(range(off // bs, (off + length - 1) // bs + 1)) if length > 0 else set()


def ioctl_range(fd, req, off, length):
    fcntl.ioctl(fd, req, struct.pack("QQ", off, length))


def fallocate(fd, mode, off, length):
    r = libc.fallocate(fd, mode, ctypes.c_long(off), ctypes.c_long(length))
    if r != 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))


def writer_main(argv):
    """writer <dev> <size> <era_bs> <seed> <ops> <kinds> <logfile> [sleep_ms]

    kinds: comma list of direct,buffered,zeroout,zerorange,discard,punch,straddle.
    Logs one JSON line per op BEFORE issuing it (so a kill mid-op still shows the op)."""
    dev, size, ebs, seed, ops, kinds, logf = argv[:7]
    sleep_ms = float(argv[7]) if len(argv) > 7 else 0.0
    size, ebs, ops = int(size), int(ebs), int(ops)
    kinds = kinds.split(",")
    rnd = random.Random(int(seed))
    fdd = os.open(dev, os.O_RDWR | os.O_DIRECT)
    fdb = os.open(dev, os.O_RDWR)
    lf = open(logf, "a", buffering=1)
    big = aligned(4 * MiB)
    for i in range(ops):
        k = rnd.choice(kinds)
        if k == "straddle":
            # crosses at least one era block boundary, sector aligned
            b = rnd.randrange(1, size // ebs)
            before = rnd.randrange(1, max(2, ebs // SECTOR)) * SECTOR
            length = before + rnd.randrange(1, 2 * ebs // SECTOR) * SECTOR
            off = b * ebs - before
            length = min(length, 3 * MiB, size - off)
        else:
            length = rnd.choice([512, 4096, 65536, 65536 + 4096, MiB, MiB + 512, 3 * MiB, rnd.randrange(1, 6144) * SECTOR])
            off = rnd.randrange(0, (size - length) // SECTOR) * SECTOR
        lf.write(json.dumps({"i": i, "k": k, "off": off, "len": length}) + "\n")
        data = rnd.randbytes(length) if k in ("direct", "buffered", "straddle") else None
        try:
            if k in ("direct", "straddle"):
                big[:length] = data
                n = os.pwritev(fdd, [memoryview(big)[:length]], off)
                assert n == length
            elif k == "buffered":
                os.pwrite(fdb, data, off)
                if rnd.random() < 0.5:
                    os.fsync(fdb)
            elif k == "zeroout":
                ioctl_range(fdd, BLKZEROOUT, off, length)
            elif k == "zerorange":
                fallocate(fdd, FALLOC_FL_ZERO_RANGE, off, length)
            elif k == "discard":
                ioctl_range(fdd, BLKDISCARD, off, length)
            elif k == "punch":
                fallocate(fdd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, off, length)
            lf.write(json.dumps({"i": i, "done": 1}) + "\n")
        except OSError as e:
            lf.write(json.dumps({"i": i, "err": e.errno}) + "\n")
        if sleep_ms:
            time.sleep(sleep_ms / 1000)
    os.fsync(fdb)
    lf.write(json.dumps({"end": 1}) + "\n")


def read_writer_log(path, ebs):
    """Blocks of ops that completed or may have reached the device; errno counts per kind."""
    ops, done, errs = {}, set(), {}
    if not os.path.exists(path):
        return ops, done, errs, {}
    for line in open(path):
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if "k" in r:
            ops[r["i"]] = r
        elif "done" in r:
            done.add(r["i"])
        elif "err" in r:
            k = ops[r["i"]]["k"]
            errs.setdefault(k, {}).setdefault(str(r["err"]), 0)
            errs[k][str(r["err"])] += 1
    data_kinds = {}
    for i, r in ops.items():
        data_kinds.setdefault(r["k"], set()).update(blocks_of(r["off"], r["len"], ebs) if i in done else set())
    return ops, done, errs, data_kinds


def kill_group(pr):
    """SIGKILL a child started with start_new_session=True and everything in its process group."""
    try:
        os.killpg(pr.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        pr.kill()
    except ProcessLookupError:
        pass
    pr.wait()
    t0 = now()
    while now() - t0 < 30:
        try:
            os.killpg(pr.pid, 0)
        except ProcessLookupError:
            return
        time.sleep(0.1)
    log("process group still alive after 30 s:", pr.pid)


def spawn_writer(dev, size, ebs, seed, ops, kinds, logf, sleep_ms=0):
    return subprocess.Popen([sys.executable, os.path.abspath(__file__), "writer", dev, str(size), str(ebs),
                             str(seed), str(ops), kinds, logf, str(sleep_ms)])


def fio(args, timeout=1800):
    out = sh(f"fio --output-format=json {args}", timeout=timeout)
    return json.loads(out[out.index("{"):])


# ---------------------------------------------------------------- capture sequence
def capture(pool, era, origin_lv, name, pause=None):
    """Product sequence: [pause writer] -> suspend era -> lvcreate -s thin -> resume era."""
    t0 = now()
    if pause:
        pause()
    era.suspend()
    t1 = now()
    pool.snap(origin_lv, name)
    t2 = now()
    era.resume(udevsync=False)
    t3 = now()
    e = era.era()
    t4 = now()
    return e, {"suspend_s": t1 - t0, "lvcreate_s": t2 - t1, "resume_s": t3 - t2, "boundary_read_s": t4 - t3,
               "total_s": t4 - t0}


# ---------------------------------------------------------------- Q1: layout
def q1(args):
    res = {}
    p = Pool("q1", 12, 8)
    try:
        base = p.thin("base", 1024)
        sh(f"dd if=/dev/urandom of={base} bs=4M count=256 oflag=direct status=none")
        p.snap("base", "disk")
        disk = p.path("disk")
        meta = p.linear("disk_era", 8)
        era = Era("era24q1", meta, disk, 2048)
        res["tables"] = {
            "era": sh("dmsetup table era24q1").strip(),
            "thin_disk": sh(f"dmsetup table {p.vg}-disk").strip(),
            "pool": sh(f"dmsetup table {p.tpool}").strip(),
            "meta_lv": sh(f"dmsetup table {p.vg}-disk_era").strip(),
        }
        res["era_status_fresh"] = era.status()
        res["dmsetup_ls_tree"] = sh("dmsetup ls --tree").strip().splitlines()
        _, _, vv = sh(f"lvcreate -vvvv {p.D} -s -kn -n probe {p.vg}/base", check=False)
        _, _, vr = sh(f"lvremove -vvvv -f {p.D} {p.vg}/probe", check=False)
        msgs = sorted(set(m.group(1) for m in re.finditer(r'[Mm]essage[^\n]*?"([a-z_]+[^"]*)"', vv + vr)))
        res["lvm_pool_messages_for_snapshot_and_remove"] = {
            "messages": msgs[:20],
            "reserve_metadata_snap_seen": "reserve_metadata_snap" in vv + vr,
            "message_lines_sample": [l.strip()[-160:] for l in (vv + vr).splitlines() if "message" in l.lower()][:12]}
        res["lvs"] = sh(f"lvs {p.D} -o lv_name,lv_attr,lv_size,pool_lv,origin,data_percent {p.vg}").strip().splitlines()
        res["blkid_era_meta"] = sh(f"blkid -p {meta}", check=False)[1].strip()
        rc, _, err = p.remove("disk", check=False)
        res["lvremove_disk_while_era_open"] = {"rc": rc, "stderr": err.strip()[-300:]}
        # what era advertises
        bn = os.path.basename(os.path.realpath(era.dev))
        q = {k: open(f"/sys/block/{bn}/queue/{k}").read().strip() for k in
             ("discard_max_bytes", "write_zeroes_max_bytes", "max_sectors_kb", "logical_block_size", "write_cache")}
        tn = os.path.basename(os.path.realpath(disk))
        qt = {k: open(f"/sys/block/{tn}/queue/{k}").read().strip() for k in ("discard_max_bytes", "write_zeroes_max_bytes")}
        res["queue_limits"] = {"era": q, "thin": qt}
        # written-since semantics: write blocks 5,6,7 in era E and 9 in era E+1
        e0 = era.era()
        fd = os.open(era.dev, os.O_RDWR | os.O_DIRECT)
        buf = aligned(MiB)
        buf[:] = os.urandom(MiB)
        for b in (5, 6, 7):
            os.pwritev(fd, [memoryview(buf)[:4096]], b * MiB)
        era.msg("checkpoint")
        e1 = era.era()
        os.pwritev(fd, [memoryview(buf)[:4096]], 9 * MiB)
        # a 2 MiB write spanning blocks 11..13 (split at era block boundaries by dm core)
        os.pwritev(fd, [memoryview(buf)[:MiB]], 11 * MiB + 512 * 1024)
        os.close(fd)
        sem = {}
        for e in (e0, e1, e1 + 1):
            s, _ = era.written_since(e)
            sem[f"since_{e}"] = sorted(s)
        res["written_since_semantics"] = {"era_before": e0, "era_after_checkpoint": e1, "sets": sem,
                                          "xml_example": sh(f"dmsetup message era24q1 0 take_metadata_snap && era_invalidate --metadata-snapshot --written-since {e0} {meta}; dmsetup message era24q1 0 drop_metadata_snap")[:400]}
        # capture with era active, writer paused: capture == what the era device shows
        before_era = era.era()
        e_cap, t = capture(p, era, "disk", "cap1")
        res["capture"] = {"era_before": before_era, "era_after": e_cap, "timing": t}
        h_era = read_blocks_hash(era.dev, GiB, MiB)
        h_cap = read_blocks_hash(p.path("cap1"), GiB, MiB)
        res["capture"]["blocks_differing_capture_vs_live_paused"] = len(diff_hashes(h_era, h_cap))
        # resize (a): its own metadata LV, era created at the old size; boundary from that era; then the
        # thin LV grows and a new era table is loaded while the old one is live; a first write to block 300
        # (unmarked since e_pre) lands between load and suspend; suspend/resume swaps tables.
        era.remove()
        meta_a = p.linear("disk_era_a", 8)
        old = dev_sectors(disk)
        era = Era("era24q1", meta_a, disk, 2048, sectors=old)
        e_pre = era.era()
        sh(f"lvextend -q {p.D} -L 1536m {p.vg}/disk")
        new = dev_sectors(disk)
        tbl = f"0 {new} era {meta_a} {disk} 2048"
        sh(f"dmsetup reload era24q1 --table '{tbl}'")
        fd = os.open(era.dev, os.O_RDWR | os.O_DIRECT)
        os.pwritev(fd, [memoryview(buf)[:4096]], 300 * MiB)
        os.close(fd)
        era.suspend()
        rcr, _, err_r = sh("dmsetup resume era24q1", check=False)
        s = set()
        st, size_after = None, None
        if rcr != 0 or "SUSPENDED" in sh("dmsetup info era24q1"):
            res["resize_reload_while_live_resume_failed"] = err_r.strip()[-200:]
        else:
            st = era.status()
            size_after = dev_sectors(era.dev)
            fd = os.open(era.dev, os.O_RDWR | os.O_DIRECT)
            os.pwritev(fd, [memoryview(buf)[:4096]], 1400 * MiB)
            os.close(fd)
            try:
                s, _ = era.written_since(e_pre)
            except RuntimeError as ex:
                res["resize_reload_while_live_query_error"] = str(ex)[-200:]
        era.remove(force=rcr != 0)
        rcc, oc, ec = sh(f"era_check {meta_a}", check=False)
        chk = {"rc": rcc, "out": (oc + ec).strip()[-300:]}
        measured = st is not None and "resize_reload_while_live_query_error" not in res
        res["resize_reload_while_live"] = {"old_sectors": old, "new_sectors": new, "era_size_after": size_after,
                                           "era_before": e_pre, "status_after": st,
                                           "block_300_written_between_load_and_suspend_marked": (300 in s) if measured else None,
                                           "block_1400_after_resize_marked": (1400 in s) if measured else None,
                                           "era_check_cold": chk}
        # (b) suspend first, then load, then resume; block 310 written just before suspend.
        # Fresh metadata so case (a) cannot leave damage behind.
        era = Era("era24q1", meta, disk, 2048, sectors=dev_sectors(disk))
        sh(f"lvextend -q {p.D} -L 1792m {p.vg}/disk")
        new = dev_sectors(disk)
        e_pre2 = era.era()
        fd = os.open(era.dev, os.O_RDWR | os.O_DIRECT)
        os.pwritev(fd, [memoryview(buf)[:4096]], 310 * MiB)
        os.close(fd)
        era.suspend()
        sh(f"dmsetup load era24q1 --table '0 {new} era {meta} {disk} 2048'")
        era.resume()
        fd = os.open(era.dev, os.O_RDWR | os.O_DIRECT)
        os.pwritev(fd, [memoryview(buf)[:4096]], 1700 * MiB)
        os.close(fd)
        s, _ = era.written_since(e_pre2)
        res["resize_suspend_then_load"] = {"new_sectors": new, "block_310_marked": 310 in s, "block_1700_marked": 1700 in s}
        # detach: remove era, re-create over the same metadata (clean reattach)
        era.remove()
        era2 = Era("era24q1", meta, disk, 2048, fresh=False, sectors=new)
        s, _ = era2.written_since(e_pre2)
        res["clean_reattach"] = {"status": era2.status(), "block_1700_still_marked": 1700 in s,
                                 "block_310_still_marked": 310 in s}
        # reattach with a different block size is refused by the kernel
        era2.remove()
        rc, _, err = sh(f"dmsetup create era24q1x --table '0 {new} era {meta} {disk} 128'", check=False)
        res["reattach_other_block_size"] = {"rc": rc, "stderr": err.strip()[-200:]}
        sh("dmsetup remove era24q1x", check=False)
        res["meta_lv_used_blocks_note"] = "status meta_used is in 4 KiB metadata blocks"
    finally:
        for n in ("era24q1", "era24q1x"):
            sh(f"dmsetup remove {n}", check=False)
        p.destroy()
    return res


# ---------------------------------------------------------------- Q2: correctness loop
EXPECTED_ERRNO = {"discard": {95}, "punch": {95}}  # the pool ignores discards: EOPNOTSUPP is expected


def slots_1m(blocks, ebs):
    return {b * ebs // MiB for b in blocks}


def correctness_run(tag, ebs, kinds, cycles, ops_per_cycle, pause_mode, discards="ignore",
                    disk_mib=1536, meta_in_pool=False, bypass=False, off_by_one=False, fio_job=None,
                    ext4=False, seed=1, ndisks=1, fail_prob=0.3, meta_dev=None):
    """Product oracle. Each disk has a committed restore point made from capture C_c at era boundary E_c.
    Per cycle and disk: writers mutate; capture C_k (suspend --nolockfs, lvcreate -s, resume, read era);
    S = written_since(E_c); D = blocks differing between C_c and C_k; assert D <= S.
    With probability fail_prob the save "fails" (upload or commit lost): E_c and C_c stay, so the next
    save must still cover everything since C_c. Otherwise C_k becomes committed."""
    res = {"tag": tag, "era_block": ebs, "kinds": kinds, "cycles": cycles, "pause_mode": pause_mode,
           "discards": discards, "bypass": bypass, "off_by_one": off_by_one, "fio": fio_job, "ext4": ext4,
           "ndisks": ndisks, "fail_prob": fail_prob}
    rnd = random.Random(seed)
    p = Pool(tag, 8 + 4 * ndisks, 4 + 3 * ndisks, discards=discards)
    disks = []
    bgs = []
    size = disk_mib * MiB
    try:
        base = p.thin("base", 1024)
        sh(f"dd if=/dev/urandom of={base} bs=4M count=256 oflag=direct status=none")
        for di in range(ndisks):
            lv = f"d{di}"
            p.snap("base", lv)
            sh(f"lvextend -q {p.D} -L {disk_mib}m {p.vg}/{lv}")
            # prefill the grown range with nonzero data, so zeroing and discards would change data
            sh(f"dd if=/dev/urandom of={p.path(lv)} bs=4M seek={1024 // 4} count={(disk_mib - 1024) // 4} oflag=direct status=none")
            meta = meta_dev or (p.thin(f"{lv}_era", 16) if meta_in_pool else p.linear(f"{lv}_era", 16))
            era = Era(f"era24{tag}_{di}", meta, p.path(lv), ebs // SECTOR)
            d = {"lv": lv, "era": era, "meta": meta, "k": 0, "rows": [], "mnt": None}
            if ext4:
                sh(f"mkfs.ext4 -q -E nodiscard,lazy_itable_init=0,lazy_journal_init=0 {era.dev}")
                d["mnt"] = f"{W}/mnt_{tag}_{di}"
                os.makedirs(d["mnt"], exist_ok=True)
                sh(f"mount {era.dev} {d['mnt']}")
            e0, _ = capture(p, era, lv, f"{lv}c0")
            d["E_c"], d["C_c"] = e0, f"{lv}c0"
            d["h_c"] = read_blocks_hash(p.path(d["C_c"]), size, ebs)
            disks.append(d)
        res["dio"] = p.dio
        if pause_mode == "running":
            for di, d in enumerate(disks):
                ev = d["era"].dev
                if fio_job:
                    bgs.append(subprocess.Popen(f"fio --name=w --filename={ev} {fio_job} --time_based --runtime=36000 "
                                                f"--output=/dev/null", shell=True, start_new_session=True))
                elif ext4:
                    bgs.append(subprocess.Popen([sys.executable, os.path.abspath(__file__), "fschurn", d["mnt"], str(seed + di)]))
                else:
                    logf = f"{W}/{tag}_{di}.wlog"
                    sh(f"rm -f {logf}")
                    bgs.append(spawn_writer(ev, size, ebs, seed * 100 + di, 10 ** 9, kinds, logf, sleep_ms=0.5))
        misses_total = 0
        bad_errno = {}
        stalled, dead = [], set()
        for k in range(1, cycles + 1):
            d = disks[(k - 1) % ndisks]
            era, lv = d["era"], d["lv"]
            wlog = f"{W}/{tag}.c{k}.wlog"
            if pause_mode == "paused":
                if fio_job:
                    sh(f"fio --name=w --filename={era.dev} {fio_job} --runtime=2 --time_based --output=/dev/null")
                elif ext4:
                    sh(f"{sys.executable} {os.path.abspath(__file__)} fschurn {d['mnt']} {seed * 1000 + k} 200")
                    sh(f"sync -f {d['mnt']}")  # paused means no host writeback during the capture
                else:
                    sh(f"rm -f {wlog}")
                    w = spawn_writer(era.dev, size, ebs, seed * 1000 + k, ops_per_cycle, kinds, wlog)
                    assert w.wait() == 0
            else:
                time.sleep(0.5 + rnd.random())
            bypass_block = None
            if bypass:
                fd = os.open(p.path(lv), os.O_RDWR | os.O_DIRECT)
                b = aligned(4096)
                b[:] = os.urandom(4096)
                off = rnd.randrange(size // 4096) * 4096
                os.pwritev(fd, [memoryview(b)], off)
                os.close(fd)
                bypass_block = off // ebs
            ws_now = dev_write_sectors(era.dev)
            progressed = ws_now > d.get("ws", -1)
            d["ws"] = ws_now
            if not progressed:
                stalled.append(k)
            for bg in bgs:
                if bg.poll() is not None:
                    dead.add(bgs.index(bg))
            cname = f"{lv}c{k}"
            e_new, t = capture(p, era, lv, cname)
            since = e_new if off_by_one is True else (d["E_c"] + 1 if off_by_one == "plus1" else d["E_c"])
            s, ti = era.written_since(since)
            h_new = read_blocks_hash(p.path(cname), size, ebs)
            dd = diff_hashes(d["h_c"], h_new)
            miss = sorted(dd - s)
            failed = rnd.random() < fail_prob
            row = {"k": k, "disk": lv, "E_committed": d["E_c"], "E_new": e_new, "S": len(s), "D": len(dd),
                   "S_slots_1m": len(slots_1m(s, ebs)), "D_slots_1m": len(slots_1m(dd, ebs)),
                   "missed": len(miss), "missed_sample": miss[:8], "save_failed": failed,
                   "capture_s": round(t["total_s"], 4), "suspend_s": round(t["suspend_s"], 4),
                   "lvcreate_s": round(t["lvcreate_s"], 4), "resume_s": round(t["resume_s"], 4),
                   "boundary_read_s": round(t["boundary_read_s"], 4),
                   "era_pause_s": round(t["suspend_s"] + t["resume_s"], 4),
                   "invalidate_s": round(ti["invalidate_s"], 4)}
            if bypass_block is not None:
                row["bypass_block_missed"] = bypass_block in (dd - s)
            if pause_mode == "paused" and not fio_job and not ext4:
                ops, done, errs, by_kind = read_writer_log(wlog, ebs)
                wd = set()
                for kk, bl in by_kind.items():
                    if kk in ("direct", "straddle", "zeroout", "zerorange"):
                        wd |= bl
                row["W_data"] = len(wd)
                row["W_data_missed"] = len(wd - s)
                row["errnos"] = errs
                row["ops_done"] = len(done)
                misses_total += row["W_data_missed"]
                for kk, ee in errs.items():
                    for en in ee:
                        if int(en) not in EXPECTED_ERRNO.get(kk, set()):
                            bad_errno[f"{kk}:{en}"] = bad_errno.get(f"{kk}:{en}", 0) + ee[en]
            misses_total += len(miss)
            d["rows"].append(row)
            log(tag, row)
            if failed:
                p.remove(cname)
            else:
                p.remove(d["C_c"])
                d["C_c"], d["E_c"], d["h_c"] = cname, e_new, h_new
        if pause_mode == "running" and not fio_job and not ext4:
            for di in range(ndisks):
                _, done, errs, _ = read_writer_log(f"{W}/{tag}_{di}.wlog", ebs)
                for kk, ee in errs.items():
                    for en in ee:
                        if int(en) not in EXPECTED_ERRNO.get(kk, set()):
                            bad_errno[f"{kk}:{en}"] = bad_errno.get(f"{kk}:{en}", 0) + ee[en]
                res.setdefault("running_writer_ops_done", []).append(len(done))
        rows = [r for d in disks for r in d["rows"]]
        res["cycles_without_new_writes"] = stalled
        res["background_writers_died"] = sorted(dead)
        res["missed_total"] = misses_total
        res["unexpected_errnos"] = bad_errno
        res["saves"] = len(rows)
        res["saves_failed"] = sum(r["save_failed"] for r in rows)
        res["sum_D"] = sum(r["D"] for r in rows)
        res["sum_S"] = sum(r["S"] for r in rows)
        res["sum_D_slots_1m"] = sum(r["D_slots_1m"] for r in rows)
        res["sum_S_slots_1m"] = sum(r["S_slots_1m"] for r in rows)
        for key in ("capture_s", "era_pause_s", "suspend_s", "lvcreate_s", "resume_s", "boundary_read_s", "invalidate_s"):
            v = sorted(r[key] for r in rows)
            res[f"{key}_p50"] = v[len(v) // 2]
            res[f"{key}_max"] = v[-1]
        res["cycles_detail"] = rows if len(rows) <= 8 else rows[:3] + rows[-3:]
        res["pool_end"] = p.status()
    finally:
        for bg in bgs:
            kill_group(bg)
        for d in disks:
            if d["mnt"]:
                sh(f"umount {d['mnt']}", check=False)
            sh(f"dmsetup remove {d['era'].name}", check=False)
        p.destroy()
    return res


def fschurn_main(argv):
    """fschurn <mnt> <seed> [ops]: create/overwrite/append/delete files with fsync sometimes."""
    mnt, seed = argv[0], int(argv[1])
    ops = int(argv[2]) if len(argv) > 2 else 10 ** 9
    rnd = random.Random(seed)
    for i in range(ops):
        f = f"{mnt}/f{rnd.randrange(64)}"
        r = rnd.random()
        try:
            if r < 0.15 and os.path.exists(f):
                os.unlink(f)
            else:
                with open(f, "r+b" if os.path.exists(f) else "wb") as fh:
                    fh.seek(rnd.randrange(0, 8 * MiB))
                    fh.write(rnd.randbytes(rnd.choice([100, 4096, 70000, MiB + 3])))
                    if rnd.random() < 0.3:
                        fh.flush()
                        os.fsync(fh.fileno())
        except OSError as e:
            if e.errno == 28:
                for j in range(64):
                    try:
                        os.unlink(f"{mnt}/f{j}")
                    except OSError:
                        pass
            else:
                raise
        if ops > 10 ** 8:
            time.sleep(0.002)


def q2(args):
    which = args[0] if args else "all"
    cycles = int(args[1]) if len(args) > 1 else 50
    K = "direct,straddle,buffered,zeroout,zerorange,discard,punch"
    runs = {
        "direct_1m_paused": dict(ebs=MiB, kinds=K, pause_mode="paused"),
        "direct_64k_paused": dict(ebs=65536, kinds=K, pause_mode="paused"),
        "direct_1m_running_3disks": dict(ebs=MiB, kinds=K, pause_mode="running", ndisks=3),
        "direct_64k_running": dict(ebs=65536, kinds=K, pause_mode="running"),
        "meta_in_pool_1m_paused": dict(ebs=MiB, kinds=K, pause_mode="paused", meta_in_pool=True),
        "fio_uring_qd32_1m_running_3disks": dict(ebs=MiB, kinds="", pause_mode="running", ndisks=3,
                                                 fio_job="--rw=randwrite --bsrange=4k-1536k --ba=4k --direct=1 --ioengine=io_uring --iodepth=32 --rate=100m"),
        "fio_libaio_qd1_64k_running": dict(ebs=65536, kinds="", pause_mode="running",
                                           fio_job="--rw=randwrite --bsrange=512-200k --ba=512 --direct=1 --ioengine=libaio --iodepth=1"),
        "fio_uring_qd32_64k_paused": dict(ebs=65536, kinds="", pause_mode="paused",
                                          fio_job="--rw=randwrite --bsrange=4k-1536k --ba=4k --direct=1 --ioengine=io_uring --iodepth=32"),
        "ext4_churn_1m_running": dict(ebs=MiB, kinds="", pause_mode="running", ext4=True),
        "ext4_churn_64k_paused": dict(ebs=65536, kinds="", pause_mode="paused", ext4=True),
        # negative controls: each must report misses
        "neg_discard_passdown": dict(ebs=MiB, kinds="discard", pause_mode="paused", discards="passdown", fail_prob=0),
        "neg_bypass_thin": dict(ebs=MiB, kinds="direct", pause_mode="paused", bypass=True, fail_prob=0),
        "neg_off_by_one": dict(ebs=MiB, kinds="direct,straddle", pause_mode="paused", off_by_one=True, fail_prob=0),
        "neg_boundary_plus1_running": dict(ebs=MiB, kinds="direct,straddle", pause_mode="running", off_by_one="plus1", fail_prob=0),
    }
    if len(args) > 2 and args[2].startswith("/dev/"):
        runs["meta_nvme_1m_running"] = dict(ebs=MiB, kinds=K, pause_mode="running", meta_dev=args[2])
        runs["meta_nvme_1m_paused"] = dict(ebs=MiB, kinds=K, pause_mode="paused", meta_dev=args[2])
    out = {}
    for i, (name, kw) in enumerate(runs.items()):
        if which != "all" and name not in which.split(","):
            continue
        n = cycles if not name.startswith("neg_") else min(cycles, 6)
        log("q2", name)
        r = correctness_run(f"q2{i}", cycles=n, ops_per_cycle=60 if not name.startswith("neg_") else 4,
                            seed=i + 1, **kw)
        out[name] = r
    return out


# ---------------------------------------------------------------- Q3: crash behaviour
def q3_kills(args):
    """(i) SIGKILL writer mid-run; (ii) SIGKILL manager holding a snapshot / between suspend and resume;
    (iii) dmsetup remove --force with writer active."""
    res = {}
    ebs = MiB
    size = 2048 * MiB
    p = Pool("q3k", 16, 12)
    try:
        base = p.thin("base", 1024)
        sh(f"dd if=/dev/urandom of={base} bs=4M count=256 oflag=direct status=none")
        p.snap("base", "disk")
        sh(f"lvextend -q {p.D} -L 2048m {p.vg}/disk")
        disk = p.path("disk")
        meta = p.linear("disk_era", 16)
        era = Era("era24q3k", meta, disk, ebs // SECTOR)
        e_prev, _ = capture(p, era, "disk", "c0")
        h_prev = read_blocks_hash(p.path("c0"), size, ebs)
        kills = []
        for k in range(1, 21):
            wlog = f"{W}/q3k.{k}.wlog"
            sh(f"rm -f {wlog}")
            w = spawn_writer(era.dev, size, ebs, 500 + k, 10 ** 6, "straddle,direct,zeroout", wlog)
            t_ready = now()
            while not (os.path.exists(wlog) and os.path.getsize(wlog) > 0) and now() - t_ready < 10:
                time.sleep(0.01)
            time.sleep(random.uniform(0.0, 1.5))
            w.send_signal(signal.SIGKILL)
            w.wait()
            e_new, _ = capture(p, era, "disk", f"c{k}")
            s, _ = era.written_since(e_prev)
            h_new = read_blocks_hash(p.path(f"c{k}"), size, ebs)
            d = diff_hashes(h_prev, h_new)
            ops, done, errs, _ = read_writer_log(wlog, ebs)
            last = max(ops) if ops else None
            inflight = None
            if last is not None and last not in done:
                inflight = ops[last]
            failed_ops = sum(sum(v.values()) for v in errs.values())
            kills.append({"k": k, "ops_logged": len(ops), "ops_done": len(done), "errnos": errs,
                          "killed_after_log_before_done": inflight is not None and inflight.get("i") not in done
                          and failed_ops == 0,
                          "inflight_op": inflight, "D": len(d), "S": len(s), "missed": len(d - s),
                          "valid": len(done) > 0 and failed_ops == 0})
            p.remove(f"c{k - 1}")
            h_prev, e_prev = h_new, e_new
        res["writer_sigkill"] = {"runs": kills, "missed_total": sum(r["missed"] for r in kills),
                                 "valid_runs": sum(1 for r in kills if r["valid"]),
                                 "killed_after_log_before_done": sum(1 for r in kills if r["killed_after_log_before_done"]),
                                 "note": "a submitted O_DIRECT write cannot be torn by SIGKILL; this tests kill timing, not torn writes"}
        last_c = "c20"

        # (ii-a) manager killed while holding the era metadata snapshot
        mgr = subprocess.Popen(f"dmsetup message era24q3k 0 take_metadata_snap && "
                               f"era_invalidate --metadata-snapshot --written-since {e_prev} {meta} >/dev/null && sleep 60",
                               shell=True, start_new_session=True)
        time.sleep(2)
        os.killpg(mgr.pid, signal.SIGKILL)
        mgr.wait()
        st = era.status()
        rc, _, err = era.msg("take_metadata_snap", check=False)
        dmesg_tail = sh("dmesg | tail -5 | grep -i era || true").strip()
        era.msg("drop_metadata_snap")
        res["manager_killed_holding_snap"] = {"status_after_kill": st, "next_take_rc": rc,
                                              "next_take_stderr": err.strip()[-200:], "dmesg": dmesg_tail,
                                              "status_after_drop": era.status()}
        # (ii-b) manager killed between suspend and resume (era left suspended)
        w = spawn_writer(era.dev, size, ebs, 900, 10 ** 6, "direct,straddle", f"{W}/q3k.s.wlog", sleep_ms=1)
        time.sleep(0.5)
        era.suspend()
        info = sh("dmsetup info era24q3k")
        time.sleep(1.0)
        state_suspended = "SUSPENDED" in info
        era.resume()
        time.sleep(0.5)
        w.send_signal(signal.SIGKILL)
        w.wait()
        e_new, _ = capture(p, era, "disk", "c21")
        s, _ = era.written_since(e_prev)
        h_new = read_blocks_hash(p.path("c21"), size, ebs)
        d = diff_hashes(h_prev, h_new)
        res["left_suspended_then_resumed"] = {"was_suspended": state_suspended, "D": len(d), "S": len(s),
                                              "missed": len(d - s)}
        p.remove(last_c)
        h_prev, e_prev = h_new, e_new

        # (iii) dmsetup remove --force with the writer active
        wlog = f"{W}/q3k.f.wlog"
        sh(f"rm -f {wlog}")
        w = spawn_writer(era.dev, size, ebs, 901, 10 ** 6, "direct,straddle", wlog, sleep_ms=1)
        time.sleep(1.0)
        rc, _, err = sh("dmsetup remove --force era24q3k", check=False)
        time.sleep(1.0)
        exists, tbl = sh("dmsetup table era24q3k", check=False)[0:2]
        w.send_signal(signal.SIGKILL)
        w.wait()
        ops, done, errs, _ = read_writer_log(wlog, ebs)
        time.sleep(0.5)
        rc2, _, err2 = sh("dmsetup remove era24q3k", check=False)
        era = Era("era24q3k", meta, disk, ebs // SECTOR, fresh=False)
        st = era.status()
        e_new, _ = capture(p, era, "disk", "c22")
        s, _ = era.written_since(e_prev)
        h_new = read_blocks_hash(p.path("c22"), size, ebs)
        d = diff_hashes(h_prev, h_new)
        res["force_remove"] = {"force_rc": rc, "force_stderr": err.strip()[-200:],
                               "table_after_force": tbl.strip() if exists == 0 else None,
                               "writer_errnos": errs, "writer_ops_done": len(done),
                               "remove_after_rc": rc2, "reattach_status": st, "D": len(d), "S": len(s),
                               "missed": len(d - s), "era_check": sh(f"dmsetup suspend era24q3k; era_check {meta}; echo rc=$?; dmsetup resume era24q3k", check=False)[1].strip()[-300:]}
        p.remove("c21")
        h_prev, e_prev = h_new, e_new

        # (ii-c) a status query while era is suspended blocks until resume (era_status is a worker RPC)
        era.suspend()
        stq = subprocess.Popen(f"dmsetup status {era.name}", shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(3)
        blocked = stq.poll() is None
        era.resume()
        t0 = now()
        try:
            stq.wait(timeout=20)
            unblocked_after = round(now() - t0, 3)
        except subprocess.TimeoutExpired:
            unblocked_after = None
        res["status_while_suspended"] = {"blocked_3s": blocked, "completed_after_resume_s": unblocked_after}

        # (v) transient metadata I/O errors at different points; the era metadata sits behind a dm-linear
        # that we switch to `error` and back. After each, writes go on, a capture is taken and checked
        # against the last committed capture.
        era.remove()
        msz = dev_sectors(meta)
        sh(f"dmsetup create era24q3m --table '0 {msz} linear {meta} 0'")
        era = Era("era24q3k", "/dev/mapper/era24q3m", disk, ebs // SECTOR, fresh=False)

        def meta_error(on):
            tbl = f"0 {msz} error" if on else f"0 {msz} linear {meta} 0"
            sh(f"dmsetup suspend --noflush era24q3m && dmsetup load era24q3m --table '{tbl}' && dmsetup resume era24q3m")

        def kmsg_mark(tag):
            with open("/dev/kmsg", "w") as f:
                f.write(f"era24-marker {tag}\n")

        phases = []
        cidx = 30
        prev_c = "c22"
        order = args[0].split(",") if args else ["writes", "capture", "take_snap", "drop_snap", "checkpoint"]
        for phase in order:
            if phases:
                # fresh metadata and a fresh baseline per phase: no damage carries over
                era.remove()
                era = Era("era24q3k", "/dev/mapper/era24q3m", disk, ebs // SECTOR, fresh=True)
                bname = f"b{cidx}"
                e_prev, _ = capture(p, era, "disk", bname)
                h_prev = read_blocks_hash(p.path(bname), size, ebs)
                p.remove(prev_c)
                prev_c = bname
            kmsg_mark(phase)
            wlog = f"{W}/q3k.m.{phase}.wlog"
            sh(f"rm -f {wlog}")
            w = spawn_writer(era.dev, size, ebs, 910 + cidx, 10 ** 6, "direct,straddle", wlog, sleep_ms=2)
            time.sleep(0.7)
            row = {"phase": phase}
            if phase == "drop_snap":
                rcp, _, ep = era.msg("take_metadata_snap", check=False)
                row["prep_take_rc"], row["prep_take_stderr"] = rcp, ep.strip()[-200:]
            meta_error(True)
            try:
                if phase == "writes":
                    time.sleep(1.5)
                elif phase == "capture":
                    rc1, _, e1 = sh(f"dmsetup suspend --nolockfs {era.name}", check=False)
                    rc2, _, e2 = sh(f"lvcreate -q {p.D} -s -kn -n cerr {p.vg}/disk", check=False)
                    rc3, _, e3 = sh(f"dmsetup resume {era.name}", check=False)
                    row["suspend_rc"], row["lvcreate_rc"], row["resume_rc"] = rc1, rc2, rc3
                    row["resume_stderr"] = e3.strip()[-200:]
                    sh(f"lvremove -q -f {p.D} {p.vg}/cerr", check=False)
                elif phase == "take_snap":
                    rc1, _, e1 = era.msg("take_metadata_snap", check=False)
                    row["take_rc"], row["take_stderr"] = rc1, e1.strip()[-200:]
                elif phase == "drop_snap":
                    rc1, _, e1 = era.msg("drop_metadata_snap", check=False)
                    row["drop_rc"], row["drop_stderr"] = rc1, e1.strip()[-200:]
                elif phase == "checkpoint":
                    rc1, _, e1 = era.msg("checkpoint", check=False)
                    row["checkpoint_rc"], row["checkpoint_stderr"] = rc1, e1.strip()[-200:]
                time.sleep(0.5)
            finally:
                meta_error(False)
                if "SUSPENDED" in sh(f"dmsetup info {era.name}"):
                    rcr, _, er_ = sh(f"dmsetup resume {era.name}", check=False)
                    row["resume_after_restore_rc"] = rcr
                    row["resume_after_restore_stderr"] = er_.strip()[-200:]
                    if rcr != 0:
                        # recovery for a wedged era device: replace its table with a plain linear map of the
                        # thin LV, so the VM's queued I/O goes on (untracked); the tracker is then reset
                        nsec = dev_sectors(disk)
                        w.send_signal(signal.SIGKILL)  # it can only die once its I/O completes
                        rcl, _, el = sh(f"dmsetup load {era.name} --table '0 {nsec} linear {disk} 0' && "
                                        f"dmsetup resume {era.name}", check=False)
                        row["linear_swap_rc"], row["linear_swap_stderr"] = rcl, el.strip()[-200:]
                        try:
                            w.wait(timeout=20)
                            row["writer_unblocked_after_linear_swap"] = True
                        except subprocess.TimeoutExpired:
                            row["writer_unblocked_after_linear_swap"] = False
            time.sleep(0.7)
            w.send_signal(signal.SIGKILL)
            try:
                w.wait(timeout=60)
            except subprocess.TimeoutExpired:
                row["writer_stuck"] = True
            _, done, errs, _ = read_writer_log(wlog, ebs)
            row["writer_errnos"], row["writer_ops_done"] = errs, len(done)
            lines = sh("dmesg").splitlines()
            after = [i for i, l in enumerate(lines) if f"era24-marker {phase}" in l]
            lines = lines[after[-1] + 1:] if after else []
            row["kernel_log_dm_era"] = [l for l in lines if "device-mapper: era" in l][:6]
            row["kernel_log_bufio_btree"] = [l for l in lines if re.search(r"bufio|btree|persistent-data|space map", l, re.I)][:4]
            row["kernel_log_other_io"] = [l for l in lines if "I/O error" in l][:3]
            st = sh(f"dmsetup status {era.name}", check=False, timeout=30)
            row["status_after"] = st[1].strip() if st[0] == 0 else f"rc={st[0]} {st[2].strip()[-120:]}"
            snapf = st[1].split()[-1] if st[0] == 0 else "-"
            if snapf != "-":
                era.msg("drop_metadata_snap", check=False)
            # cold check: remove, era_check the metadata as it is on disk, reopen it
            try:
                era.remove()
            except RuntimeError as ex:
                row["era_remove_failed"] = str(ex)[-200:]
                phases.append(row)
                log("metadata error (device stuck)", row)
                break
            rcc, oc, ec = sh("era_check /dev/mapper/era24q3m", check=False)
            row["cold_era_check"] = {"rc": rcc, "out": (oc + ec).strip()[-200:]}
            try:
                era = Era("era24q3k", "/dev/mapper/era24q3m", disk, ebs // SECTOR, fresh=False)
                row["cold_reopen"] = "ok"
            except RuntimeError as ex:
                row["cold_reopen"] = str(ex)[-200:]
                era = Era("era24q3k", "/dev/mapper/era24q3m", disk, ebs // SECTOR, fresh=True)
                row["tracker_reset"] = True
            if row.get("tracker_reset"):
                row["full_save_required"] = True
                cname = f"c{cidx}"
                e_new, _ = capture(p, era, "disk", cname)
                h_new = read_blocks_hash(p.path(cname), size, ebs)
                p.remove(prev_c)
                prev_c, h_prev, e_prev = cname, h_new, e_new
                cidx += 1
                phases.append(row)
                log("metadata error", row)
                continue
            try:
                cname = f"c{cidx}"
                e_new, _ = capture(p, era, "disk", cname)
                s, _ = era.written_since(e_prev)
                h_new = read_blocks_hash(p.path(cname), size, ebs)
                dd = diff_hashes(h_prev, h_new)
                row.update({"D": len(dd), "S": len(s), "missed": len(dd - s)})
                p.remove(prev_c)
                prev_c, h_prev, e_prev = cname, h_new, e_new
            except Exception as ex:  # noqa: BLE001
                row["after_error"] = str(ex)[-300:]
            cidx += 1
            phases.append(row)
            log("metadata error", row)
        res["metadata_io_error"] = phases
    finally:
        for n in ("era24q3k", "era24q3m"):
            sh(f"dmsetup remove --force {n}", check=False)
        p.destroy()
    return res


# ---------------------------------------------------------------- Q3 (iv): power-loss emulation by dm-log-writes
LOG_FLUSH, LOG_FUA, LOG_DISCARD, LOG_MARK, LOG_META = 1, 2, 4, 8, 16


def lw_entries(logdev):
    """Parse a dm-log-writes log: yields (index, sector, nr_sectors, flags, data_offset_bytes, mark)."""
    fd = os.open(logdev, os.O_RDONLY)
    try:
        sb = os.pread(fd, 32, 0)
        magic, version, nr, ssz = struct.unpack("<QQQI", sb[:28])
        assert magic == 0x6A736677736872, hex(magic)
        pos = ssz
        out = []
        for i in range(nr):
            h = os.pread(fd, ssz, pos)
            sector, nsec, flags, dlen = struct.unpack("<QQQQ", h[:32])
            mark = h[32:32 + dlen].decode(errors="replace") if flags & LOG_MARK else None
            data_off = pos + ssz
            out.append((i, sector, nsec, flags, data_off, mark))
            pos += ssz
            if not (flags & LOG_DISCARD) and not (flags & LOG_MARK):
                pos += nsec * SECTOR
        return out, ssz
    finally:
        os.close(fd)


def lw_apply(logdev, img_fd, entries):
    fd = os.open(logdev, os.O_RDONLY)
    try:
        for (_, sector, nsec, flags, data_off, _) in entries:
            if flags & LOG_MARK or nsec == 0:
                continue
            if flags & LOG_DISCARD:
                fallocate(img_fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, sector * SECTOR, nsec * SECTOR)
                continue
            n = nsec * SECTOR
            off = 0
            while off < n:
                c = min(8 * MiB, n - off)
                os.pwrite(img_fd, os.pread(fd, c, data_off + off), sector * SECTOR + off)
                off += c
    finally:
        os.close(fd)


def q3_powerloss(args):
    ebs = int(args[0]) if args else MiB
    npoints = int(args[1]) if len(args) > 1 else 120
    res = {"era_block": ebs}
    os.makedirs(W, exist_ok=True)
    data_img, log_img = f"{W}/pl-data.img", f"{W}/pl-log.img"
    sh(f"rm -f {data_img} {log_img}")
    sh(f"truncate -s 3G {data_img}")
    sh(f"truncate -s 12G {log_img}")
    l0 = sh(f"losetup --direct-io=on --show -f {data_img}").strip()
    l1 = sh(f"losetup --direct-io=on --show -f {log_img}").strip()
    sh(f"dd if=/dev/zero of={l1} bs=1M count=1 oflag=direct status=none")
    sz = dev_sectors(l0)
    sh(f"dmsetup create era24lw --table '0 {sz} log-writes {l0} {l1}'")
    pv = "/dev/mapper/era24lw"
    D = f"--devices {pv}"
    vg = "era24pl_vg"
    size = 512 * MiB
    era_name = "era24pl"
    try:
        sh(f"pvcreate -q {D} {pv}")
        sh(f"vgcreate -q {D} {vg} {pv}")
        sh(f"lvcreate -q {D} --type thin-pool -n pool -L 2g --poolmetadatasize 64m --chunksize 64k --zero y --discards ignore {vg}")
        sh(f"lvcreate -q {D} -V 512m -T {vg}/pool -n disk")
        sh(f"dd if=/dev/urandom of=/dev/{vg}/disk bs=4M count=128 oflag=direct status=none")
        sh(f"lvcreate -q {D} -L 8m -n disk_era {vg} -Wn -Zn")
        meta = f"/dev/{vg}/disk_era"
        era = Era(era_name, meta, f"/dev/{vg}/disk", ebs // SECTOR)
        e_ref, _ = capture(type("P", (), {"snap": lambda self, o, n: sh(f"lvcreate -q {D} -s -kn -n {n} {vg}/{o}")})(),
                           era, "disk", "cref")
        sh("sync")
        sh(f"dmsetup message era24lw 0 mark start")
        # the logged run: writer with straddling writes + periodic checkpoints (as saves would do)
        wlog = f"{W}/pl.wlog"
        sh(f"rm -f {wlog}")
        w = spawn_writer(era.dev, size, ebs, 4242, 400, "direct,straddle,zeroout", wlog, sleep_ms=3)
        cps = 0
        while w.poll() is None:
            time.sleep(0.4)
            if cps % 5 == 4:
                era.suspend()
                era.resume()
            else:
                era.msg("checkpoint")
            cps += 1
        assert w.wait() == 0, "power-loss writer failed"
        _, pl_done, pl_errs, _ = read_writer_log(wlog, ebs)
        res["writer_ops_done"], res["writer_errnos"] = len(pl_done), pl_errs
        assert len(pl_done) >= 380, len(pl_done)
        sh(f"dmsetup message era24lw 0 mark end")
        res["checkpoints_during_run"] = cps
        res["era_ref"] = e_ref
        era.remove()
        sh(f"vgchange -q -an {D} {vg}")
        sh("dmsetup remove era24lw")
        entries, ssz = lw_entries(l1)
        sh(f"losetup -d {l0}")
        l0 = None
        res["log_entries"] = len(entries)
        res["log_sectorsize"] = ssz
        start = next(i for (i, *_r, m) in entries if m == "start")
        end = next(i for (i, *_r, m) in entries if m == "end")
        assert ssz == SECTOR, f"log sector size {ssz}: replay assumes {SECTOR}"
        flush_pts = [i for (i, s, n, f, *_r) in entries[start:end] if f & LOG_FLUSH]
        res["flush_or_fua_points"] = len(flush_pts)
        rnd = random.Random(7)
        fsample = set(rnd.sample(flush_pts, min(len(flush_pts), npoints // 2)))
        nonflush = [i for i in range(start, end) if i not in set(flush_pts)]
        nsample = set(rnd.sample(nonflush, min(len(nonflush), npoints // 2)))
        cand = sorted(fsample | nsample | {start, end})
        res["sampled_flush_points"], res["sampled_nonflush_points"] = len(fsample), len(nsample)
        # Two crash models per candidate point cp:
        #  prefix: every logged write up to cp persisted (completion order);
        #  subset: the state at the last FLUSH/FUA entry f <= cp plus a random subset of the writes in (f, cp]
        #          (a disk may persist any subset of writes it has not been told to flush).
        work = f"{W}/pl-work.img"
        wflush = f"{W}/pl-flush.img"
        sh(f"rm -f {work} {wflush}")
        sh(f"truncate -s 3G {work}")
        wfd = os.open(work, os.O_RDWR)
        lw_apply(l1, wfd, entries[:start + 1])
        os.fsync(wfd)
        sh(f"cp --sparse=always {work} {wflush}")
        ffd = os.open(wflush, os.O_RDWR)
        applied = start + 1
        fapplied = start + 1
        flush_set = set(flush_pts)
        points = []

        def test_state(src, cp, model, extra=None):
            test = f"{W}/pl-test.img"
            sh(f"rm -f {test}")
            sh(f"cp --sparse=always {src} {test}")
            if extra:
                tfd = os.open(test, os.O_RDWR)
                lw_apply(l1, tfd, extra)
                os.fsync(tfd)
                os.close(tfd)
            lt = sh(f"losetup --show -f {test}").strip()
            T = f"--devices {lt}"
            row = {"entry": cp, "model": model, "flag": entries[cp][3], "subset_writes": len(extra or [])}
            try:
                # offline check of the era metadata before anything opens it
                rc, o, e = sh(f"vgchange -q -ay {T} {vg}", check=False)
                row["vg_activate_rc"] = rc
                if rc != 0:
                    row["class"] = "detectable_by_lvm"
                    row["why"] = e.strip()[-200:]
                    return row
                rc, o, e = sh(f"era_check /dev/{vg}/disk_era", check=False)
                row["era_check_rc"] = rc
                if rc != 0:
                    row["era_check_out"] = (o + e).strip()[-200:]
                try:
                    er = Era("era24plr", f"/dev/{vg}/disk_era", f"/dev/{vg}/disk", ebs // SECTOR, fresh=False)
                except RuntimeError as ex:
                    row["class"] = "detectable_era_open_fails"
                    row["why"] = str(ex)[-200:]
                    return row
                try:
                    s, _ = er.written_since(e_ref)
                except RuntimeError as ex:
                    row["class"] = "detectable_era_query_fails"
                    row["why"] = str(ex)[-200:]
                    return row
                row["era_after_reload"] = er.era()
                er.remove()
                d = diff_hashes(read_blocks_hash(f"/dev/{vg}/cref", size, ebs), read_blocks_hash(f"/dev/{vg}/disk", size, ebs))
                row.update({"D": len(d), "S": len(s), "missed": len(d - s)})
                if not (d - s):
                    row["class"] = "tracker_complete"
                elif rc != 0:
                    row["class"] = "incomplete_but_era_check_fails"
                else:
                    row["class"] = "SILENTLY_INCOMPLETE"
                return row
            finally:
                sh("dmsetup remove era24plr", check=False)
                sh(f"vgchange -q -an {T} {vg}", check=False)
                sh(f"losetup -d {lt}", check=False)
                sh(f"rm -f {test}", check=False)

        last_f = start
        for cp in cand:
            lw_apply(l1, wfd, entries[applied:cp + 1])
            applied = cp + 1
            os.fsync(wfd)
            points.append(test_state(work, cp, "prefix"))
            f = max([x for x in flush_pts if x <= cp], default=start)
            if f > fapplied - 1:
                lw_apply(l1, ffd, entries[fapplied:f + 1])
                fapplied = f + 1
                os.fsync(ffd)
            between = [e for e in entries[f + 1:cp + 1] if not (e[3] & LOG_MARK) and e[2] > 0]
            if between and cp not in flush_set:
                sub = [e for e in between if rnd.random() < 0.5]
                points.append(test_state(wflush, cp, "subset", sub))
            log("powerloss", points[-1])
        os.close(wfd)
        os.close(ffd)
        res["points"] = len(points)
        res["classes"] = {c: sum(1 for r in points if r["class"] == c) for c in {r["class"] for r in points}}
        res["classes_by_model"] = {m: {c: sum(1 for r in points if r["class"] == c and r["model"] == m)
                                       for c in {r["class"] for r in points}} for m in ("prefix", "subset")}
        res["era_check_failures"] = sum(1 for r in points if r.get("era_check_rc", 0) != 0)
        res["max_D"] = max((r.get("D", 0) for r in points), default=0)
        res["points_with_D_gt_0"] = sum(1 for r in points if r.get("D", 0) > 0)
        res["sample"] = points[:3] + points[-3:]
        res["bad"] = [r for r in points if r["class"] != "tracker_complete"][:10]
    finally:
        sh(f"dmsetup remove {era_name}", check=False)
        sh("dmsetup remove era24plr", check=False)
        sh(f"vgchange -q -an {D} {vg}", check=False)
        sh("dmsetup remove era24lw", check=False)
        for l in (l0, l1):
            if l:
                sh(f"losetup -d {l}", check=False)
        sh(f"rm -f {data_img} {log_img} {W}/pl-work.img {W}/pl-test.img {W}/pl-flush.img", check=False)
    return res


# ---------------------------------------------------------------- Q4: cost
def cpu_busy():
    f = open("/proc/stat").readline().split()[1:]
    v = list(map(int, f))
    idle = v[3] + v[4]
    return sum(v) - idle, sum(v)


def fio_lat(dev, rw, bs, qd, runtime=None, size=None, extra=""):
    b0, t0 = cpu_busy()
    j = fio(f"--name=t --filename={dev} --rw={rw} --bs={bs} --iodepth={qd} --direct=1 --ioengine=libaio "
            f"{'--runtime=%d --time_based' % runtime if runtime else ''} {'--size=%s' % size if size else ''} "
            f"--percentile_list=50:99:99.9 --lat_percentiles=1 {extra}")
    b1, t1 = cpu_busy()
    jw = j["jobs"][0]["write"]
    pct = jw["lat_ns"].get("percentile") or jw["clat_ns"].get("percentile", {})
    n = jw["total_ios"]
    return {"ios": n, "iops": round(jw["iops"]), "bw_MiBs": round(jw["bw"] / 1024, 1),
            "p50_us": round(pct.get("50.000000", 0) / 1000, 1), "p99_us": round(pct.get("99.000000", 0) / 1000, 1),
            "p999_us": round(pct.get("99.900000", 0) / 1000, 1),
            "cpu_jiffies_per_kio": round((b1 - b0) * 1000 / max(n, 1), 3)}


def q4(args):
    """Write cost of era over a thin LV. args: [nvme_meta_dev] (an LV on the host NVMe for era metadata).
    Steady state is measured A/B/A (bare, era, bare) on the same disk so layout drift shows up.
    First writes: finite strided passes, each write a distinct era block, right after a checkpoint.
    After capture: a fresh capture before every pass (first CoW of each chunk)."""
    res = {}
    nvme = args[0] if args and args[0].startswith("/dev/") else None
    p = Pool("q4", 40, 32, zero_fill=True)
    era = None
    try:
        size = 8 * GiB
        disk = p.thin("disk", size // MiB)
        log("provision disk")
        sh(f"dd if=/dev/zero of={disk} bs=16M count={size // (16 * MiB)} oflag=direct status=none")
        res["loop_dio"] = p.dio

        def calib(dev, sz):
            cj = fio(f"--name=c --filename={dev} --rw=randwrite --bs=4k --iodepth=1 --direct=1 "
                     f"--ioengine=psync --fsync=1 --runtime=8 --time_based --size={sz}")["jobs"][0]
            return {"write_clat_mean_us": round(cj["write"]["clat_ns"]["mean"] / 1000, 1),
                    "fsync_lat_mean_us": round(cj.get("sync", {}).get("lat_ns", {}).get("mean", 0) / 1000, 1)}

        metas = {"linear_loop": p.linear("m_lin", 64), "inpool_loop": p.thin("m_pool", 64)}
        res["calibration_write_fsync"] = {"loop_linear_lv": calib(metas["linear_loop"], "32m")}
        if nvme:
            metas["nvme_lv"] = nvme
            res["calibration_write_fsync"]["nvme_lv"] = calib(nvme, "32m")
        rows = []

        def add(label, regime, **r):
            rows.append(dict(label=label, regime=regime, **r))
            log(rows[-1])

        def new_era(meta, ebs):
            return Era("era24q4", meta, disk, ebs // SECTOR)

        def premark(e):
            stride = e.bs * SECTOR
            sh(f"fio --name=m --filename={e.dev} --rw=write:{stride - 4096} --bs=4k --direct=1 --ioengine=libaio "
               f"--iodepth=64 --size={size} --number_ios={size // stride} --output=/dev/null")

        # steady state, A/B/A
        for (rw, bs, qd) in (("randwrite", "4k", 1), ("randwrite", "4k", 32), ("write", "1m", 1), ("write", "1m", 32)):
            add("bare_thin_A", "steady", rw=rw, bs=bs, qd=qd, **fio_lat(disk, rw, bs, qd, runtime=10, size=size))
            for ebs in (MiB, 65536):
                era = new_era(metas["linear_loop"], ebs)
                premark(era)
                add(f"era_{ebs // 1024}k", "steady", rw=rw, bs=bs, qd=qd, **fio_lat(era.dev, rw, bs, qd, runtime=10, size=size))
                era.remove()
                era = None
            add("bare_thin_A2", "steady", rw=rw, bs=bs, qd=qd, **fio_lat(disk, rw, bs, qd, runtime=10, size=size))

        # first write to an era block after a checkpoint (finite passes)
        for qd, cap in ((1, 1500), (32, 8192)):
            for stride in (MiB, 65536):
                n = min(size // stride, cap)
                add("bare_thin", "strided_pass", qd=qd, stride=stride, n=n,
                    **fio_lat(disk, f"write:{stride - 4096}", "4k", qd, size=n * stride, extra=f"--number_ios={n}"))
            for mname, meta in metas.items():
                for ebs in (MiB, 65536):
                    era = new_era(meta, ebs)
                    era.msg("checkpoint")
                    n = min(size // ebs, cap)
                    r = fio_lat(era.dev, f"write:{ebs - 4096}", "4k", qd, size=n * ebs, extra=f"--number_ios={n}")
                    add(f"era_{ebs // 1024}k_meta_{mname}", "first_write_pass", qd=qd, stride=ebs, n=n,
                        pass_s=round(r["ios"] / max(r["iops"], 1), 2), **r)
                    era.remove()
                    era = None

        # after a capture: thin CoW alone vs thin CoW + era first mark; fresh capture before each pass
        def cap_once():
            p.snap("disk", "cap")

        for label, meta, ebs in [("bare_thin", None, MiB)] + [(f"era_1024k_meta_{m}", metas[m], MiB) for m in metas]:
            for qd, n in ((1, 1500), (32, 8192)):
                era = new_era(meta, ebs) if meta else None
                if era:
                    era.suspend()
                cap_once()
                if era:
                    era.resume()
                dev = era.dev if era else disk
                r = fio_lat(dev, f"write:{MiB - 4096}", "4k", qd, size=n * MiB, extra=f"--number_ios={n}")
                add(label, "after_capture_strided_pass", qd=qd, n=n, pass_s=round(r["ios"] / max(r["iops"], 1), 2), **r)
                p.remove("cap")
                if era:
                    era.suspend()
                cap_once()
                if era:
                    era.resume()
                add(label, "after_capture_random_10s", qd=qd, **fio_lat(dev, "randwrite", "4k", qd, runtime=10, size=size))
                p.remove("cap")
                if era:
                    era.remove()
                    era = None
        rr = fio(f"--name=rd --filename={disk} --rw=read --bs=1M --iodepth=32 --direct=1 --ioengine=libaio "
                 f"--size={size} --readonly")["jobs"][0]["read"]
        res["thin_lv_seq_read_MiBs"] = round(rr["bw"] / 1024, 1)
        res["fio"] = rows
    finally:
        if era:
            sh(f"dmsetup remove {era.name}", check=False)
        sh("dmsetup remove era24q4", check=False)
        p.destroy()
    return res


def q4_scale(meta_dev=None):
    """Metadata size, checkpoint and changed-set time for 20/40/60 GiB disks (era over dm-zero).
    meta_dev: era metadata on that device (e.g. an NVMe LV) instead of a loop-backed LV."""
    rows = []
    p = Pool("q4s", 4, 1)
    try:
        # on the loop-backed metadata only the 20 GiB / 1 MiB row: each first mark costs a loop flush (~16 ms)
        for gib in ((20, 40, 60) if meta_dev else (20,)):
            for ebs in ((MiB, 65536) if meta_dev else (MiB,)):
                for frac in (0.1, 1.0):
                    meta = meta_dev or p.linear("m", 128)
                    zs = gib * GiB // SECTOR
                    sh(f"dmsetup create era24z --table '0 {zs} zero'")
                    era = Era("era24q4s", meta, "/dev/mapper/era24z", ebs // SECTOR, sectors=zs)
                    nblk = gib * GiB // ebs
                    stride = int(ebs / frac) if frac < 1 else ebs
                    t0 = now()
                    sh(f"fio --name=m --filename={era.dev} --rw=write:{stride - 4096} --bs=4k --direct=1 "
                       f"--ioengine=libaio --iodepth=64 --size={gib}g --number_ios={gib * GiB // stride} --output=/dev/null")
                    mark_s = now() - t0
                    e0 = era.era()
                    st_marked = era.status()
                    t0 = now()
                    era.msg("checkpoint")
                    cp_s = now() - t0
                    t0 = now()
                    era.suspend()
                    sus_s = now() - t0
                    t0 = now()
                    era.resume()
                    res_s = now() - t0
                    s, ti = era.written_since(e0)
                    # several eras later (digest done), metadata size
                    time.sleep(2)
                    for _ in range(3):
                        sh(f"fio --name=m --filename={era.dev} --rw=write:{stride - 4096} --bs=4k --direct=1 "
                           f"--ioengine=libaio --iodepth=64 --size={gib}g --number_ios={gib * GiB // stride} --output=/dev/null")
                        era.msg("checkpoint")
                    time.sleep(3)
                    s2, ti2 = era.written_since(e0)
                    st = era.status()
                    rows.append({"disk_gib": gib, "era_block": ebs, "marked_frac": frac, "blocks": nblk,
                                 "marked": len(s), "expected_marked": -(-nblk // (stride // ebs)), "mark_all_s": round(mark_s, 2), "checkpoint_s": round(cp_s, 4),
                                 "suspend_s": round(sus_s, 4), "resume_s": round(res_s, 4),
                                 "take_snap_s": round(ti["take_s"], 4), "era_invalidate_s": round(ti["invalidate_s"], 3),
                                 "drop_snap_s": round(ti["drop_s"], 4), "xml_bytes": ti["xml_bytes"],
                                 "era_invalidate_after_4_eras_s": round(ti2["invalidate_s"], 3),
                                 "meta_used_blocks_after_mark": st_marked["meta_used"],
                                 "meta_used_blocks_after_4_eras": st["meta_used"],
                                 "meta_used_MiB_after_4_eras": round(st["meta_used"] * 4096 / MiB, 2)})
                    log(rows[-1])
                    era.remove()
                    sh("dmsetup remove era24z")
                    if not meta_dev:
                        p.remove("m")
        if meta_dev:
            rows.append(rapid_checkpoints(p, meta_dev))
            rows.append(first_write_full_pass(meta_dev, p))
    finally:
        sh("dmsetup remove era24q4s", check=False)
        sh("dmsetup remove era24z", check=False)
        p.destroy()
    return rows


def first_write_full_pass(meta_dev, p):
    """The declared budget: one first write to every era block of a 20 GiB disk right after a checkpoint
    (era over dm-zero, so only era's cost is timed), QD1 and QD32, 1 MiB and 64 KiB blocks; capped at 300 s."""
    out = []
    zs = 20 * GiB // SECTOR
    for ebs in (MiB, 65536):
        for qd in (1, 32):
            meta = meta_dev or p.linear("m", 128)
            sh(f"dmsetup create era24z --table '0 {zs} zero'")
            era = Era("era24q4s", meta, "/dev/mapper/era24z", ebs // SECTOR, sectors=zs)
            try:
                era.msg("checkpoint")
                n = 20 * GiB // ebs
                r = fio_lat(era.dev, f"write:{ebs - 4096}", "4k", qd, size=20 * GiB,
                            extra=f"--number_ios={n} --runtime=300")
                out.append({"era_block": ebs, "qd": qd, "blocks": n, "done": r["ios"],
                            "pass_s": round(r["ios"] / max(r["iops"], 1), 1),
                            "projected_full_pass_s": round(n / max(r["iops"], 1), 1), **r})
                log(out[-1])
            finally:
                era.remove()
                sh("dmsetup remove era24z")
                if not meta_dev:
                    p.remove("m")
    return {"first_write_full_pass_20g": out, "meta": "given device" if meta_dev else "loop linear LV"}


def rapid_checkpoints(p, meta_dev=None):
    """Product query path on a fresh writeset, and the digest backlog.
    Per pass: boundary e_i, mark every block (20 GiB, 64 KiB blocks), take_metadata_snap (archives e_i's
    writeset and snapshots in one worker call, dm-era.c:1032-1060, so the snapshot holds it undigested),
    suspend (worker stops), era_dump of the committed metadata to see the writeset, resume,
    era_invalidate --metadata-snapshot --written-since e_i (only that writeset can answer), status with the
    snapshot held, drop. Then 20 back-to-back checkpoints after a full mark with a snapshot held: high water."""
    meta = meta_dev or p.linear("m", 128)
    zs = 20 * GiB // SECTOR
    sh(f"dmsetup create era24z --table '0 {zs} zero'")
    era = Era("era24q4s", meta, "/dev/mapper/era24z", 128, sectors=zs)
    hw, out = 0, []
    nblk = 20 * GiB // 65536
    mark = (f"fio --name=m --filename={era.dev} --rw=write:{65536 - 4096} --bs=4k --direct=1 "
            f"--ioengine=libaio --iodepth=64 --size=20g --number_ios={nblk} --output=/dev/null")
    try:
        for i in range(6):
            e_i = era.era()
            sh(mark)
            era.msg("take_metadata_snap")
            era.suspend()
            rc, dump, derr = sh(f"era_dump {meta}", check=False)
            era.resume()
            eras_in_dump = sorted(int(x) for x in re.findall(r'<writeset era\s*=\s*"(\d+)"', dump))
            st_held = era.status()
            rci, xml, ierr = sh(f"era_invalidate --metadata-snapshot --written-since {e_i} {meta}", check=False)
            era.msg("drop_metadata_snap")
            s = parse_invalidate(xml) if rci == 0 else set()
            hw = max(hw, st_held["meta_used"])
            out.append({"i": i, "boundary": e_i, "marked_since_boundary": len(s), "expected": nblk,
                        "writeset_for_boundary_in_committed_metadata": (e_i in eras_in_dump) if rc == 0 else None,
                        "writeset_eras_in_dump": eras_in_dump[-4:], "era_dump_rc": rc,
                        "era_invalidate_rc": rci, "era_invalidate_err": ierr.strip()[-150:],
                        "meta_used_with_snap_held": st_held["meta_used"]})
            log(out[-1])
        sh(mark)
        era.msg("take_metadata_snap")
        burst = []
        for _ in range(20):
            sh(mark.replace(f"--number_ios={nblk}", f"--number_ios={nblk // 20}"))
            era.msg("checkpoint")
            burst.append(era.status()["meta_used"])
        hw = max(hw, max(burst))
        era.msg("drop_metadata_snap")
        time.sleep(5)
        st = era.status()
        return {"rapid_checkpoints_20g_64k": out, "burst_meta_used_with_snap_held": burst,
                "meta_high_water_blocks": hw, "meta_used_after_idle": st["meta_used"], "meta_total": st["meta_total"]}
    finally:
        era.remove()
        sh("dmsetup remove era24z")
        if not meta_dev:
            p.remove("m")


# ---------------------------------------------------------------- Q5: pool accounting
def q5(args):
    k_caps = int(args[0]) if args else 2
    res = {"K": k_caps}
    ndisk, disk_mib, base_mib = 4, 3072, 1024
    p = Pool("q5", 24, 20)
    eras, procs = [], []
    caps_in_flight = {}
    try:
        base = p.thin("base", base_mib)
        sh(f"dd if=/dev/urandom of={base} bs=4M count={base_mib // 4} oflag=direct status=none")
        chunk = 64 * 1024
        for i in range(ndisk):
            p.snap("base", f"d{i}")
            sh(f"lvextend -q {p.D} -L {disk_mib}m {p.vg}/d{i}")
            sh(f"dd if=/dev/urandom of={p.path(f'd{i}')} bs=4M count={disk_mib // 4} oflag=direct status=none")
            meta = p.thin(f"d{i}_era", 16)
            eras.append(Era(f"era24q5_{i}", meta, p.path(f"d{i}"), 2048))
        st0 = p.status()
        bound_static = (base_mib + ndisk * disk_mib + ndisk * 16) * MiB // chunk
        res["start"] = {**st0, "bound_without_captures_chunks": bound_static}
        # writers: full rewrites with straddling writes and discards, forever
        for i, e in enumerate(eras):
            procs.append(subprocess.Popen(
                f"fio --name=rw{i} --filename={e.dev} --rw=randwrite --bsrange=4k-1536k --ba=4k --direct=1 "
                f"--ioengine=io_uring --iodepth=16 --rate=80m --time_based --runtime=36000 --output=/dev/null", shell=True,
                start_new_session=True))
            procs.append(spawn_writer(e.dev, disk_mib * MiB, MiB, 77 + i, 10 ** 9, "discard,punch,zeroout", f"{W}/q5.{i}.wlog", sleep_ms=5))
        samples = []
        held_roots = set()
        events_seen = {"captures_created": 0, "captures_removed": 0, "created_while_other_uploading": 0,
                       "removed_while_other_uploading": 0, "max_caps_at_once": 0}
        peak = 0
        violations = 0
        t_end = now() + 420
        cyc = 0
        last_save = {}
        while now() < t_end:
            # start captures round-robin, at most K at once; "upload" each for ~20 s by reading its changed set
            if len(caps_in_flight) < k_caps:
                i = cyc % ndisk
                cyc += 1
                if i not in caps_in_flight:
                    e = eras[i]
                    e.suspend()
                    events_seen["created_while_other_uploading"] += 1 if any(
                        r_.poll() is None for _, r_ in caps_in_flight.values()) else 0
                    events_seen["captures_created"] += 1
                    p.snap(f"d{i}", f"cap{i}")
                    e.resume()
                    rd = subprocess.Popen(f"fio --name=up{i} --filename={p.path(f'cap{i}')} --rw=read --bs=1M --direct=1 "
                                          f"--readonly --rate=40m --size={disk_mib}m --runtime=60 --output=/dev/null",
                                          shell=True, start_new_session=True)
                    caps_in_flight[i] = (now(), rd)
            for i, (t0, rd) in list(caps_in_flight.items()):
                if rd.poll() is not None:
                    p.remove(f"cap{i}")
                    del caps_in_flight[i]
                    events_seen["captures_removed"] += 1
                    events_seen["removed_while_other_uploading"] += 1 if any(
                        r_.poll() is None for _, r_ in caps_in_flight.values()) else 0
                    last_save[i] = now()
            st = p.status(noflush=True)
            bound = bound_static + len(caps_in_flight) * disk_mib * MiB // chunk
            # a capture removed between status reads: count the larger number of captures seen around the sample
            if st["data_used"] > bound:
                violations += 1
            peak = max(peak, st["data_used"])
            samples.append((round(now(), 2), st["data_used"], st["meta_used"], len(caps_in_flight)))
            held_roots.add(st["held_metadata_root"])
            events_seen["max_caps_at_once"] = max(events_seen["max_caps_at_once"], len(caps_in_flight))
            time.sleep(0.1)
        res["writers_alive_at_end"] = sum(1 for pr in procs if pr.poll() is None)
        res["writers_started"] = len(procs)
        res["note"] = "bound = sum of every thin LV's size, so it cannot be exceeded by construction; this shows peak and headroom"
        res["samples"] = len(samples)
        res["peak_data_chunks"] = peak
        res["bound_with_K_caps_chunks"] = bound_static + k_caps * disk_mib * MiB // chunk
        res["violations_vs_inflight_bound"] = violations
        res["peak_meta_blocks"] = max(s[2] for s in samples)
        res["thin_pool_held_metadata_roots_seen"] = sorted(held_roots)
        res["capture_events"] = events_seen
        res["peak_meta_bytes_per_used_chunk"] = round(max(s[2] * 4096 / max(s[1], 1) for s in samples), 2)
        res["meta_total_blocks"] = st0["meta_total"]
        res["pool_total_chunks"] = st0["data_total"]
        res["writer_errnos"] = [read_writer_log(f"{W}/q5.{i}.wlog", MiB)[2] for i in range(ndisk)]
        res["timeline_every_10s"] = samples[::100]
    finally:
        for pr in procs:
            kill_group(pr)
        for _, rd in caps_in_flight.values():
            kill_group(rd)
        for e in eras:
            sh(f"dmsetup remove {e.name}", check=False)
        p.destroy()
    return res


# ---------------------------------------------------------------- Q7: cost of a full save (tracker lost)
def disk_read_bytes(dev):
    bn = os.path.basename(os.path.realpath(dev))
    return int(open(f"/sys/block/{bn}/stat").read().split()[2]) * SECTOR


def q7(args):
    """A full save without thin_delta: read the capture and the base image slot by slot (1 MiB) and compare;
    slots that differ are uploaded. 20 GiB disk on a 12 GiB base image with 2 GiB of data; W GiB written
    at distinct random 1 MiB slots before the capture. Compared with an incremental save that reads only
    the changed slots (1 GiB). Reads of unmapped thin chunks cost no device I/O (zeros)."""
    res = {"rows": []}
    p = Pool("q7", 56, 48)
    try:
        base = p.thin("base", 12288)
        sh(f"dd if=/dev/urandom of={base} bs=4M count=512 oflag=direct status=none")
        res["loop_dio"] = p.dio
        for w_gib in (5, 15):
            lv = f"d{w_gib}"
            p.snap("base", lv)
            sh(f"lvextend -q {p.D} -L 20g {p.vg}/{lv}")
            rnd = random.Random(w_gib)
            written = rnd.sample(range(20 * 1024), w_gib * 1024)
            fdw = os.open(p.path(lv), os.O_RDWR | os.O_DIRECT)
            wb = aligned(MiB)
            wb[:] = os.urandom(MiB)
            for s_ in written:
                wb[0:8] = struct.pack("<Q", s_)  # every slot different from the base and from each other
                os.pwritev(fdw, [wb], s_ * MiB)
            os.fsync(fdw)
            os.close(fdw)
            p.snap(lv, f"{lv}c")
            cap = p.path(f"{lv}c")
            r0 = disk_read_bytes(p.loop)
            t0 = now()
            fdc = os.open(cap, os.O_RDONLY | os.O_DIRECT)
            fdb = os.open(base, os.O_RDONLY | os.O_DIRECT)
            bc, bb = aligned(8 * MiB), aligned(8 * MiB)
            zero = bytes(MiB)
            base_size = 12288 * MiB
            differ = 0
            off = 0
            size = 20 * GiB
            while off < size:
                os.preadv(fdc, [bc], off)
                if off < base_size:
                    os.preadv(fdb, [bb], off)
                for i in range(0, 8 * MiB, MiB):
                    other = memoryview(bb)[i:i + MiB] if off < base_size else zero
                    if memoryview(bc)[i:i + MiB] != other:
                        differ += 1
                off += 8 * MiB
            os.close(fdc)
            os.close(fdb)
            full_s = now() - t0
            full_read = disk_read_bytes(p.loop) - r0
            # incremental: read 1 GiB of changed slots (random distinct 1 MiB slots)
            slots = rnd.sample(written, 1024)
            r0 = disk_read_bytes(p.loop)
            t0 = now()
            fdc = os.open(cap, os.O_RDONLY | os.O_DIRECT)
            b1 = aligned(MiB)
            for s_ in slots:
                os.preadv(fdc, [b1], s_ * MiB)
            os.close(fdc)
            inc_s = now() - t0
            inc_read = disk_read_bytes(p.loop) - r0
            res["rows"].append({"written_gib": w_gib, "full_compare_s": round(full_s, 1),
                                "full_read_MiBs": round(full_read / MiB / max(full_s, 1e-9), 1),
                                "full_bytes_read_GiB": round(full_read / GiB, 2),
                                "full_slots_to_upload": differ, "full_upload_GiB": round(differ / 1024, 2),
                                "incremental_1GiB_read_s": round(inc_s, 1),
                                "incremental_bytes_read_GiB": round(inc_read / GiB, 2)})
            log(res["rows"][-1])
            p.remove(f"{lv}c")
            p.remove(lv)
    finally:
        p.destroy()
    return res


# ---------------------------------------------------------------- Q8: stale sharing after a capture is removed
def q8(args):
    """dm-thin decides "shared" by time (a mapping older than the device's last snapshot), not by reference
    count, so after a capture is removed the first write to each older chunk still copies it: a new chunk is
    allocated and the old one freed. A freed chunk counts as free at once but cannot be allocated before the
    next pool commit (sm_disk_new_block needs it free in the committed map too). With little committed free
    space, a burst of such copies inside one commit window can exhaust it while the pool still reports free
    chunks. Measured: free space left H, a 2 GiB disk fully written, capture created and removed, then a burst
    of first writes to N distinct old chunks with no flush. Records pool mode, kernel log, writer errors and
    latency, for H < N and H > N."""
    res = {"rows": []}
    pairs = [tuple(map(int, x.split(":"))) for x in args[0].split(",")] if args else [(64, 8192), (1024, 8192)]
    for h_mib, n_chunks in pairs:
        p = Pool(f"q8h{h_mib}", 8, 5)
        try:
            disk = p.thin("disk", 2048)
            sh(f"dd if=/dev/urandom of={disk} bs=4M count=512 oflag=direct status=none")
            st = p.status()
            chunk_mib = 0.0625
            free_mib = (st["data_total"] - st["data_used"]) * chunk_mib
            filler_mib = int(free_mib - h_mib)
            fill = p.thin("fill", filler_mib)
            sh(f"dd if=/dev/zero of={fill} bs=4M count={filler_mib // 4} oflag=direct status=none")
            p.status()  # commits
            st0 = p.status(noflush=True)
            p.snap("disk", "cap")
            p.remove("cap")  # the pool message commits
            st1 = p.status(noflush=True)
            with open("/dev/kmsg", "w") as f:
                f.write(f"era24-marker q8 h={h_mib}\n")
            # first writes to n distinct old chunks, 4 KiB each, no flush, QD32
            t_b = now()
            rc, out, err = sh(f"fio --output-format=json --name=b --filename={disk} --rw=randwrite --bs=4k --iodepth=32 "
                              f"--direct=1 --ioengine=libaio --size=2g --blockalign=64k --number_ios={n_chunks} "
                              f"--continue_on_error=all --lat_percentiles=1 --percentile_list=50:99:100", check=False)
            burst_s = now() - t_b
            try:
                jw = json.loads(out[out.index("{"):])["jobs"][0]
                lat = jw["write"]["lat_ns"]
                r = {"rc": rc, "burst_s": round(burst_s, 2), "ios": jw["write"]["total_ios"], "error": jw.get("error"),
                     "total_err": jw.get("total_err"), "lat_max_ms": round(lat["max"] / 1e6, 1),
                     "lat_p50_us": round(lat.get("percentile", {}).get("50.000000", 0) / 1000, 1),
                     "lat_p99_ms": round(lat.get("percentile", {}).get("99.000000", 0) / 1e6, 2)}
            except (ValueError, KeyError) as ex:
                r = {"rc": rc, "parse_error": str(ex), "stderr": err[-300:]}
            st2 = p.status(noflush=True)
            stat_full = sh(f"dmsetup status --noflush {p.tpool}").strip()
            lines = sh("dmesg").splitlines()
            idx = [i for i, l in enumerate(lines) if f"era24-marker q8 h={h_mib}" in l]
            klog = [l for l in lines[idx[-1] + 1:] if "thin" in l.lower() or "device-mapper" in l][:8] if idx else []
            time.sleep(2)
            st3 = p.status(noflush=True)
            res["rows"].append({"headroom_mib": h_mib, "headroom_chunks": int(h_mib / chunk_mib),
                                "burst_chunks": n_chunks, "free_before": st0["data_total"] - st0["data_used"],
                                "free_after_capture_removed": st1["data_total"] - st1["data_used"],
                                "free_after_burst": st2["data_total"] - st2["data_used"],
                                "free_2s_later": st3["data_total"] - st3["data_used"],
                                "pool_status_after_burst": stat_full, "kernel_log": klog, "writer": r})
            log(res["rows"][-1])
        finally:
            p.destroy()
    return res


def cleanup(_):
    for n in sh("dmsetup ls", check=False)[1].split("\n"):
        n = n.split("\t")[0].strip()
        if n.startswith("era24") and "_vg" not in n:
            sh(f"dmsetup remove --force {n}", check=False)
    for l in sh("losetup -a", check=False)[1].splitlines():
        if W in l:
            dev = l.split(":")[0]
            vg = sh(f"pvs --noheadings -o vg_name --devices {dev} {dev}", check=False)[1].strip()
            if vg.startswith("era24"):
                sh(f"vgchange -an --devices {dev} {vg}", check=False)
                sh(f"vgremove -ff --devices {dev} {vg}", check=False)
            sh(f"losetup -d {dev}", check=False)
    return {"dm_left": [x for x in sh("dmsetup ls", check=False)[1].split("\n") if "era24" in x],
            "loops_left": [x for x in sh("losetup -a", check=False)[1].splitlines() if W in x]}


if __name__ == "__main__":
    cmd, rest = sys.argv[1], sys.argv[2:]
    if cmd == "writer":
        writer_main(rest)
        sys.exit(0)
    if cmd == "fschurn":
        fschurn_main(rest)
        sys.exit(0)
    fn = {"q1": q1, "q2": q2, "q3k": q3_kills, "q3p": q3_powerloss, "q4": q4, "q4s": lambda a: q4_scale(a[0] if a else None),
          "q5": q5, "q7": q7, "q8": q8, "cleanup": cleanup}[cmd]
    t0 = now()
    out = fn(rest)
    print(json.dumps({"cmd": cmd, "args": rest, "elapsed_s": round(now() - t0, 1), "result": out}, indent=1, default=str))
