#!/usr/bin/env python3
"""exp42 G1: pre-copy saves end to end: real Cloud Hypervisor guests on real LVs, the stored format of ADR 0024 (1 MiB slots, the real
PackUploader, manifest, verify_upload) into RustFS. Lab host only, as root. LVs exp42_* in $EXP42_VG, files in /var/tmp/exp42,
pids in /run/exp42. Builds nothing but the C parts; the uploader (exp42_save) and rustfs are in $EXP42_BIN.
  run <config.json>    one JSON document on stdout, progress on stderr. A config: {"disks":1,"gib":20,"file_mib":12288,"win_mib":12288,"iops":300,
      "mix":0,"mibs":100,"ram_mib":2048,"vcpus":2,"savers":1,"saves":60,"gap_s":0,"secs":0,"due_s":0,"mode":"perf|verify|faults","every":0,"how":0,
      "upload_mibs":0,"limit":0}
  clean"""
import ctypes
import fcntl
import heapq
import json
import os
import random
import shutil
import signal
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
VG = os.environ.get("EXP42_VG", "x27vg")
BIN = os.environ.get("EXP42_BIN", "/tmp")
W = "/var/tmp/exp42"
RUN = "/run/exp42"
MiB, GiB = 1 << 20, 1 << 30
GRAN, PER = 65536, 16
PV = None
LVOPT = ["--config", "backup { backup = 0 archive = 0 } activation { monitoring = 0 }"]
RULES = "/run/udev/rules.d/59-exp42.rules"
now = time.monotonic


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, file=sys.stderr, flush=True)


def sh(c, check=True):
    p = subprocess.run(c, shell=isinstance(c, str), capture_output=True, text=True)
    if check and p.returncode:
        raise RuntimeError(f"{c}: {p.stderr[-400:]}")
    return p.stdout.strip()


class DiskC(ctypes.Structure):
    _fields_ = [("lv_uuid", ctypes.c_char * 80), ("twin_uuid", ctypes.c_char * 80), ("lv_table", ctypes.c_char * 512), ("twin_table", ctypes.c_char * 512),
                ("twin_fd", ctypes.c_int), ("stg_fd", ctypes.c_int), ("stat_fd", ctypes.c_int), ("prog_fd", ctypes.c_int), ("link_pin_fd", ctypes.c_int), ("pad0", ctypes.c_int),
                ("live0", ctypes.c_void_p), ("live1", ctypes.c_void_p), ("since", ctypes.c_void_p), ("gen", ctypes.c_void_p), ("entry", ctypes.c_void_p), ("ctl", ctypes.c_void_p),
                ("words", ctypes.c_uint64), ("nbits", ctypes.c_uint64), ("slots", ctypes.c_uint64), ("stat0", ctypes.c_uint64), ("misses0", ctypes.c_uint64), ("entry_val", ctypes.c_uint64),
                ("map_ids", ctypes.c_uint64 * 3), ("prog_id", ctypes.c_uint32), ("link_id", ctypes.c_uint32), ("last_end", ctypes.c_uint64), ("marks0", ctypes.c_uint64), ("sect0", ctypes.c_uint64), ("dev0", ctypes.c_long), ("have", ctypes.c_void_p),
                ("gran", ctypes.c_uint64), ("per_slot", ctypes.c_uint64)]


class ReqC(ctypes.Structure):
    _fields_ = [("first", ctypes.c_int), ("allow_final", ctypes.c_int), ("force_overrun", ctypes.c_int), ("oracle", ctypes.c_int),
                ("budget_bytes", ctypes.c_uint64), ("coop_ns", ctypes.c_uint64), ("hard_ns", ctypes.c_uint64), ("drain_ms", ctypes.c_int), ("threads", ctypes.c_int),
                ("out", ctypes.c_void_p), ("hash_out", ctypes.c_void_p)]


class ResC(ctypes.Structure):
    _fields_ = [("status", ctypes.c_int), ("err", ctypes.c_int), ("why", ctypes.c_int),
                ("blocks", ctypes.c_uint64), ("new_slots", ctypes.c_uint64), ("copy_bytes", ctypes.c_uint64), ("t_start", ctypes.c_uint64), ("t_suspended", ctypes.c_uint64),
                ("t_taken", ctypes.c_uint64), ("t_checked", ctypes.c_uint64), ("t_copied", ctypes.c_uint64), ("t_resumed", ctypes.c_uint64),
                ("conserved", ctypes.c_long), ("misses", ctypes.c_uint64)]


ROUND, FINAL, SUSPEND_FAILED, UNTRUSTED_PRE, OVERRUN, HARD, TAKEN, UNTRUSTED_POST, COPY_ERR, ENTRY_BUSY, RESUME_FAILED, ALREADY, TOO_LONG = range(1, 14)
NAMES = {ROUND: "round", FINAL: "final", SUSPEND_FAILED: "suspend_failed", UNTRUSTED_PRE: "untrusted_pre", OVERRUN: "overrun", HARD: "hard_deadline", TAKEN: "taken_over", UNTRUSTED_POST: "untrusted_post", COPY_ERR: "copy_error", ENTRY_BUSY: "entry_busy", RESUME_FAILED: "resume_failed", ALREADY: "already_suspended", TOO_LONG: "too_long"}
lib = None


def build():
    global lib
    os.makedirs(W, exist_ok=True)
    os.makedirs(RUN, exist_ok=True)
    sh(f"gcc -O2 -shared -fPIC -pthread -o {W}/libx33.so {HERE}/exp42_lib.c")
    sh(f"gcc -O2 -static -pthread -o {W}/exp41d_poll {HERE}/exp41d_poll.c")
    sh(f"gcc -O2 -static -pthread -o {W}/init {HERE}/exp42_guest.c")
    if subprocess.run("command -v clang", shell=True, capture_output=True).returncode == 0:
        sh(f"clang -O2 -g -target bpf -mcpu=v3 -c {HERE}/exp42_mark.bpf.c -o {W}/exp42_mark.bpf.o")
    else:
        sh(f"cp {BIN}/exp42_mark.bpf.o {W}/exp42_mark.bpf.o")
    r = f"{W}/root"
    sh(f"rm -rf '{W}/root'; mkdir -p {r}; cp {W}/init {r}/init; cd {r} && find . | cpio -o -H newc 2>/dev/null | gzip -1 > {W}/initrd.gz")
    lib = ctypes.CDLL(f"{W}/libx33.so", use_errno=True)
    lib.x33_sectors.restype = ctypes.c_long
    lib.x33_hash.argtypes = [ctypes.c_int, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_void_p]
    assert lib.x33_sizeof_disk() == ctypes.sizeof(DiskC), (lib.x33_sizeof_disk(), ctypes.sizeof(DiskC))
    assert lib.x33_start(24) == 0


def vg_uuid():
    return sh(f"vgs --noheadings -o vg_uuid {VG}").replace("-", "").strip()


def started(p):
    """remembers a child process: clean kills exactly these, and only while they are still the same program"""
    with open(f"{RUN}/pids", "a") as f:
        f.write(f"{p.pid} {open(f'/proc/{p.pid}/stat').read().rsplit(')', 1)[1].split()[19]}\n")
    return p


class Uploader:
    """exp42_save, one request per line; answers come in any order"""

    def __init__(self, port, ak, sk):
        env = dict(os.environ, CTRL_ENDPOINT=f"http://127.0.0.1:{port}", CTRL_REGION="us-east-1", CTRL_ACCESS_KEY=ak, CTRL_SECRET_KEY=sk, EXP42_BUCKET="exp42")
        self.p = started(subprocess.Popen([f"{BIN}/exp42_save"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env))
        self.n, self.waiting, self.lock = 0, {}, threading.Lock()
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        for line in self.p.stdout:
            a = json.loads(line)
            with self.lock:
                ev, box = self.waiting.pop(a["id"])
            box.append(a)
            ev.set()
        with self.lock:
            for ev, box in self.waiting.values():
                box.append({"ok": False, "error": "the uploader ended"})
                ev.set()
            self.waiting.clear()

    def call(self, timeout=600, **kw):
        ev, box = threading.Event(), []
        with self.lock:
            self.n += 1
            kw["id"] = self.n
            self.waiting[self.n] = (ev, box)
            self.p.stdin.write(json.dumps(kw) + "\n")
            self.p.stdin.flush()
        if not ev.wait(timeout):
            return {"ok": False, "error": "timeout"}
        return box[0]


def rustfs(port=9123):
    import secrets
    ak, sk = "exp42key", secrets.token_hex(16)
    d = f"{W}/rustfs"
    os.makedirs(d, exist_ok=True)
    env = dict(os.environ, RUSTFS_ACCESS_KEY=ak, RUSTFS_SECRET_KEY=sk, RUSTFS_ADDRESS=f"127.0.0.1:{port}")
    p = started(subprocess.Popen([f"{BIN}/rustfs", d], env=env, stdout=open(f"{W}/rustfs.log", "ab"), stderr=subprocess.STDOUT))
    import boto3
    from botocore.config import Config
    c = boto3.client("s3", endpoint_url=f"http://127.0.0.1:{port}", region_name="us-east-1", aws_access_key_id=ak, aws_secret_access_key=sk, config=Config(signature_version="s3v4", s3={"addressing_style": "path"}))
    for _ in range(100):
        try:
            c.create_bucket(Bucket="exp42")
            break
        except Exception:
            time.sleep(0.2)
    return p, port, ak, sk


class Disk:
    def __init__(self, i, cfg, marker):
        self.i, self.cfg, self.name = i, cfg, f"exp42_d{i}"
        self.size = cfg["gib"] * GiB
        self.nbits, self.slots = self.size // GRAN, self.size // MiB
        self.lock = threading.Lock()       # cut, commit and dropping the marks
        self.save_lock = threading.Lock()  # one save of a disk at a time
        self.cutseq = self.head_seq = 0
        self.marker = marker
        self.have = (ctypes.c_uint8 * self.slots)()
        self.refresh_from_base = True
        sh(["lvcreate", "-q", "-y", "-Wn", "-Zn", *LVOPT, "-L", f"{cfg['gib']}g", "-n", self.name, VG])
        self.path = f"/dev/{VG}/{self.name}"
        sh(f"blkdiscard -f {self.path}", check=False)
        self.prepare()
        self.vm = None
        info = sh(["dmsetup", "table", f"{VG}-{self.name}"]).split()
        assert info[2] == "linear", info
        self.twin = f"exp42_t{i}"
        sh(["dmsetup", "create", "-r", self.twin, "--uuid", f"LVM-{'T' * 32}{i:032d}", "--table", sh(["dmsetup", "table", f"{VG}-{self.name}"])])
        self.twin_path = f"/dev/mapper/{self.twin}"
        st = os.stat(self.path)
        self.minor = os.minor(st.st_rdev)
        d = self.c = DiskC()
        d.lv_uuid = sh(["dmsetup", "info", "-c", "--noheadings", "-o", "uuid", f"{VG}-{self.name}"]).encode()
        d.twin_uuid = sh(["dmsetup", "info", "-c", "--noheadings", "-o", "uuid", self.twin]).encode()
        d.twin_fd = os.open(self.twin_path, os.O_RDONLY | os.O_DIRECT)
        d.stat_fd = os.open(f"/sys/block/dm-{self.minor}/stat", os.O_RDONLY)
        d.words = (self.nbits + 63) // 64
        d.nbits, d.slots, d.gran, d.per_slot = self.nbits, self.slots, GRAN, PER
        d.have = ctypes.addressof(self.have)
        buf = ctypes.create_string_buffer(512)
        assert lib.x33_table(d.lv_uuid, buf, 512) > 0
        d.lv_table = buf.value
        assert lib.x33_table(d.twin_uuid, buf, 512) > 0
        d.twin_table = buf.value
        if marker:
            self.on = marker.attach(i, os.major(st.st_rdev), self.minor, 7, self.nbits)
            d.live0, d.live1, d.since = marker.bits_at(i, 0), marker.bits_at(i, 1), marker.bits_at(i, 2)
            ctl = marker.ctl_at(i)
            d.gen, d.ctl = ctl, ctl
            d.entry, d.entry_val = marker.dev_at(self.minor), self.on
            d.prog_fd, d.link_pin_fd = marker.progfd, _link_fd
            misses, pid, ids = ctypes.c_uint64(), ctypes.c_uint32(), (ctypes.c_uint32 * 16)()
            assert lib.x33_misses(marker.progfd, ctypes.byref(misses), ctypes.byref(pid), ids) >= 3
            d.misses0, d.prog_id, d.link_id = misses.value, marker.prog_id, marker.link_id
            d.map_ids[:] = marker.map_ids
            d.stat0 = lib.x33_sectors(d.stat_fd)
        self.out = (ctypes.c_uint64 * (d.words + 1))()
        self.extra = (ctypes.c_uint8 * self.slots)()
        self.rate = 1.5e9

    def prepare(self):
        """ext4 with the writer's file of random and compressible data in it, written before the VM and before the marker is attached"""
        sh(f"mkfs.ext4 -q -F -E nodiscard {self.path}")
        m = f"{W}/mnt{self.i}"
        os.makedirs(m, exist_ok=True)
        sh(f"mount {self.path} {m}")
        r = random.Random(self.i + 1)
        # half of the 4 KiB blocks incompressible, half about 3x
        block = b"".join(os.urandom(4096) if k % 2 else os.urandom(1344) + bytes([97 + r.randrange(8)]) * 2752 for k in range(256))
        with open(f"{m}/data", "wb", buffering=0) as f:
            for _ in range(self.cfg["file_mib"]):
                f.write(block)
            os.fsync(f.fileno())
        open(f"{m}/log", "wb").close()
        sh(f"umount {m}")

    def start_vm(self):
        self.vm_t0 = now()
        c = self.cfg
        self.console = f"{W}/console{self.i}.log"
        if os.path.exists(self.console):
            os.unlink(self.console)
        a = ["cloud-hypervisor", "--kernel", os.environ.get("EXP42_VMLINUZ", f"/boot/vmlinuz-{os.uname().release}"), "--initramfs", f"{W}/initrd.gz",
             "--cmdline", f"console=ttyS0 quiet loglevel=3 panic=1 rdinit=/init x.iops={c['iops']} x.win={c['win_mib']} x.mix={c['mix']} x.mibs={c['mibs']} x.seed={self.i + 1}",
             "--cpus", f"boot={c['vcpus']}", "--memory", f"size={c['ram_mib']}M", "--serial", f"file={self.console}", "--console", "off", "--api-socket", f"{RUN}/ch{self.i}.sock"]
        disk = f"path={self.path},direct=on,sparse=off,image_type=raw"
        if c["limit"]:
            a += ["--rate-limit-group", "id=disks,bw_size=157286400,bw_refill_time=1000,ops_size=3000,ops_refill_time=1000"]
            disk += ",rate_limit_group=disks"
        self.vm = started(subprocess.Popen(a + ["--disk", disk], stdout=open(f"{W}/ch{self.i}.log", "wb"), stderr=subprocess.STDOUT))

    def stop_vm(self):
        if self.vm:
            self.vm.kill()
            self.vm.wait()
            self.vm = None
            sock = f"{RUN}/ch{self.i}.sock"
            if os.path.exists(sock):
                os.unlink(sock)

    def lines(self, start):
        out, self.bad_lines = [], 0
        with open(self.console, errors="replace") as f:
            f.seek(start)
            for x in f.read().split("\n"):
                if "@{" in x:
                    try:
                        out.append(json.loads(x[x.index("@{") + 1:]))
                    except ValueError:
                        self.bad_lines += 1
        return out

    def destroy(self):
        self.stop_vm()
        if self.marker:
            self.marker.detach(self.minor)
        for fd in (self.c.twin_fd, self.c.stat_fd):
            os.close(fd)
        sh(f"dmsetup remove --retry {self.twin}", check=False)
        sh(["lvremove", "-q", "-f", *LVOPT, f"{VG}/{self.name}"], check=False)


_link_fd = None


def slots_of(out, nbits):
    raw = bytes(out)
    s = set()
    for k in range(0, (nbits + 63) // 64):
        v = int.from_bytes(raw[k * 8:k * 8 + 8], "little")
        while v:
            lo = v & -v
            s.add((k * 64 + lo.bit_length() - 1) // PER)
            v &= v - 1
    return s


class Save:
    def __init__(self, d, saver, up, req_kw, cfg):
        self.d, self.saver, self.up, self.kw, self.cfg = d, saver, up, req_kw, cfg
        self.rec = {"disk": d.i, "saver": saver.k, "cuts": [], "outcome": None}

    def cut(self, first, allow_final, oracle=0, force=0, budget=None):
        d, r = self.d, ResC()
        q = ReqC(first=first, allow_final=allow_final, force_overrun=force, oracle=oracle, budget_bytes=int(d.rate * 0.015) if budget is None else budget,
                 coop_ns=250_000_000, hard_ns=1_000_000_000, drain_ms=1000, threads=16, out=ctypes.addressof(d.out), hash_out=ctypes.addressof(self.saver.hash) if oracle else 0)
        with d.lock:
            d.cutseq += 1
            st = lib.x33_cut(ctypes.byref(d.c), ctypes.byref(q), ctypes.byref(r))
        c = {"status": NAMES[st], "blocks": r.blocks, "new_slots": r.new_slots, "copy_kib": r.copy_bytes >> 10, "why": r.why, "err": r.err, "conserved": r.conserved, "misses": r.misses}
        if r.t_suspended:
            c["drain_ms"] = round((r.t_suspended - r.t_start) / 1e6, 2)
            c["closed_ms"] = round((r.t_resumed - r.t_start) / 1e6, 2)
            c["check_ms"] = round((r.t_checked - r.t_taken) / 1e6, 2)
            c["copy_ms"] = round((r.t_copied - r.t_checked) / 1e6, 2) if r.t_copied else None
            c["end"] = now()
        if st == SUSPEND_FAILED:
            c["closed_ms"] = round((r.t_resumed - r.t_start) / 1e6, 2) if r.t_resumed else None
        self.rec["cuts"].append(c)
        return st

    def run(self, t_due):
        d, rec = self.d, self.rec
        rec["queue_delay_s"] = round(max(0.0, now() - t_due), 2)
        t0 = now()
        rec["t0"] = t0
        while lib.x33_busy(d.c.stg_fd) if d.c.stg_fd else False:  # quarantine of a staging a late thread may write
            time.sleep(0.05)
        ctypes.memset(d.have, 0, ctypes.sizeof(d.have))
        ctypes.memset(d.extra, 0, ctypes.sizeof(d.extra))
        touched, extra = set(), {"req": [], "opt": []}
        try:
            return self.go(t0, touched, extra)
        finally:
            rec["total_s"] = round(now() - t0, 2)

    def go(self, t0, touched, extra):
        d, rec, cfg = self.d, self.rec, self.cfg
        rec["rounds"] = 0
        st = self.cut(1, 0)
        if st != ROUND:
            rec["outcome"] = NAMES[st]
            return rec
        if rec["cuts"][0]["blocks"] == 0:
            rec["outcome"] = "empty"
            return rec
        touched |= slots_of(d.out, d.nbits)
        a = self.up.call(op="plan", disk=d.name, touched=sorted(touched))
        if not a["ok"]:
            rec["outcome"] = "plan_error"
            rec["error"] = a["error"]
            return rec
        extra["req"], extra["opt"] = a["extra_required"], a["extra_optional"]
        rec["planned_fold"], rec["planned_dead"] = len(extra["req"]), len(extra["opt"])
        for s in extra["req"] + extra["opt"]:
            d.extra[s] = 1
        self.copy(extra=True)
        for rnd in range(1, 13):
            if now() - t0 > 180:
                rec["outcome"] = "precopy_timeout"
                return rec
            rec["rounds"] = rnd
            oracle = 1 if self.cfg["mode"] in ("verify", "faults") and self.kw.get("oracle") else 0
            force = 1 if self.kw.get("force_overrun") and not rec.get("forced") else 0
            st = self.cut(0, 1, oracle=oracle, force=force, budget=1 << 40 if force else None)
            if st == OVERRUN and force:
                rec["forced"] = True
            if st in (ROUND, OVERRUN):
                touched |= slots_of(d.out, d.nbits)
                if st == OVERRUN:
                    d.rate = max(5e7, d.rate * 0.5)
                self.copy()
                continue
            if st != FINAL:
                rec["outcome"] = NAMES[st]
                return rec
            touched |= slots_of(d.out, d.nbits)
            break
        else:
            rec["outcome"] = "not_converged"
            return rec
        rec["final_cut_mono"] = now()
        boundary = d.cutseq
        rec["precopy_s"] = round(now() - t0, 2)
        optional = [s for s in extra["opt"] if s not in touched]
        required = sorted(touched | set(extra["req"]))
        if self.kw.get("abort_after_cut"):
            rec["outcome"] = "forced_abort"
            return rec
        os.fsync(d.c.stg_fd)
        if shutil.disk_usage(W).free < 200 * GiB:
            rec["outcome"], rec["error"] = "invalid", "less than 200 GiB free on the root drive"
            return rec
        t1 = now()
        a = self.up.call(op="upload", disk=d.name, view=self.saver.path, slots=d.slots, required=required, optional=optional, mibs=self.kw.get("mibs", cfg["upload_mibs"]), timeout=540)
        fl = os.open(self.saver.path, os.O_RDONLY)
        try:
            fcntl.ioctl(fl, 0x1261)  # BLKFLSBUF: the uploader read it through the page cache
        finally:
            os.close(fl)
        rec["upload_s"] = round(now() - t1, 2)
        if shutil.disk_usage(W).free < 200 * GiB:
            rec["outcome"], rec["error"] = "invalid", "less than 200 GiB free on the root drive"
            return rec
        if not a["ok"]:
            rec["outcome"], rec["error"] = "upload_error", a.get("error")
            return rec
        rec["stored_mib"], rec["required_slots"], rec["packs"], rec["folded_slots"], rec["dead_slots"] = a["stored_mib"], len(required), a["packs"], len(extra["req"]), a["optional_done"]
        fault = self.kw.get("fault")
        if fault == "late":  # a cut of a later save comes before this save's commit
            self.cut(0, 0)
        with d.lock:
            if fault == "refuse":
                self.up.call(op="forget", disk=d.name)
                rec["outcome"] = "refused_by_control"
                return rec
            if boundary != d.cutseq:
                self.up.call(op="forget", disk=d.name)
                rec["outcome"] = "stale_commit_refused"
                return rec
            if not self.up.call(op="commit", disk=d.name, expect=d.head_seq)["ok"]:
                rec["outcome"] = "commit_error"
                return rec
            d.head_seq += 1
            with open(f"{W}/head{d.i}.tmp", "w") as f:
                json.dump({"disk": d.name, "head": d.head_seq, "pack": a["pack"]}, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(f"{W}/head{d.i}.tmp", f"{W}/head{d.i}.json")
            dfd = os.open(W, os.O_RDONLY)
            os.fsync(dfd)
            os.close(dfd)
            if fault == "lost_ack":  # whether it was committed is not known: everything is compared again
                lib.x33_all_marked(ctypes.byref(d.c))
                rec["outcome"] = "committed_unknown"
            else:
                lib.x33_drop_since(ctypes.byref(d.c))
                rec["outcome"] = "committed"
            rec["committed_mono"] = now()
        if cfg.get("gc", 1):
            self.up.call(op="gc", disk=d.name)
        return rec

    def copy(self, extra=False):
        d = self.d
        b, s = ctypes.c_uint64(), ctypes.c_double()
        t = now()
        e = lib.x33_copy_set(ctypes.byref(d.c), ctypes.byref(d.out), ctypes.byref(d.extra) if extra else None, 16, ctypes.c_double(self.cfg["copy_mibs"]), ctypes.byref(b), ctypes.byref(s))
        if e:
            raise OSError(e, "copy")
        self.rec.setdefault("copied_mib", 0)
        self.rec["copied_mib"] += b.value >> 20
        if b.value > 32 * MiB and s.value > 0.01:
            d.rate = 0.5 * d.rate + 0.5 * b.value / s.value
        self.rec["cuts"][-1]["copy_after_s"] = round(now() - t, 3)


class Saver:
    def __init__(self, k, gib, slots):
        self.k = k
        self.name = f"exp42_s{k}"
        sh(["lvcreate", "-q", "-y", "-Wn", "-Zn", *LVOPT, "-L", f"{gib}g", "-n", self.name, VG])
        self.path = f"/dev/{VG}/{self.name}"
        self.fd = os.open(self.path, os.O_RDWR | os.O_DIRECT)
        self.hash = (ctypes.c_uint64 * (slots * PER))() if slots else None


def percentiles(v):
    v = sorted(v)
    return {"n": len(v), "p50": v[len(v) // 2], "p99": v[min(len(v) - 1, int(len(v) * 0.99))], "max": v[-1]} if v else {"n": 0}


def run(cfg):
    global PV, _link_fd
    cfg = {"mode": "perf", "savers": 1, "saves": 60, "gap_s": 0, "secs": 0, "due_s": 0, "upload_mibs": 0, "copy_mibs": 0, "mix": 0, "mibs": 100, "every": 0, "how": 0, "ram_mib": 512, "vcpus": 1, "limit": 0, "gc": 1, **cfg}
    import exp42_bpf
    build()
    os.makedirs(os.path.dirname(RULES), exist_ok=True)
    os.makedirs("/run/exp41", exist_ok=True)
    open(RULES, "w").write('SUBSYSTEM=="block", ENV{DM_NAME}=="exp42_*|%s-exp42_*", ENV{DM_UDEV_DISABLE_DISK_RULES_FLAG}="1", ENV{DM_UDEV_DISABLE_OTHER_RULES_FLAG}="1", ENV{UDEV_DISABLE_PERSISTENT_STORAGE_BLKID_FLAG}="1", OPTIONS:="nowatch"\n' % VG.replace("-", "--"))
    sh("udevadm control --reload")
    # exp42 lives on the second drive; what is stored goes to RustFS on the root drive
    out = {"config": cfg, "host": {"kernel": os.uname().release, "cpus": os.cpu_count()}}
    words = (cfg["gib"] * GiB // GRAN + 63) // 64
    words = (words + 511) // 512 * 512  # whole pages
    disks, savers, procs = [], [], []
    marker = None
    try:
        p, port, ak, sk = rustfs()
        procs.append(p)
        up = Uploader(port, ak, sk)
        procs.append(up.p)
        marker = exp42_bpf.Marker(words, f"{W}/exp42_mark.bpf.o")
        _link_fd = exp42_bpf.L.bpf_link__fd(marker.link)
        for i in range(cfg["disks"]):
            disks.append(Disk(i, cfg, marker))
            log("prepared", i)
        for k in range(cfg["savers"]):
            s = Saver(k, cfg["gib"], disks[0].slots if cfg["mode"] != "perf" else 0)
            savers.append(s)
        helper = None
        if cfg["mode"] == "perf":
            if os.path.exists(f"{W}/helper.log"):
                os.unlink(f"{W}/helper.log")
            helper = started(subprocess.Popen([f"{W}/exp41d_poll", "250", "1000", "10", "LVM-" + vg_uuid(), f"{VG.replace('-', '--')}-exp42_d*"], stderr=open(f"{W}/helper.log", "ab")))
            procs.append(helper)
            time.sleep(0.5)
            assert helper.poll() is None, f"helper ended: {helper.poll()}"
            for _ in range(30):  # it must watch our disks
                if f"watching - {len(disks)}\n" in open(f"{W}/helper.log").read():
                    break
                time.sleep(0.2)
            else:
                raise RuntimeError("the poller does not watch the disks: " + open(f"{W}/helper.log").read()[-200:])
        for d in disks:
            lib.x33_all_marked(ctypes.byref(d.c))
        saves, stop = [], threading.Event()

        def attempt(s, d, due, **kw):
            with d.save_lock:
                return attempt_locked(s, d, due, **kw)

        def attempt_locked(s, d, due, **kw):
            sv = Save(d, s, up, kw, cfg)
            d.c.stg_fd = s.fd
            try:
                sv.run(due)
            except Exception as e:  # noqa: BLE001
                sv.rec["outcome"], sv.rec["error"] = "harness_error", repr(e)[:300]
            if sv.rec["outcome"] == "invalid":
                stop.set()
            return sv.rec

        # save 0 of every disk: everything that is not zero (not counted)
        base_t = now()
        queue0 = list(disks)
        qlock = threading.Lock()

        def baseline(s):
            while True:
                with qlock:
                    if not queue0:
                        return
                    d = queue0.pop(0)
                for _ in range(1 if stop.is_set() else 3):
                    r = attempt(s, d, now(), mibs=0)
                    if r["outcome"] in ("committed", "empty", "invalid"):
                        break
                    log("baseline", d.i, r["outcome"], r.get("error"))
                else:
                    stop.set()
                log("baseline done", d.i)
        th = [threading.Thread(target=baseline, args=(s,)) for s in savers]
        [t.start() for t in th]
        [t.join() for t in th]
        out["baseline_s"] = round(now() - base_t, 1)
        if stop.is_set():
            raise RuntimeError("a baseline save failed")
        for d in disks:
            d.start_vm()
        for d in disks:
            for _ in range(300):
                if os.path.exists(d.console) and '"up"' in open(d.console, errors="replace").read():
                    break
                time.sleep(0.2)
            else:
                raise RuntimeError(f"guest {d.i} did not come up")
        log("guests up")
        time.sleep(7)
        pos = {d.i: open(d.console, "rb").read().rfind(b"\n") + 1 for d in disks}  # at the start of a line
        if cfg["how"]:  # on after a clean save 0
            for d in disks:
                marker.mutate(d.i, cfg["how"], cfg["every"])
        cut0 = now()
        out["checks"] = {}
        if cfg["mode"] == "perf":
            if cfg["due_s"]:  # every disk is due every due_s seconds, offset so that they spread
                heap = [(cut0 + cfg["due_s"] * i / len(disks), d.i) for i, d in enumerate(disks)]
                heapq.heapify(heap)
                end = cut0 + cfg["secs"]
                hl = threading.Lock()

                def loop(s):
                    while True:
                        with hl:
                            if not heap or heap[0][0] >= end or now() >= end or stop.is_set():
                                return
                            t, i = heapq.heappop(heap)
                        if t > now():
                            time.sleep(max(0.0, t - now()))
                        r = attempt(s, disks[i], t)
                        if r["outcome"] == "committed" and r["committed_mono"] > end:
                            r["outcome"] = "not_committed_by_the_end"
                        saves.append(r)
                        with hl:
                            heapq.heappush(heap, (t + cfg["due_s"], i))
                th = [threading.Thread(target=loop, args=(s,)) for s in savers]
                [t.start() for t in th]
                [t.join() for t in th]
                for t, i in heap:  # what was due before the end and never began is a failure
                    while t < end:
                        saves.append({"disk": i, "cuts": [], "outcome": "never_started", "queue_delay_s": round(end - t, 1)})
                        t += cfg["due_s"]
                end_fixed = end
            else:
                counter, rr = [0], [0]
                cl = threading.Lock()

                def loop(s):
                    while True:
                        with cl:
                            if counter[0] >= cfg["saves"]:
                                return
                            counter[0] += 1
                            n = counter[0]
                        due = now() + cfg["gap_s"]
                        if cfg["gap_s"]:
                            time.sleep(cfg["gap_s"])
                        with cl:
                            d = disks[rr[0] % len(disks)]
                            rr[0] += 1
                        saves.append(attempt(s, d, due if cfg["gap_s"] else now()))
                        if stop.is_set():
                            return
                th = [threading.Thread(target=loop, args=(s,)) for s in savers]
                [t.start() for t in th]
                [t.join() for t in th]
        else:
            scratch = None
            sh(["lvcreate", "-q", "-y", "-Wn", "-Zn", *LVOPT, "-L", f"{cfg['gib']}g", "-n", "exp42_scratch", VG])
            scratch = f"/dev/{VG}/exp42_scratch"
            truth = {"mismatch_granules": 0, "checked": 0, "fsck_checked": 0, "fsck_bad": 0, "different_saves": []}
            n = cfg["saves"]
            s = savers[0]
            kinds = [dict()] * n
            if cfg["mode"] == "faults":  # each fault is followed by a normal verified save: what it left behind must be repaired by it
                f = [dict(fault=x) for x in ("refuse", "lost_ack", "late")] + [dict(force_overrun=1), dict(abort_after_cut=1)]
                kinds = [k for _ in range(max(1, n // 10)) for x in f for k in (x, dict())]  # pairs: the fault, then a normal save of the same disk
            if cfg["how"] == 1:  # a mark that is neither made nor counted: the cut that sees it must refuse the save
                for _ in range(300):
                    if marker.counters(0)["skipped"]:
                        break
                    time.sleep(0.2)
                rs = [attempt(savers[0], disks[0], now()) for _ in range(10)]
                why = [c["why"] for r in rs for c in r["cuts"]]
                out["mutation_refused"] = {"outcomes": [r["outcome"] for r in rs], "why": why, "conserved": [c["conserved"] for r in rs for c in r["cuts"]],
                                           "refused_all_at_a_cut": all(r["outcome"] in ("untrusted_pre", "untrusted_post") and r["cuts"][-1]["why"] == 11 and r["cuts"][-1]["conserved"] for r in rs)}
                kinds = []
            # what one saver does with one disk before another save of it can begin: a fault and the normal save after it
            units = [[kinds[i], kinds[i + 1]] for i in range(0, len(kinds), 2)] if cfg["mode"] == "faults" else [[k] for k in kinds]
            queue = [(i, u, disks[i % len(disks)]) for i, u in enumerate(units)]
            ql, sl, tl = threading.Lock(), threading.Lock(), threading.Lock()

            def check(s, d, r):
                """the restore of what was just committed against the hash taken while the LV was held suspended; one at a time (one scratch LV)"""
                want = list(s.hash)
                with sl:
                    sh(f"blkdiscard -z {scratch}")
                    a = up.call(op="restore", disk=d.name, target=scratch, timeout=600)
                    if not a["ok"]:
                        raise RuntimeError(str(a))
                    got = (ctypes.c_uint64 * len(want))()
                    fd = os.open(scratch, os.O_RDONLY | os.O_DIRECT)
                    err = lib.x33_hash(fd, d.size, GRAN, ctypes.addressof(got))
                    os.close(fd)
                    if err:
                        raise OSError(err, "hash")
                    bad = sum(1 for a, b in zip(want, got) if a != b)
                    r["mismatch_granules"] = bad
                    if not bad and r["n"] % 5 == 0:
                        e1 = subprocess.run(["e2fsck", "-E", "journal_only", "-y", scratch], capture_output=True, text=True)
                        e2 = subprocess.run(["e2fsck", "-fn", scratch], capture_output=True, text=True)
                        r["fsck"] = [e1.returncode, e2.returncode]
                with tl:
                    truth["checked"] += 1
                    truth["mismatch_granules"] += bad
                    if bad:
                        truth["different_saves"].append(r["n"])
                    if "fsck" in r:
                        truth["fsck_checked"] += 1
                        truth["fsck_bad"] += not (r["fsck"][0] in (0, 1) and r["fsck"][1] == 0)

            def vloop(s):
                while True:
                    with ql:
                        if not queue or stop.is_set():
                            return
                        k, unit, d = queue.pop(0)
                    with d.save_lock:  # also over the comparison: the committed manifest must still be this save's
                        for x, kind in enumerate(unit):
                            r = attempt_locked(s, d, now(), oracle=1, **kind)
                            r["n"], r["kind"] = k * len(unit) + x, kind
                            if r["outcome"] in ("committed", "committed_unknown"):
                                try:
                                    check(s, d, r)
                                except Exception as e:  # noqa: BLE001
                                    r["outcome"], r["error"] = "verify_error", repr(e)[:300]
                            with tl:
                                saves.append(r)
                            log("save", r["n"], r["outcome"], "bad", r.get("mismatch_granules"))
            th = [threading.Thread(target=vloop, args=(s,)) for s in savers]
            [t.start() for t in th]
            [t.join() for t in th]
            out["truth"] = truth
        end_t = now()
        t1_fixed = end_fixed if cfg["mode"] == "perf" and cfg["due_s"] else end_t
        time.sleep(7)
        guests = {}
        for d in disks:
            ls = d.lines(pos[d.i])
            guests[d.i] = {"bad_lines": d.bad_lines, "lines": len(ls), "n": sum(x.get("n", 0) for x in ls), "errors": max([x.get("err", 0) for x in ls] or [0]) + max([x.get("fs_err", 0) for x in ls] or [0]),
                           "max_ms": max([x.get("max_ms", 0) for x in ls] or [0]), "fs_max_ms": max([x.get("fs_max_ms", 0) for x in ls] or [0]),
                           "p99_us": max([x.get("p99_us", 0) for x in ls] or [0])}
        out["guests"] = {"disks": len(guests), "errors": sum(g["errors"] for g in guests.values()), "writes": sum(g["n"] for g in guests.values()), "iops": round(sum(g["n"] for g in guests.values()) / max(1, sum(g["lines"] * 5 for g in guests.values()) / len(guests))), "bad_lines": sum(g["bad_lines"] for g in guests.values()),
                         "max_ms": max(g["max_ms"] for g in guests.values()), "fs_max_ms": max(g["fs_max_ms"] for g in guests.values()), "p99_us": max(g["p99_us"] for g in guests.values()),
                         "guests_without_lines": sum(1 for g in guests.values() if not g["lines"])}
        out["elapsed_s"] = round(end_t - cut0, 1)
        out["saves"] = saves
        out["summary"] = summary(saves, disks, {d.i: d.vm_t0 for d in disks}, t1_fixed, cfg)
        out["counters"] = {str(d.i): marker.counters(d.i) for d in disks[:4]}
        hl = open(f"{W}/helper.log").read() if helper and os.path.exists(f"{W}/helper.log") else ""
        out["poller_resumes"] = hl.count(" resumed ")
        out["helper_log"] = hl[-2000:]
        out["healthy_before_destroy"] = {"misses": None}
        if helper:
            out["helper_alive_at_end"] = helper.poll() is None
        for d in disks[:1]:
            m, pid, ids = ctypes.c_uint64(), ctypes.c_uint32(), (ctypes.c_uint32 * 16)()
            lib.x33_misses(marker.progfd, ctypes.byref(m), ctypes.byref(pid), ids)
            out["healthy_before_destroy"]["misses"] = m.value - d.c.misses0
    finally:
        for d in disks:
            d.destroy()
        if marker:
            marker.close()
        for s in savers:
            os.close(s.fd)
            sh(["lvremove", "-q", "-f", *LVOPT, f"{VG}/{s.name}"], check=False)
        sh(["lvremove", "-q", "-f", *LVOPT, f"{VG}/exp42_scratch"], check=False)
        for q in procs:
            q.kill()
            q.wait()
        sh(f"rm -rf '{W}/rustfs'", check=False)
        if os.path.exists(RULES):
            os.unlink(RULES)
        sh("udevadm control --reload", check=False)
    print(json.dumps(out, indent=1))


def summary(saves, disks, t0, t1, cfg):
    started = len([s for s in saves if s["outcome"] != "empty"])
    ok = [s for s in saves if s["outcome"] in ("committed", "committed_unknown")]  # "not_committed_by_the_end", "invalid" are not
    cuts = [c for s in saves for c in s["cuts"]]
    closed = [c["closed_ms"] for c in cuts if c.get("closed_ms") is not None]
    finals = [c["closed_ms"] for c in cuts if c["status"] == "final"]
    conserved = [c["conserved"] for c in cuts if c["status"] not in ("suspend_failed", "entry_busy")]
    ages = []
    per_disk = {d.i: [] for d in disks}
    for s in ok:
        per_disk[s["disk"]].append((s["final_cut_mono"], s["committed_mono"]))
    for d in disks:  # the age of the newest committed cut, at its oldest: at each commit of the next one and at the end
        prev = t0[d.i]  # nothing was written before the guest started
        for cut, done in sorted(per_disk[d.i], key=lambda x: x[1]):
            ages.append(done - prev)
            prev = cut
        ages.append(t1 - prev)
    from collections import Counter
    return {"saves_started": started, "committed": len(ok), "share": round(len(ok) / started, 3) if started else None, "outcomes": dict(Counter(s["outcome"] for s in saves)),
            "cuts": len(cuts), "closed_ms_all_cuts": percentiles(closed), "closed_ms_final": percentiles(finals), "conservation_nonzero": sum(1 for x in conserved if x), "misses_max": max([c["misses"] for c in cuts if c.get("misses") is not None] or [0]),
            "rounds": dict(Counter(s.get("rounds") for s in saves)), "precopy_s": percentiles([s["precopy_s"] for s in saves if "precopy_s" in s]), "upload_s": percentiles([s["upload_s"] for s in saves if "upload_s" in s]),
            "queue_delay_s": percentiles([s["queue_delay_s"] for s in saves if "queue_delay_s" in s]), "commit_age_s": percentiles(ages), "disks_with_a_commit": sum(1 for v in per_disk.values() if v),
            "folded_slots": sum(s.get("folded_slots", 0) for s in ok), "dead_slots": sum(s.get("dead_slots", 0) for s in ok), "packs_max": max([s.get("packs", 0) for s in saves] or [0]), "forced_overruns": sum(1 for s in saves if s.get("forced")), "overrun_cuts": sum(1 for c in cuts if c["status"] == "overrun"), "copied_mib": sum(s.get("copied_mib", 0) for s in saves), "stored_mib": sum(s.get("stored_mib", 0) for s in saves)}


def clean():
    if os.path.exists(f"{RUN}/pids"):
        for x in open(f"{RUN}/pids"):
            pid, born = x.split()
            try:
                if open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[19] == born:
                    os.kill(int(pid), signal.SIGKILL)
            except (FileNotFoundError, ProcessLookupError):
                pass
        time.sleep(1)
        os.unlink(f"{RUN}/pids")
    for line in sh("dmsetup ls", check=False).split("\n"):
        n = line.split("\t")[0]
        if n.startswith("exp42_t"):
            sh(f"dmsetup remove --retry {n}", check=False)
    for line in sh(f"lvs --noheadings -o lv_name {VG}", check=False).split():
        if line.startswith("exp42_"):
            sh(["dmsetup", "resume", f"{VG}-{line}"], check=False)
            sh(["lvremove", "-q", "-f", *LVOPT, f"{VG}/{line}"], check=False)
    for f in ("link", "devs", "ctls", "bits"):
        p = f"/sys/fs/bpf/exp42/{f}"
        if os.path.exists(p):
            os.unlink(p)
    if os.path.isdir("/sys/fs/bpf/exp42"):
        os.rmdir("/sys/fs/bpf/exp42")
    if os.path.exists(RULES):
        os.unlink(RULES)
    sh("udevadm control --reload", check=False)


if __name__ == "__main__":
    os.chdir("/")
    open("/proc/self/oom_score_adj", "w").write("-1000")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    if sys.argv[1] == "clean":
        clean()
    else:
        run(json.loads(sys.argv[2]))
