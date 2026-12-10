#!/usr/bin/env python3
"""exp28: fault injection for the BPF write marker. Lab host only, as root (uses exp28_pre.py's devices and Marker).
  omitted    every 7th mark left out, each granule written once: every omission must show up as a missed granule
  refuse     a save must refuse (full compare) when marks may be incomplete or the device is not the registered one
  steps      a crash at each step inside 'take' (simulated), then recovery: nothing may be lost
  late       a commit that arrives after a later cut must not drop that cut's marks
  kills N    a saver process SIGKILLed at random moments N times under random writers; the next save must be exact
One JSON document on stdout."""
import ctypes
import json
import mmap
import os
import random
import signal
import struct
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import exp28_pre as xp  # noqa: E402  (builds the library that exp28_bpf loads)
import exp28_bpf as xb  # noqa: E402, I001

MiB, GiB, G = 1 << 20, 1 << 30, 65536
SIZE = 1 * GiB
NB = SIZE // G


class Rig:
    def __init__(self, skip_every=0):
        self.sp = xp.Space()
        self.sp.next = xp.BASE
        xp.Disk.marker = self.m = xb.Marker(NB // 64, skip_every=skip_every)
        self.d = xp.Disk(self.sp, 0, SIZE, ram=False, bpf=True)
        xp.sh(f"dd if=/dev/urandom of={self.d.dev} bs=4M count={SIZE // (4 * MiB)} oflag=direct status=none")
        self.img = os.open(self.sp.linear(f"{xp.PFX}I0", SIZE), os.O_RDWR | os.O_DIRECT)
        self.wfd = os.open(self.d.dev, os.O_WRONLY | os.O_DIRECT)
        self.buf = mmap.mmap(-1, MiB)
        self.R = random.Random(3)
        self.full()
        # what the set-up wrote is not part of any test: the sector baseline starts here
        self.d.close_gate()
        self.m.stat0[0] += self.m.conserved(0)
        self.d.open_gate()

    def full(self):
        d = self.d
        d.close_gate()
        b = d.cut(0)[0]
        d.copy([[0, SIZE]], dst=self.img)
        self.truth = xp.hash_dev(d.lfd, SIZE)
        assert d.committed(b)
        d.open_gate()

    def write(self, off, n=4096):
        self.buf[:n] = os.urandom(n)
        os.pwrite(self.wfd, memoryview(self.buf)[:n], off)

    def save(self, commit=True):
        """one save with the gate closed for the whole copy: exact and simple; returns (ok, boundary, set)"""
        d = self.d
        d.close_gate()
        try:
            b, n = d.cut(0)
            if not d.trusted():
                return False, b, None
            gr = d.granules(n)
            d.copy(xp.extents_of(gr), dst=self.img)
            self.truth = xp.hash_dev(d.lfd, SIZE)
        finally:
            d.open_gate()
        if commit:
            d.committed(b)
        return True, b, set(gr)

    def wrong(self):
        got = xp.hash_dev(self.img, SIZE)
        return [g for g in range(NB) if got[g] != self.truth[g]]

    def close(self):
        os.close(self.wfd)
        os.close(self.img)
        self.d.destroy()
        self.m.close()
        self.sp.destroy()


def omitted():
    r = Rig(skip_every=7)
    r.full()
    s0 = r.m.counters(0)["skipped"]
    gs = r.R.sample(range(NB), 3000)
    for g in gs:
        r.write(g * G + r.R.randrange(16) * 4096)
    skipped = r.m.counters(0)["skipped"] - s0
    out0 = r.save()[0]
    r.d.close_gate()
    cons = r.m.conserved(0)
    r.d.trusted = lambda: True  # now let the save through, to see what the check would have let pass
    r.d.open_gate()
    ok, _b, s = r.save()
    bad = r.wrong()
    out = {"save_refused": not out0, "sectors_unseen": cons, "writes": len(gs), "marks_left_out": skipped, "granules_missing_from_set": len(set(gs) - s), "image_mismatches": len(bad), "all_caught": len(bad) == skipped == len(set(gs) - s)}
    r.close()
    return out


def refuse():
    out = {}
    r = Rig()
    r.write(0)
    out["clean_save_accepted"] = r.save()[0]
    m = r.m
    m.misses0 -= 1
    out["program_missed_a_run"] = "refused" if not r.save()[0] else "ACCEPTED"
    m.misses0 += 1
    on, nb = m.entry(r.d.gdev[1])
    struct.pack_into("Q", m.devm, r.d.gdev[1] * 16, 0)
    out["disk_entry_removed"] = "refused" if not r.save()[0] else "ACCEPTED"
    struct.pack_into("Q", m.devm, r.d.gdev[1] * 16, on)
    struct.pack_into("Q", m.devm, r.d.gdev[1] * 16 + 8, nb // 2)
    r.write(SIZE - 4096)
    struct.pack_into("Q", m.devm, r.d.gdev[1] * 16 + 8, nb)
    out["write_past_the_registered_size"] = "refused" if not r.save()[0] else "ACCEPTED"
    r.d.close_gate()
    out["sectors_unseen_by_then"] = m.conserved(0)
    r.d.open_gate()
    struct.pack_into("Q", m.ctl, 16, 0)
    struct.pack_into("Q", m.ctl, 32, m.counters(0)["sectors"] + out["sectors_unseen_by_then"])
    out["accepted_again_after_reset"] = r.save()[0]
    t = subprocess.check_output(["dmsetup", "table", r.d.gname], text=True).split()
    subprocess.run(["dmsetup", "reload", r.d.gname, "--table", f"{t[0]} {int(t[1])} {t[2]} {t[3]} {int(t[4]) + 2048}"], check=True)
    out["device_table_changed"] = "refused" if not r.save()[0] else "ACCEPTED"  # the resume in between activated the new table
    out["table_now"] = "refused" if not r.save()[0] else "ACCEPTED"
    subprocess.run(["dmsetup", "reload", r.d.gname, "--table", " ".join(t)], check=True)
    subprocess.run(["dmsetup", "suspend", "--nolockfs", r.d.gname], check=True)
    subprocess.run(["dmsetup", "resume", r.d.gname], check=True)
    out["accepted_after_table_restored"] = r.save()[0]
    os.unlink(f"{xb.PIN}/link")
    out["pin_removed"] = "refused" if not r.save()[0] else "ACCEPTED"
    try:
        xb.ck(xb.L.bpf_program__attach(m.prog), "attach2")
        out["same_program_attached_twice"] = "ACCEPTED by the kernel"
    except OSError as e:
        out["same_program_attached_twice"] = e.strerror
    # another instance of the program, pinned under the same name
    o2 = xb.P(xb.ck(xb.L.bpf_object__open_file(b"/var/tmp/exp28/mark.bpf.o", None), "open2"))
    xb.ck(xb.L.bpf_object__load(o2), "load2")
    l2 = xb.P(xb.ck(xb.L.bpf_program__attach(xb.P(xb.L.bpf_object__find_program_by_name(o2, b"mark"))), "attach3"))
    xb.ck(xb.L.bpf_link__pin(l2, f"{xb.PIN}/link".encode()), "repin")
    out["pin_replaced_by_another_instance"] = "refused" if not r.save()[0] else "ACCEPTED"
    xb.L.bpf_link__destroy(l2)
    xb.L.bpf_object__close(o2)
    for what, args in (("slot_out_of_range", (64, 252, 4000, 7, 10)), ("slot_in_use", (0, 252, 4000, 7, 10)), ("device_in_use", (5, 252, r.d.gdev[1], 7, 10)), ("too_large", (6, 252, 4001, 7, NB + 1))):
        try:
            m.attach_dev(*args)
            out[f"register_{what}"] = "ACCEPTED"
        except (AssertionError, RuntimeError):
            out[f"register_{what}"] = "refused"
    r.close()
    return out


def steps():
    """x_take by hand, stopped after each step; recovery = the next take, which merges both generations and 'since'"""
    out = {}
    for stop in ("nothing_done", "since_or_half", "since_or_done", "xchg_half", "xchg_done_no_flip", "flip_done"):
        r = Rig()
        m, w = r.m, (NB + 63) // 64
        gs = r.R.sample(range(NB), 500)
        for g in gs:
            r.write(g * G)
        r.d.close_gate()
        g = m.gen(0)
        live = (ctypes.c_uint64 * w).from_address(m.words_at(0, g))
        since = (ctypes.c_uint64 * w).from_address(m.words_at(0, 2))
        plan = {"nothing_done": (0, 0, 0), "since_or_half": (w // 2, 0, 0), "since_or_done": (w, 0, 0), "xchg_half": (w, w // 2, 0), "xchg_done_no_flip": (w, w, 0), "flip_done": (w, w, 1)}[stop]
        for i in range(plan[0]):
            since[i] |= live[i]
        for i in range(plan[1]):
            live[i] = 0
        if plan[2]:
            struct.pack_into("Q", m.ctl, 0, 1 - g)
        r.d.open_gate()  # the crashed node's successor resumes
        gs2 = r.R.sample(range(NB), 300)
        for x in gs2:
            r.write(x * G + 8192)
        ok, _b, s = r.save()
        out[stop] = {"ok": ok, "lost": len((set(gs) | set(gs2)) - s), "image_mismatches": len(r.wrong())}
        r.close()
    return out


def late():
    r = Rig()
    r.write(5 * G)
    ok, b1, _s = r.save(commit=False)
    r.write(9 * G)
    r.d.close_gate()
    b2, _n = r.d.cut(0)  # a second save cuts and is abandoned
    r.d.open_gate()
    accepted = r.d.committed(b1)
    r.write(11 * G)
    ok, _b, s = r.save()
    out = {"late_commit_dropped_marks": accepted, "boundaries": [b1, b2], "next_set": sorted(s), "image_mismatches": len(r.wrong())}
    r.close()
    return out


def kills(n):
    r = Rig()
    d = r.d
    w = xp.Writers(d.dev, SIZE, ["uring", "small", "straddle", "sync"], rate="8m", iops=300, seed=5)
    out = {"kills": n, "found_suspended": 0, "killed_in_step": {}, "image_mismatches": 0, "next_save_refused": 0, "commits_by_the_killed": 0}
    flag = mmap.mmap(-1, 4096)  # shared: what the child was doing, its commits
    try:
        for k in range(n):
            flag[:16] = bytes(16)
            pid = os.fork()
            if pid == 0:
                try:
                    while True:
                        s = xp.Save(d, "64k", budget_s=0.05)
                        flag[0] = 1
                        if s.run():
                            flag[0] = 2
                            d.copy(s.staged(), dst=r.img) if False else None
                            ext = s.staged()
                            pieces = [(o + x, min(MiB, c - x)) for o, c in ext for x in range(0, c, MiB)]
                            if pieces:
                                A = (ctypes.c_uint64 * len(pieces))(*[p[0] for p in pieces])
                                B = (ctypes.c_uint64 * len(pieces))(*[p[1] for p in pieces])
                                assert xp.lib.x_copy(d.sfd, r.img, A, B, len(pieces), 8, 0.0) == 0
                            flag[0] = 3
                            d.committed(s.final_era)
                            flag[8] = (flag[8] + 1) % 256
                        flag[0] = 4
                except BaseException:  # noqa: BLE001
                    os._exit(1)
            time.sleep(r.R.uniform(0.0, 0.35))
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            st = str(flag[0])
            out["killed_in_step"][st] = out["killed_in_step"].get(st, 0) + 1
            out["commits_by_the_killed"] += flag[8]
            susp = subprocess.check_output(["dmsetup", "info", "-c", "--noheadings", "-o", "suspended", d.gname], text=True).strip()
            if susp == "Suspended":
                out["found_suspended"] += 1
                d.closed = True
                d.open_gate()
            ok, _b, _s = r.save()
            out["next_save_refused"] += not ok
            bad = r.wrong()
            out["image_mismatches"] += len(bad)
            if bad:
                r.full()
        out["writers_alive"] = w.alive()
    finally:
        out["writers"] = w.stop()
        r.close()
    return out


f = {"omitted": omitted, "refuse": refuse, "steps": steps, "late": late}
if sys.argv[1] == "kills":
    print(json.dumps(kills(int(sys.argv[2])), indent=1))
else:
    print(json.dumps(f[sys.argv[1]](), indent=1))
