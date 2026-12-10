#!/usr/bin/env python3
"""exp28: lifecycle of the BPF-marker save on a REAL LV of ortam_vg (exp28_life*): suspended LV against LVM and udev, a guest
volume group inside the disk, node killed with the LV suspended (with and without a guardian), node restart with pinned
maps, detached link, reused device number, power of the self-test. Lab host only, as root. One JSON document."""
import ctypes
import json
import mmap
import os
import signal
import struct
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import exp28_bpf  # noqa: E402

exp28_bpf.PIN = "/sys/fs/bpf/exp28life"

VG = "ortam_vg"
PV = "/dev/nvme1n1p3"
LVOPT = ["--devices", PV, "--config", "backup { backup = 0 archive = 0 } activation { monitoring = 0 }"]
MiB, GiB = 1 << 20, 1 << 30
lib = ctypes.CDLL("/var/tmp/exp28/libx28.so", use_errno=True)
DM = "ortam_vg-exp28_life"
DEV = f"/dev/{VG}/exp28_life"
now = time.monotonic


def sh(c, timeout=60, check=False):
    try:
        p = subprocess.run(c, shell=True, capture_output=True, text=True, timeout=timeout)
        return {"rc": p.returncode, "out": (p.stdout + p.stderr).strip()[-400:]}
    except subprocess.TimeoutExpired:
        return {"rc": "timeout", "out": ""}


def suspend(n=DM):
    return lib.dmx_suspend(n.encode(), 0)


def resume(n=DM):
    return lib.dmx_resume(n.encode())


def devno():
    st = os.stat(DEV).st_rdev
    return os.major(st), os.minor(st)


class Pulse(threading.Thread):
    """4 KiB O_DIRECT write every 5 ms; remembers the longest gap"""

    def __init__(self):
        super().__init__(daemon=True)
        self.stop, self.worst, self.n, self.err = False, 0.0, 0, 0

    def run(self):
        fd = os.open(DEV, os.O_WRONLY | os.O_DIRECT)
        b = mmap.mmap(-1, 4096)
        while not self.stop:
            b[:8] = struct.pack("Q", self.n)
            t = now()
            try:
                os.pwrite(fd, b, (self.n % 1000) * 4096)
            except OSError:
                self.err += 1
            self.worst = max(self.worst, now() - t)
            self.n += 1
            time.sleep(0.005)
        os.close(fd)


def timed(cmd, limit=6):
    """does the command finish while the LV is suspended? (killed after `limit` s)"""
    t = now()
    p = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        out, err = p.communicate(timeout=limit)
        return {"s": round(now() - t, 2), "rc": p.returncode, "out": (out + err).strip()[-200:]}
    except subprocess.TimeoutExpired:
        return {"hangs": True, "pid": p.pid, "p": p}


def lvm_while_suspended(out):
    r = {}
    hung = []
    cmds = {"lvs": "lvs --noheadings ortam_vg", "vgs": "vgs --noheadings ortam_vg", "pvs": "pvs --noheadings", "pvs_a": "pvs -a --noheadings",
            "lvcreate_other": f"lvcreate -q -y -Wn -Zn -L 64m -n exp28_life2 --config 'backup {{ backup = 0 archive = 0 }}' {VG}",
            "lvremove_other": f"lvremove -q -f --config 'backup {{ backup = 0 archive = 0 }}' {VG}/exp28_life2",
            "lsblk": "lsblk -n -o NAME", "blkid_cached": f"blkid {DEV}", "blkid_probe": f"blkid -p {DEV}", "dmsetup_info": f"dmsetup info {DM}", "dmsetup_status": f"dmsetup status {DM}",
            "dmsetup_status_noflush": f"dmsetup status --noflush {DM}", "udev_trigger": f"udevadm trigger --settle {DEV}", "dd_read": f"dd if={DEV} of=/dev/null bs=4k count=1 iflag=direct"}
    for k, c in cmds.items():
        assert suspend() == 0
        x = timed(c)
        susp = subprocess.run(["dmsetup", "info", "-c", "--noheadings", "-o", "suspended", DM], capture_output=True, text=True).stdout.strip()
        x["still_suspended_after"] = susp
        resume()
        if x.pop("hangs", False):
            p = x.pop("p")
            try:
                p.communicate(timeout=20)
                x["finished_after_resume"] = True
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)
                x["finished_after_resume"] = False
            x["hangs_until_resume"] = True
            hung.append(k)
        r[k] = x
        time.sleep(0.2)
    r["hang_list"] = hung
    r["lvextend_while_suspended"] = None
    assert suspend() == 0
    x = timed(f"lvextend -q -L +64m --config 'backup {{ backup = 0 archive = 0 }}' {VG}/exp28_life")
    r["lvextend_while_suspended"] = {k: v for k, v in x.items() if k != "p"}
    r["lvextend_while_suspended"]["suspended_after"] = subprocess.run(["dmsetup", "info", "-c", "--noheadings", "-o", "suspended", DM], capture_output=True, text=True).stdout.strip()
    resume()
    out["lvm_udev_while_suspended"] = r


def guest_vg(out):
    """a volume group made inside the disk: does the host see it through the read twin?"""
    r = {}
    s = int(subprocess.check_output(["blockdev", "--getsz", DEV]))
    tbl = subprocess.check_output(["dmsetup", "table", DM], text=True).strip()
    sh(f"pvcreate -q -ff -y --devices {DEV} --config 'devices {{ scan_lvs = 1 }}' {DEV}; vgcreate -q --devices {DEV} --config 'devices {{ scan_lvs = 1 }}' guestvg {DEV}")
    r["host_sees_through_lv"] = "guestvg" in sh("vgs --noheadings")["out"]
    for label, uuid in (("twin_uuid_EXP28", "EXP28-twin"), ("twin_uuid_LVM", "LVM-exp28twin")):
        subprocess.run(["dmsetup", "create", "x28life_twin", "--readonly", "-u", uuid], input=tbl + "\n", text=True, check=True)
        sh("udevadm settle")
        r[label] = {"host_sees_guest_vg": "guestvg" in sh("vgs --noheadings")["out"], "blkid_type_in_udev": sh("udevadm info -q property /dev/mapper/x28life_twin | grep -E 'ID_FS_TYPE|DM_UDEV_DISABLE' | tr '\\n' ' '")["out"]}
        sh("dmsetup remove --retry x28life_twin")
    sh(f"dd if=/dev/zero of={DEV} bs=1M count=4 oflag=direct")
    sh("pvscan --cache >/dev/null 2>&1; udevadm settle")
    r["host_sees_after_wipe"] = "guestvg" in sh("vgs --noheadings")["out"]
    r["sectors"] = s
    out["guest_vg"] = r


GUARD = r'''
#include "exp28_dm.h"
#include <poll.h>
#include <signal.h>
#include <sys/mman.h>
#include <sched.h>
int main(int c, char **v) {  // guard <dm name> <ms>: reads stdin; if no byte comes within <ms> of a byte 'a' (armed), resumes the device
    struct sched_param sp = { .sched_priority = 20 };
    if (sched_setscheduler(0, SCHED_FIFO, &sp) || mlockall(MCL_CURRENT | MCL_FUTURE) || dm_open_ctl()) return 1;
    signal(SIGPIPE, SIG_IGN);
    char b;
    write(1, "r", 1);
    for (;;) {
        if (read(0, &b, 1) <= 0) { dmx_resume(v[1]); return 0; }   // the node is gone: resume at once
        if (b != 'a') continue;
        write(1, "k", 1);
        struct pollfd p = { .fd = 0, .events = POLLIN };
        if (poll(&p, 1, atoi(v[2])) == 0) { dmx_resume(v[1]); write(1, "x", 1); }
        // a byte ('d' = done) or EOF comes: EOF is handled by the read above
    }
}
'''


def killed_node(out):
    r = {}
    src = "/var/tmp/exp28/guard.c"
    open(src, "w").write(GUARD)
    subprocess.run(["gcc", "-O2", "-I/var/tmp/exp28/src", "-o", "/var/tmp/exp28/guard", src], check=True)
    node = f"""
import ctypes,os,sys,time,signal,subprocess
lib=ctypes.CDLL('/var/tmp/exp28/libx28.so')
g=None
if sys.argv[1]=='guard':
    g=subprocess.Popen(['/var/tmp/exp28/guard','{DM}','1500'],stdin=subprocess.PIPE,stdout=subprocess.PIPE)
    assert g.stdout.read(1)==b'r'
    g.stdin.write(b'a'); g.stdin.flush(); assert g.stdout.read(1)==b'k'
assert lib.dmx_suspend(b'{DM}',0)==0
print('suspended',flush=True)
if sys.argv[2]=='kill': os.kill(os.getpid(),signal.SIGKILL)
os.kill(os.getpid(),signal.SIGSTOP)
"""
    for guard, how in (("guard", "kill"), ("guard", "stop"), ("none", "kill")):
        pu = Pulse()
        pu.start()
        time.sleep(0.5)
        p = subprocess.Popen([sys.executable, "-c", node, guard, how], stdout=subprocess.PIPE, text=True)
        p.stdout.readline()
        t = now()
        time.sleep(4)
        susp = subprocess.run(["dmsetup", "info", "-c", "--noheadings", "-o", "suspended", DM], capture_output=True, text=True).stdout.strip()
        if susp == "Suspended":
            resume()  # what the node does at its start
        time.sleep(0.5)
        pu.stop = True
        pu.join()
        if how == "stop":
            os.kill(p.pid, signal.SIGKILL)
        p.wait()
        r[f"{guard}_{how}"] = {"longest_write_s": round(pu.worst, 2), "state_4s_later": susp or "Active", "write_errors": pu.err}
        del t
    out["node_killed_while_suspended"] = r


def restart_and_detach(out):
    r = {}
    maj, mnr = devno()
    m = exp28_bpf.Marker(1024)
    nb = 1 * GiB // 65536
    m.attach_dev(0, maj, mnr, 7, nb)

    def w(mib):
        fd = os.open(DEV, os.O_WRONLY | os.O_DIRECT)
        os.pwrite(fd, mmap.mmap(-1, 65536), mib * MiB)
        os.close(fd)
    w(10)
    r["marked_before_restart"] = [i for i in range(nb) if m.get(0, m.gen(0), nb)[i >> 3] >> (i & 7) & 1]
    # a "node restart": another process opens the pinned maps and sees marks made before and after
    code = f"""
import sys,os,ctypes,mmap,struct
sys.path.insert(0,{os.path.dirname(os.path.abspath(__file__))!r})
import exp28_bpf as x
fd=x.L.bpf_obj_get(b'/sys/fs/bpf/exp28life/bits'); c=x.L.bpf_obj_get(b'/sys/fs/bpf/exp28life/ctls')
m=mmap.mmap(fd,4096*6); g=struct.unpack_from('Q',mmap.mmap(c,4096),0)[0]&1
b=m[g*1024*8:g*1024*8+{nb // 8}]
print([i for i in range({nb}) if b[i>>3]>>(i&7)&1])
"""
    w(20)
    r["seen_by_a_new_process"] = sh(f"{sys.executable} -c \"{code}\"")["out"]
    r["healthy_attached"] = m.healthy()
    # somebody detaches the program behind the node's back
    r["detach_rc"] = exp28_bpf.L.bpf_link__detach(m.link)
    w(30)
    lost = [i for i in range(nb) if m.get(0, m.gen(0), nb)[i >> 3] >> (i & 7) & 1]
    r["after_detach"] = {"marked": lost, "mark_of_30MiB_present": 480 in lost, "healthy_says": m.healthy()}
    m.close()
    # pin removed while the loader still holds the link; then the loader dies too
    m = exp28_bpf.Marker(1024)
    m.attach_dev(0, maj, mnr, 7, nb)
    os.unlink(f"{exp28_bpf.PIN}/link")
    w(40)
    r["pin_removed_loader_alive"] = {"marked": [i for i in range(nb) if m.get(0, m.gen(0), nb)[i >> 3] >> (i & 7) & 1], "healthy_says": m.healthy()}
    m.close()
    # the map entry of a removed disk is still there when its device number is used again
    m = exp28_bpf.Marker(1024)
    m.attach_dev(0, maj, mnr, 7, nb)
    w(50)
    subprocess.run(["lvremove", "-q", "-f", *LVOPT, f"{VG}/exp28_life"], check=True)
    subprocess.run(["lvcreate", "-q", "-y", "-Wn", "-Zn", *LVOPT, "-L", "1g", "-n", "exp28_life", VG], check=True)
    r["device_number_reused"] = devno() == (maj, mnr)
    w(60)
    r["stale_entry_marks_new_disk"] = [i for i in range(nb) if m.get(0, m.gen(0), nb)[i >> 3] >> (i & 7) & 1]
    m.close()
    # ops: which of them are marked over the full range
    m = exp28_bpf.Marker(1024)
    m.attach_dev(0, *devno(), 7, nb)
    ops = {}
    fd = os.open(DEV, os.O_RDWR)
    import fcntl
    for name, req, off, n in (("discard_4MiB", 0x1277, 64, 4), ("discard_512MiB", 0x1277, 256, 512), ("zeroout_4MiB", 0x127F, 80, 4), ("secure_discard_4MiB", 0x127D, 96, 4)):
        m.clear(0, m.gen(0))
        try:
            fcntl.ioctl(fd, req, struct.pack("QQ", off * MiB, n * MiB))
            b = int.from_bytes(m.get(0, m.gen(0), nb), "little")
            ops[name] = {"granules_covered": n * 16, "granules_marked": b.bit_count()}
        except OSError as e:
            ops[name] = e.strerror
    os.close(fd)
    for name, cmd, cov in (("dd_1M_direct", f"dd if=/dev/zero of={DEV} bs=1M count=3 seek=100 oflag=direct conv=notrunc", 48), ("dd_buffered", f"dd if=/dev/zero of={DEV} bs=64k count=5 seek=2000 conv=notrunc,fsync", 5),
                           ("dd_512B_straddle", f"dd if=/dev/zero of={DEV} bs=1536 count=1 seek=87381 oflag=direct,seek_bytes conv=notrunc", None)):
        m.clear(0, m.gen(0))
        x = sh(cmd)
        ops[name] = {"rc": x["rc"], "granules_covered": cov, "granules_marked": int.from_bytes(m.get(0, m.gen(0), nb), "little").bit_count()}
    r["ops"] = ops
    r["counters"] = m.counters(0)
    m.close()
    out["bpf_lifecycle"] = r


def main():
    out = {}
    subprocess.run(["lvcreate", "-q", "-y", "-Wn", "-Zn", *LVOPT, "-L", "1g", "-n", "exp28_life", VG], check=True)
    try:
        for f in (lvm_while_suspended, guest_vg, killed_node, restart_and_detach):
            try:
                f(out)
            except Exception as e:  # noqa: BLE001
                out[f.__name__ + "_error"] = repr(e)
                resume()
    finally:
        resume()
        sh("dmsetup remove x28life_twin")
        for n in ("exp28_life", "exp28_life2"):
            subprocess.run(["lvremove", "-q", "-f", *LVOPT, f"{VG}/{n}"], capture_output=True)
    print(json.dumps(out, indent=1))


main()
