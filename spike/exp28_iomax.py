#!/usr/bin/env python3
"""exp28: the kernel's io.max (blk-throttle) on the dm volume instead of Cloud Hypervisor's own limiter. Lab host, root.
  host   fio in a cgroup with io.max on a dm-linear volume (and, for comparison, on the NVMe below it): what is counted,
         pacing, and how long a dm suspend of the volume takes while the cgroup is being throttled
  vm     a small VM (exp28_x as /init, writers inside the guest): no limit, CH's limiter, io.max on the VMM's cgroup
One JSON document on stdout."""
import json
import os
import re
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import exp28_pre as xp  # noqa: E402

CG = "/sys/fs/cgroup/exp28io"
MiB, GiB = 1 << 20, 1 << 30
W = "/var/tmp/exp28"


def wr(p, v):
    with open(p, "w") as f:
        f.write(v)


def fio_in_cg(dev, args, secs=10, cg=True):
    cmd = f"echo $$ > {CG}/cgroup.procs; " if cg else ""
    cmd += f"exec fio --thread --name=t --filename={dev} --direct=1 --ioengine=io_uring --time_based --runtime={secs} --norandommap --randrepeat=0 --output-format=json {args}"
    t = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
    j = json.loads(t.stdout[t.stdout.index("{"):])["jobs"][0]
    x = j["write"] if j["write"]["total_ios"] else j["read"]
    p = x["clat_ns"].get("percentile", {})
    o = {"iops": round(x["iops"]), "MiBs": round(x["bw_bytes"] / MiB, 1), "p50_us": round(p.get("50.000000", 0) / 1e3), "p99_us": round(p.get("99.000000", 0) / 1e3),
         "p999_us": round(p.get("99.900000", 0) / 1e3), "max_ms": round(x["clat_ns"]["max"] / 1e6, 1)}
    s = j.get("sync", {})
    if s.get("total_ios"):
        o["fsyncs_per_s"] = round(s["total_ios"] / secs)
    return o


def limit(devs, wiops=3000, wbps=150 * MiB, on=True):
    for d in devs:
        wr(f"{CG}/io.max", f"{d} rbps={'max' if not on else wbps} wbps={'max' if not on else wbps} riops={'max' if not on else wiops} wiops={'max' if not on else wiops}")


def suspend_test(d, dev, devno, secs=6):
    """fio with a deep queue, throttled hard; suspend the volume repeatedly and time it"""
    ts = []
    th = threading.Thread(target=lambda: ts.append(fio_in_cg(dev, "--rw=randwrite --bs=1m --iodepth=128", secs)))
    th.start()
    time.sleep(2)
    out = []
    for _ in range(5):
        t = time.monotonic()
        r = xp.lib.dmx_suspend(d.gname.encode(), 0)
        dt = time.monotonic() - t
        xp.lib.dmx_resume(d.gname.encode())
        out.append(round(dt * 1e3, 2) if r == 0 else f"errno {-r}")
        time.sleep(0.3)
    th.join()
    return {"suspend_ms": out, "fio": ts[0]}


def host():
    os.makedirs(CG, exist_ok=True)
    wr("/sys/fs/cgroup/cgroup.subtree_control", "+io")
    import exp28_bpf
    sp = xp.Space()
    sp.next = xp.BASE
    xp.Disk.marker = m = exp28_bpf.Marker(1024)
    d = xp.Disk(sp, 0, 4 * GiB, ram=False, staging=False, era=False, bpf=True)
    subprocess.run(["fio", "--name=f", f"--filename={d.dev}", "--direct=1", "--rw=write", "--bs=1m", "--iodepth=16", "--ioengine=io_uring", "--output=/dev/null"], check=True)
    dm = f"{d.gdev[0]}:{d.gdev[1]}"
    st = os.stat("/dev/nvme1n1").st_rdev
    nv = f"{os.major(st)}:{os.minor(st)}"
    out = {"dm": "the volume", "cases": {}}
    c = out["cases"]
    J = {"4k_qd1": "--rw=randwrite --bs=4k --iodepth=1", "4k_qd32": "--rw=randwrite --bs=4k --iodepth=32", "4k_qd128": "--rw=randwrite --bs=4k --iodepth=128",
         "1m_seq_qd4": "--rw=write --bs=1m --iodepth=4", "4k_read_qd32": "--rw=randread --bs=4k --iodepth=32", "4k_qd32_libaio": "--rw=randwrite --bs=4k --iodepth=32 --ioengine=libaio",
         "4k_qd1_fdatasync_each": "--rw=randwrite --bs=4k --iodepth=1 --fdatasync=1", "4k_qd32_burst": "--rw=randwrite --bs=4k --iodepth=32 --thinktime=1s --thinktime_blocks=2000", "trim_4m": "--rw=randtrim --bs=4m --ioengine=psync --iodepth=1"}
    try:
        for k, a in J.items():
            if k.startswith("trim"):
                continue
            c[f"{k}_nolimit"] = fio_in_cg(d.dev, a, 6)
        limit([dm])
        for k, a in J.items():
            if not k.startswith("trim"):
                c[f"{k}_iomax_dm"] = fio_in_cg(d.dev, a)
        s0 = open(f"{CG}/io.stat").read()
        t = time.monotonic()
        subprocess.run(["bash", "-c", f"echo $$ > {CG}/cgroup.procs; blkdiscard -o 0 -l {GiB} {d.dev}"], check=True)
        c["discard_1gib_under_iomax_s"] = round(time.monotonic() - t, 2)
        c["io_stat_after"] = open(f"{CG}/io.stat").read()[:400]
        del s0
        limit([dm], wiops=300, wbps=20 * MiB)
        out["suspend_while_throttled_on_the_volume"] = suspend_test(d, d.dev, dm)
        limit([dm], on=False)
        limit([nv], wiops=300, wbps=20 * MiB)
        out["suspend_while_throttled_on_the_nvme_below"] = suspend_test(d, d.dev, nv)
        limit([nv], on=False)
        # the marker against a throttled writer, through five suspends
        limit([dm], wiops=2000, wbps=40 * MiB)
        th = threading.Thread(target=lambda: out.__setitem__("marker_fio", fio_in_cg(d.dev, "--rw=randwrite --bsrange=4k-256k --blockalign=4k --iodepth=32", 6)))
        th.start()
        cons = []
        for _ in range(8):
            time.sleep(0.5)
            d.close_gate()
            cons.append(m.conserved(0))
            d.open_gate()
        th.join()
        out["marker_conserved_while_throttled"] = cons
    finally:
        limit([dm], on=False)


        xp.Disk.marker = m
        d.destroy()
        m.close()
        sp.destroy()
        os.rmdir(CG)
    return out


def vm():
    out = {}
    lv = "/dev/ortam_vg/exp28_vm"
    st = os.stat(lv).st_rdev
    dm = f"{os.major(st)}:{os.minor(st)}"
    kv = os.uname().release
    ch_lim = ",bw_size=157286400,bw_refill_time=1000,ops_size=3000,ops_refill_time=1000"
    for load, args in (("4k_qd1", "x.threads=1 x.mix=a"), ("4k_qd32", "x.threads=32 x.mix=a"), ("1m_qd4", "x.threads=4 x.mix=b"), ("4k_fsync_buffered_64k", "x.threads=1 x.mix=f")):
        for how in ("none", "ch", "iomax"):
            log = f"{W}/out/vm_lim_{load}_{how}.log"
            for f in (log,):
                if os.path.exists(f):
                    os.unlink(f)
            disk = f"path={lv},direct=on,image_type=raw" + (ch_lim if how == "ch" else "")
            cmd = ["cloud-hypervisor", "--kernel", f"/boot/vmlinuz-{kv}", "--initramfs", f"{W}/vm/initrd.gz", "--cmdline",
                   f"console=ttyS0 loglevel=4 rdinit=/init panic=1 x.disks=1 x.gib=2 x.caps=1 x.stack=linear x.mode=none x.warm=3 x.secs=15 x.recover=1 x.rate=1000000 x.iops=100000000 {args}",
                   "--cpus", "boot=4", "--memory", "size=1024M", "--disk", disk, "--serial", f"file={log}", "--console", "off"]
            if how == "iomax":
                os.makedirs(CG, exist_ok=True)
                wr("/sys/fs/cgroup/cgroup.subtree_control", "+io")
                wr(f"{CG}/io.max", f"{dm} rbps=157286400 wbps=157286400 riops=3000 wiops=3000")
                cmd = ["bash", "-c", f"echo $$ > {CG}/cgroup.procs; exec " + " ".join(f"'{x}'" for x in cmd)]
            subprocess.run(["timeout", "-k", "5", "200", *cmd], capture_output=True)
            t = open(log, errors="replace").read() if os.path.exists(log) else ""
            m = re.search(r'\{"result": (\{"mode".*?\]\})\}', t)
            if m:
                r = json.loads(m.group(1))["per_disk"][0]
                out[f"{load}_{how}"] = {"iops": round(r["n"] / 16), **{k: r[k] for k in ("p50_us", "p99_us", "p999_us", "max_ms")}}
            else:
                out[f"{load}_{how}"] = {"no_result": t[-200:]}
    if os.path.isdir(CG):
        os.rmdir(CG)
    return out


print(json.dumps({"host": host, "vm": vm}[sys.argv[1]](), indent=1))
