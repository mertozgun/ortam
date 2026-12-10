#!/usr/bin/env python3
"""exp28: measurements added after review round 5. Lab host, root. One JSON document.
  cost_lv  the marker on a REAL LV (one dm layer, so one program run per write): plain, loaded, registered
  wipe2    wiping with 40 neighbours: whole-volume discard + reading back only the written ranges, and zeroing them with
           16 threads, against the serial zeroing measured before
  press    the real save protocol (exp28_pre.py pause, final round and all checks) while the host is short of memory
  wedged   a worker that holds a suspend and hangs while the main loop stays healthy: the loop looks at 'suspended since'
           and stops pinging the watchdog"""
import fcntl
import json
import os
import signal
import struct
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import exp28_pre as xp  # noqa: E402
import exp28_bpf  # noqa: E402

W, GiB, MiB = "/var/tmp/exp28", 1 << 30, 1 << 20


def cost_lv(_):
    lv = "/dev/ortam_vg/exp28_vm"
    out = {"volume": "a real LV of 60 GiB, first 8 GiB written", "rows": []}
    subprocess.run(["fio", "--name=f", f"--filename={lv}", "--size=8g", "--direct=1", "--rw=write", "--bs=1m", "--iodepth=16", "--ioengine=io_uring", "--output=/dev/null"], check=True)
    st = os.stat(lv).st_rdev
    for rep in range(3):
        for how in ("plain", "loaded", "registered", "registered_stats_on"):
            m = None
            if how != "plain":
                m = exp28_bpf.Marker(16384)
                if how.startswith("registered"):
                    m.attach_dev(0, os.major(st), os.minor(st), 7, 60 * 16384)
            xp.sh(f"sysctl -q kernel.bpf_stats_enabled={1 if how.endswith('on') else 0}")
            for name, opt in (("qd1", "--iodepth=1"), ("qd32", "--iodepth=32"), ("4jobs_qd32", "--iodepth=32 --numjobs=4 --group_reporting")):
                i0 = m.info() if m else None
                j = json.loads(xp.sh(f"fio --name=c --filename={lv} --size=8g --direct=1 --ioengine=io_uring --rw=randwrite --bs=4k {opt} --norandommap --randrepeat=0 --time_based --runtime=6 --output-format=json"))
                x = j["jobs"][0]["write"]
                row = {"rep": rep, "how": how, "load": name, "iops": round(x["iops"]), "p50_us": round(x["clat_ns"]["percentile"]["50.000000"] / 1e3, 1), "p99_us": round(x["clat_ns"]["percentile"]["99.000000"] / 1e3, 1)}
                if how.endswith("on"):
                    i1 = m.info()
                    row["program_runs_per_write"] = round((i1["run_cnt"] - i0["run_cnt"]) / x["total_ios"], 3)
                    row["ns_per_run"] = round((i1["run_time_ns"] - i0["run_time_ns"]) / max(1, i1["run_cnt"] - i0["run_cnt"]), 1)
                out["rows"].append(row)
            xp.sh("sysctl -q kernel.bpf_stats_enabled=0")
            if m:
                m.close()
    return out


def wipe2(_):
    sys.argv = ["x", "none"]
    import importlib.util
    spec = importlib.util.spec_from_file_location("st", os.path.join(os.path.dirname(os.path.abspath(__file__)), "exp28_start.py"))
    src = open(spec.origin).read().split("\nprint(json.dumps(")[0].replace("sys.argv, ARGV = [\"x\", \"none\"], sys.argv", "")
    ns = {"__name__": "st", "__file__": spec.origin}
    exec(compile(src, spec.origin, "exec"), ns)  # noqa: S102  (lab code: the helpers of exp28_start.py without its command line)
    out = {"rows": []}
    nb = ns["Neighbours"](40)
    dev = ns["lv"]("exp28_d0", 20)
    try:
        nb.start()
        time.sleep(17)
        out["neighbours_idle"] = nb.stop()
        for gib, mean in ((2, 8), (2, 1), (10, 8), (10, 1)):
            ext = ns["ranges"](gib * GiB, 20 * GiB, gib * 10 + mean, mean)
            row = {"GiB": gib, "ranges": len(ext)}
            ns["fill"](dev, 20 * GiB, ext)
            fd = ns["od"](dev)
            nb.start()
            t = time.monotonic()
            fcntl.ioctl(fd, ns["BLKDISCARD"], struct.pack("QQ", 0, 20 * GiB))
            os.fsync(fd)
            row["discard_whole_s"] = round(time.monotonic() - t, 2)
            row["not_zero_bytes"] = ns["readback"](fd, ext, 16)
            row["discard_whole_and_readback_s"] = round(time.monotonic() - t, 2)
            row["neighbours_discard_readback"] = nb.stop()
            ns["fill"](dev, 20 * GiB, ext)
            for threads, rate in ((16, 0), (4, 4e8)):
                nb.start()
                t = time.monotonic()
                parts = [ext[k::threads] for k in range(threads)]

                def z(k):
                    done = 0
                    for o, n in parts[k]:
                        fcntl.ioctl(fd, ns["BLKZEROOUT"], struct.pack("QQ", o, n))
                        done += n
                        if rate:
                            due = done / (rate / threads) - (time.monotonic() - t)
                            if due > 0:
                                time.sleep(due)
                th = [threading.Thread(target=z, args=(k,)) for k in range(threads)]
                [x.start() for x in th]
                [x.join() for x in th]
                os.fsync(fd)
                row[f"zeroout_{threads}threads_{'nolimit' if not rate else '400MBs'}_s"] = round(time.monotonic() - t, 2)
                row[f"neighbours_zeroout_{threads}"] = nb.stop()
            os.close(fd)
            out["rows"].append(row)
            print(row, file=sys.stderr, flush=True)
    finally:
        nb.close()
        ns["rm"]("exp28_d0")
    return out


def press(_):
    """hugepages take 108 GiB, eight hogs eat the rest and are restarted when the OOM killer takes them; the save harness and its
    writers are protected from it (oom_score_adj -1000) but not locked in memory, except what they touch"""
    cg = "/sys/fs/cgroup/exp28hog"
    os.makedirs(cg, exist_ok=True)
    out = {}
    cfg = {"disks": 16, "gib": 2, "kinds": "asqf", "secs": 80, "savers": 4, "bpf": True, "ram": False, "budget": 0.015, "max_rounds": 12, "dirty_all": False, "wthreads": 16}
    vm0 = {k: v for k, v in (line.split() for line in open("/proc/vmstat")) if k in ("oom_kill", "allocstall_normal", "allocstall_movable", "allocstall_dma32")}
    cursor = subprocess.run("journalctl -k -n 0 --show-cursor -q | sed -n 's/^-- cursor: //p'", shell=True, capture_output=True, text=True).stdout.strip()
    old = open("/proc/sys/kernel/hung_task_timeout_secs").read().strip()
    wd = subprocess.Popen([f"{W}/x28", "wd", "240", cg], stdout=subprocess.PIPE, text=True)
    assert "armed" in wd.stdout.readline()
    open("/proc/sys/kernel/hung_task_timeout_secs", "w").write("10")
    p = subprocess.Popen(["choom", "-n", "-1000", "--", sys.executable, f"{W}/src/exp28_pre.py", "pause", json.dumps(cfg)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    stop = threading.Event()
    hogs = [None] * 8

    def manage():
        end = time.monotonic() + 200
        while not stop.is_set() and time.monotonic() < end and p.poll() is None:
            for k in range(8):
                if hogs[k] is None or hogs[k].poll() is not None:
                    hogs[k] = subprocess.Popen(["bash", "-c", f"echo $$ > {cg}/cgroup.procs; exec {W}/x28 hog osc 0"])
            time.sleep(0.05)
    try:
        while p.poll() is None and subprocess.run(["pgrep", "-f", f"^{W}/exp28_w "], capture_output=True).returncode:
            time.sleep(0.2)
        open("/proc/sys/vm/nr_hugepages", "w").write(str(108 * 512))
        out["hugepages"] = int(open("/proc/sys/vm/nr_hugepages").read())
        time.sleep(5)
        th = threading.Thread(target=manage)
        th.start()
        low = []
        while p.poll() is None and len(low) < 4000:
            low.append(int(next(x for x in open("/proc/meminfo") if x.startswith("MemAvailable")).split()[1]) >> 10)
            time.sleep(0.1)
        stdout, stderr = p.communicate(timeout=120)
        stop.set()
        th.join()
        out["result"] = json.loads(stdout) if stdout else {"stderr": stderr[-500:]}
        out["result"].pop("example_rounds", None)
        out["mem_available_mib"] = {"min": min(low), "p50": sorted(low)[len(low) // 2]}
    finally:
        stop.set()
        open("/proc/sys/vm/nr_hugepages", "w").write("0")
        open(f"{cg}/cgroup.kill", "w").write("1")
        time.sleep(1)
        wd.kill()
        open("/proc/sys/kernel/hung_task_timeout_secs", "w").write(old)
        for h in hogs:
            if h:
                h.wait()
        os.rmdir(cg)
    vm1 = {k: v for k, v in (line.split() for line in open("/proc/vmstat")) if k in vm0}
    k = subprocess.run(["journalctl", "-k", "-q", f"--after-cursor={cursor}", "-o", "cat"], capture_output=True, text=True).stdout
    out["kernel"] = {"oom_kills": int(vm1["oom_kill"]) - int(vm0["oom_kill"]), "allocstalls": sum(int(vm1[x]) - int(vm0[x]) for x in vm0 if x != "oom_kill"), "hung_task_lines": k.count("blocked for more than")}
    return out


def wedged(_):
    vg, dm, unit, node = "ortam_vg", "ortam_vg-exp28_life", "/run/systemd/system/exp28-node.service", f"{W}/node_sim2.py"
    opt = ["--devices", "/dev/nvme1n1p3", "--config", "backup { backup = 0 archive = 0 } activation { monitoring = 0 }"]
    open(node, "w").write(f'''
import ctypes,os,socket,threading,time
lib=ctypes.CDLL('/var/tmp/exp28/libx28.so')
since=[0.0]
def notify(m):
    s=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM); a=os.environ['NOTIFY_SOCKET']
    s.sendto(m.encode(), '\\0'+a[1:] if a[0]=='@' else a)
lib.dmx_resume(b'{dm}')
notify('READY=1')
def cut():
    since[0]=time.monotonic(); lib.dmx_suspend(b'{dm}',0)
    threading.Event().wait()          # the worker never comes back
while True:
    if os.path.exists('/run/exp28_cmd'):
        os.unlink('/run/exp28_cmd'); threading.Thread(target=cut,daemon=True).start()
    if not since[0] or time.monotonic()-since[0] < 1.0: notify('WATCHDOG=1')   # overdue suspend: no ping
    time.sleep(0.2)
''')
    stopp = f"{W}/resume_all.sh"
    open(stopp, "w").write(f"""#!/bin/sh
for d in $(dmsetup info -c --noheadings -o name,suspended --separator ' ' | awk '$2 == "Suspended" && $1 ~ /^ortam_vg-exp28_life/ {{print $1}}'); do dmsetup clear "$d"; dmsetup resume --noudevsync "$d"; done
""")
    os.chmod(stopp, 0o755)
    open(unit, "w").write(f"[Service]\nType=notify\nExecStart={sys.executable} {node}\nExecStopPost={stopp}\nRestart=always\nRestartSec=200ms\nWatchdogSec=1s\nWatchdogSignal=SIGKILL\nKillMode=control-group\nTimeoutStopSec=5\n[Unit]\nStartLimitIntervalSec=0\n")
    from exp28_life_pulse import Pulse
    out = {"runs": []}
    subprocess.run(["lvcreate", "-q", "-y", "-Wn", "-Zn", *opt, "-L", "1g", "-n", "exp28_life", vg], check=True, capture_output=True)
    try:
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        subprocess.run(["systemctl", "start", "exp28-node"], check=True)
        for _ in range(5):
            pu = Pulse()
            pu.start()
            time.sleep(0.5)
            open("/run/exp28_cmd", "w").write("x")
            time.sleep(5)
            st = subprocess.check_output(["dmsetup", "info", "-c", "--noheadings", "-o", "suspended", dm], text=True).strip()
            pu.stop = True
            if st == "Suspended":
                subprocess.run([stopp])
            pu.join()
            out["runs"].append({"longest_host_write_s": round(pu.worst, 2), "still_suspended_after_5s": st == "Suspended", "errors": pu.err})
    finally:
        subprocess.run(["systemctl", "stop", "exp28-node"], capture_output=True)
        subprocess.run([stopp])
        os.unlink(unit)
        subprocess.run(["systemctl", "daemon-reload"])
        subprocess.run(["systemctl", "reset-failed", "exp28-node"], capture_output=True)
        subprocess.run(["lvremove", "-q", "-f", *opt, f"{vg}/exp28_life"], capture_output=True)
    return out


signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
if __name__ == "__main__":
    print(json.dumps({"cost_lv": cost_lv, "wipe2": wipe2, "press": press, "wedged": wedged}[sys.argv[1]](sys.argv[2:]), indent=1))
