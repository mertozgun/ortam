#!/usr/bin/env python3
"""exp28: a real Cloud Hypervisor VM whose disk LV is suspended and resumed all the time while the guest writes: does the
guest ever see an I/O error, and how long do its writes wait? CH submits with io_uring (REQ_NOWAIT bios: a suspended dm
device answers those with EAGAIN, which io_uring must reissue). Lab host, root. usage: exp28_ch_suspend.py <seconds>"""
import json
import os
import random
import re
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import exp28_pre as xp  # noqa: E402
import exp28_bpf  # noqa: E402

W, LV, DM = "/var/tmp/exp28", "/dev/ortam_vg/exp28_vm", b"ortam_vg-exp28_vm"
SECS = int(sys.argv[1])
CASES = {"qd32_mix": "x.threads=32 x.mix=c", "qd32_4k_rw": "x.threads=32 x.mix=a", "qd1_4k": "x.threads=1 x.mix=a", "buffered_fsync": "x.threads=4 x.mix=f", "1m": "x.threads=8 x.mix=b"}
out = {}
for name, args in CASES.items():
    for lim in ("", ",bw_size=157286400,bw_refill_time=1000,ops_size=3000,ops_refill_time=1000"):
        log = f"{W}/out/vm_chs_{name}.log"
        if os.path.exists(log):
            os.unlink(log)
        m = exp28_bpf.Marker(16384)
        st = os.stat(LV).st_rdev
        m.attach_dev(0, os.major(st), os.minor(st), 7, 60 * 16384)
        stop, holds, cons, R = threading.Event(), [], [], random.Random(4)

        def rolls():
            while not stop.is_set():
                t = time.monotonic()
                r = xp.lib.dmx_suspend(DM, 0)
                assert r == 0, r
                cons.append(m.conserved(0))
                time.sleep(R.choice([0, 0.001, 0.01, 0.05, 0.2]))
                assert xp.lib.dmx_resume(DM) == 0
                holds.append(time.monotonic() - t)
                time.sleep(R.choice([0, 0.005, 0.05, 0.3]))
        th = threading.Thread(target=rolls)
        cmd = ["timeout", "-k", "5", str(SECS + 90), "cloud-hypervisor", "--kernel", f"/boot/vmlinuz-{os.uname().release}", "--initramfs", f"{W}/vm/initrd.gz", "--cmdline",
               f"console=ttyS0 loglevel=4 rdinit=/init panic=1 x.disks=1 x.gib=2 x.caps=1 x.stack=linear x.mode=none x.warm=3 x.secs={SECS} x.recover=1 x.rate=1000000 x.iops=100000000 {args}",
               "--cpus", "boot=4", "--memory", "size=1024M", "--disk", f"path={LV},direct=on,image_type=raw{lim}", "--serial", f"file={log}", "--console", "off"]
        th.start()
        p = subprocess.run(cmd, capture_output=True, text=True)
        stop.set()
        th.join()
        t = open(log, errors="replace").read() if os.path.exists(log) else ""
        x = re.search(r'\{"result": (\{"mode".*?\]\})\}', t)
        row = {"suspends": len(holds), "longest_hold_ms": round(max(holds) * 1e3, 1), "ch_request_failed_lines": (p.stdout + p.stderr).count("Request failed"), "kernel_io_error_lines_in_guest": t.count("I/O error"),
               "marker_sector_difference_nonzero": sum(1 for c in cons if c), "program_misses": m.info()["recursion_misses"]}
        if x:
            r = json.loads(x.group(1))
            row.update(writes=r["writes"], write_errors=r["write_errors"], max_write_ms=r["max_write_inflight_ms"], **{k: r["per_disk"][0][k] for k in ("p50_us", "p99_us", "p999_us")})
        else:
            row["no_result"] = t[-300:]
        out[f"{name}{'_ch_limiter' if lim else ''}"] = row
        print(name, row, file=sys.stderr, flush=True)
        m.close()
print(json.dumps(out, indent=1))
