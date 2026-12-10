#!/usr/bin/env python3
"""exp28: does dm-era's metadata use stay bounded when eras are rolled often? Host, no memory pressure.
usage: exp28_eraspace.py <meta MiB> <granule sectors> <disk GiB> <rolls/s, 0 = flat out> <seconds> <kinds: s=suspend/resume t=take+drop c=checkpoint>"""
import json
import subprocess
import sys
import time

meta_mib, gran, gib, rps, secs, kinds = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5]), sys.argv[6]
RAW = "/dev/ortam_vg/exp28_raw"


def sh(c, check=True):
    p = subprocess.run(c, shell=True, capture_output=True, text=True)
    if check and p.returncode:
        raise RuntimeError(c + p.stderr)
    return p.stdout


sec = gib * 2097152
sh(f"dmsetup create x28es_m --table '0 {meta_mib * 2048} linear {RAW} 0'")
sh("dd if=/dev/zero of=/dev/mapper/x28es_m bs=1M count=1 oflag=direct status=none")
sh(f"dmsetup create x28es_l --table '0 {sec} linear {RAW} {64 * 2048}'")
sh(f"dmsetup create x28es --table '0 {sec} era /dev/mapper/x28es_m /dev/mapper/x28es_l {gran}'")
w = subprocess.Popen(f"exec fio --thread --name=w --filename=/dev/mapper/x28es --direct=1 --ioengine=io_uring --rw=randwrite --bs=4k --iodepth=16 --rate_iops=3000 --time_based --runtime={secs + 30} --norandommap >/dev/null 2>&1", shell=True)
out, t0, n, nxt = [], time.monotonic(), 0, 0
try:
    while time.monotonic() - t0 < secs:
        for k in kinds:
            if k == "s":
                sh("dmsetup suspend --nolockfs x28es; dmsetup resume --noudevsync x28es")
            elif k == "t":
                sh("dmsetup message x28es 0 take_metadata_snap; dmsetup message x28es 0 drop_metadata_snap")
            else:
                sh("dmsetup message x28es 0 checkpoint")
            n += 1
            if rps:
                time.sleep(max(0, t0 + n / rps - time.monotonic()))
        if time.monotonic() > nxt:
            f = sh("dmsetup status x28es").split()
            out.append([round(time.monotonic() - t0, 1), n, f[4], f[5] if len(f) > 5 else "?"])
            nxt = time.monotonic() + secs / 12
    time.sleep(float(sys.argv[7]) if len(sys.argv) > 7 else 10)
    f = sh("dmsetup status x28es").split()
    out.append(["after idle", n, f[4], f[5] if len(f) > 5 else "?"])
finally:
    w.kill()
    w.wait()
    for d in ("x28es", "x28es_l", "x28es_m"):
        sh(f"dmsetup remove --retry {d}", check=False)
print(json.dumps({"args": sys.argv[1:], "t_rolls_used_era": out}))
