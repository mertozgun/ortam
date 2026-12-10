#!/usr/bin/env python3
"""exp38: the receipt of gate G4 from /var/tmp/exp38out copied to <dir>: exp38_receipt.py <dir> <out.json>"""
import json
import os
import subprocess
import sys

src, dst = sys.argv[1], sys.argv[2]
summary = json.loads(subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "exp38_sum.py")] + sorted(os.path.join(src, d) for d in os.listdir(src) if os.path.isdir(os.path.join(src, d))),
                                    capture_output=True, text=True, check=True).stdout)


def load(k, n):
    try:
        return json.load(open(os.path.join(src, k, n + ".json")))
    except (OSError, ValueError):
        return None


kernels = {}
for k in sorted(summary):
    s = load(k, "saves")
    kernels[k] = {
        "summary": summary[k],
        "selftest": load(k, "selftest"),
        "misses": load(k, "misses"),
        "passthrough": load(k, "pass"),
        "saves": {kk: s[kk] for kk in ("config", "truth", "summary", "guests", "baseline_s", "elapsed_s") if kk in s} if s else None,
        "host": open(os.path.join(src, k, "host.txt")).read() if os.path.exists(os.path.join(src, k, "host.txt")) else None,
    }
out = {
    "experiment": "exp38",
    "gate": "G4: the marker, its checks and the save path on other kernels; a kernel passes only with 0 differing blocks",
    "host": None,
    "method": {
        "selftest": "exp38_selftest.py: each kind of write on a fresh LV (4 KiB, straddling, 1 MiB, 4 MiB, BLKZEROOUT (hardware Write Zeroes), BLKDISCARD, fallocate modes, a read): the granules marked must be exactly those written, the sectors counted by the program equal to the device's own; generation handover",
        "misses": "exp38_misses.py: bpf prog info recursion_misses before and after 1,000 cuts of one LV (exp42_lib.c x33_cut, ordinary rounds) with three writers at the product's per-VM limits; refusals by check",
        "passthrough": "exp38_pass.py: NVMe IO/IO64/SUBMIT_IO read, ADMIN identify, io_uring passthrough read, SG_IO inquiry; from a process with the node's VM-jail properties (crates/node/src/jail.rs) on its LV (opened itself and given a root-opened read-write fd), root on the LV, root on the raw namespace. Read commands only. Root is answered only on the four NVMe ioctls; io_uring passthrough (EOPNOTSUPP on 6.8 and 6.11, EINVAL on 6.14, 6.17 and 7.0) and SG_IO (ENOTTY) are refused for root as well, so for those two the jail's refusal shows nothing beyond the kernel's own.",
        "resume_c": "exp41_g2.py way C, idle, 3 runs of kill, wedged_D, copyD, drain_stuck, good, late at node oom_score_adj 0 and -900",
        "saves": "exp42_g1.py verify mode: one 2 GiB ext4 LV in a Cloud Hypervisor guest writing 300 random 4 KiB op/s; each save cut by the G1 code, the truth hashed while the LV is held suspended, the committed manifest restored from RustFS into a zeroed LV and compared granule by granule through a 64-bit non-cryptographic hash of each 64 KiB granule (exp42_lib.c x33_hash), not byte by byte; e2fsck of every 5th restore. 300 saves per kernel, 1,500 on 7.0.",
    },
    "kernels": kernels,
    "not_tested": ["md RAID1 and other stacked block layers as physical volume (refused by the product: unit B measured md RAID1 halves that differ under concurrent writes)",
                   "io_uring passthrough on the NVMe character devices (/dev/ng*), which the jail cannot open", "SG_IO on a SCSI device (the NVMe LV and namespace refuse SG_IO for root too, so there was no positive control)", "io_uring passthrough with a positive control (refused for root as well on every kernel)", "arm64", "kernels other than these five"],
    "boot_note": "a first kexec from 6.14 into 6.17 did not come up (the host fell back to 6.8 after about 3 minutes, no journal of the attempt); kexec from 6.8 into 6.17 worked",
}
out["host"] = "fresh-1: 16 threads, 62 GiB, 2 x PM9A3 960 GB (advertises Write Zeroes, 128 KiB), Ubuntu 24.04; volume group on a partition (nvme1n1p3); 6.8.0-151 is the installed kernel, booted normally; the others were booted once each with kexec (boot loader untouched): 6.11 from 6.8, 6.14 from 6.11, 6.17 and 7.0 from 6.8, as the doubled panic=30 in the 6.14 command line shows (exp38_kernels.sh adds it on each kexec))"
json.dump(out, open(dst, "w"), indent=1)
print(dst, os.path.getsize(dst))
