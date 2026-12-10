#!/usr/bin/env python3
"""exp28: the measurements that need the drive to themselves, one after the other. Run as root. usage: exp28_quiet.py <part>..."""
import json
import subprocess
import sys

W = "/var/tmp/exp28"
HEAVY48 = "aiiiisiiiqiiiiiibiiiiiii"  # 48 disks: 2 of each heavy kind per 24, the rest idle (one 4 KiB write per second)


def run(name, cmd, timeout=1800):
    out = f"{W}/out/{name}.json"
    with open(out, "w") as f, open(out[:-5] + ".err", "w") as e:
        try:
            r = subprocess.run(cmd, stdout=f, stderr=e, timeout=timeout).returncode
        except subprocess.TimeoutExpired:
            r = "timeout"
    print("host", name, "rc", r, flush=True)


def pre(name, sub, *a):
    run(name, ["python3", f"{W}/src/exp28_pre.py", sub, *a])


def pause(name, **c):
    pre(f"pause_{name}", "pause", json.dumps(c))


TR = {"bpf": {"ram": False, "bpf": True}, "era_ram": {"ram": True}}
parts = sys.argv[1:]
if "thick" in parts:
    for s in ("facts", "erase", "sustain", "make", "storm"):
        run(f"thick_{s}", ["python3", f"{W}/src/exp28_thick.py", s], 3600)
if "start" in parts:
    for s in ("make", "storm"):
        run(f"thick_{s}", ["python3", f"{W}/src/exp28_thick.py", s], 3600)
if "cost" in parts:
    pre("cost", "cost")
if "first" in parts:
    pre("first", "first")
# ---- pause distribution, in the form the QEMU side reports it
ONE = dict(disks=1, gib=20, phases=True)
if "one" in parts:  # one 20 GiB disk; every save starts with everything dirty only once, then what was written meanwhile
    for t, c in TR.items():
        pause(f"one_i_{t}", secs=40, kinds="i", gap_s=0.1, dirty_all=False, **ONE, **c)
        pause(f"one_l_{t}", secs=60, kinds="l", gap_s=1, dirty_all=False, **ONE, **c)  # 300 op/s
        pause(f"one_a_{t}", secs=90, kinds="a", gap_s=5, dirty_all=False, **ONE, **c)  # 3,000 op/s
    c = TR["bpf"]
    for k in "asqb":
        pause(f"one_{k}_none", secs=25, kinds=k, era=False, saves=False, disks=1, gib=20)
        pause(f"one_{k}_bpf_nosave", secs=25, kinds=k, saves=False, disks=1, gib=20, **c)
        pause(f"one_{k}_bpf_alldirty", secs=70, kinds=k, gap_s=2, **ONE, **c)
        pause(f"one_{k}_bpf_alldirty_1m", secs=70, kinds=k, gap_s=2, fmt="1m", **ONE, **c)
    for k, n in (("u", "qd1"), ("v", "qd32")):  # no limit at all: what a 4 KiB writer sees in every phase
        pause(f"one_{n}_none", secs=20, kinds=k, era=False, saves=False, disks=1, gib=20)
        pause(f"one_{n}_bpf", secs=60, kinds=k, gap_s=2, max_rounds=8, **ONE, **c)
        pause(f"one_{n}_era_ram", secs=60, kinds=k, gap_s=2, max_rounds=8, **ONE, **TR["era_ram"])
    pause("one_a_bpf_alldirty_300MBs", secs=120, kinds="a", copy_rate=3e8, **ONE, **c)
if "many" in parts:
    c = TR["bpf"]
    M = dict(disks=48, gib=4, wthreads=8, dirty_all=False)
    pause("48_idle_bpf_savers1", secs=40, kinds="i", savers=1, **M, **c)
    pause("48_idle_bpf_savers8", secs=40, kinds="i", savers=8, **M, **c)
    for s_ in (1, 4, 8):
        pause(f"48_300iops_bpf_savers{s_}", secs=60, kinds="l", savers=s_, **M, **c)
    pause("48_300iops_one_at_limit_bpf_savers4", secs=60, kinds="a" + "l" * 47, savers=4, **M, **c)
    pause("48_300iops_bpf_nosave", secs=30, kinds="l", saves=False, **M, **c)
    pause("48_300iops_none", secs=30, kinds="l", saves=False, era=False, **M)
    pause("48_3000iops_none", secs=30, kinds="a", saves=False, era=False, **M)
    pause("48_3000iops_bpf_nosave", secs=30, kinds="a", saves=False, **M, **c)
    pause("48_3000iops_bpf_savers8", secs=90, kinds="a", savers=8, **M, **c)
    pause("48_mixheavy_bpf_savers8", secs=90, kinds="asqb", savers=8, **M, **c)
    pause("8_heavy_alldirty_bpf_savers8", disks=8, gib=20, kinds="asqb", secs=150, savers=8, wthreads=16, dirty_all=True, **c)
    pause("48_300iops_era_savers8", secs=60, kinds="l", savers=8, meta_mib=16, **M, **TR["era_ram"])
if "tight" in parts:  # the last round only when its copy is expected to take under 15 ms, up to 12 rounds
    c = dict(budget=0.015, max_rounds=12, **TR["bpf"])
    for k in "asqb":
        pause(f"tight_one_{k}", secs=70, kinds=k, gap_s=2, **ONE, **c)
    for k, n in (("u", "qd1"), ("v", "qd32")):
        pause(f"tight_one_{n}", secs=60, kinds=k, gap_s=2, **ONE, **c)
    M = dict(disks=48, gib=4, wthreads=8, dirty_all=False)
    pause("tight_48_300iops_savers8", secs=60, kinds="l", savers=8, **M, **c)
    pause("tight_48_300iops_savers48", secs=60, kinds="l", savers=48, gap_s=20, **M, **c)
    pause("tight_48_idle_savers48", secs=40, kinds="i", savers=48, gap_s=10, **M, **c)
    pause("tight_48_3000iops_savers2", secs=90, kinds="a", savers=2, **M, **c)
    pause("tight_48_300iops_one_at_limit_savers4", secs=60, kinds="a" + "l" * 47, savers=4, **M, **c)
    pause("tight_48_3000iops_savers4", secs=90, kinds="a", savers=4, **M, **c)
    pause("tight_48_mixheavy_savers8", secs=90, kinds="asqb", savers=8, **M, **c)
if "live" in parts:  # again, counting only saves that ended while the writers were still writing; final code
    b15 = dict(budget=0.015, max_rounds=12, **TR["bpf"])
    b100 = dict(**TR["bpf"])
    for k in "asq":
        pause(f"live_one_{k}_b15", secs=120, kinds=k, gap_s=2, **ONE, **b15)
        pause(f"live_one_{k}_b100", secs=90, kinds=k, gap_s=2, **ONE, **b100)
    pause("live_one_a_b15_300MBs", secs=180, kinds="a", gap_s=2, copy_rate=3e8, disks=1, gib=20, **b15)
    M = dict(disks=48, gib=4, wthreads=8, dirty_all=False)
    pause("live_48_300iops_savers4", secs=60, kinds="l", savers=4, **M, **b15)
    pause("live_48_300iops_savers8", secs=60, kinds="l", savers=8, **M, **b15)
    for n in (1, 2, 4):
        pause(f"live_48_3000iops_savers{n}", secs=120, kinds="a", savers=n, **M, **b15)
    pause("live_48_mixheavy_savers2", secs=150, kinds="asqb", savers=2, **M, **b15)
    pause("live_48_3000iops_marked", secs=40, kinds="a", saves=False, **M, **b15)
    pause("live_48_3000iops_unmarked", secs=40, kinds="a", saves=False, unmark=True, **M, **b15)
    pause("live_48_300iops_marked", secs=40, kinds="l", saves=False, **M, **b15)
    pause("live_48_300iops_unmarked", secs=40, kinds="l", saves=False, unmark=True, **M, **b15)
print("BATCH_DONE", flush=True)
