"""exp49's per-layer sampler, run as root beside spike/exp49_slow_start.py. Every minute one JSON
line: write await on the Sandboxes' dm devices (all `*_sbx_*` together) and on the NVMe partition,
the cloud-hypervisor threads' CPU time and run-queue delay (schedstat), the VM units' io and cpu
pressure and CPU throttling (cgroup v2), how many dm devices were seen suspended in 5 s looks
(cuts), and the trash volumes left to wipe. Runs until --until-file exists or --hours pass."""

import argparse
import glob
import json
import os
import subprocess
import time


def dm_devices():
    out = {}
    for d in glob.glob("/sys/block/dm-*"):
        try:
            name = open(f"{d}/dm/name").read().strip()
        except OSError:
            continue
        out[os.path.basename(d)] = name
    return out


def blockstat(dev):
    f = open(f"/sys/block/{dev}/stat").read().split() if os.path.exists(f"/sys/block/{dev}/stat") else open(f"/sys/class/block/{dev}/stat").read().split()
    # reads, merged, sectors, ticks, writes, merged, sectors, ticks, in flight, io ticks, weighted
    return [int(x) for x in f[:11]]


def sandbox_disks():
    return {dev: name for dev, name in dm_devices().items() if "sbx_" in name}


def sum_stats(devs):
    total = [0] * 11
    for dev in devs:
        try:
            for i, v in enumerate(blockstat(dev)):
                total[i] += v
        except OSError:
            pass
    return total


def await_of(a, b):
    w, wt = b[4] - a[4], b[7] - a[7]
    r, rt = b[0] - a[0], b[3] - a[3]
    return {"writes": w, "write_await_ms": round(wt / w, 3) if w else None, "reads": r, "read_await_ms": round(rt / r, 3) if r else None}


def vmm_tasks():
    pids = subprocess.run(["pgrep", "-f", "^/srv/ortam-spike/bin/cloud-hypervisor"], capture_output=True, text=True).stdout.split()
    tasks = {}
    for pid in pids:
        for t in glob.glob(f"/proc/{pid}/task/*"):
            try:
                cpu, delay, slices = (int(x) for x in open(f"{t}/schedstat").read().split())
                comm = open(f"{t}/comm").read().strip()
            except (OSError, ValueError):
                continue
            tasks[t] = (comm, cpu, delay, slices)
    return tasks


def vm_cgroups():
    return glob.glob("/sys/fs/cgroup/ortam.slice/ortam-vm.slice/ortam-vm-*.service")


def cgroup_read(cg):
    out = {}
    try:
        for line in open(f"{cg}/cpu.stat"):
            k, v = line.split()
            if k in ("usage_usec", "throttled_usec", "nr_throttled"):
                out[k] = int(v)
        for kind in ("io", "cpu"):
            line = open(f"{cg}/{kind}.pressure").readline().split()
            out[f"{kind}_some_total"] = int(line[4].split("=")[1])
    except (OSError, IndexError, ValueError):
        pass
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--device", default="nvme1n1p3")
    ap.add_argument("--until-file", required=True)
    ap.add_argument("--hours", type=float, default=4)
    args = ap.parse_args()
    end = time.time() + args.hours * 3600
    disks = sandbox_disks()
    s_disks, s_nvme, s_tasks = sum_stats(disks), blockstat(args.device), vmm_tasks()
    s_cg = {cg: cgroup_read(cg) for cg in vm_cgroups()}
    while time.time() < end and not os.path.exists(args.until_file):
        suspended_looks, started = [], time.time()
        while time.time() - started < 60:
            info = subprocess.run(["dmsetup", "info", "-c", "--noheadings", "-o", "name,suspended"], capture_output=True, text=True).stdout
            suspended_looks.append(sum(1 for line in info.splitlines() if "sbx_" in line and line.rstrip().endswith("Suspended")))
            time.sleep(5)
        disks_now = sandbox_disks()
        if set(disks_now) != set(disks):
            # Sandboxes came or went: this minute's delta is over the devices seen at both ends.
            # As run, this minute's dm delta is near empty (both ends read here) and the next one's
            # starts from the old devices and ends at the new set: exp49_receipt.py leaves the dm
            # figures of both minutes out.
            both = set(disks_now) & set(disks)
            s_disks, disks = sum_stats(both), disks_now
            e_disks = sum_stats(both)
        else:
            e_disks = sum_stats(disks)
        e_nvme, e_tasks = blockstat(args.device), vmm_tasks()
        cpu = delay = slices = 0
        per_comm = {}
        for t, (comm, c, d, n) in e_tasks.items():
            if t in s_tasks:
                dc, dd, dn = c - s_tasks[t][1], d - s_tasks[t][2], n - s_tasks[t][3]
                cpu, delay, slices = cpu + dc, delay + dd, slices + dn
                pc = per_comm.setdefault(comm, [0, 0, 0])
                pc[0], pc[1], pc[2] = pc[0] + dc, pc[1] + dd, pc[2] + dn
        e_cg = {cg: cgroup_read(cg) for cg in vm_cgroups()}
        cg_sum = {}
        for cg, now in e_cg.items():
            before = s_cg.get(cg, {})
            for k, v in now.items():
                if k in before:
                    cg_sum[k] = cg_sum.get(k, 0) + v - before[k]
        trash = subprocess.run(["sh", "-c", "lvs --noheadings -o lv_name 2>/dev/null | grep -c trash_"], capture_output=True, text=True).stdout.strip()
        print(json.dumps({
            "at": round(time.time()),
            "sandbox_disks": len(disks),
            "dm": await_of(s_disks, e_disks),
            "nvme": await_of(s_nvme, e_nvme),
            "vmm_threads": {"cpu_s": round(cpu / 1e9, 2), "run_delay_s": round(delay / 1e9, 2), "slices": slices,
                            "by_name": {k: {"cpu_s": round(v[0] / 1e9, 2), "run_delay_s": round(v[1] / 1e9, 2), "delay_ms_per_slice": round(v[1] / 1e6 / v[2], 3) if v[2] else None} for k, v in sorted(per_comm.items(), key=lambda kv: -kv[1][1])[:6]}},
            "vm_cgroups": {"count": len(e_cg), "io_some_s": round(cg_sum.get("io_some_total", 0) / 1e6, 2), "cpu_some_s": round(cg_sum.get("cpu_some_total", 0) / 1e6, 2),
                           "throttled_s": round(cg_sum.get("throttled_usec", 0) / 1e6, 2), "usage_s": round(cg_sum.get("usage_usec", 0) / 1e6, 2)},
            "suspended_seen": {"looks": len(suspended_looks), "max": max(suspended_looks, default=0), "sum": sum(suspended_looks)},
            "trash_volumes": trash,
        }), flush=True)
        s_disks, s_nvme, s_tasks, s_cg = e_disks, e_nvme, e_tasks, e_cg


if __name__ == "__main__":
    main()
