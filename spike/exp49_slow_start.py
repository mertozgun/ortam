"""exp49: are the first minutes after a node takes its group slow for Sandboxes' writes, and why?
Light Sandboxes as exp40's (`--disks`, 300 IOPS of 4 KiB at random in 1 GiB, 10 GiB disks,
autosave every 60 s, 6 per node), their writers started right after the group's take; every minute
one JSON line: the writers' mean write latency over that minute (all of them, as exp40 reads it),
the node's own I/O (/proc/<pid>/io), the saves Control logged as ended in it, the host's drive
(diskstats), CPU, memory (dirty, writeback) and pressure, and in 3 guests their CPU, pressure, vda
and top processes. With `--second N`, the Sandboxes are then deleted, the node's wipe of their disks
is waited for, and as many new ones run N minutes more on the same node (no new take).

  python3 spike/exp49_slow_start.py --git-commit <sha> --pool-device /dev/nvme1n1p3 --device-name nvme1n1p3 \\
      [--first 40] [--second 30] [--label first] > out.jsonl   # as root, in spike/

`spike/exp49_layers.py` beside it samples the layers below (dm, NVMe, the VMMs' threads, cgroups);
`spike/exp49_drive_only.sh` runs a similar I/O mix on the drive alone; `spike/exp49_receipt.py`
makes the receipt from their outputs.
"""

import argparse
import concurrent.futures
import json
import subprocess
import time

import lab_groups
from exp14_vertical_slice_2node import autosaves_logged, epoch, writer_clock, writer_within
from exp40_disks import start_writer
from lab_stack import API, NODE_ID, STATE_ROOT, VG, Stack, http_json

GUEST_PROBE = (
    "head -1 /proc/stat; cat /proc/loadavg; "
    "for f in cpu io memory; do printf '%s ' $f; head -1 /proc/pressure/$f 2>/dev/null || echo none; done; "
    "grep -w vda /proc/diskstats; top -bn1 -w 160 | sed -n 8,12p"
)


def host_read(device):
    stat = open("/proc/stat").readline().split()[1:]
    disk = next(line.split() for line in open("/proc/diskstats") if line.split()[2] == device)
    pressure = {f: open(f"/proc/pressure/{f}").readline().strip() for f in ("cpu", "io")}
    return {"cpu": [int(x) for x in stat], "disk": [int(x) for x in disk[3:]], "pressure": pressure, "at": time.time()}


def host_delta(a, b):
    cpu = [y - x for x, y in zip(a["cpu"], b["cpu"])]
    total = sum(cpu[:8])
    d = [y - x for x, y in zip(a["disk"], b["disk"])]
    secs = b["at"] - a["at"]
    # diskstats: reads, merged, sectors, ms, writes, merged, sectors, ms, in flight, io ms, weighted ms
    ios = d[0] + d[4]
    return {
        "busy": round(1 - (cpu[3] + cpu[4]) / total, 3) if total else None,
        "iowait": round(cpu[4] / total, 3) if total else None,
        "drive_read_mb_s": round(d[2] * 512 / secs / 1e6, 1),
        "drive_write_mb_s": round(d[6] * 512 / secs / 1e6, 1),
        "drive_iops": round(ios / secs),
        "drive_await_ms": round((d[3] + d[7]) / ios, 3) if ios else None,
        "drive_util": round(d[9] / (secs * 1000), 3),
        "pressure": b["pressure"],
    }


def node_io():
    pid = subprocess.run(["pgrep", "-x", "ortam-node"], capture_output=True, text=True).stdout.split()[0]
    return {k: int(v) for k, v in (line.split(": ") for line in open(f"/proc/{pid}/io").read().splitlines())}


def memory():
    info = dict(line.split(":", 1) for line in open("/proc/meminfo"))
    return {k: int(info[k].split()[0]) // 1024 for k in ("Dirty", "Writeback", "Cached", "MemFree")}


def generation(stack, device, label, n, minutes):
    sandboxes = [stack.create(f"{label}-{i}") for i in range(n)]
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        list(pool.map(stack.start, sandboxes))
    booted = time.time()
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda s: start_writer(stack, s, 300, minutes * 60 + 1800, 1024), sandboxes))
    in_guest = lambda s: lambda command: stack.sh(s, command)[1]
    with concurrent.futures.ThreadPoolExecutor(16) as pool:
        offsets = dict(zip(sandboxes, pool.map(lambda s: writer_clock(in_guest(s)), sandboxes)))
    probed = sandboxes[:3]
    print(json.dumps({"generation": label, "booted_at": booted, "writers_from": time.time()}), flush=True)
    start = time.time()
    host, nio = host_read(device), node_io()
    for minute in range(minutes):
        window = (start + 60 * minute, start + 60 * (minute + 1))
        time.sleep(max(0.0, window[1] - time.time()))
        host_now, nio_now, mem = host_read(device), node_io(), memory()
        with concurrent.futures.ThreadPoolExecutor(16) as pool:
            guests = list(pool.map(lambda s: stack.sh(s, GUEST_PROBE)[1], probed))
        # Read 5 s after the minute ends, once the writers' lines for its last seconds are written.
        time.sleep(max(0.0, window[1] + 5 - time.time()))
        with concurrent.futures.ThreadPoolExecutor(16) as pool:
            said = list(pool.map(lambda s: writer_within(in_guest(s), offsets[s], *window), sandboxes))
        means = [w["mean_latency_us"] for w in said if w.get("mean_latency_us") is not None]
        ended = [a for runs in autosaves_logged(STATE_ROOT / "control.log").values() for a in runs if window[0] <= epoch(a["at"]) < window[1]]
        print(json.dumps({
            "generation": label,
            "minute": minute + 1,
            "since_boot_s": round(window[1] - booted),
            "writer_mean_latency_us": round(sum(means) / len(means)) if means else None,
            "writer_worst_mean_us": round(max(means)) if means else None,
            "writers_measured": len(means),
            "node_read_mb": round((nio_now["read_bytes"] - nio["read_bytes"]) / 1e6, 1),
            "node_write_mb": round((nio_now["write_bytes"] - nio["write_bytes"]) / 1e6, 1),
            "saves_ended": len(ended),
            "saves_staged_mb": round(sum(a.get("staged_bytes") or 0 for a in ended) / 1e6, 1),
            "host": host_delta(host, host_now),
            "memory_mib": mem,
            "guests": guests,
        }), flush=True)
        host, nio = host_now, nio_now
    return sandboxes


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--git-commit", required=True)
    ap.add_argument("--pool-device", required=True)
    ap.add_argument("--device-name", required=True, help="the pool device in /proc/diskstats, e.g. nvme1n1p3")
    ap.add_argument("--disks", type=int, default=47)
    ap.add_argument("--first", type=int, default=40)
    ap.add_argument("--second", type=int, default=30, help="0: no second generation")
    ap.add_argument("--label", default="first")
    args = ap.parse_args()
    control_args = ["--idle-stop-default-secs", "0", "--autosave-interval-secs", "60", "--autosave-max-per-node", "6",
                    "--vcpus-per-thread", "3", "--default-disk-gib", "10"]
    with Stack(args.git_commit, most_running=args.disks + 1, control_args=control_args, pool_devices=[args.pool_device]) as stack:
        print(json.dumps({"taken_at": time.time()}), flush=True)
        first = generation(stack, args.device_name, args.label, args.disks, args.first)
        if not args.second:
            return
        # The first generation goes: deleted, and the node's wipe of their disks waited for, so the
        # second does not run beside it.
        def gone(s):
            st, body = http_json("DELETE", f"{API}/v1/sandboxes/{s}")
            return st, body.get("state")
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            deleted = list(pool.map(gone, first))
        print(json.dumps({"deleted": deleted.count((200, "Deleted")), "of": len(first), "answers": sorted({str(d) for d in deleted})}), flush=True)
        waited = lab_groups.wait_wiped(lambda: http_json("GET", f"{API}/v1/nodes")[1]["nodes"], {NODE_ID: VG}, timeout=3 * 3600)
        print(json.dumps({"wiped_after_s": waited, "at": time.time()}), flush=True)
        generation(stack, args.device_name, "second", args.disks, args.second)


if __name__ == "__main__":
    main()
