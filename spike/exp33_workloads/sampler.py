"""Runs inside a Sandbox as root: every 10 s one line of memory, swap, OOM, CPU and filesystem
numbers to /run/x33/samples.jsonl (memory, not disk), and every minute the memory of the largest
programs."""

import json
import os
import time

MEM = ("MemTotal", "MemFree", "MemAvailable", "Cached", "AnonPages", "Shmem", "SwapTotal", "SwapFree", "SReclaimable", "Dirty")
VM = ("oom_kill", "pswpin", "pswpout", "pgmajfault", "workingset_refault_file")


def table(path):
    with open(path) as f:
        return {line.split()[0].rstrip(":"): int(line.split()[1]) for line in f if len(line.split()) > 1}


def pressure(kind):
    with open(f"/proc/pressure/{kind}") as f:
        return {line.split()[0]: int(line.rsplit("total=", 1)[1]) for line in f}


def programs():
    """RSS in MiB by program name, the twelve largest."""
    rss = {}
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/statm") as f:
                pages = int(f.read().split()[1])
            if pages < 2560:
                continue
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                words = f.read().replace(b"\0", b" ").decode("utf-8", "replace")
            with open(f"/proc/{pid}/comm") as f:
                name = f.read().strip()
        except OSError:
            continue
        for known in ("rust-analyzer", "tsserver", "typingsInstaller", "pylance", "eslintServer", "extensionHost", "fileWatcher", "server-main.js", "ptyHost",
                      "claude", "dockerd", "containerd", "postgres", "redis"):
            if known in words:
                name = known
                break
        rss[name] = rss.get(name, 0) + pages * 4 // 1024
    return sorted(rss.items(), key=lambda kv: -kv[1])[:12]


def main():
    os.makedirs("/run/x33", exist_ok=True)
    with open("/run/x33/samples.jsonl", "a", buffering=1) as out:
        n = 0
        while True:
            mem, vm = table("/proc/meminfo"), table("/proc/vmstat")
            with open("/proc/stat") as f:
                cpu = [int(x) for x in f.readline().split()[1:9]]
            fs = os.statvfs("/")
            line = {
                "t": round(time.time(), 1),
                "mem_kib": {k: mem[k] for k in MEM},
                "vm": {k: vm[k] for k in VM},
                "psi_us": {k: pressure(k) for k in ("memory", "cpu", "io")},
                "cpu_ticks": cpu,
                "fs_used": (fs.f_blocks - fs.f_bfree) * fs.f_frsize,
                "fs_size": fs.f_blocks * fs.f_frsize,
                "fs_avail": fs.f_bavail * fs.f_frsize,
                "inodes_used": fs.f_files - fs.f_ffree,
                "inodes_free": fs.f_favail,
            }
            if n % 6 == 0:
                line["programs_mib"] = programs()
            out.write(json.dumps(line, separators=(",", ":")) + "\n")
            n += 1
            time.sleep(10)


main()
