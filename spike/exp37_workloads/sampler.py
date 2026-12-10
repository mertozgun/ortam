"""Inside a Sandbox. Once a second: MemAvailable, memory PSI, OOM kills, major faults and refaults,
as JSON lines in /run/x36/guest.jsonl. Four times a second, as the guest's memory watch reads:
MemAvailable, the memory PSI and the file refault counter, in /run/x36/fast.jsonl. Each line's time
is taken after its files are read; the ticks keep to a 250 ms grid, and a read that takes longer
skips ticks."""
import json
import time


def psi(path):
    out = {}
    for line in open(path):
        kind, *fields = line.split()
        out[kind] = {k: float(v) for k, v in (f.split("=") for f in fields)}
    return out


def vmstat(keys):
    out = {}
    for line in open("/proc/vmstat"):
        k, v = line.split()
        if k in keys:
            out[k] = int(v)
    return out


slow = open("/run/x36/guest.jsonl", "a", buffering=1)
fast = open("/run/x36/fast.jsonl", "a", buffering=1)
tick, start, last_second = 0, time.monotonic(), -1
while True:
    mem = {}
    for line in open("/proc/meminfo"):
        k, v = line.split(":")
        if k in ("MemTotal", "MemAvailable", "AnonPages", "Cached"):
            mem[k] = int(v.split()[0])
    whole = psi("/proc/pressure/memory")
    vm = vmstat(("oom_kill", "pgmajfault", "workingset_refault_anon", "workingset_refault_file"))
    now = round(time.time(), 3)
    fast.write(json.dumps({"t": now, "total_kib": mem["MemTotal"], "avail_kib": mem["MemAvailable"],
                           "some_avg10": whole["some"]["avg10"], "full_avg10": whole["full"]["avg10"],
                           "some_total_us": whole["some"]["total"], "full_total_us": whole["full"]["total"],
                           "refault_file": vm["workingset_refault_file"]}) + "\n")
    if tick // 4 != last_second:
        slow.write(json.dumps({"t": now, "mem_mib": {k: v // 1024 for k, v in mem.items()}, "psi": whole, "vm": vm}) + "\n")
        last_second = tick // 4
    # The next tick of the grid not yet passed: a stalled read skips ticks rather than catching up.
    tick = max(tick + 1, int((time.monotonic() - start) / 0.25) + 1)
    time.sleep(max(0.0, start + tick * 0.25 - time.monotonic()))
