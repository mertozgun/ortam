"""Item E's memory sampler, run as root inside the Sandbox. One JSON line a second until the
stop file exists; `summary` reduces the lines to the numbers item E's receipt holds.

    python3 memwatch.py run <samples.jsonl> <stop file>
    python3 memwatch.py summary <samples.jsonl>

It opts out of ortam-guest's memory-low kills (ADR 0028), and its summary counts them: they are
not the kernel's, so /proc/vmstat's oom_kill does not.

Processes are grouped by their command line and measured by PSS (shared pages divided among
their users), so a group's number does not count shared pages twice.
"""

import json
import os
import subprocess
import sys
import time

GROUPS = (
    ("language-servers", ("tsserver", "rust-analyzer", "pyright", "gopls", "clangd", "jdtls")),
    ("vscode-extension-host", ("--type=extensionHost",)),
    ("vscode-server", (".vscode-server",)),
    ("agent", ("claude", "codex", "gemini", "aider", "opencode")),
)
# The rest of the build, by the program's own name.
BUILD = {"cargo", "rustc", "cc", "cc1", "cc1plus", "gcc", "g++", "ld", "ld.lld", "collect2", "mold", "make", "npm", "tsc"}


def meminfo():
    with open("/proc/meminfo") as f:
        return {line.split(":")[0]: int(line.split()[1]) for line in f}


def counter(path, prefix, field):
    with open(path) as f:
        for line in f:
            if line.startswith(prefix):
                return int(line.split(field, 1)[1].split()[0])
    return 0


def groups():
    found = {}
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                cmd = f.read().replace(b"\0", b" ").decode(errors="replace")
            pss = counter(f"/proc/{pid}/smaps_rollup", "Pss:", "Pss:")
        except OSError:
            continue
        name = next((n for n, words in GROUPS if any(w in cmd for w in words)), None)
        # A program of the build anywhere on the command line (`node .../bin/tsc` too).
        if name is None and any(os.path.basename(a) in BUILD for a in cmd.split()):
            name = "build"
        if name:
            found[name] = found.get(name, 0) + pss / 1024
    return found


def run(out, stop):
    with open("/proc/self/oom_score_adj", "w") as f:
        f.write("-1000")  # never ortam-guest's victim: it would end the sampling, not the work
    with open(out, "a", buffering=1) as f:
        while not os.path.exists(stop):
            m = meminfo()
            f.write(json.dumps({
                "t": round(time.time(), 1),
                "total_mib": m["MemTotal"] / 1024,
                "available_mib": m["MemAvailable"] / 1024,
                "psi_full_us": counter("/proc/pressure/memory", "full", "total="),
                "oom_kill": counter("/proc/vmstat", "oom_kill ", "oom_kill"),
                "pss_mib": groups(),
            }) + "\n")
            time.sleep(1.0)


def summary(path):
    rows = []
    with open(path) as f:
        for line in f:
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                pass  # a line cut short when the guest stopped
    if not rows:
        return {"samples": 0}
    peak = {}
    for r in rows:
        for name, mib in r["pss_mib"].items():
            peak[name] = max(peak.get(name, 0), mib)
    return {
        "samples": len(rows),
        "memory_total_mib": rows[0]["total_mib"],
        "min_available_mib": min(r["available_mib"] for r in rows),
        "max_used_mib": max(r["total_mib"] - r["available_mib"] for r in rows),
        "psi_full_ms": (rows[-1]["psi_full_us"] - rows[0]["psi_full_us"]) / 1000,
        "oom_kills": rows[-1]["oom_kill"] - rows[0]["oom_kill"],
        **guest_kills(),
        "peak_pss_mib": {name: round(mib, 1) for name, mib in peak.items()},
    }


def guest_kills():
    """ortam-guest's memory-low signals since the Sandbox booted, from its journal."""
    log = subprocess.run(["journalctl", "-b", "-u", "ortam-guest.service", "-o", "cat"],
                         capture_output=True, text=True, check=True).stdout
    return {"memory_low_terms": log.count("memory_low_term"), "memory_low_kills": log.count("memory_low_kill")}


if __name__ == "__main__":
    if sys.argv[1:2] == ["run"]:
        run(sys.argv[2], sys.argv[3])
    elif sys.argv[1:2] == ["summary"]:
        print(json.dumps(summary(sys.argv[2])))
    else:
        sys.exit(__doc__)
