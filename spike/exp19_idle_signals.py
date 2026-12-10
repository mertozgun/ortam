"""exp19: what a server can see of a Sandbox from outside, per minute, for guests that do
different things. The question: which signals tell a Sandbox nobody uses from one that works
with nobody connected.

Nine Sandboxes run side by side for `--minutes`; none has an SSH session or a running Execution:

  idle           booted and left alone (Ubuntu with dockerd running, no container)
  idle-services  left alone with an idle PostgreSQL and an idle Redis container
  tmux-sleeping  a detached tmux session with an idle shell and a `sleep`
  agent-waiting  a detached loop: one HTTPS request, held open 30-90 s, then 5 s of CPU work
  agent-slow     the same with one request every 5 minutes and no CPU work
  build          a detached loop compiling zstd with `make -j2`
  local-records  a detached loop that stores one 1 KiB record in SQLite every 0.5 s, each
                 committed (rollback journal, fsync): local work with little CPU and no network
  local-records-wal  the same in WAL mode with `synchronous=NORMAL`, which writes less per commit
  local-reader   a detached loop reading one random 64 KiB block of a 3 GiB file every 20 ms,
                 past the guest's page cache (O_DIRECT): reading work that mostly waits

Every 10 s the host reads, per Sandbox: CPU time of the VM's systemd unit (`cpu.stat`), the
read and write counters of its disk (`/sys/block/dm-*/stat`), and the packet and byte counters of its
TAP interface. The receipt holds the per-minute differences.

  python3 spike/exp19_idle_signals.py --git-commit <sha> [--minutes 30]
"""

import argparse
import json
import time
from pathlib import Path

import lab_stack
from lab_stack import Stack, run_cmd

AGENT = r'''
import http.client, random, sys, time
period, work = float(sys.argv[1]), float(sys.argv[2])
while True:
    try:
        c = http.client.HTTPSConnection("www.cloudflare.com", timeout=120)
        c.connect()
        time.sleep(random.uniform(30, 90))           # waiting for the answer
        c.request("GET", "/cdn-cgi/trace"); c.getresponse().read(); c.close()
    except Exception as e:
        print("request failed:", e, flush=True)
    end = time.time() + work
    while time.time() < end:                         # acting on the answer
        sum(i * i for i in range(10000))
    time.sleep(period)
'''

RECORDS = r'''
import os, sqlite3, sys, time
db = sqlite3.connect("/home/developer/records.db")
if sys.argv[1:] == ["wal"]:
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=NORMAL")
db.execute("CREATE TABLE IF NOT EXISTS r (at REAL, body BLOB)")
while True:
    db.execute("INSERT INTO r VALUES (?, ?)", (time.time(), os.urandom(1024)))
    db.commit()
    time.sleep(0.5)
'''

READER = r'''
import mmap, os, random, time
fd = os.open("/home/developer/big", os.O_RDONLY | os.O_DIRECT)
block = mmap.mmap(-1, 65536)
blocks = os.fstat(fd).st_size // 65536
while True:
    os.preadv(fd, [block], random.randrange(blocks) * 65536)
    time.sleep(0.02)
'''

# Each workload runs as a transient system unit, so it outlives the Execution that starts it.
WORKLOADS = {
    "idle": "true",
    "idle-services": "sudo docker run -d --name pg -e POSTGRES_PASSWORD=x postgres:16 >/dev/null && sudo docker run -d --name redis redis:7 >/dev/null",
    "tmux-sleeping": "sudo systemd-run -q --unit work --uid 1000 -p Type=forking -p WorkingDirectory=/home/developer tmux new -d -s main 'sleep 86400' \\; new-window -d",
    "agent-waiting": "sudo systemd-run -q --unit work --uid 1000 python3 /home/developer/agent.py 0 5",
    "agent-slow": "sudo systemd-run -q --unit work --uid 1000 python3 /home/developer/agent.py 240 0",
    "local-records": "sudo systemd-run -q --unit work --uid 1000 python3 /home/developer/records.py",
    "local-records-wal": "sudo systemd-run -q --unit work --uid 1000 python3 /home/developer/records.py wal",
    "local-reader": "head -c 3G /dev/urandom > /home/developer/big && sudo systemd-run -q --unit work --uid 1000 python3 /home/developer/reader.py",
    "build": "git clone -q --depth 1 https://github.com/facebook/zstd /home/developer/zstd && sudo systemd-run -q --unit work --uid 1000 -p WorkingDirectory=/home/developer/zstd bash -c 'while true; do make -j2 >/dev/null 2>&1; make clean >/dev/null 2>&1; done'",
}
ALIVE = {
    "idle-services": "sudo docker ps -q | wc -l",
    "tmux-sleeping": "pgrep -c tmux",
    "agent-waiting": "pgrep -cf agent.py",
    "agent-slow": "pgrep -cf agent.py",
    "build": "systemctl is-active work",
    "local-records": "systemctl is-active work",
    "local-records-wal": "systemctl is-active work",
    "local-reader": "systemctl is-active work",
}


def control_group(sandbox_id):
    """The cgroup of the VM's unit, as systemd places it (`ortam-vm.slice` today)."""
    unit = lab_stack.unit_of(sandbox_id)
    group = run_cmd(["systemctl", "show", "--property=ControlGroup", "--value", unit]).stdout.strip()
    assert group, f"{unit} has no cgroup"
    return group


def counters(stack, sandbox_id, tap, cgroup):
    cpu = dict(line.split() for line in Path(f"/sys/fs/cgroup{cgroup}/cpu.stat").read_text().splitlines())
    dm = Path(f"/dev/{stack.vg}/{lab_stack.lv_of(sandbox_id)}").resolve().name
    disk = Path(f"/sys/block/{dm}/stat").read_text().split()
    net = {k: int(Path(f"/sys/class/net/{tap}/statistics/{k}").read_text()) for k in ("rx_packets", "rx_bytes", "tx_packets", "tx_bytes")}
    return {
        "cpu_usec": int(cpu["usage_usec"]),
        "disk_read_ios": int(disk[0]),
        "disk_read_bytes": int(disk[2]) * 512,
        "disk_write_ios": int(disk[4]),
        "disk_write_bytes": int(disk[6]) * 512,
        # The TAP's receive side is what the guest sent.
        "net_guest_tx_packets": net["rx_packets"],
        "net_guest_tx_bytes": net["rx_bytes"],
        "net_guest_rx_packets": net["tx_packets"],
        "net_guest_rx_bytes": net["tx_bytes"],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--git-commit", required=True)
    ap.add_argument("--minutes", type=int, default=30)
    args = ap.parse_args()
    with Stack(args.git_commit, most_running=len(WORKLOADS), control_args=["--idle-stop-default-secs", "0", "--autosave-interval-secs", "300"]) as stack:
        guests = {}
        for name, start in WORKLOADS.items():
            sbx = stack.create(f"sig-{name}")
            stack.start(sbx)
            tap = json.loads((stack.node_dir / "vms" / f"{sbx}.json").read_text())["tap_name"]
            guests[name] = (sbx, tap, control_group(sbx))
            if name.startswith("agent"):
                stack.sh(sbx, f"cat > /home/developer/agent.py <<'PY'\n{AGENT}\nPY")
            if name.startswith("local-records"):
                stack.sh(sbx, f"cat > /home/developer/records.py <<'PY'\n{RECORDS}\nPY")
            if name == "local-reader":
                stack.sh(sbx, f"cat > /home/developer/reader.py <<'PY'\n{READER}\nPY")
            info, out = stack.sh(sbx, start, timeout_secs=300)
            assert info["exit_code"] == 0, (name, info, out)
        # Boot and the image pulls are over before the first sample.
        time.sleep(120)
        samples = {name: [counters(stack, *guests[name])] for name in guests}
        t0 = time.monotonic()
        for tick in range(1, args.minutes * 6 + 1):
            time.sleep(max(0.0, t0 + tick * 10 - time.monotonic()))
            for name in guests:
                samples[name].append(counters(stack, *guests[name]))
        alive = {name: stack.sh(guests[name][0], check)[1].strip() for name, check in ALIVE.items()}

        def deltas(series, step):
            picked = series[::step]
            return [{k: b[k] - a[k] for k in a} for a, b in zip(picked, picked[1:])]

        report = {
            "experiment": "exp19-idle-signals",
            "git_commit": args.git_commit,
            "host_kernel": run_cmd(["uname", "-r"]).stdout.strip(),
            "minutes": args.minutes,
            "size": "small (2 vCPU, 2 GiB)",
            "autosave_interval_secs": 300,
            "workloads": WORKLOADS,
            "workload_alive_at_the_end": alive,
            "per_minute": {name: deltas(series, 6) for name, series in samples.items()},
            "per_10s_cpu_usec": {name: [d["cpu_usec"] for d in deltas(series, 1)] for name, series in samples.items()},
        }
        lab_stack.write_receipt("exp19-idle-signals", args.git_commit, report)


if __name__ == "__main__":
    main()
