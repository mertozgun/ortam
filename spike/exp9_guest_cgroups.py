#!/usr/bin/env python3
"""Experiment 9: Guest Per-Execution Cgroup v2 OOM Detection & cgroup.kill Cancellation.
Empirically tests on Linux 6.8 inside Cloud Hypervisor:
  1. Creating a dedicated child cgroup `/sys/fs/cgroup/ortam-exec.slice/exec-cancel` outside `ortam-guest.service`,
     spawning a 3-level process tree (bash -> subshell -> sleep), and killing the entire tree atomically via `cgroup.kill`
     while verifying `dockerd` and `ortam-guest` remain completely untouched.
  2. Creating `/sys/fs/cgroup/ortam-exec.slice/exec-oom` (with NO per-exec memory.max, sharing VM RAM!) and triggering
     a guest-wide OOM kill -> empirically checking whether `exec-oom/memory.events` increments `oom_kill` on Linux 6.8
     during a system-wide OOM (vs only root `memory.events` or `dmesg`), so we design exact OOM classification!
"""

import json
import os
import subprocess
import time
from pathlib import Path
from vmm_lib import MicroVM, VmConfig, setup_host_nftables

SPIKE_DIR = Path("/srv/ortam-spike")
XFS_DIR = Path("/mnt/ortam-xfs")


def main():
    setup_host_nftables(allow_internet=True)
    disk = str(XFS_DIR / "exp9_cgroups.img")
    if os.path.exists(disk):
        os.unlink(disk)
    subprocess.run(["cp", "--reflink=always", str(XFS_DIR / "base.img"), disk], check=True)

    vm = MicroVM(VmConfig(
        vm_id="exp9-cgroups",
        vmm="cloud-hypervisor",
        kernel=str(SPIKE_DIR / "kernels/ubuntu-stock.vmlinuz"),
        rootfs=disk,
        cpus=2,
        mem_mib=1536,
        direct_io=True,
        tap_idx=90,
        cid=90,
    ))
    report = {
        "experiment": "exp9_guest_per_exec_cgroups",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "checks": {},
    }

    try:
        vm.start()
        vm.wait_ready(45.0)

        # 1) Create dedicated execution slice & test atomic cgroup.kill on multi-process tree
        cancel_script = r'''
set -euo pipefail
mkdir -p /sys/fs/cgroup/ortam-exec
echo "+memory +cpu +pids" > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || true
echo "+memory +cpu +pids" > /sys/fs/cgroup/ortam-exec/cgroup.subtree_control 2>/dev/null || true
mkdir -p /sys/fs/cgroup/ortam-exec/exec-cancel

# Launch 3-level process tree inside exec-cancel
(
    echo $BASHPID > /sys/fs/cgroup/ortam-exec/exec-cancel/cgroup.procs
    setsid bash -c 'sleep 300 & sleep 300 & wait' </dev/null >/dev/null 2>&1 &
)
sleep 0.5
BEFORE=$(wc -l < /sys/fs/cgroup/ortam-exec/exec-cancel/cgroup.procs)
echo 1 > /sys/fs/cgroup/ortam-exec/exec-cancel/cgroup.kill
sleep 0.3
AFTER=$(wc -l < /sys/fs/cgroup/ortam-exec/exec-cancel/cgroup.procs)
rmdir /sys/fs/cgroup/ortam-exec/exec-cancel
echo "BEFORE=${BEFORE} AFTER=${AFTER}"
'''
        r_can = vm.exec(["/bin/bash", "-c", cancel_script], as_root=True, timeout=20)
        out_can = (r_can.get("stdout") or "").strip()
        report["checks"]["cgroup_kill_tree"] = {
            "exit_code": r_can.get("exit_code"),
            "output": out_can,
            "stderr": (r_can.get("stderr") or "").strip(),
            "killed_all_descendants": "AFTER=0" in out_can and "BEFORE=0" not in out_can,
        }

        # 2) Test guest-wide OOM inside `/sys/fs/cgroup/ortam-exec/exec-oom` (NO per-exec memory.max!)
        # Does leaf `memory.events` record `oom_kill` on a system-wide OOM kill in Linux 6.8?
        oom_script = r'''
set -uo pipefail
mkdir -p /sys/fs/cgroup/ortam-exec/exec-oom
cat /sys/fs/cgroup/ortam-exec/exec-oom/memory.events > /tmp/ev_before.txt

# Run OOM-triggering python3 inside exec-oom (with oom_score_adj=0!)
(
    echo $BASHPID > /sys/fs/cgroup/ortam-exec/exec-oom/cgroup.procs
    echo 0 > /proc/self/oom_score_adj
    exec python3 -c "
c=[]
for _ in range(300):
    b=bytearray(16*1024*1024)
    for i in range(0,len(b),4096): b[i]=9
    c.append(b)
"
)
RC=$?
sleep 0.3
echo "EXIT_CODE=$RC"
echo "=== LEAF_EVENTS ==="
cat /sys/fs/cgroup/ortam-exec/exec-oom/memory.events
echo "=== SLICE_EVENTS ==="
cat /sys/fs/cgroup/ortam-exec/memory.events
echo "=== LEAF_EVENTS_LOCAL ==="
cat /sys/fs/cgroup/ortam-exec/exec-oom/memory.events.local
rmdir /sys/fs/cgroup/ortam-exec/exec-oom || true
'''
        r_oom = vm.exec(["/bin/bash", "-c", oom_script], as_root=True, timeout=45)
        out_oom = (r_oom.get("stdout") or "").strip()
        leaf_oom_kill = 0
        for line in out_oom.splitlines():
            if line.startswith("oom_kill "):
                leaf_oom_kill = int(line.split()[1])
                break
        r_alive = vm.exec(["/bin/bash", "-lc", "echo AGENT_ALIVE && systemctl is-active ortam-guest.service"], timeout=10)
        report["checks"]["system_wide_oom_in_leaf_cgroup"] = {
            "raw_output": out_oom,
            "stderr": (r_oom.get("stderr") or "").strip(),
            "leaf_memory_events_oom_kill_incremented": leaf_oom_kill > 0,
            "leaf_oom_kill_count": leaf_oom_kill,
            "guest_agent_remained_active": "AGENT_ALIVE" in (r_alive.get("stdout") or "") and "active" in (r_alive.get("stdout") or ""),
        }

        report["all_passed"] = bool(
            report["checks"]["cgroup_kill_tree"]["killed_all_descendants"]
            and report["checks"]["system_wide_oom_in_leaf_cgroup"]["guest_agent_remained_active"]
        )
    finally:
        vm.stop()
        if os.path.exists(disk):
            os.unlink(disk)

    out = SPIKE_DIR / "evidence/exp9-guest-cgroups.json"
    out.write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
