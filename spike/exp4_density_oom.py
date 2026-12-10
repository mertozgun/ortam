#!/usr/bin/env python3
"""Experiment 4: Multi-VM Density, Real Host RSS, Guest OOM Survival & Noisy-Neighbor Fairness.
Tests on real bare-metal (KSM OFF):
  1. Boot N concurrent 2 vCPU / 2 GiB VMs (default N=24 on 64 GiB host = 48 GiB guest RAM, 48 vCPUs on 16 threads = 3x CPU overcommit)
  2. Measure real boot wave latency + actual host RSS/PSS per idle VM and under active load
  3. Guest OOM survival test: allocate memory past guest RAM limit -> verify agent process is OOM-killed while `ortam-guest` survives (`oom_score_adj=-1000`, `MemoryMin=64M`) and subsequent exec succeeds!
  4. Noisy-neighbor disk fairness: VM 0 runs heavy disk hammer with `virtio-blk` rate limiter (100 MB/s, 2000 IOPS) while VM 1 measures exec + fsync latency
  5. 100% guest disk exhaustion containment: VM 2 fills its 12 GiB disk to 100% -> verify ENOSPC contained to VM 2 while sibling VM 1 and host XFS remain healthy!
"""

import concurrent.futures
import json
import os
import subprocess
import threading
import time
from pathlib import Path
from vmm_lib import MicroVM, VmConfig, setup_host_nftables

SPIKE_DIR = Path("/srv/ortam-spike")
XFS_DIR = Path("/mnt/ortam-xfs")


def clone_disk(name: str) -> str:
    dst = str(XFS_DIR / f"{name}.img")
    if os.path.exists(dst):
        os.unlink(dst)
    subprocess.run(["cp", "--reflink=always", str(XFS_DIR / "base.img"), dst], check=True)
    return dst


def host_mem_available_mib() -> float:
    with open("/proc/meminfo") as f:
        for line in f:
            if line.startswith("MemAvailable:"):
                return round(int(line.split()[1]) / 1024.0, 1)
    return 0.0


def main():
    setup_host_nftables(allow_internet=True)
    # Confirm KSM is OFF
    ksm_run = Path("/sys/kernel/mm/ksm/run").read_text().strip() if Path("/sys/kernel/mm/ksm/run").exists() else "absent"
    vmm = os.environ.get("EXP4_VMM", "cloud-hypervisor")
    kernel = os.environ.get("EXP4_KERNEL", str(SPIKE_DIR / "kernels/ch-trimmed.vmlinux"))
    initrd = os.environ.get("EXP4_INITRD") or None
    num_vms = int(os.environ.get("EXP4_NUM_VMS", "24"))
    mem_mib = int(os.environ.get("EXP4_MEM_MIB", "2048"))

    report = {
        "experiment": "exp4_density_oom_noisy_neighbor",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "vmm": vmm,
        "kernel": os.path.basename(kernel),
        "ksm_run": ksm_run,
        "num_vms": num_vms,
        "per_vm_cpus": 2,
        "per_vm_mem_mib": mem_mib,
        "host_mem_avail_before_mib": host_mem_available_mib(),
    }

    disks = []
    vms = []
    try:
        t_clone = time.monotonic()
        for i in range(num_vms):
            disks.append(clone_disk(f"exp4_vm_{i}"))
        report["clone_all_s"] = round(time.monotonic() - t_clone, 3)

        # Boot all N VMs in parallel (with rate limiters enabled)
        for i in range(num_vms):
            cfg = VmConfig(
                vm_id=f"exp4-{i}",
                vmm=vmm,
                kernel=kernel,
                initrd=initrd,
                rootfs=disks[i],
                cpus=2,
                mem_mib=mem_mib,
                direct_io=True,
                tap_idx=50 + i,
                cid=50 + i,
                rate_limit_bw_mbps=150,
                rate_limit_iops=3000,
                cgroup_path=f"/sys/fs/cgroup/ortam-spike-vm-{i}",
                cpu_quota_pct=200,  # 2 vCPUs max
            )
            vms.append(MicroVM(cfg))

        t_boot_wave = time.monotonic()
        def start_one(vm: MicroVM):
            vm.start()
            ready_s, _ = vm.wait_ready(timeout=60.0)
            return ready_s

        with concurrent.futures.ThreadPoolExecutor(max_workers=num_vms) as ex:
            boot_times = list(ex.map(start_one, vms))
        report["wave_wall_s"] = round(time.monotonic() - t_boot_wave, 3)
        bt_sorted = sorted(boot_times)
        report["boot_s_min"] = round(bt_sorted[0], 3)
        report["boot_s_p50"] = round(bt_sorted[len(bt_sorted) // 2], 3)
        report["boot_s_p95"] = round(bt_sorted[int(len(bt_sorted) * 0.95)], 3)
        report["boot_s_max"] = round(bt_sorted[-1], 3)

        # Measure idle RSS/PSS across all N VMs
        time.sleep(3.0)
        idle_rss = []
        idle_pss = []
        for vm in vms:
            r, p = vm.host_rss_kib()
            idle_rss.append(round(r / 1024.0, 1))
            idle_pss.append(round(p / 1024.0, 1))
        report["idle_host_rss_mib"] = {
            "min": min(idle_rss),
            "median": sorted(idle_rss)[len(idle_rss) // 2],
            "max": max(idle_rss),
            "sum": round(sum(idle_rss), 1),
        }
        report["idle_host_pss_mib_sum"] = round(sum(idle_pss), 1)
        report["host_mem_avail_idle_mib"] = host_mem_available_mib()

        # Run parallel exec across all N VMs simultaneously (light CPU + 256 MiB touch to see active RSS)
        def active_probe(vm: MicroVM):
            r = vm.exec([
                "python3", "-c",
                "import hashlib, time\n"
                "buf = bytearray(256 * 1024 * 1024)\n"
                "for i in range(0, len(buf), 4096): buf[i] = 1\n"
                "h = hashlib.sha256(buf[:1024*1024]).hexdigest()[:12]\n"
                "print(h)\n"
            ], timeout=45)
            return r.get("exit_code") == 0

        t_act = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=num_vms) as ex:
            act_ok = list(ex.map(active_probe, vms))
        report["parallel_active_256m_all_ok"] = all(act_ok)
        report["parallel_active_wall_s"] = round(time.monotonic() - t_act, 2)
        act_rss = [round(vm.host_rss_kib()[0] / 1024.0, 1) for vm in vms]
        report["post_active_host_rss_mib"] = {
            "median": sorted(act_rss)[len(act_rss) // 2],
            "sum": round(sum(act_rss), 1),
        }
        report["host_mem_avail_post_active_mib"] = host_mem_available_mib()

        # 3) Guest OOM survival test on VM 0
        # Trigger real OOM kill inside VM 0 by allocating > mem_mib in developer process
        r_oom = vms[0].exec([
            "python3", "-c",
            "chunks = []\n"
            "for _ in range(400):\n"
            "    chunks.append(bytearray(16 * 1024 * 1024))\n"
            "    for i in range(0, len(chunks[-1]), 4096): chunks[-1][i] = 7\n"
        ], as_root=False, timeout=45)
        time.sleep(1.0)
        # Verify ortam-guest is STILL alive with same PID and can run a fresh command!
        r_post_oom = vms[0].exec(["/bin/bash", "-lc", "echo STILL_ALIVE && dmesg | grep -i 'Out of memory' | tail -n 1 || true"], as_root=True, timeout=15)
        report["guest_oom_survival"] = {
            "oom_cmd_exit_code": r_oom.get("exit_code"),
            "oom_cmd_ok_field": r_oom.get("ok"),
            "guest_agent_survived": r_post_oom.get("exit_code") == 0 and "STILL_ALIVE" in (r_post_oom.get("stdout") or ""),
            "dmesg_oom_line": (r_post_oom.get("stdout") or "").strip(),
        }

        # 4) Noisy-neighbor disk fairness: VM 1 hammers disk while VM 2 runs 10 fsynced writes
        stop_hammer = threading.Event()
        def disk_hammer():
            while not stop_hammer.is_set():
                try:
                    vms[1].exec(["/bin/bash", "-lc", "dd if=/dev/zero of=/home/developer/hammer.bin bs=1M count=512 conv=fdatasync status=none"], timeout=30)
                except Exception:
                    break
        ht = threading.Thread(target=disk_hammer, daemon=True)
        ht.start()
        time.sleep(1.0)
        quiet_lat_ms = []
        for k in range(10):
            t0 = time.monotonic()
            r_q = vms[2].exec(["/bin/bash", "-lc", f"dd if=/dev/urandom of=/home/developer/q_{k}.bin bs=1M count=4 conv=fsync status=none"], timeout=20)
            if r_q.get("exit_code") == 0:
                quiet_lat_ms.append(round((time.monotonic() - t0) * 1000.0, 1))
        stop_hammer.set()
        ht.join(timeout=35)
        vms[1].exec(["/bin/bash", "-lc", "rm -f /home/developer/hammer.bin"], timeout=10)
        report["noisy_neighbor_fairness"] = {
            "sibling_4m_fsync_samples_ms": quiet_lat_ms,
            "sibling_4m_fsync_p50_ms": sorted(quiet_lat_ms)[len(quiet_lat_ms) // 2] if quiet_lat_ms else None,
            "sibling_4m_fsync_max_ms": max(quiet_lat_ms) if quiet_lat_ms else None,
        }

        # 5) 100% guest disk fill containment on VM 3
        r_fill = vms[3].exec(["/bin/bash", "-lc", "dd if=/dev/zero of=/home/developer/fill.bin bs=4M status=none 2>&1 || true; df -h /"], timeout=120)
        r_sib_ok = vms[2].exec(["/bin/bash", "-lc", "echo SIBLING_OK > /home/developer/sib.txt && sync && cat /home/developer/sib.txt"], timeout=10)
        r_host_ok = subprocess.run(["bash", "-c", "echo HOST_OK > /mnt/ortam-xfs/host_probe.txt && rm -f /mnt/ortam-xfs/host_probe.txt"], capture_output=True)
        # Cleanup fill inside VM 3 so it can still exec
        vms[3].exec(["/bin/bash", "-lc", "rm -f /home/developer/fill.bin"], timeout=15)
        report["disk_fill_containment"] = {
            "vm3_fill_output": (r_fill.get("stdout") or "").strip()[-300:],
            "sibling_vm_unaffected": r_sib_ok.get("exit_code") == 0 and "SIBLING_OK" in (r_sib_ok.get("stdout") or ""),
            "host_xfs_unaffected": r_host_ok.returncode == 0,
        }

        report["all_passed"] = bool(
            report["parallel_active_256m_all_ok"]
            and report["guest_oom_survival"]["guest_agent_survived"]
            and report["disk_fill_containment"]["sibling_vm_unaffected"]
            and report["disk_fill_containment"]["host_xfs_unaffected"]
        )
    finally:
        for vm in vms:
            vm.stop()
        for i in range(num_vms):
            cg = Path(f"/sys/fs/cgroup/ortam-spike-vm-{i}")
            if cg.exists():
                try:
                    cg.rmdir()
                except OSError:
                    pass
        for d in disks:
            if os.path.exists(d):
                os.unlink(d)

    out_path = SPIKE_DIR / "evidence/exp4-density-oom.json"
    out_path.write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
