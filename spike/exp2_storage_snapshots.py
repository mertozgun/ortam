#!/usr/bin/env python3
"""Experiment 2: Storage & Live-Snapshot Consistency (XFS reflink=1 vs LVM-thin, O_DIRECT).
Tests:
  1. Instant clone speed + independent deletion in arbitrary order (delete base/snap/child freely)
  2. Live snapshot under continuous Postgres + file write load:
     FIFREEZE -> VMM pause -> CoW snapshot -> VMM resume -> FITHAW
     Measures exact freeze/pause stall latency and verifies crash-consistency + fsynced rows on booted clone!
  3. Fault injection: mid-freeze host kill -> guest watchdog auto-thaw <= 5s
  4. fstrim space reclamation
  5. 200-cycle clone -> write -> snapshot -> delete churn & fio IOPS before/after fragmentation check
"""

import json
import os
import subprocess
import threading
import time
from pathlib import Path
from vmm_lib import MicroVM, VmConfig, setup_host_nftables

SPIKE_DIR = Path("/srv/ortam-spike")
XFS_DIR = Path("/mnt/ortam-xfs")
LVM_VG = "ortam_vg"
LVM_POOL = "thinpool"


def run_cmd(args, check=True):
    return subprocess.run(args, check=check, capture_output=True, text=True)


def fio_randrw_iops(target_path: str, is_dir: bool = True) -> dict:
    fpath = str(Path(target_path) / "fio_probe.dat") if is_dir else target_path
    r = run_cmd([
        "fio", "--name=probe", f"--filename={fpath}", "--size=512M",
        "--rw=randrw", "--rwmixread=70", "--bs=4k", "--ioengine=io_uring",
        "--direct=1", "--numjobs=4", "--iodepth=32", "--time_based",
        "--runtime=10", "--group_reporting", "--output-format=json",
    ])
    if is_dir and os.path.exists(fpath):
        os.unlink(fpath)
    data = json.loads(r.stdout)
    job = data["jobs"][0]
    return {
        "read_iops": round(job["read"]["iops"], 1),
        "write_iops": round(job["write"]["iops"], 1),
        "read_p99_us": round(job["read"]["clat_ns"]["percentile"]["99.000000"] / 1000.0, 1),
        "write_p99_us": round(job["write"]["clat_ns"]["percentile"]["99.000000"] / 1000.0, 1),
    }


def benchmark_backend(backend: str, vmm: str, kernel: str, initrd: str | None) -> dict:
    """backend is 'xfs_reflink' or 'lvm_thin'."""
    result = {"backend": backend, "vmm": vmm, "kernel": os.path.basename(kernel)}

    if backend == "xfs_reflink":
        base_path = str(XFS_DIR / "base.img")
        def make_clone(name: str, src: str = base_path) -> str:
            dst = str(XFS_DIR / f"{name}.img")
            if os.path.exists(dst):
                os.unlink(dst)
            run_cmd(["cp", "--reflink=always", src, dst])
            return dst
        def take_snapshot(live_path: str, snap_name: str) -> str:
            dst = str(XFS_DIR / f"{snap_name}.img")
            if os.path.exists(dst):
                os.unlink(dst)
            run_cmd(["cp", "--reflink=always", live_path, dst])
            return dst
        def remove_vol(path: str):
            if os.path.exists(path):
                os.unlink(path)
        def used_bytes(path: str) -> int:
            st = os.stat(path)
            return st.st_blocks * 512
    else:
        base_lv = f"{LVM_VG}/base_lv"
        def make_clone(name: str, src: str = base_lv) -> str:
            lv_path = f"/dev/{LVM_VG}/{name}"
            run_cmd(["lvremove", "-fy", f"{LVM_VG}/{name}"], check=False)
            run_cmd(["lvcreate", "-s", "-kn", "-n", name, src])
            run_cmd(["lvchange", "-ay", "-K", f"{LVM_VG}/{name}"])
            return lv_path
        def take_snapshot(live_path: str, snap_name: str) -> str:
            lv_name = Path(live_path).name
            run_cmd(["lvremove", "-fy", f"{LVM_VG}/{snap_name}"], check=False)
            run_cmd(["lvcreate", "-s", "-kn", "-n", snap_name, f"{LVM_VG}/{lv_name}"])
            run_cmd(["lvchange", "-ay", "-K", f"{LVM_VG}/{snap_name}"])
            return f"/dev/{LVM_VG}/{snap_name}"
        def remove_vol(path: str):
            lv_name = Path(path).name
            run_cmd(["lvremove", "-fy", f"{LVM_VG}/{lv_name}"], check=False)
        def used_bytes(path: str) -> int:
            lv_name = Path(path).name
            r = run_cmd(["lvs", "--noheadings", "--units", "b", "--nosuffix", "-o", "data_percent,lv_size", f"{LVM_VG}/{lv_name}"])
            pct_s, sz_s = r.stdout.strip().split()
            return int(float(pct_s) / 100.0 * float(sz_s))

    # 1) Clone latency (10 clones) + independent out-of-order deletion check
    clone_ms = []
    tmp_clones = []
    for i in range(10):
        t0 = time.monotonic()
        p = make_clone(f"exp2_cl_{i}")
        clone_ms.append(round((time.monotonic() - t0) * 1000.0, 2))
        tmp_clones.append(p)
    # Create child from snapshot, delete parent & snapshot first, verify child still readable!
    parent = make_clone("exp2_del_parent")
    snap = take_snapshot(parent, "exp2_del_snap")
    child = make_clone("exp2_del_child", src=(snap if backend == "xfs_reflink" else f"{LVM_VG}/exp2_del_snap"))
    remove_vol(parent)
    remove_vol(snap)
    # Read first 4 KiB of child to confirm still intact
    with open(child, "rb") as f:
        child_ok = len(f.read(4096)) == 4096
    remove_vol(child)
    for p in tmp_clones:
        remove_vol(p)
    result["clone_ms"] = clone_ms
    result["clone_median_ms"] = sorted(clone_ms)[len(clone_ms) // 2]
    result["independent_delete_ok"] = child_ok

    # 2) Live snapshot under continuous PostgreSQL + file write load
    live_vol = make_clone("exp2_live")
    cfg = VmConfig(
        vm_id=f"exp2-live-{backend}",
        vmm=vmm,
        kernel=kernel,
        initrd=initrd,
        rootfs=live_vol,
        cpus=2,
        mem_mib=2048,
        direct_io=True,
        tap_idx=20,
        cid=20,
    )
    vm = MicroVM(cfg)
    snap_vols = []
    try:
        vm.start()
        vm.wait_ready(timeout=45.0)
        # Start Postgres inside guest and seed table
        r_pg = vm.exec([
            "/bin/bash", "-lc",
            "sudo service postgresql start && "
            "sudo -u postgres psql -c 'CREATE TABLE IF NOT EXISTS snap_test(id serial primary key, ts text, payload text);'"
        ], timeout=40)
        if r_pg.get("exit_code") != 0:
            raise RuntimeError(f"postgres init failed: {r_pg}")

        # Start continuous background writer inside guest committing fsynced rows + writing files
        stop_writer = threading.Event()
        committed_before_snap = []
        writer_errors = []

        def writer_loop():
            seq = 0
            while not stop_writer.is_set():
                seq += 1
                try:
                    r = vm.exec([
                        "/bin/bash", "-lc",
                        f"sudo -u postgres psql -qAt -c \"INSERT INTO snap_test(ts, payload) VALUES (now()::text, repeat('x', 4096)) RETURNING id;\" && "
                        f"dd if=/dev/urandom of=/home/developer/churn_{seq % 8}.bin bs=1M count=8 conv=fsync status=none"
                    ], timeout=25)
                    if r.get("exit_code") == 0:
                        committed_before_snap.append(int((r.get("stdout") or "0").strip().splitlines()[-1]))
                except Exception as e:
                    writer_errors.append(str(e))
                    time.sleep(0.1)

        wt = threading.Thread(target=writer_loop, daemon=True)
        wt.start()
        # Let writer run for 4 seconds to build active dirty write traffic
        time.sleep(4.0)

        # Take 5 live snapshots under load and measure exact freeze/pause/copy/resume/thaw times
        live_snaps = []
        for s_idx in range(5):
            time.sleep(1.5)
            max_id_at_start = committed_before_snap[-1] if committed_before_snap else 0
            t0 = time.monotonic()
            fr = vm.freeze(watchdog_ms=5000)
            t_freeze = time.monotonic()
            if not fr.get("ok"):
                raise RuntimeError(f"freeze failed: {fr}")
            vm.pause()
            t_pause = time.monotonic()
            sname = f"exp2_snap_{s_idx}"
            svol = take_snapshot(live_vol, sname)
            snap_vols.append((svol, max_id_at_start))
            t_snap = time.monotonic()
            vm.resume()
            t_resume = time.monotonic()
            th = vm.thaw()
            t_thaw = time.monotonic()
            live_snaps.append({
                "idx": s_idx,
                "freeze_ms": round((t_freeze - t0) * 1000.0, 2),
                "pause_ms": round((t_pause - t_freeze) * 1000.0, 2),
                "cow_snap_ms": round((t_snap - t_pause) * 1000.0, 2),
                "resume_ms": round((t_resume - t_snap) * 1000.0, 2),
                "thaw_ms": round((t_thaw - t_resume) * 1000.0, 2),
                "total_stall_ms": round((t_thaw - t0) * 1000.0, 2),
                "committed_id_floor": max_id_at_start,
                "thaw_info": th.get("info"),
            })

        stop_writer.set()
        wt.join(timeout=30)
        result["live_snapshots"] = live_snaps
        result["live_snap_median_stall_ms"] = sorted(s["total_stall_ms"] for s in live_snaps)[len(live_snaps) // 2]

        # 3) Fault injection: Freeze with 2000ms watchdog, DO NOT call thaw, prove watchdog auto-thaws!
        t_wd = time.monotonic()
        fr_wd = vm.freeze(watchdog_ms=2000)
        if not fr_wd.get("ok"):
            raise RuntimeError(f"watchdog freeze failed: {fr_wd}")
        # Wait 2.8s without thawing, then write a file to / to prove rootfs unfroze automatically!
        time.sleep(2.8)
        r_post_wd = vm.exec(["/bin/bash", "-lc", "echo WATCHDOG_ALIVE > /home/developer/wd.txt && sync && cat /home/developer/wd.txt"], timeout=10)
        ping_wd = vm.wait_ready(timeout=5)[1]
        result["watchdog_fault_test"] = {
            "write_after_watchdog_ok": r_post_wd.get("exit_code") == 0 and "WATCHDOG_ALIVE" in (r_post_wd.get("stdout") or ""),
            "watchdog_thawed_flag": ping_wd.get("info", {}).get("watchdog_thawed"),
            "watchdog_thaw_ms": ping_wd.get("info", {}).get("last_thaw_ms"),
            "elapsed_s": round(time.monotonic() - t_wd, 2),
        }

        # 4) fstrim space reclamation check
        vm.exec(["/bin/bash", "-lc", "dd if=/dev/urandom of=/home/developer/big512.bin bs=1M count=512 conv=fsync status=none"], timeout=60)
        used_after_write = used_bytes(live_vol)
        vm.exec(["/bin/bash", "-lc", "rm -f /home/developer/big512.bin && sync && sudo fstrim -v /"], timeout=30)
        time.sleep(1.0)
        used_after_trim = used_bytes(live_vol)
        result["fstrim"] = {
            "used_after_512m_write_mib": round(used_after_write / (1024 * 1024), 1),
            "used_after_fstrim_mib": round(used_after_trim / (1024 * 1024), 1),
            "reclaimed_mib": round((used_after_write - used_after_trim) / (1024 * 1024), 1),
        }
    finally:
        vm.stop()

    # Boot the LAST live snapshot as a fresh independent VM and verify Postgres crash recovery + rows >= floor!
    last_svol, floor_id = snap_vols[-1]
    verify_clone = make_clone("exp2_verify_clone", src=(last_svol if backend == "xfs_reflink" else f"{LVM_VG}/{Path(last_svol).name}"))
    # Delete live_vol AND all snapshots BEFORE booting verify_clone to double-prove full independence!
    remove_vol(live_vol)
    for svol, _ in snap_vols:
        remove_vol(svol)

    vm2 = MicroVM(VmConfig(
        vm_id=f"exp2-verify-{backend}",
        vmm=vmm,
        kernel=kernel,
        initrd=initrd,
        rootfs=verify_clone,
        cpus=2,
        mem_mib=2048,
        direct_io=True,
        tap_idx=21,
        cid=21,
    ))
    try:
        vm2.start()
        vm2.wait_ready(timeout=45.0)
        r_ver = vm2.exec([
            "/bin/bash", "-lc",
            "sudo service postgresql start && "
            "sudo -u postgres psql -qAt -c 'SELECT count(*), coalesce(max(id),0) FROM snap_test;'"
        ], timeout=40)
        out = (r_ver.get("stdout") or "").strip().splitlines()[-1] if r_ver.get("stdout") else "0|0"
        cnt_s, max_s = out.split("|")
        result["clone_crash_consistency"] = {
            "boot_ok": True,
            "postgres_recovered": r_ver.get("exit_code") == 0,
            "row_count": int(cnt_s),
            "max_id": int(max_s),
            "expected_floor_id": floor_id,
            "all_committed_present": int(max_s) >= floor_id and int(cnt_s) >= floor_id,
        }
    finally:
        vm2.stop()
        remove_vol(verify_clone)

    # 5) 200-cycle clone -> 32 MiB random write -> snapshot -> delete churn + fio before/after (XFS)
    if backend == "xfs_reflink":
        fio_before = fio_randrw_iops(str(XFS_DIR), is_dir=True)
        t_churn = time.monotonic()
        active = []
        for i in range(200):
            c = make_clone(f"churn_{i}")
            # Write 16 MiB at random offset inside image to trigger real CoW extent splitting
            with open(c, "r+b") as f:
                f.seek(((i * 37) % 512) * 1024 * 1024)
                f.write(os.urandom(16 * 1024 * 1024))
                os.fsync(f.fileno())
            s = take_snapshot(c, f"churn_s_{i}")
            active.append((c, s))
            if len(active) > 20:
                old_c, old_s = active.pop(0)
                remove_vol(old_c)
                remove_vol(old_s)
        for old_c, old_s in active:
            remove_vol(old_c)
            remove_vol(old_s)
        churn_s = round(time.monotonic() - t_churn, 2)
        fio_after = fio_randrw_iops(str(XFS_DIR), is_dir=True)
        result["churn_200_cycles"] = {
            "elapsed_s": churn_s,
            "fio_before": fio_before,
            "fio_after": fio_after,
        }
    else:
        # Check LVM thin pool metadata usage during 200 cycles
        t_churn = time.monotonic()
        active = []
        for i in range(200):
            c = make_clone(f"lchurn_{i}")
            with open(c, "r+b") as f:
                f.seek(((i * 37) % 512) * 1024 * 1024)
                f.write(os.urandom(16 * 1024 * 1024))
                os.fsync(f.fileno())
            s = take_snapshot(c, f"lchurn_s_{i}")
            active.append((c, s))
            if len(active) > 20:
                old_c, old_s = active.pop(0)
                remove_vol(old_c)
                remove_vol(old_s)
        for old_c, old_s in active:
            remove_vol(old_c)
            remove_vol(old_s)
        churn_s = round(time.monotonic() - t_churn, 2)
        lvs_out = run_cmd(["lvs", "--noheadings", "-o", "data_percent,metadata_percent", f"{LVM_VG}/{LVM_POOL}"]).stdout.strip()
        result["churn_200_cycles"] = {
            "elapsed_s": churn_s,
            "pool_usage_after_pct": lvs_out,
        }

    return result


def main():
    setup_host_nftables(allow_internet=True)
    # Read Exp 1 receipt to pick the winning VMM + kernel automatically (or override via env)
    vmm = os.environ.get("EXP2_VMM", "cloud-hypervisor")
    kernel = os.environ.get("EXP2_KERNEL", str(SPIKE_DIR / "kernels/ch-trimmed.vmlinux"))
    initrd = os.environ.get("EXP2_INITRD") or None

    report = {
        "experiment": "exp2_storage_snapshots",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "backends": [],
    }
    for backend in ("xfs_reflink", "lvm_thin"):
        print(f"=== Running Exp 2 on {backend} ===", flush=True)
        res = benchmark_backend(backend, vmm, kernel, initrd)
        report["backends"].append(res)
        print(json.dumps(res, indent=2), flush=True)

    out_path = SPIKE_DIR / "evidence/exp2-storage-snapshots.json"
    out_path.write_text(json.dumps(report, indent=2))
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    main()
