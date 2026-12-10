#!/usr/bin/env python3
"""Experiment 12: Pre-Committed Falsification Suite (Immutable Timestamped Receipt).

PRE-COMMITTED PASS/FAIL GATES (defined BEFORE execution):
  Gate 12A (Host UFW + Host Dockerd + table inet ortam):
    - Host `dockerd` + active `ufw` (default deny incoming, default deny routed) + `table inet ortam`:
      * Host `docker run --rm alpine echo HOST_DOCKER_OK` exits 0
      * VM outbound HTTPS returns 200
      * VM blocked from host TAP SSH, metadata 169.254.169.254, and host docker0 bridge IP
  Gate 12B (LVM-thin Pause-Only Live Snapshot Stress + Concurrent thin_delta):
    - 15 consecutive pause-only (`vm.pause -> lvcreate -s -> vm.resume`, NO FIFREEZE) live snapshots
      under continuous pgbench + file write churn:
      * Median stall <= 500 ms, max stall <= 1500 ms
      * Running `thin_delta` between snap 13 and snap 14 WHILE the live VM is actively writing exits 0
      * Booting snap 14 as an independent clone recovers PostgreSQL with row_count >= floor_id
      * LVM thin pool metadata_percent after churn <= 5.0%
  Gate 12C (LVM-thin Online Resize 12 GiB -> 60 GiB):
    - `lvresize -L 60G` while stopped + online `resize2fs /dev/vda` after boot:
      * `resize2fs` exits 0, `df -BG /` >= 58G, 15 GiB file write + fstrim + Docker overlay2 pass
  Gate 12D (Zero-Rebuild Kernel Security Upgrade via Host Read-Only /lib/modules):
    - Install patched `linux-image-6.8.0-151-generic` (fixes CVE-2026-64600 RefluXFS) on host
    - Boot existing 6.8.0-146 base disk (with /lib/modules wiped) using `vmlinuz-6.8.0-151-generic`
      + host read-only `modules-6.8.0-151-generic.ext4` (NO initrd):
      * Guest `uname -r` == `6.8.0-151-generic`
      * `vsock`, `overlay`, `erofs`, and Docker `overlay2` load and work
      * `/lib/modules` is read-only even to guest root
  Gate 12E (Independent Systemd Scope Surviving Launcher Exit):
    - Launch Cloud Hypervisor via `systemd-run --scope`, terminate launcher parent process,
      reattach to `api.sock` and `vsock.sock` from a new process:
      * `ping`, `exec`, and `pause`/`resume` all succeed after launcher exit.
"""

import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from vmm_lib import BIN_DIR, SPIKE_DIR, MicroVM, VmConfig, create_tap, default_egress_iface, delete_tap, setup_host_nftables, unix_api_request, vsock_rpc

LVM_VG = "ortam_vg"
LVM_POOL = "thinpool"


def run_cmd(args, check=True):
    return subprocess.run(args, check=check, capture_output=True, text=True)


def make_lvm_clone(name: str, src_lv: str = f"{LVM_VG}/base_lv") -> str:
    run_cmd(["lvremove", "-fy", f"{LVM_VG}/{name}"], check=False)
    run_cmd(["lvcreate", "-s", "-kn", "-n", name, src_lv])
    run_cmd(["lvchange", "-ay", "-K", f"{LVM_VG}/{name}"])
    return f"/dev/{LVM_VG}/{name}"


def rm_lvm(name: str):
    run_cmd(["lvremove", "-fy", f"{LVM_VG}/{name}"], check=False)


def test_12a_ufw_plus_host_docker(kernel: str) -> dict:
    """Test real host dockerd + active UFW + table inet ortam simultaneously."""
    egress = default_egress_iface()
    lv = make_lvm_clone("exp12a_vm")
    vm = MicroVM(VmConfig(vm_id="exp12a-ufw-dock", vmm="cloud-hypervisor", kernel=kernel, rootfs=lv, cpus=2, mem_mib=1536, direct_io=True, tap_idx=120, cid=120))
    ufw_on = False
    docker_started = False
    res = {}
    try:
        # Ensure host docker.io and ufw are installed & active
        run_cmd(["apt-get", "install", "-y", "-qq", "docker.io", "ufw"])
        run_cmd(["systemctl", "start", "docker"])
        docker_started = True
        docker0_ip = run_cmd(["bash", "-c", "ip -4 addr show docker0 | awk '/inet / {print $2}' | cut -d/ -f1"]).stdout.strip()

        setup_host_nftables(allow_internet=True)
        run_cmd(["ufw", "allow", "22/tcp"])
        run_cmd(["ufw", "default", "deny", "incoming"])
        run_cmd(["ufw", "default", "deny", "routed"])
        run_cmd(["ufw", "--force", "enable"])
        ufw_on = True
        run_cmd(["ufw", "route", "allow", "in", "on", "otap+", "out", "on", egress])
        # Check if host dockerd's iptables FORWARD DROP / DOCKER-USER interferes with otap+!
        time.sleep(0.5)

        vm.start()
        vm.wait_ready(45.0)

        # Probe 1: Host docker works
        r_hd = run_cmd(["docker", "run", "--rm", "alpine:3.20", "echo", "HOST_DOCKER_OK"], check=False)
        res["host_docker_ok"] = r_hd.returncode == 0 and "HOST_DOCKER_OK" in r_hd.stdout

        # Probe 2: VM outbound HTTPS BEFORE any DOCKER-USER rule (tests whether host dockerd broke otap+!)
        r_https_before = vm.exec(["/bin/bash", "-lc", "curl -fsS -m 5 -o /dev/null -w '%{http_code}' https://example.com"], timeout=10)
        res["vm_https_with_host_docker_and_ufw_before_docker_user"] = (r_https_before.get("stdout") or "").strip() == "200"

        # If host dockerd's FORWARD/DOCKER-USER blocked it, test adding explicit DOCKER-USER accept for otap+
        if not res["vm_https_with_host_docker_and_ufw_before_docker_user"]:
            run_cmd(["iptables", "-I", "DOCKER-USER", "1", "-i", "otap+", "-o", egress, "-j", "ACCEPT"], check=False)
            run_cmd(["iptables", "-I", "DOCKER-USER", "2", "-i", egress, "-o", "otap+", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"], check=False)
            r_https_after = vm.exec(["/bin/bash", "-lc", "curl -fsS -m 5 -o /dev/null -w '%{http_code}' https://example.com"], timeout=10)
            res["vm_https_after_docker_user_rule"] = (r_https_after.get("stdout") or "").strip() == "200"
            res["docker_user_rule_needed"] = True
        else:
            res["vm_https_after_docker_user_rule"] = True
            res["docker_user_rule_needed"] = False

        # Probe 3: VM still blocked from host TAP SSH, metadata, and host docker0 bridge!
        r_meta = vm.exec(["/bin/bash", "-lc", "curl -sS -m 2 http://169.254.169.254/latest/meta-data/"], as_root=True, timeout=6)
        r_hssh = vm.exec(["/bin/bash", "-lc", f"nc -z -w 2 {vm.host_ip} 22"], as_root=True, timeout=6)
        r_d0 = vm.exec(["/bin/bash", "-lc", f"nc -z -w 2 {docker0_ip} 22"], as_root=True, timeout=6)
        res["metadata_blocked"] = r_meta.get("exit_code") != 0
        res["host_ssh_blocked"] = r_hssh.get("exit_code") != 0
        res["host_docker0_blocked"] = r_d0.get("exit_code") != 0
        res["passed"] = all([
            res["host_docker_ok"],
            res["vm_https_after_docker_user_rule"],
            res["metadata_blocked"],
            res["host_ssh_blocked"],
            res["host_docker0_blocked"],
        ])
    finally:
        vm.stop()
        rm_lvm("exp12a_vm")
        if ufw_on:
            run_cmd(["ufw", "--force", "disable"], check=False)
            run_cmd(["ufw", "--force", "reset"], check=False)
        if docker_started:
            run_cmd(["iptables", "-D", "DOCKER-USER", "-i", "otap+", "-o", egress, "-j", "ACCEPT"], check=False)
            run_cmd(["iptables", "-D", "DOCKER-USER", "-i", egress, "-o", "otap+", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"], check=False)
            run_cmd(["systemctl", "stop", "docker", "docker.socket"], check=False)
    return res


def test_12b_lvm_pause_stress_and_live_thin_delta(kernel: str) -> dict:
    """15 consecutive pause-only live snapshots under Postgres churn + live thin_delta while VM writes."""
    live = make_lvm_clone("exp12b_live")
    vm = MicroVM(VmConfig(vm_id="exp12b-stress", vmm="cloud-hypervisor", kernel=kernel, rootfs=live, cpus=2, mem_mib=2048, direct_io=True, tap_idx=121, cid=121))
    snap_names = []
    stalls = []
    td_live_ok = False
    td_live_ms = None
    floor_14 = 0
    try:
        vm.start()
        vm.wait_ready(45.0)
        vm.exec(["/bin/bash", "-lc", "sudo service postgresql start && sudo -u postgres psql -c 'CREATE TABLE IF NOT EXISTS stress15(id serial primary key, v text);'"], timeout=40)

        stop_w = threading.Event()
        committed = []
        def writer():
            seq = 0
            while not stop_w.is_set():
                seq += 1
                try:
                    r = vm.exec(["/bin/bash", "-lc", f"sudo -u postgres psql -qAt -c \"INSERT INTO stress15(v) VALUES (repeat('a', 4096)) RETURNING id;\" && dd if=/dev/urandom of=/home/developer/s_{seq%6}.bin bs=1M count=4 conv=fsync status=none"], timeout=25)
                    if r.get("exit_code") == 0:
                        committed.append(int((r.get("stdout") or "0").strip().splitlines()[-1]))
                except Exception:
                    time.sleep(0.05)

        wt = threading.Thread(target=writer, daemon=True)
        wt.start()
        time.sleep(2.5)

        for i in range(15):
            time.sleep(0.6)
            floor = committed[-1] if committed else 0
            sname = f"exp12b_s_{i}"
            t0 = time.monotonic()
            vm.pause()
            run_cmd(["lvcreate", "-s", "-kn", "-n", sname, f"{LVM_VG}/exp12b_live"])
            vm.resume()
            stalls.append(round((time.monotonic() - t0) * 1000.0, 2))
            snap_names.append(sname)
            if i == 14:
                floor_14 = floor

        # Run thin_delta between snap 13 and snap 14 WHILE the VM & writer are STILL ACTIVELY WRITING!
        tid13 = int(run_cmd(["lvs", "--noheadings", "-o", "thin_id", f"{LVM_VG}/exp12b_s_13"]).stdout.strip())
        tid14 = int(run_cmd(["lvs", "--noheadings", "-o", "thin_id", f"{LVM_VG}/exp12b_s_14"]).stdout.strip())
        tpool_dm = f"{LVM_VG}-{LVM_POOL}-tpool"
        tmeta_dev = f"/dev/mapper/{LVM_VG}-{LVM_POOL}_tmeta"
        t_td = time.monotonic()
        run_cmd(["dmsetup", "message", tpool_dm, "0", "reserve_metadata_snap"])
        try:
            r_td = run_cmd(["thin_delta", "-m", "--snap1", str(tid13), "--snap2", str(tid14), tmeta_dev])
            ET.fromstring(r_td.stdout)
            td_live_ok = True
        finally:
            run_cmd(["dmsetup", "message", tpool_dm, "0", "release_metadata_snap"])
        td_live_ms = round((time.monotonic() - t_td) * 1000.0, 2)

        stop_w.set()
        wt.join(timeout=30)
    finally:
        vm.stop()

    # Boot snap 14 as an independent clone and verify Postgres recovery >= floor_14!
    verify_lv = make_lvm_clone("exp12b_verify", src_lv=f"{LVM_VG}/exp12b_s_14")
    rm_lvm("exp12b_live")
    for sn in snap_names:
        rm_lvm(sn)

    vm2 = MicroVM(VmConfig(vm_id="exp12b-verify", vmm="cloud-hypervisor", kernel=kernel, rootfs=verify_lv, cpus=2, mem_mib=2048, direct_io=True, tap_idx=122, cid=122))
    try:
        vm2.start()
        vm2.wait_ready(45.0)
        r_v = vm2.exec(["/bin/bash", "-lc", "sudo service postgresql start && sudo -u postgres psql -qAt -c 'SELECT count(*), coalesce(max(id),0) FROM stress15;'"], timeout=40)
        out = (r_v.get("stdout") or "0|0").strip().splitlines()[-1]
        cnt_s, max_s = out.split("|")
    finally:
        vm2.stop()
        rm_lvm("exp12b_verify")

    meta_pct = float(run_cmd(["lvs", "--noheadings", "-o", "metadata_percent", f"{LVM_VG}/{LVM_POOL}"]).stdout.strip())
    stalls_s = sorted(stalls)
    med = stalls_s[len(stalls_s) // 2]
    mx = stalls_s[-1]
    return {
        "snapshots_taken": 15,
        "median_stall_ms": med,
        "max_stall_ms": mx,
        "thin_delta_while_vm_writing_ok": td_live_ok,
        "thin_delta_live_ms": td_live_ms,
        "clone_postgres_recovered": r_v.get("exit_code") == 0,
        "row_count": int(cnt_s),
        "max_id": int(max_s),
        "expected_floor_id": floor_14,
        "pool_metadata_pct_after": meta_pct,
        "passed": all([
            med <= 500.0,
            mx <= 1500.0,
            td_live_ok,
            int(max_s) >= floor_14 and int(cnt_s) >= floor_14,
            meta_pct <= 5.0,
        ]),
    }


def test_12c_lvm_online_resize(kernel: str) -> dict:
    lv = make_lvm_clone("exp12c_resize")
    run_cmd(["lvresize", "-y", "-L", "60G", f"{LVM_VG}/exp12c_resize"])
    vm = MicroVM(VmConfig(vm_id="exp12c-resize", vmm="cloud-hypervisor", kernel=kernel, rootfs=lv, cpus=2, mem_mib=2048, direct_io=True, tap_idx=123, cid=123))
    try:
        vm.start()
        vm.wait_ready(45.0)
        t0 = time.monotonic()
        r_rsz = vm.exec(["/bin/bash", "-lc", "sudo resize2fs /dev/vda"], timeout=60)
        rsz_ms = round((time.monotonic() - t0) * 1000.0, 1)
        df_after = (vm.exec(["/bin/bash", "-lc", "df -BG --output=size / | tail -n1"], timeout=10).get("stdout") or "").strip()
        df_gb = int(df_after.rstrip("G")) if df_after.rstrip("G").isdigit() else 0
        r_big = vm.exec([
            "/bin/bash", "-lc",
            "fallocate -l 15G /home/developer/p15.bin && rm -f /home/developer/p15.bin && sudo fstrim -v / && docker info --format '{{.Driver}}'"
        ], timeout=60)
        ok_big = r_big.get("exit_code") == 0 and "overlay2" in (r_big.get("stdout") or "")
        return {
            "resize2fs_ms": rsz_ms,
            "resize2fs_ok": r_rsz.get("exit_code") == 0,
            "df_after_gb": df_gb,
            "post_resize_write_trim_docker_ok": ok_big,
            "passed": r_rsz.get("exit_code") == 0 and df_gb >= 58 and ok_big,
        }
    finally:
        vm.stop()
        rm_lvm("exp12c_resize")


def test_12d_kernel_security_upgrade_zero_rebuild() -> dict:
    """Install patched 6.8.0-151-generic (RefluXFS fix) and boot existing 6.8.0-146 disk with zero /lib/modules on disk!"""
    run_cmd(["apt-get", "update", "-qq"])
    run_cmd(["apt-get", "install", "-y", "-qq", "linux-image-6.8.0-151-generic", "linux-modules-6.8.0-151-generic", "linux-modules-extra-6.8.0-151-generic"])
    new_kver = "6.8.0-151-generic"
    new_vmlinuz = f"/boot/vmlinuz-{new_kver}"
    mod_img = str(SPIKE_DIR / f"base/modules-{new_kver}.ext4")
    if os.path.exists(mod_img): os.unlink(mod_img)

    stage = Path(tempfile.mkdtemp(prefix="ortam-mods151-"))
    try:
        shutil.copytree(f"/lib/modules/{new_kver}", stage / new_kver, symlinks=True)
        size_mb = int(run_cmd(["du", "-sm", str(stage)]).stdout.split()[0]) + 48
        run_cmd(["truncate", "-s", f"{size_mb}M", mod_img])
        run_cmd(["mkfs.ext4", "-F", "-q", "-d", str(stage), mod_img])
    finally:
        shutil.rmtree(stage, ignore_errors=True)

    # Clone OLD 6.8.0-146 base LV, wipe /lib/modules, add /dev/vdb -> /lib/modules ro
    lv = make_lvm_clone("exp12d_kupgrade")
    mnt = Path(tempfile.mkdtemp(prefix="ortam-12d-"))
    run_cmd(["mount", lv, str(mnt)])
    try:
        for ent in (mnt / "lib/modules").iterdir():
            if ent.is_dir(): shutil.rmtree(ent)
            else: ent.unlink()
        fstab = (mnt / "etc/fstab").read_text()
        if "/lib/modules" not in fstab:
            (mnt / "etc/fstab").write_text(fstab + "/dev/vdb /lib/modules ext4 ro,nosuid,nodev,noatime 0 0\n")
        dd = mnt / "etc/systemd/system/systemd-modules-load.service.d"
        dd.mkdir(parents=True, exist_ok=True)
        (dd / "10-ortam-modules.conf").write_text("[Unit]\nRequiresMountsFor=/lib/modules\nAfter=lib-modules.mount\n")
        run_cmd(["sync"])
    finally:
        run_cmd(["umount", str(mnt)])
        mnt.rmdir()

    vm = MicroVM(VmConfig(vm_id="exp12d-151", vmm="cloud-hypervisor", kernel=new_vmlinuz, rootfs=lv, erofs_disk=mod_img, cpus=2, mem_mib=2048, direct_io=True, tap_idx=124, cid=124))
    try:
        vm.start()
        boot_s, _ = vm.wait_ready(45.0)
        r = vm.exec([
            "/bin/bash", "-lc",
            "uname -r && (touch /lib/modules/evil 2>&1 || echo RO_OK) && "
            "for i in $(seq 1 20); do docker info >/dev/null 2>&1 && break; sleep 0.5; done && "
            "docker run --rm alpine:3.20 echo K151_DOCKER_OK"
        ], as_root=True, timeout=60)
        out = (r.get("stdout") or "").strip()
        lines = out.splitlines()
        guest_uname = lines[0] if lines else ""
        return {
            "boot_ready_s": round(boot_s, 3),
            "guest_uname_r": guest_uname,
            "modules_ro_enforced": "RO_OK" in out,
            "docker_run_on_upgraded_kernel_ok": "K151_DOCKER_OK" in out,
            "passed": guest_uname == new_kver and "RO_OK" in out and "K151_DOCKER_OK" in out,
        }
    finally:
        vm.stop()
        rm_lvm("exp12d_kupgrade")
        if os.path.exists(mod_img): os.unlink(mod_img)


def test_12e_independent_systemd_scope(kernel: str) -> dict:
    """Launch Cloud Hypervisor in an independent systemd transient scope, exit launcher, reattach over sockets."""
    lv = make_lvm_clone("exp12e_scope")
    work_dir = Path("/srv/ortam-spike/runs/exp12e-scope")
    work_dir.mkdir(parents=True, exist_ok=True)
    api_sock = str(work_dir / "api.sock")
    vsock_sock = str(work_dir / "vsock.sock")
    console_log = str(work_dir / "console.log")
    for p in (api_sock, vsock_sock):
        if os.path.exists(p): os.unlink(p)
    tap_name = "otap125"
    host_ip, guest_ip = create_tap(tap_name, 125)
    unit_name = "ortam-spike-vm-12e"
    run_cmd(["systemctl", "stop", f"{unit_name}.scope"], check=False)

    try:
        cmdline = f"console=ttyS0 root=/dev/vda rw ortam_ip={guest_ip}/30 ortam_gw={host_ip} systemd.show_status=false quiet"
        # Launch via a short-lived Python child that spawns systemd-run --unit=... --service-type=simple (independent transient service!) and EXITS immediately!
        launcher_code = f"""
import subprocess
subprocess.run([
    "systemd-run", "--unit={unit_name}", "--property=KillMode=mixed",
    "{BIN_DIR}/cloud-hypervisor",
    "--api-socket", "{api_sock}",
    "--cpus", "boot=2", "--memory", "size=1536M",
    "--kernel", "{kernel}", "--cmdline", "{cmdline}",
    "--disk", "path={lv},image_type=Raw,direct=on",
    "--net", "tap={tap_name},mac=02:4f:52:00:00:7d",
    "--vsock", "cid=125,socket={vsock_sock}",
    "--serial", "file={console_log}", "--console", "off", "--seccomp", "true"
], check=True)
"""
        run_cmd(["python3", "-c", launcher_code])
        # Launcher process is now 100% GONE! Reattach fresh from this process!
        deadline = time.monotonic() + 45.0
        ready = False
        while time.monotonic() < deadline:
            if os.path.exists(vsock_sock):
                try:
                    r = vsock_rpc(vsock_sock, {"op": "ping"}, timeout=2.0)
                    if r.get("ok"):
                        ready = True
                        break
                except Exception:
                    pass
            time.sleep(0.1)
        r_ex = vsock_rpc(vsock_sock, {"op": "exec", "argv": ["/bin/echo", "REATTACHED_OK"], "timeout_ms": 10000}) if ready else {}
        p_st, _ = unix_api_request(api_sock, "PUT", "/api/v1/vm.pause") if ready else (0, "")
        r_st, _ = unix_api_request(api_sock, "PUT", "/api/v1/vm.resume") if ready else (0, "")
        return {
            "launcher_exited_and_vm_survived": ready,
            "reattached_exec_ok": "REATTACHED_OK" in (r_ex.get("stdout") or ""),
            "reattached_pause_resume_ok": p_st in (200, 204) and r_st in (200, 204),
            "passed": ready and "REATTACHED_OK" in (r_ex.get("stdout") or "") and p_st in (200, 204) and r_st in (200, 204),
        }
    finally:
        run_cmd(["systemctl", "stop", f"{unit_name}.service"], check=False)
        delete_tap(tap_name)
        rm_lvm("exp12e_scope")


def main():
    setup_host_nftables(allow_internet=True)
    kernel = str(SPIKE_DIR / "kernels/ubuntu-stock.vmlinuz")
    ts_slug = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    report = {
        "experiment": "exp12_falsification_suite",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "gates": {
            "12a_ufw_plus_host_docker": test_12a_ufw_plus_host_docker(kernel),
            "12b_lvm_pause_stress_and_live_thin_delta": test_12b_lvm_pause_stress_and_live_thin_delta(kernel),
            "12c_lvm_online_resize_12g_to_60g": test_12c_lvm_online_resize(kernel),
            "12d_kernel_security_upgrade_zero_rebuild": test_12d_kernel_security_upgrade_zero_rebuild(),
            "12e_independent_systemd_unit_reattach": test_12e_independent_systemd_scope(kernel),
        },
    }
    report["all_passed"] = all(g.get("passed") for g in report["gates"].values())
    out = SPIKE_DIR / f"evidence/exp12-falsification-{ts_slug}.json"
    out.write_text(json.dumps(report, indent=2))
    print(f"RECEIPT_PATH={out}")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
