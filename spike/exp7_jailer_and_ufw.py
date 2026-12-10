#!/usr/bin/env python3
"""Experiment 7:
  7A. Unprivileged Cloud Hypervisor v55 Jailing:
      - Pre-open TAP fd (IFF_TAP | IFF_NO_PI | IFF_VNET_HDR) as root in launcher
      - Drop to unprivileged UID 65001, GID kvm (993), ZERO Linux capabilities, NoNewPrivs=1
      - Launch Cloud Hypervisor with `--net fd=[<fd>]`, `--seccomp true`, `direct=on`, `vsock`
      - Verify: CapEff == 0, Uid == 65001, Seccomp == 2, NoNewPrivs == 1, VM boots, exec works,
        outbound HTTPS works, pause/resume works, and VMM cannot open another VM's mode-0600 rootfs!
  7B. Real Ubuntu UFW Coexistence:
      - Enable UFW (`ufw allow 22/tcp`, default deny incoming, default deny routed)
      - Empirically verify whether UFW's default FORWARD DROP breaks VM outbound traffic when
        `table inet ortam` uses priority -10!
      - Then apply the clean coexistence rule (`ufw route allow in on otap+ ...` / `iptables` check)
        and verify both VM outbound AND isolation (host/metadata/sibling blocked) pass under active UFW!
      - Disable UFW cleanly in `finally` so the host stays clean.
"""

import ctypes
import fcntl
import grp
import json
import os
import struct
import subprocess
import time
from pathlib import Path
from vmm_lib import BIN_DIR, SPIKE_DIR, create_tap, default_egress_iface, delete_tap, setup_host_nftables, unix_api_request, vsock_rpc

XFS_DIR = Path("/mnt/ortam-xfs")
TUNSETIFF = 0x400454CA
IFF_TAP = 0x0002
IFF_NO_PI = 0x1000
IFF_VNET_HDR = 0x4000
PR_SET_NO_NEW_PRIVS = 38


def run_cmd(args, check=True):
    return subprocess.run(args, check=check, capture_output=True, text=True)


def open_tap_fd(tap_name: str) -> int:
    """Open existing TAP device with IFF_TAP | IFF_NO_PI | IFF_VNET_HDR and make inheritable."""
    fd = os.open("/dev/net/tun", os.O_RDWR)
    ifr = struct.pack("16sH22s", tap_name.encode("ascii"), IFF_TAP | IFF_NO_PI | IFF_VNET_HDR, b"\x00" * 22)
    fcntl.ioctl(fd, TUNSETIFF, ifr)
    os.set_inheritable(fd, True)
    return fd


def read_proc_status(pid: int) -> dict:
    out = {}
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            if k in ("Uid", "Gid", "Groups", "CapInh", "CapPrm", "CapEff", "CapBnd", "NoNewPrivs", "Seccomp"):
                out[k] = v.strip()
    return out


def main():
    setup_host_nftables(allow_internet=True)
    egress = default_egress_iface()
    kvm_gid = grp.getgrnam("kvm").gr_gid
    vm_uid = 65001

    work_dir = Path("/srv/ortam-spike/runs/exp7-jailed")
    work_dir.mkdir(parents=True, exist_ok=True)
    os.chown(work_dir, vm_uid, kvm_gid)
    os.chmod(work_dir, 0o750)

    disk = str(XFS_DIR / "exp7_jailed.img")
    other_secret_disk = str(XFS_DIR / "exp7_other_tenant.img")
    for p in (disk, other_secret_disk):
        if os.path.exists(p):
            os.unlink(p)
    run_cmd(["cp", "--reflink=always", str(XFS_DIR / "base.img"), disk])
    os.chown(disk, vm_uid, kvm_gid)
    os.chmod(disk, 0o600)

    # Another tenant's disk owned by UID 65002 mode 0600 -> UID 65001 must NOT be able to read it
    Path(other_secret_disk).write_text("OTHER_TENANT_SECRET\n")
    os.chown(other_secret_disk, 65002, kvm_gid)
    os.chmod(other_secret_disk, 0o600)

    api_sock = str(work_dir / "api.sock")
    vsock_sock = str(work_dir / "vsock.sock")
    console_log = str(work_dir / "console.log")
    vmm_log = str(work_dir / "vmm.log")
    for p in (api_sock, vsock_sock):
        if os.path.exists(p):
            os.unlink(p)

    tap_name = "otap70"
    host_ip, guest_ip = create_tap(tap_name, 70)
    tap_fd = open_tap_fd(tap_name)

    report = {
        "experiment": "exp7_unprivileged_jail_and_ufw",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "part_a_unprivileged_jail": {},
        "part_b_ufw_coexistence": {},
    }

    proc = None
    ufw_enabled_by_us = False
    try:
        # Ensure kernel is world-readable
        kernel = "/srv/ortam-spike/kernels/ubuntu-stock.vmlinuz"
        os.chmod(kernel, 0o644)

        cmdline = f"console=ttyS0 root=/dev/vda rw ortam_ip={guest_ip}/30 ortam_gw={host_ip} systemd.show_status=false quiet"
        args = [
            str(BIN_DIR / "cloud-hypervisor"),
            "--api-socket", api_sock,
            "--cpus", "boot=2",
            "--memory", "size=2048M",
            "--kernel", kernel,
            "--cmdline", cmdline,
            "--disk", f"path={disk},image_type=Raw,direct=on",
            "--net", f"fd=[{tap_fd}],mac=02:4f:52:00:00:46",
            "--vsock", f"cid=70,socket={vsock_sock}",
            "--serial", f"file={console_log}",
            "--console", "off",
            "--seccomp", "true",
        ]

        libc = ctypes.CDLL("libc.so.6", use_errno=True)

        def drop_privs():
            os.setgroups([])
            os.setgid(kvm_gid)
            os.setuid(vm_uid)
            if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
                raise OSError("prctl PR_SET_NO_NEW_PRIVS failed")

        log_f = open(vmm_log, "wb")
        os.chown(vmm_log, vm_uid, kvm_gid)
        t0 = time.monotonic()
        proc = subprocess.Popen(
            args,
            stdout=log_f,
            stderr=subprocess.STDOUT,
            pass_fds=(tap_fd,),
            preexec_fn=drop_privs,
        )
        os.close(tap_fd)
        tap_fd = -1

        # Wait for vsock ready
        deadline = time.monotonic() + 45.0
        ready_s = None
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"Jailed CH exited ({proc.returncode}): {Path(vmm_log).read_text(errors='replace')}")
            if os.path.exists(vsock_sock):
                try:
                    r = vsock_rpc(vsock_sock, {"op": "ping"}, timeout=2.0)
                    if r.get("ok"):
                        ready_s = round(time.monotonic() - t0, 3)
                        break
                except Exception:
                    pass
            time.sleep(0.05)
        if ready_s is None:
            raise TimeoutError("jailed CH boot timeout")

        st = read_proc_status(proc.pid)
        # Verify pause/resume works over api_sock
        p_st, _ = unix_api_request(api_sock, "PUT", "/api/v1/vm.pause")
        r_st, _ = unix_api_request(api_sock, "PUT", "/api/v1/vm.resume")

        # Verify outbound HTTPS works over pre-opened TAP fd
        r_https = vsock_rpc(vsock_sock, {
            "op": "exec",
            "argv": ["/bin/bash", "-lc", "curl -fsS -m 5 -o /dev/null -w '%{http_code}' https://example.com"],
            "timeout_ms": 10000,
        })

        # Verify UID 65001 cannot read UID 65002's disk
        r_dac = subprocess.run(
            ["python3", "-c", f"import os; os.setgid({kvm_gid}); os.setuid({vm_uid}); open('{other_secret_disk}','rb')"],
            capture_output=True, text=True,
        )

        report["part_a_unprivileged_jail"] = {
            "boot_ready_s": ready_s,
            "proc_status": st,
            "uid_is_unprivileged_65001": st.get("Uid", "").startswith("65001\t65001\t65001\t65001"),
            "cap_eff_is_zero": st.get("CapEff") == "0000000000000000",
            "no_new_privs_enabled": st.get("NoNewPrivs") == "1",
            "seccomp_mode_2": st.get("Seccomp") == "2",
            "pause_resume_ok": p_st in (200, 204) and r_st in (200, 204),
            "outbound_https_over_preopened_tap_fd_ok": (r_https.get("stdout") or "").strip() == "200",
            "cross_tenant_disk_dac_denied": r_dac.returncode != 0 and "PermissionError" in r_dac.stderr,
        }

        # === PART B: Real UFW coexistence test ===
        # Always allow SSH 22 FIRST so we NEVER lock ourselves out!
        run_cmd(["apt-get", "install", "-y", "-qq", "ufw"], check=False)
        if subprocess.run(["which", "ufw"], capture_output=True).returncode == 0:
            run_cmd(["ufw", "allow", "22/tcp"])
            run_cmd(["ufw", "default", "deny", "incoming"])
            run_cmd(["ufw", "default", "deny", "routed"])
            run_cmd(["ufw", "--force", "enable"])
            ufw_enabled_by_us = True
            time.sleep(0.5)

            # Test 1: Does UFW's default FORWARD DROP break VM outbound when only `table inet ortam` is present?
            r_under_ufw_before = vsock_rpc(vsock_sock, {
                "op": "exec",
                "argv": ["/bin/bash", "-lc", "curl -fsS -m 4 -o /dev/null -w '%{http_code}' https://example.com"],
                "timeout_ms": 8000,
            })
            breaks_without_route_rule = (r_under_ufw_before.get("stdout") or "").strip() != "200"

            # Test 2: Add clean coexistence rule (`ufw route allow in on otap+ out on <egress>`)
            # Note: `table inet ortam` at priority -10 STILL enforces metadata/RFC1918/sibling drops BEFORE UFW sees it!
            run_cmd(["ufw", "route", "allow", "in", "on", "otap+", "out", "on", egress])
            time.sleep(0.3)
            r_under_ufw_after = vsock_rpc(vsock_sock, {
                "op": "exec",
                "argv": ["/bin/bash", "-lc", "curl -fsS -m 5 -o /dev/null -w '%{http_code}' https://example.com"],
                "timeout_ms": 10000,
            })
            # Verify metadata & host TAP are STILL blocked even with UFW route allow!
            r_meta_ufw = vsock_rpc(vsock_sock, {
                "op": "exec",
                "argv": ["/bin/bash", "-lc", "curl -sS -m 2 http://169.254.169.254/latest/meta-data/"],
                "as_root": True,
                "timeout_ms": 6000,
            })
            r_host_ufw = vsock_rpc(vsock_sock, {
                "op": "exec",
                "argv": ["/bin/bash", "-lc", f"nc -z -w 2 {host_ip} 22"],
                "as_root": True,
                "timeout_ms": 6000,
            })
            report["part_b_ufw_coexistence"] = {
                "ufw_tested": True,
                "ufw_default_forward_drop_broke_vm_without_route_rule": breaks_without_route_rule,
                "ufw_route_allow_restored_outbound_https": (r_under_ufw_after.get("stdout") or "").strip() == "200",
                "metadata_still_blocked_under_ufw": r_meta_ufw.get("exit_code") != 0,
                "host_ssh_from_vm_still_blocked_under_ufw": r_host_ufw.get("exit_code") != 0,
            }

        pa = report["part_a_unprivileged_jail"]
        pb = report["part_b_ufw_coexistence"]
        report["all_passed"] = all([
            pa.get("uid_is_unprivileged_65001"),
            pa.get("cap_eff_is_zero"),
            pa.get("no_new_privs_enabled"),
            pa.get("seccomp_mode_2"),
            pa.get("pause_resume_ok"),
            pa.get("outbound_https_over_preopened_tap_fd_ok"),
            pa.get("cross_tenant_disk_dac_denied"),
            pb.get("ufw_route_allow_restored_outbound_https"),
            pb.get("metadata_still_blocked_under_ufw"),
            pb.get("host_ssh_from_vm_still_blocked_under_ufw"),
        ])
    finally:
        if ufw_enabled_by_us:
            run_cmd(["ufw", "--force", "disable"], check=False)
            run_cmd(["ufw", "--force", "reset"], check=False)
        if tap_fd >= 0:
            os.close(tap_fd)
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()
        delete_tap(tap_name)
        for p in (disk, other_secret_disk):
            if os.path.exists(p):
                os.unlink(p)

    out = SPIKE_DIR / "evidence/exp7-jailer-ufw.json"
    out.write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
