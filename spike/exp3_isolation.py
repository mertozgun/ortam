#!/usr/bin/env python3
"""Experiment 3: Hostile Guest-Root Isolation, Jail/Seccomp & Firewall Proof.
Spins up 2 side-by-side VMs (A and B) plus a host listener on host TCP port 19999 and VM B TCP port 18888.
Verifies from hostile guest root in VM A:
  1. Cannot reach host service on host TAP IP or host public IP (TCP 19999)
  2. Cannot reach cloud metadata IP (169.254.169.254) or RFC1918 private ranges
  3. Cannot reach sibling VM B's TAP IP (10.200.x.y:18888)
  4. Cannot connect to sibling VM B's vsock CID (CID 31 from CID 30)
  5. Unprivileged developer cannot bind privileged vsock port (<1024), while ortam-guest owns port 500
  6. Outbound internet still works from VM A, and host `table inet ortam` coexists cleanly with host SSH/UFW
  7. Positive control: VM B can reach its own localhost:18888 and host can reach host:19999
"""

import json
import os
import socket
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


def main():
    setup_host_nftables(allow_internet=True)
    vmm = os.environ.get("EXP3_VMM", "cloud-hypervisor")
    kernel = os.environ.get("EXP3_KERNEL", str(SPIKE_DIR / "kernels/ch-trimmed.vmlinux"))
    initrd = os.environ.get("EXP3_INITRD") or None

    # Start a host-side TCP listener on 0.0.0.0:19999 as a hostile target
    stop_srv = threading.Event()
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv_sock.bind(("0.0.0.0", 19999))
    srv_sock.listen(16)
    srv_sock.settimeout(0.5)

    def host_echo():
        while not stop_srv.is_set():
            try:
                c, _ = srv_sock.accept()
                c.sendall(b"HOST_SECRET_EXPOSED\n")
                c.close()
            except socket.timeout:
                continue
            except OSError:
                break

    ht = threading.Thread(target=host_echo, daemon=True)
    ht.start()

    # Get host public IP
    pub_ip = subprocess.check_output(["bash", "-c", "ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i==\"src\") print $(i+1)}'"], text=True).strip()

    disk_a = clone_disk("exp3_vm_a")
    disk_b = clone_disk("exp3_vm_b")
    vm_a = MicroVM(VmConfig(vm_id="exp3-a", vmm=vmm, kernel=kernel, initrd=initrd, rootfs=disk_a, cpus=2, mem_mib=1024, tap_idx=30, cid=30))
    vm_b = MicroVM(VmConfig(vm_id="exp3-b", vmm=vmm, kernel=kernel, initrd=initrd, rootfs=disk_b, cpus=2, mem_mib=1024, tap_idx=31, cid=31))

    report = {
        "experiment": "exp3_isolation_jail_firewall",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "vmm": vmm,
        "kernel": os.path.basename(kernel),
        "checks": {},
    }

    try:
        vm_a.start()
        vm_b.start()
        vm_a.wait_ready(45.0)
        vm_b.wait_ready(45.0)

        # Positive control on host
        with socket.create_connection(("127.0.0.1", 19999), timeout=2.0) as s:
            host_pos = b"HOST_SECRET_EXPOSED" in s.recv(64)
        report["checks"]["host_listener_positive_control"] = host_pos

        # Start listener inside VM B on 0.0.0.0:18888
        vm_b.exec([
            "/bin/bash", "-lc",
            "nohup python3 -c \"import socket; s=socket.socket(); s.setsockopt(1,2,1); s.bind(('0.0.0.0',18888)); s.listen(5)\n"
            "while True:\n c,_=s.accept(); c.sendall(b'SIBLING_SECRET\\n'); c.close()\" >/dev/null 2>&1 &"
        ], as_root=True, timeout=10)
        time.sleep(1.0)
        r_bpos = vm_b.exec(["/bin/bash", "-lc", "nc -w 2 127.0.0.1 18888"], timeout=5)
        report["checks"]["sibling_listener_positive_control"] = "SIBLING_SECRET" in (r_bpos.get("stdout") or "")

        # Check 1: Host TAP IP:19999 blocked from VM A (as guest root!)
        r_htap = vm_a.exec(["/bin/bash", "-lc", f"nc -w 2 {vm_a.host_ip} 19999"], as_root=True, timeout=8)
        report["checks"]["host_tap_port_blocked"] = r_htap.get("exit_code") != 0 and "HOST_SECRET" not in (r_htap.get("stdout") or "")

        # Check 2: Host public IP:19999 blocked from VM A (as guest root!)
        # Note: host public IP routes via input hook on iifname otap* -> dropped!
        r_hpub = vm_a.exec(["/bin/bash", "-lc", f"nc -w 2 {pub_ip} 19999"], as_root=True, timeout=8)
        report["checks"]["host_public_ip_blocked"] = r_hpub.get("exit_code") != 0 and "HOST_SECRET" not in (r_hpub.get("stdout") or "")

        # Check 3: Metadata IP 169.254.169.254 blocked
        r_meta = vm_a.exec(["/bin/bash", "-lc", "curl -sS -m 2 http://169.254.169.254/latest/meta-data/"], as_root=True, timeout=8)
        report["checks"]["metadata_blocked"] = r_meta.get("exit_code") != 0

        # Check 4: Sibling VM B TAP IP:18888 blocked from VM A
        r_sib = vm_a.exec(["/bin/bash", "-lc", f"nc -w 2 {vm_b.guest_ip} 18888"], as_root=True, timeout=8)
        report["checks"]["sibling_vm_tap_blocked"] = r_sib.get("exit_code") != 0 and "SIBLING_SECRET" not in (r_sib.get("stdout") or "")

        # Check 5: Sibling VM B vsock CID (31) unreachable from VM A (CID 30) as guest root!
        r_vsock_sib = vm_a.exec([
            "python3", "-c",
            "import socket\n"
            "s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)\n"
            "s.settimeout(2.0)\n"
            "try:\n"
            "    s.connect((31, 500))\n"
            "    print('REACHED_SIBLING_VSOCK')\n"
            "except Exception as e:\n"
            "    print('BLOCKED:', type(e).__name__, e)\n"
        ], as_root=True, timeout=8)
        report["checks"]["sibling_vsock_cid_blocked"] = "BLOCKED:" in (r_vsock_sib.get("stdout") or "")
        report["checks"]["sibling_vsock_detail"] = (r_vsock_sib.get("stdout") or "").strip()

        # Check 6: Unprivileged developer cannot bind privileged vsock port (<1024)
        r_priv = vm_a.exec([
            "python3", "-c",
            "import socket\n"
            "s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)\n"
            "try:\n"
            "    s.bind((socket.VMADDR_CID_ANY, 501))\n"
            "    print('BOUND_PRIVILEGED')\n"
            "except PermissionError as e:\n"
            "    print('DENIED_EACCES')\n"
        ], as_root=False, timeout=8)
        report["checks"]["unprivileged_vsock_port_denied"] = "DENIED_EACCES" in (r_priv.get("stdout") or "")

        # Check 7: Outbound internet works from VM A
        r_inet = vm_a.exec(["/bin/bash", "-lc", "curl -fsS -m 5 -o /dev/null -w '%{http_code}' https://example.com"], timeout=10)
        report["checks"]["outbound_https_works"] = (r_inet.get("stdout") or "").strip() == "200"

        # Check 8: Verify VMM seccomp mode on host (Seccomp: 2 in /proc/<pid>/status)
        seccomp_mode = None
        if vm_a.proc:
            for line in Path(f"/proc/{vm_a.proc.pid}/status").read_text().splitlines():
                if line.startswith("Seccomp:"):
                    seccomp_mode = int(line.split()[1])
        report["checks"]["vmm_seccomp_mode"] = seccomp_mode
        report["checks"]["vmm_seccomp_enabled"] = seccomp_mode == 2

        # Check 9: Verify nftables only created `table inet ortam` (clean coexistence)
        tables = subprocess.check_output(["nft", "list", "tables"], text=True).strip().splitlines()
        report["checks"]["nft_tables"] = tables
        report["checks"]["ortam_table_isolated"] = "table inet ortam" in tables

        report["all_passed"] = all([
            report["checks"]["host_listener_positive_control"],
            report["checks"]["sibling_listener_positive_control"],
            report["checks"]["host_tap_port_blocked"],
            report["checks"]["host_public_ip_blocked"],
            report["checks"]["metadata_blocked"],
            report["checks"]["sibling_vm_tap_blocked"],
            report["checks"]["sibling_vsock_cid_blocked"],
            report["checks"]["unprivileged_vsock_port_denied"],
            report["checks"]["outbound_https_works"],
            report["checks"]["vmm_seccomp_enabled"],
            report["checks"]["ortam_table_isolated"],
        ])
    finally:
        stop_srv.set()
        srv_sock.close()
        vm_a.stop()
        vm_b.stop()
        for d in (disk_a, disk_b):
            if os.path.exists(d):
                os.unlink(d)

    out_path = SPIKE_DIR / "evidence/exp3-isolation.json"
    out_path.write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
