#!/usr/bin/env python3
"""Experiment 10: Per-Sandbox Egress Policy Modes (`internet`, `allowlist`, `isolated`)
in `table inet ortam` on one bare-metal host running all 3 modes simultaneously!
"""

import json
import os
import socket
import subprocess
import time
from pathlib import Path
from vmm_lib import MicroVM, VmConfig, default_egress_iface

SPIKE_DIR = Path("/srv/ortam-spike")
XFS_DIR = Path("/mnt/ortam-xfs")


def setup_policy_nftables(allowlist_ip: str):
    egress = default_egress_iface()
    subprocess.run(["nft", "delete", "table", "inet", "ortam"], stderr=subprocess.DEVNULL)
    rules = f"""
table inet ortam {{
    chain input {{
        type filter hook input priority -10; policy accept;
        iifname "otap*" ct state established,related accept
        iifname "otap*" drop
    }}
    chain forward {{
        type filter hook forward priority -10; policy accept;
        oifname "otap*" ct state established,related accept
        oifname "otap*" drop
        iifname "otap*" oifname "otap*" drop
        iifname "otap*" ip daddr {{ 169.254.0.0/16, 127.0.0.0/8 }} drop
        iifname "otap*" meta nfproto ipv6 drop

        # Mode 1: otap100 -> `internet` (block RFC1918, allow public internet)
        iifname "otap100" ip daddr {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 }} drop
        iifname "otap100" oifname "{egress}" accept

        # Mode 2: otap101 -> `allowlist` (ONLY allowlisted IP + DNS 1.1.1.1 allowed; everything else dropped!)
        iifname "otap101" ip daddr {{ {allowlist_ip}, 1.1.1.1 }} oifname "{egress}" accept
        iifname "otap101" drop

        # Mode 3: otap102 -> `isolated` (air-gapped: ALL outbound dropped!)
        iifname "otap102" drop

        iifname "otap*" drop
    }}
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        oifname "{egress}" ip saddr 10.200.0.0/16 masquerade
    }}
}}
"""
    subprocess.run(["nft", "-f", "-"], input=rules, text=True, check=True)


def clone_disk(name: str) -> str:
    dst = str(XFS_DIR / f"{name}.img")
    if os.path.exists(dst):
        os.unlink(dst)
    subprocess.run(["cp", "--reflink=always", str(XFS_DIR / "base.img"), dst], check=True)
    return dst


def main():
    # Resolve example.com IPv4 for allowlist test, and use 8.8.8.8:443 / cloudflare.com as non-allowlisted target
    allow_ip = socket.gethostbyname("example.com")
    deny_ip = "8.8.8.8"
    setup_policy_nftables(allow_ip)

    kernel = str(SPIKE_DIR / "kernels/ubuntu-stock.vmlinuz")
    d0, d1, d2 = clone_disk("exp10_inet"), clone_disk("exp10_allow"), clone_disk("exp10_iso")
    vm_inet = MicroVM(VmConfig(vm_id="exp10-inet", vmm="cloud-hypervisor", kernel=kernel, rootfs=d0, cpus=2, mem_mib=1024, tap_idx=100, cid=100))
    vm_allow = MicroVM(VmConfig(vm_id="exp10-allow", vmm="cloud-hypervisor", kernel=kernel, rootfs=d1, cpus=2, mem_mib=1024, tap_idx=101, cid=101))
    vm_iso = MicroVM(VmConfig(vm_id="exp10-iso", vmm="cloud-hypervisor", kernel=kernel, rootfs=d2, cpus=2, mem_mib=1024, tap_idx=102, cid=102))

    report = {
        "experiment": "exp10_egress_policies",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "allowlist_ip": allow_ip,
        "checks": {},
    }

    try:
        for vm in (vm_inet, vm_allow, vm_iso):
            vm.start()
        for vm in (vm_inet, vm_allow, vm_iso):
            vm.wait_ready(45.0)

        # Mode 1: internet -> reaches example.com AND 8.8.8.8:443
        r1a = vm_inet.exec(["/bin/bash", "-lc", f"curl -fsS -m 5 -o /dev/null -w '%{{http_code}}' --resolve example.com:443:{allow_ip} https://example.com"], timeout=10)
        r1b = vm_inet.exec(["/bin/bash", "-lc", f"nc -z -w 3 {deny_ip} 443"], timeout=10)
        report["checks"]["mode_internet"] = {
            "example_com_ok": (r1a.get("stdout") or "").strip() == "200",
            "other_public_ip_ok": r1b.get("exit_code") == 0,
        }

        # Mode 2: allowlist -> reaches allow_ip (example.com) ONLY; 8.8.8.8:443 BLOCKED!
        r2a = vm_allow.exec(["/bin/bash", "-lc", f"curl -fsS -m 5 -o /dev/null -w '%{{http_code}}' --resolve example.com:443:{allow_ip} https://example.com"], timeout=10)
        r2b = vm_allow.exec(["/bin/bash", "-lc", f"nc -z -w 3 {deny_ip} 443"], timeout=10)
        report["checks"]["mode_allowlist"] = {
            "allowlisted_ip_ok": (r2a.get("stdout") or "").strip() == "200",
            "non_allowlisted_ip_blocked": r2b.get("exit_code") != 0,
        }

        # Mode 3: isolated -> ALL outbound blocked, yet vsock exec works cleanly!
        r3a = vm_iso.exec(["/bin/bash", "-lc", f"nc -z -w 3 {allow_ip} 443"], timeout=10)
        r3b = vm_iso.exec(["/bin/bash", "-lc", "echo VSOCK_WORKS_AIRGAPPED"], timeout=10)
        report["checks"]["mode_isolated"] = {
            "outbound_blocked": r3a.get("exit_code") != 0,
            "vsock_exec_works": "VSOCK_WORKS_AIRGAPPED" in (r3b.get("stdout") or ""),
        }

        report["all_passed"] = all([
            report["checks"]["mode_internet"]["example_com_ok"],
            report["checks"]["mode_internet"]["other_public_ip_ok"],
            report["checks"]["mode_allowlist"]["allowlisted_ip_ok"],
            report["checks"]["mode_allowlist"]["non_allowlisted_ip_blocked"],
            report["checks"]["mode_isolated"]["outbound_blocked"],
            report["checks"]["mode_isolated"]["vsock_exec_works"],
        ])
    finally:
        for vm in (vm_inet, vm_allow, vm_iso):
            vm.stop()
        for d in (d0, d1, d2):
            if os.path.exists(d):
                os.unlink(d)

    out = SPIKE_DIR / "evidence/exp10-egress-policies.json"
    out.write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
