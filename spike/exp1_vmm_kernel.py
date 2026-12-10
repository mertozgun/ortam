#!/usr/bin/env python3
"""Experiment 1: VMM (Cloud Hypervisor vs Firecracker) x Kernel (stock Ubuntu vs trimmed) matrix.
Tests cold boot to vsock ready, systemd, Docker, Docker Compose, bubblewrap (unprivileged userns),
and outbound internet connectivity. Writes JSON receipt to /srv/ortam-spike/evidence/exp1-vmm-kernel.json.
"""

import json
import os
import shutil
import subprocess
import time
from pathlib import Path
from vmm_lib import MicroVM, VmConfig, setup_host_nftables

SPIKE_DIR = Path("/srv/ortam-spike")
BASE_IMG = SPIKE_DIR / "base/ubuntu-24.04-base.img"
XFS_DIR = Path("/mnt/ortam-xfs")


def clone_disk(name: str) -> str:
    dst_dir = XFS_DIR if XFS_DIR.exists() else (SPIKE_DIR / "runs")
    dst = str(dst_dir / f"{name}.img")
    if os.path.exists(dst):
        os.unlink(dst)
    # Use reflink if on XFS, else regular sparse copy
    src = str(XFS_DIR / "base.img") if (XFS_DIR / "base.img").exists() else str(BASE_IMG)
    r = subprocess.run(["cp", "--reflink=auto", "--sparse=always", src, dst])
    r.check_returncode()
    return dst


def run_case(label: str, vmm: str, kernel: str, initrd: str | None, trials: int = 3) -> dict:
    if not os.path.isfile(kernel) or os.path.getsize(kernel) == 0:
        return {"label": label, "skipped": True, "reason": f"kernel missing or empty: {kernel}"}

    results = []
    for t in range(trials):
        vm_id = f"exp1-{label}-t{t}"
        disk = clone_disk(vm_id)
        cfg = VmConfig(
            vm_id=vm_id,
            vmm=vmm,
            kernel=kernel,
            initrd=initrd,
            rootfs=disk,
            cpus=2,
            mem_mib=2048,
            direct_io=True,
            tap_idx=10 + t,
            cid=10 + t,
        )
        vm = MicroVM(cfg)
        rec = {"trial": t, "ok": False}
        try:
            vm.start()
            ready_s, ping = vm.wait_ready(timeout=45.0)
            rec["ready_s"] = round(ready_s, 3)
            rec["guest_kernel"] = ping.get("info", {}).get("kernel", "")

            # Check systemd state
            r_sys = vm.exec(["/bin/bash", "-lc", "systemctl is-system-running || true"], timeout=15)
            rec["systemd_state"] = (r_sys.get("stdout") or "").strip()

            # Check developer sudo + uid
            r_sudo = vm.exec(["/bin/bash", "-lc", "id -u && sudo id -u"], timeout=10)
            rec["sudo_ok"] = r_sudo.get("exit_code") == 0 and (r_sudo.get("stdout") or "").strip() == "1000\n0"

            # Check bubblewrap (unprivileged user namespaces)
            r_bwrap = vm.exec(
                ["/bin/bash", "-lc", "bwrap --ro-bind / / --dev /dev --proc /proc --unshare-user --uid 0 --gid 0 /bin/echo BWRAP_OK"],
                timeout=15,
            )
            rec["bubblewrap_ok"] = r_bwrap.get("exit_code") == 0 and "BWRAP_OK" in (r_bwrap.get("stdout") or "")
            if not rec["bubblewrap_ok"]:
                rec["bubblewrap_err"] = (r_bwrap.get("stderr") or "").strip()[:300]

            # Check outbound HTTPS
            r_net = vm.exec(["/bin/bash", "-lc", "curl -fsS -m 10 -o /dev/null -w '%{http_code}' https://example.com"], timeout=15)
            rec["outbound_https_ok"] = r_net.get("exit_code") == 0 and (r_net.get("stdout") or "").strip() == "200"

            # Check Docker + Compose (only on trial 0 to avoid hammering Docker Hub, or all trials if image cached)
            t_dock = time.monotonic()
            r_dock = vm.exec(
                [
                    "/bin/bash",
                    "-lc",
                    "for i in $(seq 1 30); do docker info >/dev/null 2>&1 && break; sleep 0.5; done; "
                    "docker info --format '{{.Driver}}' && "
                    "docker run --rm alpine:3.20 echo DOCKER_RUN_OK",
                ],
                timeout=90,
            )
            rec["docker_ready_plus_run_s"] = round(time.monotonic() - t_dock, 3)
            rec["docker_ok"] = r_dock.get("exit_code") == 0 and "DOCKER_RUN_OK" in (r_dock.get("stdout") or "")
            rec["docker_driver"] = ((r_dock.get("stdout") or "").splitlines()[:1] or [""])[0]
            if not rec["docker_ok"]:
                rec["docker_err"] = ((r_dock.get("stderr") or "") + " | " + (r_dock.get("stdout") or "")).strip()[:500]

            # Check Docker Compose v2 on trial 0
            if t == 0 and rec["docker_ok"]:
                r_comp = vm.exec(
                    [
                        "/bin/bash",
                        "-lc",
                        "mkdir -p /tmp/ctest && cat > /tmp/ctest/compose.yaml <<'YAML'\n"
                        "services:\n"
                        "  a:\n"
                        "    image: alpine:3.20\n"
                        "    command: [\"sh\", \"-c\", \"echo COMPOSE_OK\"]\n"
                        "YAML\n"
                        "cd /tmp/ctest && docker compose up --abort-on-container-exit && docker compose down -v",
                    ],
                    timeout=60,
                )
                rec["docker_compose_ok"] = r_comp.get("exit_code") == 0 and "COMPOSE_OK" in (r_comp.get("stdout") or "")
                if not rec["docker_compose_ok"]:
                    rec["docker_compose_err"] = (r_comp.get("stderr") or "").strip()[:400]

            rss, pss = vm.host_rss_kib()
            rec["host_rss_mib"] = round(rss / 1024.0, 1)
            rec["host_pss_mib"] = round(pss / 1024.0, 1)
            rec["ok"] = bool(rec["sudo_ok"] and rec["docker_ok"] and rec["bubblewrap_ok"] and rec["outbound_https_ok"])
        except Exception as e:
            rec["error"] = str(e)
            if os.path.exists(vm.console_log):
                rec["console_tail"] = Path(vm.console_log).read_text(errors="replace")[-800:]
            if os.path.exists(vm.vmm_log):
                rec["vmm_log_tail"] = Path(vm.vmm_log).read_text(errors="replace")[-800:]
        finally:
            vm.stop()
            if os.path.exists(disk):
                os.unlink(disk)
        results.append(rec)

    ready_times = sorted(r["ready_s"] for r in results if "ready_s" in r)
    return {
        "label": label,
        "vmm": vmm,
        "kernel": os.path.basename(kernel),
        "initrd": os.path.basename(initrd) if initrd else None,
        "all_passed": all(r.get("ok") for r in results),
        "median_ready_s": ready_times[len(ready_times) // 2] if ready_times else None,
        "trials": results,
    }


def main():
    setup_host_nftables(allow_internet=True)
    kdir = SPIKE_DIR / "kernels"
    cases = [
        ("ch-ch-trimmed", "cloud-hypervisor", str(kdir / "ch-trimmed.vmlinux"), None),
        ("ch-ubuntu-stock-noinitrd", "cloud-hypervisor", str(kdir / "ubuntu-stock.vmlinuz"), None),
        ("ch-ubuntu-stock-bzimage", "cloud-hypervisor", str(kdir / "ubuntu-stock.vmlinuz"), str(kdir / "ubuntu-stock.initrd")),
        ("fc-ch-trimmed", "firecracker", str(kdir / "ch-trimmed.vmlinux"), None),
        ("fc-ubuntu-stock-noinitrd", "firecracker", str(kdir / "ubuntu-stock.vmlinux"), None),
        ("fc-ubuntu-stock-elf", "firecracker", str(kdir / "ubuntu-stock.vmlinux"), str(kdir / "ubuntu-stock.initrd")),
    ]
    report = {
        "experiment": "exp1_vmm_kernel_matrix",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "cases": [],
    }
    for label, vmm, kern, initrd in cases:
        print(f"=== Running {label} ===", flush=True)
        res = run_case(label, vmm, kern, initrd, trials=3)
        report["cases"].append(res)
        print(json.dumps({k: v for k, v in res.items() if k != "trials"}, indent=2), flush=True)

    out_path = SPIKE_DIR / "evidence/exp1-vmm-kernel.json"
    out_path.write_text(json.dumps(report, indent=2))
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    main()
