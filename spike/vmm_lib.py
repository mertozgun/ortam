#!/usr/bin/env python3
"""Shared bare-metal VMM driver for Firecracker and Cloud Hypervisor + hybrid-vsock + TAP/nftables."""

import http.client
import json
import os
import shutil
import signal
import socket
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SPIKE_DIR = Path("/srv/ortam-spike")
BIN_DIR = SPIKE_DIR / "bin"


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, unix_socket_path: str, timeout: float = 10.0):
        super().__init__("localhost", timeout=timeout)
        self.unix_socket_path = unix_socket_path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.unix_socket_path)
        self.sock = sock


def unix_api_request(sock_path: str, method: str, path: str, body: Optional[dict] = None, timeout: float = 10.0) -> Tuple[int, str]:
    conn = UnixHTTPConnection(sock_path, timeout=timeout)
    try:
        headers = {"Accept": "application/json"}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", errors="replace")
        return resp.status, data
    finally:
        conn.close()


def vsock_connect(vsock_uds: str, guest_port: int = 500, timeout: float = 5.0) -> socket.socket:
    """Connect to guest port using Firecracker/Cloud-Hypervisor hybrid-vsock UDS protocol."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(vsock_uds)
    s.sendall(f"CONNECT {guest_port}\n".encode("ascii"))
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = s.recv(1)
        if not chunk:
            s.close()
            raise ConnectionError("vsock closed before OK")
        buf += chunk
        if len(buf) > 128:
            s.close()
            raise ConnectionError(f"vsock bad handshake: {buf!r}")
    if not buf.startswith(b"OK "):
        s.close()
        raise ConnectionError(f"vsock handshake refused: {buf!r}")
    return s


def vsock_rpc(vsock_uds: str, req: dict, timeout: float = 30.0) -> dict:
    s = vsock_connect(vsock_uds, 500, timeout=min(timeout, 5.0))
    try:
        s.settimeout(timeout)
        s.sendall((json.dumps(req) + "\n").encode("utf-8"))
        buf = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
            if b"\n" in buf:
                break
        line = buf.split(b"\n", 1)[0].decode("utf-8", errors="replace")
        if not line:
            raise ConnectionError("empty vsock reply")
        return json.loads(line)
    finally:
        s.close()


def default_egress_iface() -> str:
    out = subprocess.check_output(["ip", "-4", "route", "show", "default"], text=True)
    parts = out.split()
    return parts[parts.index("dev") + 1]


def setup_host_nftables(allow_internet: bool = True) -> None:
    """Install isolated `table inet ortam` without touching UFW or host SSH rules."""
    egress = default_egress_iface()
    # Delete only our own table if present
    subprocess.run(["nft", "delete", "table", "inet", "ortam"], stderr=subprocess.DEVNULL)
    nat_rule = f'oifname "{egress}" ip saddr 10.200.0.0/16 masquerade' if allow_internet else ""
    rules = f"""
table inet ortam {{
    chain input {{
        type filter hook input priority -10; policy accept;
        iifname "otap*" ct state established,related accept
        iifname "otap*" drop
    }}
    chain forward {{
        type filter hook forward priority -10; policy accept;
        # Allow established return traffic to VMs
        oifname "otap*" ct state established,related accept
        # Never allow unsolicited inbound traffic into VMs
        oifname "otap*" drop
        # Never allow VM-to-VM lateral traffic across TAPs
        iifname "otap*" oifname "otap*" drop
        # Block cloud metadata and private RFC1918/link-local ranges from VMs
        iifname "otap*" ip daddr {{ 169.254.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 127.0.0.0/8 }} drop
        # Block all IPv6 from VMs
        iifname "otap*" meta nfproto ipv6 drop
        # Allow VM outbound internet
        iifname "otap*" oifname "{egress}" accept
        iifname "otap*" drop
    }}
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        {nat_rule}
    }}
}}
"""
    subprocess.run(["nft", "-f", "-"], input=rules, text=True, check=True)


def create_tap(tap_name: str, subnet_idx: int) -> Tuple[str, str]:
    """Create TAP device with /30 subnet in 10.200.0.0/16. Returns (host_ip, guest_ip)."""
    # Each /30 uses 4 IPs: base+1 = host, base+2 = guest
    base = subnet_idx * 4
    oct3 = (base >> 8) & 0xFF
    oct4 = base & 0xFF
    host_ip = f"10.200.{oct3}.{oct4 + 1}"
    guest_ip = f"10.200.{oct3}.{oct4 + 2}"
    subprocess.run(["ip", "link", "del", tap_name], stderr=subprocess.DEVNULL)
    subprocess.run(["ip", "tuntap", "add", "dev", tap_name, "mode", "tap"], check=True)
    subprocess.run(["ip", "addr", "add", f"{host_ip}/30", "dev", tap_name], check=True)
    subprocess.run(["ip", "link", "set", tap_name, "up"], check=True)
    # Disable IPv6 on TAP
    subprocess.run(["sysctl", "-w", f"net.ipv6.conf.{tap_name}.disable_ipv6=1"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return host_ip, guest_ip


def delete_tap(tap_name: str) -> None:
    subprocess.run(["ip", "link", "del", tap_name], stderr=subprocess.DEVNULL)


@dataclass
class VmConfig:
    vm_id: str
    vmm: str  # "cloud-hypervisor" or "firecracker"
    kernel: str
    rootfs: str
    cpus: int = 2
    mem_mib: int = 2048
    initrd: Optional[str] = None
    erofs_disk: Optional[str] = None
    direct_io: bool = True
    tap_idx: int = 1
    cid: int = 3
    rate_limit_bw_mbps: Optional[int] = None
    rate_limit_iops: Optional[int] = None
    cgroup_path: Optional[str] = None
    cpu_quota_pct: Optional[int] = None
    work_dir: Optional[str] = None


class MicroVM:
    def __init__(self, cfg: VmConfig):
        self.cfg = cfg
        self.work_dir = Path(cfg.work_dir or f"/srv/ortam-spike/runs/{cfg.vm_id}")
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.api_sock = str(self.work_dir / "api.sock")
        self.vsock_sock = str(self.work_dir / "vsock.sock")
        self.console_log = str(self.work_dir / "console.log")
        self.vmm_log = str(self.work_dir / "vmm.log")
        self.tap_name = f"otap{cfg.tap_idx}"
        self.host_ip = ""
        self.guest_ip = ""
        self.proc: Optional[subprocess.Popen] = None
        self.start_time = 0.0

    def start(self) -> float:
        for p in (self.api_sock, self.vsock_sock):
            if os.path.exists(p):
                os.unlink(p)
        self.host_ip, self.guest_ip = create_tap(self.tap_name, self.cfg.tap_idx)
        mac = f"02:4f:52:00:{(self.cfg.tap_idx >> 8) & 0xFF:02x}:{self.cfg.tap_idx & 0xFF:02x}"
        cmdline = (
            f"console=ttyS0 root=/dev/vda rw reboot=k panic=1 pci=off "
            f"ortam_ip={self.guest_ip}/30 ortam_gw={self.host_ip} "
            f"systemd.show_status=false quiet"
        )
        if self.cfg.vmm == "cloud-hypervisor":
            # Cloud Hypervisor uses PCI for virtio-blk/net/vsock so do NOT pass pci=off
            cmdline = (
                f"console=ttyS0 root=/dev/vda rw "
                f"ortam_ip={self.guest_ip}/30 ortam_gw={self.host_ip} "
                f"systemd.show_status=false quiet"
            )
            self._start_ch(cmdline, mac)
        elif self.cfg.vmm == "firecracker":
            self._start_fc(cmdline, mac)
        else:
            raise ValueError(f"unknown vmm: {self.cfg.vmm}")

        if self.cfg.cgroup_path and self.proc:
            cg = Path(self.cfg.cgroup_path)
            cg.mkdir(parents=True, exist_ok=True)
            if self.cfg.cpu_quota_pct:
                # period=100000us
                quota = int(100000 * self.cfg.cpu_quota_pct / 100)
                (cg / "cpu.max").write_text(f"{quota} 100000\n")
            (cg / "cgroup.procs").write_text(f"{self.proc.pid}\n")
        return self.start_time

    def _start_ch(self, cmdline: str, mac: str) -> None:
        disk_opt = f"path={self.cfg.rootfs},image_type=Raw,direct={'on' if self.cfg.direct_io else 'off'}"
        if self.cfg.rate_limit_bw_mbps or self.cfg.rate_limit_iops:
            rl_parts = []
            if self.cfg.rate_limit_bw_mbps:
                # 100ms refill window -> bytes per 100ms
                bw_size = int(self.cfg.rate_limit_bw_mbps * 1024 * 1024 / 10)
                rl_parts.append(f"bw_size={bw_size},bw_refill_time=100")
            if self.cfg.rate_limit_iops:
                ops_size = max(1, int(self.cfg.rate_limit_iops / 10))
                rl_parts.append(f"ops_size={ops_size},ops_refill_time=100")
            disk_opt += "," + ",".join(rl_parts)

        args = [
            str(BIN_DIR / "cloud-hypervisor"),
            "--api-socket", self.api_sock,
            "--cpus", f"boot={self.cfg.cpus}",
            "--memory", f"size={self.cfg.mem_mib}M",
            "--kernel", self.cfg.kernel,
            "--cmdline", cmdline,
            "--disk", disk_opt,
            "--net", f"tap={self.tap_name},mac={mac}",
            "--vsock", f"cid={self.cfg.cid},socket={self.vsock_sock}",
            "--serial", f"file={self.console_log}",
            "--console", "off",
            "--seccomp", "true",
        ]
        if self.cfg.initrd:
            args.extend(["--initramfs", self.cfg.initrd])
        if self.cfg.erofs_disk:
            args.extend(["--disk", f"path={self.cfg.erofs_disk},image_type=Raw,readonly=on"])

        self.start_time = time.monotonic()
        log_f = open(self.vmm_log, "wb")
        self.proc = subprocess.Popen(args, stdout=log_f, stderr=subprocess.STDOUT)

    def _start_fc(self, cmdline: str, mac: str) -> None:
        self.start_time = time.monotonic()
        log_f = open(self.vmm_log, "wb")
        self.proc = subprocess.Popen(
            [
                str(BIN_DIR / "firecracker"),
                "--api-sock", self.api_sock,
                "--level", "Warning",
            ],
            stdout=open(self.console_log, "wb"),
            stderr=log_f,
        )
        # Wait for API socket
        deadline = time.monotonic() + 5.0
        while not os.path.exists(self.api_sock):
            if time.monotonic() > deadline:
                raise TimeoutError("firecracker api sock timeout")
            time.sleep(0.01)

        def put(path: str, body: dict):
            st, data = unix_api_request(self.api_sock, "PUT", path, body)
            if st not in (200, 204):
                raise RuntimeError(f"FC PUT {path} failed ({st}): {data}")

        put("/machine-config", {"vcpu_count": self.cfg.cpus, "mem_size_mib": self.cfg.mem_mib})
        boot_cfg: Dict[str, Any] = {"kernel_image_path": self.cfg.kernel, "boot_args": cmdline}
        if self.cfg.initrd:
            boot_cfg["initrd_path"] = self.cfg.initrd
        put("/boot-source", boot_cfg)

        drive: Dict[str, Any] = {
            "drive_id": "rootfs",
            "path_on_host": self.cfg.rootfs,
            "is_root_device": True,
            "is_read_only": False,
            "cache_type": "Unsafe" if not self.cfg.direct_io else "Writeback",
            "io_engine": "Sync",
        }
        # Note: Firecracker uses io_engine="Async" (io_uring) or "Sync" with O_DIRECT via cache_type?
        # Wait: Firecracker opens files with O_DIRECT only if needed; cache_type="Writeback" is standard.
        if self.cfg.rate_limit_bw_mbps or self.cfg.rate_limit_iops:
            rl: Dict[str, Any] = {}
            if self.cfg.rate_limit_bw_mbps:
                rl["bandwidth"] = {"size": int(self.cfg.rate_limit_bw_mbps * 1024 * 1024 / 10), "refill_time": 100}
            if self.cfg.rate_limit_iops:
                rl["ops"] = {"size": max(1, int(self.cfg.rate_limit_iops / 10)), "refill_time": 100}
            drive["rate_limiter"] = rl
        put("/drives/rootfs", drive)

        if self.cfg.erofs_disk:
            put("/drives/clients", {
                "drive_id": "clients",
                "path_on_host": self.cfg.erofs_disk,
                "is_root_device": False,
                "is_read_only": True,
            })

        put("/network-interfaces/eth0", {
            "iface_id": "eth0",
            "guest_mac": mac,
            "host_dev_name": self.tap_name,
        })
        put("/vsock", {
            "guest_cid": self.cfg.cid,
            "uds_path": self.vsock_sock,
        })
        put("/actions", {"action_type": "InstanceStart"})

    def wait_ready(self, timeout: float = 30.0) -> Tuple[float, dict]:
        deadline = time.monotonic() + timeout
        last_err = None
        while time.monotonic() < deadline:
            if self.proc and self.proc.poll() is not None:
                raise RuntimeError(f"VMM exited early ({self.proc.returncode}); check {self.vmm_log} / {self.console_log}")
            if os.path.exists(self.vsock_sock):
                try:
                    resp = vsock_rpc(self.vsock_sock, {"op": "ping"}, timeout=2.0)
                    if resp.get("ok"):
                        return time.monotonic() - self.start_time, resp
                except Exception as e:
                    last_err = str(e)
            time.sleep(0.05)
        raise TimeoutError(f"VM {self.cfg.vm_id} not ready within {timeout}s (last_err={last_err})")

    def exec(self, argv: List[str], as_root: bool = False, cwd: Optional[str] = None,
             env: Optional[Dict[str, str]] = None, timeout: float = 60.0) -> dict:
        req: Dict[str, Any] = {"op": "exec", "argv": argv, "as_root": as_root, "timeout_ms": int(timeout * 1000)}
        if cwd:
            req["cwd"] = cwd
        if env:
            req["env"] = env
        return vsock_rpc(self.vsock_sock, req, timeout=timeout + 5.0)

    def freeze(self, watchdog_ms: int = 5000) -> dict:
        return vsock_rpc(self.vsock_sock, {"op": "freeze", "watchdog_ms": watchdog_ms}, timeout=15.0)

    def thaw(self) -> dict:
        return vsock_rpc(self.vsock_sock, {"op": "thaw"}, timeout=15.0)

    def pause(self) -> None:
        if self.cfg.vmm == "cloud-hypervisor":
            st, data = unix_api_request(self.api_sock, "PUT", "/api/v1/vm.pause")
            if st not in (200, 204):
                raise RuntimeError(f"CH pause failed ({st}): {data}")
        else:
            st, data = unix_api_request(self.api_sock, "PATCH", "/vm", {"state": "Paused"})
            if st not in (200, 204):
                raise RuntimeError(f"FC pause failed ({st}): {data}")

    def resume(self) -> None:
        if self.cfg.vmm == "cloud-hypervisor":
            st, data = unix_api_request(self.api_sock, "PUT", "/api/v1/vm.resume")
            if st not in (200, 204):
                raise RuntimeError(f"CH resume failed ({st}): {data}")
        else:
            st, data = unix_api_request(self.api_sock, "PATCH", "/vm", {"state": "Resumed"})
            if st not in (200, 204):
                raise RuntimeError(f"FC resume failed ({st}): {data}")

    def host_rss_kib(self) -> Tuple[int, int]:
        """Return (VmRSS KiB, PSS KiB) of the VMM process."""
        if not self.proc:
            return (0, 0)
        rss = 0
        pss = 0
        try:
            with open(f"/proc/{self.proc.pid}/smaps_rollup", "r") as f:
                for line in f:
                    if line.startswith("Rss:"):
                        rss = int(line.split()[1])
                    elif line.startswith("Pss:"):
                        pss = int(line.split()[1])
        except Exception:
            pass
        return rss, pss

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=3.0)
            except Exception:
                try:
                    self.proc.kill()
                    self.proc.wait(timeout=3.0)
                except Exception:
                    pass
        delete_tap(self.tap_name)
        for p in (self.api_sock, self.vsock_sock):
            if os.path.exists(p):
                try:
                    os.unlink(p)
                except OSError:
                    pass
