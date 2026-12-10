#!/usr/bin/env python3
"""Experiment 6: Single-Port (:2222) SSH Multiplexer + Transparent Wake-on-SSH.
Tests:
  A lightweight host TCP proxy on :2222 that receives an OpenSSH client connection,
  transparently wakes a STOPPED microVM (~1-2.5s), waits for vsock ready + guest sshd,
  then bridges raw SSH protocol bytes over vsock (`TcpProxy` -> guest 127.0.0.1:22)!
  Verifies with stock OpenSSH (`ssh`, `sftp`, `rsync`, `-L` port forward, and `tmux` survive disconnect):
  1. Single-connection transparent wake-on-SSH (NO disconnect/reconnect lobby dance!)
  2. Exact cold-wake-to-command-output latency
  3. Warm SSH latency (2nd connection)
  4. `sftp` / `scp` / `rsync` file transfer
  5. `ssh -L` local port forwarding to a service inside the VM
  6. `tmux` session surviving client disconnect & reattach
"""

import json
import os
import select
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from vmm_lib import MicroVM, VmConfig, setup_host_nftables, vsock_connect

SPIKE_DIR = Path("/srv/ortam-spike")
XFS_DIR = Path("/mnt/ortam-xfs")


class TransparentWakeSshMux:
    """Minimal single-port SSH router proving 1-connection transparent wake over vsock."""

    def __init__(self, listen_port: int, vm: MicroVM):
        self.listen_port = listen_port
        self.vm = vm
        self.vm_lock = threading.Lock()
        self.vm_started = False
        self.wake_latencies = []
        self.stop_ev = threading.Event()
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", listen_port))
        self.srv.listen(32)
        self.srv.settimeout(0.5)
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.stop_ev.set()
        self.srv.close()
        self.thread.join(timeout=3.0)

    def _ensure_vm_running(self):
        with self.vm_lock:
            if not self.vm_started:
                t0 = time.monotonic()
                self.vm.start()
                self.vm.wait_ready(timeout=45.0)
                # Ensure guest sshd is accepting on 127.0.0.1:22
                for _ in range(60):
                    r = self.vm.exec(["/bin/bash", "-lc", "ss -ltn | grep -q ':22 '"], as_root=True, timeout=5)
                    if r.get("exit_code") == 0:
                        break
                    time.sleep(0.1)
                self.vm_started = True
                self.wake_latencies.append(round(time.monotonic() - t0, 3))

    def _serve(self):
        while not self.stop_ev.is_set():
            try:
                client, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _handle(self, client: socket.socket):
        vs = None
        try:
            self._ensure_vm_running()
            vs = vsock_connect(self.vm.vsock_sock, 500, timeout=5.0)
            vs.sendall((json.dumps({"op": "tcp_proxy", "host": "127.0.0.1", "port": 22}) + "\n").encode())
            # Read single-line JSON ack before streaming raw SSH bytes
            buf = b""
            while not buf.endswith(b"\n"):
                ch = vs.recv(1)
                if not ch:
                    return
                buf += ch
            ack = json.loads(buf.decode())
            if not ack.get("ok"):
                return
            def pump(src: socket.socket, dst: socket.socket):
                try:
                    while True:
                        data = src.recv(65536)
                        if not data:
                            break
                        dst.sendall(data)
                except OSError:
                    pass
                finally:
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

            t_c2v = threading.Thread(target=pump, args=(client, vs), daemon=True)
            t_v2c = threading.Thread(target=pump, args=(vs, client), daemon=True)
            t_c2v.start()
            t_v2c.start()
            t_c2v.join()
            t_v2c.join()
        except Exception:
            pass
        finally:
            try:
                client.close()
            except Exception:
                pass
            if vs:
                try:
                    vs.close()
                except Exception:
                    pass


def main():
    setup_host_nftables(allow_internet=True)
    vmm = os.environ.get("EXP6_VMM", "cloud-hypervisor")
    kernel = os.environ.get("EXP6_KERNEL", str(SPIKE_DIR / "kernels/ch-trimmed.vmlinux"))
    initrd = os.environ.get("EXP6_INITRD") or None

    disk = str(XFS_DIR / "exp6_ssh.img")
    if os.path.exists(disk):
        os.unlink(disk)
    subprocess.run(["cp", "--reflink=always", str(XFS_DIR / "base.img"), disk], check=True)

    # Generate ephemeral SSH keypair and inject public key into the stopped VM disk!
    tmp = Path(tempfile.mkdtemp(prefix="ortam-exp6-"))
    key_priv = str(tmp / "id_ed25519")
    subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", key_priv, "-q"], check=True)
    pub_key = Path(f"{key_priv}.pub").read_text().strip()

    mnt = tmp / "mnt"
    mnt.mkdir()
    subprocess.run(["mount", "-o", "loop", disk, str(mnt)], check=True)
    try:
        ak = mnt / "home/developer/.ssh/authorized_keys"
        ak.parent.mkdir(parents=True, exist_ok=True)
        ak.write_text(pub_key + "\n")
        os.chown(ak.parent, 1000, 1000)
        os.chown(ak, 1000, 1000)
        os.chmod(ak.parent, 0o700)
        os.chmod(ak, 0o600)
    finally:
        subprocess.run(["umount", str(mnt)], check=True)

    vm = MicroVM(VmConfig(
        vm_id="exp6-ssh",
        vmm=vmm,
        kernel=kernel,
        initrd=initrd,
        rootfs=disk,
        cpus=2,
        mem_mib=2048,
        direct_io=True,
        tap_idx=45,
        cid=45,
    ))
    mux = TransparentWakeSshMux(22222, vm)
    mux.start()

    ssh_base = [
        "ssh", "-F", "/dev/null", "-i", key_priv,
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
        "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
        "-p", "22222", "developer@127.0.0.1",
    ]

    report = {
        "experiment": "exp6_single_port_ssh_mux",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "vmm": vmm,
        "kernel": os.path.basename(kernel),
        "checks": {},
    }

    try:
        # 1) Cold Wake-on-SSH in ONE single OpenSSH connection!
        t0 = time.monotonic()
        r1 = subprocess.run(ssh_base + ["echo WAKE_SSH_OK && id -un"], capture_output=True, text=True, timeout=45)
        wake_e2e_s = round(time.monotonic() - t0, 3)
        report["checks"]["cold_wake_single_conn_ok"] = r1.returncode == 0 and "WAKE_SSH_OK" in r1.stdout
        report["checks"]["cold_wake_e2e_s"] = wake_e2e_s
        report["checks"]["vm_wake_internal_s"] = mux.wake_latencies[0] if mux.wake_latencies else None
        if not report["checks"]["cold_wake_single_conn_ok"]:
            report["checks"]["cold_wake_err"] = r1.stderr[-400:]

        # 2) Warm SSH latency
        t1 = time.monotonic()
        r2 = subprocess.run(ssh_base + ["echo WARM_OK"], capture_output=True, text=True, timeout=15)
        report["checks"]["warm_ssh_ok"] = r2.returncode == 0 and "WARM_OK" in r2.stdout
        report["checks"]["warm_ssh_ms"] = round((time.monotonic() - t1) * 1000.0, 1)

        # 3) rsync transfer over single-port SSH mux
        src_file = tmp / "payload.bin"
        src_file.write_bytes(os.urandom(4 * 1024 * 1024))
        ssh_e = f"ssh -F /dev/null -i {key_priv} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -p 22222"
        r_rs = subprocess.run(["rsync", "-e", ssh_e, str(src_file), "developer@127.0.0.1:/home/developer/payload.bin"], capture_output=True, text=True, timeout=30)
        r_md = subprocess.run(ssh_base + ["sha256sum /home/developer/payload.bin"], capture_output=True, text=True, timeout=15)
        import hashlib
        expected_sha = hashlib.sha256(src_file.read_bytes()).hexdigest()
        report["checks"]["rsync_4m_ok"] = r_rs.returncode == 0 and expected_sha in r_md.stdout

        # 4) sftp subsystem test
        r_sftp = subprocess.run(
            ["sftp", "-F", "/dev/null", "-i", key_priv, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-P", "22222", "-b", "-", "developer@127.0.0.1"],
            input="ls /home/developer/payload.bin\nquit\n",
            capture_output=True, text=True, timeout=20,
        )
        report["checks"]["sftp_ok"] = r_sftp.returncode == 0 and "payload.bin" in r_sftp.stdout

        # 5) Local port forwarding (-L) to an HTTP server inside the VM
        subprocess.run(ssh_base + ["nohup python3 -m http.server 18090 --bind 127.0.0.1 >/dev/null 2>&1 &"], timeout=15)
        time.sleep(0.8)
        fwd_proc = subprocess.Popen(ssh_base + ["-N", "-L", "127.0.0.1:28090:127.0.0.1:18090"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1.0)
        try:
            r_fwd = subprocess.run(["curl", "-fsS", "-m", "5", "http://127.0.0.1:28090/"], capture_output=True, text=True)
            report["checks"]["ssh_local_forward_ok"] = r_fwd.returncode == 0 and "payload.bin" in r_fwd.stdout
        finally:
            fwd_proc.terminate()
            fwd_proc.wait(timeout=3)

        # 6) tmux session survives SSH disconnect & reattach
        subprocess.run(ssh_base + ["tmux new-session -d -s spike 'echo TMUX_ALIVE > /home/developer/tmux.out; sleep 60'"], check=True, timeout=15)
        time.sleep(0.5)
        r_tm = subprocess.run(ssh_base + ["tmux has-session -t spike && cat /home/developer/tmux.out"], capture_output=True, text=True, timeout=15)
        report["checks"]["tmux_survives_disconnect_ok"] = r_tm.returncode == 0 and "TMUX_ALIVE" in r_tm.stdout

        report["all_passed"] = all([
            report["checks"]["cold_wake_single_conn_ok"],
            report["checks"]["warm_ssh_ok"],
            report["checks"]["rsync_4m_ok"],
            report["checks"]["sftp_ok"],
            report["checks"]["ssh_local_forward_ok"],
            report["checks"]["tmux_survives_disconnect_ok"],
        ])
    finally:
        mux.stop()
        vm.stop()
        if os.path.exists(disk):
            os.unlink(disk)
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)

    out_path = SPIKE_DIR / "evidence/exp6-ssh-mux.json"
    out_path.write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
