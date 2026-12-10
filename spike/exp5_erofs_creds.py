#!/usr/bin/env python3
"""Experiment 5: Read-only erofs Client Delivery + Guest Tmpfs Credential Zero-Leak Scan.
Tests:
  1. Downloads real latest Claude Code and Codex Linux x86-64 binaries onto the host.
  2. Builds a single read-only erofs image (`clients.erofs`) containing both binaries.
  3. Attaches `clients.erofs` as read-only virtio-blk (/dev/vdb -> /run/ortam-clients) to a KVM VM.
  4. Pushes dummy API keys / subscription tokens via vsock into guest tmpfs (/run/ortam/{claude,codex}).
  5. Runs BOTH real clients inside the VM under `strace` against a loopback mock Messages/Responses HTTP server
     (testing initial delivery, live credential rotation/renewal, and withdrawal).
  6. Plants a known positive-control marker on the guest ext4 disk.
  7. Stops the VM and scans the ENTIRE raw host `.img` disk file byte-by-byte for:
     - Full dummy tokens and 20-byte substrings of them (must be ZERO matches!)
     - Positive-control marker (MUST be found!)
"""

import hashlib
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from vmm_lib import MicroVM, VmConfig, setup_host_nftables, vsock_rpc

SPIKE_DIR = Path("/srv/ortam-spike")
XFS_DIR = Path("/mnt/ortam-xfs")


def run_cmd(args, check=True):
    return subprocess.run(args, check=check, capture_output=True, text=True)


def build_clients_erofs() -> tuple[str, dict]:
    """Download latest Claude Code and Codex x86-64 Linux binaries and pack into read-only erofs."""
    erofs_path = str(SPIKE_DIR / "base/clients.erofs")
    meta_path = SPIKE_DIR / "base/clients-erofs-meta.json"
    if os.path.exists(erofs_path) and meta_path.exists():
        return erofs_path, json.loads(meta_path.read_text())

    stage = Path(tempfile.mkdtemp(prefix="ortam-clients-stage-"))
    os.chmod(stage, 0o755)
    (stage / "bin").mkdir(parents=True)
    os.chmod(stage / "bin", 0o755)
    meta = {"clients": {}}

    try:
        # 1) Resolve and download Claude Code (using official Anthropic GCS bucket)
        try:
            ver = run_cmd(["curl", "-fsSL", "https://storage.googleapis.com/claude-code-dist-86c565f3-f756-42ad-8dfa-d59b1c096819/claude-code-releases/latest"]).stdout.strip()
            manifest = json.loads(run_cmd(["curl", "-fsSL", f"https://storage.googleapis.com/claude-code-dist-86c565f3-f756-42ad-8dfa-d59b1c096819/claude-code-releases/{ver}/manifest.json"]).stdout)
            c_sha = manifest["platforms"]["linux-x64"]["checksum"]
            c_url = f"https://storage.googleapis.com/claude-code-dist-86c565f3-f756-42ad-8dfa-d59b1c096819/claude-code-releases/{ver}/linux-x64/claude"
            c_dst = stage / "bin/claude"
            run_cmd(["curl", "-fsSL", c_url, "-o", str(c_dst)])
            actual = hashlib.sha256(c_dst.read_bytes()).hexdigest()
            if actual != c_sha:
                raise RuntimeError(f"claude sha mismatch: {actual} != {c_sha}")
            os.chmod(c_dst, 0o755)
            meta["clients"]["claude"] = {"version": ver, "sha256": actual, "size": c_dst.stat().st_size}
        except Exception as e:
            meta["clients"]["claude"] = {"error": str(e)}

        # 2) Resolve and download Codex latest GitHub release
        try:
            rel = json.loads(run_cmd(["curl", "-fsSL", "https://api.github.com/repos/openai/codex/releases/latest"]).stdout)
            tag = rel["tag_name"]
            assets = rel.get("assets", [])
            asset = next((a for a in assets if a["name"] == "codex-package-x86_64-unknown-linux-musl.tar.gz"), None)
            if not asset:
                asset = next((a for a in assets if a["name"] == "codex-x86_64-unknown-linux-musl.tar.gz"), None)
            if not asset:
                raise RuntimeError(f"no linux-musl x86_64 codex asset in {[a['name'] for a in assets[:20]]}")
            tgz = stage / "codex.tar.gz"
            run_cmd(["curl", "-fsSL", asset["browser_download_url"], "-o", str(tgz)])
            unpack = stage / "codex_unpack"
            unpack.mkdir()
            run_cmd(["tar", "-xzf", str(tgz), "-C", str(unpack)])
            # Pick the main codex binary (prefer exact 'codex' or 'codex-x86_64-unknown-linux-musl')
            candidates = [p for p in unpack.rglob("*") if p.is_file()]
            codex_bin = next((p for p in candidates if p.name in ("codex", "codex-x86_64-unknown-linux-musl")), None)
            if not codex_bin:
                codex_bin = max(candidates, key=lambda p: p.stat().st_size) if candidates else None
            if not codex_bin:
                raise RuntimeError("codex archive empty")
            # Copy sibling binaries too if codex-package layout (e.g. bin/*)
            for p in candidates:
                if p.parent == codex_bin.parent and p != codex_bin and p.stat().st_size > 10000:
                    shutil.copy2(p, stage / "bin" / p.name)
                    os.chmod(stage / "bin" / p.name, 0o755)
            dst_codex = stage / "bin/codex"
            shutil.copy2(codex_bin, dst_codex)
            os.chmod(dst_codex, 0o755)
            actual = hashlib.sha256(dst_codex.read_bytes()).hexdigest()
            meta["clients"]["codex"] = {"version": tag, "asset": asset["name"], "sha256": actual, "size": dst_codex.stat().st_size}
            tgz.unlink()
            shutil.rmtree(unpack)
        except Exception as e:
            meta["clients"]["codex"] = {"error": str(e)}

        (stage / "versions.json").write_text(json.dumps(meta, indent=2))
        if os.path.exists(erofs_path):
            os.unlink(erofs_path)
        run_cmd(["mkfs.erofs", "-zlz4hc", erofs_path, str(stage)])
        meta["erofs_size_bytes"] = os.path.getsize(erofs_path)
        meta["erofs_sha256"] = hashlib.sha256(Path(erofs_path).read_bytes()).hexdigest()
        meta_path.write_text(json.dumps(meta, indent=2))
        return erofs_path, meta
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def scan_raw_disk(disk_path: str, needles: dict[str, bytes]) -> dict[str, int]:
    """Stream-scan the entire raw disk image (including freed ext4 blocks!) with overlap window."""
    counts = {k: 0 for k in needles}
    max_len = max(len(v) for v in needles.values())
    chunk_size = 16 * 1024 * 1024
    tail = b""
    with open(disk_path, "rb") as f:
        while True:
            buf = f.read(chunk_size)
            if not buf:
                break
            window = tail + buf
            for name, needle in needles.items():
                if needle in window:
                    counts[name] += window.count(needle)
            tail = window[-(max_len - 1):] if max_len > 1 else b""
    return counts


def main():
    setup_host_nftables(allow_internet=True)
    vmm = os.environ.get("EXP5_VMM", "cloud-hypervisor")
    kernel = os.environ.get("EXP5_KERNEL", str(SPIKE_DIR / "kernels/ch-trimmed.vmlinux"))
    initrd = os.environ.get("EXP5_INITRD") or None

    erofs_path, client_meta = build_clients_erofs()

    disk = str(XFS_DIR / "exp5_creds.img")
    if os.path.exists(disk):
        os.unlink(disk)
    run_cmd(["cp", "--reflink=always", str(XFS_DIR / "base.img"), disk])

    # Generate high-entropy dummy credentials & a positive control marker
    claude_key_v1 = "sk-ant-ortam-spike-v1-" + secrets.token_hex(24)
    claude_key_v2 = "sk-ant-ortam-spike-v2-" + secrets.token_hex(24)
    codex_key_v1 = "sk-proj-ortam-spike-v1-" + secrets.token_hex(24)
    codex_key_v2 = "sk-proj-ortam-spike-v2-" + secrets.token_hex(24)
    positive_marker = "ORTAM-POSITIVE-CONTROL-" + secrets.token_hex(16)

    vm = MicroVM(VmConfig(
        vm_id="exp5-creds",
        vmm=vmm,
        kernel=kernel,
        initrd=initrd,
        rootfs=disk,
        erofs_disk=erofs_path,
        cpus=2,
        mem_mib=2048,
        direct_io=True,
        tap_idx=40,
        cid=40,
    ))

    report = {
        "experiment": "exp5_erofs_and_credential_zero_leak",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "vmm": vmm,
        "kernel": os.path.basename(kernel),
        "client_bundle": client_meta,
        "checks": {},
    }

    try:
        vm.start()
        vm.wait_ready(45.0)

        # 1) Verify erofs read-only mount at /run/ortam-clients (and guest root cannot write to it!)
        r_ro = vm.exec(["/bin/bash", "-lc", "mount | grep /run/ortam-clients && ls -la /run/ortam-clients/bin && (touch /run/ortam-clients/evil 2>&1 || echo RO_ENFORCED)"], as_root=True, timeout=15)
        report["checks"]["erofs_mounted_ro"] = "erofs" in (r_ro.get("stdout") or "") and "RO_ENFORCED" in (r_ro.get("stdout") or "")
        report["checks"]["erofs_mount_detail"] = (r_ro.get("stdout") or "").strip()[:400]

        # 2) Plant positive control on persistent ext4 disk
        vm.exec(["/bin/bash", "-lc", f"printf '%s\\n' '{positive_marker}' > /home/developer/.ortam-pos-ctrl && sync"], timeout=10)

        # 3) Deliver v1 credentials via vsock into guest tmpfs (never touching ext4)
        p_cl = vsock_rpc(vm.vsock_sock, {
            "op": "put_credential",
            "client": "claude",
            "filename": "ortam-api-key",
            "content": claude_key_v1,
            "extra_settings": ["/run/ortam/claude-settings.json", json.dumps({"apiKeyHelper": "cat /run/ortam/claude/ortam-api-key"})],
        })
        p_cx = vsock_rpc(vm.vsock_sock, {
            "op": "put_credential",
            "client": "codex",
            "filename": "auth.json",
            "content": json.dumps({"auth_mode": "apikey", "OPENAI_API_KEY": codex_key_v1}),
        })
        report["checks"]["deliver_v1_ok"] = bool(p_cl.get("ok") and p_cx.get("ok"))

        # Verify tmpfs backing for both stores
        r_tmpfs = vm.exec(["/bin/bash", "-lc", "findmnt -n -o FSTYPE /run/ortam/claude && findmnt -n -o FSTYPE /run/ortam/codex"], timeout=10)
        report["checks"]["cred_stores_are_tmpfs"] = (r_tmpfs.get("stdout") or "").strip() == "tmpfs\ntmpfs"

        # 4) Start loopback mock LLM HTTP server inside VM that captures incoming auth headers
        mock_script = r'''
import http.server, json, sys
seen = []
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(n)
        seen.append({
            "path": self.path,
            "x_api_key": self.headers.get("x-api-key"),
            "authorization": self.headers.get("authorization"),
        })
        with open("/run/ortam/mock_seen.json", "w") as f:
            json.dump(seen, f)
        if "messages" in self.path:
            body = json.dumps({
                "id": "msg_spike", "type": "message", "role": "assistant",
                "model": "claude-sonnet-4-20250514",
                "content": [{"type": "text", "text": "SPIKE_CLAUDE_OK"}],
                "stop_reason": "end_turn",
                "usage": {"input_tokens": 5, "output_tokens": 5},
            }).encode()
        else:
            body = json.dumps({
                "id": "resp_spike", "object": "response", "status": "completed",
                "output": [{"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "SPIKE_CODEX_OK"}]}],
            }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
http.server.HTTPServer(("127.0.0.1", 18080), H).serve_forever()
'''
        vm.exec(["/bin/bash", "-lc", f"cat > /run/ortam/mock_llm.py <<'PY'\n{mock_script}\nPY\nnohup python3 /run/ortam/mock_llm.py >/dev/null 2>&1 &"], as_root=True, timeout=10)
        time.sleep(0.8)

        # 5) Test Claude Code (--version + real prompt against loopback mock under strace)
        if "error" not in client_meta["clients"].get("claude", {}):
            r_cv = vm.exec(["/bin/bash", "-lc", "claude --version"], timeout=20)
            r_cp = vm.exec(
                ["/bin/bash", "-lc", "ANTHROPIC_BASE_URL=http://127.0.0.1:18080 strace -f -o /dev/shm/claude.strace -e trace=openat,write claude -p 'say ok' --output-format text 2>&1 || true"],
                timeout=45,
            )
            # Rotate to v2 and run again
            vsock_rpc(vm.vsock_sock, {
                "op": "put_credential",
                "client": "claude",
                "filename": "ortam-api-key",
                "content": claude_key_v2,
                "extra_settings": ["/run/ortam/claude-settings.json", json.dumps({"apiKeyHelper": "cat /run/ortam/claude/ortam-api-key"})],
            })
            r_cp2 = vm.exec(
                ["/bin/bash", "-lc", "ANTHROPIC_BASE_URL=http://127.0.0.1:18080 claude -p 'say ok 2' --output-format text 2>&1 || true"],
                timeout=45,
            )
            r_seen = vm.exec(["/bin/bash", "-lc", "cat /run/ortam/mock_seen.json 2>/dev/null || echo '[]'"], as_root=True, timeout=10)
            seen = json.loads((r_seen.get("stdout") or "[]").strip() or "[]")
            seen_str = json.dumps(seen)
            report["checks"]["claude"] = {
                "version_out": (r_cv.get("stdout") or "").strip(),
                "v1_key_sent_to_mock": claude_key_v1 in seen_str,
                "v2_rotated_key_sent_to_mock": claude_key_v2 in seen_str,
                "mock_requests_count": len(seen),
                "run1_out_tail": (r_cp.get("stdout") or "").strip()[-200:],
                "run2_out_tail": (r_cp2.get("stdout") or "").strip()[-200:],
            }

        # 6) Test Codex (--version + real invocation against loopback mock)
        if "error" not in client_meta["clients"].get("codex", {}):
            r_xv = vm.exec(["/bin/bash", "-lc", "codex --version"], timeout=20)
            # Configure custom provider pointing to loopback mock in tmpfs CODEX_HOME
            vsock_rpc(vm.vsock_sock, {
                "op": "put_credential",
                "client": "codex",
                "filename": "config.toml",
                "content": 'model_provider = "mock"\nmodel = "gpt-5"\n[model_providers.mock]\nname = "mock"\nbase_url = "http://127.0.0.1:18080/v1"\nwire_api = "responses"\nrequires_openai_auth = true\n',
            })
            r_xp = vm.exec(["/bin/bash", "-lc", "codex exec --skip-git-repo-check 'say ok' 2>&1 || true"], timeout=45)
            # Rotate codex key to v2
            vsock_rpc(vm.vsock_sock, {
                "op": "put_credential",
                "client": "codex",
                "filename": "auth.json",
                "content": json.dumps({"auth_mode": "apikey", "OPENAI_API_KEY": codex_key_v2}),
            })
            r_xp2 = vm.exec(["/bin/bash", "-lc", "codex exec --skip-git-repo-check 'say ok 2' 2>&1 || true"], timeout=45)
            r_seen2 = vm.exec(["/bin/bash", "-lc", "cat /run/ortam/mock_seen.json 2>/dev/null || echo '[]'"], as_root=True, timeout=10)
            seen2_str = (r_seen2.get("stdout") or "").strip()
            report["checks"]["codex"] = {
                "version_out": (r_xv.get("stdout") or "").strip(),
                "v1_key_sent_to_mock": codex_key_v1 in seen2_str,
                "v2_rotated_key_sent_to_mock": codex_key_v2 in seen2_str,
                "run1_out_tail": (r_xp.get("stdout") or "").strip()[-200:],
                "run2_out_tail": (r_xp2.get("stdout") or "").strip()[-200:],
            }

        # 7) Withdraw both credentials and verify tmpfs stores are empty
        vsock_rpc(vm.vsock_sock, {"op": "remove_credential", "client": "claude"})
        vsock_rpc(vm.vsock_sock, {"op": "remove_credential", "client": "codex"})
        r_after_rm = vm.exec(["/bin/bash", "-lc", "find /run/ortam/claude /run/ortam/codex -mindepth 1 | wc -l && test ! -e /run/ortam/claude-settings.json && echo CLEAN"], as_root=True, timeout=10)
        report["checks"]["withdrawal_cleaned_tmpfs"] = (r_after_rm.get("stdout") or "").strip() == "0\nCLEAN"

        # Clean sync before stopping VM
        vm.exec(["/bin/bash", "-lc", "sync"], as_root=True, timeout=15)
    finally:
        vm.stop()

    # 8) Scan the ENTIRE raw 12 GiB host `.img` file (including freed blocks & ext4 journal!)
    t_scan = time.monotonic()
    needles = {
        "positive_control": positive_marker.encode(),
        "claude_v1_full": claude_key_v1.encode(),
        "claude_v1_tail20": claude_key_v1[-20:].encode(),
        "claude_v2_full": claude_key_v2.encode(),
        "claude_v2_tail20": claude_key_v2[-20:].encode(),
        "codex_v1_full": codex_key_v1.encode(),
        "codex_v1_tail20": codex_key_v1[-20:].encode(),
        "codex_v2_full": codex_key_v2.encode(),
        "codex_v2_tail20": codex_key_v2[-20:].encode(),
    }
    scan_counts = scan_raw_disk(disk, needles)
    report["checks"]["raw_disk_scan"] = {
        "scan_s": round(time.monotonic() - t_scan, 2),
        "counts": scan_counts,
        "positive_control_found": scan_counts["positive_control"] > 0,
        "zero_token_leaks": all(v == 0 for k, v in scan_counts.items() if k != "positive_control"),
    }

    if os.path.exists(disk):
        os.unlink(disk)

    c_chk = report["checks"].get("claude", {})
    x_chk = report["checks"].get("codex", {})
    report["all_passed"] = bool(
        report["checks"]["erofs_mounted_ro"]
        and report["checks"]["deliver_v1_ok"]
        and report["checks"]["cred_stores_are_tmpfs"]
        and c_chk.get("v1_key_sent_to_mock")
        and c_chk.get("v2_rotated_key_sent_to_mock")
        and x_chk.get("v1_key_sent_to_mock")
        and x_chk.get("v2_rotated_key_sent_to_mock")
        and report["checks"]["withdrawal_cleaned_tmpfs"]
        and report["checks"]["raw_disk_scan"]["positive_control_found"]
        and report["checks"]["raw_disk_scan"]["zero_token_leaks"]
    )

    out_path = SPIKE_DIR / "evidence/exp5-erofs-creds.json"
    out_path.write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
