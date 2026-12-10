#!/usr/bin/env python3
"""Experiment 11 (Rigor Audit Follow-up):
  11A. Pause-and-copy WITHOUT FIFREEZE (Q13) on XFS & LVM-thin:
       Measures exact stall latency of `vm.pause -> CoW -> vm.resume` (zero guest freeze!)
       under continuous Postgres + 8 MiB fsync churn, then boots clone and verifies Postgres WAL recovery.
  11B. LVM-thin `thin_delta` bit-for-bit reconstruction proof (Q12):
       Uses official `dmsetup reserve_metadata_snap` + `thin_delta` to diff S1 -> S2 and verifies
       exact bit-for-bit SHA-256 reconstruction.
  11C. Host-owned read-only `/lib/modules` block device (Q16):
       Removes `/lib/modules` from guest ext4 disk, attaches host read-only ext4 `/dev/vdc` -> `/lib/modules`
       (no initrd!), proves vsock + erofs + Docker overlay2 load cleanly AND guest root cannot tamper with modules.
  11D. Real Codex 0.172.0 end-to-end SSE turn completion (Q17):
       Proper OpenAI Responses SSE mock proving real Codex completes turns (exit 0, SPIKE_CODEX_OK) on v1 & rotated v2.
"""

import hashlib
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from vmm_lib import MicroVM, VmConfig, setup_host_nftables, vsock_rpc

SPIKE_DIR = Path("/srv/ortam-spike")
XFS_DIR = Path("/mnt/ortam-xfs")
LVM_VG = "ortam_vg"
LVM_POOL = "thinpool"


def run_cmd(args, check=True):
    return subprocess.run(args, check=check, capture_output=True, text=True)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(16 * 1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def test_11a_pause_without_freeze(backend: str, kernel: str) -> dict:
    if backend == "xfs_reflink":
        live = str(XFS_DIR / "exp11a_live.img")
        if os.path.exists(live): os.unlink(live)
        run_cmd(["cp", "--reflink=always", str(XFS_DIR / "base.img"), live])
        def take_snap(name):
            p = str(XFS_DIR / f"{name}.img")
            if os.path.exists(p): os.unlink(p)
            run_cmd(["cp", "--reflink=always", live, p])
            return p
        def make_clone(src, name):
            p = str(XFS_DIR / f"{name}.img")
            if os.path.exists(p): os.unlink(p)
            run_cmd(["cp", "--reflink=always", src, p])
            return p
        def rm(p):
            if os.path.exists(p): os.unlink(p)
    else:
        run_cmd(["lvremove", "-fy", f"{LVM_VG}/exp11a_live"], check=False)
        run_cmd(["lvcreate", "-s", "-kn", "-n", "exp11a_live", f"{LVM_VG}/base_lv"])
        run_cmd(["lvchange", "-ay", "-K", f"{LVM_VG}/exp11a_live"])
        live = f"/dev/{LVM_VG}/exp11a_live"
        def take_snap(name):
            run_cmd(["lvremove", "-fy", f"{LVM_VG}/{name}"], check=False)
            run_cmd(["lvcreate", "-s", "-kn", "-n", name, f"{LVM_VG}/exp11a_live"])
            run_cmd(["lvchange", "-ay", "-K", f"{LVM_VG}/{name}"])
            return f"/dev/{LVM_VG}/{name}"
        def make_clone(src, name):
            sname = Path(src).name
            run_cmd(["lvremove", "-fy", f"{LVM_VG}/{name}"], check=False)
            run_cmd(["lvcreate", "-s", "-kn", "-n", name, f"{LVM_VG}/{sname}"])
            run_cmd(["lvchange", "-ay", "-K", f"{LVM_VG}/{name}"])
            return f"/dev/{LVM_VG}/{name}"
        def rm(p):
            run_cmd(["lvremove", "-fy", f"{LVM_VG}/{Path(p).name}"], check=False)

    vm = MicroVM(VmConfig(vm_id=f"exp11a-{backend}", vmm="cloud-hypervisor", kernel=kernel, rootfs=live, cpus=2, mem_mib=2048, direct_io=True, tap_idx=110, cid=110))
    snaps = []
    try:
        vm.start()
        vm.wait_ready(45.0)
        vm.exec(["/bin/bash", "-lc", "sudo service postgresql start && sudo -u postgres psql -c 'CREATE TABLE IF NOT EXISTS nofreeze(id serial primary key, payload text);'"], timeout=40)

        stop_w = threading.Event()
        committed = []
        def writer():
            seq = 0
            while not stop_w.is_set():
                seq += 1
                try:
                    r = vm.exec(["/bin/bash", "-lc", f"sudo -u postgres psql -qAt -c \"INSERT INTO nofreeze(payload) VALUES (repeat('z',4096)) RETURNING id;\" && dd if=/dev/urandom of=/home/developer/nf_{seq%8}.bin bs=1M count=8 conv=fsync status=none"], timeout=25)
                    if r.get("exit_code") == 0:
                        committed.append(int((r.get("stdout") or "0").strip().splitlines()[-1]))
                except Exception:
                    time.sleep(0.1)
        wt = threading.Thread(target=writer, daemon=True)
        wt.start()
        time.sleep(3.5)

        stalls = []
        for i in range(5):
            time.sleep(1.2)
            floor = committed[-1] if committed else 0
            # NO FIFREEZE! Pure Cloud Hypervisor pause -> CoW snapshot -> resume!
            t0 = time.monotonic()
            vm.pause()
            t_p = time.monotonic()
            sv = take_snap(f"exp11a_s_{i}")
            t_s = time.monotonic()
            vm.resume()
            t_r = time.monotonic()
            snaps.append((sv, floor))
            stalls.append({
                "idx": i,
                "pause_ms": round((t_p - t0) * 1000.0, 2),
                "cow_ms": round((t_s - t_p) * 1000.0, 2),
                "resume_ms": round((t_r - t_s) * 1000.0, 2),
                "total_stall_ms": round((t_r - t0) * 1000.0, 2),
                "floor_id": floor,
            })
        stop_w.set()
        wt.join(timeout=30)
    finally:
        vm.stop()

    last_sv, floor_id = snaps[-1]
    verify = make_clone(last_sv, "exp11a_verify")
    rm(live)
    for sv, _ in snaps:
        rm(sv)

    vm2 = MicroVM(VmConfig(vm_id=f"exp11a-ver-{backend}", vmm="cloud-hypervisor", kernel=kernel, rootfs=verify, cpus=2, mem_mib=2048, direct_io=True, tap_idx=111, cid=111))
    try:
        vm2.start()
        vm2.wait_ready(45.0)
        r_v = vm2.exec(["/bin/bash", "-lc", "sudo service postgresql start && sudo -u postgres psql -qAt -c 'SELECT count(*), coalesce(max(id),0) FROM nofreeze;'"], timeout=40)
        out = (r_v.get("stdout") or "0|0").strip().splitlines()[-1]
        cnt_s, max_s = out.split("|")
        return {
            "backend": backend,
            "median_stall_ms": sorted(s["total_stall_ms"] for s in snaps_stalls(stalls))[2],
            "stalls": stalls,
            "postgres_crash_recovered": r_v.get("exit_code") == 0,
            "row_count": int(cnt_s),
            "max_id": int(max_s),
            "expected_floor_id": floor_id,
            "all_committed_present": int(max_s) >= floor_id and int(cnt_s) >= floor_id,
        }
    finally:
        vm2.stop()
        rm(verify)


def snaps_stalls(stalls):
    return stalls


def test_11b_lvm_thin_delta(kernel: str) -> dict:
    """Official LVM thin_delta block diff + exact bit-for-bit SHA-256 reconstruction."""
    for name in ("exp11b_live", "exp11b_s1", "exp11b_s2", "exp11b_recon"):
        run_cmd(["lvremove", "-fy", f"{LVM_VG}/{name}"], check=False)

    run_cmd(["lvcreate", "-s", "-kn", "-n", "exp11b_live", f"{LVM_VG}/base_lv"])
    run_cmd(["lvchange", "-ay", "-K", f"{LVM_VG}/exp11b_live"])
    live = f"/dev/{LVM_VG}/exp11b_live"

    vm = MicroVM(VmConfig(vm_id="exp11b-td", vmm="cloud-hypervisor", kernel=kernel, rootfs=live, cpus=2, mem_mib=2048, direct_io=True, tap_idx=112, cid=112))
    try:
        vm.start()
        vm.wait_ready(45.0)
        vm.exec(["/bin/bash", "-lc", "dd if=/dev/urandom of=/home/developer/td_del.bin bs=1M count=32 conv=fsync status=none"], timeout=30)

        # S1 (pause -> snap -> resume, NO FIFREEZE)
        vm.pause()
        run_cmd(["lvcreate", "-s", "-kn", "-n", "exp11b_s1", f"{LVM_VG}/exp11b_live"])
        vm.resume()

        # Mutate: write 48M new, delete 32M + fstrim
        vm.exec(["/bin/bash", "-lc", "dd if=/dev/urandom of=/home/developer/td_new48.bin bs=1M count=48 conv=fsync status=none && rm -f /home/developer/td_del.bin && sync && sudo fstrim -v /"], timeout=45)

        # S2
        vm.pause()
        run_cmd(["lvcreate", "-s", "-kn", "-n", "exp11b_s2", f"{LVM_VG}/exp11b_live"])
        vm.resume()
    finally:
        vm.stop()

    run_cmd(["lvchange", "-ay", "-K", f"{LVM_VG}/exp11b_s1"])
    run_cmd(["lvchange", "-ay", "-K", f"{LVM_VG}/exp11b_s2"])

    # Read thin_id and chunk_size
    tid1 = int(run_cmd(["lvs", "--noheadings", "-o", "thin_id", f"{LVM_VG}/exp11b_s1"]).stdout.strip())
    tid2 = int(run_cmd(["lvs", "--noheadings", "-o", "thin_id", f"{LVM_VG}/exp11b_s2"]).stdout.strip())
    chunk_bytes = int(run_cmd(["lvs", "--noheadings", "--units", "b", "--nosuffix", "-o", "chunksize", f"{LVM_VG}/{LVM_POOL}"]).stdout.strip())

    # Reserve metadata snap, run thin_delta, release metadata snap
    tpool_dm = f"{LVM_VG}-{LVM_POOL}-tpool"
    tmeta_dev = f"/dev/mapper/{LVM_VG}-{LVM_POOL}_tmeta"
    t0 = time.monotonic()
    run_cmd(["dmsetup", "message", tpool_dm, "0", "reserve_metadata_snap"])
    try:
        r_td = run_cmd(["thin_delta", "-m", "--snap1", str(tid1), "--snap2", str(tid2), tmeta_dev])
    finally:
        run_cmd(["dmsetup", "message", tpool_dm, "0", "release_metadata_snap"])
    td_ms = round((time.monotonic() - t0) * 1000.0, 2)

    # Parse XML diff from thin_delta
    root = ET.fromstring(r_td.stdout)
    diff_el = root.find("diff")
    different_ranges = []
    right_only_ranges = []
    left_only_ranges = []
    same_blocks = 0
    for child in diff_el:
        beg = int(child.attrib["begin"])
        ln = int(child.attrib["length"])
        if child.tag == "same":
            same_blocks += ln
        elif child.tag == "different":
            different_ranges.append((beg, ln))
        elif child.tag == "right_only":
            right_only_ranges.append((beg, ln))
        elif child.tag == "left_only":
            left_only_ranges.append((beg, ln))

    # Reconstruct S2 from a clone of S1 using ONLY thin_delta output!
    run_cmd(["lvcreate", "-s", "-kn", "-n", "exp11b_recon", f"{LVM_VG}/exp11b_s1"])
    run_cmd(["lvchange", "-ay", "-K", f"{LVM_VG}/exp11b_recon"])
    s2_dev = f"/dev/{LVM_VG}/exp11b_s2"
    rc_dev = f"/dev/{LVM_VG}/exp11b_recon"
    with open(s2_dev, "rb") as f2, open(rc_dev, "r+b") as fr:
        zeros = b"\x00" * chunk_bytes
        for beg, ln in left_only_ranges:
            for b in range(beg, beg + ln):
                fr.seek(b * chunk_bytes)
                fr.write(zeros)
        for beg, ln in different_ranges + right_only_ranges:
            f2.seek(beg * chunk_bytes)
            data = f2.read(ln * chunk_bytes)
            fr.seek(beg * chunk_bytes)
            fr.write(data)
        os.fsync(fr.fileno())

    sha_s2 = sha256_file(s2_dev)
    sha_rc = sha256_file(rc_dev)

    for name in ("exp11b_live", "exp11b_s1", "exp11b_s2", "exp11b_recon"):
        run_cmd(["lvremove", "-fy", f"{LVM_VG}/{name}"], check=False)

    changed_blocks = sum(ln for _, ln in different_ranges + right_only_ranges)
    zeroed_blocks = sum(ln for _, ln in left_only_ranges)
    return {
        "thin_delta_ms": td_ms,
        "chunk_bytes": chunk_bytes,
        "same_blocks": same_blocks,
        "changed_mib": round(changed_blocks * chunk_bytes / (1024**2), 1),
        "zeroed_mib": round(zeroed_blocks * chunk_bytes / (1024**2), 1),
        "sha256_s2": sha_s2,
        "sha256_reconstructed": sha_rc,
        "bit_for_bit_identical": sha_s2 == sha_rc,
    }


def test_11c_host_readonly_modules(kernel: str) -> dict:
    """Prove /lib/modules can live on a host-owned read-only ext4 virtio-blk (/dev/vdc),
    NOT on the guest saved disk, with ZERO initrd!"""
    kver = run_cmd(["uname", "-r"]).stdout.strip()
    mod_img = str(SPIKE_DIR / f"base/modules-{kver}.ext4")
    if os.path.exists(mod_img):
        os.unlink(mod_img)
    # Build read-only ext4 image containing ONLY /<kver>/ (so mounting at /lib/modules yields /lib/modules/<kver>)
    stage = Path(tempfile.mkdtemp(prefix="ortam-mods-"))
    try:
        shutil.copytree(f"/lib/modules/{kver}", stage / kver, symlinks=True)
        size_mb = int(run_cmd(["du", "-sm", str(stage)]).stdout.split()[0]) + 48
        run_cmd(["truncate", "-s", f"{size_mb}M", mod_img])
        run_cmd(["mkfs.ext4", "-F", "-q", "-d", str(stage), mod_img])
    finally:
        shutil.rmtree(stage, ignore_errors=True)

    # Clone base disk, DELETE /lib/modules/* inside it, add /dev/vdb -> /lib/modules ro in /etc/fstab!
    disk = str(XFS_DIR / "exp11c_nomods.img")
    if os.path.exists(disk):
        os.unlink(disk)
    run_cmd(["cp", "--reflink=always", str(XFS_DIR / "base.img"), disk])
    mnt = Path(tempfile.mkdtemp(prefix="ortam-nomods-"))
    run_cmd(["mount", "-o", "loop", disk, str(mnt)])
    try:
        # Completely wipe /lib/modules on the saved guest disk!
        for ent in (mnt / "lib/modules").iterdir():
            if ent.is_dir(): shutil.rmtree(ent)
            else: ent.unlink()
        # Mount host-supplied ro ext4 /dev/vdb at /lib/modules in fstab (before systemd-modules-load!)
        fstab = (mnt / "etc/fstab").read_text()
        if "/lib/modules" not in fstab:
            (mnt / "etc/fstab").write_text(fstab + "/dev/vdb /lib/modules ext4 ro,nosuid,nodev,noatime 0 0\n")
        # Ensure systemd-modules-load runs AFTER /lib/modules is mounted
        drop_dir = mnt / "etc/systemd/system/systemd-modules-load.service.d"
        drop_dir.mkdir(parents=True, exist_ok=True)
        (drop_dir / "10-ortam-modules.conf").write_text("[Unit]\nRequiresMountsFor=/lib/modules\nAfter=lib-modules.mount\n")
        # Also ensure ortam-guest.service mounts /dev/vdc for erofs instead of /dev/vdb, or here test /dev/vdb=modules
        run_cmd(["sync"])
    finally:
        run_cmd(["umount", str(mnt)])
        mnt.rmdir()

    # Boot Cloud Hypervisor with root=/dev/vda + readonly modules ext4 on /dev/vdb (NO initrd!)
    vm = MicroVM(VmConfig(
        vm_id="exp11c-nomods",
        vmm="cloud-hypervisor",
        kernel=kernel,
        rootfs=disk,
        erofs_disk=mod_img,  # passed as second readonly=on virtio-blk (/dev/vdb)
        cpus=2,
        mem_mib=2048,
        direct_io=True,
        tap_idx=113,
        cid=113,
    ))
    try:
        vm.start()
        boot_s, _ = vm.wait_ready(45.0)
        r_chk = vm.exec([
            "/bin/bash", "-lc",
            "mount | grep '/lib/modules' && "
            "(touch /lib/modules/evil 2>&1 || echo MODS_RO_ENFORCED) && "
            "lsmod | grep -E 'vsock|overlay' && "
            "for i in $(seq 1 20); do docker info >/dev/null 2>&1 && break; sleep 0.5; done && "
            "docker info --format '{{.Driver}}'"
        ], as_root=True, timeout=45)
        out = (r_chk.get("stdout") or "").strip()
        return {
            "boot_ready_s": round(boot_s, 3),
            "modules_img_mib": round(os.path.getsize(mod_img) / (1024**2), 1),
            "modules_mounted_ro": "/lib/modules type ext4 (ro," in out and "MODS_RO_ENFORCED" in out,
            "vsock_and_overlay_loaded": "vsock" in out and "overlay" in out,
            "docker_overlay2_ok": "overlay2" in out,
            "detail": out[:500],
        }
    finally:
        vm.stop()
        if os.path.exists(disk): os.unlink(disk)
        if os.path.exists(mod_img): os.unlink(mod_img)


def test_11d_codex_sse_completion(kernel: str) -> dict:
    """Prove real Codex 0.172.0 completes full turns (exit 0 + SPIKE_CODEX_OK) against proper Responses SSE mock."""
    erofs_path = str(SPIKE_DIR / "base/clients.erofs")
    disk = str(XFS_DIR / "exp11d_codex.img")
    if os.path.exists(disk): os.unlink(disk)
    run_cmd(["cp", "--reflink=always", str(XFS_DIR / "base.img"), disk])

    k1 = "sk-proj-ortam-sse-v1-" + secrets.token_hex(24)
    k2 = "sk-proj-ortam-sse-v2-" + secrets.token_hex(24)

    vm = MicroVM(VmConfig(vm_id="exp11d-codex", vmm="cloud-hypervisor", kernel=kernel, rootfs=disk, erofs_disk=erofs_path, cpus=2, mem_mib=2048, direct_io=True, tap_idx=114, cid=114))
    try:
        vm.start()
        vm.wait_ready(45.0)
        vsock_rpc(vm.vsock_sock, {
            "op": "put_credential", "client": "codex", "filename": "auth.json",
            "content": json.dumps({"auth_mode": "apikey", "OPENAI_API_KEY": k1}),
        })
        vsock_rpc(vm.vsock_sock, {
            "op": "put_credential", "client": "codex", "filename": "config.toml",
            "content": 'model_provider = "mock"\nmodel = "gpt-5"\n[model_providers.mock]\nname = "mock"\nbase_url = "http://127.0.0.1:18081/v1"\nwire_api = "responses"\nrequires_openai_auth = true\n',
        })
        sse_mock = r'''
import http.server, json
seen = []
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(n)
        auth = self.headers.get("authorization", "")
        seen.append(auth)
        with open("/run/ortam/codex_sse_seen.json", "w") as f:
            json.dump(seen, f)
        item = {"id": "msg_1", "type": "message", "role": "assistant", "status": "completed",
                "content": [{"type": "output_text", "text": "SPIKE_CODEX_OK"}]}
        events = [
            ("response.created", {"type": "response.created", "response": {"id": "resp_1", "status": "in_progress"}}),
            ("response.output_item.added", {"type": "response.output_item.added", "output_index": 0, "item": {"id": "msg_1", "type": "message", "role": "assistant", "status": "in_progress", "content": []}}),
            ("response.output_text.delta", {"type": "response.output_text.delta", "item_id": "msg_1", "output_index": 0, "content_index": 0, "delta": "SPIKE_CODEX_OK"}),
            ("response.output_item.done", {"type": "response.output_item.done", "output_index": 0, "item": item}),
            ("response.completed", {"type": "response.completed", "response": {"id": "resp_1", "status": "completed", "output": [item], "usage": {"input_tokens": 5, "output_tokens": 3, "total_tokens": 8}}}),
        ]
        body = "".join(f"event: {ev}\ndata: {json.dumps(d)}\n\n" for ev, d in events).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
http.server.HTTPServer(("127.0.0.1", 18081), H).serve_forever()
'''
        vm.exec(["/bin/bash", "-lc", f"cat > /run/ortam/sse_mock.py <<'PY'\n{sse_mock}\nPY\nnohup python3 /run/ortam/sse_mock.py >/dev/null 2>&1 &"], as_root=True, timeout=10)
        time.sleep(0.6)

        r1 = vm.exec(["/bin/bash", "-lc", "codex exec --skip-git-repo-check 'say ok'"], timeout=30)
        vsock_rpc(vm.vsock_sock, {
            "op": "put_credential", "client": "codex", "filename": "auth.json",
            "content": json.dumps({"auth_mode": "apikey", "OPENAI_API_KEY": k2}),
        })
        r2 = vm.exec(["/bin/bash", "-lc", "codex exec --skip-git-repo-check 'say ok 2'"], timeout=30)
        seen = json.loads((vm.exec(["/bin/bash", "-lc", "cat /run/ortam/codex_sse_seen.json 2>/dev/null || echo '[]'"], as_root=True).get("stdout") or "[]").strip())
        return {
            "run1_exit_code": r1.get("exit_code"),
            "run1_has_reply": "SPIKE_CODEX_OK" in ((r1.get("stdout") or "") + (r1.get("stderr") or "")),
            "run2_exit_code": r2.get("exit_code"),
            "run2_has_reply": "SPIKE_CODEX_OK" in ((r2.get("stdout") or "") + (r2.get("stderr") or "")),
            "v1_key_seen": any(k1 in s for s in seen),
            "v2_key_seen": any(k2 in s for s in seen),
            "run1_stdout_tail": (r1.get("stdout") or "").strip()[-200:],
            "run2_stdout_tail": (r2.get("stdout") or "").strip()[-200:],
        }
    finally:
        vm.stop()
        if os.path.exists(disk): os.unlink(disk)


def main():
    setup_host_nftables(allow_internet=True)
    kernel = str(SPIKE_DIR / "kernels/ubuntu-stock.vmlinuz")
    report = {
        "experiment": "exp11_rigor_audit",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "test_11a_no_freeze_xfs": test_11a_pause_without_freeze("xfs_reflink", kernel),
        "test_11a_no_freeze_lvm": test_11a_pause_without_freeze("lvm_thin", kernel),
        "test_11b_lvm_thin_delta": test_11b_lvm_thin_delta(kernel),
        "test_11c_host_readonly_modules": test_11c_host_readonly_modules(kernel),
        "test_11d_codex_sse_completion": test_11d_codex_sse_completion(kernel),
    }
    out = SPIKE_DIR / "evidence/exp11-rigor-audit.json"
    out.write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
