#!/usr/bin/env python3
"""Experiment 8: Online 12G->60G Resize, FIEMAP Delta Flat-Root Reconstruction Proof,
and Loopback XFS (on ext4) vs Raw NVMe XFS comparison.
"""

import ctypes
import fcntl
import hashlib
import json
import os
import struct
import subprocess
import time
from pathlib import Path
from vmm_lib import MicroVM, VmConfig, setup_host_nftables

SPIKE_DIR = Path("/srv/ortam-spike")
XFS_DIR = Path("/mnt/ortam-xfs")

FS_IOC_FIEMAP = 0xC020660B
FIEMAP_FLAG_SYNC = 0x00000001
FIEMAP_EXTENT_LAST = 0x00000001
FIEMAP_EXTENT_SHARED = 0x00002000

SLOT_SIZE = 1024 * 1024  # 1 MiB flat-root slot


def run_cmd(args, check=True):
    return subprocess.run(args, check=check, capture_output=True, text=True)


def get_fiemap_extents(path: str) -> list[tuple[int, int, int, int]]:
    """Return list of (logical, physical, length, flags) via FS_IOC_FIEMAP."""
    extents = []
    batch = 512
    # struct fiemap { u64 start; u64 length; u32 flags; u32 mapped_extents; u32 extent_count; u32 reserved; } = 32 bytes
    # struct fiemap_extent { u64 logical; u64 physical; u64 length; u64 res[2]; u32 flags; u32 res[3]; } = 56 bytes
    hdr_fmt = "<QQIIII"
    ext_fmt = "<QQQQQIIII"
    hdr_sz = struct.calcsize(hdr_fmt)
    ext_sz = struct.calcsize(ext_fmt)
    assert hdr_sz == 32 and ext_sz == 56

    fd = os.open(path, os.O_RDONLY)
    try:
        file_len = os.fstat(fd).st_size
        start = 0
        while start < file_len:
            buf = bytearray(hdr_sz + batch * ext_sz)
            struct.pack_into(hdr_fmt, buf, 0, start, file_len - start, FIEMAP_FLAG_SYNC, 0, batch, 0)
            fcntl.ioctl(fd, FS_IOC_FIEMAP, buf, True)
            _, _, _, mapped, _, _ = struct.unpack_from(hdr_fmt, buf, 0)
            if mapped == 0:
                break
            last_flag = False
            for i in range(mapped):
                off = hdr_sz + i * ext_sz
                logical, physical, length, _, _, flags, _, _, _ = struct.unpack_from(ext_fmt, buf, off)
                extents.append((logical, physical, length, flags))
                start = logical + length
                if flags & FIEMAP_EXTENT_LAST:
                    last_flag = True
            if last_flag:
                break
    finally:
        os.close(fd)
    return extents


def slot_map_from_extents(extents: list[tuple[int, int, int, int]], file_size: int) -> dict[int, list[tuple[int, int, int]]]:
    """Map each 1 MiB slot index -> canonical list of (rel_off, physical_off, length) sub-extents.
    Empty/absent slot means sparse zero hole.
    """
    slots: dict[int, list[tuple[int, int, int]]] = {}
    for logical, physical, length, _flags in extents:
        pos = logical
        rem = length
        phys = physical
        while rem > 0:
            slot_idx = pos // SLOT_SIZE
            in_slot = pos % SLOT_SIZE
            take = min(rem, SLOT_SIZE - in_slot)
            slots.setdefault(slot_idx, []).append((in_slot, phys, take))
            pos += take
            phys += take
            rem -= take
    return slots


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(16 * 1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def test_online_resize(vmm: str, kernel: str) -> dict:
    disk = str(XFS_DIR / "exp8_resize.img")
    snap = str(XFS_DIR / "exp8_resize_snap.img")
    for p in (disk, snap):
        if os.path.exists(p):
            os.unlink(p)
    run_cmd(["cp", "--reflink=always", str(XFS_DIR / "base.img"), disk])

    # Pre-grow sparse file from 12 GiB -> 60 GiB while stopped!
    os.truncate(disk, 60 * 1024 * 1024 * 1024)
    vm = MicroVM(VmConfig(vm_id="exp8-resize", vmm=vmm, kernel=kernel, rootfs=disk, cpus=2, mem_mib=2048, direct_io=True, tap_idx=80, cid=80))
    res = {}
    try:
        vm.start()
        vm.wait_ready(45.0)
        r_before = vm.exec(["/bin/bash", "-lc", "df -BG --output=size / | tail -n1"], timeout=10)
        res["df_before_resize"] = (r_before.get("stdout") or "").strip()

        t0 = time.monotonic()
        r_rsz = vm.exec(["/bin/bash", "-lc", "sudo resize2fs /dev/vda"], timeout=60)
        res["resize2fs_ms"] = round((time.monotonic() - t0) * 1000.0, 1)
        res["resize2fs_ok"] = r_rsz.get("exit_code") == 0
        if not res["resize2fs_ok"]:
            res["resize2fs_err"] = (r_rsz.get("stderr") or "").strip()

        r_after = vm.exec(["/bin/bash", "-lc", "df -BG --output=size / | tail -n1"], timeout=10)
        res["df_after_resize"] = (r_after.get("stdout") or "").strip()

        # Verify large file write past original 12G boundary + Docker still intact!
        r_big = vm.exec([
            "/bin/bash", "-lc",
            "fallocate -l 15G /home/developer/past12g.bin && "
            "echo RESIZE_DATA_OK > /home/developer/marker.txt && sync && "
            "rm -f /home/developer/past12g.bin && sudo fstrim -v / && "
            "docker info --format '{{.Driver}}'"
        ], timeout=60)
        res["post_resize_write_trim_docker_ok"] = r_big.get("exit_code") == 0 and "overlay2" in (r_big.get("stdout") or "")

        # Live snapshot the resized 60G disk
        t_s = time.monotonic()
        vm.freeze(5000)
        vm.pause()
        run_cmd(["cp", "--reflink=always", disk, snap])
        vm.resume()
        vm.thaw()
        res["live_snap_60g_ms"] = round((time.monotonic() - t_s) * 1000.0, 1)
        res["snap_logical_gib"] = round(os.path.getsize(snap) / (1024**3), 1)
        res["snap_actual_mib"] = round((os.stat(snap).st_blocks * 512) / (1024**2), 1)
    finally:
        vm.stop()
        for p in (disk, snap):
            if os.path.exists(p):
                os.unlink(p)
    return res


def test_fiemap_delta_reconstruction(vmm: str, kernel: str) -> dict:
    """Prove FIEMAP extent diff between S1 and S2 reconstructs S2 BIT-FOR-BIT without reading unchanged slots!"""
    live = str(XFS_DIR / "exp8_fiemap_live.img")
    s1 = str(XFS_DIR / "exp8_s1.img")
    s2 = str(XFS_DIR / "exp8_s2.img")
    recon = str(XFS_DIR / "exp8_recon.img")
    for p in (live, s1, s2, recon):
        if os.path.exists(p):
            os.unlink(p)
    run_cmd(["cp", "--reflink=always", str(XFS_DIR / "base.img"), live])

    vm = MicroVM(VmConfig(vm_id="exp8-fiemap", vmm=vmm, kernel=kernel, rootfs=live, cpus=2, mem_mib=2048, direct_io=True, tap_idx=81, cid=81))
    try:
        vm.start()
        vm.wait_ready(45.0)
        # Seed a 32 MiB file before S1 so we can delete & fstrim it before S2 (testing hole punching too!)
        vm.exec(["/bin/bash", "-lc", "dd if=/dev/urandom of=/home/developer/to_delete.bin bs=1M count=32 conv=fsync status=none"], timeout=30)

        # Take S1
        vm.freeze(5000); vm.pause()
        run_cmd(["cp", "--reflink=always", live, s1])
        vm.resume(); vm.thaw()

        # Mutate between S1 and S2: write 48 MiB new data, overwrite 8 MiB, delete 32 MiB + fstrim!
        vm.exec([
            "/bin/bash", "-lc",
            "dd if=/dev/urandom of=/home/developer/new48.bin bs=1M count=48 conv=fsync status=none && "
            "rm -f /home/developer/to_delete.bin && sync && sudo fstrim -v /"
        ], timeout=45)

        # Take S2
        vm.freeze(5000); vm.pause()
        run_cmd(["cp", "--reflink=always", live, s2])
        vm.resume(); vm.thaw()
    finally:
        vm.stop()

    # Now compute FIEMAP slot diff between S1 and S2!
    t0 = time.monotonic()
    size_s1 = os.path.getsize(s1)
    size_s2 = os.path.getsize(s2)
    ext1 = get_fiemap_extents(s1)
    ext2 = get_fiemap_extents(s2)
    map1 = slot_map_from_extents(ext1, size_s1)
    map2 = slot_map_from_extents(ext2, size_s2)

    total_slots = (size_s2 + SLOT_SIZE - 1) // SLOT_SIZE
    changed_data_slots = []
    newly_zero_slots = []
    unchanged_slots = 0
    for idx in range(total_slots):
        e1 = map1.get(idx)
        e2 = map2.get(idx)
        if e1 == e2:
            unchanged_slots += 1
        elif e2 is None:
            newly_zero_slots.append(idx)
        else:
            changed_data_slots.append(idx)
    diff_ms = round((time.monotonic() - t0) * 1000.0, 1)

    # Reconstruct S2 starting from a clone of S1, touching ONLY changed_data_slots + newly_zero_slots!
    run_cmd(["cp", "--reflink=always", s1, recon])
    with open(s2, "rb") as f_s2, open(recon, "r+b") as f_rc:
        zeros = b"\x00" * SLOT_SIZE
        for idx in newly_zero_slots:
            f_rc.seek(idx * SLOT_SIZE)
            f_rc.write(zeros)
        for idx in changed_data_slots:
            f_s2.seek(idx * SLOT_SIZE)
            data = f_s2.read(SLOT_SIZE)
            f_rc.seek(idx * SLOT_SIZE)
            f_rc.write(data)
        os.fsync(f_rc.fileno())

    sha_s2 = sha256_file(s2)
    sha_recon = sha256_file(recon)

    for p in (live, s1, s2, recon):
        if os.path.exists(p):
            os.unlink(p)

    return {
        "image_gib": round(size_s2 / (1024**3), 1),
        "total_1m_slots": total_slots,
        "fiemap_diff_ms": diff_ms,
        "extents_s1": len(ext1),
        "extents_s2": len(ext2),
        "unchanged_slots": unchanged_slots,
        "changed_data_slots_mib": len(changed_data_slots),
        "newly_zero_slots_mib": len(newly_zero_slots),
        "sha256_s2": sha_s2,
        "sha256_reconstructed": sha_recon,
        "bit_for_bit_identical": sha_s2 == sha_recon,
    }


def test_loopback_xfs_fallback(vmm: str, kernel: str) -> dict:
    """Measure loopback XFS (losetup --direct-io=on over ext4 /) vs raw NVMe XFS."""
    loop_file = "/srv/ortam-spike/loop_xfs.img"
    loop_mnt = "/mnt/ortam-loop-xfs"
    os.makedirs(loop_mnt, exist_ok=True)
    loop_dev = None
    try:
        if os.path.exists(loop_file):
            os.unlink(loop_file)
        run_cmd(["truncate", "-s", "30G", loop_file])
        r_lo = run_cmd(["losetup", "--find", "--show", "--direct-io=on", loop_file])
        loop_dev = r_lo.stdout.strip()
        run_cmd(["mkfs.xfs", "-f", "-m", "reflink=1,crc=1", loop_dev])
        run_cmd(["mount", "-o", "noatime,discard", loop_dev, loop_mnt])

        # Seed base.img inside loopback XFS
        base_lp = f"{loop_mnt}/base.img"
        run_cmd(["cp", "--sparse=always", "/srv/ortam-spike/base/ubuntu-24.04-base.img", base_lp])
        run_cmd(["sync"])

        # Measure clone latency
        cl = f"{loop_mnt}/live.img"
        sn = f"{loop_mnt}/snap.img"
        t_c = time.monotonic()
        run_cmd(["cp", "--reflink=always", base_lp, cl])
        clone_ms = round((time.monotonic() - t_c) * 1000.0, 2)

        # Boot VM and measure live snapshot stall
        vm = MicroVM(VmConfig(vm_id="exp8-loop", vmm=vmm, kernel=kernel, rootfs=cl, cpus=2, mem_mib=2048, direct_io=True, tap_idx=82, cid=82))
        try:
            vm.start()
            boot_s, _ = vm.wait_ready(45.0)
            vm.exec(["/bin/bash", "-lc", "dd if=/dev/urandom of=/home/developer/t.bin bs=1M count=32 conv=fsync status=none"], timeout=30)
            t_s = time.monotonic()
            vm.freeze(5000); vm.pause()
            run_cmd(["cp", "--reflink=always", cl, sn])
            vm.resume(); vm.thaw()
            snap_ms = round((time.monotonic() - t_s) * 1000.0, 2)
        finally:
            vm.stop()

        # Measure 4K randrw fio IOPS on loopback XFS
        r_fio = run_cmd([
            "fio", "--name=lp", f"--filename={loop_mnt}/fio.dat", "--size=512M",
            "--rw=randrw", "--rwmixread=70", "--bs=4k", "--ioengine=io_uring",
            "--direct=1", "--numjobs=4", "--iodepth=32", "--time_based",
            "--runtime=8", "--group_reporting", "--output-format=json",
        ])
        fio_j = json.loads(r_fio.stdout)["jobs"][0]
        return {
            "ok": True,
            "clone_ms": clone_ms,
            "boot_s": round(boot_s, 3),
            "live_snap_stall_ms": snap_ms,
            "fio_read_iops": round(fio_j["read"]["iops"], 1),
            "fio_write_iops": round(fio_j["write"]["iops"], 1),
            "fio_write_p99_us": round(fio_j["write"]["clat_ns"]["percentile"]["99.000000"] / 1000.0, 1),
        }
    finally:
        run_cmd(["umount", "-lf", loop_mnt], check=False)
        if loop_dev:
            run_cmd(["losetup", "-d", loop_dev], check=False)
        if os.path.exists(loop_file):
            os.unlink(loop_file)


def main():
    setup_host_nftables(allow_internet=True)
    vmm = "cloud-hypervisor"
    kernel = str(SPIKE_DIR / "kernels/ubuntu-stock.vmlinuz")
    report = {
        "experiment": "exp8_resize_fiemap_loopback",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "online_resize_12g_to_60g": test_online_resize(vmm, kernel),
        "fiemap_delta_reconstruction": test_fiemap_delta_reconstruction(vmm, kernel),
        "loopback_xfs_fallback": test_loopback_xfs_fallback(vmm, kernel),
    }
    report["all_passed"] = bool(
        report["online_resize_12g_to_60g"].get("resize2fs_ok")
        and report["online_resize_12g_to_60g"].get("post_resize_write_trim_docker_ok")
        and report["fiemap_delta_reconstruction"].get("bit_for_bit_identical")
        and report["loopback_xfs_fallback"].get("ok")
    )
    out = SPIKE_DIR / "evidence/exp8-resize-fiemap.json"
    out.write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
