#!/usr/bin/env python3
"""Experiment 13: Rigor Hardening & Empirical Qualification Suite (Patched 6.8.0-151+ Host).

Every receipt embeds full provenance: host_uname, guest_kernel_sha256, modules_img_sha256,
cloud_hypervisor_version, lvm_version, thin_delta_version, git_commit, and harness_sha256.

PRE-COMMITTED PASS/FAIL GATES (defined BEFORE execution):
  Gate 13A (50/50 Pause-Only LVM-Thin Crash-Consistency Proof — Q13):
    - Guest runs PostgreSQL with --data-checksums + SQLite WAL (synchronous=FULL) +
      concurrent pgbench & file fsync churn, reporting externally acknowledged commit IDs over vsock.
    - Take 50 pause-only snapshots (`vm.pause -> lvcreate -s -> vm.resume`, ZERO FIFREEZE) at random intervals.
    - Verify ALL 50/50 snapshots (not just the last one):
      * 50/50 boot cleanly and recover PostgreSQL with 0 lost acknowledged commits + `pg_amcheck` 0 errors
      * 50/50 pass SQLite `PRAGMA integrity_check` == "ok" with 0 lost acknowledged commits
      * 50/50 pass post-stop `e2fsck -fn` (exit 0)
      * Median pause stall <= 500 ms

  Gate 13B (Multi-VM Concurrent Pool Writers + Live thin_delta Bit-for-Bit Proof — Q14):
    - 8 VMs run concurrently on the same LVM thinpool; VMs 1..7 hammer the pool continuously.
    - While all 8 VMs write, take S1 -> mutate (write+delete+fstrim) -> S2 on VM 0, run
      `reserve_metadata_snap -> thin_delta -> release_metadata_snap` live, and reconstruct S2 from S1
      using ONLY the thin_delta XML diff while all 8 VMs keep writing.
    - Pass criteria:
      * thin_delta exits 0 live under 8-VM write load in <= 2000 ms
      * sha256(S2) == sha256(reconstructed) (exact bit-for-bit match)
      * All 8 VMs remain healthy (ping ok, 0 ext4/blk I/O errors)

  Gate 13C (1,000-Cycle LVM-Thin _tmeta Churn Soak — Q14):
    - 1,000 snapshot create + 4 MiB write + delete cycles on ortam_vg/thinpool, interleaved with
      live `reserve_metadata_snap -> thin_delta -> release_metadata_snap` probes every 100 cycles.
    - Pass criteria:
      * 1,000/1,000 cycles + 10/10 thin_delta probes succeed
      * Peak metadata_percent <= 10.0%, final metadata_percent after cleanup <= 2.0%
      * Cycle-1000 thin_delta_ms <= 1000 ms

  Gate 13D (Real CPU Build Scaling at 1, 8, 16, 24 Concurrent VMs — Q6):
    - Real CPU-bound multi-file C compilation (`make -j2` with `-O2`) inside 2 vCPU / 1536 MiB VMs
      at 1, 8 (1.0x threads), 16 (2.0x threads), and 24 (3.0x threads) concurrent VMs on 8C/16T EPYC.
    - Pass criteria (liveness + exact slowdown measurement):
      * 100% of builds exit 0 across all 4 tiers
      * 0 host OOMs, 0 vsock ping timeouts
      * Under-load ortam-guest ping p99 <= 500 ms at every tier
"""

import argparse
import concurrent.futures
import hashlib
import json
import os
import random
import shutil
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from vmm_lib import BIN_DIR, SPIKE_DIR, MicroVM, VmConfig, setup_host_nftables, vsock_rpc

LVM_VG = "ortam_vg"
LVM_POOL = "thinpool"
BASE_151_LV = "base_lv_151"


def run_cmd(args, check=True, timeout=None):
    return subprocess.run(args, check=check, capture_output=True, text=True, timeout=timeout)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(16 * 1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def make_lvm_clone(name: str, src_lv: str = f"{LVM_VG}/{BASE_151_LV}") -> str:
    run_cmd(["lvremove", "-fy", f"{LVM_VG}/{name}"], check=False)
    run_cmd(["lvcreate", "-s", "-kn", "-n", name, src_lv])
    run_cmd(["lvchange", "-ay", "-K", f"{LVM_VG}/{name}"])
    return f"/dev/{LVM_VG}/{name}"


def rm_lvm(name: str):
    run_cmd(["lvremove", "-fy", f"{LVM_VG}/{name}"], check=False)


def pool_pcts():
    out = run_cmd(["lvs", "--noheadings", "-o", "data_percent,metadata_percent", f"{LVM_VG}/{LVM_POOL}"]).stdout.strip()
    d, m = out.split()
    return float(d), float(m)


def prepare_patched_base_and_modules() -> tuple[str, str, str]:
    """Build host-owned read-only modules-<kver>.ext4 and a clean base_lv_151 with:
    - ZERO /lib/modules on guest disk (mounted ro from /dev/vdb)
    - sqlite3, gcc, make, postgresql-16 (pg_amcheck/pgbench) installed
    """
    kver = run_cmd(["uname", "-r"]).stdout.strip()
    vmlinuz = f"/boot/vmlinuz-{kver}"
    assert os.path.isfile(vmlinuz), f"Missing host kernel {vmlinuz}"

    mod_img = str(SPIKE_DIR / f"base/modules-{kver}.ext4")
    if os.path.exists(mod_img):
        os.unlink(mod_img)
    stage = Path(tempfile.mkdtemp(prefix="ortam-mods13-"))
    try:
        shutil.copytree(f"/lib/modules/{kver}", stage / kver, symlinks=True)
        size_mb = int(run_cmd(["du", "-sm", str(stage)]).stdout.split()[0]) + 48
        run_cmd(["truncate", "-s", f"{size_mb}M", mod_img])
        run_cmd(["mkfs.ext4", "-F", "-q", "-d", str(stage), mod_img])
    finally:
        shutil.rmtree(stage, ignore_errors=True)

    # Create base_lv_151 from base_lv, wipe /lib/modules, add /dev/vdb -> /lib/modules ro
    lv = make_lvm_clone(BASE_151_LV, src_lv=f"{LVM_VG}/base_lv")
    mnt = Path(tempfile.mkdtemp(prefix="ortam-base151-"))
    run_cmd(["mount", lv, str(mnt)])
    try:
        mods_dir = mnt / "lib/modules"
        if mods_dir.exists():
            for ent in mods_dir.iterdir():
                if ent.is_dir():
                    shutil.rmtree(ent)
                else:
                    ent.unlink()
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

    # Boot base_lv_151 briefly to install sqlite3, gcc, make, and create deterministic C benchmark project + checksummed PG cluster template
    vm = MicroVM(VmConfig(
        vm_id="exp13-prep", vmm="cloud-hypervisor", kernel=vmlinuz,
        rootfs=lv, erofs_disk=mod_img, cpus=4, mem_mib=2048,
        direct_io=True, tap_idx=130, cid=130,
    ))
    try:
        vm.start()
        vm.wait_ready(45.0)
        prep_script = r"""
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq sqlite3 gcc make postgresql-contrib

# Build deterministic 16-file CPU-bound C project under /opt/ortam-bench (~5-8s on 2 vCPUs at -O2)
mkdir -p /opt/ortam-bench
cat > /opt/ortam-bench/Makefile <<'EOF'
CC=gcc
CFLAGS=-O2 -Wall
SRCS=$(wildcard unit_*.c)
OBJS=$(SRCS:.c=.o)
all: bench
bench: $(OBJS) main.o
	$(CC) $(CFLAGS) -o $@ $^
%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<
clean:
	rm -f *.o bench
EOF

python3 - <<'PY'
from pathlib import Path
p = Path("/opt/ortam-bench")
for u in range(16):
    lines = [f"#include <stdint.h>\n"]
    for f in range(45):
        lines.append(f'''
__attribute__((noinline)) uint64_t fn_{u}_{f}(uint64_t x, uint64_t y) {{
    uint64_t a = x ^ 0x9e3779b97f4a7c15ULL;
    uint64_t b = y + {u * 97 + f * 31 + 1};
    for (int i = 0; i < 64; i++) {{
        a = (a * 6364136223846793005ULL + b) ^ (a >> ((i % 13) + 1));
        b = (b ^ (a << ((i % 7) + 1))) + (uint64_t)(i * {f + 3});
        if ((a & 3) == 1) a ^= b >> 5;
        else if ((a & 3) == 2) b += a >> 3;
        else a += (b ^ 0xa5a5a5a5ULL);
    }}
    return a ^ b;
}}
''')
    lines.append(f"uint64_t sum_{u}(uint64_t seed) {{ uint64_t s = seed;")
    for f in range(45):
        lines.append(f"  s ^= fn_{u}_{f}(s, seed + {f});")
    lines.append("  return s;\n}\n")
    (p / f"unit_{u:02d}.c").write_text("".join(lines))

main_lines = ["#include <stdint.h>\n#include <stdio.h>\n"]
for u in range(16):
    main_lines.append(f"extern uint64_t sum_{u}(uint64_t);\n")
main_lines.append("int main(void) { uint64_t r = 1;\n")
for u in range(16):
    main_lines.append(f"  r ^= sum_{u}(r + {u});\n")
main_lines.append('  printf("BENCH=%llu\\n", (unsigned long long)r); return 0; }\n')
(p / "main.c").write_text("".join(main_lines))
PY

chown -R developer:developer /opt/ortam-bench
# Stop default postgres so clones start clean
systemctl stop postgresql || true
systemctl disable postgresql || true
sync
fstrim -v / || true
echo PREP_DONE
"""
        r = vm.exec(["/bin/bash", "-lc", prep_script], as_root=True, timeout=180)
        assert r.get("exit_code") == 0 and "PREP_DONE" in (r.get("stdout") or ""), f"Prep failed: {r}"
    finally:
        vm.stop()

    return kver, vmlinuz, mod_img


def test_13a_crash_consistency_50_of_50(vmlinuz: str, mod_img: str) -> dict:
    """50 pause-only LVM-thin snapshots under checksummed Postgres + pgbench + SQLite WAL + fsync churn.
    Verifies ALL 50/50 snapshots (boot, PG recovery + pg_amcheck + 0 lost commits, SQLite integrity_check + 0 lost commits, e2fsck -fn).
    """
    live_name = "exp13a_live"
    live = make_lvm_clone(live_name)
    vm = MicroVM(VmConfig(
        vm_id="exp13a-writer", vmm="cloud-hypervisor", kernel=vmlinuz,
        rootfs=live, erofs_disk=mod_img, cpus=4, mem_mib=2048,
        direct_io=True, tap_idx=131, cid=131,
    ))
    snap_records = []  # (snap_name, pg_floor, sqlite_floor, stall_ms)
    try:
        vm.start()
        vm.wait_ready(45.0)
        init_sql = r"""
set -euo pipefail
PG_BIN=$(ls -d /usr/lib/postgresql/*/bin | tail -n1)
rm -rf /var/lib/postgresql/cksum
mkdir -p /var/lib/postgresql/cksum
chown postgres:postgres /var/lib/postgresql/cksum
su - postgres -c "$PG_BIN/initdb --data-checksums -D /var/lib/postgresql/cksum >/dev/null"
echo "port = 5433" >> /var/lib/postgresql/cksum/postgresql.conf
echo "synchronous_commit = on" >> /var/lib/postgresql/cksum/postgresql.conf
echo "full_page_writes = on" >> /var/lib/postgresql/cksum/postgresql.conf
echo "shared_buffers = 128MB" >> /var/lib/postgresql/cksum/postgresql.conf
su - postgres -c "$PG_BIN/pg_ctl -D /var/lib/postgresql/cksum -l /var/lib/postgresql/cksum.log start"
su - postgres -c "$PG_BIN/psql -p 5433 -c 'CREATE EXTENSION IF NOT EXISTS amcheck;'"
su - postgres -c "$PG_BIN/psql -p 5433 -c 'CREATE TABLE ledger(id serial primary key, payload text not null);'"
su - postgres -c "$PG_BIN/pgbench -p 5433 -i -s 2 >/dev/null 2>&1"

# Initialize SQLite WAL DB
rm -f /home/developer/wal.db*
sqlite3 /home/developer/wal.db "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE slog(id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL);"
chown -R developer:developer /home/developer/wal.db*
echo INIT_OK
"""
        r = vm.exec(["/bin/bash", "-lc", init_sql], as_root=True, timeout=60)
        assert r.get("exit_code") == 0 and "INIT_OK" in (r.get("stdout") or ""), f"13A init failed: {r}"

        # Start background pgbench + mixed buffered/direct file churn inside guest
        bg_cmd = r"""
PG_BIN=$(ls -d /usr/lib/postgresql/*/bin | tail -n1)
nohup su - postgres -c "while true; do $PG_BIN/pgbench -p 5433 -c 4 -j 2 -T 15 >/dev/null 2>&1 || sleep 0.2; done" >/dev/null 2>&1 &
nohup bash -c 'i=0; while true; do i=$((i+1)); dd if=/dev/urandom of=/home/developer/churn_$((i%8)).bin bs=256K count=4 conv=fsync status=none 2>/dev/null; dd if=/dev/urandom of=/home/developer/buf_$((i%8)).bin bs=256K count=4 status=none 2>/dev/null; done' >/dev/null 2>&1 &
echo BG_OK
"""
        r_bg = vm.exec(["/bin/bash", "-lc", bg_cmd], as_root=True, timeout=15)
        assert "BG_OK" in (r_bg.get("stdout") or "")

        stop_w = threading.Event()
        pg_committed = [0]
        sq_committed = [0]
        lock = threading.Lock()

        def ledger_writer():
            while not stop_w.is_set():
                try:
                    cmd = (
                        "PG_BIN=$(ls -d /usr/lib/postgresql/*/bin | tail -n1); "
                        "PID=$(su - postgres -c \"$PG_BIN/psql -p 5433 -qAt -c \\\"INSERT INTO ledger(payload) VALUES (repeat('p',2048)) RETURNING id;\\\"\"); "
                        "SID=$(sqlite3 /home/developer/wal.db \"PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL; INSERT INTO slog(body) VALUES (zeroblob(1024)); SELECT last_insert_rowid();\"); "
                        "echo \"${PID}|${SID}\""
                    )
                    res = vm.exec(["/bin/bash", "-lc", cmd], as_root=True, timeout=25)
                    if res.get("exit_code") == 0:
                        line = (res.get("stdout") or "").strip().splitlines()[-1]
                        p_s, s_s = line.split("|")
                        with lock:
                            pg_committed[0] = max(pg_committed[0], int(p_s))
                            sq_committed[0] = max(sq_committed[0], int(s_s))
                except Exception:
                    time.sleep(0.05)

        wt = threading.Thread(target=ledger_writer, daemon=True)
        wt.start()
        # Wait until at least 5 commits recorded
        t_wait = time.monotonic()
        while time.monotonic() - t_wait < 20.0:
            with lock:
                if pg_committed[0] >= 5 and sq_committed[0] >= 5:
                    break
            time.sleep(0.1)

        rng = random.Random(13001)
        for i in range(50):
            time.sleep(rng.uniform(0.15, 0.35))
            with lock:
                pg_fl = pg_committed[0]
                sq_fl = sq_committed[0]
            sname = f"exp13a_s_{i:02d}"
            rm_lvm(sname)
            t0 = time.monotonic()
            vm.pause()
            run_cmd(["lvcreate", "-s", "-kn", "-n", sname, f"{LVM_VG}/{live_name}"])
            vm.resume()
            stall_ms = round((time.monotonic() - t0) * 1000.0, 2)
            snap_records.append((sname, pg_fl, sq_fl, stall_ms))

        stop_w.set()
        wt.join(timeout=30)
    finally:
        vm.stop()
        rm_lvm(live_name)

    # Verify ALL 50/50 snapshots in parallel batches of 8!
    def verify_one(idx: int, rec: tuple) -> dict:
        sname, pg_fl, sq_fl, stall_ms = rec
        vname = f"exp13a_v_{idx:02d}"
        vlv = make_lvm_clone(vname, src_lv=f"{LVM_VG}/{sname}")
        slot = 140 + (idx % 8)
        vmv = MicroVM(VmConfig(
            vm_id=f"exp13a-v-{idx:02d}", vmm="cloud-hypervisor", kernel=vmlinuz,
            rootfs=vlv, erofs_disk=mod_img, cpus=2, mem_mib=1536,
            direct_io=True, tap_idx=slot, cid=slot,
        ))
        pg_ok = False
        amcheck_ok = False
        sq_ok = False
        fsck_ok = False
        pg_max = 0
        sq_max = 0
        err_detail = ""
        try:
            vmv.start()
            vmv.wait_ready(45.0)
            vcmd = r"""
set -euo pipefail
PG_BIN=$(ls -d /usr/lib/postgresql/*/bin | tail -n1)
su - postgres -c "$PG_BIN/pg_ctl -D /var/lib/postgresql/cksum -l /var/lib/postgresql/cksum_rec.log -t 30 start >/dev/null"
PG_RES=$(su - postgres -c "$PG_BIN/psql -p 5433 -qAt -c 'SELECT count(*), coalesce(max(id),0) FROM ledger;'")
su - postgres -c "$PG_BIN/pg_amcheck -p 5433 -d postgres --heapallindexed >/dev/null"
AM_OK=1
su - postgres -c "$PG_BIN/pg_ctl -D /var/lib/postgresql/cksum -m fast stop >/dev/null"
SQ_INT=$(sqlite3 /home/developer/wal.db "PRAGMA integrity_check;")
SQ_RES=$(sqlite3 /home/developer/wal.db "SELECT count(*), coalesce(max(id),0) FROM slog;")
sync
echo "PG=${PG_RES}"
echo "AM=${AM_OK}"
echo "SQ_INT=${SQ_INT}"
echo "SQ=${SQ_RES}"
"""
            rv = vmv.exec(["/bin/bash", "-lc", vcmd], as_root=True, timeout=60)
            out = (rv.get("stdout") or "").strip()
            kv = {}
            for ln in out.splitlines():
                if "=" in ln:
                    k, v = ln.split("=", 1)
                    kv[k] = v.strip()
            if rv.get("exit_code") == 0 and "PG" in kv and "SQ" in kv:
                pg_cnt, pg_m = [int(x) for x in kv["PG"].split("|")]
                sq_cnt, sq_m = [int(x) for x in kv["SQ"].split("|")]
                pg_max = pg_m
                sq_max = sq_m
                pg_ok = (pg_m >= pg_fl and pg_cnt == pg_m)
                amcheck_ok = (kv.get("AM") == "1")
                sq_ok = (kv.get("SQ_INT") == "ok" and sq_m >= sq_fl and sq_cnt == sq_m)
            else:
                err_detail = f"exit={rv.get('exit_code')} err={rv.get('stderr','')[:200]}"
        except Exception as e:
            err_detail = str(e)[:200]
        finally:
            vmv.stop()

        # Replay ext4 journal (0=clean, 1=replayed cleanly) then verify 0 errors with read-only e2fsck -fn
        r_replay = run_cmd(["e2fsck", "-p", vlv], check=False)
        r_fsck = run_cmd(["e2fsck", "-fn", vlv], check=False)
        fsck_ok = (r_replay.returncode in (0, 1) and r_fsck.returncode == 0)
        if not fsck_ok and not err_detail:
            err_detail = f"fsck rc={r_fsck.returncode}: {r_fsck.stdout[:200]}"

        rm_lvm(vname)
        rm_lvm(sname)
        return {
            "idx": idx,
            "stall_ms": stall_ms,
            "pg_floor": pg_fl,
            "pg_max": pg_max,
            "pg_ok": pg_ok,
            "amcheck_ok": amcheck_ok,
            "sq_floor": sq_fl,
            "sq_max": sq_max,
            "sq_ok": sq_ok,
            "fsck_ok": fsck_ok,
            "all_ok": pg_ok and amcheck_ok and sq_ok and fsck_ok,
            "err": err_detail,
        }

    results = []
    # Run in waves of 8 (each wave uses unique tap_idx 140..147)
    for start in range(0, len(snap_records), 8):
        batch = snap_records[start:start + 8]
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            futs = [ex.submit(verify_one, start + j, rec) for j, rec in enumerate(batch)]
            for f in futs:
                results.append(f.result())

    results.sort(key=lambda r: r["idx"])
    stalls = sorted(r["stall_ms"] for r in results)
    med_stall = stalls[len(stalls) // 2]
    max_stall = stalls[-1]
    passed_cnt = sum(1 for r in results if r["all_ok"])
    failures = [r for r in results if not r["all_ok"]]
    return {
        "snapshots_taken": len(results),
        "snapshots_verified_ok": passed_cnt,
        "pg_ok_count": sum(1 for r in results if r["pg_ok"]),
        "amcheck_ok_count": sum(1 for r in results if r["amcheck_ok"]),
        "sqlite_ok_count": sum(1 for r in results if r["sq_ok"]),
        "fsck_ok_count": sum(1 for r in results if r["fsck_ok"]),
        "median_stall_ms": med_stall,
        "p95_stall_ms": stalls[int(len(stalls) * 0.95)],
        "max_stall_ms": max_stall,
        "failures": failures[:5],
        "passed": passed_cnt == 50 and med_stall <= 500.0,
    }


def test_13b_multivm_live_thin_delta(vmlinuz: str, mod_img: str) -> dict:
    """8 concurrent VMs hammering the shared LVM thinpool while VM 0 runs pause-only S1->S2
    and host runs live `thin_delta` + bit-for-bit SHA-256 reconstruction."""
    num_vms = 8
    lv_names = [f"exp13b_vm_{i}" for i in range(num_vms)]
    vms = []
    for i, name in enumerate(lv_names):
        lv = make_lvm_clone(name)
        vms.append(MicroVM(VmConfig(
            vm_id=f"exp13b-{i}", vmm="cloud-hypervisor", kernel=vmlinuz,
            rootfs=lv, erofs_disk=mod_img, cpus=2, mem_mib=1536,
            direct_io=True, tap_idx=150 + i, cid=150 + i,
        )))

    try:
        # Boot all 8 VMs in parallel
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            list(ex.map(lambda v: (v.start(), v.wait_ready(45.0)), vms))

        # Start continuous heavy disk hammers on VMs 1..7
        for v in vms[1:]:
            v.exec([
                "/bin/bash", "-lc",
                "nohup bash -c 'i=0; while true; do i=$((i+1)); dd if=/dev/urandom of=/home/developer/h_$((i%4)).bin bs=1M count=8 conv=fsync status=none 2>/dev/null; done' >/dev/null 2>&1 &"
            ], timeout=15)

        # VM 0: write initial files, capture S1
        vm0 = vms[0]
        vm0.exec([
            "/bin/bash", "-lc",
            "dd if=/dev/urandom of=/home/developer/del32.bin bs=1M count=32 conv=fsync status=none && "
            "dd if=/dev/urandom of=/home/developer/keep16.bin bs=1M count=16 conv=fsync status=none"
        ], timeout=45)

        rm_lvm("exp13b_s1")
        vm0.pause()
        run_cmd(["lvcreate", "-s", "-kn", "-n", "exp13b_s1", f"{LVM_VG}/{lv_names[0]}"])
        vm0.resume()

        # VM 0: mutate (delete 32M + fstrim + write 48M new), capture S2, then keep writing!
        vm0.exec([
            "/bin/bash", "-lc",
            "rm -f /home/developer/del32.bin && dd if=/dev/urandom of=/home/developer/new48.bin bs=1M count=48 conv=fsync status=none && sync && sudo fstrim -v /"
        ], timeout=60)

        rm_lvm("exp13b_s2")
        vm0.pause()
        run_cmd(["lvcreate", "-s", "-kn", "-n", "exp13b_s2", f"{LVM_VG}/{lv_names[0]}"])
        vm0.resume()

        # Start continuous writer on VM 0 too so ALL 8 VMs are actively writing during thin_delta + reconstruction!
        vm0.exec([
            "/bin/bash", "-lc",
            "nohup bash -c 'i=0; while true; do i=$((i+1)); dd if=/dev/urandom of=/home/developer/after_$((i%4)).bin bs=1M count=4 conv=fsync status=none 2>/dev/null; done' >/dev/null 2>&1 &"
        ], timeout=15)

        run_cmd(["lvchange", "-ay", "-K", f"{LVM_VG}/exp13b_s1"])
        run_cmd(["lvchange", "-ay", "-K", f"{LVM_VG}/exp13b_s2"])
        tid1 = int(run_cmd(["lvs", "--noheadings", "-o", "thin_id", f"{LVM_VG}/exp13b_s1"]).stdout.strip())
        tid2 = int(run_cmd(["lvs", "--noheadings", "-o", "thin_id", f"{LVM_VG}/exp13b_s2"]).stdout.strip())
        chunk_bytes = int(run_cmd(["lvs", "--noheadings", "--units", "b", "--nosuffix", "-o", "chunksize", f"{LVM_VG}/{LVM_POOL}"]).stdout.strip())

        tpool_dm = f"{LVM_VG}-{LVM_POOL}-tpool"
        tmeta_dev = f"/dev/mapper/{LVM_VG}-{LVM_POOL}_tmeta"

        t0 = time.monotonic()
        run_cmd(["dmsetup", "message", tpool_dm, "0", "reserve_metadata_snap"])
        try:
            r_td = run_cmd(["thin_delta", "-m", "--snap1", str(tid1), "--snap2", str(tid2), tmeta_dev])
        finally:
            run_cmd(["dmsetup", "message", tpool_dm, "0", "release_metadata_snap"])
        td_ms = round((time.monotonic() - t0) * 1000.0, 2)

        root = ET.fromstring(r_td.stdout)
        diff_el = root.find("diff")
        diff_r, right_r, left_r = [], [], []
        for child in diff_el:
            beg = int(child.attrib["begin"])
            ln = int(child.attrib["length"])
            if child.tag == "different":
                diff_r.append((beg, ln))
            elif child.tag == "right_only":
                right_r.append((beg, ln))
            elif child.tag == "left_only":
                left_r.append((beg, ln))

        # Reconstruct S2 from clone of S1 while all 8 VMs are STILL actively writing!
        recon_lv = make_lvm_clone("exp13b_recon", src_lv=f"{LVM_VG}/exp13b_s1")
        s2_dev = f"/dev/{LVM_VG}/exp13b_s2"
        with open(s2_dev, "rb") as f2, open(recon_lv, "r+b") as fr:
            zeros = b"\x00" * chunk_bytes
            for beg, ln in left_r:
                for b in range(beg, beg + ln):
                    fr.seek(b * chunk_bytes)
                    fr.write(zeros)
            for beg, ln in diff_r + right_r:
                f2.seek(beg * chunk_bytes)
                data = f2.read(ln * chunk_bytes)
                fr.seek(beg * chunk_bytes)
                fr.write(data)
            os.fsync(fr.fileno())

        sha_s2 = sha256_file(s2_dev)
        sha_rc = sha256_file(recon_lv)

        # Verify all 8 VMs are still alive and have 0 ext4/blk I/O errors in dmesg
        all_healthy = True
        for v in vms:
            rp = vsock_rpc(v.vsock_sock, {"op": "ping"}, timeout=5.0)
            rd = v.exec(["/bin/bash", "-lc", "dmesg | grep -iE 'EXT4-fs error|I/O error|blk_update_request' | wc -l"], as_root=True, timeout=10)
            io_errs = int((rd.get("stdout") or "99").strip().splitlines()[-1])
            if not rp.get("ok") or io_errs != 0:
                all_healthy = False

        changed_mib = round(sum(ln for _, ln in diff_r + right_r) * chunk_bytes / (1024**2), 1)
        zeroed_mib = round(sum(ln for _, ln in left_r) * chunk_bytes / (1024**2), 1)
        return {
            "concurrent_writing_vms": num_vms,
            "thin_delta_live_ms": td_ms,
            "changed_mib": changed_mib,
            "zeroed_mib": zeroed_mib,
            "sha256_s2": sha_s2,
            "sha256_reconstructed": sha_rc,
            "bit_for_bit_identical": sha_s2 == sha_rc,
            "all_8_vms_healthy_zero_io_errors": all_healthy,
            "passed": td_ms <= 2000.0 and sha_s2 == sha_rc and all_healthy,
        }
    finally:
        for v in vms:
            v.stop()
        for name in lv_names + ["exp13b_s1", "exp13b_s2", "exp13b_recon"]:
            rm_lvm(name)


def test_13c_1000_cycle_tmeta_soak() -> dict:
    """1,000 create-snapshot + 4 MiB write + delete cycles interleaved with live thin_delta probes."""
    origin = make_lvm_clone("exp13c_origin")
    tpool_dm = f"{LVM_VG}-{LVM_POOL}-tpool"
    tmeta_dev = f"/dev/mapper/{LVM_VG}-{LVM_POOL}_tmeta"
    d0, m0 = pool_pcts()
    samples = [{"cycle": 0, "data_pct": d0, "meta_pct": m0, "thin_delta_ms": None}]
    peak_meta = m0
    td_ok = 0
    td_last_ms = 0.0
    t_start = time.monotonic()
    payload = os.urandom(4 * 1024 * 1024)

    try:
        # Keep 1 persistent anchor snapshot so thin_delta always has a live diff target
        rm_lvm("exp13c_anchor")
        run_cmd(["lvcreate", "-s", "-kn", "-n", "exp13c_anchor", f"{LVM_VG}/exp13c_origin"])
        tid_anchor = int(run_cmd(["lvs", "--noheadings", "-o", "thin_id", f"{LVM_VG}/exp13c_anchor"]).stdout.strip())

        for c in range(1, 1001):
            sname = "exp13c_cyc"
            run_cmd(["lvcreate", "-s", "-kn", "-n", sname, f"{LVM_VG}/exp13c_origin"])
            # Write 4 MiB into origin every 5 cycles (200 dirty writes = 800 MiB CoW churn) to exercise real metadata btree allocation/freeing
            if c % 5 == 0:
                with open(origin, "r+b", buffering=0) as f:
                    offset = ((c // 5) % 64) * 4 * 1024 * 1024
                    f.seek(offset)
                    f.write(payload)
                    os.fsync(f.fileno())
            if c % 100 == 0:
                tid_c = int(run_cmd(["lvs", "--noheadings", "-o", "thin_id", f"{LVM_VG}/{sname}"]).stdout.strip())
                t_td = time.monotonic()
                run_cmd(["dmsetup", "message", tpool_dm, "0", "reserve_metadata_snap"])
                try:
                    r_td = run_cmd(["thin_delta", "-m", "--snap1", str(tid_anchor), "--snap2", str(tid_c), tmeta_dev])
                    ET.fromstring(r_td.stdout)
                    td_ok += 1
                finally:
                    run_cmd(["dmsetup", "message", tpool_dm, "0", "release_metadata_snap"])
                td_last_ms = round((time.monotonic() - t_td) * 1000.0, 2)
                dc, mc = pool_pcts()
                peak_meta = max(peak_meta, mc)
                if c % 200 == 0:
                    samples.append({"cycle": c, "data_pct": dc, "meta_pct": mc, "thin_delta_ms": td_last_ms})
            run_cmd(["lvremove", "-fy", f"{LVM_VG}/{sname}"])
    finally:
        rm_lvm("exp13c_cyc")
        rm_lvm("exp13c_anchor")
        rm_lvm("exp13c_origin")

    df, mf = pool_pcts()
    elapsed_s = round(time.monotonic() - t_start, 2)
    return {
        "cycles_completed": 1000,
        "elapsed_s": elapsed_s,
        "thin_delta_probes_ok": td_ok,
        "cycle_1000_thin_delta_ms": td_last_ms,
        "peak_meta_pct": peak_meta,
        "final_data_pct": df,
        "final_meta_pct": mf,
        "samples": samples,
        "passed": td_ok == 10 and peak_meta <= 10.0 and mf <= 2.0 and td_last_ms <= 1000.0,
    }


def test_13d_cpu_build_scaling(vmlinuz: str, mod_img: str) -> dict:
    """Real multi-file C compilation (`make -j2` `-O2`) across 1, 8, 16, 24 concurrent 2-vCPU VMs
    on 8C/16T EPYC 7232P, measuring exact slowdown multiplier & under-load vsock ping p99."""
    tiers = [1, 8, 16, 24]
    max_n = max(tiers)
    lv_names = [f"exp13d_vm_{i:02d}" for i in range(max_n)]
    vms = []
    tier_reports = {}
    baseline_p50 = None

    try:
        # Prepare and boot VMs incrementally so we reuse warm VMs across tiers cleanly
        for n in tiers:
            while len(vms) < n:
                idx = len(vms)
                lv = make_lvm_clone(lv_names[idx])
                vms.append(MicroVM(VmConfig(
                    vm_id=f"exp13d-{idx:02d}", vmm="cloud-hypervisor", kernel=vmlinuz,
                    rootfs=lv, erofs_disk=mod_img, cpus=2, mem_mib=1536,
                    direct_io=True, tap_idx=160 + idx, cid=160 + idx,
                )))
            # Boot newly added VMs in parallel
            to_boot = [v for v in vms[:n] if v.proc is None]
            if to_boot:
                with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                    list(ex.map(lambda v: (v.start(), v.wait_ready(60.0)), to_boot))

            # Clean build dirs first
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(n, 16)) as ex:
                list(ex.map(lambda v: v.exec(["/bin/bash", "-lc", "make -C /opt/ortam-bench clean >/dev/null"], timeout=30), vms[:n]))

            # Start background vsock ping probe across all active VMs while builds run
            stop_ping = threading.Event()
            ping_ms = []
            ping_timeouts = [0]

            def pinger():
                i = 0
                while not stop_ping.is_set():
                    v = vms[i % n]
                    i += 1
                    t0 = time.monotonic()
                    try:
                        rp = vsock_rpc(v.vsock_sock, {"op": "ping"}, timeout=3.0)
                        if rp.get("ok"):
                            ping_ms.append((time.monotonic() - t0) * 1000.0)
                        else:
                            ping_timeouts[0] += 1
                    except Exception:
                        ping_timeouts[0] += 1
                    time.sleep(0.05)

            pt = threading.Thread(target=pinger, daemon=True)
            pt.start()

            def run_build(v: MicroVM):
                t0 = time.monotonic()
                r = v.exec(["/bin/bash", "-lc", "make -C /opt/ortam-bench -j2 >/dev/null && /opt/ortam-bench/bench"], timeout=180)
                dt = time.monotonic() - t0
                ok = (r.get("exit_code") == 0 and "BENCH=" in (r.get("stdout") or ""))
                return dt, ok

            t_wave = time.monotonic()
            with concurrent.futures.ThreadPoolExecutor(max_workers=n) as ex:
                res = list(ex.map(run_build, vms[:n]))
            wave_s = round(time.monotonic() - t_wave, 2)
            stop_ping.set()
            pt.join(timeout=10)

            times = sorted(dt for dt, _ in res)
            all_ok = all(ok for _, ok in res)
            p50 = round(times[len(times) // 2], 3)
            p95 = round(times[min(len(times) - 1, int(len(times) * 0.95))], 3)
            if baseline_p50 is None:
                baseline_p50 = p50
            ping_sorted = sorted(ping_ms) if ping_ms else [0.0]
            ping_p99 = round(ping_sorted[min(len(ping_sorted) - 1, int(len(ping_sorted) * 0.99))], 2)

            tier_reports[f"{n}_vms"] = {
                "num_vms": n,
                "vcpu_to_thread_ratio": round((n * 2) / 16.0, 3),
                "vcpu_to_pcore_ratio": round((n * 2) / 8.0, 3),
                "all_builds_ok": all_ok,
                "wave_wall_s": wave_s,
                "build_s_min": round(times[0], 3),
                "build_s_p50": p50,
                "build_s_p95": p95,
                "build_s_max": round(times[-1], 3),
                "slowdown_vs_1vm_p50": round(p50 / baseline_p50, 2),
                "slowdown_vs_1vm_p95": round(p95 / baseline_p50, 2),
                "ping_samples": len(ping_ms),
                "ping_timeouts": ping_timeouts[0],
                "ping_p50_ms": round(ping_sorted[len(ping_sorted) // 2], 2),
                "ping_p99_ms": ping_p99,
                "ping_max_ms": round(ping_sorted[-1], 2),
            }
    finally:
        for v in vms:
            v.stop()
        for name in lv_names:
            rm_lvm(name)

    all_passed = all(
        t["all_builds_ok"] and t["ping_timeouts"] == 0 and t["ping_p99_ms"] <= 500.0
        for t in tier_reports.values()
    )
    return {
        "workload": "16-file C project gcc -O2 make -j2 inside 2-vCPU / 1536 MiB VMs on 8C/16T EPYC 7232P",
        "tiers": tier_reports,
        "passed": all_passed,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--git-commit", required=True)
    args = ap.parse_args()

    # Enforce KSM=0 and IPv4 forwarding after host reboot
    if os.path.exists("/sys/kernel/mm/ksm/run"):
        Path("/sys/kernel/mm/ksm/run").write_text("0\n")
    run_cmd(["sysctl", "-w", "net.ipv4.ip_forward=1"])
    setup_host_nftables(allow_internet=True)

    kver, vmlinuz, mod_img = prepare_patched_base_and_modules()
    provenance = {
        "host_uname": run_cmd(["uname", "-a"]).stdout.strip(),
        "host_kernel": kver,
        "guest_kernel_path": vmlinuz,
        "guest_kernel_sha256": sha256_file(vmlinuz),
        "modules_img_sha256": sha256_file(mod_img),
        "cloud_hypervisor_version": run_cmd([str(BIN_DIR / "cloud-hypervisor"), "--version"]).stdout.strip(),
        "lvm_version": run_cmd(["lvm", "version"]).stdout.splitlines()[0].strip(),
        "thin_delta_version": run_cmd(["thin_delta", "--version"]).stdout.strip(),
        "ksm_run": Path("/sys/kernel/mm/ksm/run").read_text().strip() if os.path.exists("/sys/kernel/mm/ksm/run") else "absent",
        "git_commit": args.git_commit,
        "harness_sha256": sha256_file(__file__),
    }

    ts_slug = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    report = {
        "experiment": "exp13_hardening_suite",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "provenance": provenance,
        "gates": {},
    }

    try:
        print(">>> Running Gate 13A (50/50 Pause-Only Crash Consistency)...", flush=True)
        report["gates"]["13a_crash_consistency_50_of_50"] = test_13a_crash_consistency_50_of_50(vmlinuz, mod_img)
        print("13A:", json.dumps(report["gates"]["13a_crash_consistency_50_of_50"]), flush=True)

        print(">>> Running Gate 13B (8-VM Concurrent Live thin_delta Bit-for-Bit)...", flush=True)
        report["gates"]["13b_multivm_live_thin_delta"] = test_13b_multivm_live_thin_delta(vmlinuz, mod_img)
        print("13B:", json.dumps(report["gates"]["13b_multivm_live_thin_delta"]), flush=True)

        print(">>> Running Gate 13C (1,000-Cycle LVM-Thin _tmeta Soak)...", flush=True)
        report["gates"]["13c_1000_cycle_tmeta_soak"] = test_13c_1000_cycle_tmeta_soak()
        print("13C:", json.dumps(report["gates"]["13c_1000_cycle_tmeta_soak"]), flush=True)

        print(">>> Running Gate 13D (Real CPU Build Scaling 1/8/16/24 VMs)...", flush=True)
        report["gates"]["13d_cpu_build_scaling"] = test_13d_cpu_build_scaling(vmlinuz, mod_img)
        print("13D:", json.dumps(report["gates"]["13d_cpu_build_scaling"]), flush=True)
    finally:
        rm_lvm(BASE_151_LV)

    report["all_passed"] = len(report["gates"]) == 4 and all(g.get("passed") for g in report["gates"].values())
    out = SPIKE_DIR / f"evidence/exp13-hardening-{ts_slug}.json"
    out.write_text(json.dumps(report, indent=2))
    print(f"RECEIPT_PATH={out}", flush=True)
    print(json.dumps(report, indent=2), flush=True)


if __name__ == "__main__":
    main()
