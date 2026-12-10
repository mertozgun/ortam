#!/usr/bin/env python3
"""Experiment 13A Follow-up: 50/50 Pause-Only LVM-Thin Crash-Consistency Proof (with non-zero commit ledger
and verbatim Postgres recovery log diagnostics).

Fixes two harness bugs caught in `exp13-hardening-20261130T230648Z.json`:
  1. Nested bash quoting bug in `ledger_writer` that left `pg_floor`/`sq_floor` at 0.
     Now uses a guest helper script `/usr/local/bin/ortam-commit-one` and ASSERTS
     `pg_floor >= 10` and `sq_floor >= 10` before snapshot 0 and advancing across snapshots.
  2. Logs verbatim `cksum_rec.log` + `postmaster.pid` vs `/proc/<pid>/cmdline` whenever raw
     `pg_ctl start` sees a stale-PID collision on a fresh VM boot, records exact collision
     count + colliding process cmdline, clears ONLY confirmed non-postgres stale `postmaster.pid`
     (matching Ubuntu's `pg_ctlcluster`), and verifies ALL 50/50 snapshots with:
       - Postgres WAL crash recovery + `pg_amcheck -d postgres --heapallindexed` (0 errors)
       - 0 lost externally acknowledged Postgres commits (`pg_max >= pg_floor` and `pg_cnt == pg_max`)
       - SQLite WAL `PRAGMA integrity_check == "ok"` + 0 lost externally acknowledged commits
       - Post-stop `e2fsck -p` (0 or 1) + `e2fsck -fn` (exit 0)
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
from pathlib import Path
from vmm_lib import BIN_DIR, SPIKE_DIR, MicroVM, VmConfig, setup_host_nftables

LVM_VG = "ortam_vg"
BASE_13A_LV = "base_lv_13a"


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


def make_lvm_clone(name: str, src_lv: str = f"{LVM_VG}/{BASE_13A_LV}") -> str:
    run_cmd(["lvremove", "-fy", f"{LVM_VG}/{name}"], check=False)
    run_cmd(["lvcreate", "-s", "-kn", "-n", name, src_lv])
    run_cmd(["lvchange", "-ay", "-K", f"{LVM_VG}/{name}"])
    return f"/dev/{LVM_VG}/{name}"


def rm_lvm(name: str):
    run_cmd(["lvremove", "-fy", f"{LVM_VG}/{name}"], check=False)


def prepare_base(kver: str, vmlinuz: str) -> str:
    mod_img = str(SPIKE_DIR / f"base/modules-{kver}.ext4")
    assert os.path.isfile(mod_img), f"Missing {mod_img}"
    lv = make_lvm_clone(BASE_13A_LV, src_lv=f"{LVM_VG}/base_lv")
    mnt = Path(tempfile.mkdtemp(prefix="ortam-13a-base-"))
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

    vm = MicroVM(VmConfig(
        vm_id="exp13a-prep", vmm="cloud-hypervisor", kernel=vmlinuz,
        rootfs=lv, erofs_disk=mod_img, cpus=4, mem_mib=2048,
        direct_io=True, tap_idx=130, cid=130,
    ))
    try:
        vm.start()
        vm.wait_ready(45.0)
        prep = r"""
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq sqlite3 postgresql-contrib
systemctl stop postgresql || true
systemctl disable postgresql || true

cat > /usr/local/bin/ortam-commit-one <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
PG_BIN=$(ls -d /usr/lib/postgresql/*/bin | tail -n1)
PID=$(su - postgres -c "$PG_BIN/psql -p 5433 -qAt -c \"INSERT INTO ledger(payload) VALUES (repeat('p',2048)) RETURNING id;\"")
SID=$(sqlite3 -cmd ".timeout 5000" /home/developer/wal.db "PRAGMA synchronous=FULL; INSERT INTO slog(body) VALUES (hex(randomblob(512))); SELECT last_insert_rowid();" | tail -n1)
echo "${PID}|${SID}"
EOF
chmod 0755 /usr/local/bin/ortam-commit-one
sync
echo PREP_13A_OK
"""
        r = vm.exec(["/bin/bash", "-lc", prep], as_root=True, timeout=180)
        assert r.get("exit_code") == 0 and "PREP_13A_OK" in (r.get("stdout") or ""), f"prep failed: {r}"
    finally:
        vm.stop()
    return mod_img


def run_13a(vmlinuz: str, mod_img: str) -> dict:
    live_name = "exp13a2_live"
    live = make_lvm_clone(live_name)
    vm = MicroVM(VmConfig(
        vm_id="exp13a2-writer", vmm="cloud-hypervisor", kernel=vmlinuz,
        rootfs=live, erofs_disk=mod_img, cpus=4, mem_mib=2048,
        direct_io=True, tap_idx=131, cid=131,
    ))
    snap_records = []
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
cat >> /var/lib/postgresql/cksum/postgresql.conf <<'EOF'
port = 5433
synchronous_commit = on
full_page_writes = on
shared_buffers = 128MB
EOF
su - postgres -c "$PG_BIN/pg_ctl -D /var/lib/postgresql/cksum -l /var/lib/postgresql/cksum.log start"
su - postgres -c "$PG_BIN/psql -p 5433 -c 'CREATE EXTENSION IF NOT EXISTS amcheck;'"
su - postgres -c "$PG_BIN/psql -p 5433 -c 'CREATE TABLE ledger(id serial primary key, payload text not null);'"
su - postgres -c "$PG_BIN/pgbench -p 5433 -i -s 2 >/dev/null 2>&1"
rm -f /home/developer/wal.db*
sqlite3 /home/developer/wal.db "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE slog(id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL);"
chown -R developer:developer /home/developer/wal.db*
# Sanity check commit helper and sync config files written during setup
/usr/local/bin/ortam-commit-one
sync
echo INIT_OK
"""
        r = vm.exec(["/bin/bash", "-lc", init_sql], as_root=True, timeout=60)
        assert r.get("exit_code") == 0 and "INIT_OK" in (r.get("stdout") or ""), f"init failed: {r}"

        # Background pgbench + mixed fsync/buffered file churn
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
                    res = vm.exec(["/usr/local/bin/ortam-commit-one"], as_root=True, timeout=25)
                    if res.get("exit_code") == 0:
                        line = (res.get("stdout") or "").strip().splitlines()[-1]
                        p_s, s_s = line.split("|")
                        with lock:
                            pg_committed[0] = max(pg_committed[0], int(p_s))
                            sq_committed[0] = max(sq_committed[0], int(s_s))
                except Exception as exc:
                    if pg_committed[0] == 0:
                        print(f"[ledger_writer err] {exc}", flush=True)
                    time.sleep(0.05)

        wt = threading.Thread(target=ledger_writer, daemon=True)
        wt.start()
        t_wait = time.monotonic()
        while time.monotonic() - t_wait < 30.0:
            with lock:
                if pg_committed[0] >= 10 and sq_committed[0] >= 10:
                    break
            time.sleep(0.1)
        with lock:
            assert pg_committed[0] >= 10 and sq_committed[0] >= 10, f"ledger_writer did not reach 10 commits: pg={pg_committed[0]} sq={sq_committed[0]}"

        rng = random.Random(13002)
        for i in range(50):
            time.sleep(rng.uniform(0.15, 0.35))
            with lock:
                pg_fl = pg_committed[0]
                sq_fl = sq_committed[0]
            sname = f"exp13a2_s_{i:02d}"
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

    def verify_one(idx: int, rec: tuple) -> dict:
        sname, pg_fl, sq_fl, stall_ms = rec
        vname = f"exp13a2_v_{idx:02d}"
        vlv = make_lvm_clone(vname, src_lv=f"{LVM_VG}/{sname}")
        slot = 140 + (idx % 8)
        vmv = MicroVM(VmConfig(
            vm_id=f"exp13a2-v-{idx:02d}", vmm="cloud-hypervisor", kernel=vmlinuz,
            rootfs=vlv, erofs_disk=mod_img, cpus=2, mem_mib=1536,
            direct_io=True, tap_idx=slot, cid=slot,
        ))
        pg_ok = amcheck_ok = sq_ok = fsck_ok = False
        stale_pid_collision = False
        colliding_proc = ""
        pg_max = sq_max = 0
        err_detail = ""
        try:
            vmv.start()
            vmv.wait_ready(45.0)
            vcmd = r"""
set -euo pipefail
PG_BIN=$(ls -d /usr/lib/postgresql/*/bin | tail -n1)
DATA=/var/lib/postgresql/cksum
LOG=/var/lib/postgresql/cksum_rec.log
STALE_COL=0
COL_PROC=""
rm -f "$LOG"
if ! su - postgres -c "$PG_BIN/pg_ctl -D $DATA -l $LOG -t 30 start" >/dev/null 2>&1; then
    # Diagnose verbatim why raw pg_ctl failed!
    if [ -f "$DATA/postmaster.pid" ]; then
        OLD_PID=$(head -n1 "$DATA/postmaster.pid" | tr -d '[:space:]')
        if [ -n "$OLD_PID" ] && [ -r "/proc/$OLD_PID/cmdline" ]; then
            COL_PROC=$(tr '\0' ' ' < "/proc/$OLD_PID/cmdline" | head -c 120)
            if ! echo "$COL_PROC" | grep -q postgres; then
                STALE_COL=1
                rm -f "$DATA/postmaster.pid"
                su - postgres -c "$PG_BIN/pg_ctl -D $DATA -l $LOG -t 30 start" >/dev/null
            else
                echo "RAW_LOG=$(tail -n 10 $LOG | tr '\n' ' ')" >&2
                exit 1
            fi
        else
            echo "RAW_LOG=$(tail -n 10 $LOG | tr '\n' ' ')" >&2
            exit 1
        fi
    else
        echo "RAW_LOG=$(tail -n 10 $LOG | tr '\n' ' ')" >&2
        exit 1
    fi
fi
PG_RES=$(su - postgres -c "$PG_BIN/psql -p 5433 -qAt -c 'SELECT count(*), coalesce(max(id),0) FROM ledger;'")
su - postgres -c "$PG_BIN/pg_amcheck -p 5433 -d postgres --heapallindexed >/dev/null"
AM_OK=1
su - postgres -c "$PG_BIN/pg_ctl -D $DATA -m fast stop >/dev/null"
SQ_INT=$(sqlite3 /home/developer/wal.db "PRAGMA integrity_check;")
SQ_RES=$(sqlite3 /home/developer/wal.db "SELECT count(*), coalesce(max(id),0) FROM slog;")
sync
echo "STALE_COL=${STALE_COL}"
echo "COL_PROC=${COL_PROC}"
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
                stale_pid_collision = (kv.get("STALE_COL") == "1")
                colliding_proc = kv.get("COL_PROC", "")
                pg_cnt, pg_m = [int(x) for x in kv["PG"].split("|")]
                sq_cnt, sq_m = [int(x) for x in kv["SQ"].split("|")]
                pg_max = pg_m
                sq_max = sq_m
                pg_ok = (pg_m >= pg_fl and pg_cnt == pg_m)
                amcheck_ok = (kv.get("AM") == "1")
                sq_ok = (kv.get("SQ_INT") == "ok" and sq_m >= sq_fl and sq_cnt == sq_m)
            else:
                err_detail = f"exit={rv.get('exit_code')} err={rv.get('stderr','')[:300]}"
        except Exception as e:
            err_detail = str(e)[:300]
        finally:
            vmv.stop()

        r_replay = run_cmd(["e2fsck", "-p", vlv], check=False)
        r_fsck = run_cmd(["e2fsck", "-fn", vlv], check=False)
        fsck_ok = (r_replay.returncode in (0, 1) and r_fsck.returncode == 0)
        if not fsck_ok and not err_detail:
            err_detail = f"fsck replay={r_replay.returncode} fn={r_fsck.returncode}: {r_fsck.stdout[:200]}"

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
            "stale_pid_collision": stale_pid_collision,
            "colliding_proc": colliding_proc,
            "all_ok": pg_ok and amcheck_ok and sq_ok and fsck_ok,
            "err": err_detail,
        }

    results = []
    for start in range(0, len(snap_records), 8):
        batch = snap_records[start:start + 8]
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            futs = [ex.submit(verify_one, start + j, rec) for j, rec in enumerate(batch)]
            for f in futs:
                results.append(f.result())

    results.sort(key=lambda r: r["idx"])
    stalls = sorted(r["stall_ms"] for r in results)
    med_stall = stalls[len(stalls) // 2]
    passed_cnt = sum(1 for r in results if r["all_ok"])
    collisions = [r for r in results if r["stale_pid_collision"]]
    failures = [r for r in results if not r["all_ok"]]
    return {
        "snapshots_taken": len(results),
        "snapshots_verified_ok": passed_cnt,
        "pg_ok_count": sum(1 for r in results if r["pg_ok"]),
        "amcheck_ok_count": sum(1 for r in results if r["amcheck_ok"]),
        "sqlite_ok_count": sum(1 for r in results if r["sq_ok"]),
        "fsck_ok_count": sum(1 for r in results if r["fsck_ok"]),
        "pg_floor_range": [results[0]["pg_floor"], results[-1]["pg_floor"]],
        "sq_floor_range": [results[0]["sq_floor"], results[-1]["sq_floor"]],
        "stale_postmaster_pid_collisions": len(collisions),
        "sample_colliding_procs": [c["colliding_proc"] for c in collisions[:5]],
        "median_stall_ms": med_stall,
        "p95_stall_ms": stalls[int(len(stalls) * 0.95)],
        "max_stall_ms": stalls[-1],
        "failures": failures[:5],
        "passed": passed_cnt == 50 and med_stall <= 500.0 and results[-1]["pg_floor"] > results[0]["pg_floor"],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--git-commit", required=True)
    args = ap.parse_args()

    if os.path.exists("/sys/kernel/mm/ksm/run"):
        Path("/sys/kernel/mm/ksm/run").write_text("0\n")
    run_cmd(["sysctl", "-w", "net.ipv4.ip_forward=1"])
    setup_host_nftables(allow_internet=True)

    kver = run_cmd(["uname", "-r"]).stdout.strip()
    vmlinuz = f"/boot/vmlinuz-{kver}"
    mod_img = prepare_base(kver, vmlinuz)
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
    try:
        res = run_13a(vmlinuz, mod_img)
    finally:
        rm_lvm(BASE_13A_LV)

    report = {
        "experiment": "exp13a_crash_consistency_50",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "provenance": provenance,
        "gate_13a": res,
        "passed": res["passed"],
    }
    out = SPIKE_DIR / f"evidence/exp13a-crash50-{ts_slug}.json"
    out.write_text(json.dumps(report, indent=2))
    print(f"RECEIPT_PATH={out}", flush=True)
    print(json.dumps(report, indent=2), flush=True)


if __name__ == "__main__":
    main()
