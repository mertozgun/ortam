#!/usr/bin/env python3
"""Experiment 16: ADR 0012 acceptance drill. A lost Control database is recovered with pgBackRest
and `ortam-control mark-restored`, with real VMs on two nodes.

Setup: the exp14 bare-metal slice (2 nodes on one host, each with a volume group of its own on a
loop file, Cloud Hypervisor, RustFS for
Sandbox packs). Control's database lives in the PostgreSQL cluster `16/drill` (port 5433), which
pgBackRest archives to the stanza `drill`; each run starts with both empty. A disaster is SIGKILL of Control and
of every PostgreSQL process, then deleting the data directory.

Four disasters, each followed by restore -> startup-guard check -> mark-restored -> Control start:
  D1  archiving paused first, so the lost WAL tail is exact; restore to the end of the archive.
  D2  killed at an arbitrary moment (natural loss window); node-2 dies too and is fence-confirmed.
  D3  the same backup restored to the same point as D1.
  D4  an earlier backup restored to its own end (`--type=immediate`); node-2 is not in it: its
      certificate is refused until it joins again with a new token.

Both nodes are enrolled with `ortam-control node-token` + `ortam-node join` and every Control <-> node
call runs over mutual TLS (ADR 0014). The cluster CA lives in the database, so it comes back with
every restore and enrolled nodes keep working.

Receipt items follow the ADR's "Acceptance" list (1-8) plus the startup guard.

With `--gc-interval-secs N` (N > 0) Control's GC loop runs every N seconds besides the runs the
drill asks for, as in production. A check that counts what one requested run deleted could then
be raced by the loop, so in that mode those checks are judged by what they guard: what a kept
backup needs still exists, the loop itself deletes what may be deleted, and while GC is paused the
loop runs, deletes no pack and no manifest, and cluster status says why. Every item and check
keeps its name in both modes.
Storage keys, passphrases and presigned URLs are never printed or written to the receipt.
"""

import argparse
import atexit
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
import traceback
import http.client
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import exp14_vertical_slice_2node as slice  # noqa: E402

import lab_groups  # noqa: E402
from exp14_vertical_slice_2node import (  # noqa: E402
    BIN_DIR,
    GROUP_ROOT,
    GROUPS,
    GUEST_BIN,
    INTERNAL_ADDR,
    SPIKE_DIR,
    STATE_ROOT,
    enroll_node,
    http_json,
    internal_request,
    node_identity_args,
    run_cmd,
    run_exec_and_wait,
    wait_http,
    wait_tcp,
    write_s3_credentials_file,
    write_secret_file,
)

PG_VERSION, PG_CLUSTER, PG_PORT = "16", "drill", 5433
PG_UNIT = f"postgresql@{PG_VERSION}-{PG_CLUSTER}"
PGDATA = Path(f"/var/lib/postgresql/{PG_VERSION}/{PG_CLUSTER}")
STANZA = "drill"
DB, MARKER_DB, ZOMBIE_DB = "ortam_drill", "ortam_drill_markers", "ortam_drill_zombie"
MAIN_PG_PORT = 5432
DB_PASSWORD = "ortamslice"
DB_URL = f"postgres://postgres:{DB_PASSWORD}@127.0.0.1:{PG_PORT}/{DB}"
ZOMBIE_DB_URL = f"postgres://postgres:{DB_PASSWORD}@127.0.0.1:{MAIN_PG_PORT}/{ZOMBIE_DB}"
CONTROL = "http://127.0.0.1:8080"
ZOMBIE = "http://127.0.0.1:8090"
ZOMBIE_INTERNAL_ADDR = "127.0.0.1:8091"
NODE_TIMEOUT_SECS = 30
NODES = {
    "node-1": {"port": 9101, "ssh": 2221, "tap": 170, "sub": "node1"},
    "node-2": {"port": 9102, "ssh": 2222, "tap": slice.BASE2, "sub": "node2"},
}


class Item:
    """One acceptance item: named checks plus recorded data. Passes when every check holds."""

    def __init__(self, title):
        self.title = title
        self.checks = {}
        self.data = {}

    def check(self, name, ok, detail=None):
        self.checks[name] = bool(ok)
        if not ok:
            self.data.setdefault("failures", {})[name] = detail
        print(f"  [{'ok' if ok else 'FAIL'}] {name}" + ("" if ok else f": {detail}"), flush=True)
        return bool(ok)

    def to_json(self):
        return {
            "title": self.title,
            "passed": bool(self.checks) and all(self.checks.values()),
            "checks": self.checks,
            **self.data,
        }


def as_postgres(cmd, check=True, timeout=900):
    return run_cmd(["runuser", "-u", "postgres", "--"] + cmd, check=check, timeout=timeout)


def psql(sql, db=DB, port=PG_PORT, check=True):
    return as_postgres(["psql", "-p", str(port), "-d", db, "-AtXq", "-v", "ON_ERROR_STOP=1", "-c", sql], check=check).stdout.strip()


def pgbackrest(*args, check=True):
    return as_postgres(["pgbackrest", f"--stanza={STANZA}", *args], check=check)


def pgbackrest_repository():
    """Where the stanza's backups go, from `/etc/pgbackrest.conf`: the type, and the endpoint or
    the directory. Never a key or the passphrase."""
    wanted = {"repo1-type": "type", "repo1-s3-endpoint": "endpoint", "repo1-path": "path", "repo1-host": "host"}
    found, section = {"global": {}, STANZA: {}}, ""
    for line in Path("/etc/pgbackrest.conf").read_text().splitlines():
        line = line.strip()
        if line.startswith("["):
            section = line.strip("[]")
        key, _, value = line.partition("=")
        if section in found and key.strip() in wanted:
            found[section][wanted[key.strip()]] = value.strip()
    # A setting in the stanza's section wins over the same one under [global].
    repo = {"type": "posix", **found["global"], **found[STANZA]}
    repo["on_this_host"] = repo["type"] == "posix" and "host" not in repo
    return repo


def backup_labels():
    info = json.loads(pgbackrest("info", "--output=json").stdout)
    return [b["label"] for b in info[0]["backup"]]


def report_backup_ok(control_cli):
    """The `report-backup-ok` step the runbook asks for after a backup: it names when the oldest
    backup the repository still keeps was started."""
    info = json.loads(pgbackrest("info", "--output=json").stdout)
    oldest = min(b["timestamp"]["start"] for b in info[0]["backup"])
    run_cmd(control_cli + ["report-backup-ok", "--oldest-backup-start", str(oldest)])


def take_backup(control_cli, kind="diff"):
    """A backup, then the report."""
    t0 = time.monotonic()
    pgbackrest(f"--type={kind}", "backup")
    secs = round(time.monotonic() - t0, 1)
    report_backup_ok(control_cli)
    return backup_labels()[-1], secs


def archiver():
    row = psql(
        "SELECT archived_count, failed_count, coalesce(last_archived_wal, ''), "
        "coalesce(extract(epoch FROM clock_timestamp() - last_archived_time), -1) FROM pg_stat_archiver",
        db="postgres",
    ).split("|")
    return {"archived_count": int(row[0]), "failed_count": int(row[1]), "last_archived_wal": row[2], "seconds_since_last_archive": round(float(row[3]), 2)}


def switch_wal_and_wait_archived(timeout=60.0):
    """Closes the current WAL segment and waits until it is in the repository."""
    seg = psql("SELECT pg_walfile_name(pg_switch_wal())", db="postgres")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if archiver()["last_archived_wal"] >= seg:
            return seg
        time.sleep(0.2)
    raise RuntimeError(f"WAL segment {seg} was not archived within {timeout}s")


def current_timeline():
    return int(psql("SELECT ('x' || substr(pg_walfile_name(pg_current_wal_lsn()), 1, 8))::bit(32)::int", db="postgres"))


def wipe_pgdata():
    for ent in PGDATA.iterdir():
        shutil.rmtree(ent) if ent.is_dir() and not ent.is_symlink() else ent.unlink()


def fresh_drill_cluster():
    """An empty cluster on timeline 1 and an empty stanza, so that no run depends on what an
    earlier run left: backups that predate this run's objects, or timelines whose history the
    repository lacks (`--target-timeline` needs it). The settings in
    /etc/postgresql/16/drill stay as host-prepare wrote them."""
    run_cmd(["systemctl", "stop", PG_UNIT], check=False)
    run_cmd(["systemctl", "reset-failed", PG_UNIT], check=False)
    # With PostgreSQL stopped; each succeeds also when there is no stanza yet.
    pgbackrest("stop")
    pgbackrest("stanza-delete")
    pgbackrest("start")
    wipe_pgdata()
    as_postgres([f"/usr/lib/postgresql/{PG_VERSION}/bin/initdb", "-D", str(PGDATA), "--encoding=UTF8", "--locale=C.UTF-8", "--no-instructions"])
    # As pg_createcluster leaves it: these settings live in /etc/postgresql.
    for name in ("postgresql.conf", "pg_hba.conf", "pg_ident.conf"):
        (PGDATA / name).unlink()
    run_cmd(["systemctl", "start", PG_UNIT])
    pgbackrest("stanza-create")


def vm_units():
    out = run_cmd(["systemctl", "list-units", "--plain", "--no-legend", "--state=active", "ortam-vm-*"]).stdout
    return sorted(line.split()[0] for line in out.splitlines() if line.strip())


def short(sandbox_id):
    return sandbox_id.replace("-", "")[:12]


def units_of(sandbox_id):
    return [u for u in vm_units() if short(sandbox_id) in u]


def cleanup_host():
    run_cmd(["bash", "-c", "pkill -CONT -x ortam-node; pkill -9 -x ortam-control; pkill -9 -x ortam-node; pkill -9 -x rustfs; true"], check=False)
    run_cmd(["bash", "-c", "systemctl list-units --all --plain --no-legend 'ortam-vm-*' | awk '{print $1}' | xargs -r systemctl stop"], check=False)
    run_cmd(["bash", "-c", "systemctl reset-failed 'ortam-vm-*'"], check=False)
    run_cmd(["bash", "-c", "ip -o link show | awk -F': ' '/otap/{print $2}' | xargs -r -n1 ip link del"], check=False)
    # The nodes' volume groups (`lab_groups.py`), once no node or VM uses them.
    slice.lab_units.kill_nodes()
    left = lab_groups.remove_all(GROUP_ROOT, [GROUPS[n["sub"]][0] for n in NODES.values()])
    # A node keeps its nftables tables when it stops, so that a running VM stays confined
    # while its node is down. With the VMs gone the lab host is left without them.
    for table in ("ortam_170", f"ortam_{slice.BASE2}"):
        for family in ("inet", "arp"):
            run_cmd(["nft", "delete", "table", family, table], check=False)
        run_cmd(["nft", "delete", "table", "inet", f"{table}_caps"], check=False)
    # Where Docker's chains exist (exp14 gate 14J leaves them), a node adds two allowances for
    # its interfaces to DOCKER-USER, and exp14 refuses to start while they are there.
    run_cmd(["bash", "-c", "iptables -w -S DOCKER-USER 2>/dev/null | grep 'otap+' | sed 's/^-A/-D/' | while read -r rule; do iptables -w $rule; done"], check=False)
    return left


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--git-commit", required=True)
    ap.add_argument("--out-dir", default=str(slice.SLICE_DIR / "docs/evidence"))
    ap.add_argument("--host-label", default="", help="which lab host this run is on, for the receipt (for example lab2)")
    ap.add_argument("--gc-interval-secs", type=int, default=0,
                    help="Control's GC loop interval; 0 (the default) turns the loop off, so the drill asks for every run itself")
    slice.lab_images.add_arguments(ap)
    args = ap.parse_args()
    assert args.gc_interval_secs >= 0, "--gc-interval-secs: 0 or more"
    gc_loop = args.gc_interval_secs > 0
    slice.lab_images.configure(args)
    os.chdir("/")

    if os.path.exists("/sys/kernel/mm/ksm/run"):
        Path("/sys/kernel/mm/ksm/run").write_text("0\n")
    ip_forward_found = run_cmd(["sysctl", "-n", "net.ipv4.ip_forward"]).stdout.strip()
    run_cmd(["sysctl", "-w", "net.ipv4.ip_forward=1"])
    kver = run_cmd(["uname", "-r"]).stdout.strip()
    vmlinuz = f"/boot/vmlinuz-{kver}"

    left = cleanup_host()
    assert left == lab_groups.NOTHING_LEFT, f"an earlier run's volume groups could not be removed: {left}"
    # Unattended upgrades wait until the run is over: one that restarts PostgreSQL would end it.
    apt_held = slice.lab_units.hold_apt()
    atexit.register(slice.lab_units.release_apt, apt_held)
    def stopped(*_):
        slice.lab_units.release_apt(apt_held)
        sys.exit(143)

    signal.signal(signal.SIGTERM, stopped)
    fresh_drill_cluster()
    run_cmd(["systemctl", "start", "postgresql", PG_UNIT])
    psql("ALTER SYSTEM RESET archive_command", db="postgres")
    psql("SELECT pg_reload_conf()", db="postgres")
    pgbackrest("check")
    for port in (PG_PORT, MAIN_PG_PORT):
        psql(f"ALTER USER postgres WITH PASSWORD '{DB_PASSWORD}'", db="postgres", port=port)
    for name in (DB, MARKER_DB):
        psql(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)", db="postgres")
        psql(f"CREATE DATABASE {name}", db="postgres")
    psql(f"DROP DATABASE IF EXISTS {ZOMBIE_DB} WITH (FORCE)", db="postgres", port=MAIN_PG_PORT)
    psql("CREATE TABLE markers(at timestamptz NOT NULL)", db=MARKER_DB)

    if STATE_ROOT.exists():
        slice.lab_units.unmount_below(STATE_ROOT)
        shutil.rmtree(STATE_ROOT, ignore_errors=True)
    STATE_ROOT.mkdir(parents=True, exist_ok=True)
    try:
        # Each node a volume group of its own, of exp14's sizes.
        lab_groups.check_host_room(GROUP_ROOT, sum(GROUPS[n["sub"]][1] for n in NODES.values()))
        for n in NODES.values():
            lab_groups.make(GROUP_ROOT, *GROUPS[n["sub"]])
        _, base_manifest_path, base_image_path = slice.lab_images.base_image()
        slice.restore_dev_kvm()
        rustfs_proc, s3_ak, s3_sk, rustfs_ver = slice.start_real_rustfs_s3(STATE_ROOT, port=9000)
    except BaseException:
        cleanup_host()
        raise

    import boto3
    from botocore.config import Config

    s3 = boto3.client(
        "s3",
        endpoint_url="http://127.0.0.1:9000",
        region_name="us-east-1",
        aws_access_key_id=s3_ak,
        aws_secret_access_key=s3_sk,
        config=Config(signature_version="s3v4", s3={"addressing_style": "path"}),
    )

    def s3_keys(prefix=""):
        keys = []
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket="ortam-slice", Prefix=prefix):
            keys.extend(o["Key"] for o in page.get("Contents", []))
        return keys

    master_key_file = STATE_ROOT / "master.key"
    master_key_file.write_text("11" * 32 + "\n")
    os.chmod(master_key_file, 0o400)

    procs = {"rustfs": rustfs_proc}

    # The database URLs and the storage credentials reach Control in 0400 files (ADR 0014).
    s3_credentials_file = write_s3_credentials_file(STATE_ROOT / "s3.credentials", s3_ak, s3_sk)
    db_url_files = {}

    def db_url_file(db_url):
        if db_url not in db_url_files:
            path = STATE_ROOT / f"database-{len(db_url_files)}.url"
            db_url_files[db_url] = write_secret_file(path, db_url + "\n")
        return db_url_files[db_url]

    def control_cli(db_url=DB_URL):
        return [
            str(BIN_DIR / "ortam-control"),
            "--database-url-file", str(db_url_file(db_url)),
            "--master-key-file", str(master_key_file),
            "--s3-endpoint", "http://127.0.0.1:9000",
            "--s3-bucket", "ortam-slice",
            "--s3-credentials-file", str(s3_credentials_file),
        ]

    def control_server_args(listen, internal_listen=INTERNAL_ADDR, db_url=DB_URL, max_age=172800, node_timeout=NODE_TIMEOUT_SECS):
        return control_cli(db_url) + [
            "--listen", listen,
            "--internal-listen", internal_listen,
            "--node-timeout-secs", str(node_timeout),
            "--gc-grace-secs", "0",
            "--backup-max-age-secs", str(max_age),
            # Without the loop the drill asks for every GC run and save itself, so what it counts
            # is what it caused; with it, the checks below judge by what they guard.
            "--gc-interval-secs", str(args.gc_interval_secs),
            "--save-retry-base-secs", "0",
        ]

    def spawn_control(name="control", url=CONTROL, **kw):
        log = open(STATE_ROOT / f"{name}.log", "ab")
        procs[name] = subprocess.Popen(control_server_args(url.removeprefix("http://"), **kw), stdout=log, stderr=log)
        wait_http(f"{url}/health", timeout=20.0)

    def kill_proc(name, sig=signal.SIGKILL):
        p = procs.pop(name, None)
        if p is not None:
            p.send_signal(sig)
            p.wait(timeout=10)

    def node_dir(nid):
        return STATE_ROOT / NODES[nid]["sub"]

    def enroll(nid):
        """`ortam-control node-token` + `ortam-node join`; Control must be serving."""
        n = NODES[nid]
        enroll_node(control_cli(), nid, node_dir(nid), n["port"], n["ssh"]).unlink()

    def spawn_node(nid):
        """Starts an enrolled node."""
        n = NODES[nid]
        ndir = node_dir(nid)
        hkey = ndir / "ssh_host_ed25519"
        if not hkey.exists():
            run_cmd(["ssh-keygen", "-t", "ed25519", "-N", "", "-q", "-f", str(hkey)])
        log = open(ndir / "node.log", "ab")
        procs[nid] = subprocess.Popen(
            [
                str(BIN_DIR / "ortam-node"),
                "--node-id", nid,
                "--listen", f"127.0.0.1:{n['port']}",
                *node_identity_args(ndir),
                "--ssh-host-pubkey-path", f"{hkey}.pub",
                "--ssh-host-cert-path", f"{hkey}-cert.pub",
                "--vg", GROUPS[n["sub"]][0],
                "--tap-base-idx", str(n["tap"]),
                "--state-dir", str(ndir),
                "--kernel-dir", str(ndir / "kernels"),
                "--ch-bin", str(SPIKE_DIR / "bin/cloud-hypervisor"),
                "--guest-bin", str(GUEST_BIN),
            ],
            stdout=log,
            stderr=log,
        )
        wait_tcp("127.0.0.1", n["port"], timeout=20.0)

    def wait_node_online(nid, timeout=30.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            _, body = http_json("GET", f"{CONTROL}/v1/nodes")
            if any(x["id"] == nid and x["status"] == "online" for x in body.get("nodes", [])):
                return
            time.sleep(0.3)
        raise RuntimeError(f"{nid} did not come online")

    def wait_group_wiped(nid):
        """A node takes its empty group at its first start and wipes all of it before it
        allocates from it."""
        lab_groups.wait_wiped(lambda: http_json("GET", f"{CONTROL}/v1/nodes")[1]["nodes"], {nid: GROUPS[NODES[nid]["sub"]][0]}, timeout=2 * 3600)

    # ---- Sandbox helpers ------------------------------------------------------------------
    def create(name):
        st, body = http_json("POST", f"{CONTROL}/v1/sandboxes", {"name": name, "size": "small"})
        assert st == 201, body
        return body["id"]

    def start(sid, node, base=CONTROL):
        # After a restore every Sandbox is Lost, and a Lost Sandbox starts only when the
        # request says to recover it.
        t0 = time.monotonic()
        request = {"preferred_node_id": node, "recover": True}
        st, body = http_json("POST", f"{base}/v1/sandboxes/{sid}/start", request, timeout=180)
        return st, body, round((time.monotonic() - t0) * 1000)

    def must_start(sid, node):
        st, body, _ = start(sid, node)
        assert st == 200 and body["state"] == "Running", (st, body)
        return body

    def stop(sid):
        st, body = http_json("POST", f"{CONTROL}/v1/sandboxes/{sid}/stop", timeout=180)
        assert st == 200 and body["state"] == "Stopped" and body["final_uploaded"], (st, body)
        return body

    def sh(sid, script, timeout_secs=120):
        info, out = run_exec_and_wait(sid, ["/bin/bash", "-c", script], timeout_secs=timeout_secs)
        assert info["outcome"] == "exited" and info["exit_code"] == 0, info
        return out.strip()

    def write_random(sid, name, mib):
        sha = sh(sid, f"dd if=/dev/urandom of=/home/developer/{name} bs=1M count={mib} status=none && sync && sha256sum /home/developer/{name} | awk '{{print $1}}'")
        assert len(sha) == 64, sha
        return sha

    def file_state(sid, names):
        """sha256 per file, or ABSENT."""
        out = sh(sid, "cd /home/developer; for f in " + " ".join(names) + "; do if [ -f $f ]; then sha256sum $f | awk '{print $1}'; else echo ABSENT; fi; done")
        return dict(zip(names, out.splitlines()))

    def sandbox(sid):
        return http_json("GET", f"{CONTROL}/v1/sandboxes/{sid}")

    def cluster_status():
        st, body = http_json("GET", f"{CONTROL}/v1/cluster/status")
        assert st == 200, body
        return body

    def quarantined(sid=None):
        st, body = http_json("GET", f"{CONTROL}/v1/quarantined-disks")
        assert st == 200, body
        return [q for q in body["quarantined_disks"] if q["status"] == "quarantined" and (sid is None or q["sandbox_id"] == sid)]

    def gc():
        st, body = http_json("POST", f"{CONTROL}/v1/gc/run", timeout=180)
        assert st == 200, body
        return body

    def loop_turns():
        """With the loop on, time for it to run twice: what a check guards must hold after it."""
        if gc_loop:
            time.sleep(2 * args.gc_interval_secs + 2)

    def gc_window(control_running=True):
        """Where a window of the loop starts: how many packs and manifests are deleted or being
        deleted, and the loop's last run as cluster status shows it (none before Control starts)."""
        deleted = psql("SELECT (SELECT count(*) FROM packs WHERE gc_state <> 'live' OR deleted_at IS NOT NULL) + "
                       "(SELECT count(*) FROM allocated_manifests WHERE gc_state <> 'live' OR deleted_at IS NOT NULL)")
        last_run = (cluster_status().get("last_gc_run") or {}).get("started_at") if control_running else None
        return {"deleted": int(deleted), "last_run": last_run}

    def loop_ran_since(window, timeout=None):
        """A deletion pass of the loop (only those report `has_more`) started in the window and
        finished without an error. The loop's upkeep records its runs too, a moment before."""
        def ran():
            last = cluster_status().get("last_gc_run") or {}
            return (last.get("trigger") == "interval" and last.get("ok") is True and "has_more" in last
                    and last.get("started_at") != window["last_run"])
        return wait_until(ran, timeout=timeout or args.gc_interval_secs + 30)

    def none_deleted_while_paused(window, reason):
        """With the loop on, before the run the drill asks for: the loop ran in the window, a
        paused GC deleted no pack and no manifest in it, and cluster status says why."""
        if not gc_loop:
            return True
        return loop_ran_since(window) and gc_window()["deleted"] == window["deleted"] and cluster_status()["gc_paused_reason"] == reason

    def packs_gone(pack_ids):
        rows = psql(f"SELECT count(*) FROM packs WHERE id IN ({', '.join(repr(p) for p in pack_ids)}) AND deleted_at IS NULL")
        return rows == "0"

    cold_starts = []

    def cold_start(item, label, sid, node, expect):
        """Starts a Sandbox that must come from storage and compares its files with `expect`."""
        st, body, wall_ms = start(sid, node)
        ok = item.check(f"{label}_cold_start_from_storage", st == 200 and body.get("restored_from_s3") is True, (st, body))
        if not ok:
            return
        cold_starts.append({"sandbox": label, "node": node, "wall_ms": wall_ms, "restore_ms": body.get("restore_ms"), "boot_ms": body.get("boot_ms")})
        got = file_state(sid, list(expect))
        item.check(f"{label}_data_matches", got == expect, {"got": got, "expected": expect})

    def one_vm_per_sandbox(item, label, running, absent=()):
        units = vm_units()
        per = {name: len([u for u in units if short(sid) in u]) for name, sid in running.items()}
        stray = [u for u in units if not any(short(sid) in u for sid in running.values())]
        item.check(f"{label}_exactly_one_vm_per_running_sandbox", all(n == 1 for n in per.values()) and not stray, {"per_sandbox": per, "stray_units": stray})
        open_activations = sorted(psql("SELECT sandbox_id FROM activations WHERE ended_at IS NULL").splitlines())
        item.check(f"{label}_exactly_one_open_activation_per_running_sandbox", open_activations == sorted(running.values()), open_activations)
        for name, sid in dict(absent).items():
            item.check(f"{label}_{name}_has_no_vm", not units_of(sid), units_of(sid))

    # ---- Disaster and restore -------------------------------------------------------------
    def marker_writer(stop_evt):
        while not stop_evt.is_set():
            try:
                as_postgres(["psql", "-p", str(PG_PORT), "-d", MARKER_DB, "-AtXqc", "INSERT INTO markers VALUES (clock_timestamp())"], check=False, timeout=10)
            except subprocess.TimeoutExpired:
                pass
            stop_evt.wait(0.5)

    marker_stop = threading.Event()
    threading.Thread(target=marker_writer, args=(marker_stop,), daemon=True).start()

    pg = {"needs_restore": False}

    def disaster():
        """SIGKILL Control and every PostgreSQL process, then delete the data directory."""
        at = time.time()
        pg["needs_restore"] = True
        kill_proc("control")
        run_cmd(["systemctl", "kill", "-s", "KILL", PG_UNIT])
        run_cmd(["systemctl", "stop", PG_UNIT], check=False)
        run_cmd(["systemctl", "reset-failed", PG_UNIT], check=False)
        wipe_pgdata()
        return at

    restores = []
    guard = Item("Control refuses to start on a restored database before mark-restored")

    def restore_and_mark(label, restore_args, mark_args=(), expect_nodes=None):
        """pgBackRest restore, PostgreSQL start, startup-guard check, `mark-restored` (dry run first)."""
        t0 = time.monotonic()
        pgbackrest(*restore_args, "restore")
        restore_s = round(time.monotonic() - t0, 1)
        t1 = time.monotonic()
        run_cmd(["systemctl", "start", PG_UNIT])
        deadline = time.monotonic() + 300
        while psql("SELECT pg_is_in_recovery()", db="postgres", check=False) != "f":
            assert time.monotonic() < deadline, "PostgreSQL did not finish recovery"
            time.sleep(0.2)
        pg_ready_s = round(time.monotonic() - t1, 1)
        pg["needs_restore"] = False
        epoch_in_restored_db = int(psql("SELECT cluster_epoch FROM cluster_state"))
        sandboxes_fingerprint = psql(
            "SELECT md5(coalesce(string_agg(concat_ws('|', id, state, authoritative_epoch, authoritative_generation, node_id, restore_point_id), ',' ORDER BY id), '')) FROM sandboxes"
        )

        try:
            r = subprocess.run(control_server_args("127.0.0.1:18080"), capture_output=True, text=True, timeout=20)
            guard.check(f"{label}_refused", r.returncode != 0 and "this database was restored" in r.stderr, r.stderr[-300:])
        except subprocess.TimeoutExpired:
            guard.check(f"{label}_refused", False, "Control started on the restored database")

        dry = run_cmd(control_cli() + ["mark-restored", "--confirm-old-control-stopped"], check=False)
        nodes_listed = json.loads(dry.stdout)["nodes_in_restored_database"] if dry.stdout.strip() else None
        guard.check(f"{label}_dry_run_changes_nothing", dry.returncode != 0 and int(psql("SELECT cluster_epoch FROM cluster_state")) == epoch_in_restored_db, dry.stderr[-300:])
        if expect_nodes is not None:
            assert nodes_listed == expect_nodes, (nodes_listed, expect_nodes)
        report = json.loads(run_cmd(control_cli() + ["mark-restored", "--confirm-old-control-stopped", "--nodes-verified", *mark_args]).stdout)
        marked_at = time.monotonic()
        rec = {
            "disaster": label,
            "restore_args": list(restore_args),
            "pgbackrest_restore_s": restore_s,
            "postgres_start_to_writable_s": pg_ready_s,
            "timeline_after": current_timeline(),
            "epoch_in_restored_database": epoch_in_restored_db,
            "sandboxes_fingerprint_in_restored_database": sandboxes_fingerprint,
            "epoch_after_mark_restored": report["cluster_epoch"],
            "nodes_in_restored_database": nodes_listed,
            "waiting_nodes": report["waiting_nodes"],
            "sandboxes_to_cold_restore": report["sandboxes_to_cold_restore"],
        }
        restores.append(rec)
        return rec, marked_at

    def wait_barrier_lifted(rec, marked_at, timeout=90.0, record=True):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if cluster_status()["restore_barrier_active"] is False:
                if record:
                    rec["mark_restored_to_barrier_lifted_s"] = round(time.monotonic() - marked_at, 1)
                return True
            time.sleep(0.2)
        return False

    def wait_until(pred, timeout=30.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if pred():
                return True
            time.sleep(0.3)
        return False

    items = {
        "1_clean_restore": Item("Restore with pgBackRest, mark-restored, cold-start every Sandbox, data matches"),
        "2_lost_wal_tail": Item("A save and a delete after the last archived WAL: save absent but its disk quarantined and promotable; delete reappears"),
        "3_repeated_and_earlier_restore": Item("Same backup twice and an earlier point: one authority, one VM per Sandbox, epochs increase"),
        "4_zombie_control": Item("A Control on the old database and epoch cannot start a VM or get an operation accepted"),
        "5_unreachable_and_missing_node": Item("An unreachable node and a node missing from the restored database hold the barrier until handled"),
        "6_stale_presigned_links": Item("An upload through a link issued before the restore lands as an object no restore point references"),
        "7_gc_backup_horizon": Item("GC pauses without a recent backup report and keeps what a retained backup needs"),
        "8_measured": Item("Loss window, restore time, barrier time, cold-start time"),
        "startup_guard": guard,
    }
    i1, i2, i3, i4, i5, i6, i7, i8 = (items[k] for k in list(items)[:8])

    report = {
        "experiment": "exp16-restore-drill",
        "adr": "docs/decisions/0012-postgres-is-the-only-control-state.md",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "setup": "2 nodes on one bare-metal host, each with a volume group of its own on a loop file, Cloud Hypervisor, RustFS for Sandbox packs; Control database in PostgreSQL 16 cluster 16/drill, archived by pgBackRest (stanza drill, archive-async=n) to the repository named under provenance; cluster and stanza created empty at the start of the run. Disaster = SIGKILL Control and all PostgreSQL processes, delete the data directory.",
        "provenance": {
            "git_commit": args.git_commit,
            "harness_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "unattended_upgrade_timers_held_for_the_run": list(apt_held),
            "host_kernel": kver,
            "host_label": args.host_label,
            "pgbackrest_repository": pgbackrest_repository(),
            "postgres_version": psql("SHOW server_version", db="postgres"),
            "pgbackrest_version": run_cmd(["pgbackrest", "version"]).stdout.strip(),
            "archive_timeout": psql("SHOW archive_timeout", db="postgres"),
            "cloud_hypervisor_version": run_cmd([str(SPIKE_DIR / "bin/cloud-hypervisor"), "--version"]).stdout.strip(),
            "s3_server_version": rustfs_ver,
            "control_flags": {"gc_grace_secs": 0, "node_timeout_secs": NODE_TIMEOUT_SECS, "gc_interval_secs": args.gc_interval_secs},
        },
    }

    stale_link = None
    try:
        # ================= Phase 0: one node, GC pause, backup A =================
        print(">>> Phase 0: Control + node-1, GC pause without a backup report, backup A", flush=True)
        # Bootstrapped before the first backup, so every restored database and the zombie's copy
        # hold the same operator key.
        slice.bootstrap_control(control_cli())
        slice.register_base(control_cli(), base_manifest_path, base_image_path)
        slice.register_kernel(control_cli(), *slice.lab_images.kernel_image()[1:])
        spawn_control()
        enroll("node-1")
        spawn_node("node-1")
        wait_node_online("node-1")
        wait_group_wiped("node-1")

        g = create("gc-probe")
        must_start(g, "node-1")
        write_random(g, "g.bin", 8)
        stop(g)
        # The oldest backup the repository will keep, taken while G still holds its pack: a
        # restore of it needs that pack. Not reported yet, so GC stays paused below.
        pgbackrest("--type=full", "backup")
        backup_with_g = json.loads(pgbackrest("info", "--output=json").stdout)[0]["backup"][0]
        # Before G is deleted: whatever a paused loop deletes of it from here on is counted.
        window = gc_window()
        st, body = http_json("DELETE", f"{CONTROL}/v1/sandboxes/{g}")
        assert st == 200 and body.get("state") == "Deleted", body
        g_packs = psql(f"SELECT id || '|' || s3_prefix FROM packs WHERE upload_sandbox_id = '{g}' AND committed_at IS NOT NULL").splitlines()
        assert g_packs, "gc-probe Stop committed no pack"
        g_pack_ids = [p.split("|")[0] for p in g_packs]
        g_prefixes = [p.split("|")[1] for p in g_packs]

        def g_objects():
            return sum(len(s3_keys(p.rstrip("/") + "/")) for p in g_prefixes)

        objects_before = g_objects()
        loop_turns()
        paused_alone = none_deleted_while_paused(window, "no_backup_reported")
        gc0 = gc()
        i7.check("paused_when_no_backup_reported", gc0["paused_reason"] == "no_backup_reported" and not gc0["deleted_packs"] and g_objects() == objects_before > 0
                 and paused_alone, gc0)
        i7.check("status_says_why", cluster_status()["gc_paused_reason"] == "no_backup_reported", cluster_status().get("gc_paused_reason"))

        a = create("a")
        must_start(a, "node-1")
        a1 = write_random(a, "a1.bin", 64)
        stop(a)
        must_start(a, "node-1")

        backup_a, backup_a_s = take_backup(control_cli())
        window = gc_window()
        loop_turns()
        loop_ran = not gc_loop or loop_ran_since(window)
        gc1 = gc()
        i7.check("unpaused_after_report_backup_ok", gc1["paused_reason"] is None, gc1)
        # GC first saw the packs unreferenced after the oldest kept backup was started: that
        # backup points at them.
        g_seen = psql(f"SELECT min(extract(epoch FROM unreferenced_seen_at)) FROM packs WHERE id IN ({', '.join(repr(p) for p in g_pack_ids)})")
        i7.data["oldest_kept_backup"] = {"label": backup_with_g["label"], "started_at_unix": backup_with_g["timestamp"]["start"]}
        i7.data["g_packs_first_seen_unreferenced_at_unix"] = float(g_seen)
        assert float(g_seen) > backup_with_g["timestamp"]["start"], i7.data
        if gc_loop:
            # The loop's runs may have deleted what was due before this one: G's packs, which
            # the oldest kept backup needs, must all still be there.
            kept = not set(g_pack_ids) & set(gc1["deleted_packs"]) and psql(
                f"SELECT count(*) FROM packs WHERE id IN ({', '.join(repr(p) for p in g_pack_ids)}) AND (gc_state <> 'live' OR deleted_at IS NOT NULL)") == "0"
            i7.check("unreferenced_pack_kept_while_a_kept_backup_is_older", loop_ran and kept and g_objects() == objects_before, gc1)
        else:
            i7.check("unreferenced_pack_kept_while_a_kept_backup_is_older", not gc1["deleted_packs"] and g_objects() == objects_before, gc1)

        # ================= Phase 1: two nodes, backup B, archived work, lost tail, D1 =================
        print(">>> Phase 1: node-2 joins, backup B, archived Stop, exact lost tail, disaster D1", flush=True)
        enroll("node-2")  # after backup A: that backup knows neither its row nor its key
        spawn_node("node-2")
        wait_node_online("node-2")
        wait_group_wiped("node-2")
        b = create("b")
        must_start(b, "node-2")
        b1 = write_random(b, "b1.bin", 64)
        stop(b)
        must_start(b, "node-2")
        d = create("d")
        must_start(d, "node-2")
        d1 = write_random(d, "d1.bin", 64)
        stop(d)

        backup_b, backup_b_s = take_backup(control_cli())
        timeline_0 = current_timeline()
        epoch_0 = cluster_status()["cluster_epoch"]

        # A Stop after the backup that is archived.
        a2 = write_random(a, "a2.bin", 16)
        stop(a)
        must_start(a, "node-1")

        # An execution still running at disaster time; its completion arrives after the restore.
        st, late_exec = http_json("POST", f"{CONTROL}/v1/sandboxes/{a}/executions", {"argv": ["/bin/sleep", "600"], "cwd": "/", "timeout_secs": 900})
        assert st == 202, late_exec

        # An upload in flight at disaster time: freeze node-1, ask for a Snapshot, and take one
        # upload link for its pack exactly as the node would.
        procs["node-1"].send_signal(signal.SIGSTOP)

        def snapshot_cut_off_by_disaster():
            try:
                http_json("POST", f"{CONTROL}/v1/sandboxes/{a}/snapshots", timeout=300)
            except OSError:
                pass

        threading.Thread(target=snapshot_cut_off_by_disaster, daemon=True).start()
        pack_sql = (
            "SELECT id, upload_generation, upload_op_id, max_objects, s3_prefix FROM packs "
            f"WHERE upload_sandbox_id = '{a}' AND committed_at IS NULL AND retired_at IS NULL ORDER BY created_at DESC LIMIT 1"
        )
        assert wait_until(lambda: psql(pack_sql) != "", timeout=15), "Snapshot allocated no pack"
        pack_id, pack_gen, pack_op, pack_max, stale_prefix = psql(pack_sql).split("|")
        # Asked the way node-1 asks: over mutual TLS with node-1's certificate.
        st, body = internal_request(
            INTERNAL_ADDR,
            "/internal/v1/uploads/presign-batch",
            {"sandbox_id": a, "generation": int(pack_gen), "op_id": pack_op, "pack_id": pack_id, "first_object_index": int(pack_max) - 1, "sizes": [1 << 20]},
            node_dir("node-1"),
            cert_dir=node_dir("node-1"),
        )
        assert st == 200 and len(body["links"]) == 1, st
        stale_link = body["links"][0]
        stale_link_issued = time.monotonic()

        switch_wal_and_wait_archived()

        # Pause archiving: everything from here on is the lost WAL tail.
        psql("ALTER SYSTEM SET archive_command = '/bin/false'", db="postgres")
        psql("SELECT pg_reload_conf()", db="postgres")
        assert wait_until(lambda: psql("SHOW archive_command", db="postgres") == "/bin/false", timeout=10)
        tail_from = archiver()
        tail_started = psql("SELECT clock_timestamp()")

        tail_sha = sh(b, "echo SAVED_IN_THE_LOST_TAIL > /home/developer/tail.txt && sync && sha256sum /home/developer/tail.txt | awk '{print $1}'")
        stopped_b = stop(b)
        d_packs = psql(f"SELECT id || '|' || s3_prefix FROM packs WHERE upload_sandbox_id = '{d}' AND committed_at IS NOT NULL").splitlines()
        d_pack_ids = [p.split("|")[0] for p in d_packs]
        d_objects_before = sum(len(s3_keys(p.split("|")[1].rstrip("/") + "/")) for p in d_packs)
        st, body = http_json("DELETE", f"{CONTROL}/v1/sandboxes/{d}")
        assert st == 200 and body.get("state") == "Deleted", body
        # No wait for the loop here: node-1 is stopped and the stale link ages. So the loop may not
        # run in this short tail; that the loop keeps what a kept backup needs is shown at Phase 0.
        gc_tail = gc()
        if gc_loop:
            # D's packs, which backup B needs, must all still be there, whichever run came first.
            d_objects = sum(len(s3_keys(p.split("|")[1].rstrip("/") + "/")) for p in d_packs)
            i7.check("pack_of_sandbox_deleted_after_backup_kept", gc_tail["paused_reason"] is None and d_pack_ids and not set(d_pack_ids) & set(gc_tail["deleted_packs"])
                     and psql(f"SELECT count(*) FROM packs WHERE id IN ({', '.join(repr(p) for p in d_pack_ids)}) AND (gc_state <> 'live' OR deleted_at IS NOT NULL)") == "0"
                     and d_objects == d_objects_before > 0, {"gc_tail": gc_tail, "d_objects": [d_objects_before, d_objects]})
        else:
            i7.check("pack_of_sandbox_deleted_after_backup_kept", gc_tail["paused_reason"] is None and not gc_tail["deleted_packs"], gc_tail)
        tail_prefixes = psql(f"SELECT s3_prefix FROM packs WHERE created_at >= '{tail_started}'").splitlines()
        tail_manifests = psql(f"SELECT s3_key FROM allocated_manifests WHERE created_at >= '{tail_started}'").splitlines()
        assert tail_prefixes, "the tail Stop allocated no pack"

        # The old Control's database as it was at the disaster, for the zombie in item 4.
        psql(f"CREATE DATABASE {ZOMBIE_DB}", db="postgres", port=MAIN_PG_PORT)
        as_postgres(["bash", "-c", f"set -o pipefail; pg_dump -p {PG_PORT} {DB} | psql -q -X -v ON_ERROR_STOP=1 -p {MAIN_PG_PORT} -d {ZOMBIE_DB} >/dev/null"])

        tail_at_kill = archiver()
        i2.check("nothing_archived_after_tail_start", tail_at_kill["archived_count"] == tail_from["archived_count"], (tail_from, tail_at_kill))
        i2.check("save_and_delete_acknowledged_in_tail", stopped_b.get("save_status") == "current", stopped_b)
        disaster()
        procs["node-1"].send_signal(signal.SIGCONT)

        d1_rec, marked = restore_and_mark("d1", [], expect_nodes=["node-1", "node-2"])
        epoch_1 = d1_rec["epoch_after_mark_restored"]
        spawn_control()
        i1.check("barrier_lifted_after_both_nodes_reported", wait_barrier_lifted(d1_rec, marked), cluster_status())
        i1.check("nodes_stopped_every_vm", vm_units() == [], vm_units())
        i1.check("running_disk_quarantined_on_node", len(quarantined(a)) == 1 and quarantined(a)[0]["node_id"] == "node-1", quarantined(a))
        cold_start(i1, "a", a, "node-2", {"a1.bin": a1, "a2.bin": a2})

        # Lost tail: B's save is gone from the database, its disk is quarantined on node-2.
        st, b_info = sandbox(b)
        i2.check("tail_save_not_in_restored_database", st == 200 and psql(f"SELECT count(*) FROM packs WHERE s3_prefix = ANY(ARRAY{tail_prefixes!r})") == "0", b_info)
        b_quar = quarantined(b)
        i2.check("tail_save_disk_quarantined_on_node", len(b_quar) == 1 and b_quar[0]["node_id"] == "node-2", b_quar)
        cold_start(i2, "b_without_tail", b, "node-2", {"b1.bin": b1, "tail.txt": "ABSENT"})
        if b_quar:
            stop(b)
            # The Stop saved the cold-started run, a later run than the one the disk is from: the
            # disk replaces that restore point only with `force` (disaster-recovery.md step 11).
            promote_url = f"{CONTROL}/v1/quarantined-disks/{b_quar[0]['id']}/promote"
            st, body = http_json("POST", promote_url, timeout=180)
            i2.check("promote_of_an_older_run_refused_without_force", st == 409 and str(body.get("error", "")).startswith("newer_restore_point_exists"), (st, body))
            st, body = http_json("POST", promote_url, {"force": True}, timeout=180)
            i2.check("quarantined_disk_promoted", st == 200 and body.get("status") == "promoted", (st, body))
            must_start(b, "node-2")
            got = file_state(b, ["b1.bin", "tail.txt"])
            i2.check("promoted_disk_has_tail_save", got == {"b1.bin": b1, "tail.txt": tail_sha}, got)
        st, d_info = sandbox(d)
        i2.check("tail_delete_reappears", st == 200 and d_info.get("state") != "Deleted", (st, d_info))
        cold_start(i2, "d_reappeared", d, "node-1", {"d1.bin": d1})
        i7.check("reappeared_sandbox_data_still_in_storage", i2.checks.get("d_reappeared_data_matches", False))
        stop(d)
        tail_objects = [k for p in tail_prefixes for k in s3_keys(p.rstrip("/") + "/")] + [k for m in tail_manifests for k in s3_keys(m)]
        i2.data["tail_objects_left_in_storage_without_rows"] = len(tail_objects)
        one_vm_per_sandbox(i1, "d1", {"a": a, "b": b}, absent={"d": d})

        # Stale presigned link: issued before the restore, used after it.
        def put_stale():
            # The link uploads one body of the length it was signed for.
            size = int(stale_link["required_headers"]["content-length"])
            req = urllib.request.Request(stale_link["put_url"], data=os.urandom(size), method="PUT", headers=stale_link["required_headers"])
            try:
                with urllib.request.urlopen(req, timeout=30) as r:
                    return r.status
            except urllib.error.HTTPError as e:
                return e.code

        first, second = put_stale(), put_stale()
        i6.data["link_age_at_upload_s"] = round(time.monotonic() - stale_link_issued, 1)
        i6.check("late_upload_accepted_by_storage", first == 200, first)
        i6.check("link_is_create_only", second == 412, second)
        pack_row = psql(f"SELECT (committed_at IS NULL), (retired_at IS NOT NULL), gc_state FROM packs WHERE id = '{pack_id}'")
        i6.check("its_pack_is_retired_and_uncommitted", pack_row == "t|t|live", pack_row)
        i6.check("no_restore_point_references_it", psql(f"SELECT count(*) FROM restore_points WHERE '{pack_id}' = ANY(referenced_pack_ids)") == "0")
        gc_after = gc()
        i6.check("gc_does_not_delete_it_inside_the_backup_window", pack_id not in gc_after["deleted_packs"] and stale_link["key"] in s3_keys(stale_prefix.rstrip("/") + "/"), gc_after)
        i6.data["adr_item_fully_proven"] = False
        i6.data["sweep"] = "not observed: a retired allocation is swept 3660 s after retirement (longest link lifetime + 60 s) and, after mark-restored, not before the oldest kept backup is newer than its retirement"

        # ================= Item 4: zombie Control on the old database =================
        print(">>> Item 4: zombie Control on the pre-disaster database", flush=True)
        # The copy stands for the old server's own database, which was never restored, so it has
        # no timeline to compare. Its node rows are fresh enough only with a long node timeout.
        psql("UPDATE cluster_state SET pg_timeline_id = NULL", db=ZOMBIE_DB, port=MAIN_PG_PORT)
        spawn_control("zombie", ZOMBIE, internal_listen=ZOMBIE_INTERNAL_ADDR, db_url=ZOMBIE_DB_URL, node_timeout=86400)
        _, zs = http_json("GET", f"{ZOMBIE}/v1/cluster/status")
        i4.check("zombie_is_on_old_epoch", zs.get("cluster_epoch") == epoch_0 < epoch_1, zs.get("cluster_epoch"))
        a_units, b_units = units_of(a), units_of(b)

        def refused(st, body, needle="stale"):
            return st != 200 and st != 201 and st != 202 and needle in json.dumps(body)

        st, body, _ = start(b, "node-1", base=ZOMBIE)
        i4.data["zombie_start"] = {"status": st, "body": json.dumps(body)[:300]}
        i4.check("zombie_start_refused_by_node", refused(st, body) and units_of(b) == b_units, i4.data["zombie_start"])
        st, body = http_json("POST", f"{ZOMBIE}/v1/sandboxes/{a}/executions", {"argv": ["/bin/true"], "cwd": "/", "timeout_secs": 10})
        ex = body
        if st == 202:
            wait_until(lambda: http_json("GET", f"{ZOMBIE}/v1/executions/{body['id']}")[1].get("finished"), timeout=20)
            _, ex = http_json("GET", f"{ZOMBIE}/v1/executions/{body['id']}")
        i4.data["zombie_exec"] = {"status": st, "body": json.dumps(ex)[:300]}
        i4.check("zombie_exec_refused_by_node", ex.get("outcome") != "exited" and "stale" in json.dumps(ex), i4.data["zombie_exec"])
        st, body = http_json("POST", f"{ZOMBIE}/v1/sandboxes/{a}/stop", timeout=60)
        i4.data["zombie_stop"] = {"status": st, "body": json.dumps(body)[:300]}
        i4.check("zombie_stop_refused_by_node", refused(st, body) and units_of(a) == a_units, i4.data["zombie_stop"])
        # node-1's report, with node-1's certificate: the zombie's copy of the database holds the
        # same cluster CA and the same enrolled key, so it knows the node and refuses its epoch.
        hb = {
            "ssh_host_pubkey": None, "total_vcpus": 1, "vm_slots": 60, "total_ram_mib": 1, "total_disk_mib": 1, "free_ram_mib": 1, "free_disk_mib": 1,
            "cached_sandboxes": [], "observed_cluster_epoch": epoch_1,
        }
        st, body = internal_request(ZOMBIE_INTERNAL_ADDR, "/internal/v1/nodes/heartbeat", hb, node_dir("node-1"), cert_dir=node_dir("node-1"))
        i4.data["node_report_to_zombie"] = {"status": st, "body": json.dumps(body)[:300]}
        i4.check("zombie_rejects_report_from_node_on_new_epoch", st == 409 and "node_epoch_ahead_of_control" in json.dumps(body), i4.data["node_report_to_zombie"])
        _, before = http_json("GET", f"{CONTROL}/v1/executions/{late_exec['id']}")
        done = {"exec_id": late_exec["id"], "finished": True, "outcome": "exited", "exit_code": 0, "stdout_bytes": 0, "stderr_bytes": 0, "stdout_truncated": False, "stderr_truncated": False}
        # The Execution ran on node-1, so the late completion arrives with node-1's certificate.
        st_late, _ = internal_request(INTERNAL_ADDR, f"/internal/v1/executions/{late_exec['id']}/complete", done, node_dir("node-1"), cert_dir=node_dir("node-1"))
        _, after = http_json("GET", f"{CONTROL}/v1/executions/{late_exec['id']}")
        i4.data["late_completion_from_before_restore"] = {"status": st_late, "outcome_before": before.get("outcome"), "outcome_after": after.get("outcome")}
        i4.check("late_completion_was_accepted_from_the_owning_node", st_late == 200, st_late)
        i4.check("late_completion_does_not_change_restored_outcome", before.get("outcome") == "machine_lost" == after.get("outcome"), (before, after))
        i4.check("real_sandboxes_untouched", sh(a, "echo ok") == "ok" and sh(b, "echo ok") == "ok")
        one_vm_per_sandbox(i4, "after_zombie", {"a": a, "b": b})
        kill_proc("zombie")
        psql(f"DROP DATABASE IF EXISTS {ZOMBIE_DB} WITH (FORCE)", db="postgres", port=MAIN_PG_PORT)

        # ================= Phase 2: natural disaster D2, node-2 dies with it =================
        print(">>> Phase 2: disaster D2 at an arbitrary moment; node-2 unreachable until fence-confirm", flush=True)
        take_backup(control_cli())
        switch_wal_and_wait_archived()
        time.sleep(13)  # a little over one archive_timeout, so the kill lands at no special moment
        lag = archiver()
        last_marker_before = float(psql("SELECT extract(epoch FROM max(at)) FROM markers", db=MARKER_DB))
        killed_at = disaster()
        kill_proc("node-2")
        node2_units_left_running = [u for u in vm_units() if f"-{GROUPS[NODES['node-2']['sub']][0]}-" in u]

        d2_rec, marked = restore_and_mark("d2", [], expect_nodes=["node-1", "node-2"])
        epoch_2 = d2_rec["epoch_after_mark_restored"]
        last_marker_after = float(psql(f"SELECT extract(epoch FROM max(at)) FROM markers WHERE at <= to_timestamp({killed_at})", db=MARKER_DB))
        i8.data["loss_window"] = {
            "archive_timeout": report["provenance"]["archive_timeout"],
            "seconds_since_last_archived_segment_at_disaster": lag["seconds_since_last_archive"],
            "measured_loss_s": round(killed_at - last_marker_after, 2),
            "last_committed_marker_age_at_disaster_s": round(killed_at - last_marker_before, 2),
            "method": "a marker row committed every 0.5 s; loss = disaster time minus the newest marker in the restored database",
        }
        i8.check("loss_window_within_archive_timeout_plus_push", 0 <= killed_at - last_marker_after <= 15, i8.data["loss_window"])
        spawn_control()
        i5.check("node1_reports_in_and_node2_keeps_barrier", wait_until(lambda: cluster_status()["waiting_nodes"] == ["node-2"], timeout=30), cluster_status())
        time.sleep(8)
        cs = cluster_status()
        i5.check("barrier_still_held_by_unreachable_node", cs["restore_barrier_active"] is True and cs["waiting_nodes"] == ["node-2"], cs)
        st, body, _ = start(a, "node-1")
        i5.check("start_refused_while_barrier_held", st == 409, (st, body))
        i5.data["unreachable_node_vms_still_running_before_fence"] = len(node2_units_left_running)
        # Power off the dead node (its VMs), then confirm the fence.
        for u in node2_units_left_running:
            run_cmd(["systemctl", "stop", u], check=False)
        # Control refuses a fence-confirm for --node-timeout-secs after it starts and says how
        # long to wait (disaster-recovery.md step 10): ask again until that has passed.
        fence_deadline = time.monotonic() + NODE_TIMEOUT_SECS + 15
        answer_lost = False
        while True:
            try:
                st, body = http_json("POST", f"{CONTROL}/v1/nodes/node-2/fence-confirm")
            except (OSError, http.client.HTTPException) as e:
                st, body = None, {"error": f"{e}"}
                answer_lost = True
            again = st is None or (st == 409 and "Control started" in str(body.get("error", "")))
            if not again or time.monotonic() > fence_deadline:
                break
            time.sleep(2)
        # A retry after a lost answer finds the barrier lifted by the fence it repeats.
        i5.check("fence_confirm_lifts_barrier", st == 200 and (body.get("barrier_lifted") is True or answer_lost)
                 and cluster_status()["restore_barrier_active"] is False, (st, body))
        cold_start(i3, "d2_a", a, "node-1", {"a1.bin": a1, "a2.bin": a2})
        cold_start(i3, "d2_b_promoted", b, "node-1", {"b1.bin": b1, "tail.txt": tail_sha})
        one_vm_per_sandbox(i3, "d2", {"a": a, "b": b}, absent={"d": d})
        switch_wal_and_wait_archived()

        # ================= Phase 3: D3, the same backup to the same point as D1 =================
        print(">>> Phase 3: disaster D3; backup B restored again to the same point as D1", flush=True)
        spawn_node("node-2")
        time.sleep(6)
        disaster()
        d3_rec, marked = restore_and_mark("d3", [f"--set={backup_b}", f"--target-timeline={timeline_0}"], expect_nodes=["node-1", "node-2"])
        epoch_3 = d3_rec["epoch_after_mark_restored"]
        i3.check("d3_same_database_state_as_d1", d3_rec["epoch_in_restored_database"] == epoch_0 and d3_rec["sandboxes_fingerprint_in_restored_database"] == d1_rec["sandboxes_fingerprint_in_restored_database"], (d1_rec, d3_rec))
        spawn_control()
        i3.check("d3_barrier_lifted", wait_barrier_lifted(d3_rec, marked), cluster_status())
        i3.check("d3_nodes_stopped_every_vm", vm_units() == [], vm_units())
        cold_start(i3, "d3_a", a, "node-1", {"a1.bin": a1, "a2.bin": a2})
        cold_start(i3, "d3_b", b, "node-2", {"b1.bin": b1, "tail.txt": "ABSENT"})
        cold_start(i3, "d3_d", d, "node-2", {"d1.bin": d1})
        one_vm_per_sandbox(i3, "d3", {"a": a, "b": b, "d": d})

        # ================= Phase 4: D4, an earlier backup that does not know node-2 =================
        print(">>> Phase 4: disaster D4; backup A restored to its own end, node-2 missing from it", flush=True)
        switch_wal_and_wait_archived()
        disaster()
        d4_rec, marked = restore_and_mark(
            "d4",
            [f"--set={backup_a}", "--type=immediate", "--target-action=promote"],
            mark_args=["--missing-node", "node-2"],
            expect_nodes=["node-1"],
        )
        epoch_4 = d4_rec["epoch_after_mark_restored"]
        # GC is paused in the restored database from here on: with the loop on, it deletes nothing.
        window_d4 = gc_window(control_running=False)
        i5.check("missing_node_listed_as_waiting", d4_rec["waiting_nodes"] == ["node-1", "node-2"], d4_rec)
        procs["node-2"].send_signal(signal.SIGSTOP)
        spawn_control()
        held = wait_until(lambda: cluster_status()["waiting_nodes"] == ["node-2"], timeout=30) and cluster_status()["restore_barrier_active"] is True
        i5.check("missing_node_alone_holds_barrier", held and start(a, "node-1")[0] == 409, cluster_status())
        procs["node-2"].send_signal(signal.SIGCONT)
        # The restored database has no enrolled key for node-2 (it enrolled after backup A), so
        # its certificate is refused and it keeps holding the barrier, VMs still running.
        st_lost, _ = internal_request(INTERNAL_ADDR, "/internal/v1/nodes/heartbeat", {}, node_dir("node-2"), cert_dir=node_dir("node-2"))
        time.sleep(8)  # a few heartbeats
        cs = cluster_status()
        i5.data["missing_node_heartbeat_status_before_rejoin"] = st_lost
        i5.check("missing_node_is_refused_until_it_joins_again", st_lost == 403 and cs["waiting_nodes"] == ["node-2"] and cs["restore_barrier_active"] is True, (st_lost, cs))
        # The operator enrolls it again with a new token and restarts it; its VMs keep running
        # across the restart and are stopped by the barrier once it reports in.
        kill_proc("node-2")
        enroll("node-2")
        spawn_node("node-2")
        i5.check("missing_node_reports_in_and_barrier_lifts", wait_barrier_lifted(d4_rec, marked, record=False), cluster_status())
        i5.check("missing_node_stopped_its_vms", vm_units() == [], vm_units())
        i3.check("d4_sandboxes_created_after_backup_are_gone", sandbox(b)[0] == 404 and sandbox(d)[0] == 404, (sandbox(b), sandbox(d)))
        cold_start(i3, "d4_a", a, "node-1", {"a1.bin": a1, "a2.bin": "ABSENT"})
        time.sleep(7)  # two heartbeats, so nodes have reconciled against the restored database
        one_vm_per_sandbox(i3, "d4", {"a": a}, absent={"b": b, "d": d})
        epochs = [epoch_0, epoch_1, epoch_2, epoch_3, epoch_4]
        i3.data["epochs"] = epochs
        i3.check("epochs_strictly_increase", all(x < y for x, y in zip(epochs, epochs[1:])), epochs)
        i3.check("nodes_hold_the_newest_epoch", all(json.loads((STATE_ROOT / n["sub"] / "cluster_epoch.json").read_text())["observed_cluster_epoch"] == epoch_4 for n in NODES.values()))

        # ================= Phase 5: GC with an old backup report, then allowed to delete =================
        print(">>> Phase 5: GC pauses on an old backup report; deletes once the horizon allows", flush=True)
        loop_turns()
        paused_alone = none_deleted_while_paused(window_d4, "no_backup_reported")
        gc_d4 = gc()
        i7.check("paused_after_restoring_a_backup_that_predates_its_own_report", gc_d4["paused_reason"] == "no_backup_reported" and not gc_d4["deleted_packs"]
                 and paused_alone, gc_d4)
        kill_proc("control", signal.SIGTERM)
        spawn_control(max_age=5)
        report_backup_ok(control_cli())
        time.sleep(6)
        window = gc_window()
        loop_turns()
        paused_alone = none_deleted_while_paused(window, "last_backup_too_old")
        gc_old = gc()
        i7.check("paused_when_last_backup_too_old", gc_old["paused_reason"] == "last_backup_too_old" and not gc_old["deleted_packs"] and g_objects() == objects_before
                 and paused_alone, gc_old)
        # GC deletes what it saw unreferenced before the oldest retained backup started. The
        # runs above saw G's packs; a new full backup, with the older ones expired, starts
        # after that.
        pgbackrest("--type=full", "backup")
        pgbackrest("--repo1-retention-full=1", "expire")
        if gc_loop:
            # The loop deletes G's packs itself, before any run the drill asks for; with
            # Control's default report age again, so that the report stays recent meanwhile.
            kill_proc("control", signal.SIGTERM)
            spawn_control()
            report_backup_ok(control_cli())
            window = gc_window()
            loop_turns()
            # Until the loop's deletion of them has finished, which may take a while in storage;
            # then its pass, recorded once it is over, says it ran in the window.
            gone = wait_until(lambda: packs_gone(g_pack_ids) and g_objects() == 0, timeout=180)
            deleted_by_loop = gone and loop_ran_since(window, timeout=180)
            gc_new = gc()
            i7.check("deletes_once_every_kept_backup_is_newer", deleted_by_loop, gc_new)
        else:
            report_backup_ok(control_cli())
            gc_new = gc()
            i7.check("deletes_once_every_kept_backup_is_newer", set(g_pack_ids) <= set(gc_new["deleted_packs"]) and g_objects() == 0, gc_new)

        # Objects left in the bucket that no row in the final database accounts for (known gap).
        live_prefixes = psql("SELECT s3_prefix FROM packs WHERE deleted_at IS NULL").splitlines()
        live_manifests = set(psql("SELECT s3_key FROM allocated_manifests WHERE deleted_at IS NULL").splitlines())
        orphans = [k for k in s3_keys() if k not in live_manifests and not any(k.startswith(p.rstrip("/") + "/") for p in live_prefixes)]
        i6.data["objects_without_any_row_in_final_database"] = len(orphans)
        i6.data["stale_upload_is_one_of_them"] = stale_link["key"] in orphans
        i6.data["known_gap"] = "objects whose allocation rows are not in the restored database are never swept"

        i8.data["restores"] = restores
        i8.data["cold_starts"] = cold_starts
        i8.data["database_size_mib"] = round(int(psql("SELECT sum(pg_database_size(datname)) FROM pg_database", db="postgres")) / 2**20)
        i8.data["diff_backup_s"] = {"backup_a": backup_a_s, "backup_b": backup_b_s}
        i8.check("every_restore_measured", len(restores) == 4 and all("pgbackrest_restore_s" in r for r in restores))
        i8.check("barrier_time_measured", all("mark_restored_to_barrier_lifted_s" in r for r in (d1_rec, d3_rec)))

        http_json("DELETE", f"{CONTROL}/v1/sandboxes/{a}")
    except Exception as exc:
        report["error"] = f"{type(exc).__name__}: {exc}"
        report["traceback"] = traceback.format_exc()
        raise
    finally:
        marker_stop.set()
        for name in list(procs):
            try:
                if name.startswith("node-"):
                    procs[name].send_signal(signal.SIGCONT)
                kill_proc(name, signal.SIGTERM)
            except Exception:
                pass
        groups_left = cleanup_host()
        run_cmd(["sysctl", "-w", f"net.ipv4.ip_forward={ip_forward_found}"], check=False)
        leftovers = {}
        try:
            if pg["needs_restore"]:
                run_cmd(["systemctl", "stop", PG_UNIT], check=False)
                wipe_pgdata()
                pgbackrest("restore")
            run_cmd(["systemctl", "reset-failed", PG_UNIT], check=False)
            run_cmd(["systemctl", "start", PG_UNIT])
            assert wait_until(lambda: psql("SELECT pg_is_in_recovery()", db="postgres", check=False) == "f", timeout=300)
            psql("ALTER SYSTEM RESET archive_command", db="postgres")
            psql("SELECT pg_reload_conf()", db="postgres")
            for name in (DB, MARKER_DB):
                psql(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)", db="postgres")
            psql(f"DROP DATABASE IF EXISTS {ZOMBIE_DB} WITH (FORCE)", db="postgres", port=MAIN_PG_PORT)
            leftovers["pgbackrest_check_ok"] = pgbackrest("check", check=False).returncode == 0
        except Exception as exc:
            leftovers["postgres_cleanup_error"] = f"{type(exc).__name__}: {exc}"
        # Once PostgreSQL is cleaned up: an upgrade that waited may restart it from here on.
        slice.lab_units.release_apt(apt_held)
        leftovers["vm_units"] = vm_units()
        leftovers["lvs"] = [x for kind in groups_left.values() for x in kind]
        leftovers["processes"] = run_cmd(["bash", "-c", "pgrep -l -x 'ortam-control|ortam-node|rustfs|cloud-hyperviso' || true"]).stdout.split()
        slice.lab_units.unmount_below(STATE_ROOT)
        shutil.rmtree(STATE_ROOT, ignore_errors=True)
        report["server_left_clean"] = leftovers

        report["items"] = {k: v.to_json() for k, v in items.items()}
        clean = leftovers.get("pgbackrest_check_ok") is True and not (leftovers["vm_units"] or leftovers["lvs"] or leftovers["processes"])
        report["all_passed"] = "error" not in report and clean and all(v["passed"] for v in report["items"].values())
        # Here, not where the report is made: the kernel is obtained later.
        report["provenance"]["images"] = slice.lab_images.record()
        text = json.dumps(report, indent=2)
        for secret in [s3_sk, "X-Amz-Signature"] + ([stale_link["put_url"]] if stale_link else []):
            assert secret not in text, "receipt would contain a secret"
        suffix = (f"-gc{args.gc_interval_secs}" if gc_loop else "") + (f"-{args.host_label}" if args.host_label else "")
        out = Path(args.out_dir) / f"exp16-restore-drill-{args.git_commit[:7]}{suffix}.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n")
        print(f"RECEIPT_PATH={out}", flush=True)
        print(json.dumps({k: v["passed"] for k, v in report["items"].items()}, indent=2), flush=True)


if __name__ == "__main__":
    main()
