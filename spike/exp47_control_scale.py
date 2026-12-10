"""exp47: what one Control spends per node report, per save and per scheduler tick, measured
beside a running exp40 (`g1`), for the capacity estimate of how many servers one Control runs.

Run as root on the lab host while `exp40_disks.py g1` runs there. It waits until every one of
`--sandboxes` Sandboxes had two converged autosaves (exp40's warm-up), then measures for
`--minutes`: pg_stat_statements (reset at the start; PostgreSQL must preload it), Control's and
PostgreSQL's CPU time, Control's own object-storage requests (request heads to the S3 port that
carry an `Authorization` header: a node only ever uses presigned links), Control's file
descriptors and connections each second, and, for `--log-secs` from `--log-at` minutes, every
statement PostgreSQL ran (`log_min_duration_statement = 0`), from which each heartbeat
transaction's span is read.

  python3 spike/exp47_control_scale.py --sandboxes 48 --minutes 14 --out /root/exp47.json
"""

import argparse
import atexit
import collections
import datetime
import json
import math
import os
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from exp14_vertical_slice_2node import STATE_ROOT, autosaves_logged  # noqa: E402

DB = "ortam_slice"
PG_LOG = Path("/var/log/postgresql/postgresql-16-main.log")
S3_PORT = 9000
INTERNAL_PORT = 8081
PUBLIC_PORT = 8080
PG_PORT = 5432
HZ = os.sysconf("SC_CLK_TCK")
METHODS = {"GET ": 0x47455420, "PUT ": 0x50555420, "HEAD": 0x48454144, "POST": 0x504F5354, "DELE": 0x44454C45}


def sh(cmd, **kw):
    return subprocess.run(cmd, shell=True, check=True, capture_output=True, text=True, **kw).stdout


def psql(sql, db=DB):
    # On standard input: a statement can be larger than one command-line argument may be.
    return subprocess.run(["runuser", "-u", "postgres", "--", "psql", "-X", "-At", "-v", "ON_ERROR_STOP=1", "-d", db, "-f", "-"],
                          input=sql, check=True, capture_output=True, text=True, cwd="/").stdout


def pid_of(name):
    return int(sh(f"pgrep -xo {name}").split()[0])


def cpu_secs(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / HZ


def cgroup_cpu_secs(unit):
    cg = sh(f"systemctl show -p ControlGroup --value {unit}").strip()
    for line in Path(f"/sys/fs/cgroup{cg}/cpu.stat").read_text().splitlines():
        if line.startswith("usage_usec"):
            return int(line.split()[1]) / 1e6
    raise RuntimeError(f"no usage_usec for {unit}")


def conns(pid):
    """Control's TCP connections now, by role."""
    out = sh("ss -Htnp state established")
    mine = [l for l in out.splitlines() if f"pid={pid}," in l]
    count = collections.Counter()
    for l in mine:
        cols = l.split()
        local, peer = cols[2], cols[3]
        lport, pport = local.rsplit(":", 1)[1], peer.rsplit(":", 1)[1]
        role = {str(INTERNAL_PORT): "internal_listener", str(PUBLIC_PORT): "public_listener"}.get(lport)
        role = role or {str(PG_PORT): "postgres", str(S3_PORT): "object_storage"}.get(pport) or "to_nodes_or_other"
        count[role] += 1
    return count


def at(save):
    return datetime.datetime.fromisoformat(save["at"].replace("Z", "+00:00")).timestamp()


def converged(sandboxes, since):
    """Whether `sandboxes` Sandboxes each had two converged autosaves since `since` (an earlier
    run's log lines do not count), and every autosave logged since then."""
    log = STATE_ROOT / "control.log"
    found = {s: [a for a in saves if at(a) >= since] for s, saves in (autosaves_logged(log) if log.exists() else {}).items()}
    done = [s for s, a in found.items() if sum(x["outcome"] in ("saved", "unchanged") for x in a) >= 2]
    return len(done) >= sandboxes, found


def pg_activity():
    rows = psql(
        f"SELECT state, coalesce(wait_event_type, '-'), count(*) FROM pg_stat_activity "
        f"WHERE datname = '{DB}' GROUP BY 1, 2"
    )
    return [tuple(r.split("|")) for r in rows.splitlines() if r]


LINE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+) UTC \[(\d+)\] vx=(\S*) app=.*?LOG:\s+duration: ([\d.]+) ms\s+(\w+)[^:]*: ?(.*)$")


def pct(xs, p):
    """The nearest-rank percentile: of two values, p50 is the lower."""
    xs = sorted(xs)
    return round(xs[max(0, min(len(xs), math.ceil(p / 100 * len(xs))) - 1)], 3) if xs else None


def transactions(log, offset):
    """Every logged statement from `offset` on, grouped by backend and transaction: a backend's
    statements from a BEGIN to its COMMIT or ROLLBACK (which PostgreSQL logs with the virtual
    transaction id already reset), or one statement alone. {(pid, n): [[end_epoch_secs,
    duration_ms, kind, text]]}."""
    groups = collections.OrderedDict()
    open_tx = {}
    count = collections.Counter()
    last = None
    with open(log, errors="replace") as f:
        f.seek(offset)
        for raw in f:
            m = LINE.match(raw)
            if not m:
                # A statement's further lines follow it at once; any other line (a DETAIL with
                # its parameters) ends it.
                if last is not None and raw.startswith(("\t", " ")):
                    last[3] += " " + raw.strip()
                else:
                    last = None
                continue
            ts, pid, _vx, ms, kind, text = m.groups()
            end = datetime.datetime.strptime(ts, "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=datetime.timezone.utc).timestamp()
            last = [end, float(ms), kind, text]
            word = text.strip().upper()
            if kind == "statement" and word.startswith("BEGIN"):
                count[pid] += 1
                open_tx[pid] = (pid, count[pid])
            key = open_tx.get(pid)
            if key is None:
                count[pid] += 1
                key = (pid, count[pid])
            groups.setdefault(key, []).append(last)
            if kind == "statement" and (word.startswith("COMMIT") or word.startswith("ROLLBACK")):
                open_tx.pop(pid, None)
    return groups


def heartbeat_spans(log, offset, frm, to):
    """The heartbeat transactions (the ones that read their node's report stamps): their span from
    the first statement's start to the COMMIT's end, the time `cluster_state` was held (from a
    read FOR UPDATE to the COMMIT; none for a plain read), the time spent waiting for it, the time
    from the first read of `cluster_state` to the COMMIT, the database time of their statements,
    and how many statements each ran."""
    spans, holds, waits, db_ms, stmts, firsts, lasts, reads_to_commit = [], [], [], [], [], [], [], []
    others = collections.Counter()
    for (pid, vx), lines in transactions(log, offset).items():
        texts = [l[3] for l in lines]
        start = lines[0][0] - lines[0][1] / 1000
        if not (frm <= start and lines[-1][0] <= to):
            continue
        # A heartbeat reads its node's report stamps (`heartbeat_node_start`) under its lock.
        if not any("heartbeat_node_start" in t for t in texts):
            continue
        lock = [l for l in lines if l[2] == "execute" and "barrier_token, restore_barrier_active FROM cluster_state WHERE id = 1" in l[3]]
        if not lock or not any(t.strip().upper().startswith("COMMIT") for t in texts):
            if lock:
                others["heartbeat_without_commit_in_log"] += 1
            continue
        end = lines[-1][0]
        spans.append((end - start) * 1000)
        # The row is held only by a read FOR UPDATE (the old heartbeat's, or the new one's second
        # read while the barrier is up); a plain read holds nothing.
        locked = [l for l in lock if "FOR UPDATE" in l[3]]
        holds.append((end - locked[-1][0]) * 1000 if locked else 0.0)
        waits.append(locked[-1][1] if locked else 0.0)
        reads_to_commit.append((end - lock[0][0]) * 1000)
        db_ms.append(sum(l[1] for l in lines))
        stmts.append(sum(l[2] == "execute" or l[2] == "statement" for l in lines))
        firsts.append(start)
        lasts.append(end)
    if not spans:
        return {"heartbeats": 0}
    window = to - frm
    return {
        "heartbeats": len(spans),
        "log_window_secs": round(window, 1),
        "span_ms": {p: pct(spans, p) for p in (50, 90, 99, 100)},
        "cluster_state_row_held_ms": {p: pct(holds, p) for p in (50, 90, 99, 100)},
        "lock_statement_ms": {p: pct(waits, p) for p in (50, 90, 99, 100)},
        "cluster_state_read_to_commit_ms": {p: pct(reads_to_commit, p) for p in (50, 90, 99, 100)},
        "database_ms_per_heartbeat": {p: pct(db_ms, p) for p in (50, 90, 99, 100)},
        "statements_per_heartbeat": {p: pct(stmts, p) for p in (50, 100)},
        "row_held_share_of_time": round(sum(holds) / 1000 / window, 5),
        "mean_span_ms": round(sum(spans) / len(spans), 3),
        "mean_database_ms": round(sum(db_ms) / len(db_ms), 3),
        "mean_statements": round(sum(stmts) / len(stmts), 1),
        **others,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sandboxes", type=int, required=True)
    ap.add_argument("--minutes", type=float, default=14)
    ap.add_argument("--log-at", type=float, default=8, help="minutes into the window")
    ap.add_argument("--log-secs", type=int, default=180)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    began = time.time()
    while True:
        ready, _ = converged(args.sandboxes, began)
        if ready:
            break
        time.sleep(5)

    control, node = pid_of("ortam-control"), pid_of("ortam-node")
    # Read now: the run may end Control before this window ends.
    control_limits = Path(f"/proc/{control}/limits").read_text()
    workdir = Path(args.out).with_suffix(".d")
    workdir.mkdir(parents=True, exist_ok=True)
    pcap = workdir / "s3-heads.pcap"
    bpf = f"tcp dst port {S3_PORT} and (" + " or ".join(
        f"tcp[((tcp[12:1] & 0xf0) >> 2):4] = {hex(v)}" for v in METHODS.values()) + ")"
    tcpdump = subprocess.Popen(["tcpdump", "-i", "lo", "-s", "4096", "-U", "-w", str(pcap), bpf],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # However the sampler ends (an error anywhere, an interrupt), the capture ends with it.
    atexit.register(tcpdump.terminate)
    try:
        time.sleep(1)
        psql("SELECT pg_stat_statements_reset()", db="postgres")
        psql("SELECT pg_stat_reset()")
        t0, wall0 = time.monotonic(), time.time()
        cpu0 = {"control": cpu_secs(control), "node": cpu_secs(node), "postgres": cgroup_cpu_secs("postgresql@16-main")}
        cpu1, cpu1_at = cpu0, 0.0
        pg_log_from = PG_LOG.stat().st_size
    except BaseException:
        tcpdump.terminate()
        raise

    samples = []
    log_on = log_off = None
    end = t0 + args.minutes * 60
    try:
        while time.monotonic() < end:
            now = time.monotonic()
            if log_on is None and now - t0 >= args.log_at * 60:
                # Marked before the change, so that the cleanup below covers an interrupted setup.
                log_on = time.time()
                psql("ALTER SYSTEM SET log_min_duration_statement = 0", db="postgres")
                psql("ALTER SYSTEM SET log_line_prefix = '%m [%p] vx=%v app=%a '", db="postgres")
                psql("SELECT pg_reload_conf()", db="postgres")
            if log_on is not None and log_off is None and time.time() - log_on >= args.log_secs:
                psql("ALTER SYSTEM RESET log_min_duration_statement", db="postgres")
                psql("ALTER SYSTEM RESET log_line_prefix", db="postgres")
                psql("SELECT pg_reload_conf()", db="postgres")
                log_off = time.time()
            try:
                fds = len(os.listdir(f"/proc/{control}/fd"))
                threads = int(re.search(r"Threads:\s+(\d+)", Path(f"/proc/{control}/status").read_text()).group(1))
                # CPU read every second: a process that ends before the window does keeps its last reading.
                cpu1 = {"control": cpu_secs(control), "node": cpu_secs(node), "postgres": cgroup_cpu_secs("postgresql@16-main")}
                cpu1_at = time.monotonic() - t0
                samples.append({"t": round(now - t0, 1), "fds": fds, "threads": threads,
                                "conns": dict(conns(control)), "pg": pg_activity()})
            except Exception as e:  # a sample that failed is left out, and counted
                samples.append({"t": round(now - t0, 1), "error": str(e)})
                # The run ended (Control or the node is gone): so does the window, whose
                # statements and CPU then cover the same time.
                if not (Path(f"/proc/{control}").exists() and Path(f"/proc/{node}").exists()):
                    break
            time.sleep(max(0.0, 1.0 - (time.monotonic() - now)))
    except BaseException:
        tcpdump.terminate()
        raise
    finally:
        # Never left on: it slows every statement.
        if log_off is None and log_on is not None:
            psql("ALTER SYSTEM RESET log_min_duration_statement", db="postgres")
            psql("ALTER SYSTEM RESET log_line_prefix", db="postgres")
            psql("SELECT pg_reload_conf()", db="postgres")
            log_off = time.time()

    secs = time.monotonic() - t0
    # The capture ends whatever the readings below do.
    tcpdump.terminate()
    tcpdump.wait(timeout=30)
    stmts = psql(
        "SELECT json_agg(t) FROM (SELECT calls, round(total_exec_time::numeric, 3) AS total_ms, "
        "round(mean_exec_time::numeric, 4) AS mean_ms, round(max_exec_time::numeric, 3) AS max_ms, rows, "
        "shared_blks_hit, shared_blks_read, regexp_replace(query, '\\s+', ' ', 'g') AS query "
        "FROM pg_stat_statements s JOIN pg_database d ON d.oid = s.dbid "
        f"WHERE d.datname = '{DB}' ORDER BY total_exec_time DESC) t",
        db="postgres",
    )
    tables = psql(
        "SELECT json_agg(t) FROM (SELECT relname, seq_scan, seq_tup_read, idx_scan, n_tup_ins, n_tup_upd, "
        "n_tup_hot_upd, n_tup_del, n_live_tup, n_dead_tup FROM pg_stat_user_tables ORDER BY relname) t"
    )
    dbstat = psql(
        "SELECT row_to_json(t) FROM (SELECT xact_commit, xact_rollback, deadlocks, blks_hit, blks_read, "
        f"tup_returned, tup_fetched, tup_updated FROM pg_stat_database WHERE datname = '{DB}') t"
    )
    _, found = converged(args.sandboxes, began)
    outcomes = collections.Counter(
        a["outcome"] for saves in found.values() for a in saves
        if wall0 <= at(a) <= wall0 + secs
    )
    report = {
        "experiment": "exp47-control-scale-sampler",
        "window_secs": round(secs, 1),
        "cpu_secs": {k: round(cpu1[k] - cpu0[k], 2) for k in cpu0},
        "cpu_window_secs": round(cpu1_at, 1),
        "autosave_outcomes_in_window": dict(outcomes),
        "statements": json.loads(stmts.strip() or "[]"),
        "tables": json.loads(tables.strip() or "[]"),
        "database": json.loads(dbstat.strip() or "{}"),
        "statement_log": {"from": log_on, "to": log_off, "pg_log": str(PG_LOG), "offset": pg_log_from,
                          "heartbeats": heartbeat_spans(PG_LOG, pg_log_from, log_on, log_off) if log_on else None},
        "pcap": str(pcap),
        "samples": samples,
        "control_limits": control_limits,
    }
    Path(args.out).write_text(json.dumps(report, indent=1))
    print(json.dumps({k: report[k] for k in ("window_secs", "cpu_secs", "autosave_outcomes_in_window")}))


if __name__ == "__main__":
    main()
