"""exp47 replay: one Control under the heartbeats of many servers, from recorded traffic.

The real node runs `--disks` Sandboxes whose guests write at `--iops`, as in exp40 `g1`. For
`--record-secs` Control runs a lab-only build that writes every heartbeat it receives (headers
and body, as received) to a directory (`--recorder-bin`, built from the tree with
`exp47_recorder.py` applied; never committed). Then the unpatched Control serves again, and more
node identities are enrolled the way an operator enrolls a server (`node-token`, `ortam-node
join`). Each one gets a copy of the real node's Sandboxes in the database (the same rows under
new ids, on that node) and sends the recorded heartbeats, in their recorded order, every 3 s, over
a new mutual-TLS connection each time, as the node does. Only what makes the report that node's
is changed: the Sandbox ids (to its copies) and the report's sequence number (which Control
requires to grow).

At each level of `--levels` (node identities in all, the real one included) it measures for
`--level-secs`: each heartbeat's answer time and status, Control's and PostgreSQL's CPU, every
statement PostgreSQL ran for `--log-secs` (the heartbeat transactions' spans and how long each held
`cluster_state`), and `--probes` Stop + Start of real Sandboxes (the Start's admission
transaction locks every node row and reads every open activation).

Autosave is off on this Control (`--autosave-interval-secs 0`): the copies' servers do not exist,
and the cost of a save is exp47's measurement, not this one's.

  python3 spike/exp47_replay.py --git-commit <sha> --recorder-bin /srv/exp47-rec/ortam-control \
      --pool-device /dev/nvme1n1p3 --disk-gib 10 --vcpus-per-thread 3 --disks 48 --levels 1,17,33,50,75
"""

import argparse
import collections
import concurrent.futures
import datetime
import http.client
import json
import shutil
import ssl
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import exp14_vertical_slice_2node as slice  # noqa: E402
from exp40_disks import start_writer  # noqa: E402
from exp47_control_scale import PG_LOG, cgroup_cpu_secs, cpu_secs, heartbeat_spans, pct, pid_of, psql, transactions  # noqa: E402
from lab_stack import API, INTERNAL_ADDR, STATE_ROOT, Stack, http_json, run_cmd  # noqa: E402

HEARTBEAT = "/internal/v1/nodes/heartbeat"
NS = uuid.UUID("6f1c0b2e-7a51-4c55-9d1e-2a4b8f0e4747")


def sandbox_ids(body):
    ids = {a["sandbox_id"] for a in body.get("activations", [])}
    ids |= {c["sandbox_id"] for c in body.get("cached_sandboxes", [])}
    ids |= {q["sandbox_id"] for q in body.get("quarantined_disks", []) if q["sandbox_id"] != str(uuid.UUID(int=0))}
    ids |= set((body.get("journal_ended_pairs") or {}).keys())
    return ids


def copy_id(node, sid):
    return str(uuid.uuid5(NS, f"{node}:{sid}"))


def enroll(control_cli, node, port):
    ndir = STATE_ROOT / "exp47" / node
    shutil.rmtree(ndir, ignore_errors=True)
    slice.enroll_node(control_cli, node, ndir, port, port + 10000)
    return ndir / "identity"


def snapshot_rows(ids):
    """The real node's Sandbox rows and open activation rows as they are while the reports are
    recorded: the copies are made from these, so that a copy matches the reports it is sent
    whatever the Start probes changed on the real Sandboxes since."""
    listed = ",".join(f"'{sid}'::uuid" for sid in ids)
    return psql(
        "SELECT json_build_object("
        f"'sandboxes', (SELECT json_agg(to_jsonb(s)) FROM sandboxes s WHERE s.id IN ({listed})),"
        f"'activations', (SELECT json_agg(to_jsonb(a)) FROM activations a WHERE a.sandbox_id IN ({listed}) AND a.ended_at IS NULL))"
    ).strip()


def copy_rows(node, ids, snapshot):
    """The snapshot's Sandboxes and open activations, under new ids, on `node`."""
    pairs = ",".join(f"('{sid}'::uuid, '{copy_id(node, sid)}'::uuid)" for sid in ids)
    assert "$snap$" not in snapshot
    psql(
        f"""BEGIN;
        INSERT INTO sandboxes
        SELECT (jsonb_populate_record(NULL::sandboxes, r || jsonb_build_object(
            'id', m.new, 'node_id', '{node}', 'name', (r->>'name') || '-{node}'))).*
        FROM jsonb_array_elements(($snap${snapshot}$snap$::jsonb)->'sandboxes') r
        JOIN (VALUES {pairs}) AS m(old, new) ON m.old = (r->>'id')::uuid;
        INSERT INTO activations
        SELECT (jsonb_populate_record(NULL::activations, r || jsonb_build_object(
            'sandbox_id', m.new, 'node_id', '{node}'))).*
        FROM jsonb_array_elements(($snap${snapshot}$snap$::jsonb)->'activations') r
        JOIN (VALUES {pairs}) AS m(old, new) ON m.old = (r->>'sandbox_id')::uuid;
        COMMIT;"""
    )


class Sender(threading.Thread):
    """One node identity sending recorded heartbeats every 3 s."""

    def __init__(self, node, identity, recorded, offset, phase, stop, results):
        super().__init__(daemon=True)
        self.node, self.recorded, self.offset, self.phase = node, recorded, offset, phase
        self.stop, self.results, self.seq = stop, results, 1
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(identity / "ca.pem"))
        ctx.check_hostname = False
        ctx.load_cert_chain(str(identity / "identity.pem"))
        self.ctx = ctx
        self.ids = sorted(set().union(*(sandbox_ids(json.loads(b)) for _, b in recorded)))

    def body(self, raw):
        text = raw.decode()
        for sid in self.ids:
            text = text.replace(sid, copy_id(self.node, sid))
        body = json.loads(text)
        body["space_stamp"]["seq"] = self.seq
        self.seq += 1
        return json.dumps(body).encode()

    def run(self):
        time.sleep(self.phase)
        n = self.offset
        while not self.stop.is_set():
            began = time.monotonic()
            headers, raw = self.recorded[n % len(self.recorded)]
            n += 1
            data = self.body(raw)
            host, port = INTERNAL_ADDR.rsplit(":", 1)
            conn = http.client.HTTPSConnection(host, int(port), context=self.ctx, timeout=60)
            sent = time.monotonic()
            try:
                hdrs = {k: v for k, v in headers if k.lower() not in ("host", "content-length", "connection", "transfer-encoding")}
                conn.request("POST", HEARTBEAT, body=data, headers=hdrs)
                resp = conn.getresponse()
                answer = resp.read()
                status = resp.status
                if status != 200:
                    self.results.append((time.time(), self.node, status, (time.monotonic() - sent) * 1000, answer[:300].decode(errors="replace")))
                else:
                    self.results.append((time.time(), self.node, status, (time.monotonic() - sent) * 1000, None))
            except Exception as e:
                self.results.append((time.time(), self.node, -1, (time.monotonic() - sent) * 1000, str(e)[:300]))
            finally:
                conn.close()
            self.stop.wait(max(0.0, 3.0 - (time.monotonic() - began)))


def statement_log(on):
    if on:
        psql("ALTER SYSTEM SET log_min_duration_statement = 0", db="postgres")
        psql("ALTER SYSTEM SET log_line_prefix = '%m [%p] vx=%v app=%a '", db="postgres")
    else:
        psql("ALTER SYSTEM RESET log_min_duration_statement", db="postgres")
        psql("ALTER SYSTEM RESET log_line_prefix", db="postgres")
    psql("SELECT pg_reload_conf()", db="postgres")


def start_spans(offset, frm, to):
    """The Start admission transactions (the ones that lock every node row) in the log."""
    spans = []
    for lines in transactions(PG_LOG, offset).values():
        if not any("FROM nodes" in l[3] and "ORDER BY id ASC" in l[3] and "FOR NO KEY UPDATE" in l[3] and "total_vcpus" in l[3] for l in lines):
            continue
        start = lines[0][0] - lines[0][1] / 1000
        if frm <= start <= to:
            if not lines[-1][3].strip().upper().startswith("COMMIT"):
                continue
            statements = sum(l[2] in ("execute", "statement") for l in lines)
            spans.append({"span_ms": round((lines[-1][0] - start) * 1000, 3), "database_ms": round(sum(l[1] for l in lines), 3), "statements": statements})
    return spans


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--git-commit", required=True)
    ap.add_argument("--recorder-bin", required=True)
    ap.add_argument("--disks", type=int, default=48)
    ap.add_argument("--iops", type=int, default=300)
    ap.add_argument("--region-mib", type=int, default=1024)
    ap.add_argument("--record-secs", type=int, default=120)
    ap.add_argument("--levels", default="1,17,33,50,75")
    ap.add_argument("--level-secs", type=int, default=150)
    ap.add_argument("--log-secs", type=int, default=60)
    ap.add_argument("--probes", type=int, default=2)
    ap.add_argument("--pool-device")
    ap.add_argument("--disk-gib", type=int)
    ap.add_argument("--vcpus-per-thread", type=float)
    ap.add_argument("--label", default="")
    ap.add_argument("--note", action="append", default=[])
    args = ap.parse_args()
    levels = [int(x) for x in args.levels.split(",")]

    control_args = ["--autosave-interval-secs", "0"]
    if args.vcpus_per_thread:
        control_args += ["--vcpus-per-thread", str(args.vcpus_per_thread)]
    if args.disk_gib:
        control_args += ["--default-disk-gib", str(args.disk_gib)]
    report = {"experiment": "exp47-replay", "git_commit": args.git_commit, "label": args.label, "notes": args.note,
              "disks": args.disks, "iops_per_disk": args.iops, "levels": []}
    with Stack(args.git_commit, most_running=args.disks + 1, control_args=control_args, pool_devices=[args.pool_device] if args.pool_device else ()) as stack:
        sandboxes = [stack.create(f"r-{i}") for i in range(args.disks)]
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            list(pool.map(stack.start, sandboxes))
            list(pool.map(lambda s: start_writer(stack, s, args.iops, 6 * 3600, args.region_mib), sandboxes))

        # Recording: the lab-only build serves for --record-secs.
        record_dir = STATE_ROOT / "exp47-recorded"
        shutil.rmtree(record_dir, ignore_errors=True)
        record_dir.mkdir(parents=True)
        stack.procs["control"].kill()
        stack.procs["control"].wait()
        log = open(STATE_ROOT / "control.log", "ab")
        import os
        stack.procs["control"] = subprocess.Popen(
            [args.recorder_bin, *stack.control_cli[1:], "--listen", "127.0.0.1:8080", "--internal-listen", INTERNAL_ADDR,
             "--gc-interval-secs", "0", *stack.control_args],
            stdout=log, stderr=log, env={**os.environ, "ORTAM_LAB_RECORD_DIR": str(record_dir)},
        )
        slice.wait_http(f"{API}/health", timeout=20.0)
        time.sleep(args.record_secs)
        stack.procs["control"].kill()
        stack.procs["control"].wait()
        stack.spawn_control()
        files = sorted(record_dir.glob("*.body.json"))
        # The first reports after a Control restart can carry what the restart changed: the steady
        # ones are the second half.
        recorded = [(json.loads(f.with_name(f.name.replace(".body.", ".headers.")).read_text()), f.read_bytes())
                    for f in files[len(files) // 2:]]
        assert recorded, "no heartbeat was recorded"
        bodies = [json.loads(b) for _, b in recorded]
        report["recorded"] = {
            "heartbeats": len(files), "used": len(recorded),
            "body_bytes": {p: pct([len(b) for _, b in recorded], p) for p in (50, 100)},
            "activations": {p: pct([len(b["activations"]) for b in bodies], p) for p in (50, 100)},
            "cached_disks": {p: pct([len(b["cached_sandboxes"]) for b in bodies], p) for p in (50, 100)},
        }
        ids = sorted(set().union(*(sandbox_ids(b) for b in bodies)))
        # Taken before any Start probe: a probe raises its Sandbox's generation, and a copy made
        # from the live row would no longer match the recorded reports (Control would answer
        # them as stale VMs, more cheaply).
        snapshot = snapshot_rows(ids)

        stop = threading.Event()
        results = []
        senders = []
        enrolled = 1
        control_pid = pid_of("ortam-control")
        for level in levels:
            while enrolled < level:
                node = f"synth-{enrolled:03d}"
                identity = enroll(stack.control_cli, node, 20000 + enrolled)
                copy_rows(node, ids, snapshot)
                sender = Sender(node, identity, recorded, enrolled, (enrolled * 0.37) % 3.0, stop, results)
                sender.start()
                senders.append(sender)
                enrolled += 1
            time.sleep(30)
            frm = time.time()
            cpu0 = (cpu_secs(control_pid), cgroup_cpu_secs("postgresql@16-main"))
            offset = PG_LOG.stat().st_size
            try:
                # Set inside the guarded block: an interrupt during the setup resets it too.
                statement_log(True)
                log_on = time.time()
                # Stop and Start real Sandboxes while the log runs: their admission transactions.
                probes = []
                for s in sandboxes[: args.probes]:
                    stack.stop(s)
                    began = time.monotonic()
                    # On the real node: the copies' servers do not exist, and a Start sent to one is
                    # taken back and tried on the next, which would count several admissions.
                    status, body = http_json("POST", f"{API}/v1/sandboxes/{s}/start", {"preferred_node_id": "node-1"}, timeout=300)
                    assert status == 200, (status, body)
                    probes.append(round((time.monotonic() - began) * 1000, 1))
                time.sleep(max(0.0, args.log_secs - (time.time() - log_on)))
            finally:
                # Never left on: it slows every statement.
                statement_log(False)
            log_off = time.time()
            cpu_mid = (cpu_secs(control_pid), cgroup_cpu_secs("postgresql@16-main"))
            time.sleep(max(0.0, args.level_secs - (time.time() - frm)))
            to = time.time()
            cpu1 = (cpu_secs(control_pid), cgroup_cpu_secs("postgresql@16-main"))
            window = [r for r in results if frm <= r[0] <= to]
            ok = [r[3] for r in window if r[2] == 200]
            refused = collections.Counter(r[2] for r in window if r[2] != 200)
            errors = collections.Counter((r[2], (r[4] or "")[:120]) for r in window if r[2] != 200)
            entry = {
                "nodes": level,
                "sandboxes_on_record": level * len(ids),
                "secs": round(to - frm, 1),
                "heartbeats_answered": len(ok),
                "heartbeats_per_sec": round(len(ok) / (to - frm), 2),
                "answer_ms": {p: pct(ok, p) for p in (50, 90, 99, 100)},
                "refused": {str(k): v for k, v in refused.items()},
                "refusals": [{"status": k[0], "error": k[1], "count": v} for k, v in errors.most_common(5)],
                "control_cpu_share": round((cpu1[0] - cpu0[0]) / (to - frm), 4),
                "postgres_cpu_share": round((cpu1[1] - cpu0[1]) / (to - frm), 4),
                # The part of the level without statement logging, which slows every statement.
                "control_cpu_share_unlogged": round((cpu1[0] - cpu_mid[0]) / (to - log_off), 4) if to - log_off >= 30 else None,
                "postgres_cpu_share_unlogged": round((cpu1[1] - cpu_mid[1]) / (to - log_off), 4) if to - log_off >= 30 else None,
                "answered_by": "the copies only: the real node's own heartbeats (one every 3 s) are not counted",
                "statement_log": heartbeat_spans(PG_LOG, offset, log_on, log_off),
                "start_admission": start_spans(offset, log_on, log_off),
                "start_ms": probes,
            }
            report["levels"].append(entry)
            print(json.dumps(entry), flush=True)
        stop.set()
        for s in senders:
            s.join(timeout=70)
    out = Path(f"/root/exp47-replay-{args.git_commit[:8]}-{args.label}.json")
    out.write_text(json.dumps(report, indent=2) + "\n")
    print(f"RECEIPT_PATH={out}", flush=True)


if __name__ == "__main__":
    main()
