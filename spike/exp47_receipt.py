"""Builds docs/evidence/exp47-control-scale-<date>.json from exp47's outputs, copied from the lab
host into one directory, with the code audit and the model written by hand:

  python3 -I spike/exp47_receipt.py <outputs dir> <audit.json> <model.json> <receipt.json>

The outputs: before-sampler.json and after-sampler.json (spike/exp47_control_scale.py; the
before one rebuilt from PostgreSQL's statistics when the sampler lost its end), before-s3.txt
and after-s3.txt (spike/exp47_s3count.py over the sampler's pcap), before-exp40.json and
after-exp40.json (exp40's receipts), before-replay.txt and after-replay.txt (the receipts
spike/exp47_replay.py writes, at its RECEIPT_PATH), after-hb-spans.json (the after window's
heartbeat spans, parsed after the run). The commits, windows and method text are this run's,
written here."""
import json
import re
import sys

lab, audit_path, model_path, out = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]


def load(name):
    t = open(f"{lab}/{name}").read()
    return json.loads(t[t.index("{"):])


def s3(name):
    rows = {}
    for line in open(f"{lab}/{name}"):
        who, method, kind, n = line.split()
        rows[f"{who} {method} {kind}"] = int(n)
    return rows


def statements(r, top=25):
    st = r["statements"]
    secs = r["window_secs"]
    hb = sum(s["calls"] for s in st if "heartbeat_node_start" in s["query"] and "FOR NO KEY UPDATE" in s["query"])
    return {
        "window_secs": secs,
        "heartbeats": hb,
        "calls": sum(s["calls"] for s in st),
        "calls_per_sec": round(sum(s["calls"] for s in st) / secs, 1),
        "execution_ms_per_sec": round(sum(s["total_ms"] for s in st) / secs, 2),
        "top_by_total_time": [{k: s[k] for k in ("calls", "total_ms", "mean_ms", "max_ms", "query")} | {"query": s["query"][:240]} for s in st[:top]],
        "database": r["database"],
    }


def exp40(name):
    d = load(name)
    keys = ["git_commit", "label", "disks", "iops_per_disk", "minutes", "autosave_interval_secs", "autosave_max_per_node", "saves_seen", "outcomes",
            "converged_share", "measured_secs", "changed_bytes", "node_ms", "queued_ms", "pause_ms", "passed", "notes"]
    out = {k: d.get(k) for k in keys}
    # Bytes uploaded per committed save, from the receipt's own list of saves (the whole run).
    up = sorted(x["uploaded_bytes"] for x in d.get("saves", []) if x.get("outcome") == "saved" and "uploaded_bytes" in x)
    if up:
        pick = lambda q: up[max(0, -(-q * len(up) // 100) - 1)]
        out["uploaded_bytes"] = {"saves": len(up), "p10": pick(10), "p50": pick(50), "p90": pick(90), "max": up[-1]}
    return out


def sampler_extra(r):
    samples = [x for x in r.get("samples", []) if "fds" in x]
    if not samples:
        return None
    conns = {}
    for key in ("internal_listener", "public_listener", "postgres", "object_storage", "to_nodes_or_other"):
        vals = [x["conns"].get(key, 0) for x in samples]
        conns[key] = {"max": max(vals), "mean": round(sum(vals) / len(vals), 2)}
    waits = {}
    for x in samples:
        for state, wait, n in x["pg"]:
            waits.setdefault(f"{state}/{wait}", []).append(int(n))
    return {
        "cpu_secs": r.get("cpu_secs"),
        "cpu_window_secs": r.get("cpu_window_secs"),
        "samples": len(samples),
        "control_fds_max": max(x["fds"] for x in samples),
        "control_threads_max": max(x["threads"] for x in samples),
        "control_connections": conns,
        "database_sessions": {k: {"max": max(v), "mean": round(sum(v) / len(samples), 2)} for k, v in sorted(waits.items())},
        "autosave_outcomes_in_window": r.get("autosave_outcomes_in_window"),
        "open_files_limit": [l for l in r.get("control_limits", "").splitlines() if "open files" in l],
    }


def replay(name):
    r = load(name)
    levels = []
    for l in r["levels"]:
        sa = sorted(x["span_ms"] for x in l["start_admission"])
        levels.append({k: l[k] for k in ("nodes", "sandboxes_on_record", "secs", "heartbeats_answered", "heartbeats_per_sec", "answer_ms", "refused",
                                          "refusals", "control_cpu_share", "postgres_cpu_share", "statement_log", "start_ms")}
                      # Reported by the replay since round 8.
                      | {k: l[k] for k in ("control_cpu_share_unlogged", "postgres_cpu_share_unlogged", "answered_by") if k in l}
                      | {"start_admission": {"count": len(sa), "span_ms_p50": sa[(len(sa) - 1) // 2] if sa else None, "span_ms_max": sa[-1] if sa else None}})
    return {k: r[k] for k in ("git_commit", "label", "disks", "iops_per_disk", "recorded", "notes")} | {"levels": levels}


before_s = load("before-sampler.json")
after_s = load("after-sampler.json")
report = {
    "experiment": "exp47-control-scale",
    "date": "2026-12-06",
    "host": "fresh-2 (AMD EPYC 8124P, 32 threads, 124 GiB RAM, NVMe; Control, PostgreSQL 16, RustFS and one node on one host)",
    "question": "How many servers one Control runs, and what limits it first",
    "commits": {"before": "c236a290 (local-disks-final head)", "after": "6ed04526 (exp47-control-scale: heartbeat reads cluster_state without a lock while the barrier is down, two indexes, save loops look at most once a second, upload-check request turns, 16 internal DB connections, LimitNOFILE)"},
    "audit": json.load(open(audit_path)),
    "measured": {
        "load": "exp40 g1: 48 Sandboxes on one server (disks of 10 GiB), guests writing 4 KiB at random at 300 IOPS each over 1 GiB, autosave every 60 s (production default 300 s), 15 minutes; the sampler measured 792.8 s of the before run (rebuilt, see sampler_note) and 720.1 s of the after run, each with 181 s of every statement logged",
        "before": {
            "exp40": exp40("before-exp40.json"),
            "statements": statements(before_s),
            "heartbeat_transactions": before_s["statement_log"]["heartbeats"],
            "control_object_storage_requests": s3("before-s3.txt"),
            "sampler_note": "the sampler lost its end reading (ortam-node ended before the window did), so CPU, connections and descriptors of this run were not recorded; PostgreSQL's statistics were read after the run over the window from the reset to Control's end (792.8 s)",
        },
        "after": {
            "exp40": exp40("after-exp40.json"),
            "statements": statements(after_s),
            "heartbeat_transactions": json.load(open(f"{lab}/after-hb-spans.json")),
            "heartbeat_transactions_note": "parsed after the run from the statement log of the sampler's minutes 8 to 11 (the run's own parser looked for the old FOR UPDATE text); by that parser, cluster_state_row_held_ms and row_held_share_of_time are here the time from the plain read of cluster_state to COMMIT, and lock_statement_ms that read's time: no row is held (the fixed parser reports these as cluster_state_read_to_commit_ms, and zero hold)",
            "control_object_storage_requests": s3("after-s3.txt"),
            "sampler": sampler_extra(after_s),
        },
        "replay": {
            "method": "spike/exp47_replay.py: 48 Sandboxes write on the real node as in exp40; a Control build with a lab-only recorder (applied by spike/exp47_recorder.py to a copy of the tree, never committed) records every heartbeat body for 120 s; the unpatched Control then serves, more node identities are enrolled with node-token and ortam-node join, each gets a copy of the real node's Sandbox and activation rows under new ids, and sends the second half of the recorded heartbeats in order every 3 s over a new mTLS connection, with only the Sandbox ids and the report sequence number changed. Autosave off. Each level: 30 s to settle, then 150 s measured, of which 60 s with every statement logged (log_min_duration_statement = 0, which itself slows every statement), with two Stop and Start probes of real Sandboxes in that minute.",
            "before": replay("before-replay.txt"),
            "after": replay("after-replay.txt"),
        },
    },
    "model": json.load(open(model_path)),
}
text = json.dumps(report, indent=2) + "\n"
text = re.sub(r"/Users/[^/\s\"]+", "/Users/<user>", text)
open(out, "w").write(text)
print("written", out, len(text))
