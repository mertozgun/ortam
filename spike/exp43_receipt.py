#!/usr/bin/env python3
"""exp43 receipt: the rows.jsonl of each session (exp43_run.py) to one JSON document with, per wipe setting, each run's neighbours during
the wipe and their ratio to idle. Idle is the median fsync p99 of the session's idle rows; each row's own 30 s before the wipe is kept
beside it. A setting passes when it has 3 runs or more, each with fsync p99 (unrounded) at most 1.5x idle and the wipe under 300 s.
  exp43_receipt.py <host facts .json> <session>=<rows.jsonl>[,<pilot rows.jsonl>] ... > receipt.json
A pilot's rows are listed apart and not counted."""
import json
import statistics
import sys

LIMIT = 1.5
SERIES = "series_from_wipe_start_s__fsync_p99_ms__write_p99_us__iops"


def key(r):
    a = r["args"]
    if r["kind"] == "wipe":
        return f"wipe cap={a[0] if a[0] != '0' else 'none'} depth={a[1]}" + (f" settle={a[2]}s" if len(a) > 2 and a[2] != "0" else "") + \
            (f", discard in {a[3]} MiB pieces {a[4]} ms apart" if len(a) > 4 and a[3:5] != ["1024", "0"] else "")
    if r["kind"] == "readback_only":
        return f"readback_only cap={a[0] if a[0] != '0' else 'none'} depth={a[1]}"
    if r["kind"] == "zeros":
        return f"zeros at {a[0]} MB/s, read-back cap={a[1]} depth={a[2]}"
    if r["kind"] == "discard_big":
        return f"discard_only of a new {a[0]} GiB volume that holds no data"
    if r["kind"] == "discard_part":
        return f"discard_only after {int(a[0]) * 65536 >> 20} MiB written"
    return r["kind"] + (f" settle={a[0]}s" if a and a[0] != "0" else "") + (f" pieces {a[1]} MiB {a[2]} ms apart" if len(a) > 2 else "")


def session(rows, pilot_rows):
    # a session that settles first (idle rows until three in a row are quiet): the idle rows before the last three of those are the
    # settling, listed apart and not counted as idle
    settling = []
    first = next((i for i, r in enumerate(rows) if r["kind"] != "idle"), len(rows))
    if rows and rows[0]["kind"] == "idle" and first > 3 and rows[0].get("args") == ["60"]:
        settling = [r["idle"] for r in rows[:first - 3]]
        rows = rows[first - 3:]
    # the idle rows between a discard_big and the next measured row ran beside that row's lvremove, which discarded the whole 400 GiB
    # (the host's lvm.conf has issue_discards=1; the first session's commands did not set it to 0, as the node's do): kept apart
    excluded, idle, after_big = [], [], False
    for r in rows:
        if r["kind"] == "idle":
            (excluded if after_big else idle).append(r["idle"])
        else:
            after_big = r["kind"] == "discard_big"
    idle_p99 = statistics.median(x["fsync_p99_ms"] for x in idle)
    groups = {}
    for r in rows:
        if r["kind"] == "idle":
            continue
        win = r["wipe_window"] or r["post"]
        w = r["wipe"]
        groups.setdefault(key(r), []).append({
            "at": r["at"], "ok": r["ok"], "wipe_s": w["wipe_s"], ("zeros_s" if r["kind"] == "zeros" else "discard_s"): w["discard_s"], "flush_s": w["flush_s"], "readback_s": w["readback_s"],
            "discard_mib_per_s": round(20480 / w["discard_s"]) if r["kind"] == "wipe" and w["discard_s"] > 1 else None,
            "bytes_read": w["bytes_read"], "nonzero_bytes": w["nonzero_bytes"], "errors": w["errors"],
            "window": "wipe" if r["wipe_window"] else "post (wipe shorter than 1 s)", "during": win, "pre": r["pre"], "post": r["post"],
            "fsync_p99_x_idle": round(win["fsync_p99_ms"] / idle_p99, 3), "fsync_p99_x_pre": round(win["fsync_p99_ms"] / r["pre"]["fsync_p99_ms"], 3),
            "post_fsync_p99_x_idle": round(r["post"]["fsync_p99_ms"] / idle_p99, 3),
            # bins (5 s, aligned to the neighbours' start, so off the wipe's start by under a second) that begin within the wipe
            "seconds_over_1_5x_idle": 5 * sum(1 for x in r[SERIES] if -2 <= x[0] < max(w["wipe_s"], 5) and x[1] > LIMIT * idle_p99),
            "worst_5s_bin_x_idle": round(max(x[1] for x in r[SERIES] if -2 <= x[0] < max(w["wipe_s"], 5)) / idle_p99, 2),
            SERIES: r[SERIES]})
    summary = {}
    for k, runs in groups.items():
        summary[k] = {"runs": len(runs), "all_ok": all(x["ok"] for x in runs), "wipe_s_max": max(x["wipe_s"] for x in runs),
                      "fsync_p99_x_idle": [x["fsync_p99_x_idle"] for x in runs], "fsync_p99_x_pre": [x["fsync_p99_x_pre"] for x in runs],
                      "post_fsync_p99_x_idle": [x["post_fsync_p99_x_idle"] for x in runs], "seconds_over_1_5x_idle": [x["seconds_over_1_5x_idle"] for x in runs],
                      "worst_5s_bin_x_idle": [x["worst_5s_bin_x_idle"] for x in runs],
                      "write_p99_us": [x["during"]["write_p99_us"] for x in runs], "iops_kept": [x["during"]["iops_kept"] for x in runs],
                      "within_1_5x_idle_every_run": all(x["during"]["fsync_p99_ms"] <= LIMIT * idle_p99 for x in runs), "under_300_s": all(x["wipe_s"] < 300 for x in runs)}
    pilot = []
    for r in pilot_rows:
        pilot.append({"kind": r["kind"], "args": r["args"], "at": r["at"], **({"idle": r["idle"]} if r["kind"] == "idle" else
                     {"pre": r["pre"], "during": r["wipe_window"], "post": r["post"], "wipe_s": r["wipe"]["wipe_s"], "ok": r["ok"]})})
    return {"neighbours_staggered": any(r.get("neighbours_staggered") for r in rows),
            "passes_3_runs_within_1_5x_under_300_s": sorted(k for k, s in summary.items() if s["runs"] >= 3 and s["all_ok"] and s["within_1_5x_idle_every_run"] and s["under_300_s"]),
            "idle": {"rows": idle, "fsync_p99_ms_median": idle_p99, "write_p99_us_median": statistics.median(x["write_p99_us"] for x in idle),
                     "fsync_p99_ms_range": [min(x["fsync_p99_ms"] for x in idle), max(x["fsync_p99_ms"] for x in idle)], "idle_excluded": excluded,
                     "settling_rows_fsync_p99_ms": [x["fsync_p99_ms"] for x in settling],
                     # the same median from only the idle rows between and after the measured rows (no settling row): a second baseline
                     "fsync_p99_ms_median_after_first_measured_row": statistics.median(
                         [r["idle"]["fsync_p99_ms"] for i, r in enumerate(rows) if r["kind"] == "idle" and any(x["kind"] != "idle" for x in rows[:i])] or [idle_p99])},
            "summary": summary, "pilot": pilot, "runs": groups}


def load(p):
    return [json.loads(x) for x in open(p)]


facts = json.load(open(sys.argv[1]))
sessions = {}
for arg in sys.argv[2:]:
    name, paths = arg.split("=", 1)
    rows, *pilot = paths.split(",")
    sessions[name] = session(load(rows), load(pilot[0]) if pilot else [])
print(json.dumps({"experiment": "exp43", **facts, "sessions": sessions}, indent=1))
