"""The receipt of exp33 from the directory that exp33_real_use.py wrote: python3 spike/exp33_summary.py <out> <receipt.json>"""

import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

MIB = 1 << 20
BUSY = {"cpu_ms": 3000, "net_bytes": 256, "disk_read_bytes": 4 * MIB, "disk_written_bytes": MIB}
# What object storage over such a link carries, after protocol overhead.
LINKS = {"100_mbit": 11.5e6, "1_gbit": 115e6}
NODE_DEADLINE_S = 540


def lines(path):
    """The whole lines of a JSON-lines file (the last one may be cut)."""
    out = []
    if path.exists():
        for line in path.read_text(errors="replace").splitlines():
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


def quantile(values, q):
    values = sorted(values)
    if not values:
        return None
    at = q * (len(values) - 1)
    low = int(at)
    high = min(low + 1, len(values) - 1)
    return values[low] + (values[high] - values[low]) * (at - low)


def spread(values, digits=1):
    if not values:
        return None
    return {"n": len(values), "median": round(quantile(values, 0.5), digits), "p90": round(quantile(values, 0.9), digits), "max": round(max(values), digits)}


def minutes(host, start, end, busy=BUSY):
    """What the VM did in every minute, as Control would be told: the sums over the last 60 s, every 10 s."""
    out = []
    for i, now in enumerate(host):
        j = i
        while j > 0 and now["t"] - host[j]["t"] < 55:
            j -= 1
        then = host[j]
        span = now["t"] - then["t"]
        if span < 55 or then["t"] < start or now["t"] > end:
            continue
        did = {
            "cpu_ms": (now["cpu_usec"] - then["cpu_usec"]) / 1000,
            "net_bytes": now["rx_bytes"] + now["tx_bytes"] - then["rx_bytes"] - then["tx_bytes"],
            "disk_read_bytes": now["disk_read_bytes"] - then["disk_read_bytes"],
            "disk_written_bytes": now["disk_written_bytes"] - then["disk_written_bytes"],
        }
        did = {k: v * 60 / span for k, v in did.items()}
        out.append((now["t"], did, [k for k, most in busy.items() if did[k] > most]))
    return out


def longest_quiet(mins):
    longest = since = 0
    for t, _, busy in mins:
        if busy:
            since = 0
        else:
            since = since or t
            longest = max(longest, t - since)
    return round(longest)


def idle_view(host, start, end):
    mins = minutes(host, start, end)
    if not mins:
        return None
    why = defaultdict(int)
    for _, _, busy in mins:
        for k in busy:
            why[k] += 1
    return {
        "seconds": round(end - start),
        "readings": len(mins),
        "busy_share": round(sum(1 for m in mins if m[2]) / len(mins), 3),
        "busy_by": {k: round(n / len(mins), 3) for k, n in sorted(why.items())},
        "longest_quiet_s": longest_quiet(mins),
        "per_minute": {k: spread([m[1][k] for m in mins[::6]]) for k in BUSY},
    }


# Other limits than today's, tried on the same minutes: (CPU ms, network bytes) in a minute.
OTHER_LIMITS = {"cpu_3s_net_256": (3000, 256), "cpu_6s_net_256": (6000, 256), "cpu_10s_net_256": (10000, 256), "cpu_6s_net_4k": (6000, 4096)}


def other_limits(host, start, end):
    out = {}
    for name, (cpu, net) in OTHER_LIMITS.items():
        mins = minutes(host, start, end, {**BUSY, "cpu_ms": cpu, "net_bytes": net})
        if mins:
            out[name] = {"busy_share": round(sum(1 for m in mins if m[2]) / len(mins), 3), "longest_quiet_s": longest_quiet(mins)}
    return out


def save_replay(saves, bytes_per_s):
    """The autosaves the product made (the bytes it uploaded for each, its compaction included),
    replayed over a link of the given speed, one save at a time. A save still uploading when the next
    is due is followed by it at once, which then uploads what all the windows begun since the last
    one's capture uploaded: an upper bound, because a block written in two windows counts twice."""
    windows, last = [], None
    for s in saves:
        if s["outcome"] not in ("saved", "unchanged"):
            continue
        at = datetime.fromisoformat(s["captured_at"].split(".")[0].rstrip("Z") + "+00:00").timestamp()
        windows.append((last if last is not None else at - 300, at, s["uploaded_bytes"]))
        last = at
    if not windows:
        return None
    now, done, uploads, ages = windows[0][1], 0, [], []
    while done < len(windows):
        begun = done
        while begun < len(windows) and windows[begun][0] < now:
            begun += 1
        begun = max(begun, done + 1)
        took = sum(w[2] for w in windows[done:begun]) / bytes_per_s
        uploads.append(took)
        ages.append(now + took - windows[done][0])
        done = begun
        now = max(now + took, windows[done][1]) if done < len(windows) else now
    return {"uploads_s": spread(uploads), "oldest_unsaved_s": spread(ages, 0), "uploads_over_540_s": sum(1 for u in uploads if u > NODE_DEADLINE_S)}


# What a run must have done to count for its workload: steps that succeeded at least once.
CLAIMS = {
    "agent": ["npm_ci", "cargo_test", "ts_build", "pip_install", "py_tests", "go_build", "git_gc"],
    "both": ["npm_ci", "cargo_test", "ts_build", "pip_install", "py_tests", "go_build", "claude_install"],
    "vscode": ["npm_ci", "pip_install", "get_rust"],
    "docker": ["compose_up", "pgbench_init", "docker_build_web", "docker_build_api", "docker_build_tool", "pgbench", "redis_bench"],
    "kernel": ["kernel_build", "kernel_again"],
    "llvm": ["llvm_build", "llvm_again"],
    "browser": ["playwright_install", "playwright_test"],
    "apt": ["apt_upgrade", "apt_install", "apt_autoremove"],
    "idle": [],
}


def claims(out, workload):
    """What is missing of what the run claims to have done."""
    missing = [s for s in CLAIMS[workload] if out["steps"].get(s, {"n": 0, "failed": 0})["n"] <= out["steps"].get(s, {"failed": 0})["failed"]]
    if workload in ("vscode", "both"):
        if out.get("vscode", {}).get("definitions_found", 0) == 0:
            missing.append("a definition found")
        servers = out.get("programs_most_rss_mib_all", {})
        missing += [f"{s} running" for s in (("rust-analyzer", "pylance", "tsserver", "extensionHost") if workload == "vscode" else ("tsserver", "pylance", "extensionHost")) if s not in servers]
    return missing


def one(run_dir):
    result = json.loads((run_dir / "result.json").read_text())
    host, guest = lines(run_dir / "host.jsonl"), lines(run_dir / "guest.jsonl")
    ticks, saves, control = lines(run_dir / "ticks.jsonl"), lines(run_dir / "saves.jsonl"), lines(run_dir / "control.jsonl")
    at = {e["what"]: e["t"] for e in result["events"]}
    if "work" not in at or not host:
        return {"run": result["run"], "workload": result["workload"], "size": result["size"], "failures": [e for e in result["events"] if "failed" in e["what"]], "no_data": True}
    began = at["work"]
    over = at.get("work over", host[-1]["t"])
    out = {"run": result["run"], "workload": result["workload"], "size": result["size"], "size_seen": result.get("size_seen")}
    out["failures"] = [e for e in result["events"] if "failed" in e["what"]]
    out["minutes_of_work"] = round((over - began) / 60, 1)

    good = [t for t in ticks if t.get("dropped") == 0]
    out["ticks"] = {"n": len(ticks), "with_drops": sum(1 for t in ticks if t.get("dropped")), "not_read": sum(1 for t in ticks if "failed" in t)}
    ticks = [t for t in ticks if "failed" not in t]
    over_ns = next((e["ns"] for e in result["events"] if e["what"] == "work over"), 1 << 62)
    work_ticks = [t for t in good if t["at_ns"] <= over_ns]
    idle_ticks = [t for t in good if t["from_ns"] >= over_ns]
    for name, some in (("work", work_ticks), ("left_alone", idle_ticks)):
        if not some:
            continue
        per = {g: {"touched_mib": spread([t["stored"][g]["blocks"] * int(g[:-1]) / 1024 for t in some]),
                   "stored_mib": spread([t["stored"][g]["stored_bytes"] / MIB for t in some])} for g in ("64k", "256k", "1024k")}
        total = {g: sum(t["stored"][g]["stored_bytes"] for t in some) for g in per}
        raw = {g: sum(t["stored"][g]["raw_bytes"] for t in some) for g in per}
        ratios = [t["stored"]["1024k"]["raw_bytes"] / t["stored"]["1024k"]["stored_bytes"] for t in some if t["stored"]["1024k"]["stored_bytes"]]
        out[f"changed_per_5_min_{name}"] = {
            "zstd_ratio_1024k_per_save": {"median": round(quantile(ratios, 0.5), 2), "least": round(min(ratios), 2)} if ratios else None,
            "written_mib": spread([t["written_bytes"] / MIB for t in some]),
            "touched_4k_mib": spread([t["touched_4k_bytes"] / MIB for t in some]),
            **per,
            "stored_mib_in_all": {g: round(b / MIB, 1) for g, b in total.items()},
            "zstd_ratio": {g: round(raw[g] / total[g], 2) if total[g] else None for g in per},
            "upload_vs_64k": {g: round(total[g] / total["64k"], 2) if total["64k"] else None for g in per},
            "product_changed_over_touched_1m": round(sum(t["product_changed_bytes"] for t in some if t["incremental"]) / max(1, sum(t["stored"]["1024k"]["blocks"] for t in some if t["incremental"]) * MIB), 3),
            "product_uploaded_over_stored_1m": round(sum(t["product_uploaded_bytes"] for t in some if t["incremental"]) / max(1, sum(t["stored"]["1024k"]["stored_bytes"] for t in some if t["incremental"])), 3),
        }
    out["tick_series"] = [{"min": round((t["t"] - began) / 60, 1), "window_s": round((t["at_ns"] - t["from_ns"]) / 1e9), "product_changed_mib": round(t["product_changed_bytes"] / MIB, 1), "product_uploaded_mib": round(t["product_uploaded_bytes"] / MIB, 1), "written_mib": round(t["written_bytes"] / MIB, 1), "dropped": t["dropped"],
                           "touched_mib": {g: round(v["blocks"] * int(g[:-1]) / 1024, 1) for g, v in t["stored"].items()},
                           "stored_mib": {g: round(v["stored_bytes"] / MIB, 1) for g, v in t["stored"].items()}} for t in ticks]
    if good:
        out["tracer_cpu_percent_of_a_thread"] = round(100 * ticks[-1]["tracer_cpu_s"] / max(1, (ticks[-1]["t"] - began)), 2)

    saved = [s for s in saves if s["outcome"] == "saved"]
    out["product_saves"] = {
        "outcomes": {o: sum(1 for s in saves if s["outcome"] == o) for o in {s["outcome"] for s in saves}},
        "changed_mib": spread([s["changed_bytes"] / MIB for s in saved]), "uploaded_mib": spread([s["uploaded_bytes"] / MIB for s in saved]),
        "total_changed_mib": round(sum(s["changed_bytes"] for s in saved) / MIB, 1), "total_uploaded_mib": round(sum(s["uploaded_bytes"] for s in saved) / MIB, 1),
        "pause_ms": spread([s["pause_ms"] for s in saved]), "upload_ms": spread([s["upload_ms"] for s in saved]),
        "uploaded_mib_with_unchanged": {"work": spread([s.get("uploaded_bytes", 0) / MIB for s in saves if s["outcome"] in ("saved", "unchanged") and s["t"] <= over + 60]),
                                        "left_alone": spread([s.get("uploaded_bytes", 0) / MIB for s in saves if s["outcome"] in ("saved", "unchanged") and s["t"] > over + 320])},
        "save_behind_minutes": sum(1 for c in control if c.get("save_behind")),
    }

    size = result["size"]["disk_gib"] << 30
    logs = (run_dir / "logs.txt").read_text(errors="replace") if (run_dir / "logs.txt").exists() else ""
    mapped = [t["mapped_percent"] * size / 100 for t in ticks]
    out["disk_gib"] = {
        "fs_used_fresh": round(result["size_seen"]["fs_used_fresh"] / 2**30, 2),
        "fs_used_peak": round(max(g["fs_used"] for g in guest) / 2**30, 2) if guest else None,
        "fs_used_end": round(guest[-1]["fs_used"] / 2**30, 2) if guest else None,
        "fs_size": round(guest[-1]["fs_size"] / 2**30, 2) if guest else None,
        "least_available_to_users": round(min(g["fs_avail"] for g in guest) / 2**30, 2) if guest else None,
        "least_free_inodes": min(g["inodes_free"] for g in guest) if guest else None,
        "no_space_left_in_logs": logs.count("No space left on device") + logs.count("ENOSPC"),
        "real_blocks_peak": round(max(mapped) / 2**30, 2) if mapped else None,
        "real_blocks_end": round(mapped[-1] / 2**30, 2) if mapped else None,
    }
    for disk in [result["disk"]] if "disk" in result else []:
        per = disk["at"]["1024k"]
        stored, live = per["differs_from_base"]["stored_bytes"], per["without_free_blocks"]["stored_bytes"]
        out["disk_content"] = {
            "fsck_rc": disk["fsck_rc"],
            "stored_mib": {g: round(v["differs_from_base"]["stored_bytes"] / MIB, 1) for g, v in disk["at"].items()},
            "stored_mib_without_free_blocks": {g: round(v["without_free_blocks"]["stored_bytes"] / MIB, 1) for g, v in disk["at"].items()},
            "deleted_share_of_stored_bytes": round(1 - live / stored, 3) if stored else None,
            "deleted_share_of_written_blocks": round(per["free_but_written_bytes"] / max(1, per["free_but_written_bytes"] + per["live_changed_bytes"]), 3),
            "slots_1mib": per["differs_from_base"]["blocks"], "zstd_ratio_whole_disk": round(per["differs_from_base"]["raw_bytes"] / max(1, stored), 2),
        }

    work_guest = [g for g in guest if g["t"] <= over + 5]
    used = lambda g: (g["mem_kib"]["MemTotal"] - g["mem_kib"]["MemAvailable"]) / 1024
    if work_guest:
        first, last = work_guest[0], work_guest[-1]
        full = [(b["psi_us"]["memory"]["full"] - a["psi_us"]["memory"]["full"]) / 1e6 / max(1, b["t"] - a["t"]) for a, b in zip(work_guest[::6], work_guest[6::6])]
        out["memory_mib"] = {
            "total": round(first["mem_kib"]["MemTotal"] / 1024), "used": spread([used(g) for g in work_guest]),
            "least_available": round(min(g["mem_kib"]["MemAvailable"] for g in work_guest) / 1024),
            "used_at_end_of_work": round(used(last)), "used_at_end_of_idle": round(used(guest[-1])) if "idle over" in at else None,
            "some_stalled_share_of_minutes": spread([(b["psi_us"]["memory"]["some"] - a["psi_us"]["memory"]["some"]) / 1e6 / max(1, b["t"] - a["t"]) for a, b in zip(work_guest[::6], work_guest[6::6])], 3),
            "major_faults": last["vm"]["pgmajfault"] - first["vm"]["pgmajfault"], "shmem_max": round(max(g["mem_kib"]["Shmem"] for g in work_guest) / 1024),
            "anon_max": round(max(g["mem_kib"]["AnonPages"] for g in work_guest) / 1024),
            "oom_kills": guest[-1]["vm"]["oom_kill"] - first["vm"]["oom_kill"], "swap_devices": result["size_seen"]["swap_devices"],
            "stalled_on_memory_share_of_minutes": spread(full, 3),
            "minutes_stalled_over_10_percent": sum(1 for f in full if f > 0.1),
            "refaulted_file_mib": round((last["vm"]["workingset_refault_file"] - first["vm"]["workingset_refault_file"]) * 4 / 1024),
            "cgroup_peak": round(max(h["mem_peak"] for h in host) / MIB), "cgroup_end": round(host[-1]["mem_current"] / MIB), "cgroup_max": int(result["size_seen"]["unit_memory_max"]) // MIB,
        }
        most = defaultdict(int)
        for g in guest:
            for program, mib in g.get("programs_mib", []):
                most[program] = max(most[program], mib)
        out["programs_most_rss_mib_all"] = dict(sorted(most.items(), key=lambda kv: -kv[1])[:30])

    per_minute = [(a, b) for a, b in zip(host[::6], host[6::6]) if a["t"] >= began and b["t"] <= over]
    vcpu = [(b["cpu_usec"] - a["cpu_usec"]) / 1e6 / (b["t"] - a["t"]) for a, b in per_minute]
    out["busy_vcpu_per_minute"] = {**(spread(vcpu, 2) or {}), "share_of_minutes_under_0_05": round(sum(1 for v in vcpu if v < 0.05) / max(1, len(vcpu)), 3)}
    out["cpu_minute_series"] = [round(v, 2) for v in vcpu]
    # The first two minutes of a fresh boot are the boot.
    out["idle_signals"] = {"work": idle_view(host, began + (120 if result["workload"] == "idle" else 0), over)}
    looking = next((v["t"] for v in lines(run_dir / "vscode.jsonl") if v.get("action") == "looking"), None)
    closed = at.get("vscode closed")
    if looking and closed:
        # The first minute still writes what was typed last.
        out["idle_signals"]["vscode_open_untouched"] = idle_view(host, looking + 60, closed - 5)
    out["idle_other_limits"] = {"work": other_limits(host, began + (120 if result["workload"] == "idle" else 0), over)}
    if looking and closed:
        out["idle_other_limits"]["vscode_open_untouched"] = other_limits(host, looking + 60, closed - 5)
    if "left alone" in at:
        out["idle_other_limits"]["left_alone"] = other_limits(host, at["left alone"], at.get("idle over", at.get("stopped by idle auto-stop", host[-1]["t"])))
        out["idle_signals"]["left_alone"] = idle_view(host, at["left alone"], at.get("idle over", at.get("stopped by idle auto-stop", host[-1]["t"])))
        out["idle_stop"] = [{"after_s": round(e["t"] - at["left alone"]), "reason": e.get("reason")} for e in result["events"] if e["what"] == "stopped by idle auto-stop"]
        alone = [c for c in control if at["left alone"] + 5 < c["t"] <= at.get("idle over", at.get("stopped by idle auto-stop", 1e12)) - 5]
        out["control_believed"] = {"longest_since_use_s": max((c["since_use_s"] for c in alone), default=None), "ssh_seen": any(c["ssh"] for c in alone)}
    alone = [c for c in control if began <= c["t"] <= over]
    out["control_believed_during_work"] = {"longest_since_use_s": max((c["since_use_s"] for c in alone), default=None)}

    rates = result.get("rates")
    if rates and rates.get("writes"):
        out["write_rate"] = {span: {"mib_per_s": round(v["bytes_per_s"] / MIB, 1), "writes_per_s": v["writes_per_s"]} for span, v in rates["most_in"].items()}
        out["most_touched_in_300s_mib"] = {g: round(b / MIB) for g, b in rates["most_touched_in_300s_bytes"].items()}
        out["written_gib"] = round(rates["written_bytes"] / 2**30, 2)
        out["ever_touched_gib"] = {g: round(b / 2**30, 2) for g, b in rates["ever_touched_bytes"].items()}
        out["trace_vs_disk_counter"] = round(rates["written_bytes"] / max(1, result["disk_counter_written_bytes"]), 4)
    out["precopy_past_the_trace"] = sum(1 for p in result.get("precopy", []) for s in p["saves"] if s["past_the_trace"])
    precopy = [{**p, "saves": [s for s in p["saves"] if not s["past_the_trace"]]} for p in result.get("precopy", [])]
    out["precopy"] = [{"mib_per_s": p["mib_per_s"], "copy_ms": spread([s["copy_ms"] for s in p["saves"]]), "rounds": spread([s["rounds"] for s in p["saves"]]),
                       "first_set_mib": spread([s["first_set_bytes"] / MIB for s in p["saves"]]), "copied_mib": spread([s["copied_bytes"] / MIB for s in p["saves"]]),
                       "pause_ms": spread([s["pause_ms"] for s in p["saves"]]), "not_converged": sum(1 for s in p["saves"] if not s["converged"])} for p in precopy]
    # The same, half a window away from the product's saves (exp33_precopy_mid.py): no sync or pause at their start.
    mid = json.loads((run_dir / "precopy_mid.json").read_text()) if (run_dir / "precopy_mid.json").exists() else []
    out["precopy_mid_window"] = [{"mib_per_s": p["mib_per_s"], "copy_ms": spread([s["copy_ms"] for s in p["saves"]]), "rounds": spread([s["rounds"] for s in p["saves"]]),
                                  "pause_ms": spread([s["pause_ms"] for s in p["saves"]]), "first_set_mib": spread([s["first_set_bytes"] / MIB for s in p["saves"]]),
                                  "not_converged": sum(1 for s in p["saves"] if not s["converged"]), "past_the_trace": sum(1 for s in p["saves"] if s["past_the_trace"])} for p in mid]
    out["save_replay"] = {f"{name}{half}": save_replay([s for s in saves if s["t"] <= over + 60], rate / share) for name, rate in LINKS.items() for half, share in (("", 1), ("_shared_by_two", 2))}
    out["took"] = result.get("took")
    out["du_mib"] = result.get("du_mib", "").splitlines()
    out["packs_held_for_the_disk"] = result.get("packs")
    out["blktrace"] = result.get("blktrace")
    steps = [line.split("\t") for line in (run_dir / "steps.tsv").read_text().splitlines()] if (run_dir / "steps.tsv").exists() else []
    per_step = defaultdict(list)
    for start, end, rc, name in (s for s in steps if len(s) == 4):
        per_step[name].append((float(end) - float(start), int(rc)))
    out["steps"] = {name: {"n": len(v), "failed": sum(1 for _, rc in v if rc), "seconds": spread([s for s, _ in v])} for name, v in per_step.items()}
    actions = [v for v in lines(run_dir / "vscode.jsonl") if "action" in v]
    if actions:
        out["vscode"] = {
            "actions": {a: sum(1 for v in actions if v["action"] == a) for a in {v["action"] for v in actions}},
            "definitions_found": sum(1 for v in actions if v["action"] == "definition" and v.get("moved")),
            "definition_s": spread([v["seconds"] for v in actions if v["action"] == "definition" and v.get("moved")], 2),
            "open_folder_s": spread([v["seconds"] for v in actions if v["action"] == "open_folder"], 1),
            "installed": next((e["out"].splitlines()[-12:] for e in result["events"] if e["what"] == "vscode installed"), None),
        }
    out["missing"] = claims(out, result["workload"])
    out["finished"] = next((e.get("finished") for e in result["events"] if e["what"] == "work over"), False)
    out["series_1min"] = {
        "fields": ["min", "guest_used_mib", "fs_used_mib", "cgroup_mib", "cpu_ms", "written_mib"],
        "rows": series(host, guest, began),
    }
    return out


def series(host, guest, began):
    """One row a minute."""
    rows, g = [], 0
    for a, b in zip(host[::6], host[6::6]):
        while g + 1 < len(guest) and guest[g + 1]["t"] <= b["t"]:
            g += 1
        seen = guest[g] if guest and abs(guest[g]["t"] - b["t"]) < 60 else None
        rows.append([round((b["t"] - began) / 60, 1), round((seen["mem_kib"]["MemTotal"] - seen["mem_kib"]["MemAvailable"]) / 1024) if seen else None,
                     round(seen["fs_used"] / MIB) if seen else None, round(b["mem_current"] / MIB), round((b["cpu_usec"] - a["cpu_usec"]) / 1000),
                     round((b["disk_written_bytes"] - a["disk_written_bytes"]) / MIB, 1)])
    return rows


def pooled(runs):
    """Every save of work of every run, and of the runs that did their work (those that did not finish,
    or whose editor found no definition, thrashed and wrote little)."""
    def broken(run):
        return not run.get("finished") or "a definition found" in run.get("missing", [])

    out = {}
    for name, keep in (("all_runs", lambda r: True), ("runs_that_worked", lambda r: not broken(r))):
        saves = [t for r in runs.values() if keep(r) for t in r.get("tick_series", []) if t["min"] <= r.get("minutes_of_work", 0) + 5.5]
        later = [t for t in saves if t["min"] > 7]
        row = {"saves": len(saves), "excluded_runs": sorted(n for n, r in runs.items() if not keep(r))}
        for what, of in (("touched", "touched_mib"), ("stored", "stored_mib")):
            for g in ("64k", "256k", "1024k"):
                values = [t[of][g] for t in saves]
                row[f"{what}_{g}_mib"] = {"median": round(quantile(values, 0.5), 1), "p90": round(quantile(values, 0.9), 1),
                                          "p99": round(quantile(values, 0.99), 1), "max": max(values), "sum": round(sum(values))}
        row["touched_64k_mib_after_minute_7"] = spread([t["touched_mib"]["64k"] for t in later])
        row["product_uploaded_mib"] = {"median": round(quantile([t["product_uploaded_mib"] for t in saves], 0.5), 1),
                                       "p90": round(quantile([t["product_uploaded_mib"] for t in saves], 0.9), 1),
                                       "p99": round(quantile([t["product_uploaded_mib"] for t in saves], 0.99), 1),
                                       "max": max(t["product_uploaded_mib"] for t in saves)}
        small = [t for t in saves if t["stored_mib"]["64k"] < 50]
        row["saves_under_50_mib"] = {"n": len(small), "stored_64k_mib": round(sum(t["stored_mib"]["64k"] for t in small)),
                                     "stored_1024k_mib": round(sum(t["stored_mib"]["1024k"] for t in small))}
        out[name] = row
    return out


def uses_seen_by_control(out_dir):
    """When Control counted a use of a Sandbox that was left alone (its time since use went back), and
    the nearest end of another run (warm Start, Snapshot, cold Start of a clone) on the same node."""
    ends, found = [], {}
    for d in sorted(out_dir.iterdir()):
        if (d / "result.json").exists():
            ends += [(e["t"], d.name) for e in json.loads((d / "result.json").read_text())["events"] if e["what"] == "done"]
    for d in sorted(out_dir.iterdir()):
        if not (d / "result.json").exists():
            continue
        at = {e["what"]: e["t"] for e in json.loads((d / "result.json").read_text())["events"]}
        if "left alone" not in at and d.name.split("-")[0] != "idle":
            continue
        start = at.get("left alone", at.get("work", 0) + 120)
        end = at.get("idle over", at.get("stopped by idle auto-stop", at.get("work over", 1e12)))
        seen = [(c["t"], c["since_use_s"]) for c in lines(d / "control.jsonl") if start < c["t"] <= end]
        uses = [t - v for (t, v), (_, v0) in zip(seen[1:], seen) if v < v0]
        found[d.name] = [{"after_s": round(u - start), "nearest_other_run_end_s": min(((round(e - u), n) for e, n in ends if n != d.name), key=lambda x: abs(x[0]), default=None)} for u in uses]
    return found


def by_class(runs):
    """Median, p90 and most over the runs of a workload and size (n = 2 or 3), and over all the saves
    of their work."""
    def get(run, *path):
        for key in path:
            run = run.get(key) if isinstance(run, dict) else None
        return run

    metrics = {
        "fs_used_peak_gib": ("disk_gib", "fs_used_peak"), "guest_used_max_mib": ("memory_mib", "used", "max"),
        "least_available_mib": ("memory_mib", "least_available"), "oom_kills": ("memory_mib", "oom_kills"),
        "minutes_stalled_on_memory_over_10_percent": ("memory_mib", "minutes_stalled_over_10_percent"),
        "cgroup_peak_mib": ("memory_mib", "cgroup_peak"), "busy_vcpu_median": ("busy_vcpu_per_minute", "median"),
        "busy_vcpu_p90": ("busy_vcpu_per_minute", "p90"), "write_mib_per_s_60s": ("write_rate", "60s", "mib_per_s"),
        "write_mib_per_s_1s": ("write_rate", "1s", "mib_per_s"), "worst_300s_64k_mib": ("most_touched_in_300s_mib", "64k"),
        "deleted_share_of_stored": ("disk_content", "deleted_share_of_stored_bytes"), "stored_whole_disk_1m_mib": ("disk_content", "stored_mib", "1024k"),
        "packs_bytes": ("packs_held_for_the_disk", "bytes"), "cold_start_s": ("took", "cold_start", "s"), "warm_start_s": ("took", "warm_start", "s"),
        "stop_s": ("took", "stop", "s"),
    }
    classes = defaultdict(list)
    for name, run in runs.items():
        classes[name.rsplit("-", 1)[0]].append(run)
    out = {}
    for cls, members in classes.items():
        row = {"runs": [m["run"] for m in members], "incomplete": [m["run"] for m in members if m.get("missing") or not m.get("finished")]}
        for metric, path in metrics.items():
            values = [v for v in (get(m, *path) for m in members) if isinstance(v, (int, float))]
            row[metric] = spread(values, 2)
        saves = [t for m in members for t in m.get("tick_series", []) if t["min"] <= m.get("minutes_of_work", 0) + 5.5]
        row["saves_of_work"] = {
            f"touched_{g}_mib": spread([t["touched_mib"][g] for t in saves]) for g in ("64k", "256k", "1024k")
        } | {f"stored_{g}_mib": spread([t["stored_mib"][g] for t in saves]) for g in ("64k", "256k", "1024k")}
        out[cls] = row
    return out


def main():
    out, receipt = Path(sys.argv[1]), Path(sys.argv[2])
    report = {"experiment": "exp33-real-use", "summarised_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%MZ")}
    if (out / "meta.json").exists():
        report.update(json.loads((out / "meta.json").read_text()))
    report["by_run"] = {d.name: one(d) for d in sorted(out.iterdir()) if (d / "result.json").exists()}
    report["by_class"] = by_class(report["by_run"])
    report["pooled_saves_of_work"] = pooled(report["by_run"])
    report["uses_seen_by_control_while_left_alone"] = uses_seen_by_control(out)
    receipt.write_text(json.dumps(report, indent=1) + "\n")


if __name__ == "__main__":
    main()
