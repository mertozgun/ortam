#!/usr/bin/env python3
"""exp41: the verdict of gate G2 over receipts: exp41_check.py <g2_*.json>...  exit 0 only when every file is complete and no gating run failed.
A gating run is one of a case that is not reported only. Prints per file: runs, failing runs per case, longest stall per case, repeats."""
import json
import sys
from collections import defaultdict

bad = 0
for f in sys.argv[1:]:
    try:
        d = json.load(open(f))
    except (OSError, ValueError) as e:
        print(f, "no result:", e)
        bad += 1
        continue
    worst, fails, n = defaultdict(float), defaultdict(list), defaultdict(int)
    for r in d["rows"]:
        k = r["case"] + ("*" if r.get("reported_only") else "")
        n[k] += 1
        worst[k] = max(worst[k], r["worst_ms"])
        if r["fails"]:
            fails[k].append(r["fails"])
    want = 20 if d["way"] == "C" else 6
    cases = {r["case"] for r in d["rows"]}
    print(f, d["way"], d["memory"], "aborted" if "aborted" in d else "", "repeated", len(d.get("repeated_runs", [])), "cases", len(cases))
    for k in n:
        print("  ", k, "runs", n[k], "worst_ms", worst[k], "FAIL" if fails[k] else "", sorted({x for v in fails[k] for x in v})[:3] if fails[k] else "")
        if k.endswith("*"):
            continue
        if fails[k] or n[k] != want:
            bad += d["way"] == "C"
    if "aborted" in d:
        bad += 1
    for p in d.get("pressure", []):
        print("   pressure", p["case"], "valid", p["valid"], "mem MiB", p["mem_available_mib"], "oom", p["oom_kills"], "stalls", p["allocstalls"], "hung", p["hung_task_lines"])
print("GATE", "FAIL" if bad else "PASS")
sys.exit(1 if bad else 0)
