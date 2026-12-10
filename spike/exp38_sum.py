#!/usr/bin/env python3
"""exp38: one line per kernel from /var/tmp/exp38out/<kernel>/ (or the dirs given)"""
import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from exp38_pass import calls, verdict  # noqa: E402
from exp38_selftest import judge  # noqa: E402


def load(d, n):
    p = os.path.join(d, n + ".json")
    try:
        return json.load(open(p))
    except (OSError, ValueError):
        return None


rows = {}
STEPS = ("selftest", "misses", "pass", "saves", "resume_c")
for d in sorted(sys.argv[1:] or glob.glob("/var/tmp/exp38out/*")):
    k = os.path.basename(d)
    st, m, p, s, c = (load(d, n) for n in STEPS)
    r = {"kernel": k, "steps_missing": [n for n, x in zip(STEPS, (st, m, p, s, c)) if x is None]}
    if st:
        r["selftest"] = judge(st)  # recomputed from the recorded cases by the current rule
        r["selftest_errors"] = st["errors"]
        r["write_zeroes_bios"] = sum(x["write_zeroes_bios"] for x in st["cases"])
        r["btf"] = st["btf"]
    if m:
        r.update(recursion_misses=m["recursion_misses"], cuts=m["cuts"], cut_outcomes=m["outcomes"], refusals_by_check=m["refusals_by_check"], writes_marked=m["writes_marked"], lost=m["lost"], writer_iops=m["fio"]["write_iops"], writer_MiBs=m["fio"]["write_MiBs"], writer_errors=m["fio"]["errors"], cut_closed_ms=m["closed_ms"])
    if p:
        v = verdict(p)  # recomputed from the recorded calls, so receipts of runs before this rule are judged by it too
        r["passthrough_refused_in_jail"] = v["jail_opens_the_lv_refused_where_root_answered"] and v["jail_with_roots_fd_refused_where_root_answered"]
        r["root_answered_on_lv"] = v["root_answered_on_lv"]
        r["root_answered_on_raw_namespace"] = v["root_answered_on_raw_namespace"]
        r["root_on_lv"] = {k2: v2["error"] for k2, v2 in calls(p["root_on_lv"]).items()}
    if s:
        t = s.get("truth", {})
        fsck = [x["fsck"] for x in s["saves"] if "fsck" in x]
        r.update(fsck_checked=len(fsck), fsck_bad_from_saves=sum(1 for x in fsck if not (x[0] in (0, 1) and x[1] == 0)))
        r.update(saves_checked=t.get("checked"), differing_granules=t.get("mismatch_granules"), different_saves=t.get("different_saves"), fsck_bad=t.get("fsck_bad"), save_outcomes=s["summary"]["outcomes"], guest_errors=s["guests"]["errors"])
    if c:
        r["resume_c_failing_runs"] = sum(1 for x in c["rows"] if x["fails"])
        r["resume_c_runs"] = len(c["rows"])
        r["resume_c_worst_ms"] = max(x["worst_ms"] for x in c["rows"] if x["case"] != "race")
    rows[k] = r
print(json.dumps(rows, indent=1))
