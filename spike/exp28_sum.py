#!/usr/bin/env python3
"""exp28: one line per result file"""
import json
import sys

try:
    d = json.load(open(sys.argv[1]))
    print({k: d[k] for k in ("marker", "committed", "aborted", "not_converged", "image_mismatch", "missed_marks", "refused", "image_against_the_running_device", "ended", "writers_died", "rounds_hist", "gate_closed_ms") if k in d})
except Exception as e:  # noqa: BLE001
    print("no result:", e)
