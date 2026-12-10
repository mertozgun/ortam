#!/usr/bin/env python3
"""exp28: loads and pins the marker (words per generation = argv[1]) and waits; used by the memory-pressure run"""
import json
import os
import signal
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import exp28_bpf

signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGINT})
m = exp28_bpf.Marker(int(sys.argv[1]))
print("ready", flush=True)
signal.sigwait({signal.SIGTERM, signal.SIGINT})
print(json.dumps({**m.info(), **{f"slot{i}": m.counters(i) for i in range(2)}, "lost_total": sum(m.counters(i)["lost"] for i in range(64))}), flush=True)
m.close()
