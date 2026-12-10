#!/usr/bin/env python3
"""exp39: the receipt of gate G3 from the exp39_run.py outputs: exp39_receipt.py <fresh-1.json> <lab-3.json> <lab-3 pool-before.txt> <out.json>"""
import json
import os
import sys

f1, l3, pool, dst = sys.argv[1:5]
GATE = ("not_zero_bytes_0", "planted_byte_found", "control_sees_data", "conserved", "exact_bits")

runs = {}
for name, path in (("fresh-1", f1), ("lab-3", l3)):
    d = json.load(open(path))
    runs[name] = {"pass": all(d["gate"][k] for k in GATE), **d}


def ms(host, worst):
    return f"{runs[host]['gate']['fsync_p99_ns_idle_and_worst'][worst] / 1e6:.3f} ms"


def cache(host):
    return "/".join(sorted({u["write_cache"] for u in runs[host]["under"]}))


out = {
    "experiment": "exp39",
    "gate": "G3: wiping a thick volume on the raw discard path; the fixed read-back must find 0 non-zero bytes, a planted byte must be found, a control without a wipe must see the data, "
            "the marker must count exactly the discarded and zeroed ranges with nothing lost; neighbours' fsync p99 reported against idle. A run passes on: " + ", ".join(GATE),
    "method": "exp39_run.py: a 20 GiB thick LV with 163,840 disjoint 64 KiB granules written (10 GiB, every other granule); 40 neighbour LVs of 4 GiB, filled, then fio random 4 KiB direct writes at 200 IOPS each with fdatasync every 16; "
              "marker (exp42_mark.bpf.o) attached for whole-volume BLKDISCARD and BLKZEROOUT, sectors counted by the program compared to /sys/block/dm-N/stat, granules marked in the live generation compared to all, none in the other; "
              "then with neighbours running: BLKDISCARD of the whole LV, read-back of the written granules at 400 MB/s in 4 threads (exp39_wipe.c check, O_DIRECT, a short or failed read is an error); "
              "a second pass plants one byte in the last written granule after the discard; a control reads the filled LV without a wipe. "
              "Each run records the physical volume under the LV, its disk's model and the disk's queue/write_cache, discard_max_bytes and write_zeroes_max_bytes ('under')",
    "runs": runs,
    "lab3_pool_removed": {"note": "on the coordinator's instruction the empty thin pool ortam_vg/thinpool (Data 0.00 %, no thin volumes, nothing open) was removed with lvremove before the first run; ortam_vg is left with all extents free and no pool; the next user prepares it with the new host-prepare",
                          "before": open(pool).read()},
    "caveats": [f"fresh-1's disk reports write_cache '{cache('fresh-1')}', so fdatasync sends no flush and its fsync numbers say little (p99 idle {ms('fresh-1', 0)}, worst {ms('fresh-1', 1)}); "
                f"lab-3's disk reports '{cache('lab-3')}', so its fsync numbers include real flushes (p99 idle {ms('lab-3', 0)}, worst during a wipe {ms('lab-3', 1)})",
                "neighbours' fsync p99 during a wipe within 2x of idle (reported, not part of the pass): " + "; ".join(
                    f"{n}: {r['gate']['fsync_p99_within_2x']} ({r['gate']['fsync_p99_ns_idle_and_worst'][1] / r['gate']['fsync_p99_ns_idle_and_worst'][0]:.2f}x at worst)" for n, r in runs.items()),
                "neighbours' write rate asked: 8,000 IOPS; held: " + "; ".join(n + ": " + str(r["neighbours_idle"]["iops"]) + " idle, " + ", ".join(str(x["neighbours"]["iops"]) for x in r["rows"]) + " in the two wipes" for n, r in runs.items()) + "; not part of the gate",
                "the whole-volume discard returned in " + ", ".join(str(x["discard_s"]) + " s" for r in runs.values() for x in r["rows"]) + ", so the neighbours overlap mostly the read-back, not the discard"],
    "earlier_runs": "each host ran the harness once before the closing review; the review found that it ignored neighbour fill and fio failures, compared rounded fsync values, carried discard bio counts into the zeroout row "
                    "and did not check lost marks or the other generation. These runs are of the fixed harness; the earlier ones passed their gate checks",
    "not_tested": ["drive models other than these two", "thin volumes (the product's new storage does not use thin pools)", "a drive that returns non-zero data after discard (both drives read zeros; the read-back is what catches such a drive)"],
}
json.dump(out, open(dst, "w"), indent=1)
print(dst, os.path.getsize(dst), {k: v["pass"] for k, v in runs.items()})
