#!/usr/bin/env python3
"""exp28: builds the receipts from the raw result files. usage: exp28_receipt.py <dir with the lab's out/ files> <evidence dir>"""
import glob
import json
import os
import re
import sys

O, E = sys.argv[1], sys.argv[2]
HOST = {"host": "lab-3, EPYC 7232P (16 threads), 125 GiB RAM, SAMSUNG MZVL22T0HBLB NVMe (firmware GXB7801Q), Ubuntu 24.04, kernel 6.8.0-146-generic",
        "storage": "linear LVs of ortam_vg on one NVMe partition (the empty thin pool of the lab was removed for the run and recreated afterwards); no loop files for I/O results"}


def load(name):
    p = f"{O}/{name}.json"
    try:
        return json.load(open(p))
    except (FileNotFoundError, json.JSONDecodeError):
        return None


def log_result(path):
    """the result line of an exp28_x run, plus hung-task lines and the kernel's own words on the stall"""
    if not os.path.exists(path):
        return None
    t = open(path, errors="replace").read()
    m = re.search(r'\{"result": (\{"mode".*?\]\})\}', t)
    r = None
    if m:
        try:
            r = json.loads(m.group(1))
        except json.JSONDecodeError:
            r = {"raw": m.group(1)[:800]}
    k = path.replace("/host_", "/klog_")
    kl = open(k, errors="replace").read() if k != path and os.path.exists(k) else ""
    out = {"result": r, "hung_task_lines": (kl or t).count("blocked for more than"), "oom_kills_in_kernel_log": (kl or t).count("Killed process")}
    if "VM_DONE" not in t and "/vm_" in path:
        out["note"] = "the run did not reach its end (time limit)"
    if r and r.get("max_write_inflight_ms", 0) > 5000:
        out["stacks"] = [k for k in ("register_snapshot", "mempool_alloc+", "__origin_write", "process_deferred_bios", "rwsem_down_write_slowpath", "rwsem_down_read_slowpath", "retry_origin_bios", "pending_complete", "io_schedule_timeout") if k in t]
    return out


def vm(prefix):
    return {os.path.basename(p)[3:-4]: log_result(p) for p in sorted(glob.glob(f"{O}/vm_{prefix}*.log"))}


def write(name, doc):
    s = json.dumps(doc, indent=1)
    s = re.sub(r"LVM-[A-Za-z0-9]{40,}", "LVM-<uuid>", s)
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", s.replace("6.8.0", "")), "an address in the receipt"
    open(f"{E}/{name}", "w").write(s + "\n")
    print(name, len(s))


write("exp28-dm-snapshot-2026-12-03.json", {
    "experiment": "exp28 test 1: classic dm-snapshot captures (transient store) under dm-era, over snapshot-origin over a thin LV, under memory pressure",
    **HOST,
    "where": "inside a VM on lab-3 (Cloud Hypervisor, the host's kernel image and modules, 4 vCPU, 1 GiB RAM, its disk a real NVMe LV). NOT run on the host.",
    "scripts": ["spike/exp28_x.c", "spike/exp28_dm.h", "spike/exp28_vm.sh", "spike/exp28_vmbatch.sh"],
    "verdict": "dead: a write stalled 21.3 s (4 KiB chunks) and 10.5 s (16 KiB), over the 5 s limit; 64 KiB chunks 0.3 s in one 40 s run, but the cycle is structural",
    "mechanism": ["__origin_write holds _origins_lock and snap->lock for read and sleeps in mempool_alloc(pending pool, reserve 256) when the slab fails; the sleep ends at a free to THAT pool or after 5 s",
                  "pending_complete returns its element only after alloc_completed_exception(GFP_NOIO, no reserve), down_read(snap->lock) and retry_origin_bios -> down_read(_origins_lock)",
                  "any capture create/drop on any disk (register/unregister/reregister, origin resume/postsuspend) queues a writer on _origins_lock; `dmsetup status` and an invalidation queue one on snap->lock; queued writers block the completion's readers",
                  "dm_kcopyd_copy's job pool (reserve 8) is waited on under _origins_lock, too",
                  "dm-era's single worker is one of the tasks that sleeps"],
    "source": "Ubuntu linux-source-6.8.0 6.8.0-146.146, read in full: dm-snap.c, dm-snap-transient.c, dm-kcopyd.c, dm-io.c, mempool.c, rwsem.c; no FAULT_INJECTION in the kernel, so pressure is real (hog processes killed by the OOM killer, about 700 in 40 s)",
    "runs_40s_pressure": vm("none_osc") | vm("thin_osc") | vm("classic"),
})

write("exp28-precopy-marker-2026-12-03.json", {
    "experiment": "exp28: pre-copy saves of a running thick disk; change trackers: dm-era with an own metadata reader, and a BPF marker on the block_bio_remap tracepoint; thick (linear) volumes",
    **HOST,
    "scripts": sorted(os.path.basename(p) for p in glob.glob(os.path.join(os.path.dirname(os.path.abspath(__file__)), "exp28_*"))),
    "kill_memory_pressure": {"vm_era_120s": vm("era_"), "host": {os.path.basename(p)[5:-4]: log_result(p) for p in sorted(glob.glob(f"{O}/host_*.log"))}},
    "notes": ["'healthy' at the end of a run is asked without a drain, so a running writer makes it false", "pause: in runs whose name does not start with 'live', saves and final_closed_ms include saves that ended after the writers had stopped (a set of 0 granules); 'writes_over_500ms' in those runs is cut off by a 4,096-entry table",
              "8-9 s (first full copy in the runs named one_*) against 15-16 s (tight_one_*) for 20 GiB is the drive's SLC cache against its steady state, not the budget",
              "three dm-era runs with NVMe metadata did not finish in the VM's 400 s (the initial fill alone is that slow): no result, not a pass",
              "marker cost in 'marker_cost': the test volume lay on a dm-linear LV, so the program ran more than once per write; 'marker_cost_real_lv' is one LV on a partition and the program still runs twice per write (LV and partition remap): about 90 ns per run at QD1 and QD32, 310-317 ns at 4 jobs x QD32",
              "host CPU with and without a registered marker: 48x3000 1.33 -> 2.11 threads, 48x300 3.40 -> 2.83 threads, one run each; the opposite signs mean the pair does not resolve the cost",
              "cheaper_starts.wipe, .lvm, .e2e and .wipe_whole_discard_and_parallel_zeroing were run with a readback() that ignored a short read and did not pass on a worker's exception; no worker exception is in their stderr; fixed afterwards, not run again. With neighbours, the case 10 GiB in 64 KiB pieces was stopped by hand in both wipe runs and has no result (the quiet case is in wipe.rows)",
              "wiping with a whole-volume discard and 16 read-back threads: neighbours' write p50 up to 2.6 ms against 0.04 ms, throughput down by up to 19 %",
              "pause and press: a save that is still running when the writers stop is left out with ALL its cuts, so the longest suspension is the longest of the completed saves only: press 2 of 6 saves (1 converged, at round 12), live_48_mixheavy_savers2 2 of 4 (none reached a final round)",
              "press ran with oom_score_adj -1000 and has no linear baseline under the same load; of the 200 SIGKILLs none landed inside committed(), and fault_injection.steps covers the cut (x_take) only: a crash while the marks of a committed save are cleared is not tested",
              "lifecycle.bpf_lifecycle.after_detach: bpf_link_detach is refused for this link type (errno 95), so nothing was detached; dd_512B_straddle and secure_discard did not run on this drive",
              "kill_memory_pressure.host: the harness is locked in memory; cg_bpf has buffered+fsync writers (mix abfs) and cg_linear does not; 'press' is the real save protocol under pressure, not locked in memory"],
    "era_metadata_space": json.load(open(f"{O}/eraspace_summary.json")) if os.path.exists(f"{O}/eraspace_summary.json") else None,
    "era_discard": load("discard"),
    "versions": "v1: devices in a hash map, read-before-OR. v2: devices in an array, marks moved atomically, checks after the drain (misses, lost, entry, link, first target of the table). v3: v2 plus the sector conservation check, the full table check and the 0.25 s cooperative deadline of the last round's copy. v4 (final): v3 plus the suspended flag and the twin's table in the check, refusals counted on their own, staging fsynced, the image compared with the RUNNING device at the end of a run. lifecycle ran on v1; pause results without 'live' in their name on v2 or v3",
    "sizes": {"v1_committed": 162, "v2_committed": 839, "v3_committed": 204, "v4_committed": 220},
    "correctness_marker_v1": {"v1_correct_bpf_mix_64k": load("v1_correct_bpf_mix_64k")},
    "correctness_marker_v2": {os.path.basename(p)[:-5]: json.load(open(p)) for p in sorted(glob.glob(f"{O}/correct_*bpf_*.json")) if os.path.getsize(p)},
    "correctness_marker_v3": {os.path.basename(p)[:-5]: json.load(open(p)) for p in sorted(glob.glob(f"{O}/final1_*.json")) if os.path.getsize(p)},
    "correctness_era": {os.path.basename(p)[:-5]: json.load(open(p)) for p in sorted(glob.glob(f"{O}/correct_mix_*.json") + glob.glob(f"{O}/correct_fs_*.json")) if os.path.getsize(p)},
    "correctness_marker_v4_final": {os.path.basename(p)[:-5]: json.load(open(p)) for p in sorted(glob.glob(f"{O}/final_*.json")) if os.path.getsize(p)},
    "fault_injection": {**{k: load(f"inject_{k}") for k in ("omitted", "refuse", "steps", "late", "kills")}, "kills_v3": load("inject1_kills")},
    "lifecycle": load("life"),
    "systemd_instead_of_a_guardian": load("unit"),
    "wedged_worker_with_suspended_since_watchdog": load("wedged"),
    "save_protocol_under_host_memory_pressure": load("press"),
    "marker_cost": load("cost"),
    "marker_cost_real_lv": load("cost_lv"),
    "first_write_cost": load("first"),
    "pause": {os.path.basename(p)[6:-5]: json.load(open(p)) for p in sorted(glob.glob(f"{O}/pause_*.json")) if os.path.getsize(p)},
    "thick_volumes": {k: load(f"thick_{k}") for k in ("facts", "erase", "sustain", "make", "storm")},
    "io_max_instead_of_the_ch_limiter": {"host": load("iomax_host"), "vm": load("iomax_vm"), "cause": "Cloud Hypervisor v55 (io_uring) logs 'Request failed ... os error 11 WouldBlock' for throttled requests and the guest sees EIO; v55 has no disk option to turn io_uring off"},
    "cloud_hypervisor_on_a_suspended_volume": load("ch_suspend"),
    "cheaper_starts": {k: load(f"start_{k}") for k in ("used", "wipe", "lvm", "e2e")} | {"wipe_whole_discard_and_parallel_zeroing": load("wipe2")},
    "irq_context": "bpftrace, 20 s under load: 43 distinct kernel stacks of block_bio_remap, none from interrupt context",
    "hook_in_other_kernels": "dm.c of v6.8, v6.11 and v6.17 read (github): dm_submit_bio_remap fires trace_block_bio_remap(clone, disk_devt(md->disk), old_sector) before submit_bio_noacct and after pending_io is counted; v6.14 not fetched",
    "lv_churn_simulation": {k: load(k) for k in ("churn_1860", "churn_1100")},
})
