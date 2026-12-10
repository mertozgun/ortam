#!/usr/bin/env python3
"""Builds docs/evidence/exp24-dm-era-<date>.json from the JSON outputs of spike/exp24_dm_era.py.

Usage: python3 spike/exp24_receipt.py <dir with q*.json> <receipt path>
The summary is computed here from the raw results, which are kept under "runs".
"""
import json
import os
import sys


def load(d, name):
    path = os.path.join(d, name)
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return None
    return json.load(open(path))


def main():
    d, out = sys.argv[1], sys.argv[2]
    names = ["q1", "q2", "q2_ram", "q3k", "q3k_b", "q3k_c", "q7", "q7b", "q8", "q8b", "q3p_1m", "q3p_64k", "q4", "q4_ram", "q4s_nvme", "q4s_loop", "q4s_ram", "q5", "q5b"]
    runs = {n: load(d, n + ".json") for n in names}
    s = {}

    q1 = (runs["q1"] or {}).get("result", {})
    s["q1_layout"] = {k: q1.get(k) for k in (
        "tables", "queue_limits", "lvremove_disk_while_era_open", "written_since_semantics", "capture",
        "resize_reload_while_live", "resize_suspend_then_load", "clean_reattach", "reattach_other_block_size",
        "lvm_pool_messages_for_snapshot_and_remove")}

    q2 = (runs["q2"] or {}).get("result", {})
    s["q2_correctness"] = {
        name: {k: r.get(k) for k in (
            "saves", "saves_failed", "missed_total", "unexpected_errnos", "sum_D", "sum_S", "sum_D_slots_1m",
            "sum_S_slots_1m", "cycles_without_new_writes", "background_writers_died", "era_pause_s_p50",
            "era_pause_s_max", "boundary_read_s_max", "lvcreate_s_p50", "invalidate_s_max", "dio")}
        for name, r in q2.items()}

    q3 = (runs["q3k"] or {}).get("result", {})
    q3b = (runs["q3k_b"] or {}).get("result", {})
    q3c = (runs["q3k_c"] or {}).get("result", {})
    ws = q3.get("writer_sigkill", {})
    s["q3_crash"] = {
        "writer_sigkill": {k: ws.get(k) for k in ("missed_total", "valid_runs", "killed_after_log_before_done")},
        "manager_killed_holding_snap": q3.get("manager_killed_holding_snap"),
        "left_suspended_then_resumed": q3.get("left_suspended_then_resumed"),
        "status_while_suspended": q3.get("status_while_suspended"),
        "force_remove": q3.get("force_remove"),
        "metadata_io_error_run_a": q3.get("metadata_io_error"),
        "metadata_io_error_run_b": q3b.get("metadata_io_error"),
        "metadata_io_error_run_c_capture_then_linear_swap": q3c.get("metadata_io_error"),
    }
    s["q7_full_save_cost"] = (runs["q7b"] or {}).get("result")
    s["q8_stale_sharing_after_capture_removal"] = {
        "runs": [(runs[n] or {}).get("result") for n in ("q8", "q8b")],
        "read": "headroom < burst: the pool switched to out-of-data-space within the burst (once failing a write with EIO); headroom = disk size (2 GiB) with a whole-disk burst: no switch"}
    r2 = ((runs["q2_ram"] or {}).get("result") or {}).get("meta_nvme_1m_paused", {})
    s["q2_ram_capture_pause"] = {k: r2.get(k) for k in (
        "saves", "missed_total", "era_pause_s_p50", "era_pause_s_max", "suspend_s_p50", "resume_s_p50",
        "boundary_read_s_max", "lvcreate_s_p50", "invalidate_s_max")}
    s["ram_metadata_file_touched_kib"] = {"file_kib": 8192, "touched_kib": 8192,
                                          "note": "du of the 8 MiB tmpfs file after 30 saves: the era metadata allocator walks the whole device"}
    for n in ("q3p_1m", "q3p_64k"):
        r = (runs[n] or {}).get("result", {})
        s[f"{n}_powerloss"] = {k: r.get(k) for k in (
            "era_block", "log_entries", "flush_or_fua_points", "sampled_flush_points", "sampled_nonflush_points",
            "points", "classes", "classes_by_model", "era_check_failures", "points_with_D_gt_0", "max_D", "bad",
            "writer_ops_done", "writer_errnos")}

    # in the q4_ram / q4s_ram runs the metadata device given on the command line was a loop over tmpfs,
    # which the harness labels "nvme_lv"; renamed here
    for n in ("q4_ram", "q4s_ram", "q2_ram"):
        if runs[n]:
            runs[n] = json.loads(json.dumps(runs[n]).replace("nvme_lv", "ram_tmpfs_loop"))
    for n in ("q4", "q4_ram"):
        r = (runs[n] or {}).get("result", {})
        s[f"{n}_cost"] = {"calibration_write_fsync": r.get("calibration_write_fsync"), "loop_dio": r.get("loop_dio"),
                          "thin_lv_seq_read_MiBs": r.get("thin_lv_seq_read_MiBs"),
                          "rows": [{k: v for k, v in row.items() if k in (
                              "label", "regime", "rw", "bs", "qd", "stride", "n", "pass_s", "ios", "iops", "p50_us",
                              "p99_us", "p999_us", "cpu_jiffies_per_kio")} for row in r.get("fio", [])]}
    for n in ("q4s_nvme", "q4s_loop", "q4s_ram"):
        r = (runs[n] or {}).get("result")
        s[f"{n}_scale"] = r

    s["notes"] = [
        "q4_ram, q4s_ram and q2_ram: the metadata device was a loop device over a tmpfs file; the harness labels it nvme_lv / meta_nvme (renamed to ram_tmpfs_loop here except inside q2_ram's run name)",
        "q2 neg_off_by_one missed_total 108 counts 54 distinct missed blocks twice (W_data_missed and D minus S)",
        "q3: three runs of the kill tests (q3k, q3k_b, q3k_c): 60 writer SIGKILLs, 0 missed; summary.q3_crash.writer_sigkill shows the first run",
        "q3 force_remove.era_check rc=1 is not a metadata verdict: it ran while the era device still held the metadata LV",
        "q4 and q4s_nvme ran with earlier revisions of the harness than the committed one: q4 has no thin_lv_seq_read_MiBs; in q4s_nvme rapid_checkpoints, writeset_for_boundary_in_committed_metadata false means era_dump returned rc 1 (device held), not that the writeset was absent",
        "q1 is the final run; the reload-while-live loss was also seen in an earlier run (shared metadata) that is not in this receipt",
        "q2: an era device of run q25 (fio) was left until the cleanup after q2; q5/q5b: fio writers got EIO at teardown when cleanup force-removed their devices",
        "q7 (first run) and q7b agree (W=5: 56 s for 8.5 GiB both times); q7b reads only written slots for the incremental case",
        "q8: dm-thin treats a mapping as shared when it is older than the device's last snapshot, also after the snapshot is removed; such a first write allocates a new chunk and frees the old one, which is not allocatable before the next pool commit",
    ]
    s["note_q5"] = ("q5 (first run) made only 2 captures and removed none (unthrottled readers, 240 s); "
                    "q5b is the run that answers the question")
    for n in ("q5", "q5b"):
        q5 = (runs[n] or {}).get("result", {})
        s[f"{n}_pool_accounting"] = {k: q5.get(k) for k in (
            "K", "start", "peak_data_chunks", "bound_with_K_caps_chunks", "violations_vs_inflight_bound", "samples",
            "peak_meta_blocks", "meta_total_blocks", "pool_total_chunks", "peak_meta_bytes_per_used_chunk",
            "thin_pool_held_metadata_roots_seen", "capture_events", "writers_alive_at_end", "writers_started",
            "writer_errnos", "note")}

    receipt = {
        "experiment": "exp24 dm-era over LVM thin volumes as the change tracker for 1x + K saves",
        "host": "lab-1, Ubuntu 24.04, kernel 6.8.0-151-generic, thin-provisioning-tools 0.9.0, lvm2 2.03.16, fio 3.36",
        "storage": ("throwaway volume groups on loop files (direct I/O) on /var/tmp (ext4 on one NVMe); era metadata "
                    "variants: LV on the loop VG, thin LV in the loop pool, a 64 MiB LV on the host NVMe, a loop over tmpfs"),
        "script": "spike/exp24_dm_era.py",
        "summary": s,
        "runs": runs,
    }
    with open(out, "w") as f:
        json.dump(receipt, f, indent=1, default=str)
        f.write("\n")


if __name__ == "__main__":
    main()
