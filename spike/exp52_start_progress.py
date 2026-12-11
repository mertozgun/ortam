"""exp52: a Start is bounded by its progress, not by time (ADR 0027), on a real node, VM and
object store.

  A  a disk of `--disk` GiB filled with `--fill` GiB of data that does not compress, saved by a
     Stop; its local disk is then lost
  B  a cold Start whose restore takes longer than the 300 s a Start's caller used to wait (the
     object store's answers held to `--mbit` on the host's loopback): the caller gets `200` when
     the Sandbox runs, an Execute sent during the Start waits for it and is launched, the files
     are whole; the node's log says the longest time between two writes of the restore
  C  a cold Start whose object store stops answering (SIGSTOP) once the restore is under way: the
     caller gets `503 restore_stalled` about `PROGRESS_STALL_SECS` after the pause, and the
     Sandbox is `Stopped`; once the store answers again, the next Start brings the files back

  python3 spike/exp52_start_progress.py --git-commit <sha> --label <lab> [--disk 24] [--fill 20] [--mbit 400] [--artifacts <dir or URL>]

The throttle is a `tc` class on `lo` for packets from the object store's port, on this host only;
it is removed at the end.
"""

import argparse
import re
import sys
import threading
import time
import traceback
from pathlib import Path

import lab_stack
from lab_stack import API, Stack, http_json, lv_of, run_cmd

GIB = 1 << 30
PROGRESS_STALL_SECS = int(re.search(r"pub const PROGRESS_STALL_SECS: u64 = (\d+);", (Path(__file__).resolve().parent.parent / "crates/proto/src/lib.rs").read_text()).group(1))
S3_PORT = 9000


def throttle(mbit):
    """Holds what the object store sends on `lo` to `mbit` Mbit/s; everything else on `lo` is not slowed."""
    unthrottle()
    run_cmd(["tc", "qdisc", "add", "dev", "lo", "root", "handle", "1:", "htb", "default", "10"])
    run_cmd(["tc", "class", "add", "dev", "lo", "parent", "1:", "classid", "1:10", "htb", "rate", "100gbit"])
    run_cmd(["tc", "class", "add", "dev", "lo", "parent", "1:", "classid", "1:20", "htb", "rate", f"{mbit}mbit", "ceil", f"{mbit}mbit", "burst", "1mb", "cburst", "1mb"])
    run_cmd(["tc", "filter", "add", "dev", "lo", "parent", "1:", "protocol", "ip", "prio", "1", "u32", "match", "ip", "sport", str(S3_PORT), "0xffff", "flowid", "1:20"])


def unthrottle():
    run_cmd(["tc", "qdisc", "del", "dev", "lo", "root"], check=False)


def measure(stack, args, report, check):
    def guest(sandbox, script, timeout_secs=300):
        info, out = stack.sh(sandbox, "set -e -o pipefail; " + script, timeout_secs=timeout_secs)
        assert info["outcome"] == "exited" and info["exit_code"] == 0, (script, info, out)
        return out

    def lose_local_disk(sandbox):
        """The local disk is gone, as after an eviction (exp36)."""
        stack.procs["node"].kill()
        stack.procs["node"].wait(timeout=20)
        lvs = run_cmd(["bash", "-c", f"lvs --noheadings -o lv_name {stack.vg} | awk '{{print $1}}' | grep -xF '{lv_of(sandbox)}' || true"]).stdout.split()
        for n, lv in enumerate(lvs):
            run_cmd(["lvrename", stack.vg, lv, f"trash_{int(time.time())}{n:04d}"])
        stack.spawn_node()

    def fills_logged():
        return re.findall(r"filled the disk: (\d+) bytes in ([\d.]+) s, at most (\d+) ms between two writes \((\w+)\)", stack.node_log())

    def start_timed(sandbox):
        began = time.monotonic()
        st, body = http_json("POST", f"{API}/v1/sandboxes/{sandbox}/start", {}, timeout=5400)
        return st, body, round(time.monotonic() - began, 1)

    # A
    big = stack.create("big", size="medium", disk_gib=args.disk)
    stack.start(big)
    filled = guest(big, f"cd /home/developer; seq {args.fill} | xargs -P4 -I{{}} sh -c 'head -c 1G /dev/urandom > fill.{{}}'; sync; cat fill.* | sha256sum | cut -c1-16", timeout_secs=3600).strip()
    began = time.monotonic()
    stopped = stack.stop(big)
    check("A the Stop saved the disk", stopped["save_status"] == "current", {"stop_s": round(time.monotonic() - began, 1), "fill_gib": args.fill, "disk_gib": args.disk})
    lose_local_disk(big)

    # B
    fills_before = len(fills_logged())
    throttle(args.mbit)
    executed = {}
    over = threading.Event()

    def execute_during_start():
        while stack.get(big)["state"] != "Starting":
            if over.wait(0.5):
                return
        time.sleep(10)
        began = time.monotonic()
        executed["status"], executed["body"] = http_json("POST", f"{API}/v1/sandboxes/{big}/executions", {"argv": ["/bin/true"]}, timeout=5400)
        executed["answered_s"] = round(time.monotonic() - began, 1)

    waiter = threading.Thread(target=execute_during_start, daemon=True)
    waiter.start()
    try:
        st, started, answered_s = start_timed(big)
    finally:
        unthrottle()
        over.set()
    waiter.join(timeout=600)
    state = stack.get(big)["state"]
    whole = state == "Running" and guest(big, "cd /home/developer; cat fill.* | sha256sum | cut -c1-16", timeout_secs=3600).strip() == filled
    fills = fills_logged()[fills_before:]
    check("B1 a cold Start that restores for longer than 300 s answers 200 when the Sandbox runs", st == 200 and answered_s > 300 and whole,
          {"status": st, "answered_s": answered_s, "state": state, "whole": whole, "restore_ms": started.get("restore_ms"), "boot_ms": started.get("boot_ms"), "error": started.get("error"), "mbit": args.mbit})
    check("B2 an Execute sent during that Start waits for it and is launched", executed.get("status") == 202,
          {k: executed.get(k) for k in ("status", "answered_s")} | {"error": (executed.get("body") or {}).get("error")})
    report["restore_fills"] = [{"bytes": int(b), "writing_s": float(s), "longest_gap_ms": int(g), "outcome": o} for b, s, g, o in fills]
    check("B3 the node logged the restore's longest time between two writes", any(o == "done" and int(b) >= args.fill * GIB for b, _, _, o in fills), report["restore_fills"])
    stack.stop(big)
    lose_local_disk(big)

    # C
    rustfs = stack.procs["rustfs"]
    paused = {}
    over = threading.Event()

    def pause_when_under_way():
        while stack.get(big)["state"] != "Starting":
            if over.wait(0.2):
                return
        # Under way: the manifest was opened and objects come.
        if over.wait(15):
            return
        paused["at"] = time.monotonic()
        run_cmd(["kill", "-STOP", str(rustfs.pid)])

    pauser = threading.Thread(target=pause_when_under_way, daemon=True)
    pauser.start()
    try:
        st, body, answered_s = start_timed(big)
        answered_at = time.monotonic()
    finally:
        over.set()
        pauser.join(timeout=120)
        run_cmd(["kill", "-CONT", str(rustfs.pid)])
    after_pause_s = round(answered_at - paused["at"], 1) if "at" in paused else None
    state = stack.get(big)["state"]
    check("C1 a restore whose object store stops answering fails about its stall bound after the pause, with restore_stalled",
          st == 503 and "restore_stalled" in str(body.get("error")) and after_pause_s is not None and PROGRESS_STALL_SECS - 5 <= after_pause_s <= PROGRESS_STALL_SECS + 60,
          {"status": st, "error": body.get("error"), "answered_s": answered_s, "after_pause_s": after_pause_s, "stall_bound_s": PROGRESS_STALL_SECS})
    check("C2 the Sandbox is Stopped after it", state == "Stopped", {"state": state})
    st, started, answered_s = start_timed(big)
    whole = st == 200 and guest(big, "cd /home/developer; cat fill.* | sha256sum | cut -c1-16", timeout_secs=3600).strip() == filled
    check("C3 once the store answers, the next Start brings the files back", whole, {"status": st, "answered_s": answered_s, "restore_ms": started.get("restore_ms")})
    report["restore_fills"] = [{"bytes": int(b), "writing_s": float(s), "longest_gap_ms": int(g), "outcome": o} for b, s, g, o in fills_logged()]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--git-commit", required=True)
    ap.add_argument("--label", required=True)
    ap.add_argument("--disk", type=int, default=24)
    ap.add_argument("--fill", type=int, default=20)
    ap.add_argument("--mbit", type=int, default=400)
    lab_stack.slice.lab_images.add_arguments(ap)
    args = ap.parse_args()
    lab_stack.slice.lab_images.configure(args)
    assert 10 <= args.disk <= 80 and 1 <= args.fill <= args.disk - 4 and args.mbit > 0
    report = {"experiment": "exp52-start-progress", "git_commit": args.git_commit, "host_kernel": run_cmd(["uname", "-r"]).stdout.strip(), "checks": {}}

    def check(name, ok, detail=None):
        report["checks"][name] = {"passed": bool(ok), "detail": detail}
        print(("ok   " if ok else "FAIL ") + name, detail, flush=True)

    control_args = ["--idle-stop-default-secs", "0", "--max-disk-gib", "80", "--autosave-interval-secs", "0"]
    node_args = ["--disk-mib-per-sec", "0", "--disk-iops", "0"]
    try:
        # The disk, its trash while it is wiped, two save lanes as large, the base image and room.
        with Stack(args.git_commit, control_args=control_args, node_args=node_args, group_size_gib=5 * args.disk + 10) as stack:
            try:
                measure(stack, args, report, check)
            finally:
                unthrottle()
                report["node_log_errors"] = [line for line in stack.node_log().splitlines() if "ERROR" in line][-20:]
    except BaseException:
        check("the script ran to its end", False, traceback.format_exc())

    report["all_passed"] = all(c["passed"] for c in report["checks"].values())
    lab_stack.write_receipt(f"exp52-start-progress-{args.label}", args.git_commit, report)
    print("ALL PASSED" if report["all_passed"] else "FAILED", flush=True)
    sys.exit(0 if report["all_passed"] else 1)


if __name__ == "__main__":
    main()
