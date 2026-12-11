"""exp53: a save is bounded by its progress, not by time (ADR 0027), on a real node, VM and object
store.

  --case large   a disk of `--disk` GiB rewritten whole with `--fill` GiB of data that does not
                 compress, saved by `--save-by` a Snapshot of the running disk (the lane path,
                 staging included) or a Stop (at rest), then its local disk lost and a cold Start
                 that restores it: both answer when done, however long they take, the save longer
                 than the 540 s a save used to have; the files are the same; the node's log says
                 the longest time the save moved nothing
  --case stall   a Snapshot whose object store stops answering (SIGSTOP of the local RustFS) once
                 its upload is under way: it fails `stalled` about the stall bound after the pause,
                 and once the store answers again the next Snapshot succeeds

  python3 spike/exp53_save_progress.py --git-commit <sha> --label <lab> --case large --disk 100 --fill 88 --save-by stop \\
      [--pool-device /dev/nvmeXnYpZ] [--lanes 1] [--s3-env <file>] [--artifacts <dir or URL>]

With `--s3-env` (a file with ORTAM_S3_ENDPOINT, _REGION, _ACCESS_KEY, _SECRET_KEY, and
$ORTAM_LAB_BUCKET_PREFIX set) the saves go to a bucket made for the run and deleted after it, over
the server's own link; otherwise to a local RustFS.
"""

import argparse
import json
import os
import re
import sys
import threading
import time
import traceback
from pathlib import Path

import lab_bucket
import lab_stack
from lab_stack import API, Stack, http_json, lv_of, run_cmd

GIB = 1 << 30
# The node's log is coloured: its fields are read without the colours.
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def plain_log(stack):
    return ANSI.sub("", stack.node_log())
PROTO = (Path(__file__).resolve().parent.parent / "crates/proto/src/lib.rs").read_text()
STALL_SECS = int(re.search(r"pub const PROGRESS_STALL_SECS: u64 = (\d+);", PROTO).group(1))
OLD_DEADLINE_SECS = 540


def measure_large(stack, args, report, check):
    def guest(sandbox, script, timeout_secs=300):
        info, out = stack.sh(sandbox, "set -e -o pipefail; " + script, timeout_secs=timeout_secs)
        assert info["outcome"] == "exited" and info["exit_code"] == 0, (script, info, out)
        return out

    def lose_local_disk(sandbox):
        """The local disk is gone, as after an eviction (exp36, exp52)."""
        stack.procs["node"].kill()
        stack.procs["node"].wait(timeout=20)
        lvs = run_cmd(["bash", "-c", f"lvs --noheadings -o lv_name {stack.vg} | awk '{{print $1}}' | grep -xF '{lv_of(sandbox)}'"]).stdout.split()
        assert lvs == [lv_of(sandbox)], f"the disk to lose is not there: {lvs}"
        for n, lv in enumerate(lvs):
            run_cmd(["lvrename", stack.vg, lv, f"trash_{int(time.time())}{n:04d}"])
        stack.spawn_node()

    def saves_logged():
        """Every save the node logged the end of: its kind, how long it worked without moving at
        most, and how long it took on the node from its request."""
        saves = []
        for what, fields in re.findall(r"(a save of a running disk ended|a Stop's save ended)(.*)", plain_log(stack)):
            got = dict(re.findall(r"(longest_still_ms|node_ms)=(\d+)", fields))
            saves.append({"what": what, **{k: int(v) for k, v in got.items()}})
        return saves

    def cold_start(sandbox):
        """Started on a disk restored from object storage; the room of a disk this node still
        holds is made first (evicted, wiped: `space_being_cleared`), as exp36's is."""
        began = time.monotonic()
        while True:
            st, started = http_json("POST", f"{API}/v1/sandboxes/{sandbox}/start", {}, timeout=5400)
            later = st == 503 and any(word in json.dumps(started) for word in ("space_being_cleared", "cluster_endpoints_not_known"))
            if not later or time.monotonic() - began > 1800:
                break
            time.sleep(10)
        return st, started, round(time.monotonic() - began, 1)

    big = stack.create("big", size="medium", disk_gib=args.disk)
    stack.start(big)
    # What a user can write into the disk: its filesystem's size, used and free to them (ext4
    # keeps a reserve for root).
    size, used, free = guest(big, "df -B1 --output=size,used,avail /home/developer | tail -1").split()
    report["filesystem"] = {"disk_bytes": args.disk * GIB, "size_bytes": int(size), "used_bytes": int(used), "free_to_the_user_bytes": int(free), "written_bytes": args.fill * GIB}
    if args.fill * GIB > int(free):
        raise SystemExit(f"--fill {args.fill} GiB does not fit: {int(free) / GIB:.1f} GiB are free to the user")
    began = time.monotonic()
    # Four writers of 1 GiB files of random bytes: a disk rewritten whole with data that does not
    # compress (the filesystem's own blocks aside).
    filled = guest(big, f"cd /home/developer; seq {args.fill} | xargs -P4 -I{{}} sh -c 'head -c 1G /dev/urandom > fill.{{}}'; sync; cat fill.* | sha256sum | cut -c1-16", timeout_secs=7200).strip()
    report["fill_s"] = round(time.monotonic() - began, 1)

    if args.save_by == "snapshot":
        began = time.monotonic()
        st, snap = http_json("POST", f"{API}/v1/sandboxes/{big}/snapshots", {}, timeout=5400)
        answered_s = round(time.monotonic() - began, 1)
        saved = [s for s in saves_logged() if s["what"] == "a save of a running disk ended"]
    else:
        began = time.monotonic()
        st, snap = http_json("POST", f"{API}/v1/sandboxes/{big}/stop", {}, timeout=5400)
        answered_s = round(time.monotonic() - began, 1)
        saved = [s for s in saves_logged() if s["what"] == "a Stop's save ended"]
    node_ms = saved[-1].get("node_ms") if saved else None
    ok = st in (200, 201) and (args.save_by == "snapshot" or snap.get("save_status") == "current")
    check(f"A1 a {args.save_by} of the disk rewritten whole is saved, the save on the node longer than 540 s",
          ok and node_ms is not None and node_ms > OLD_DEADLINE_SECS * 1000,
          {"status": st, "answered_s": answered_s, "node_s": node_ms and round(node_ms / 1000, 1),
           "after_the_node_s": node_ms and round(answered_s - node_ms / 1000, 1), "error": snap.get("error"), "fill_gib": args.fill, "disk_gib": args.disk})
    report["saves"] = saves_logged()
    longest = saved[-1].get("longest_still_ms") if saved else None
    check("A2 the node logged the save's longest time without moving, well under the stall bound",
          longest is not None and longest < STALL_SECS * 1000 / 3, {"longest_still_ms": longest, "stall_bound_s": STALL_SECS})

    if args.save_by == "snapshot":
        # What the Snapshot holds, restored on its own: a clone of it, started cold once the
        # original is stopped (its disk is then the room the clone takes).
        stack.stop(big)
        restored = stack.create("from-snapshot", size="medium", snapshot_id=snap["id"])
    else:
        lose_local_disk(big)
        restored = big
    st, started, start_s = cold_start(restored)
    whole = st == 200 and guest(restored, "cd /home/developer; cat fill.* | sha256sum | cut -c1-16", timeout_secs=7200).strip() == filled
    check("A3 a cold Start restores what was saved from object storage, and the files are the same", whole and started.get("restored_from_s3") is True,
          {"status": st, "answered_s": start_s, "restored_from_s3": started.get("restored_from_s3"), "restore_ms": started.get("restore_ms"), "boot_ms": started.get("boot_ms"), "error": started.get("error")})
    fills = re.findall(r"filled the disk: (\d+) bytes in ([\d.]+) s, at most (\d+) ms between two writes \((\w+)\)", plain_log(stack))
    report["restore_fills"] = [{"bytes": int(b), "writing_s": float(s), "longest_gap_ms": int(g), "outcome": o} for b, s, g, o in fills]
    stack.stop(restored)


def measure_stall(stack, args, report, check):
    def guest(sandbox, script, timeout_secs=300):
        info, out = stack.sh(sandbox, "set -e -o pipefail; " + script, timeout_secs=timeout_secs)
        assert info["outcome"] == "exited" and info["exit_code"] == 0, (script, info, out)
        return out

    rustfs = stack.procs["rustfs"]
    big = stack.create("big", size="medium", disk_gib=args.disk)
    stack.start(big)
    guest(big, f"cd /home/developer; seq {args.fill} | xargs -P4 -I{{}} sh -c 'head -c 1G /dev/urandom > fill.{{}}'; sync", timeout_secs=3600)
    paused, over = {}, threading.Event()

    def pause_once_uploading():
        # The upload is under way once its first objects are stored: the store's own count.
        data = Path(lab_stack.STATE_ROOT)
        # `du` fails when a file goes away while it counts (the store renames as it writes).
        stored = lambda: int((run_cmd(["du", "-sb", str(data)], check=False).stdout.split() or ["0"])[0])
        before = stored()
        while not over.wait(0.5):
            if stored() > before + 512 * (1 << 20):
                paused["at"] = time.monotonic()
                run_cmd(["kill", "-STOP", str(rustfs.pid)])
                return

    pauser = threading.Thread(target=pause_once_uploading, daemon=True)
    pauser.start()
    let_go = lambda: len(re.findall(r"a save let go of its lane", plain_log(stack)))
    try:
        let_go_before = let_go()
        began = time.monotonic()
        st, body = http_json("POST", f"{API}/v1/sandboxes/{big}/snapshots", {}, timeout=5400)
        answered_at = time.monotonic()
        # Still paused: the stalled save lets go of the one lane, its uploads given up.
        while let_go() == let_go_before and time.monotonic() - answered_at < 60:
            time.sleep(1)
        lane_let_go_s = round(time.monotonic() - answered_at, 1) if let_go() > let_go_before else None
    finally:
        over.set()
        pauser.join(timeout=60)
        run_cmd(["kill", "-CONT", str(rustfs.pid)])
    after_pause_s = round(answered_at - paused["at"], 1) if "at" in paused else None
    stalled = "stalled: nothing moved for" in json.dumps(body)
    check("B1 a Snapshot whose object store stops answering mid-upload fails about its stall bound after the pause, as stalled",
          st >= 500 and after_pause_s is not None and STALL_SECS - 5 <= after_pause_s <= STALL_SECS + 60 and stalled,
          {"status": st, "error": body.get("error"), "answered_s": round(answered_at - began, 1), "after_pause_s": after_pause_s, "stall_bound_s": STALL_SECS})
    check("B2 the stalled save let go of the one lane while the store was still paused", lane_let_go_s is not None, {"after_the_answer_s": lane_let_go_s})
    st, body = http_json("POST", f"{API}/v1/sandboxes/{big}/snapshots", {}, timeout=5400)
    check("B3 once the store answers, the next Snapshot is saved", st in (200, 201), {"status": st, "error": body.get("error")})
    stack.stop(big)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--git-commit", required=True)
    ap.add_argument("--label", required=True)
    ap.add_argument("--case", choices=["large", "stall"], required=True)
    ap.add_argument("--disk", type=int, default=24)
    ap.add_argument("--fill", type=int, default=20)
    ap.add_argument("--save-by", choices=["snapshot", "stop"], default="stop")
    ap.add_argument("--lanes", type=int, default=2)
    ap.add_argument("--pool-device", default="")
    ap.add_argument("--s3-env", default="")
    lab_stack.slice.lab_images.add_arguments(ap)
    args = ap.parse_args()
    lab_stack.slice.lab_images.configure(args)
    assert 10 <= args.disk <= 100 and 1 <= args.fill <= args.disk - 4 and 1 <= args.lanes <= 4
    assert not (args.case == "stall" and args.s3_env), "the stall pauses the local RustFS"
    assert args.case != "stall" or args.lanes == 1, "the stall is run with one lane, whose release it checks"
    report = {"experiment": "exp53-save-progress", "case": args.case, "save_by": args.save_by if args.case == "large" else "snapshot", "lanes": args.lanes,
              "git_commit": args.git_commit, "host_kernel": run_cmd(["uname", "-r"]).stdout.strip(), "checks": {}}

    def check(name, ok, detail=None):
        report["checks"][name] = {"passed": bool(ok), "detail": detail}
        print(("ok   " if ok else "FAIL ") + name, detail, flush=True)

    s3, bucket_cli = None, None
    if args.s3_env:
        import boto3
        from botocore.config import Config
        env = dict(line.strip().split("=", 1) for line in Path(args.s3_env).read_text().splitlines() if "=" in line and not line.startswith("#"))
        s3 = {"endpoint": env["ORTAM_S3_ENDPOINT"], "region": env["ORTAM_S3_REGION"], "access_key": env["ORTAM_S3_ACCESS_KEY"],
              "secret_key": env["ORTAM_S3_SECRET_KEY"]}
        bucket_cli = boto3.client("s3", endpoint_url=s3["endpoint"], region_name=s3["region"], aws_access_key_id=s3["access_key"],
                                  aws_secret_access_key=s3["secret_key"], config=Config(signature_version="s3v4", s3={"addressing_style": "path"}))
        s3["bucket"] = lab_bucket.make(bucket_cli, os.environ["ORTAM_LAB_BUCKET_PREFIX"])
    report["object_store"] = "remote, over the server's link" if s3 else "local RustFS"
    control_args = ["--idle-stop-default-secs", "0", "--max-disk-gib", str(max(args.disk, 20)), "--autosave-interval-secs", "0"]
    node_args = ["--disk-mib-per-sec", "0", "--disk-iops", "0", "--lanes", str(args.lanes)]
    # The disk, its trash while it is wiped, the lanes as large, the base image and room.
    group = (2 + args.lanes) * args.disk + 10
    try:
        with Stack(args.git_commit, control_args=control_args, node_args=node_args, group_size_gib=group,
                   pool_devices=[args.pool_device] if args.pool_device else (), s3=s3) as stack:
            try:
                (measure_large if args.case == "large" else measure_stall)(stack, args, report, check)
            finally:
                report["node_log_errors"] = [line for line in stack.node_log().splitlines() if "ERROR" in line][-20:]
    except BaseException:
        check("the script ran to its end", False, traceback.format_exc())
    finally:
        if bucket_cli is not None:
            # Everything the run stored goes with its bucket: by the name it was made with, only.
            report["bucket_deleted"] = lab_bucket.delete(bucket_cli, s3["bucket"])

    report["all_passed"] = all(c["passed"] for c in report["checks"].values())
    lab_stack.write_receipt(f"exp53-save-progress-{args.case}-{args.label}", args.git_commit, report)
    print("ALL PASSED" if report["all_passed"] else "FAILED", flush=True)
    sys.exit(0 if report["all_passed"] else 1)


if __name__ == "__main__":
    main()
