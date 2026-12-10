"""exp36: a Sandbox's disk and compute size changed while it is Stopped (ADR 0027), on a real
node, VM and object store, with the disks as linear volumes of the node's volume group (ADR 0025).

  A  create 20 GiB, stop, grow to 40 and to `large`, start: warm, the filesystem has 40 GiB, the
     VM has the vCPUs and the memory, the files are as they were; data past the old end of the disk
  B  the saves after a grow are incremental, and a Snapshot is of the grown disk
  C  the local disk is gone: the cold Start restores a saved 40 GiB disk, and a 40 GiB save onto
     a disk grown to 50
  D  clones of the Snapshot: its own size, larger, and one that is smaller refused
  E  refusals: shrink, above the limit, Running
  F  a crash between LVM's commit and the kernel's table: the next Start has the whole disk
  W  a Start whose VM is never launched (the cloud-hypervisor binary cannot be run for a moment):
     the next Start is warm and the files are as they were
  G  the node killed at random moments of a Start that grows, `--kills` times; each time the next
     Start has the disk and the files
  H  how long the boot takes with a grow from 20 to 80 GiB, what the guest then writes for it,
     and compute back to `small`
  I  with `--full <GiB>`: a disk of that size filled with data that does not compress, saved by a
     Stop and restored by a cold Start, object storage on the same host (needs about five times
     the size of disk space, and the node runs without disk limits)

  python3 spike/exp36_resize.py --git-commit <sha> --label <lab> [--kills 8] [--full 80] [--pool-device <empty device> ...]

Every disk is a volume of its full size, and the two save lanes are each as large as the largest
disk, so the group is made `--group-gib` (360 by default; with `--full`, five times the size more).

A kill that cuts off a Start costs about seven minutes: Control waits for the node's word on it.
"""

import argparse
import json
import os
import random
import re
import subprocess
import sys
import threading
import time
import traceback

import lab_stack
from lab_stack import API, SPIKE_DIR, STATE_ROOT, Stack, http_json, lv_of, run_cmd

GIB = 1 << 30
MIB = 1 << 20


def measure(stack, args, report, check):
    def patch(sandbox, **body):
        return http_json("PATCH", f"{API}/v1/sandboxes/{sandbox}", body)

    def snapshot(sandbox):
        return http_json("POST", f"{API}/v1/sandboxes/{sandbox}/snapshots", {}, timeout=900)

    def guest(sandbox, script, timeout_secs=300):
        """Runs `script`, all of which must work."""
        info, out = stack.sh(sandbox, "set -e -o pipefail; " + script, timeout_secs=timeout_secs)
        assert info["outcome"] == "exited" and info["exit_code"] == 0, (script, info, out)
        return out

    def stored_mib():
        return int(run_cmd(["du", "-sm", str(STATE_ROOT / "rustfs")], timeout=600).stdout.split()[0])

    def look(sandbox):
        """What the guest sees of itself."""
        out = guest(sandbox, "lsblk -bdno SIZE /dev/vda; df -B1 --output=size / | tail -1; nproc; awk '/MemTotal/ {print $2}' /proc/meminfo; sha256sum /home/developer/kept | cut -c1-16")
        disk, fs, cpus, mem_kib, kept = out.split()
        return {"disk_gib": int(disk) / GIB, "fs_gib": round(int(fs) / GIB, 2), "vcpus": int(cpus), "mem_mib": int(mem_kib) // 1024, "kept": kept}

    def fits(seen, disk_gib, vcpus, ram_mib, kept):
        # ext4 keeps 1.6% for inode tables; the guest kernel keeps some of the memory.
        return (seen["disk_gib"] == disk_gib and 0.96 * disk_gib < seen["fs_gib"] <= disk_gib
                and seen["vcpus"] == vcpus and 0.9 * ram_mib < seen["mem_mib"] <= ram_mib and seen["kept"] == kept)

    def lvs_of(sandbox):
        return run_cmd(["bash", "-c", f"lvs --noheadings -o lv_name {stack.vg} | awk '{{print $1}}' | grep -xF '{lv_of(sandbox)}' || true"]).stdout.split()

    def lose_local_disk(sandbox):
        """The local disk is gone, as after an eviction. Its volume becomes trash, which the node
        wipes before its extents are free again (ADR 0025, point 4: free extents read zero)."""
        stack.procs["node"].kill()
        stack.procs["node"].wait(timeout=20)
        for lv in lvs_of(sandbox):
            run_cmd(["lvrename", stack.vg, lv, f"trash_{random.getrandbits(64):016x}"])
        stack.spawn_node()

    # A
    a = stack.create("grow", disk_gib=20)
    stack.start(a)
    guest(a, "head -c 256M /dev/urandom > /home/developer/kept; sync")
    before = look(a)
    kept = before["kept"]
    check("A0 the disk and the size asked for", fits(before, 20, 2, 2048, kept), before)
    stack.stop(a)
    st, changed = patch(a, size="large", disk_gib=40)
    check("A1 changed while Stopped", st == 200 and (changed["size"], changed["disk_gib"]) == ("large", 40), changed)
    started = stack.start(a)
    seen = look(a)
    check("A2 a warm Start has the grown disk and the compute size", not started["restored_from_s3"] and fits(seen, 40, 4, 8192, kept), {"started": started, "seen": seen})
    # A file whose blocks are past the old end of the disk.
    where = guest(a, "fallocate -l 24G /home/developer/hole && for at in 8192 16384 24000; do dd if=/dev/urandom of=/home/developer/hole bs=1M count=16 seek=$at conv=notrunc status=none; done; sync; "
                           "filefrag -v -b1048576 /home/developer/hole | awk '$1 ~ /^[0-9]+:$/ && !/unwritten/ {print $5}' | tr -d .: | sort -n | tail -1; sha256sum /home/developer/hole | cut -c1-16")
    last_mib, hole = where.split()
    check("A3 data is past the old end of the disk", int(last_mib) > 20 * 1024, {"last_extent_ends_at_mib": int(last_mib)})

    # B
    before_mib = stored_mib()
    st, snap = snapshot(a)
    by_snapshot = stored_mib() - before_mib
    snapshots = http_json("GET", f"{API}/v1/snapshots")[1]["snapshots"]
    of_40 = next((s for s in snapshots if s["id"] == snap.get("id")), {})
    check("B1 a Snapshot of the grown disk", st in (200, 201) and of_40.get("disk_bytes") == 40 * GIB, {"status": st, "snapshot": of_40})
    stopped = stack.stop(a)
    by_stop = stored_mib() - before_mib - by_snapshot
    # 48 MiB were written to the file, and the grown filesystem's own blocks. The disk holds
    # another 256 MiB of random data, saved before.
    check("B2 the Stop saved it, and both saves what changed", stopped["save_status"] == "current" and 40 < by_snapshot < 150 and by_stop < 50,
          {"stop": stopped, "snapshot_stored_mib": by_snapshot, "stop_stored_mib": by_stop})

    # C
    lose_local_disk(a)
    started = stack.start(a)
    again = guest(a, "sha256sum /home/developer/hole | cut -c1-16")
    seen = look(a)
    check("C1 a cold Start restores the grown disk", started["restored_from_s3"] and fits(seen, 40, 4, 8192, kept) and again.strip() == hole, {"started": started, "seen": seen})
    stack.stop(a)
    st, _ = patch(a, disk_gib=50)
    lose_local_disk(a)
    started = stack.start(a)
    again = guest(a, "sha256sum /home/developer/hole | cut -c1-16")
    seen = look(a)
    check("C2 a cold Start restores a 40 GiB save onto a 50 GiB disk", st == 200 and started["restored_from_s3"] and fits(seen, 50, 4, 8192, kept) and again.strip() == hole, {"started": started, "seen": seen})
    stopped = stack.stop(a)
    check("C3 and it is saved", stopped["save_status"] == "current", stopped)

    # D
    st, body = http_json("POST", f"{API}/v1/sandboxes", {"name": "clone-small", "snapshot_id": snap["id"], "disk_gib": 39})
    check("D1 a clone smaller than its Snapshot is refused", st == 409, body)
    for name, body, disk in (("clone-same", {}, 40), ("clone-larger", {"disk_gib": 60}, 60)):
        clone = stack.create(name, snapshot_id=snap["id"], **body)
        stack.start(clone)
        seen = look(clone)
        check(f"D2 {name}", fits(seen, disk, 2, 2048, kept), seen)
        stack.stop(clone)

    # E
    check("E1 shrink is refused", patch(a, disk_gib=49)[0] == 409)
    check("E2 above the limit is refused", patch(a, disk_gib=81)[0] == 400)
    stack.start(a)
    check("E3 a change while Running is refused", patch(a, disk_gib=60)[0] == 409 and patch(a, size="small")[0] == 409 and patch(a, disk_gib=50, size="large")[0] == 200)
    stack.stop(a)

    # F: LVM has committed the new size, the kernel still has the old table, as a node killed
    # between the two leaves it. The node is down meanwhile: a running node puts the table right
    # at its next look at the group.
    dm = f"{stack.vg.replace('-', '--')}-{lv_of(a).replace('-', '--')}"
    old_table = run_cmd(["dmsetup", "table", dm]).stdout
    assert patch(a, disk_gib=52)[0] == 200
    stack.procs["node"].kill()
    stack.procs["node"].wait(timeout=20)
    run_cmd(["lvextend", "-L", "52G", f"{stack.vg}/{lv_of(a)}"])
    # Loaded first, so that the device is suspended for the swap alone, and resumed whatever
    # happens.
    subprocess.run(["dmsetup", "load", dm], input=old_table, text=True, check=True, timeout=30)
    try:
        run_cmd(["dmsetup", "suspend", dm], timeout=30)
    finally:
        run_cmd(["dmsetup", "resume", dm], timeout=30)
    behind = int(run_cmd(["blockdev", "--getsize64", f"/dev/{stack.vg}/{lv_of(a)}"]).stdout) // GIB
    stack.spawn_node()
    started = stack.start(a)
    seen = look(a)
    check("F a resize cut off between LVM and the kernel is finished by the next Start", behind == 50 and not started["restored_from_s3"] and fits(seen, 52, 4, 8192, kept), {"device_gib_before": behind, "started": started, "seen": seen})
    stack.stop(a)

    # W: a Start whose VM is never launched leaves the saved disk warm. The cloud-hypervisor
    # binary cannot be run for a moment: systemd-run's exec fails after the node wrote the booting
    # record in place of the saved one and before the guest could write anything; the node puts
    # the saved record back. The next Start boots the disk, which still has the guest's files.
    w = stack.create("unlaunched", disk_gib=20)
    stack.start(w)
    guest(w, "head -c 8M /dev/urandom > /home/developer/kept; sync")
    kept_w = look(w)["kept"]
    stack.stop(w)
    ch = os.path.realpath(SPIKE_DIR / "bin/cloud-hypervisor")
    mode = os.stat(ch).st_mode
    os.chmod(ch, 0o644)
    try:
        st_w, refused = http_json("POST", f"{API}/v1/sandboxes/{w}/start", {}, timeout=400)
    finally:
        os.chmod(ch, mode)
    # Control's next look at the node's disks (a heartbeat, every 3 s) shows it warm again: one
    # after the refusal, not one from before it.
    time.sleep(4)
    by = time.monotonic() + 30
    while True:
        stopped_w = http_json("GET", f"{API}/v1/sandboxes/{w}")[1]
        if stopped_w.get("next_start") == "warm" or time.monotonic() > by:
            break
        time.sleep(1)
    started = stack.start(w)
    seen = look(w)
    launch_failed = "systemd-run" in json.dumps(refused)
    check("W a Start whose VM was never launched leaves the saved disk warm",
          st_w != 200 and launch_failed and stopped_w["state"] == "Stopped" and stopped_w.get("next_start") == "warm"
          and not started["restored_from_s3"] and seen["kept"] == kept_w,
          {"refused": [st_w, refused], "the_launch_failed": launch_failed, "after_refusal": {k: stopped_w.get(k) for k in ("state", "next_start")}, "started": started, "seen": seen, "kept_before": kept_w})
    stack.stop(w)

    # G
    g = stack.create("killed", disk_gib=20)
    stack.start(g)
    guest(g, "head -c 8M /dev/urandom > /home/developer/kept; sync")
    kept_g = look(g)["kept"]
    stack.stop(g)
    rounds, disk = [], 20
    for n in range(args.kills):
        disk += 1
        st, _ = patch(g, disk_gib=disk)
        assert st == 200
        answers = []

        def start_it():
            try:
                answers.append(http_json("POST", f"{API}/v1/sandboxes/{g}/start", {"recover": True}, timeout=400)[0])
            except Exception as e:
                answers.append(str(e))

        starting = threading.Thread(target=start_it)
        starting.start()
        delay = random.uniform(0.0, 1.2)
        time.sleep(delay)
        stack.procs["node"].kill()
        stack.procs["node"].wait(timeout=20)
        starting.join()
        size_after = run_cmd(["lvs", "--noheadings", "--units", "g", "--nosuffix", "-o", "lv_size", f"{stack.vg}/{lv_of(g)}"], check=False).stdout.strip()
        stack.spawn_node()
        # Control settles what the cut off Start came to; then it is started for good.
        deadline = time.monotonic() + 900
        while True:
            now = stack.get(g)
            if now["state"] == "Running" or time.monotonic() > deadline:
                break
            if now["state"] in ("Stopped", "Lost"):
                http_json("POST", f"{API}/v1/sandboxes/{g}/start", {"recover": True}, timeout=400)
            time.sleep(1)
        seen = look(g) if now["state"] == "Running" else None
        rounds.append({"killed_after_s": round(delay, 2), "answer": answers[0], "lv_gib": size_after, "state": now["state"], "seen": seen, "ok": seen is not None and fits(seen, disk, 2, 2048, kept_g)})
        print(rounds[-1], flush=True)
        if seen is None:
            break
        stack.stop(g)
    report["kill_rounds"] = rounds
    check("G every killed Start was followed by one with the whole disk and the files", len(rounds) == args.kills and all(r["ok"] for r in rounds), {"rounds": len(rounds)})

    # H
    h = stack.create("boot", disk_gib=20)
    first = stack.start(h)
    guest(h, "head -c 8M /dev/urandom > /home/developer/kept; sync")
    kept_h = look(h)["kept"]
    stack.stop(h)
    plain = stack.start(h)
    stack.stop(h)
    assert patch(h, disk_gib=80)[0] == 200
    began = time.monotonic()
    grown = stack.start(h)
    whole = round(time.monotonic() - began, 2)
    seen = look(h)
    def written():
        return int(guest(h, "awk '$3 == \"vda\" {print $10}' /proc/diskstats")) * 512 // MIB

    at_boot = written()
    time.sleep(300)
    after = written()
    _, early = stack.sh(h, "journalctl -b -o short-monotonic -t kernel | grep -i 'resiz' | tail -2")
    check("H the boot with a grow from 20 to 80 GiB", fits(seen, 80, 2, 2048, kept_h), {
        "first_boot_ms": first["boot_ms"], "warm_boot_ms": plain["boot_ms"], "boot_with_grow_ms": grown["boot_ms"], "start_with_grow_s": whole,
        "guest_wrote_mib_at_boot": at_boot, "guest_wrote_mib_in_5_min_after": after - at_boot, "kernel": re.sub(r"\s+", " ", early), "seen": seen})
    stack.stop(h)

    st, back = patch(a, size="small")
    stack.start(a)
    seen = look(a)
    check("H2 compute back to small", st == 200 and fits(seen, 52, 2, 2048, kept), seen)
    if args.full:
        stack.stop(a)
        full = stack.create("full", size="large", disk_gib=args.full)
        stack.start(full)
        guest(full, "head -c 8M /dev/urandom > /home/developer/kept; sync")
        kept_full = look(full)["kept"]
        # All but 2 GiB of what is free to a user, in files of 1 GiB, four at a time. ext4 keeps
        # 5% for root and 2% for itself, and the system is 2 GiB.
        files, filled = guest(full, "cd /home/developer; n=$(( $(df -BG --output=avail / | tail -1 | tr -dc 0-9) - 2 )); seq $n | xargs -P4 -I{} sh -c 'head -c 1G /dev/urandom > fill.{}'; sync; "
                                    "cat fill.* | wc -c | awk '{print $1 / 2^30}'; cat fill.* | sha256sum | cut -c1-16", timeout_secs=3600).split()
        check("I0 the disk is full of random data", float(files) >= 0.93 * args.full - 8, {"gib": files})
        began = time.monotonic()
        st, stopped = http_json("POST", f"{API}/v1/sandboxes/{full}/stop", {}, timeout=900)
        stop_s = round(time.monotonic() - began, 1)
        retried = 0
        while stopped.get("save_status") != "current" and retried < 20:
            time.sleep(30)
            retried += 1
            stopped = stack.get(full)
        check("I1 the Stop saved a full disk", st == 200 and stopped["save_status"] == "current" and retried == 0, {"status": st, "stop_s": stop_s, "save_status": stopped.get("save_status"), "looked_again": retried})
        if stopped.get("save_status") == "current":
            lose_local_disk(full)
            began = time.monotonic()
            st, started = http_json("POST", f"{API}/v1/sandboxes/{full}/start", {}, timeout=900)
            answered_s = round(time.monotonic() - began, 1)
            while (state := stack.get(full)["state"]) == "Starting" and time.monotonic() - began < 3600:
                time.sleep(1)
            up_s = round(time.monotonic() - began, 1)
            whole = False
            if state == "Running":
                again = guest(full, "cd /home/developer; cat fill.* | sha256sum | cut -c1-16", timeout_secs=3600)
                whole = fits(look(full), args.full, 4, 8192, kept_full) and again.strip() == filled
            check("I2 a cold Start restored it, within its caller's wait", whole and st == 200,
                  {"status": st, "state": state, "whole": whole, "answered_s": answered_s, "up_s": up_s, "restore_ms": started.get("restore_ms"), "boot_ms": started.get("boot_ms")})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--git-commit", required=True)
    ap.add_argument("--label", required=True)
    ap.add_argument("--kills", type=int, default=8)
    ap.add_argument("--full", type=int, default=0)
    ap.add_argument("--group-gib", type=int, default=360)
    ap.add_argument("--pool-device", action="append", default=[], help="the node's group on this empty device, not on a loop file (more than once: on all of them)")
    args = ap.parse_args()
    assert 0 <= args.kills <= 60 and (args.full == 0 or 20 <= args.full <= 80)
    report = {"experiment": "exp36-resize", "git_commit": args.git_commit, "host_kernel": run_cmd(["uname", "-r"]).stdout.strip(), "checks": {}}

    def check(name, ok, detail=None):
        report["checks"][name] = {"passed": bool(ok), "detail": detail}
        print(("ok   " if ok else "FAIL ") + name, detail, flush=True)

    control_args = ["--idle-stop-default-secs", "0", "--max-disk-gib", "80", "--autosave-interval-secs", "0", "--save-retry-base-secs", "2"]
    node_args = ["--disk-mib-per-sec", "0", "--disk-iops", "0"] if args.full else []
    try:
        group = args.group_gib + (5 * args.full if args.full else 0)
        with Stack(args.git_commit, control_args=control_args, node_args=node_args, pool_devices=args.pool_device, group_size_gib=group) as stack:
            try:
                measure(stack, args, report, check)
            finally:
                report["node_log_errors"] = [line for line in stack.node_log().splitlines() if "ERROR" in line][-20:]
    except BaseException:
        # Whatever went wrong, the receipt says so and holds what was found until then.
        check("the script ran to its end", False, traceback.format_exc())

    report["all_passed"] = all(c["passed"] for c in report["checks"].values())
    lab_stack.write_receipt(f"exp36-resize-{args.label}", args.git_commit, report)
    print("ALL PASSED" if report["all_passed"] else "FAILED", flush=True)
    sys.exit(0 if report["all_passed"] else 1)


if __name__ == "__main__":
    main()
