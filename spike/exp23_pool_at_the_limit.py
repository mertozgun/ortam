"""The capacity rule at its limit, through the whole stack, on a pool of its own (never the
lab's pool).

A pool is made just large enough for three `small` Sandboxes under the rule
(`ortam_proto::pool_space_needed_mib`: three times every disk, for the disk and the two
snapshots it can have, and 1 GiB) beside the base image. Then:

  - three Sandboxes start, and a fourth is refused with `insufficient_disk_capacity`;
  - each guest rewrites a file that takes up nearly all of its disk, over and over, at the disk
    limit, with random data in 64 KiB writes that each straddle two pool chunks, so that every
    save finds the whole disk changed;
  - Control autosaves every five minutes.

Then, with the guests still writing, the cases a quiet run does not reach:

  - the node is killed while `thin_delta` reads the pool's metadata snapshot (the tool is
    held still for that), the guests write on with the snapshot held, the node comes back,
    lets go of it, and saves again;
  - the snapshot of a Sandbox's last save is held open so that it cannot be removed: the
    next capture is refused, the Sandbox keeps running, and saves go on once it is let go;
  - a Stop arrives while a Snapshot is uploading the whole disk; the stopped disk is then
    evicted by the Start of a fourth Sandbox, that one is deleted while its own Stop
    uploads, and the first starts again from object storage with the bytes it had.

Recorded: the pool's data and metadata use, the snapshots of the fullest disk and whether a
metadata snapshot is held, every second, against the bounds the rule stands for; every save
(pause, upload, outcome); the captures the node refused; the write errors the guests saw;
the pool's mode. The run fails if a guest write failed, the pool left read-write mode, data
or metadata use reached its bound, a running disk was seen with a third snapshot, a save
ended other than saved, a Sandbox was not saved at least twice (once in full, once as what
changed), or the restored bytes differ.

How many saves fit into the run is recorded and not judged: three guests that each rewrite
their whole disk make a save take longer than the autosave period, the saves then follow one
another, and no guest is slowed down for them.

Run as root on a lab host, holding the lab lock:
  python3 spike/exp23_pool_at_the_limit.py --git-commit <sha> [--cycles 4]
"""

import argparse
import json
import re
import statistics
import subprocess
import threading
import time
import traceback
from pathlib import Path

import lab_stack
from lab_stack import API, http_json, run_cmd

VG = "ortam_f_vg"
BACKING = Path("/var/tmp/ortam-exp23-pool.img")
SMALL_MIB, SANDBOXES, HEADROOM_MIB = 20 * 1024, 3, 1024
BASE_ROOM_MIB = 2048  # what the base image maps (about 1 GiB) and a little
NEEDED_MIB = 3 * SANDBOXES * SMALL_MIB + HEADROOM_MIB
POOL_MIB = NEEDED_MIB + BASE_ROOM_MIB
AUTOSAVE_SECS = 300
# The most metadata the rule's derivation allows (ADR 0021), of the 256 bytes a pool chunk is given.
METADATA_PCT_AT_WORST = 100 * 116 / 256
FILE_GIB = 16  # of the disk's 20; the base system and the filesystem's own blocks take the rest
FIO = (
    "sudo apt-get update -qq >/dev/null 2>&1; sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq fio >/dev/null 2>&1; "
    f"nohup fio --name=rewrite --filename=/home/developer/rewrite.bin --size={FILE_GIB}g --offset=4k --bs=64k --rw=randwrite "
    "--direct=1 --ioengine=libaio --iodepth=8 --loops=100000 --refill_buffers --randrepeat=0 --continue_on_error=none "
    "--output=/home/developer/fio.out > /home/developer/fio.err 2>&1 & echo started"
)


def make_pool():
    remove_pool()
    metadata_mib = POOL_MIB // 256 + 1
    run_cmd(["truncate", "-s", f"{POOL_MIB + 2 * metadata_mib + 64}M", str(BACKING)])
    loop = run_cmd(["losetup", "--find", "--show", str(BACKING)]).stdout.strip()
    run_cmd(["vgcreate", VG, loop])
    run_cmd(["lvcreate", "--type", "thin-pool", "-n", "thinpool", "-L", f"{POOL_MIB}m", "--poolmetadatasize", f"{metadata_mib}m",
             "--chunksize", "64k", "--zero", "y", "--discards", "ignore", VG])


def remove_pool():
    run_cmd(["vgremove", "-fy", VG], check=False)
    for loop in run_cmd(["losetup", "-j", str(BACKING), "-O", "NAME", "--noheadings"], check=False).stdout.split():
        run_cmd(["pvremove", "-ffy", loop], check=False)
        run_cmd(["losetup", "-d", loop], check=False)
    BACKING.unlink(missing_ok=True)


def pool_status():
    fields = run_cmd(["dmsetup", "status", f"{VG}-thinpool-tpool"]).stdout.split()
    used_meta, total_meta = map(int, fields[4].split("/"))
    used_data, total_data = map(int, fields[5].split("/"))
    return {"data_mib": used_data // 16, "data_pct": round(100 * used_data / total_data, 2), "metadata_pct": round(100 * used_meta / total_meta, 2),
            "metadata_snapshot_held": fields[6] != "-", "mode": fields[7]}


def snapshots_by_disk():
    """The snapshots of each Sandbox disk, by LVM's own record of where a volume came from."""
    out = run_cmd(["lvs", "--noheadings", "--separator", "|", "-o", "lv_name,origin", VG]).stdout
    found = {}
    for line in out.splitlines():
        name, _, origin = line.strip().partition("|")
        if "_sbx_" in origin:
            found.setdefault(origin, []).append(name)
    return found


def wait_for(what, cond, secs):
    deadline = time.monotonic() + secs
    while time.monotonic() < deadline:
        got = cond()
        if got:
            return got
        time.sleep(0.5)
    raise AssertionError(f"timed out waiting for {what}")


class Call(threading.Thread):
    """An API call under way beside the harness."""

    def __init__(self, method, url, timeout=1800):
        super().__init__()
        self.call, self.answer, self.t0 = (method, url, timeout), None, time.monotonic()
        self.start()

    def run(self):
        method, url, timeout = self.call
        try:
            status, body = http_json(method, url, {} if method == "POST" else None, timeout=timeout)
        except Exception as e:  # the node it waited for was killed
            status, body = None, {"error": repr(e)}
        self.answer = {"status": status, "error": str(body.get("error", ""))[:240], "secs": round(time.monotonic() - self.t0, 1)}
        self.body = body

    def result(self):
        self.join()
        return self.answer


def killed_in_thin_delta(stack, sid):
    """Kills the node while `thin_delta` reads the metadata snapshot, with the guests writing."""
    for attempt in range(1, 5):
        snapshot = Call("POST", f"{API}/v1/sandboxes/{sid}/snapshots")
        deadline = time.monotonic() + 120
        caught = False
        while time.monotonic() < deadline and snapshot.is_alive() and not caught:
            caught = subprocess.run(["pkill", "-STOP", "-x", "thin_delta"], capture_output=True).returncode == 0
        if caught and subprocess.run(["pgrep", "-x", "thin_delta"], capture_output=True).returncode == 0:
            break
        snapshot.result()
    else:
        raise AssertionError("thin_delta was never caught running")
    held_at_kill = pool_status()["metadata_snapshot_held"]
    stack.procs["node"].kill()
    subprocess.run(["pkill", "-KILL", "-x", "thin_delta"], capture_output=True)
    before = pool_status()
    time.sleep(10)  # the guests write on, with the metadata snapshot held and no node
    after = pool_status()
    stack.spawn_node()
    answer = snapshot.result()
    released = wait_for("the node to let go of the metadata snapshot", lambda: not pool_status()["metadata_snapshot_held"], 60)
    again = None
    for _ in range(40):  # Control reaches the node again within a heartbeat or two
        again = Call("POST", f"{API}/v1/sandboxes/{sid}/snapshots").result()
        if again["status"] in (200, 201):
            break
        time.sleep(3)
    return {
        "attempts": attempt,
        "metadata_snapshot_held_at_the_kill": held_at_kill,
        "held_with_no_node": before["metadata_snapshot_held"] and after["metadata_snapshot_held"],
        "data_mib_written_meanwhile": after["data_mib"] - before["data_mib"],
        "snapshot_cut_off": answer,
        "released_by_the_new_node": bool(released),
        "snapshot_afterwards": again,
        "passed": held_at_kill and before["metadata_snapshot_held"] and after["metadata_snapshot_held"] and again["status"] in (200, 201),
    }


def snapshot_that_cannot_be_removed(stack, sid):
    """Holds the snapshot of the last save open: `lvremove` fails for as long."""
    disk = lab_stack.lv_of(sid)
    last_saved = wait_for("the snapshot of the last save", lambda: [n for n in snapshots_by_disk().get(disk, []) if "_pub_" in n], 600)[0]
    # The next save's snapshot takes this one's name: which volume it is, its UUID says.
    volumes = lambda: run_cmd(["lvs", "--noheadings", "-o", "lv_uuid", VG]).stdout.split()
    held_uuid = run_cmd(["lvs", "--noheadings", "-o", "lv_uuid", f"{VG}/{last_saved}"]).stdout.strip()
    holder = subprocess.Popen(["sleep", "3600"], stdin=open(f"/dev/{VG}/{last_saved}", "rb"))
    try:
        # The first save still finds room for its capture; the one after it would have to
        # remove this snapshot first.
        held = []
        for _ in range(4):
            held.append(Call("POST", f"{API}/v1/sandboxes/{sid}/snapshots").result())
            if "no capture now" in held[-1]["error"]:
                break
        still_there = held_uuid in volumes()
        state = stack.get(sid)["state"]
        _, writing = stack.sh(sid, "pgrep -c fio")
    finally:
        holder.kill()
        holder.wait()
    after = None
    for _ in range(10):
        after = Call("POST", f"{API}/v1/sandboxes/{sid}/snapshots").result()
        if after["status"] in (200, 201):
            break
        time.sleep(3)
    return {
        "held_open": last_saved,
        "snapshots_while_held": held,
        "still_there_while_held": still_there,
        "sandbox_while_held": state,
        "fio_processes_while_held": writing.strip(),
        "snapshot_once_let_go": after,
        "gone_once_let_go": held_uuid not in volumes(),
        "passed": held[-1]["status"] in (409, 502) and "no capture now" in held[-1]["error"] and still_there and state == "Running"
        and writing.strip() not in ("", "0") and after["status"] in (200, 201) and held_uuid not in volumes(),
    }


def stop_during_an_upload_then_restore(stack, sid, extra):
    """A Stop while a Snapshot uploads; the stopped disk evicted; the Sandbox that took its
    room deleted while its Stop uploads; the bytes back from object storage."""
    stack.sh(sid, "pkill fio; sleep 2; sync; true", timeout_secs=300)
    info, sha = stack.sh(sid, "sha256sum /home/developer/rewrite.bin 2>&1 | cut -d' ' -f1", timeout_secs=1800)
    sha = sha.strip()
    assert re.fullmatch(r"[0-9a-f]{64}", sha), (sha, info)
    # Everything fio wrote since the last save is still to upload.
    snapshot = Call("POST", f"{API}/v1/sandboxes/{sid}/snapshots")
    time.sleep(3)
    stop = Call("POST", f"{API}/v1/sandboxes/{sid}/stop")
    stopped, snapped = stop.result(), snapshot.result()
    # Saved, and known to Control as a disk on the node (its next report says so): only then
    # is it a cache that a Start may evict.
    view = wait_for(
        "the stopped Sandbox to show as saved and warm",
        lambda: (v := stack.get(sid))["state"] == "Stopped" and v["save_status"] == "current" and v["next_start"] == "warm" and v,
        600,
    )
    # The fourth Sandbox fits only without the stopped disk, which is saved: it is evicted.
    start_extra = Call("POST", f"{API}/v1/sandboxes/{extra}/start", timeout=600).result()
    evicted = lab_stack.lv_of(sid) not in run_cmd(["lvs", "--noheadings", "-o", "lv_name", VG]).stdout.split()
    next_start = stack.get(sid)["next_start"]
    assert start_extra["status"] == 200 and evicted, (start_extra, evicted, next_start)
    stack.sh(extra, "dd if=/dev/urandom of=/home/developer/big.bin bs=1M count=6144 oflag=direct status=none", timeout_secs=900)
    stop_extra = Call("POST", f"{API}/v1/sandboxes/{extra}/stop")
    time.sleep(3)
    delete_extra = Call("DELETE", f"{API}/v1/sandboxes/{extra}").result()
    stop_extra = stop_extra.result()
    deletes = [delete_extra]
    while deletes[-1]["status"] != 200 and len(deletes) < 20:
        time.sleep(3)
        deletes.append(Call("DELETE", f"{API}/v1/sandboxes/{extra}").result())
    extra_short = lab_stack.short(extra)
    extra_gone = wait_for("the deleted Sandbox's volumes to go", lambda: not [n for n in run_cmd(["lvs", "--noheadings", "-o", "lv_name", VG]).stdout.split() if extra_short in n], 120)
    # Control knows the room the deleted disk gave back from the node's next report (every
    # 3 seconds): a Start before that is refused for room, and the next one is not.
    t0, cold_starts = time.monotonic(), []
    while True:
        started = Call("POST", f"{API}/v1/sandboxes/{sid}/start", timeout=1200)
        cold = started.result()
        cold_starts.append(cold)
        if cold["status"] != 507 or len(cold_starts) == 10:
            break
        time.sleep(2)
    assert cold["status"] == 200, cold_starts
    _, restored_sha = stack.sh(sid, "sha256sum /home/developer/rewrite.bin | cut -d' ' -f1", timeout_secs=1200)
    return {
        "stop_during_the_upload": stopped,
        "snapshot_the_stop_met": snapped,
        "final_uploaded": stop.body.get("final_uploaded"),
        "start_of_a_fourth": start_extra,
        "stopped_disk_evicted": evicted,
        "next_start": next_start,
        "stop_of_the_fourth": stop_extra,
        "deletes_of_the_fourth": deletes,
        "cold_starts": cold_starts,
        "cold_start_secs": round(time.monotonic() - t0, 1),
        "restored_from_s3": started.body.get("restored_from_s3"),
        "sha256_before": sha,
        "sha256_restored": restored_sha.strip(),
        "passed": stopped["status"] == 200 and view["save_status"] == "current" and start_extra["status"] == 200 and evicted and next_start == "cold"
        and deletes[-1]["status"] == 200 and bool(extra_gone) and cold["status"] == 200 and started.body.get("restored_from_s3") is True
        and restored_sha.strip() == sha,
    }


class Watch:
    """Samples the pool every second."""

    def __enter__(self):
        self.samples, self.too_many, self.stop = [], [], threading.Event()

        def watch():
            while not self.stop.is_set():
                by_disk = snapshots_by_disk()
                self.samples.append({**pool_status(), "snapshots": max(map(len, by_disk.values()), default=0)})
                # A third snapshot costs room only while the disk is written to: of a stopped
                # disk (a Stop that met an upload) it shares every block.
                for disk, snapshots in by_disk.items():
                    unit = "ortam-vm-" + disk.replace("_sbx_", "-") + ".service"
                    if len(snapshots) > 2 and subprocess.run(["systemctl", "is-active", "--quiet", unit]).returncode == 0:
                        self.too_many.append({disk: snapshots})
                time.sleep(1)

        self.thread = threading.Thread(target=watch)
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--git-commit", required=True)
    ap.add_argument("--cycles", type=int, default=4, help="autosave periods to run for")
    args = ap.parse_args()
    make_pool()
    report = {
        "experiment": "exp23-pool-at-the-limit",
        "git_commit": args.git_commit,
        "kernel": run_cmd(["uname", "-r"]).stdout.strip(),
        "pool_mib": POOL_MIB,
        "rule_needs_mib": NEEDED_MIB,
        "sandboxes": SANDBOXES,
        "disk_mib": SMALL_MIB,
        "rewritten_file_gib": FILE_GIB,
        "autosave_secs": AUTOSAVE_SECS,
        "pool_on": "a loop device over a file on the root filesystem",
    }
    try:
        with lab_stack.Stack(args.git_commit, vg=VG, control_args=["--autosave-interval-secs", str(AUTOSAVE_SECS), "--idle-stop-default-secs", "0"]) as stack:
            ids = [stack.create(f"limit-{n}") for n in range(SANDBOXES)]
            for sid in ids:
                stack.start(sid)
            extra = stack.create("one-too-many")
            status, refused = http_json("POST", f"{API}/v1/sandboxes/{extra}/start", {}, timeout=300)
            report["extra_start"] = {"status": status, "error": str(refused.get("error", ""))[:300]}
            # A Sandbox is not offered discard: its disk shows none, and fstrim says so.
            _, no_discard = stack.sh(ids[0], "lsblk -dn -o DISC-MAX /dev/vda; cat /sys/block/vda/queue/discard_max_bytes; sudo fstrim -v / 2>&1; echo exit=$?")
            report["guest_write_zeroes_max_bytes"] = stack.sh(ids[0], "cat /sys/block/vda/queue/write_zeroes_max_bytes")[1].strip()
            report["guest_discard__lsblk_disc_max__discard_max_bytes__fstrim"] = no_discard.strip().splitlines()
            report["pool_discards"] = run_cmd(["lvs", "--noheadings", "-o", "discards", f"{VG}/thinpool"]).stdout.strip()
            for sid in ids:
                assert "started" in stack.sh(sid, FIO, timeout_secs=900)[1]
            saves, seen = [], {sid: None for sid in ids}
            with Watch() as watch:
                deadline = time.monotonic() + args.cycles * AUTOSAVE_SECS + 120
                while time.monotonic() < deadline:
                    for sid in ids:
                        autosave = stack.get(sid).get("autosave") or {}
                        if autosave.get("at") and autosave["at"] != seen[sid]:
                            seen[sid] = autosave["at"]
                            saves.append({"sandbox": ids.index(sid), **autosave})
                            print("save", json.dumps(saves[-1]), flush=True)
                    time.sleep(5)
                steady = len(watch.samples)
                for name, case in (
                    ("node_killed_in_thin_delta", lambda: killed_in_thin_delta(stack, ids[2])),
                    ("snapshot_that_cannot_be_removed", lambda: snapshot_that_cannot_be_removed(stack, ids[0])),
                    ("stop_during_an_upload_then_restore", lambda: stop_during_an_upload_then_restore(stack, ids[1], extra)),
                ):
                    try:
                        report[name] = case()
                    except Exception:  # the receipt says what went wrong, and the run fails
                        report[name] = {"passed": False, "error": traceback.format_exc()[-1500:]}
                    print(name, json.dumps(report[name]), flush=True)
            guests = []
            for sid in (ids[0], ids[2]):
                _, out = stack.sh(
                    sid,
                    "pgrep -c fio; cat /home/developer/fio.err | head -c 400; echo ---; sudo dmesg | grep -ci 'i/o error'; "
                    "sudo dmesg | grep -ci 'remount.*read-only'; df --output=used -BG / | tail -1",
                    timeout_secs=120,
                )
                guests.append(out.strip()[-600:])
            log = stack.node_log()
            refused_captures = len(re.findall(r"no capture now", log))
            final = pool_status()
        data = [s["data_mib"] for s in watch.samples]
        done = [s for s in saves if s.get("outcome") == "saved"]
        saves_per_sandbox = [sum(1 for s in done if s["sandbox"] == n) for n in range(SANDBOXES)]
        save_secs = sorted(round(s["total_ms"] / 1000) for s in done if s.get("total_ms"))
        pauses = sorted(s["pause_ms"] for s in saves if s.get("pause_ms"))
        report.update({
            "pool_data_mib_highest": max(data),
            "pool_data_pct_highest": max(s["data_pct"] for s in watch.samples),
            "pool_metadata_pct_highest": max(s["metadata_pct"] for s in watch.samples),
            "pool_metadata_pct_bound": round(METADATA_PCT_AT_WORST, 1),
            "pool_data_mib_highest_in_the_steady_part": max(data[:steady]),
            "snapshots_of_one_disk_highest": max(s["snapshots"] for s in watch.samples),
            "running_disks_seen_with_a_third_snapshot": watch.too_many[:3],
            "pool_modes_seen": sorted({s["mode"] for s in watch.samples} | {final["mode"]}),
            "bound_mib": POOL_MIB - HEADROOM_MIB,
            "samples": len(watch.samples),
            "saves": saves,
            "saves_by_outcome": {o: sum(1 for s in saves if s.get("outcome") == o) for o in sorted({str(s.get("outcome")) for s in saves})},
            "saves_per_sandbox": saves_per_sandbox,
            "save_secs": {"median": statistics.median(save_secs) if save_secs else None, "max": save_secs[-1] if save_secs else None},
            "pause_ms": {
                "median": statistics.median(pauses) if pauses else None,
                "p99": pauses[min(len(pauses) - 1, int(len(pauses) * 0.99))] if pauses else None,
                "max": pauses[-1] if pauses else None,
            },
            "captures_refused_while_an_earlier_snapshot_was_there": refused_captures,
            "guests__fio_running__fio_errors__io_errors__readonly_remounts__used": guests,
        })
        guests_ok = all(g.split("\n")[0].strip() not in ("", "0") and "\n---\n0\n0\n" in g + "\n" for g in guests)
        report["passed"] = (
            report["extra_start"]["status"] == 507
            and "insufficient_disk_capacity" in report["extra_start"]["error"]
            and report["pool_modes_seen"] == ["rw"]
            and report["pool_discards"] == "ignore"
            and report["guest_discard__lsblk_disc_max__discard_max_bytes__fstrim"][:2] == ["0B", "0"]
            and report["guest_discard__lsblk_disc_max__discard_max_bytes__fstrim"][-1] != "exit=0"
            and report["pool_data_mib_highest"] < report["bound_mib"]
            and report["pool_metadata_pct_highest"] < METADATA_PCT_AT_WORST
            and not watch.too_many
            and report["node_killed_in_thin_delta"]["passed"]
            and report["snapshot_that_cannot_be_removed"]["passed"]
            and report["stop_during_an_upload_then_restore"]["passed"]
            and guests_ok
            and len(done) == len(saves)
            and min(saves_per_sandbox) >= 2
            and all(any(s["sandbox"] == n and s.get("incremental") for s in done) for n in range(SANDBOXES))
        )
    finally:
        remove_pool()
    lab_stack.write_receipt("exp23-pool-at-the-limit", args.git_commit, report)
    print(json.dumps({k: v for k, v in report.items() if k != "saves"}, indent=1), flush=True)
    assert report["passed"]


if __name__ == "__main__":
    main()
