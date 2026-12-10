"""exp35: does a heartbeat that is held up count as use of every Sandbox on the node?

exp33 found Sandboxes left alone that Control kept counting as used although their own counters
showed nothing, each within seconds of another Sandbox's Start, Stop or Delete on the same
node. Those hold the node's pool lock, and so does the heartbeat while it measures the pool.

This script starts two Sandboxes and leaves them alone. Once a second it records when
Control last counted each as used (`activations.last_active_at`); a use shows as that time
moving. After a quiet minute it

1. holds the node's pool lock for 45 s, as long as the longest wait exp33 saw (an autosave
   that waited 45.8 s), and watches 90 s more;
2. starts a third Sandbox, writes 1 GiB in it, stops it, starts it again, stops it and deletes
   it (the operations of exp33), and watches 90 s more.

Uses less than a second apart count as one. The receipt says how well each phase was watched
(samples, the longest time between two, errors of the query). It also reads the CPU time of the
two quiet VMs over each phase, to show that they did nothing that is use (ADR 0019: more than
3,000 ms a minute).

Run as root on a lab host (see `lab_stack.py`):

    python3 spike/exp35_idle_heartbeat_stall.py --git-commit <sha> [--bin-dir DIR] [--label L]
"""

import argparse
import fcntl
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import exp14_vertical_slice_2node as slice  # noqa: E402
import lab_stack  # noqa: E402
from exp14_vertical_slice_2node import http_json, run_cmd  # noqa: E402
from lab_stack import API, Stack  # noqa: E402

# LVM's own lock of the node's volume group: while another process holds it, the node's
# measure of the group (`lvm fullreport`, under the group's lock in the node) waits, as its Starts and Stops
# do. On the thin pool this was the node's pool lock.
POOL_LOCK = "/run/lock/lvm/V_{vg}"


def psql(query):
    return run_cmd(["su", "-", "postgres", "-c", f'psql -qAt ortam_slice -c "{query}"']).stdout.strip()


def cpu_ms(sandbox_id):
    cgroup = run_cmd(["systemctl", "show", "--property=ControlGroup", "--value", lab_stack.unit_of(sandbox_id)]).stdout.strip()
    stat = Path("/sys/fs/cgroup") / cgroup.lstrip("/") / "cpu.stat"
    return int(next(line.split()[1] for line in stat.read_text().splitlines() if line.startswith("usage_usec "))) // 1000


class Watch(threading.Thread):
    """When Control last counted a use of each Sandbox (`activations.last_active_at`), once a
    second, and every error of the query."""

    def __init__(self, ids):
        super().__init__(daemon=True)
        self.ids, self.samples, self.errors, self.stop = ids, [], [], threading.Event()

    def run(self):
        listed = ",".join(f"'{i}'" for i in self.ids)
        while not self.stop.is_set():
            try:
                rows = psql(f"SELECT sandbox_id, EXTRACT(EPOCH FROM last_active_at)::float8 FROM activations "
                            f"WHERE ended_at IS NULL AND sandbox_id IN ({listed})")
                at = time.time()
                for row in rows.splitlines():
                    sandbox, used_at = row.split("|")
                    self.samples.append((at, sandbox, float(used_at)))
            except Exception as e:  # noqa: BLE001
                self.errors.append((round(time.time(), 1), repr(e)[:200]))
            time.sleep(1.0)

    def seen(self, sandbox, start, end):
        """The samples of `sandbox` in the phase, after the last one before it."""
        mine = [(t, used_at) for t, sid, used_at in self.samples if sid == sandbox and t <= end]
        before = [x for x in mine if x[0] < start][-1:]
        return before + [x for x in mine if x[0] >= start]

    def uses(self, sandbox, start, end):
        """Each new time Control recorded as a use of `sandbox` between `start` and `end`, in
        seconds after `start`."""
        seen = self.seen(sandbox, start, end)
        return [round(used_at - start, 1) for (_, used_at), (_, before) in zip(seen[1:], seen) if used_at > before]

    def longest_unwatched(self, sandbox, start, end):
        """The longest time in the phase with no sample of `sandbox`, its two ends included."""
        times = [start] + [t for t, _ in self.seen(sandbox, start, end) if t >= start] + [end]
        return round(max(b - a for a, b in zip(times, times[1:])), 1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--git-commit", required=True)
    ap.add_argument("--bin-dir", help="where ortam-control, ortam-node and ortam-ssh are taken from")
    ap.add_argument("--label", default="")
    args = ap.parse_args()

    stack = Stack(args.git_commit, control_args=["--idle-stop-default-secs", "0"])
    if args.bin_dir:
        # Every program from there, also the CLI that sets up the database: another release's
        # Control may not accept this one's schema.
        stack.bin_dir = lab_stack.BIN_DIR = slice.BIN_DIR = Path(args.bin_dir)
        slice.GUEST_BIN = stack.bin_dir.parent / slice.GUEST_BIN.relative_to(slice.SLICE_DIR / "target")
    report = {"experiment": "exp35-idle-heartbeat-stall", "git_commit": args.git_commit, "label": args.label, "phases": {}}
    with stack:
        quiet = [stack.create(f"quiet-{n}", idle_stop_secs=3600) for n in (1, 2)]
        for sandbox in quiet:
            stack.start(sandbox)
        watch = Watch(quiet)
        watch.start()
        # The first minute after a Start counts as use, and the boot ends in the second.
        time.sleep(180)

        def phase(name, act, after_s):
            start = time.time()
            cpu = {s: cpu_ms(s) for s in quiet}
            took = act()
            time.sleep(after_s)
            end = time.time()
            report["phases"][name] = {
                "took_s": took,
                "watched_s": round(end - start),
                "uses_after_s": {f"quiet-{n}": watch.uses(s, start, end) for n, s in enumerate(quiet, 1)},
                # How well the phase was watched: samples of each Sandbox and the longest time
                # between two, and the watcher's errors.
                "samples": {f"quiet-{n}": len(watch.seen(s, start, end)) for n, s in enumerate(quiet, 1)},
                "longest_unwatched_s": max(watch.longest_unwatched(s, start, end) for s in quiet),
                "watch_errors": [e for e in watch.errors if start <= e[0] <= end],
                "cpu_ms_per_min": {f"quiet-{n}": round((cpu_ms(s) - cpu[s]) * 60 / (end - start)) for n, s in enumerate(quiet, 1)},
            }
            print(name, report["phases"][name], flush=True)

        def hold_pool_lock():
            began = time.monotonic()
            # Held by this process, so that it ends with the hold whatever happens.
            with open(POOL_LOCK.format(vg=stack.vg), "a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                time.sleep(35)
                # The phase means something only if the heartbeats waited behind the lock: the
                # last one Control took is then about as old as the hold (LVM may also have
                # unlinked the lock file before it was taken here: then nothing waits).
                heartbeat_age_s = float(psql("SELECT EXTRACT(EPOCH FROM now() - min(last_heartbeat_at))::float8 FROM nodes"))
                time.sleep(10)
            if heartbeat_age_s < 25:
                raise RuntimeError(f"holding the lock did not hold the heartbeats up: the oldest was {heartbeat_age_s:.1f} s old")
            return round(time.monotonic() - began, 1)

        def another_sandbox():
            took = {}

            def timed(what, fn):
                began = time.monotonic()
                fn()
                took[what] = round(time.monotonic() - began, 1)

            other = stack.create("other")
            timed("start", lambda: stack.start(other))
            timed("write_1g", lambda: stack.sh(other, "head -c 1G /dev/urandom > big && sync", timeout_secs=300))
            timed("stop", lambda: stack.stop(other))
            timed("start_again", lambda: stack.start(other))
            timed("stop_again", lambda: stack.stop(other))
            timed("delete", lambda: http_json("DELETE", f"{API}/v1/sandboxes/{other}", timeout=300))
            return took

        phase("left_alone", lambda: 0, 60)
        phase("pool_lock_held_45s", hold_pool_lock, 90)
        phase("another_sandbox_start_stop_delete", another_sandbox, 90)
        watch.stop.set()

    report["uses_of_quiet_sandboxes"] = sum(len(u) for p in report["phases"].values() for u in p["uses_after_s"].values())
    report["watched_throughout"] = all(not p["watch_errors"] and p["longest_unwatched_s"] < 5
                                       for p in report["phases"].values())
    lab_stack.write_receipt(f"exp35-idle-heartbeat-stall{'-' + args.label if args.label else ''}", args.git_commit, report)


if __name__ == "__main__":
    main()
