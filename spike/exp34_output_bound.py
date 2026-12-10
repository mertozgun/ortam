"""exp34: what Executions print stays within the node's bound (ADR 0026). The node's output
directory is a filesystem of its own here (ext4 on a loop file), so that its use is one number
that is read while everything runs.

1. Nine Sandboxes run 30 Executions each that print 256 MiB each, round after round. The use of
   the filesystem never passes the bound for that many Sandboxes, every command ends by itself
   with its own exit code, and what was dropped is marked truncated. Meanwhile a quiet Sandbox
   keeps what it has within the floor, and a small command in it takes as long as before.
2. The node is killed and started again while all of them print: it counts what is there, the
   bound goes on holding, and the Executions it lost sight of end when their Sandbox stops.
3. The filesystem is nearly filled by something else. Commands run on, their output is cut and
   takes no more of the disk, and the next one after that is whole again.

`--baseline <directory with other binaries>` runs the first part with those, without the checks:
what it was like before, on the same host.

  python3 spike/exp34_output_bound.py --git-commit <sha> [--host-label fresh-2]
"""

import argparse
import json
import os
import threading
import time
from pathlib import Path

import lab_stack
from lab_stack import API, Stack, run_cmd
from exp14_vertical_slice_2node import http_json, run_exec_and_wait

MIB = 1 << 20
FLOOR, SHARED, PER_EXECUTION = 8 * MIB, 4096 * MIB, 32 * 1024
NOISY, EXECUTIONS, PRINTED_MIB = 9, 30, 256
FS_IMAGE, FS_SIZE = "/srv/exp34-output.img", "24G"
PRINT = f"head -c {PRINTED_MIB}M /dev/zero; echo end >&2; exit 7"
# So that all Executions of a round print at once, however long launching them takes.
LAUNCH_SECS = 25


class OutputStack(Stack):
    """The node's output directory is a mount of its own."""

    mounted = False

    def spawn_node(self):
        out = self.node_dir / "output"
        if not self.mounted:
            run_cmd(["truncate", "-s", FS_SIZE, FS_IMAGE])
            run_cmd(["mkfs.ext4", "-q", "-F", "-m", "0", FS_IMAGE])
            out.mkdir(mode=0o700, parents=True, exist_ok=True)
            self.mounted = True
            run_cmd(["mount", "-o", "loop", FS_IMAGE, str(out)])
        super().spawn_node()

    def __exit__(self, *exc):
        done = super().__exit__(*exc)
        if self.mounted:
            run_cmd(["umount", str(self.node_dir / "output")], check=False)
            os.unlink(FS_IMAGE)
        return done


def filesystem_use(path):
    st = os.statvfs(path)
    return (st.f_blocks - st.f_bfree) * st.f_frsize, st.f_files - st.f_ffree


class Use(threading.Thread):
    """Reads the use of the filesystem all the time."""

    def __init__(self, path, base):
        super().__init__(daemon=True)
        self.path, self.base, self.most, self.most_files, self.samples, self.done = path, base, 0, 0, 0, False

    def run(self):
        while not self.done:
            used, files = filesystem_use(self.path)
            self.most = max(self.most, used - self.base[0])
            self.most_files = max(self.most_files, files - self.base[1])
            self.samples += 1
            time.sleep(0.005)


class Probe(threading.Thread):
    """A small command in a Sandbox, again and again."""

    def __init__(self, sandbox):
        super().__init__(daemon=True)
        self.sandbox, self.times, self.wrong, self.done = sandbox, [], [], False

    def run(self):
        while not self.done:
            since = time.monotonic()
            try:
                info, out = run_exec_and_wait(self.sandbox, ["echo", "here"], timeout_secs=60)
                if (info["outcome"], info["exit_code"], out) != ("exited", 0, "here\n"):
                    self.wrong.append([info, out])
            except Exception as e:  # noqa: BLE001
                self.wrong.append(repr(e))
            self.times.append(time.monotonic() - since)
            time.sleep(1.5)


def execute(sandbox, script):
    st, launched = http_json("POST", f"{API}/v1/sandboxes/{sandbox}/executions", {"argv": ["bash", "-c", script]}, timeout=120)
    assert st == 202, (st, launched)
    return launched["id"]


def execution(exec_id):
    st, info = http_json("GET", f"{API}/v1/executions/{exec_id}")
    assert st == 200, (st, info)
    return info


def wait_ended(ids, timeout):
    deadline = time.monotonic() + timeout
    left = list(ids)
    while left:
        left = [i for i in left if not execution(i)["finished"]]
        assert time.monotonic() < deadline, f"{len(left)} Executions did not end in {timeout} s, for example {execution(left[0])}"
        time.sleep(0.3)
    return [execution(i) for i in ids]


def output_status(exec_id):
    return http_json("GET", f"{API}/v1/executions/{exec_id}/output?limit=1")[0]


def print_everywhere(sandboxes, executions=EXECUTIONS):
    """The Executions, and how many ran when the first of them began to print."""
    begin = int(time.time()) + LAUNCH_SECS
    script = f"while [ $(date +%s) -lt {begin} ]; do sleep 0.1; done; {PRINT}"
    ids = [execute(s, script) for _ in range(executions) for s in sandboxes]
    running = sum(execution(i)["is_live"] for i in ids)
    assert time.time() < begin, "launching took too long"
    return ids, running


def p(values, q):
    return round(sorted(values)[min(len(values) - 1, int(len(values) * q))], 3)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--git-commit", required=True)
    ap.add_argument("--host-label", default="")
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--baseline", default=None)
    args = ap.parse_args()
    report = {"experiment": "exp34-output-bound", "git_commit": args.git_commit, "host": args.host_label,
              "host_kernel": run_cmd(["uname", "-r"]).stdout.strip()}
    stack = OutputStack(args.git_commit, most_running=NOISY + 1, control_args=["--idle-stop-default-secs", "0"])
    if args.baseline:
        stack.bin_dir = Path(args.baseline)
    with stack:
        out_dir = stack.node_dir / "output"
        assert not args.baseline or (stack.bin_dir / "ortam-node").exists()
        empty = filesystem_use(out_dir)
        noisy = [stack.create(f"noisy-{n}") for n in range(NOISY)]
        quiet = stack.create("quiet")
        for s in [quiet, *noisy]:
            stack.start(s)
        sandboxes = NOISY + 1

        # The quiet Sandbox: 20 MiB of older output, then 6 MiB that is within its floor.
        older = execute(quiet, "head -c 20M /dev/urandom | base64 -w0 | head -c 20M")
        wait_ended([older], 60)
        within = [execute(quiet, "head -c 3M /dev/zero") for _ in range(2)]
        wait_ended(within, 60)
        quiet_before = [run_exec_and_wait(quiet, ["echo", "here"], timeout_secs=60)[0]["outcome"] for _ in range(3)]
        assert quiet_before == ["exited"] * 3
        alone = Probe(quiet)
        alone.start()
        time.sleep(15)
        alone.done = True
        alone.join()

        use, probe = Use(out_dir, empty), Probe(quiet)
        use.start()
        probe.start()
        ends, printed_s, running, held = [], [], [], []
        for _ in range(args.rounds):
            ids, live = print_everywhere(noisy)
            since = time.monotonic()
            ends.append(wait_ended(ids, 600))
            printed_s.append(round(time.monotonic() - since, 1))
            running.append(live)
            still = [e for r in ends for e in r if output_status(e["id"]) == 200]
            held += [sum(e["stdout_bytes"] + e["stderr_bytes"] for e in still if e["sandbox_id"] == s) for s in noisy]
        probe.done = True
        probe.join()
        all_ends = [e for r in ends for e in r]
        # The probe leaves 100 Executions at most, the others too.
        bound = sandboxes * FLOOR + SHARED + sandboxes * 100 * PER_EXECUTION
        truncated = [e for e in all_ends if e["stdout_truncated"]]
        kept = [e for e in all_ends if output_status(e["id"]) == 200]
        report["1_full"] = {
            "executions": len(all_ends),
            "printed_mib": len(all_ends) * PRINTED_MIB,
            "round_s": printed_s,
            "outcomes": sorted({(e["outcome"], e["exit_code"]) for e in all_ends}),
            "truncated": len(truncated),
            "dropped_and_not_marked": len([e for e in all_ends if e["stdout_bytes"] < PRINTED_MIB * MIB and not e["stdout_truncated"]]),
            "running_when_they_began_to_print": running,
            "most_one_sandbox_held_after_a_round_mib": round(max(held) / MIB, 1),
            "output_still_kept": len(kept),
            "most_used_mib": round(use.most / MIB, 1),
            "bound_mib": round(bound / MIB, 1),
            "most_files": use.most_files,
            "samples": use.samples,
            "quiet_within_floor_kept": [output_status(e) for e in within],
            "quiet_older_kept": output_status(older),
            "probe_alone_s": {"n": len(alone.times), "p50": p(alone.times, 0.5), "max": p(alone.times, 1)},
            "probe_s": {"n": len(probe.times), "p50": p(probe.times, 0.5), "p95": p(probe.times, 0.95), "max": p(probe.times, 1)},
            "probe_wrong": probe.wrong[:3],
        }
        full = report["1_full"]
        print(json.dumps(full, indent=1), flush=True)
        log = stack.node_log()
        if args.baseline:
            use.done = True
            use.join()
            report["baseline"] = True
            lab_stack.write_receipt("exp34-output-bound-baseline" + (f"-{args.host_label}" if args.host_label else ""), args.git_commit, report)
            return
        full["log_evicted"], full["log_cut"] = log.count("evicted the output of an ended Execution"), log.count("output is cut")
        assert full["outcomes"] == [("exited", 7)], full["outcomes"]
        assert full["dropped_and_not_marked"] == 0 and not probe.wrong
        assert SHARED < use.most <= bound, (use.most, bound)
        assert full["most_one_sandbox_held_after_a_round_mib"] <= 512
        assert full["running_when_they_began_to_print"] == [NOISY * EXECUTIONS] * args.rounds
        assert full["quiet_within_floor_kept"] == [200, 200]
        assert full["log_evicted"] > 0 and full["log_cut"] > 0

        # The node dies while everything prints.
        slow = [execute(s, "for i in $(seq 1 600); do head -c 2M /dev/zero; sleep 0.1; done") for s in noisy for _ in range(5)]
        time.sleep(5)
        stack.procs["node"].kill()
        time.sleep(2)
        # The rounds leave room for the Executions that are unknown after it.
        since = time.monotonic()
        stack.spawn_node()
        restart_s = round(time.monotonic() - since, 2)
        time.sleep(8)
        after_restart = [execution(i) for i in slow]
        ends = wait_ended(print_everywhere(noisy, 20)[0], 600)
        unknown_kept = [output_status(i) for i in slow]
        stopped = noisy[0]
        stack.stop(stopped)
        time.sleep(8)
        of_stopped = [execution(e["id"]) for e in after_restart if e["sandbox_id"] == stopped]
        report["2_restart"] = {
            "restart_s": restart_s,
            "after_restart": sorted({(str(e["outcome"]), e["is_live"]) for e in after_restart}),
            "outcomes_after": sorted({(e["outcome"], e["exit_code"]) for e in ends}),
            "unknown_still_readable": sorted(set(unknown_kept)),
            "after_stop": sorted({(str(e["outcome"]), e["is_live"], str((e["learned_state"] or {}).get("outcome"))) for e in of_stopped}),
            "most_used_mib": round(use.most / MIB, 1),
            "counted_at_start": [l.split("Execution output on this node")[-1].strip() for l in stack.node_log().splitlines() if "Execution output on this node" in l],
        }
        print(json.dumps(report["2_restart"], indent=1), flush=True)
        assert report["2_restart"]["after_restart"] == [("unknown", True)]
        assert report["2_restart"]["unknown_still_readable"] == [200]
        assert [(o, live) for o, live, _ in report["2_restart"]["after_stop"]] == [("unknown", False)]
        assert {o for o, _ in report["2_restart"]["outcomes_after"]} == {"exited"}
        assert use.most <= bound, (use.most, bound)

        # A disk that something else has nearly filled: less than output leaves free.
        free = os.statvfs(out_dir)
        ballast = out_dir / "ballast"
        run_cmd(["fallocate", "-l", str(free.f_bavail * free.f_frsize - 900 * MIB), str(ballast)])
        stack.stop(noisy[1])
        stack.start(noisy[1])
        before = filesystem_use(out_dir)[0]
        on_full = execution_end(execute(noisy[1], "head -c 40M /dev/zero; echo late; exit 5"))
        small, _ = run_exec_and_wait(quiet, ["echo", "small"], timeout_secs=60)
        took = filesystem_use(out_dir)[0] - before
        ballast.unlink()
        again = execution_end(execute(quiet, "head -c 3M /dev/zero; exit 4"))
        report["3_disk_nearly_full"] = {
            "on_full": [on_full["outcome"], on_full["exit_code"], on_full["stdout_bytes"], on_full["stdout_truncated"]],
            "small_command_on_full": [small["outcome"], small["exit_code"], small["stdout_truncated"]],
            "took_of_the_disk_kib": took // 1024,
            "after": [again["outcome"], again["exit_code"], again["stdout_bytes"], again["stdout_truncated"]],
        }
        print(json.dumps(report["3_disk_nearly_full"], indent=1), flush=True)
        assert report["3_disk_nearly_full"]["on_full"] == ["exited", 5, 0, True]
        assert report["3_disk_nearly_full"]["small_command_on_full"] == ["exited", 0, True]
        assert took <= 2 * PER_EXECUTION
        assert report["3_disk_nearly_full"]["after"] == ["exited", 4, 3 * MIB, False]
        use.done = True
        use.join()
        report["all_pass"] = True
        name = "exp34-output-bound" + (f"-{args.host_label}" if args.host_label else "")
        lab_stack.write_receipt(name, args.git_commit, report)


def execution_end(exec_id):
    return wait_ended([exec_id], 120)[0]


if __name__ == "__main__":
    main()
