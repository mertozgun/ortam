"""exp40: running disks and their saves on bare metal (ADR 0025). `g1`: gate G1, the saves of
running disks at a given write rate: Sandboxes whose guests write 4 KiB at random places with
O_DIRECT at `--iops` each, autosaved every `--interval` seconds through the two save lanes, every
save counted from what Control recorded and what the node reports.

  python3 spike/exp40_disks.py g1 --git-commit <sha> --disks 24 --iops 300 --minutes 15 [--label lab]

A run passes at 300 IOPS when 95% of the autosaves that ended while every writer wrote converged
(saved or found unchanged; a cancelled one did not), with every writer at 90% of its rate over
that time; above 300 IOPS a run is measured, not judged. `--heavy N` adds heavy writers beside
the light ones (ADR 0025, G1 as redefined 2026-12-04; `heavy_gate`). It is gate G1 (ADR 0025, "Falsification trigger") when
it also has 48 disks, one of them the stalled one (`g1_gate`).

`--sandwich` judges the light writers' latency beside the heavy ones: controls (the light load
alone) and phases with the heavy writers alternate, `--sandwich-rounds` of the latter each between
two controls, after every disk, light or heavy, had two saves (the first, whole saves of fresh
disks are no baseline) and the light writers' latency settled: the first control begins once two
consecutive 1-minute windows agree within 10%. A run whose latency did not settle in 20 minutes
ends there, failed, with its windows in the receipt. Before each control the heavy writers stop
and a save of each captured after that ends. G1's counts and the writers' rates are over the
phases with the heavy writers only. The latency is judged only when every control agrees within
10%: then no phase with the heavy writers may be slower than the slowest control by more than 2%;
otherwise (`undecidable`) the heavy gate fails. `--drive-state` first records each pool device's
random-write rate and latency as found, after a discard and after preconditioning (fio).

`--stall-gib N` adds one more Sandbox that writes N GiB at once; Control's links lead through a
proxy that holds each object of a pack beyond its first 256 (2 GiB of changed slots, more than
any other Sandbox here changes in an interval) for `--stall-delay` seconds: that Sandbox's save
holds one lane while its slowed upload goes on (a save is bounded by its progress, ADR 0027), as
an upload over a slow link does, and the other saves must go through the other lane. The stall
counts when one save of that Sandbox held a lane for at least 540 s within the measured time (a
hold that goes on past it counts up to its end); this is G1's premise, one lane taken, not a test
of the bound on a save's progress (exp53 is); the light saves that began and ended within that hold are counted
apart (`light_saves_during_stall`), and `g1_gate` asks them to converge too. With 8 uploads at
once, (N GiB / 8 MiB - 256) x delay / 8 should exceed 540 s; the receipt says how long the save
held its lane. The stalled Sandbox writes as the measured time begins, right after one of its
autosaves ended, so that hold falls inside it: `--minutes` must leave room for an interval and the
deadline. Its own saves are reported apart
and not counted for the thresholds.
"""

import argparse
import concurrent.futures
import json
import os
import statistics
import subprocess
import time

import lab_groups
import lab_stack
from exp14_vertical_slice_2node import WRITER_C, autosaves_logged, epoch, writer_clock, writer_within
from lab_stack import API, STATE_ROOT, Stack, http_json, run_cmd

S3_PORT = 9000
# Not 9001: RustFS listens there too (its console).
PROXY_PORT = 9050
# How long G1's slowed upload must hold one lane at least. A save is bounded by its progress now
# (ADR 0027): the proxy's slowed PUTs still end, so the save holds its lane while its upload goes
# on; this checks that one lane was held that long, not that the upload ended.
STALL_HOLD_SECS = 540
# With --sandwich: how long the light writers' latency may take to settle before the first control.
SETTLE_MOST_SECS = 20 * 60


class SlowLargePacks:
    """An HTTP proxy in front of the S3 server for Control's links: the objects of a pack beyond
    its first `free` each wait `delay` seconds. Small saves pass at once; a save of many objects
    holds its lane for minutes, as an upload over a slow link does."""

    def __init__(self, free, delay):
        import http.server
        import threading
        self.free, self.delay, self.seen, self.slowed = free, delay, {}, 0
        # Per pack with a held object: when its first and its last hold began. The node sent
        # each of those objects then, so its save held its lane from the first to the last.
        self.spans = {}
        lock = threading.Lock()
        proxy = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def forward(self):
                import http.client
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else None
                slow = False
                if self.command == "PUT" and "/packs/" in self.path:
                    pack = self.path.split("?")[0].rsplit("/", 1)[0]
                    with lock:
                        proxy.seen[pack] = proxy.seen.get(pack, 0) + 1
                        slow = proxy.seen[pack] > proxy.free
                        proxy.slowed += slow
                    if slow:
                        # Held: the node waits for this answer, under the 60 s it gives a PUT.
                        with lock:
                            began = time.monotonic()
                            proxy.spans.setdefault(pack, [began, began])[1] = began
                        time.sleep(proxy.delay)
                upstream = http.client.HTTPConnection("127.0.0.1", S3_PORT, timeout=600)
                try:
                    upstream.request(self.command, self.path, body=body, headers=dict(self.headers.items()))
                    answer = upstream.getresponse()
                    data = answer.read()
                finally:
                    upstream.close()
                self.send_response(answer.status, answer.reason)
                for key, value in answer.getheaders():
                    # A HEAD answer has no body: its length is the object's.
                    if key.lower() not in ("transfer-encoding", "connection") and (self.command == "HEAD" or key.lower() != "content-length"):
                        self.send_header(key, value)
                if self.command != "HEAD":
                    self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)

            do_GET = do_PUT = do_POST = do_HEAD = do_DELETE = forward

        self.lock = lock
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", PROXY_PORT), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


    def held_spans(self):
        """Per held pack, from its first hold's start to its last hold's start: the node sent
        both, so its save held its lane all that time (one pack is one save's)."""
        with self.lock:
            return [tuple(span) for span in self.spans.values()]

    def longest_slowed_secs(self):
        return max((end - start for start, end in self.held_spans()), default=0)

    def slowed_share(self, start, end):
        """How much of [start, end] (monotonic) the node surely waited for some held pack."""
        spans = sorted((max(a, start), min(b, end)) for a, b in self.held_spans())
        covered, reach = 0.0, start
        for a, b in spans:
            a = max(a, reach)
            if b > a:
                covered, reach = covered + b - a, b
        return covered / (end - start) if end > start else 0.0




def start_writer(stack, sbx, iops, seconds, region_mib):
    """Compiles the writer in the guest and starts it in the background on a file of `region_mib`."""
    script = (
        f"cat > /tmp/w.c <<'EOF'\n{WRITER_C}\nEOF\n"
        f"gcc -O2 -pthread -o /tmp/w /tmp/w.c && fallocate -l {region_mib}M /home/developer/w.dat && rm -f /tmp/w.log /tmp/w.start && "
        f"(setsid nohup /tmp/w {iops} {seconds} /home/developer/w.dat > /tmp/w.err 2>&1 &) && "
        "for i in $(seq 1 50); do test -s /tmp/w.log && break; sleep 0.1; done; test -s /tmp/w.log && echo started"
    )
    info, out = stack.sh(sbx, script, timeout_secs=120)
    assert "started" in out, (info, out)


def host_cpu():
    """The host's CPU time so far, busy and all, and ortam-node's, in clock ticks."""
    # user..steal: guest and guest_nice are counted in user and nice already.
    fields = [int(x) for x in open("/proc/stat").readline().split()[1:9]]
    idle = fields[3] + fields[4]
    node = 0
    for pid in subprocess.run(["pgrep", "-x", "ortam-node"], capture_output=True, text=True).stdout.split():
        try:
            stat = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
            node += int(stat[11]) + int(stat[12])
        except (OSError, IndexError, ValueError):
            pass
    return {"total": sum(fields), "idle": idle, "node": node}


def cpu_used(before, after):
    """The host's busy share and ortam-node's CPU between two `host_cpu` readings."""
    ticks = os.sysconf("SC_CLK_TCK")
    total = after["total"] - before["total"]
    return {
        "host_busy_share": round(1 - (after["idle"] - before["idle"]) / total, 3) if total else None,
        "node_cpu_secs": round((after["node"] - before["node"]) / ticks, 1),
        "host_cpus": os.cpu_count(),
    }


# Every vCPU of a guest busy, at the lowest priority inside it: a build that saturates the
# host's CPUs while the guest's writer keeps its rate.
CPU_BURN = "for i in $(seq $(nproc)); do (setsid nohup nice -n 19 sh -c 'while :; do :; done' >/dev/null 2>&1 &); done; echo ok"


def node_saves():
    st, status = http_json("GET", f"{API}/v1/cluster/status")
    assert st == 200, status
    return {n["node_id"]: n.get("saves") for n in status.get("nodes", [])}


def lane_spans(node_log, sandbox, now):
    """When the Sandbox's saves (any Sandbox's, with `None`) held a lane, on the host's clock, from
    the node's log: "a save took its lane" and "a save let go of its lane" (with `held_ms`). One
    that has not let go yet holds it until `now`."""
    import re
    # By lane: two saves of one Sandbox may hold two lanes at once (one still waits for its
    # uploader's reader).
    spans, took = [], {}
    for line in node_log.splitlines():
        text = re.sub(r"\x1b\[[0-9;]*m", "", line)
        if sandbox is not None and f"sandbox_id={sandbox}" not in text:
            continue
        lane = (re.search(r"lane=(\d+)", text) or [None, None])[1]
        if "a save took its lane" in text:
            took[lane] = epoch(text.split()[0])
        elif "a save let go of its lane" in text:
            held = re.search(r"held_ms=(\d+)", text)
            end = epoch(text.split()[0])
            start = took.pop(lane, None)
            spans.append((end - int(held.group(1)) / 1000 if held else start, end))
    spans += [(start, now) for start in took.values()]
    return spans


# The words of a cut refused for a long hold (LONGEST_HOLD, ortam-resume's takeover, a failed
# resume that left the disk held).
LONG_HOLD = ("held for longer than", "ortam-resume ended the hold", "the disk is still held")


def cut_holds(lines, sandboxes):
    """Every cut's hold of a disk of `sandboxes` in these lines of the node's log, as the node logs
    it when the cut is done ("a cut held the disk", `held_ms`, and what refused it if anything),
    whatever came of the save."""
    import re
    cuts = []
    for line in lines:
        text = re.sub(r"\x1b\[[0-9;]*m", "", line)
        if "a cut held the disk" not in text:
            continue
        sandbox, held = re.search(r"\bsandbox_id=([0-9a-f-]+)", text), re.search(r"\bheld_ms=(\d+)", text)
        if sandbox and held and sandbox.group(1) in sandboxes:
            refused = re.search(r"\brefused=(.*)$", text)
            cuts.append({"held_ms": int(held.group(1)), "refused": refused.group(1) if refused else None})
    return cuts


def judged(cuts):
    """Every hold within 300 ms and none refused for a long hold."""
    return bool(cuts) and max(c["held_ms"] for c in cuts) <= 300 and not any(c["refused"] and any(why in c["refused"] for why in LONG_HOLD) for c in cuts)


def covered(spans, start, end):
    """How much of [start, end] the spans cover, as a share."""
    total, reach = 0.0, start
    for a, b in sorted((max(a, start), min(b, end)) for a, b in spans):
        a = max(a, reach)
        if b > a:
            total, reach = total + b - a, b
    return total / (end - start) if end > start else 0.0


def outcome_of(attempt):
    """An attempt's outcome, a not_converged failure apart."""
    if attempt["outcome"] == "failed" and "not_converged" in json.dumps(attempt.get("host_detail") or ""):
        return "not_converged"
    return attempt["outcome"]


def heavy_report(heavy, writes, status, logged, within, args, running_by):
    """The heavy writers' saves, writes and status: how many converged, how far behind their
    restore point fell, and whether status said so."""
    out = {"iops_per_disk": args.heavy_iops, "sandboxes": {}}
    for s in heavy:
        saves = [a for a in logged.get(s, []) if within(a)]
        converged = sum(1 for a in saves if a["outcome"] in ("saved", "unchanged"))
        seen = status[s]
        # Each look against Control's log. A save commits shortly before its line is logged, so
        # one logged within 2 s of the look may or may not be shown yet. The look must show the
        # newest saved capture surely committed or one that may be (none before any), with its
        # age; and `save_behind` exactly by Control's rule: the newest saved or unchanged
        # check's capture time, or the Sandbox's start before any, more than two intervals old,
        # except within 3 s of that edge or where the start is not known closely enough.
        def committed(kinds):
            return sorted((epoch(a["at"]), epoch(a["captured_at"])) for a in logged.get(s, []) if a["outcome"] in kinds and a.get("captured_at"))

        saved, fresh = committed(("saved",)), committed(("saved", "unchanged"))
        drift, wrong = [], []
        limit = 2 * args.interval
        for look in seen:
            # Control answered at some time in [t0, t1].
            t0, t1, t = look.get("sent", look["at"]), look["at"], look["at"]
            rp = look.get("restore_point") or {}
            sure = [c for e, c in saved if e <= t0 - 2]
            maybe = [c for e, c in saved if e <= t1 + 2]
            shown = epoch(rp["captured_at"]) if rp.get("captured_at") else None
            if shown is None:
                if sure:
                    wrong.append({"at": t, "why": "no restore point shown after a save committed"})
            else:
                # Any save that was the newest committed at some moment Control may have answered.
                if not any(abs(shown - c) <= 1 for c in sure[-1:] + maybe[len(sure):]):
                    wrong.append({"at": t, "why": "not the newest committed save", "shown": rp.get("captured_at")})
                if rp.get("age_secs") is None:
                    wrong.append({"at": t, "why": "no age shown"})
                else:
                    age = rp["age_secs"]
                    drift.append(round(age - (t - shown), 1))
                    # Ages are whole seconds, computed between t0 and t1.
                    if not (t0 - shown - 2 <= age <= t1 - shown + 2):
                        wrong.append({"at": t, "why": "age off", "age": age, "since_capture": [round(t0 - shown, 1), round(t1 - shown, 1)]})
            fresh_sure = [c for e, c in fresh if e <= t0 - 2]
            fresh_maybe = [c for e, c in fresh if e <= t1 + 2]
            if fresh_sure and fresh_sure[-1:] == fresh_maybe[-1:]:
                since = (t0 - fresh_sure[-1], t1 - fresh_sure[-1])
            elif not fresh_maybe:
                # Covered from its start, which was before `running_by`: at least this old.
                since = (t0 - running_by, None)
                if since[0] <= limit + 3:
                    continue
            else:
                continue
            # Behind for sure, or fresh for sure, at every moment Control may have answered.
            expected = True if since[0] > limit + 3 else False if since[1] is not None and since[1] < limit - 3 else None
            if expected is not None and bool(look.get("save_behind")) != expected:
                wrong.append({"at": t, "why": "save_behind not as Control's rule", "since_fresh": [None if x is None else round(x, 1) for x in since], "save_behind": look.get("save_behind")})
        out["sandboxes"][s] = {
            "writes": writes.get(s),
            "saves": len(saves),
            "converged": converged,
            "outcomes": {k: sum(1 for a in saves if outcome_of(a) == k) for k in {outcome_of(a) for a in saves}},
            "pause_ms_max": max((a["pause_ms"] for a in saves if a.get("pause_ms") is not None), default=None),
            "restore_point_age_secs_max": max((l["restore_point"]["age_secs"] for l in seen if (l.get("restore_point") or {}).get("age_secs") is not None), default=None),
            "save_behind_seen": any(l.get("save_behind") for l in seen),
            "looks": len(seen),
            "age_minus_time_since_shown_capture_secs": {"min": min(drift), "max": max(drift)} if drift else None,
            "looks_untrue": wrong[:20],
            "status_truthful": bool(seen) and not wrong,
        }
    return out


def fio(device, seconds):
    """Random 4 KiB writes at queue depth 32 to the raw device for `seconds`: what it does, its
    completion latency, and its rate."""
    out = run_cmd(["fio", "--name=drive", f"--filename={device}", "--direct=1", "--ioengine=libaio", "--rw=randwrite", "--bs=4k",
                   "--iodepth=32", f"--runtime={seconds}", "--time_based", "--output-format=json"], timeout=seconds + 600).stdout
    write = json.loads(out)["jobs"][0]["write"]
    pct = write["clat_ns"].get("percentile", {})
    return {"iops": round(write["iops"]), "clat_p50_us": round(pct.get("50.000000", 0) / 1000, 1), "clat_p99_us": round(pct.get("99.000000", 0) / 1000, 1), "secs": seconds}


def drive_state(device, precondition_minutes):
    """A pool device's state before the run (decisions D6, 2026-12-04): random writes as found,
    after a discard of the whole device, and after preconditioning it with random writes. The
    run's group is then made on the pool devices, which the node wipes with a discard of its own.
    Run once an earlier run's group is gone (`Stack`'s `before_group`), and only once every pool
    device was found to hold nothing (`lab_groups.check_empty`)."""
    state = {"as_found": fio(device, 60)}
    run_cmd(["blkdiscard", "-f", device], timeout=3600)
    state["after_discard"] = fio(device, 60)
    state["preconditioning"] = fio(device, precondition_minutes * 60)
    state["preconditioned"] = fio(device, 60)
    return state


def summed(parts):
    """`writer_within`s of one writer over several phases, as one: seconds and writes added, the
    longest gap and latency the longest, the mean latency over all writes."""
    if not parts or not all(w.get("secs") for w in parts):
        return {"secs": 0, "writes": 0, "longest_gap_ms": None, "parts": parts}
    means = [(w["mean_latency_us"], w["writes"]) for w in parts if w.get("mean_latency_us") is not None]
    gaps = [w["longest_gap_ms"] for w in parts]
    return {
        "secs": sum(w["secs"] for w in parts),
        "writes": sum(w["writes"] for w in parts),
        "unsure_secs": sum(w.get("unsure_secs", 0) for w in parts),
        "longest_gap_ms": None if None in gaps else max(gaps),
        "mean_latency_us": sum(m * n for m, n in means) / sum(n for _, n in means) if means and sum(n for _, n in means) else None,
        "longest_latency_us": max((w["longest_latency_us"] for w in parts if w.get("longest_latency_us") is not None), default=None),
    }


def g1(args):
    control_args = [
        "--idle-stop-default-secs", "0",
        "--autosave-interval-secs", str(args.interval),
        "--autosave-max-per-node", str(args.max_per_node),
    ]
    if args.vcpus_per_thread:
        control_args += ["--vcpus-per-thread", str(args.vcpus_per_thread)]
    if args.disk_gib:
        control_args += ["--default-disk-gib", str(args.disk_gib)]
    stalled, proxy = None, None
    if args.stall_gib:
        proxy = SlowLargePacks(256, args.stall_delay)
    s3 = f"http://127.0.0.1:{PROXY_PORT}" if proxy else None
    stack_args = {"s3_endpoint": s3} if s3 else {}
    drive = {}
    def measure_drive():
        # All of them are checked before any is discarded.
        lab_groups.check_empty(args.pool_device)
        drive.update({d: drive_state(d, args.precondition_minutes) for d in args.pool_device})
    # The light writers write through every phase: the warm-up, the wait for their latency to
    # settle, the controls and the phases with the heavy writers, their pause without saves and the
    # waits for their saves to settle.
    phases_secs = (2 * args.sandwich_rounds + 1 if args.sandwich else 1) * args.minutes * 60
    light_secs = phases_secs + (30 * 60 + SETTLE_MOST_SECS + 600 + args.no_save_minutes * 60 + args.sandwich_rounds * 600 if args.sandwich else 0) + 3600
    with Stack(args.git_commit, most_running=args.disks + args.heavy + 1, control_args=control_args, pool_devices=args.pool_device, before_group=measure_drive if args.drive_state else None, **stack_args) as stack:
        # The group was just taken: its wipe discarded all of its devices. After that, fresh-2's drive
        # answered the guests' writes about 20 times slower for some 30 minutes (exp49: why is not
        # known). With --after-take-minutes nothing is made until then.
        take_ended_at = time.time()
        time.sleep(args.after_take_minutes * 60)
        sandboxes = [stack.create(f"g1-{i}") for i in range(args.disks)]
        heavy = [stack.create(f"g1-heavy-{i}") for i in range(args.heavy)]
        if args.stall_gib:
            stalled = stack.create("g1-stalled")
            stack.start(stalled)
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            list(pool.map(stack.start, sandboxes + heavy))
            # A heavy Sandbox runs since before here: Control's `running_since` is earlier.
            heavy_running_by = time.time()
            # Where the node's log was when the light writers began: every cut of the light
            # Sandboxes after it is judged, in every kind of run (round 65).
            load_from = len(stack.node_log().splitlines())
            list(pool.map(lambda s: start_writer(stack, s, args.iops, light_secs, args.region_mib), sandboxes))
            if not args.sandwich:
                list(pool.map(lambda s: start_writer(stack, s, args.heavy_iops, args.minutes * 60 + 3600, args.region_mib), heavy))
        # Where each writer's seconds fall on the host's clock (`writer_clock`), read before the
        # measured time begins, so every writer surely began before it.
        in_guest = lambda s: lambda command: stack.sh(s, command)[1]
        with concurrent.futures.ThreadPoolExecutor(16) as pool:
            offsets = dict(zip(sandboxes, pool.map(lambda s: writer_clock(in_guest(s)), sandboxes)))
        phases = {}
        figures = []
        # The CPU burn begins once every light disk had its first whole saves; a run whose warm-up
        # did not end fails.
        warm_up_done = None
        # Where the node's log was when the CPU burn began: cuts under the burn are seen after it.
        burn_from = None

        def light_cuts():
            """Every cut of the light Sandboxes since their writers began, read once their writers have
            stopped and no lane of theirs is held (a cut that never ends keeps its lane: two
            minutes at most), and the Sandboxes whose lane was still held then."""
            with concurrent.futures.ThreadPoolExecutor(16) as pool:
                list(pool.map(lambda s: stack.sh(s, "pkill -x w; true"), sandboxes))
            # The lanes and the cuts from one reading of the log: a lane taken in it and not let go
            # holds back the judgement, whatever came after.
            by = time.monotonic() + 120
            while True:
                log, now = stack.node_log(), time.time()
                still = [s for s in sandboxes if any(b == now for _, b in lane_spans(log, s, now))]
                if not still or time.monotonic() >= by:
                    return cut_holds(log.splitlines()[load_from:], set(sandboxes)), still
                time.sleep(2)
        # The heavy writers' status as a user sees it: behind or not, and the restore point's age.
        heavy_status = {s: [] for s in heavy}

        def watch(until):
            """Node figures and the heavy writers' status, every 2 s, until `until` (monotonic)."""
            while time.monotonic() < until:
                figures.append({"at": time.time(), "saves": node_saves()})
                for s in heavy:
                    sent = time.time()
                    st_h, body = http_json("GET", f"{API}/v1/sandboxes/{s}")
                    if st_h == 200:
                        # Control answered at some time between `sent` and `at`.
                        heavy_status[s].append({"sent": sent, "at": time.time(), "save_behind": body.get("save_behind"), "save_status": body.get("save_status"), "restore_point": body.get("restore_point")})
                time.sleep(2)

        def holding():
            log_now = stack.node_log()
            return [s for s in heavy if any(b == float("inf") for _, b in lane_spans(log_now, s, float("inf")))]

        if args.sandwich:
            # The sandwich (decisions D6, 2026-12-04): the light load alone (a control), then
            # with the heavy writers, alternately, --sandwich-rounds times, and a control last.
            # The controls begin once every light disk had two saves: the first, whole saves of
            # fresh disks are no baseline. The light writers' latency with the heavy ones is
            # judged only when every control agrees within 10%; otherwise the gate fails.
            def saves_of(s):
                return [a for a in autosaves_logged(STATE_ROOT / "control.log").get(s, []) if a["outcome"] in ("saved", "unchanged")]

            def light_phase(span, said=None):
                """The light writers in a phase: did each keep its load over all of it (as in
                the measured time), and their mean latency."""
                if said is None:
                    with concurrent.futures.ThreadPoolExecutor(16) as pool:
                        said = list(pool.map(lambda s: writer_within(in_guest(s), offsets[s], *span), sandboxes))
                length = span[1] - span[0]
                kept = len(said) == len(sandboxes) and all(
                    w["secs"] >= length - w.get("unsure_secs", 0) - 3 and w["writes"] >= 0.9 * args.iops * w["secs"]
                    and w["longest_gap_ms"] is not None and w["longest_gap_ms"] < 1000 and w.get("mean_latency_us") is not None
                    for w in said
                )
                return {"kept_load": kept, "mean_latency_us": statistics.mean(w["mean_latency_us"] for w in said) if kept else None}

            # Judged by the look that ended the wait: a save that takes a lane right after it is
            # no reason to call the run invalid.
            first_saves_by = time.monotonic() + 30 * 60
            while True:
                first_saves_done = not holding() and all(len(saves_of(s)) >= 2 for s in sandboxes + heavy)
                if first_saves_done or time.monotonic() >= first_saves_by:
                    break
                time.sleep(5)
            # The light writers' latency settles before the first control (coordinator,
            # 2026-12-05): consecutive 1-minute windows, until two agree within 10%. Each is read
            # 5 s after it ends, once the writers' lines for its last seconds are written. No
            # window begins after the 20 minutes: the wait ends by then, give or take one read.
            # The windows are on the host's clock (the writers' lines are), the waits on a steady
            # one.
            settle_windows, latency_settled = [], False
            window_from, steady_from = time.time(), time.monotonic()
            settle_by = steady_from + SETTLE_MOST_SECS
            while not latency_settled and len(settle_windows) < SETTLE_MOST_SECS // 60 and time.monotonic() < settle_by:
                time.sleep(max(0.0, steady_from + 60 * len(settle_windows) + 65 - time.monotonic()))
                window = (window_from, window_from + 60)
                settle_windows.append({"span": [round(window[0], 1), round(window[1], 1)], **light_phase(window)})
                window_from = window[1]
                means = [w["mean_latency_us"] for w in settle_windows[-2:]]
                latency_settled = len(means) == 2 and None not in means and min(means) > 0 and (max(means) - min(means)) / min(means) <= 0.10
            if not latency_settled:
                # The controls would measure nothing: the run ends here, failed.
                report = {
                    "experiment": "exp40-g1",
                    "git_commit": args.git_commit,
                    "label": args.label,
                    "host_kernel": run_cmd(["uname", "-r"]).stdout.strip(),
                    "disks": args.disks,
                    "iops_per_disk": args.iops,
                    "heavy_disks": args.heavy,
                    "heavy_iops_per_disk": args.heavy_iops,
                    "writer_region_mib": args.region_mib,
                    "minutes": args.minutes,
                    "drive_state": drive or None,
                    "pool_devices": args.pool_device,
                    "after_take_minutes": args.after_take_minutes,
                    "vcpus_per_thread": args.vcpus_per_thread,
                    "disk_gib": args.disk_gib,
                    "notes": args.note,
                    "autosave_interval_secs": args.interval,
                    "autosave_max_per_node": args.max_per_node,
                    # Above 300 IOPS a run is measured, not judged, as in the full receipt.
                    "passed": False if args.iops <= 300 else None,
                    "sandwich": {
                        "first_two_saves_of_every_disk_before_the_controls": first_saves_done,
                        "latency_settled_before_the_first_control": False,
                        "settle_windows": settle_windows,
                        "latency": "invalid",
                    },
                    "heavy_gate": {"latency": "invalid", "passed": False},
                }
                lab_stack.write_receipt(f"exp40-g1-{args.disks}x{args.iops}-heavy{args.heavy}x{args.heavy_iops}{'-' + args.label if args.label else ''}", args.git_commit, report)
                print(json.dumps(report, indent=2))
                return
            controls, mixeds, settled = [], [], []

            def control_phase():
                started = time.time()
                time.sleep(args.minutes * 60)
                controls.append((started, time.time()))

            def control_with_interval(secs):
                at = stack.control_args.index("--autosave-interval-secs") + 1
                stack.control_args[at] = str(secs)
                stack.procs["control"].terminate()
                stack.procs["control"].wait(timeout=30)
                stack.spawn_control()

            control_phase()
            heavy_rounds, heavy_unsaved = [], {}
            for r in range(args.sandwich_rounds):
                with concurrent.futures.ThreadPoolExecutor(8) as pool:
                    list(pool.map(lambda s: start_writer(stack, s, args.heavy_iops, args.minutes * 60 * 3 + 3600, args.region_mib), heavy))
                with concurrent.futures.ThreadPoolExecutor(16) as pool:
                    offsets.update(zip(heavy, pool.map(lambda s: writer_clock(in_guest(s)), heavy)))
                if r == 0:
                    # The heavy writers with no save at all: Control restarted with autosave off
                    # for --no-save-minutes, then on again. Saves must not slow them: their rate
                    # beside saves is within 5% of this one.
                    control_with_interval(0)
                    # Saves already sent go on without Control: none may be in flight or queued
                    # when the clock starts, by a heartbeat after the restart.
                    restarted = time.time()
                    drained_by = time.monotonic() + 600
                    drained = False
                    while time.monotonic() < drained_by and not drained:
                        st_cs, cs = http_json("GET", f"{API}/v1/cluster/status")
                        node = next((n for n in cs.get("nodes", []) if n["node_id"] == "node-1"), {}) if st_cs == 200 else {}
                        saves_now = node.get("saves") or {}
                        drained = bool(node) and epoch(node["last_heartbeat_at"]) > restarted + 1 and not saves_now.get("in_flight") and not saves_now.get("waiting")
                        time.sleep(2)
                    no_saves_from = time.time()
                    time.sleep(args.no_save_minutes * 60)
                    phases["heavy_without_saves"] = (no_saves_from, time.time())
                    # A save accepted before the restart may still have been on its way to the
                    # lane queue when the heartbeat said none waited: the node's log says whether
                    # any save held a lane during the phase.
                    saved_during = [span for span in lane_spans(stack.node_log(), None, time.time()) if span[0] < phases["heavy_without_saves"][1] and span[1] > no_saves_from]
                    no_saves_drained = drained and not saved_during
                    heavy_unsaved = {s: writer_within(in_guest(s), offsets[s], *phases["heavy_without_saves"]) for s in heavy}
                    control_with_interval(args.interval)
                mixed_from = time.time()
                watch(time.monotonic() + args.minutes * 60)
                mixeds.append((mixed_from, time.time()))
                # What the heavy writers did in this phase, read before they stop.
                heavy_rounds.append({s: writer_within(in_guest(s), offsets[s], *mixeds[-1]) for s in heavy})
                # The heavy writers stop, and their saves are let finish (a save that took a lane
                # since they stopped has let go of it, and one ended after they stopped), before
                # the light load is measured alone again: their catch-up is not in it.
                for s in heavy:
                    _, out = stack.sh(s, "pkill -x w; for i in $(seq 1 50); do pgrep -x w >/dev/null || break; sleep 0.1; done; pkill -9 -x w; sleep 0.2; pgrep -x w >/dev/null || echo stopped")
                    assert "stopped" in out, out
                stopped_at = time.time()
                settled_by = time.monotonic() + 600
                # A save whose capture came after they stopped has all they wrote.
                caught_up = lambda: all(any(a.get("captured_at") and epoch(a["captured_at"]) > stopped_at for a in saves_of(s)) for s in heavy)
                while True:
                    done = not holding() and caught_up()
                    if done or time.monotonic() >= settled_by:
                        break
                    time.sleep(2)
                settled.append(done)
                control_phase()
            for n, span in enumerate(controls):
                phases[f"control_{n + 1}"] = span
            for n, span in enumerate(mixeds):
                phases[f"with_heavy_{n + 1}"] = span
            # The measured time is the phases with the heavy writers, and only them.
            spans = mixeds
            measured_from, measured_to = mixeds[0][0], mixeds[-1][1]
            writers_from, writers_to = time.monotonic() - (time.time() - measured_from), time.monotonic() - (time.time() - measured_to)
            heavy_measured = {s: summed([r[s] for r in heavy_rounds]) for s in heavy}
        else:
            with concurrent.futures.ThreadPoolExecutor(16) as pool:
                offsets.update(zip(heavy, pool.map(lambda s: writer_clock(in_guest(s)), heavy)))
            if stalled:
                # Right after one of its autosaves ended, before the measured time.
                seen = len(autosaves_logged(STATE_ROOT / "control.log").get(stalled, []))
                by = time.monotonic() + 3 * args.interval
                while len(autosaves_logged(STATE_ROOT / "control.log").get(stalled, [])) == seen and time.monotonic() < by:
                    time.sleep(0.5)
            if args.guest_cpu_burn:
                # The burn begins once every light disk had its first whole saves (the warm-up).
                first_saves_by = time.monotonic() + 30 * 60
                warmed = lambda: all(len([a for a in autosaves_logged(STATE_ROOT / "control.log").get(s, []) if a["outcome"] in ("saved", "unchanged")]) >= 2 for s in sandboxes)
                while not (warm_up_done := warmed()) and time.monotonic() < first_saves_by:
                    time.sleep(5)
                with concurrent.futures.ThreadPoolExecutor(8) as pool:
                    burning = list(pool.map(lambda s: stack.sh(s, CPU_BURN)[1], sandboxes))
                assert all("ok" in out for out in burning), burning
                burn_from = len(stack.node_log().splitlines())
            measured_from, writers_from = time.time(), time.monotonic()
            cpu_from = host_cpu()
            if stalled:
                # Written once the measured time began: the next autosave, an interval later at most,
                # has all of it, and holds its lane for the whole deadline inside the measured time.
                stack.sh(stalled, f"(setsid nohup dd if=/dev/urandom of=/home/developer/big.bin bs=1M count={args.stall_gib * 1024} oflag=direct > /tmp/dd.out 2>&1 &) && echo ok")
            ends = writers_from + args.minutes * 60
            watch(ends)
            measured_to, writers_to = time.time(), time.monotonic()
            cpu = cpu_used(cpu_from, host_cpu())
            spans = [(measured_from, measured_to)]
        heavy_window = sum(b - a for a, b in spans)
        # What each writer did within the measured time, by its own lines: only the seconds that
        # surely fall inside it, whatever its clock's offset within the bounds read above.
        def inside(s):
            return summed([writer_within(in_guest(s), offsets[s], a, b) for a, b in spans])

        measured = sandboxes + ([] if args.sandwich else heavy)
        with concurrent.futures.ThreadPoolExecutor(16) as pool:
            writes = dict(zip(measured, pool.map(inside, measured)))
        heavy_writes = heavy_measured if args.sandwich else {s: writes.pop(s) for s in heavy}
        sandwich = None
        if args.sandwich:
            control_phases = [light_phase(span) for span in controls]
            mixed_phases = [light_phase(span) for span in mixeds]
            means = [p["mean_latency_us"] for p in control_phases]
            if not (first_saves_done and all(p["kept_load"] for p in control_phases + mixed_phases) and all(settled)):
                # A phase without its light load, or with the heavy writers' catch-up in it,
                # measures nothing: the run fails.
                latency = "invalid"
            elif min(means) <= 0 or (max(means) - min(means)) / min(means) > 0.10:
                latency = "undecidable"
            else:
                # No worse than the slowest control, with 2% for rounding and noise.
                latency = "no worse" if all(p["mean_latency_us"] <= max(means) * 1.02 for p in mixed_phases) else "worse"
            sandwich = {
                "first_two_saves_of_every_disk_before_the_controls": first_saves_done,
                "latency_settled_before_the_first_control": True,
                "settle_windows": settle_windows,
                "controls": control_phases,
                "with_heavy": mixed_phases,
                "controls_agree_within_10_percent": latency in ("no worse", "worse"),
                # The heavy writers' saves had caught up, and none held a lane, when each control began.
                "heavy_settled_before_each_control": settled,
                "latency": latency,
                "phases": {k: [round(a, 1), round(b, 1)] for k, (a, b) in phases.items()},
            }
        logged = autosaves_logged(STATE_ROOT / "control.log")
        # The attempts that ended while every writer wrote.
        within = lambda a: any(a_from <= epoch(a["at"]) <= a_to for a_from, a_to in spans)
        stalled_saves = [a for a in logged.get(stalled, []) if within(a)] if stalled else []
        saves = [save for s in sandboxes for save in logged.get(s, []) if within(save)]
        outcomes = {}
        for save in saves:
            detail = json.dumps(save.get("host_detail") or "")
            kind = save["outcome"]
            if kind == "failed" and "not_converged" in detail:
                kind = "not_converged"
            outcomes[kind] = outcomes.get(kind, 0) + 1
        # A cancelled autosave did not converge either: nothing here cancels on purpose.
        counted = sum(outcomes.values())
        converged = outcomes.get("saved", 0) + outcomes.get("unchanged", 0)
        done = [s for s in saves if s["outcome"] in ("saved", "unchanged") and s.get("checked_by") != "write_counter"]
        pick = lambda key: [s[key] for s in done if s.get(key) is not None]
        quantiles = lambda xs: {"p50": statistics.median(xs), "p99": sorted(xs)[int(0.99 * (len(xs) - 1))], "max": max(xs)} if xs else None
        report = {
            "experiment": "exp40-g1",
            "git_commit": args.git_commit,
            "label": args.label,
            "host_kernel": run_cmd(["uname", "-r"]).stdout.strip(),
            "disks": args.disks,
            "iops_per_disk": args.iops,
            "writer_region_mib": args.region_mib,
            "minutes": args.minutes,
            "drive_state": drive or None,
            "stalled_upload": {"gib_written": args.stall_gib, "delay_secs": args.stall_delay, "objects_slowed": proxy.slowed, "its_saves": stalled_saves} if stalled else None,
            "pool_devices": args.pool_device,
            "after_take_minutes": args.after_take_minutes,
            "take_ended_at": take_ended_at,
            "vcpus_per_thread": args.vcpus_per_thread,
            "disk_gib": args.disk_gib,
            "notes": args.note,
            "guest_cpu_burn": args.guest_cpu_burn,
            "cpu": cpu if not args.sandwich else None,
            # Saves refused because a cut held the disk for longer than 700 ms (LONGEST_HOLD), and
            # those whose hold ortam-resume took over.
            "refused_for_hold": sum(1 for a in saves if "held for longer than" in json.dumps(a.get("host_detail") or "")),
            "holds_taken_over": sum(1 for a in saves if "ortam-resume ended the hold" in json.dumps(a.get("host_detail") or "")),
            "autosave_interval_secs": args.interval,
            "autosave_max_per_node": args.max_per_node,
            "saves_seen": len(saves),
            "outcomes": outcomes,
            "converged_share": converged / counted if counted else None,
            # Heavy writers (above 300 IOPS) are measured, not judged (ADR 0025, G1).
            "threshold": 0.95 if args.iops <= 300 else None,
            "pause_ms": quantiles(pick("pause_ms")),
            "rounds": quantiles(pick("rounds")),
            "queued_ms": quantiles(pick("queued_ms")),
            "node_ms": quantiles(pick("node_ms")),
            "staged_bytes": quantiles(pick("staged_bytes")),
            "changed_bytes": quantiles(pick("changed_bytes")),
            "compared": sum(1 for s in done if s.get("compared")),
            "node_saves_last": figures[-1]["saves"] if figures else None,
            "writer_writes": writes,
            # The heavy writers (ADR 0025, G1 as redefined 2026-12-04): measured, not judged by the
            # thresholds; their status must say when their saves fall behind, and the restore
            # point's age must be the last saved capture's.
            "sandwich": sandwich,
            "heavy_without_saves": {"drained_first": drained, "lanes_held_during": [[round(a, 1), round(b, 1)] for a, b in saved_during], "valid": no_saves_drained, "writes": heavy_unsaved} if args.sandwich and heavy else None,
            "heavy": heavy_report(heavy, heavy_writes, heavy_status, logged, within, args, heavy_running_by) if heavy else None,
            "writer_latency_us": {
                "mean_of_means": statistics.mean(w["mean_latency_us"] for w in writes.values() if w.get("mean_latency_us") is not None) if any(w.get("mean_latency_us") is not None for w in writes.values()) else None,
                "longest": max((w["longest_latency_us"] for w in writes.values() if w.get("longest_latency_us") is not None), default=None),
            },
            "saves": saves,
        }
        # Every writer wrote through the whole measured time at 90% of its rate or more.
        window = heavy_window
        report["measured_secs"] = round(window)
        report["writers_kept_rate"] = all(w["secs"] >= window - w.get("unsure_secs", 0) - 3 * len(spans) and w["writes"] >= 0.9 * args.iops * w["secs"] and w["longest_gap_ms"] is not None and w["longest_gap_ms"] < 1000 for w in writes.values())
        # The stall as the node saw it: each save of the stalled Sandbox logs how long it held its
        # lane when it let go of it ("a save let go of its lane"). The proxy's own spans are kept
        # as a cross-check only.
        lanes_held = lane_spans(stack.node_log(), stalled, time.time()) if stalled else []
        held = max((b - a for a, b in lanes_held), default=0)
        report["stalled_upload_held_lane_secs"] = round(held, 1) if stalled else None
        report["stalled_share_of_measured_time"] = round(covered(lanes_held, measured_from, measured_to), 3) if stalled else None
        report["stalled_proxy_spans"] = {"longest_secs": round(proxy.longest_slowed_secs(), 1), "share": round(proxy.slowed_share(writers_from, writers_to), 3)} if stalled else None
        # The stall (coordinator, 2026-12-04): one save of the stalled Sandbox held a lane for a
        # whole `STALL_HOLD_SECS` (540 s, give or take the log's rounding) inside the measured time. The
        # light saves that began and ended within that hold are counted apart, and G1 is judged
        # on them: they converge as the threshold asks.
        # A hold that goes on past the measured time (the slowed upload still moves) counts up to it.
        inside = [(span[0], min(span[1], measured_to)) for span in lanes_held if measured_from <= span[0] < measured_to]
        longest = max(inside, key=lambda span: span[1] - span[0], default=None)
        whole_hold = longest is not None and longest[1] - longest[0] >= STALL_HOLD_SECS - 5
        report["stall_met"] = None if not stalled else whole_hold
        if stalled:
            during = [s for s in saves if longest and longest[0] <= epoch(s["at"]) - s["total_ms"] / 1000 and epoch(s["at"]) <= longest[1]]
            during_converged = sum(1 for s in during if s["outcome"] in ("saved", "unchanged"))
            during_done = [s for s in during if s["outcome"] in ("saved", "unchanged") and s.get("checked_by") != "write_counter"]
            report["light_saves_during_stall"] = {
                "hold": [round(longest[0], 1), round(longest[1], 1)] if longest else None,
                "saves": len(during),
                "converged_share": during_converged / len(during) if during else None,
                "pause_ms": quantiles([s["pause_ms"] for s in during_done if s.get("pause_ms") is not None]),
                "queued_ms": quantiles([s["queued_ms"] for s in during_done if s.get("queued_ms") is not None]),
            }
        # G1 proper is light writers only (heavy ones have heavy_gate): 48 disks with the stalled one.
        report["g1_size"] = not args.heavy and args.iops == 300 and args.disks + (1 if stalled else 0) >= 48
        report["conditions_met"] = len(sandboxes) == args.disks and report["writers_kept_rate"] and report["stall_met"] is not False
        # Above 300 IOPS: measured, not judged.
        report["passed"] = None if report["threshold"] is None else bool(report["conditions_met"] and report["converged_share"] is not None and report["converged_share"] >= report["threshold"])
        # Every run with light writers (rounds 64, 65): every cut of the light Sandboxes since
        # their writers began, a failed save's too, as the node logs them, held 300 ms at most and
        # none refused for a long hold, and every lane they took let go of at the end.
        cuts, still = light_cuts() if sandboxes else ([], [])
        long_ones = [c for c in cuts if c["refused"] and any(why in c["refused"] for why in LONG_HOLD)]
        report["light_cuts"] = {"count": len(cuts), "held_ms": quantiles([c["held_ms"] for c in cuts]), "refused_for_a_long_hold": long_ones, "lanes_not_let_go": still}
        report["light_cuts_judged"] = judged(cuts) and not still if sandboxes else None
        if report["passed"] is not None and sandboxes:
            report["passed"] = bool(report["passed"] and report["light_cuts_judged"])
        if args.guest_cpu_burn:
            # The host's CPUs saturated by the guests (coordinator, 2026-12-05): the G1 criteria, the
            # host busy, and the light cuts as above, all of them since the writers began.
            busy = (report["cpu"] or {}).get("host_busy_share")
            report["cpu_burn_gate"] = {
                "host_busy_at_least_90_percent": busy is not None and busy >= 0.9,
                "warm_up_done_before_the_burn": warm_up_done is True,
                "cuts_seen_under_the_burn": bool(cut_holds(stack.node_log().splitlines()[burn_from:], set(sandboxes))),
                "every_lane_taken_was_let_go": not still,
                "every_hold_within_300_ms_none_refused_for_a_long_hold": judged(cuts),
            }
            if report["passed"] is not None:
                report["passed"] = bool(report["passed"] and all(report["cpu_burn_gate"].values()))
        if heavy:
            # G1's heavy-writer gate (ADR 0025, redefined 2026-12-04), with light writers: they
            # converge (passed), pause within 300 ms, and their writes wait no longer on average
            # than in the --baseline runs (the same run without the heavy writers, twice; their
            # own difference plus 2% is the allowance for run-to-run noise); the heavy ones keep
            # their rate without saves (the sandwich) and their status is truthful (restore point,
            # age, save_behind). Heavy writers alone are measured, not judged.
            bases = [(json.load(open(path)).get("writer_latency_us") or {}).get("mean_of_means") for path in args.baseline] if not args.sandwich else []
            light_mean = report["writer_latency_us"]["mean_of_means"]
            base_mean = statistics.mean(bases) if bases and all(bases) else None
            # The two baselines' own difference, plus 2%, is what run-to-run noise allows.
            allowed = (max(bases) - min(bases)) / min(bases) + 0.02 if len(bases) >= 2 and all(bases) else None
            report["heavy_gate"] = None if not sandboxes else {
                "light_pause_within_300_ms": report["light_cuts_judged"],
                "light_latency_vs_baseline": round(light_mean / base_mean, 3) if light_mean is not None and base_mean else None,
                "baselines": args.baseline or None,
                "baseline_mean_latency_us": bases,
                "latency_allowance": round(allowed, 3) if allowed is not None else None,
                "heavy_status_truthful": all(h["status_truthful"] for h in report["heavy"]["sandboxes"].values()),
                # The ADR's scale: 47 light writers at 300 IOPS and one heavy one at 3,000.
                "adr_scale": args.disks == 47 and args.iops == 300 and args.heavy == 1 and args.heavy_iops == 3000,
                # The heavy writers wrote through the measured time without a wait of a second; with
                # the sandwich, at no less than 95% of their rate without saves: saves did not slow
                # them (coordinator, 2026-12-04; no fixed share of the rate asked for).
                "heavy_kept_rate": all(
                    (w := h["writes"]) and w.get("secs") and w["secs"] >= heavy_window - w.get("unsure_secs", 0) - 3 * max(1, args.sandwich_rounds if args.sandwich else 1)
                    and w["longest_gap_ms"] is not None and w["longest_gap_ms"] < 1000
                    and args.sandwich and no_saves_drained and (u := heavy_unsaved.get(s)) and u.get("secs")
                    and u["secs"] >= args.no_save_minutes * 60 - u.get("unsure_secs", 0) - 3 and u["writes"] > 0
                    and u["longest_gap_ms"] is not None and u["longest_gap_ms"] < 1000
                    and w["writes"] / w["secs"] >= 0.95 * u["writes"] / u["secs"]
                    for s, h in report["heavy"]["sandboxes"].items()
                ),
                "heavy_rate_iops": {s: {
                    "with_saves": round(h["writes"]["writes"] / h["writes"]["secs"]) if (h["writes"] or {}).get("secs") else None,
                    "without_saves": round(heavy_unsaved[s]["writes"] / heavy_unsaved[s]["secs"]) if args.sandwich and heavy_unsaved[s].get("secs") else None,
                } for s, h in report["heavy"]["sandboxes"].items()},
            }
            if report["heavy_gate"] is not None:
                g = report["heavy_gate"]
                if args.sandwich:
                    # Coordinator (2026-12-04): judged on convergence, pauses, the heavy rate and
                    # status truth; the latency by the sandwich, where it can be decided.
                    g["latency"] = sandwich["latency"]
                    g["passed"] = bool(report["passed"] and g["light_pause_within_300_ms"] and g["heavy_status_truthful"] and g["heavy_kept_rate"] and sandwich["latency"] == "no worse")
                else:
                    # Without the sandwich there is no rate without saves to judge the heavy
                    # writers against: the gate is not judged.
                    g["passed"] = None
        during = report.get("light_saves_during_stall") or {}
        report["g1_gate"] = bool(
            report["passed"] and report["g1_size"] and report["stall_met"] is True
            and during.get("saves") and during["converged_share"] >= report["threshold"]
        )
        stall = f"-stall{args.stall_gib}g" if stalled else ""
        heavy_name = f"-heavy{args.heavy}x{args.heavy_iops}" if args.heavy else ""
        lab_stack.write_receipt(f"exp40-g1-{args.disks}x{args.iops}{heavy_name}{stall}{'-' + args.label if args.label else ''}", args.git_commit, report)
        print(json.dumps({k: v for k, v in report.items() if k != "saves"}, indent=2))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="what", required=True)
    g = sub.add_parser("g1")
    g.add_argument("--git-commit", required=True)
    g.add_argument("--disks", type=int, default=1)
    g.add_argument("--iops", type=int, default=300)
    g.add_argument("--minutes", type=int, default=15)
    g.add_argument("--interval", type=int, default=60)
    g.add_argument("--region-mib", type=int, default=1024, help="what each writer writes over")
    g.add_argument("--max-per-node", type=int, default=6)
    g.add_argument("--heavy", type=int, default=0, help="this many more Sandboxes whose writers run at --heavy-iops")
    g.add_argument("--heavy-iops", type=int, default=3000)
    g.add_argument("--sandwich", action="store_true", help="with --heavy: the light load alone (a control) and with the heavy writers, alternately, --minutes each (--sandwich-rounds)")
    g.add_argument("--no-save-minutes", type=int, default=3, help="with --sandwich: how long the heavy writers run with autosave off")
    g.add_argument("--sandwich-rounds", type=int, default=2, help="with --sandwich: phases with the heavy writers, each between two controls")
    g.add_argument("--drive-state", action="store_true", help="with --pool-device: fio on each pool device before the run: as found, after a discard, after preconditioning (the receipt has it)")
    g.add_argument("--precondition-minutes", type=int, default=15, help="with --drive-state: how long fio writes at random over each whole pool device, one after the other")
    g.add_argument("--baseline", action="append", default=[], help="a receipt of the same run without the heavy writers (give two), for their latency")
    g.add_argument("--stall-gib", type=int, default=0, help="one more Sandbox writes this much at once; its uploads are held up")
    g.add_argument("--stall-delay", type=float, default=10.0)
    g.add_argument("--vcpus-per-thread", type=float, help="Control's vCPU overcommit, for more Sandboxes than the default lets run")
    g.add_argument("--pool-device", action="append", default=[], help="the node's group on this empty device, not on a loop file (more than once: on all of them)")
    g.add_argument("--disk-gib", type=int, help="Control's default disk size, for more Sandboxes than 20 GiB disks fit (the receipt says so)")
    g.add_argument("--note", action="append", default=[], help="a note for the receipt, such as a lab-only build patch")
    g.add_argument("--guest-cpu-burn", action="store_true", help="every light guest also keeps all its vCPUs busy (nice 19 inside it): a CPU-saturated host")
    g.add_argument("--label", default="")
    g.add_argument("--after-take-minutes", type=int, default=0, help="how long after the node's group was taken (and its wipe discarded its devices) the Sandboxes are made")
    args = ap.parse_args()
    if getattr(args, "guest_cpu_burn", False) and getattr(args, "sandwich", False):
        ap.error("--guest-cpu-burn measures the host's CPU over one phase: not with --sandwich")
    if getattr(args, "guest_cpu_burn", False) and (getattr(args, "heavy", 0) or getattr(args, "stall_gib", 0)):
        ap.error("--guest-cpu-burn judges the light Sandboxes alone: not with --heavy or --stall-gib")
    # Control's links give a PUT 60 s in all: a longer hold would be given up and retried while the proxy
    # still counts it as held.
    # Half of it, so a held object and its forwarding stay well inside it under load.
    assert args.stall_delay <= 30, "--stall-delay must be 30 s or less"
    assert not args.stall_gib or args.minutes * 60 >= args.interval + STALL_HOLD_SECS + 60, "--stall-gib needs --minutes for an interval and the whole hold"
    assert not args.drive_state or args.pool_device, "--drive-state needs --pool-device"
    assert not args.sandwich or args.sandwich_rounds >= 1, "--sandwich-rounds must be at least 1"
    assert not (args.sandwich and args.stall_gib), "--sandwich takes no --stall-gib"
    assert not args.drive_state or args.precondition_minutes > 0, "--precondition-minutes must be at least 1"
    assert not args.sandwich or (args.heavy and args.disks and not args.baseline and args.no_save_minutes > 0), "--sandwich needs --heavy, --disks and --no-save-minutes, and takes no --baseline"
    if args.heavy and args.disks and not args.sandwich:
        # Two runs of this light load without heavy writers, each one passed, distinct receipts.
        import os
        assert len(args.baseline) == 2 and not os.path.samefile(*args.baseline), "light writers beside heavy ones need two distinct --baseline receipts"
        bases = [json.load(open(path)) for path in args.baseline]
        assert bases[0] != bases[1], "the two baselines are one run"
        for path, base in zip(args.baseline, bases):
            same = {
                "disks": args.disks, "iops_per_disk": args.iops, "minutes": args.minutes, "autosave_interval_secs": args.interval,
                "autosave_max_per_node": args.max_per_node, "writer_region_mib": args.region_mib, "stalled_upload": None,
                "pool_devices": sorted(args.pool_device), "vcpus_per_thread": args.vcpus_per_thread, "guest_cpu_burn": args.guest_cpu_burn,
            }
            # The group is the same whatever order its devices were given in.
            seen = {**base, "pool_devices": sorted(base.get("pool_devices") or [])} if "pool_devices" in base else base
            off = {k: (seen.get(k), v) for k, v in same.items() if seen.get(k) != v}
            assert not base.get("heavy") and not off and base.get("passed") is True, f"{path} is not this run without heavy writers, passed: {off}"
            assert (base.get("writer_latency_us") or {}).get("mean_of_means"), f"{path} has no writer latency"
    {"g1": g1}[args.what](args)


if __name__ == "__main__":
    main()
