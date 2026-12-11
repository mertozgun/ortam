"""exp51: what a planned reboot of a server does to the Sandboxes that run on it, and how long a
Stop takes while a Sandbox writes. On an install made by deploy/setup.sh (Control and node-1 on
one server, layout 1), as an operator has it: the services start at boot from their units.

  drive        on the operator's computer: copies this file to the server, runs `stop-timing`
               (unless --no-stop-timing), `before` and `mark-reboot` (each writer's progress, then
               the time), reboots the server (`systemctl reboot`), waits for the new boot, runs
               `after`, and writes the receipt to --out.
  stop-timing  on the server: --writers small Sandboxes write at --write-mib-s for --warm-secs;
               one is stopped alone, then the rest at once. Each Stop is timed (the POST to its
               answer), with the guest's dirty and writeback memory and the MiB written in all and
               since the Sandbox's last save at that moment. Each is started again and its files
               are checked: a Stop syncs the guest, so no file written before it may be lost.
  before       on the server: --writers Sandboxes write at --write-mib-s (writes in flight, never
               synced), one is idle, one has a Snapshot (a save of its running disk) taken 30 s
               before the reboot. Each holds a data set written and synced first. A sampler unit,
               ordered to stop after ortam-control and ortam-node at a shutdown and started again
               at boot, records each Sandbox as Control shows it until `after`.
  after        on the server, after the boot: once the node reports from this boot, until each
               Sandbox settles (Stopped with no save running), then a Start of each (no server
               named) and the checks. The receipt holds the states before and after, the sampled
               timeline, every line the node, the VM units and Control logged from the reboot to
               the end of that boot, the node's and Control's lines after the boot that name a
               Sandbox, how systemd
               ordered the VM units before the reboot, and its stop lines of the shutdown.

Writers (a guest unit, python3): file f-<i> is the 4 MiB that a seeded generator gives for
(seed, i), followed by a fixed-width manifest line (i, guest time) and an atomic progress update;
nothing is synced. The checker generates each file's bytes again and compares every 4 KiB block:
`ok` (whole and equal), `partial` (every block that holds data equal, the rest zeros or past the
end: unsynced writes the crash dropped), `missing`, or `mismatch` (a block with other bytes:
corruption). `lost_before` counts the files at or below the progress read at the moment (the
reboot or the Stop) that are not `ok`; `oldest_lost_age_secs` is the guest time from the oldest
of them to that moment.

What is not checked: the disks are read back from the server after the boot (warm Starts), not
restored from the saves in object storage.

Checks: every writer ran until the moment; every data set is intact; no writer file is `mismatch`
and no manifest line is damaged other than cut off at its end or zeros; every Sandbox ends
Stopped, or Lost with `local_disk_intact`, and starts again from its own disk (no restore); every
timed Stop answered 200 and saved, and lost nothing. With --expect-clean (the clean shutdown of
v0.1.2): also no file or manifest record written before the reboot is lost, and each Sandbox ends
Stopped with stop_reason `server_shutdown`, never `Lost`, with its save done before the server went
down. The no-loss check says most about the guest's sync when each VM ended soon after the moment,
before the guest could write back by itself what was dirty then: the receipt holds each VM's end
(`vm_end_secs_after_reboot`) and the dirty memory at the moment; a run without a sync (v0.1.1, VMs
ended 0.1 s after the moment) shows what is lost otherwise.

  python3 spike/exp51_clean_shutdown.py drive --host root@<address> --git-commit <sha> \
      --out docs/evidence/exp51-clean-shutdown-<sha7>.json [--expect-clean]
"""

import argparse
import base64
import datetime
import http.client
import ipaddress
import json
import os
import re
import shlex
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

STATE = Path("/var/lib/exp51")
SAMPLES = STATE / "samples.jsonl"
SAMPLER_UNIT = "exp51-sampler.service"
REMOTE = "/root/exp51/exp51_clean_shutdown.py"
GUEST = "/home/developer/exp51"
FILE_MIB = 4
GLOBAL_UNICAST = ipaddress.IPv6Network((0x2000 << 112, 3))  # the global unicast block
PREFIX = "exp51-"

WRITER = r'''
import os, random, sys, time
seed, rate = int(sys.argv[1]), float(sys.argv[2])
d = "/home/developer/exp51/w"
os.makedirs(d, exist_ok=True)
os.chdir(d)
start = time.time()
i = 0
with open("manifest", "ab", buffering=0) as manifest:
    while True:
        data = random.Random(seed * 1_000_003 + i).randbytes(4 << 20)
        with open(f"f-{i}", "wb") as f:
            f.write(data)
        # 64 bytes, so that no line crosses a 4 KiB block.
        manifest.write(f"{i} {time.time():.6f}".ljust(63).encode() + b"\n")
        with open(".progress", "w") as p:
            p.write(str(i))
        os.replace(".progress", "progress")
        i += 1
        time.sleep(max(0.0, start + i * 4 / rate - time.time()))
'''

CHECK_WRITER = r'''
import json, os, random, re, sys
seed, d = int(sys.argv[1]), sys.argv[2]
if not os.path.isdir(d):
    print(json.dumps({"present": False}))
    sys.exit(0)
os.chdir(d)
BLOCK, SIZE = 4096, 4 << 20
times, lines = {}, {"ok": 0, "cut_off_last": 0, "cut_off_in_block": 0, "zeros": 0, "damaged": 0}


def cut_off(rec, i):
    """The first bytes of record i as the writer writes it: its index, a space, a time."""
    text = rec.decode("ascii", "replace")
    head, _, rest = text.partition(" ")
    if not _:
        return str(i).startswith(head)
    return head == str(i) and re.fullmatch(r"[0-9]*(\.[0-9]*)? *", rest) is not None


raw = open("manifest", "rb").read() if os.path.exists("manifest") else b""
# Records of 64 bytes: a block the crash left unwritten reads as zeros, and the writer's last
# record can be cut off at the end of the file.
for at in range(0, len(raw), 64):
    rec = raw[at:at + 64]
    words = rec[:-1].decode("ascii", "replace").split()
    try:
        assert len(rec) == 64 and rec.endswith(b"\n") and len(words) == 2
        i, t = int(words[0]), float(words[1])
        assert i == at // 64
        times[i] = t
        lines["ok"] += 1
    except (AssertionError, ValueError):
        trimmed = rec.rstrip(b"\0")
        rest_of_block = raw[at + 64:min(len(raw), (at // 4096 + 1) * 4096)]
        if rec.count(0) == len(rec):
            lines["zeros"] += 1
        elif len(rec) < 64 and cut_off(rec, at // 64):
            lines["cut_off_last"] += 1
        elif trimmed != rec and cut_off(trimmed, at // 64) and rest_of_block.count(0) == len(rest_of_block):
            # Written back while the writer was copying it in: zeros after it to the block's end.
            lines["cut_off_in_block"] += 1
        else:
            lines["damaged"] += 1
names = sorted(int(n[2:]) for n in os.listdir(".") if n.startswith("f-") and n[2:].isdigit())
statuses = {}
for i in range(max(names + list(times), default=-1) + 1):
    if not os.path.exists(f"f-{i}"):
        statuses[i] = "missing"
        continue
    got = open(f"f-{i}", "rb").read()
    want = random.Random(seed * 1_000_003 + i).randbytes(SIZE)
    if got == want:
        statuses[i] = "ok"
        continue
    status = "partial" if len(got) <= SIZE else "mismatch"
    for b in range(0, len(got), BLOCK):
        block = got[b:b + BLOCK]
        if block != want[b:b + len(block)] and block.count(0) != len(block):
            status = "mismatch"
            break
    statuses[i] = status
counts = {}
for s in statuses.values():
    counts[s] = counts.get(s, 0) + 1
progress = open("progress").read().strip() if os.path.exists("progress") else ""
print(json.dumps({"present": True, "files": len(statuses), "counts": counts, "manifest_lines": lines,
                  "progress_file": int(progress) if progress.isdigit() else None,
                  "not_ok": {str(i): s for i, s in statuses.items() if s != "ok"},
                  "times": {str(i): t for i, t in times.items()}}))
'''

DATASET = (f"mkdir -p {GUEST}/data {GUEST}/w && cd {GUEST}/data && head -c 256M /dev/urandom > big && "
           "for i in $(seq 1 100); do head -c $((RANDOM * 3 + 1)) /dev/urandom > small-$i; done && sync")
DIGEST = f"cd {GUEST}/data && find . -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | cut -c1-64"
# The writer's progress, the guest clock, dirty and writeback memory (KiB), whether the writer
# runs, and how many files it wrote after the epoch $1 (from its manifest).
PROGRESS = (f"p=$(cat {GUEST}/w/progress 2>/dev/null); echo \"${{p:--1}}\"; date +%s.%N; "
            "awk '/^(Dirty|Writeback):/ {print $2}' /proc/meminfo; systemctl is-active exp51-writer || true; "
            f"awk -v e=\"$1\" '$2 + 0 > e + 0 {{n++}} END {{print n + 0}}' {GUEST}/w/manifest 2>/dev/null || echo 0")


def say(text):
    print(f"[{time.strftime('%H:%M:%S')}] {text}", file=sys.stderr, flush=True)


def epoch(text):
    return datetime.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp() if text else None


def seed_of(sid):
    return int(sid.replace("-", ""), 16) % (1 << 61)


# ---------------------------------------------------------------- the API, on the server

def control_env():
    """Control's settings on this server, as setup wrote them (no secret is in this file)."""
    return dict(line.split("=", 1) for line in Path("/etc/ortam/control.env").read_text().splitlines() if "=" in line)


def v4_spans(text):
    """(start, end) of each global IPv4 address in the text, found as .github/scripts/
    check-private-details.py finds them: in every name of dotted or dashed labels, a dotted run of
    exactly four octets, or any four consecutive octets of a dashed run."""
    for pattern, sep in ((r"[0-9A-Za-z]+(?:\.[0-9A-Za-z]+)+", "."), (r"[0-9A-Za-z]+(?:-[0-9A-Za-z]+)+", "-")):
        for name in re.finditer(pattern, text):
            run, at = [], name.start()
            for label in name.group(0).split(sep) + [""]:
                if re.fullmatch(r"25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9]", label):
                    run.append((label, at))
                else:
                    windows = ([run] if len(run) == 4 else []) if sep == "." else [run[i:i + 4] for i in range(len(run) - 3)]
                    for window in windows:
                        if ipaddress.IPv4Address(".".join(o for o, _ in window)).is_global:
                            yield window[0][1], window[-1][1] + len(window[-1][0])
                    run = []
                at += len(label) + 1


def redact(value, env):
    """The receipt's strings without the object store's host and the buckets' names, which a
    failed save's message carries."""
    if isinstance(value, dict):
        return {k: redact(v, env) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v, env) for v in value]
    if not isinstance(value, str):
        return value
    host = env.get("ORTAM_S3_ENDPOINT", "").split("://")[-1].strip("/")
    if host:
        value = value.replace(host, "<s3-endpoint>")
    if env.get("ORTAM_S3_BUCKET"):
        value = value.replace(env["ORTAM_S3_BUCKET"], "<bucket>")
    value = re.sub(r"ortam-bm-[a-z0-9]+(?:[.-][a-z0-9]+)*", "<bucket>", value, flags=re.I)

    # Spans are found in a copy with backslash escapes (of repr() and nested JSON) blanked, as
    # the private-details check reads them, and replaced in the text, overlapping ones as one.
    scan = re.sub(r'\\+(?:[nrtbf"]|u[0-9A-Fa-f]{4})?', lambda m: " " * len(m.group(0)), value)
    spans = list(v4_spans(scan))
    for m in re.finditer(r"(?<![0-9A-Za-z])[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:]*(?![0-9A-Za-z])", scan):
        span = v6_span(m.group(0))
        if span:
            spans.append((m.start() + span[0], m.start() + span[1]))
    out, at = [], 0
    for begin, end in sorted(spans):
        if begin >= at:
            out += [value[at:begin], "<public-address>"]
            at = end
        else:
            at = max(at, end)
    return "".join(out) + value[at:]


def v6_span(run):
    """In a run of hex digits and colons, the longest span of whole groups that is a global
    unicast address (colons at its ends dropped), or None."""
    cuts = [0] + [i + 1 for i, c in enumerate(run) if c == ":"] + [len(run) + 1]
    best = None
    for a in cuts:
        for b in cuts:
            if b - 1 - a >= 2 and (best is None or b - 1 - a > best[1] - best[0]):
                try:
                    ip = ipaddress.IPv6Address(run[a:b - 1])
                except ValueError:
                    continue
                if ip in GLOBAL_UNICAST and ip.is_global:
                    best = (a, b - 1)
    return best


class Api:
    def __init__(self):
        self.url = control_env()["ORTAM_API_URL"].rstrip("/")
        self.ctx = ssl.create_default_context(cafile="/etc/ortam/api-ca.crt")
        self.key = Path("/etc/ortam/operator.key").read_text().strip()

    def call(self, method, path, body=None, timeout=120):
        req = urllib.request.Request(self.url + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                     headers={"Authorization": f"Bearer {self.key}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=timeout) as r:
                raw, status = r.read(), r.status
        except urllib.error.HTTPError as e:
            raw, status = e.read(), e.code
        try:
            return status, json.loads(raw) if raw else None
        except json.JSONDecodeError:
            return status, {"raw": raw.decode(errors="replace")[:500]}

    def get(self, sid):
        st, body = self.call("GET", f"/v1/sandboxes/{sid}")
        assert st == 200, (st, body)
        return body

    def create(self, name, size):
        st, body = self.call("POST", "/v1/sandboxes", {"name": name, "size": size}, timeout=600)
        assert st == 201, (st, body)
        return body["id"]

    def start(self, sid, patience=300, attempts=None):
        """A Start with no server named; 409, 502 and 503 (the server just back, room being
        wiped) and a lost connection are asked again for `patience` seconds, but not a 409 that
        would roll the Sandbox back. Each answer's status goes to `attempts`. Returns (status,
        answer, seconds)."""
        t0 = time.monotonic()
        attempts = [] if attempts is None else attempts
        while True:
            try:
                st, body = self.call("POST", f"/v1/sandboxes/{sid}/start", {}, timeout=600)
            except (OSError, http.client.HTTPException) as e:
                st, body = 0, {"error": repr(e)[:300]}
            attempts.append(st)
            final = st == 409 and (body or {}).get("recovery_state") == "rollback_to_restore_point"
            if final or st not in (0, 409, 502, 503) or time.monotonic() - t0 > patience:
                return st, body, round(time.monotonic() - t0, 2)
            time.sleep(3)

    def started(self, sid):
        st, body, _ = self.start(sid)
        assert st == 200, (sid, st, body)
        self.wait_running(sid)
        return body

    def wait_running(self, sid, timeout=600):
        deadline = time.monotonic() + timeout
        while self.get(sid)["state"] != "Running":
            assert time.monotonic() < deadline, f"{sid} did not run"
            time.sleep(1)

    def sh(self, sid, script, args=(), timeout=600, stdin=None):
        """bash -c script in the guest, as `developer`; returns (exit code, stdout)."""
        body = {"argv": ["bash", "-c", script, "_", *map(str, args)], "timeout_secs": timeout}
        if stdin is not None:
            body["stdin_b64"] = base64.b64encode(stdin.encode()).decode()
        st, launched = self.call("POST", f"/v1/sandboxes/{sid}/executions", body)
        assert st == 202, (st, launched)
        eid = launched["id"]
        deadline = time.monotonic() + timeout + 30
        out, offset = b"", 0
        while True:
            st, page = self.call("GET", f"/v1/executions/{eid}/output?stdout_offset={offset}&limit=1048576")
            assert st == 200, (st, page)
            chunk = base64.b64decode(page["stdout_b64"])
            out += chunk
            offset = page.get("stdout_next_offset", offset + len(chunk))
            # The output says when it has ended and how long it is; a read soon after the end
            # can still find nothing and say it has not ended.
            if page.get("finished") and offset >= page.get("stdout_total_bytes", offset):
                break
            assert time.monotonic() < deadline, f"execution {eid} did not finish"
            if not chunk:
                time.sleep(0.2)
        while True:
            st, info = self.call("GET", f"/v1/executions/{eid}")
            assert st == 200, (st, info)
            if info.get("finished"):
                return info.get("exit_code"), out.decode(errors="replace")
            assert time.monotonic() < deadline, f"execution {eid} did not finish"
            time.sleep(0.2)

    def must(self, sid, script, args=(), timeout=600, stdin=None):
        code, out = self.sh(sid, script, args, timeout, stdin)
        assert code == 0, (sid, code, script[:200], out[-500:])
        return out

    def delete_leftovers(self):
        """Sandboxes of an earlier run of this script (their names start with exp51-)."""
        after = ""
        while True:
            st, page = self.call("GET", f"/v1/sandboxes?limit=200{after}")
            assert st == 200, (st, page)
            for s in page["sandboxes"]:
                if s.get("name", "").startswith(PREFIX):
                    delete(self, f"/v1/sandboxes/{s['id']}")
            if not page.get("next_after"):
                return
            after = f"&after={page['next_after']}"


FIELDS = ("state", "stop_reason", "save_status", "recovery_state", "local_ahead_of_s3", "next_start", "node_id",
          "last_saved_at", "save_retry", "save_behind")


def view(sbx):
    return {k: sbx.get(k) for k in FIELDS}


def start_writer(api, sid, rate):
    api.must(sid, f"mkdir -p {GUEST} && cat > {GUEST}/writer.py && "
                  f"sudo systemd-run --quiet --unit exp51-writer --uid developer --gid developer "
                  f"/usr/bin/python3 {GUEST}/writer.py {seed_of(sid)} {rate} && sleep 2 && systemctl is-active exp51-writer",
             stdin=WRITER)


def progress(api, sid, since=None):
    """The writer's state in the guest now."""
    p, t, dirty, wb, active, after = api.must(sid, PROGRESS, args=[since or 0], timeout=60).split()
    return {"progress": int(p), "guest_time": float(t), "dirty_kib": int(dirty), "writeback_kib": int(wb),
            "writer_active": active == "active", "files_since": int(after)}


def check_writer(api, sid):
    out = api.must(sid, f"python3 - \"$1\" {GUEST}/w", args=[seed_of(sid)], timeout=1800, stdin=CHECK_WRITER)
    return json.loads(out.strip().splitlines()[-1])


def judge_writer(found, at):
    """The files written by the moment `at` (a `progress` read) that the check found not `ok`,
    and the guest time from the oldest of them to that moment. The per-file times are dropped
    from `found` (they are only for this), and the statuses of files long after the moment."""
    p0 = at["progress"]
    times = {int(i): t for i, t in found.pop("times", {}).items()}
    found["files_at_moment"] = p0 + 1
    if not found.get("present"):
        found["lost_before"] = found["manifest_lost_before"] = p0 + 1
        found["oldest_lost_age_secs"] = None
        return found
    lost_files = [i for i in range(p0 + 1) if found["not_ok"].get(str(i), "ok" if i < found["files"] else "missing") != "ok"]
    # Each file's manifest record was written before its progress update, so up to the moment too.
    lost_records = [i for i in range(p0 + 1) if i not in times]
    found["lost_before"] = len(lost_files)
    found["manifest_lost_before"] = len(lost_records)
    lost = sorted(set(lost_files) | set(lost_records))
    # Files finished after the moment that were kept: the writes a clean stop kept beyond it.
    found["kept_after_moment"] = sum(1 for i in range(p0 + 1, found["files"]) if str(i) not in found["not_ok"])
    # The oldest lost file's manifest time, or else the newest manifest time before it.
    t = times.get(lost[0], max((v for i, v in times.items() if i < lost[0]), default=None)) if lost else None
    found["oldest_lost_age_secs"] = round(at["guest_time"] - t, 2) if t is not None else None
    found["not_ok"] = {i: s for i, s in found["not_ok"].items() if int(i) <= p0 + 50}
    return found


def writer_damaged(found):
    """Corruption, as opposed to unsynced writes the crash dropped."""
    return (not found.get("present")) or found["counts"].get("mismatch", 0) > 0 or found["manifest_lines"]["damaged"] > 0


def in_parallel(fn, items):
    out, errors = {}, []

    def run(item):
        try:
            out[item] = fn(item)
        except BaseException as e:  # noqa: BLE001 - reported below
            errors.append((item, repr(e)))
    threads = [threading.Thread(target=run, args=(i,)) for i in items]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors, errors
    return out


# ---------------------------------------------------------------- stop-timing

def stop_one(api, sid):
    sbx = api.get(sid)
    before = progress(api, sid, since=epoch(sbx.get("last_saved_at")))
    t0 = time.monotonic()
    st, answer = api.call("POST", f"/v1/sandboxes/{sid}/stop", {}, timeout=1800)
    took = round(time.monotonic() - t0, 2)
    return {"status": st, "stop_secs": took, "at_stop": before, "written_mib": (before["progress"] + 1) * FILE_MIB,
            "written_since_last_save_mib": before["files_since"] * FILE_MIB,
            "last_saved_at": sbx.get("last_saved_at"), "autosave_at_stop": sbx.get("autosave"),
            "answer": {k: (answer or {}).get(k) for k in ("state", "sync_ok", "final_uploaded", "save_status",
                                                         "local_ahead_of_s3", "host_detail", "error")}}


def stop_timing(args):
    api = Api()
    remove_sampler()
    api.delete_leftovers()
    names = [f"{PREFIX}st-{i + 1}" for i in range(args.writers)]
    ids = {}
    try:
        for n in names:
            ids[n] = api.create(n, args.size)
            api.started(ids[n])
        in_parallel(lambda n: start_writer(api, ids[n], args.write_mib_s), names)
        say(f"stop-timing: {len(names)} writers at {args.write_mib_s} MiB/s for {args.warm_secs} s")
        time.sleep(args.warm_secs)
        first, rest = names[0], names[1:]
        result = {"alone": {first: stop_one(api, ids[first])}}
        say(f"stop alone: {result['alone'][first]['stop_secs']} s")
        t0 = time.monotonic()
        result["together"] = in_parallel(lambda n: stop_one(api, ids[n]), rest) if rest else {}
        result["together_wall_secs"] = round(time.monotonic() - t0, 2)
        say(f"stop together: {result['together_wall_secs']} s")
        stops = {**result["alone"], **result["together"]}
        checks = {}
        for n in names:
            if stops[n]["status"] != 200:
                continue
            try:
                started = api.started(ids[n])
                found = judge_writer(check_writer(api, ids[n]), stops[n]["at_stop"])
                found["restored_from_s3"] = started.get("restored_from_s3")
            except (AssertionError, OSError, http.client.HTTPException, ValueError) as e:
                found = {"error": repr(e)[:500]}
            checks[n] = found
        result["after_restart"] = checks
        result["checks"] = {
            "writers_ran_until_stop": all(s["at_stop"]["writer_active"] and s["at_stop"]["progress"] >= 0 for s in stops.values()),
            "every_stop_synced": all(s["answer"]["sync_ok"] is True for s in stops.values()),
            "every_stop_200_and_saved": all(s["status"] == 200 and s["answer"]["final_uploaded"] for s in stops.values()),
            "no_write_before_stop_lost": len(checks) == len(names) and all(
                c.get("lost_before") == 0 and c.get("manifest_lost_before") == 0 for c in checks.values()),
            "no_corruption": len(checks) == len(names) and all("error" not in c and not writer_damaged(c) for c in checks.values()),
        }
        return result
    finally:
        for sid in ids.values():
            delete(api, f"/v1/sandboxes/{sid}")


# ---------------------------------------------------------------- the sampler

def sampler(args):
    """Each Sandbox as Control shows it, every 0.5 s; a line when anything changed, synced."""
    ids = json.loads((STATE / "before.json").read_text())["ids"]
    api = None
    last = None
    torn_tail = SAMPLES.exists() and SAMPLES.stat().st_size > 0 and not SAMPLES.read_bytes().endswith(b"\n")
    with open(SAMPLES, "a") as f:
        if torn_tail:
            f.write("\n")  # a line the shutdown cut off stays a line of its own

        def put(row):
            f.write(json.dumps({"t": round(time.time(), 3), **row}) + "\n")
            f.flush()
            os.fsync(f.fileno())
        put({"event": "sampler_started", "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip()})
        while True:
            try:
                api = api or Api()
                now = {}
                for name, sid in ids.items():
                    # Each read on its own: what was read before Control went away is kept.
                    try:
                        st, body = api.call("GET", f"/v1/sandboxes/{sid}", timeout=3)
                        now[name] = view(body) if st == 200 else {"http": st}
                    except (OSError, http.client.HTTPException, ValueError) as e:
                        now[name] = {"api": type(e).__name__}
                        if isinstance(getattr(e, "reason", e), (ConnectionRefusedError, ConnectionResetError)):
                            break  # Control has gone: the others would be refused too
                if now and all("api" in v for v in now.values()):
                    now = {"api": next(iter(now.values()))["api"]}
            except (OSError, ValueError) as e:
                now = {"api": type(e).__name__}
            if now != last:
                put({"seen": now})
                last = now
            time.sleep(0.5)


def install_sampler():
    unit = f"""[Unit]
Description=exp51 sampler of Sandbox states
DefaultDependencies=no
Before=ortam-control.service ortam-node.service shutdown.target
Conflicts=shutdown.target
After=local-fs.target

[Service]
ExecStart=/usr/bin/python3 {Path(__file__).resolve()} sampler
Restart=always
RestartSec=1

[Install]
WantedBy=multi-user.target
"""
    Path(f"/etc/systemd/system/{SAMPLER_UNIT}").write_text(unit)
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", SAMPLER_UNIT], check=True)
    subprocess.run(["systemctl", "restart", SAMPLER_UNIT], check=True)


def remove_sampler():
    subprocess.run(["systemctl", "disable", "--now", SAMPLER_UNIT], check=False, capture_output=True)
    Path(f"/etc/systemd/system/{SAMPLER_UNIT}").unlink(missing_ok=True)
    subprocess.run(["systemctl", "daemon-reload"], check=True)


def write_state(state):
    tmp = STATE / "before.json.tmp"
    with open(tmp, "w") as f:
        f.write(json.dumps(state))
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, STATE / "before.json")
    fd = os.open(STATE, os.O_RDONLY)
    os.fsync(fd)
    os.close(fd)


# ---------------------------------------------------------------- before / after

def delete(api, path):
    try:
        st, _ = api.call("DELETE", path, timeout=600)
        if st not in (200, 204, 404):
            say(f"DELETE {path}: {st}")
    except (OSError, http.client.HTTPException) as e:
        say(f"DELETE {path}: {e!r}")


def cleanup(api, state):
    remove_sampler()
    for sid in state.get("ids", {}).values():
        delete(api, f"/v1/sandboxes/{sid}")
    # The run's Snapshot, also one whose answer was lost: found by its Sandbox.
    ids = set(state.get("ids", {}).values())
    after = ""
    try:
        while True:
            st, page = api.call("GET", f"/v1/snapshots?limit=200{after}")
            if st != 200:
                say(f"GET /v1/snapshots: {st}")
                break
            for snap in page["snapshots"]:
                if snap.get("source_sandbox_id") in ids or snap.get("id") == state.get("snapshot_id"):
                    delete(api, f"/v1/snapshots/{snap['id']}")
            if not page.get("next_after"):
                break
            after = f"&after={page['next_after']}"
    except (OSError, http.client.HTTPException) as e:
        say(f"GET /v1/snapshots: {e!r}")


def before(args):
    api = Api()
    remove_sampler()
    api.delete_leftovers()
    STATE.mkdir(mode=0o700, exist_ok=True)
    SAMPLES.unlink(missing_ok=True)
    roles = {f"{PREFIX}w-{i + 1}": "writer" for i in range(args.writers)}
    roles[f"{PREFIX}idle"] = "idle"
    roles[f"{PREFIX}saved"] = "saved"
    state = {"ids": {}, "roles": roles, "args": vars(args)}
    try:
        for n in roles:
            state["ids"][n] = api.create(n, args.size)
            api.started(state["ids"][n])
        ids = state["ids"]
        state["digests"] = in_parallel(lambda n: (api.must(ids[n], DATASET, timeout=900), api.must(ids[n], DIGEST).strip())[1],
                                       list(roles))
        state["host_boot_id"] = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        write_state(state)
        install_sampler()
        writers = [n for n, r in roles.items() if r == "writer"]
        in_parallel(lambda n: start_writer(api, ids[n], args.write_mib_s), writers)
        say(f"writers at {args.write_mib_s} MiB/s for {args.warm_secs} s")
        time.sleep(max(0, args.warm_secs - 30))
        t0 = time.monotonic()
        st, taken = api.call("POST", f"/v1/sandboxes/{ids[f'{PREFIX}saved']}/snapshots", timeout=900)
        assert st == 201, (st, taken)
        state["snapshot_id"] = taken["id"]
        state["snapshot_request_secs"] = round(time.monotonic() - t0, 2)
        state["snapshot_done_at"] = time.time()
        time.sleep(max(0, 30 - (time.monotonic() - t0)))
        state["before_reboot"] = {n: view(api.get(ids[n])) for n in roles}
        # How systemd orders each VM unit against the node, as it will stop them.
        state["vm_units_order"] = subprocess.run(
            ["systemctl", "show", "-p", "Id", "-p", "Before", "-p", "After", "ortam-vm-*.service"],
            capture_output=True, text=True).stdout.strip().split("\n\n")
        write_state(state)
    except BaseException:
        cleanup(api, state)
        raise
    print("READY", flush=True)


def mark_reboot(args):
    """Each writer's progress and the host's time, right before `systemctl reboot` (run by the
    same command line once this printed MARKED)."""
    api = Api()
    state = json.loads((STATE / "before.json").read_text())
    try:
        writers = [n for n, r in state["roles"].items() if r == "writer"]
        state["at_reboot"] = in_parallel(lambda n: progress(api, state["ids"][n]), writers)
        state["reboot_at"] = time.time()
        write_state(state)
    except BaseException:
        cleanup(api, state)
        raise
    print("MARKED", flush=True)


def cleanup_command(args):
    """What `before` left running (after a failure between it and the reboot)."""
    api = Api()
    state = json.loads((STATE / "before.json").read_text()) if (STATE / "before.json").exists() else {}
    cleanup(api, state)
    api.delete_leftovers()


def journal_rows(boot, since, base, *match):
    """(seconds from `base`, unit, message) of the journal of boot `boot` from `since`. A message
    with terminal colours is a list of bytes in journalctl's JSON; the colours are dropped."""
    out = subprocess.run(["journalctl", "-b", boot, "-o", "json", "--no-pager", "--since", f"@{int(since)}", *match],
                         capture_output=True, text=True).stdout
    for line in out.splitlines():
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        msg = e.get("MESSAGE")
        if isinstance(msg, list):
            msg = bytes(msg).decode(errors="replace")
        if isinstance(msg, str):
            yield round(int(e["__REALTIME_TIMESTAMP"]) / 1e6 - base, 3), e.get("UNIT") or e.get("_SYSTEMD_UNIT"), re.sub(r"\x1b\[[0-9;]*m", "", msg)


def journal(boot, units, ids, since, base):
    """[seconds from `base`, unit, message] of the lines of `units` in boot `boot` from `since`
    that name one of the Sandboxes (no host name: the journal's JSON fields)."""
    rows = [[t, u, m[:400]] for t, u, m in journal_rows(boot, since, base, *sum((["-u", u] for u in units), []))
            if any(sid in m or sid[:8] in m for sid in ids.values())]
    return rows[:300]


def unit_log(boot, units, since, base, until):
    """[seconds from `base`, unit, message] of every line of `units` (globs allowed) in boot
    `boot` from `since` to `until` seconds after `base`."""
    rows = [[t, u, m[:400]] for t, u, m in journal_rows(boot, since, base, *sum((["-u", u] for u in units), [])) if t <= until]
    return rows[:1500]


def shutdown_timeline(boot, since, base):
    """[seconds from `base`, unit, message] of systemd's lines in boot `boot` about Ortam's units,
    PostgreSQL, the sampler, the VM units, and the shutdown's targets and kills."""
    keep = ("ortam", "exp51", "postgresql", "reached target", "timed out", "killing", "sigkill")
    return [[t, u, m[:300]] for t, u, m in journal_rows(boot, since, base, "_PID=1")
            if any(k in f"{u} {m}".lower() for k in keep)][:400]


def vm_ends(shutdown_log, ids):
    """When each Sandbox's VM unit stopped, from the shutdown's journal (a unit's name ends in
    the first 12 hex digits of the Sandbox's id)."""
    return {n: next((t for t, _, m in shutdown_log
                     if m.startswith("Stopped ortam-vm-") and f"-{sid.replace('-', '')[:12]}.service" in m), None)
            for n, sid in ids.items()}


def saved_before_shutdown(samples, boot, names, node_started_at):
    """Whether each Sandbox was Stopped with its save current when the server went down: in the
    sampler's last answer from Control about it before the reboot, or else in its first after it
    if that came before the node started in the new boot. A save is retried only once the node
    reports, so such an answer is what the database held at the shutdown; the last one before
    the reboot can miss a save committed in the last half second. When neither shows a Sandbox
    saved (that save in the sampler's last half second and the node started before its first
    answer), this says no: a failure to look into in the sampled timeline, never a false yes."""
    def read(s, n):
        seen = s.get("seen")
        return seen[n] if isinstance(seen, dict) and isinstance(seen.get(n), dict) and "state" in seen[n] else None

    def saved(v):
        return v is not None and v["state"] == "Stopped" and v.get("save_status") == "current" \
            and v.get("local_ahead_of_s3") is False
    cut = next((i for i, s in enumerate(samples) if s.get("boot_id") == boot), len(samples))
    # Per Sandbox: a sweep that Control's stop cut short still counts for the Sandboxes it read.
    last = {n: next((v for v in (read(s, n) for s in reversed(samples[:cut])) if v is not None), None) for n in names}
    first = {n: next((v for v in (read(s, n) for s in samples[cut:] if node_started_at and s["t"] < node_started_at)
                      if v is not None), None)
             for n in names}
    return all(saved(last[n]) or saved(first[n]) for n in names)


def after(args):
    api = Api()
    state = json.loads((STATE / "before.json").read_text())
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    assert boot != state["host_boot_id"], "the host has not rebooted since `before`"
    old_boot = state["host_boot_id"].replace("-", "")  # the boot that ran `before`, as journalctl names it
    booted_at = time.time() - float(Path("/proc/uptime").read_text().split()[0])
    ids, roles = state["ids"], state["roles"]
    writers = [n for n, r in roles.items() if r == "writer"]
    node_id = next(v["node_id"] for v in state["before_reboot"].values() if v.get("node_id"))
    try:
        # The node reports from this boot (its status kept from before the reboot does not count).
        deadline = time.monotonic() + 900
        while True:
            try:
                st, status = api.call("GET", "/v1/cluster/status", timeout=5)
                node = next((n for n in (status or {}).get("nodes", []) if n["node_id"] == node_id), None) if st == 200 else None
                if node and node["status"] == "online" and (epoch(node.get("last_heartbeat_at")) or 0) > booted_at:
                    break
            except (OSError, http.client.HTTPException):
                pass
            assert time.monotonic() < deadline, f"{node_id} did not report 15 minutes after the boot"
            time.sleep(2)
        node_back = time.time()

        def first(n):
            for _ in range(30):
                try:
                    return view(api.get(ids[n]))
                except (AssertionError, OSError, http.client.HTTPException) as e:
                    error = repr(e)[:300]
                time.sleep(2)
            return {"error": error}
        first_seen = {n: first(n) for n in roles}

        def settled(n):
            deadline = time.monotonic() + args.settle_secs
            seen = {}
            while True:
                try:
                    s = api.get(ids[n])
                    seen = view(s)
                    # Stopped, its disk saved, or its save given up on by the retry loop.
                    if s["state"] == "Stopped" and s.get("save_status") != "saving" and not s.get("local_ahead_of_s3"):
                        return seen, True
                except (AssertionError, OSError, http.client.HTTPException) as e:
                    seen = {**seen, "error": repr(e)[:300]}
                if time.monotonic() > deadline:
                    return seen, False
                time.sleep(2)
        ends = in_parallel(settled, list(roles))
        settle_secs = round(time.time() - node_back, 2)
        remove_sampler()
        samples, torn = [], 0
        for line in (SAMPLES.read_text(errors="replace") if SAMPLES.exists() else "").splitlines():
            if not line.strip():
                continue
            try:
                samples.append(json.loads(line))
            except json.JSONDecodeError:
                torn += 1  # a line cut off when the sampler was stopped
        reboot_at = state["reboot_at"]
        # When systemd began to start the node in this boot (its first line in the journal).
        node_started_at = next((t for t, _, _ in journal_rows("0", 0, 0, "-u", "ortam-node")), None)
        report = {
            "experiment": "exp51_clean_shutdown", "git_commit": args.git_commit,
            "args": {**{k: v for k, v in state["args"].items() if k != "cmd"},
                     **{k: getattr(args, k) for k in ("settle_secs", "expect_clean", "git_commit")}},
            "roles": roles, "snapshot_request_secs": state["snapshot_request_secs"],
            "snapshot_age_at_reboot_secs": round(state["reboot_at"] - state["snapshot_done_at"], 2),
            "before_reboot": state["before_reboot"], "writers_at_reboot": state["at_reboot"],
            "boot_secs_after_reboot": round(booted_at - reboot_at, 2), "node_reported_secs_after_reboot": round(node_back - reboot_at, 2),
            "node_started_secs_after_reboot": round(node_started_at - reboot_at, 2) if node_started_at else None,
            "first_seen_after_node_reported": first_seen, "settled": {n: e[0] for n, e in ends.items()},
            "settled_within_limit": {n: e[1] for n, e in ends.items()}, "settle_secs_after_node_reported": settle_secs,
            "sampled": [{**s, "t": round(s["t"] - reboot_at, 3)} for s in samples], "sampler_torn_lines": torn,
            "shutdown_systemd": shutdown_timeline(old_boot, reboot_at - 5, reboot_at),
            "vm_units_order_before_reboot": state.get("vm_units_order"),
            "shutdown_log": unit_log(old_boot, ["ortam-node", "ortam-vm-*", "ortam-control"], reboot_at - 5, reboot_at, 3600),
            "node_log_after_boot": journal("0", ["ortam-node"], ids, reboot_at, reboot_at),
            "control_log_after_boot": journal("0", ["ortam-control"], ids, reboot_at, reboot_at),
        }
        vm_end = vm_ends(report["shutdown_log"], ids)
        report["vm_end_secs_after_reboot"] = vm_end
        starts, data = {}, {}
        for n in roles:
            attempts = []
            st, started, secs = api.start(ids[n], attempts=attempts)
            starts[n] = {"status": st, "secs_to_answer": secs, "attempts": attempts,
                         **{k: (started or {}).get(k) for k in ("restored_from_s3", "recovered_from", "host_detail",
                                                                "recovery_state", "error")}}
            if st != 200:
                continue
            try:
                api.wait_running(ids[n])
                data[n] = {"digest_same": api.must(ids[n], DIGEST).strip() == state["digests"][n]}
                if roles[n] == "writer":
                    data[n]["writer"] = judge_writer(check_writer(api, ids[n]), state["at_reboot"][n])
            except (AssertionError, OSError, http.client.HTTPException, ValueError) as e:
                data.setdefault(n, {})["error"] = repr(e)[:500]
        report["starts"], report["data"] = starts, data
        found = [data.get(n, {}).get("writer") for n in writers]
        checks = {
            "writers_ran_until_reboot": all(state["at_reboot"][n]["writer_active"] and state["at_reboot"][n]["progress"] >= 0
                                            for n in writers),
            "data_sets_intact": all(data.get(n, {}).get("digest_same") for n in roles),
            "no_corruption": all(f is not None and not writer_damaged(f) for f in found),
            "every_end_stopped_or_lost_with_disk": all(
                e[0].get("state") == "Stopped" or (e[0].get("state") == "Lost" and e[0].get("recovery_state") == "local_disk_intact")
                for e in ends.values()),
            "every_save_settled": all(e[1] for e in ends.values()),
            # A 502 or a lost answer before the 200 leaves open what that Start started from
            # (the 200 may be a later Start's answer to a Sandbox already running).
            # The previous boot's journal holds the shutdown (a volatile journal would not).
            "shutdown_logged": bool(report["shutdown_systemd"]) and bool(report["shutdown_log"]),
            "every_start_from_own_disk": all(s["status"] == 200 and s["restored_from_s3"] is False
                                             and not {0, 502} & set(s["attempts"]) for s in starts.values()),
        }
        if args.expect_clean:
            checks["no_write_before_shutdown_lost"] = all(
                f is not None and f["lost_before"] == 0 and f["manifest_lost_before"] == 0 for f in found)
            checks["stopped_by_server_shutdown"] = all(e[0].get("state") == "Stopped" and e[0].get("stop_reason") == "server_shutdown"
                                                       for e in ends.values())
            # Not Stopped by way of Lost (a Stop the reboot cut off, settled by a retry after it).
            # Within the node's save window: each save done before the server went down (not by a
            # retry after the boot, which first_seen could not tell apart).
            checks["saved_before_shutdown"] = saved_before_shutdown(samples, boot, list(roles), node_started_at)
            checks["never_lost"] = any(s.get("boot_id") == boot for s in samples) and all(
                v.get("state") == "Stopped" for v in first_seen.values()) and not any(
                isinstance(v, dict) and v.get("state") == "Lost" for s in samples for v in (s.get("seen") or {}).values())
        report["checks"] = checks
        report["all_passed"] = all(checks.values())
    finally:
        cleanup(api, state)
    out = STATE / "receipt.json"
    out.write_text(json.dumps(redact(report, control_env()), indent=2) + "\n")
    print(f"RECEIPT_PATH={out}", flush=True)


# ---------------------------------------------------------------- drive, on the operator's computer

SSH_OPTIONS = ["-o", "UserKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=no", "-o", "LogLevel=ERROR"]


def ssh(host, command, timeout=7200, check=True):
    done = subprocess.run(["ssh", *SSH_OPTIONS, "-o", "ConnectTimeout=8", "-o", "ServerAliveInterval=15", host, command],
                          capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    if check and done.returncode != 0:
        raise SystemExit(f"{host}: exit {done.returncode}: {command[:120]}\n{done.stderr[-3000:]}")
    return done


def drive(args):
    host = args.host
    common = f"--writers {args.writers} --size {shlex.quote(args.size)} --write-mib-s {args.write_mib_s}"
    subprocess.run(["scp", "-q", *SSH_OPTIONS, __file__, f"{host}:/root/exp51_upload.py"], check=True)
    ssh(host, f"install -d -m 0700 /root/exp51 && mv /root/exp51_upload.py {REMOTE}")
    here = Path(__file__).resolve().parent
    commit = subprocess.run(["git", "-C", str(here), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    dirty = subprocess.run(["git", "-C", str(here), "status", "--porcelain", "--", "."], capture_output=True, text=True).stdout.strip()
    report = {"harness_commit": commit + ("-modified" if dirty else ""), "host": {"kernel": ssh(host, "uname -r").stdout.strip(),
                       "installed": [line for line in ssh(host, "cat /etc/ortam/installed").stdout.splitlines()
                                     if line.startswith(("release=", "version=", "parts="))]}}
    if not args.no_stop_timing:
        say("stop-timing")
        done = ssh(host, f"flock /root/lab.lock python3 {REMOTE} stop-timing {common} --warm-secs {args.stop_warm_secs}")
        report["stop_timing"] = json.loads(done.stdout.strip().splitlines()[-1])
        report["stop_timing"]["warm_secs"] = args.stop_warm_secs
        say(json.dumps({k: v for k, v in report["stop_timing"].items() if k != "after_restart"})[:3000])
    if args.no_reboot:
        report["all_passed"] = all(report["stop_timing"]["checks"].values())
        Path(args.out).write_text(json.dumps(report, indent=2) + "\n")
        say(f"receipt: {args.out}; stop-timing checks {report['stop_timing']['checks']}")
        return
    old_boot = ssh(host, "cat /proc/sys/kernel/random/boot_id").stdout.strip()
    say("before")
    rebooting = False
    try:
        done = ssh(host, f"flock /root/lab.lock python3 {REMOTE} before {common} --warm-secs {args.warm_secs}", timeout=3600)
        assert "READY" in done.stdout, done.stdout[-2000:]
        done = ssh(host, f"flock /root/lab.lock python3 {REMOTE} mark-reboot", timeout=600)
        assert "MARKED" in done.stdout, done.stdout[-2000:]
        t0 = time.monotonic()
        rebooting = True
        try:
            done = ssh(host, "systemctl reboot", timeout=30, check=False)
            if done.returncode not in (0, 255):
                rebooting = False
                raise SystemExit(f"systemctl reboot: exit {done.returncode}\n{done.stderr[-2000:]}")
        except subprocess.TimeoutExpired:
            pass  # the connection went down with the server
    except BaseException:
        if not rebooting:
            ssh(host, f"flock /root/lab.lock python3 {REMOTE} cleanup", timeout=1800, check=False)
        raise
    while True:
        try:
            done = ssh(host, "cat /proc/sys/kernel/random/boot_id", timeout=20, check=False)
            if done.returncode == 0 and done.stdout.strip() not in ("", old_boot):
                break
            # The server stops taking SSH logins at once when its shutdown begins.
            if done.returncode == 0 and time.monotonic() - t0 > 120:
                ssh(host, f"python3 {REMOTE} cleanup", timeout=1800, check=False)
                raise SystemExit("the server has not begun to reboot")
        except subprocess.TimeoutExpired:
            pass
        assert time.monotonic() - t0 < 1800, "the host did not come back in 30 minutes"
        time.sleep(5)
    report["host_answers_ssh_secs"] = round(time.monotonic() - t0, 1)
    say(f"back after {report['host_answers_ssh_secs']} s; after")
    done = ssh(host, f"flock /root/lab.lock python3 {REMOTE} after "
                     f"--git-commit {shlex.quote(args.git_commit)} --settle-secs {args.settle_secs}"
                     + (" --expect-clean" if args.expect_clean else ""), timeout=7200)
    path = next(line.split("=", 1)[1] for line in done.stdout.splitlines() if line.startswith("RECEIPT_PATH="))
    report.update(json.loads(ssh(host, f"cat {shlex.quote(path)}").stdout))
    report["reboot_all_passed"] = report.pop("all_passed")
    report["all_passed"] = report["reboot_all_passed"] and all((report.get("stop_timing") or {}).get("checks", {}).values())
    Path(args.out).write_text(json.dumps(report, indent=2) + "\n")
    say(f"receipt: {args.out}; all_passed {report['all_passed']}; checks {report['checks']}; "
        f"stop-timing checks {(report.get('stop_timing') or {}).get('checks')}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("drive", "stop-timing", "before", "mark-reboot", "after", "sampler", "cleanup"):
        s = sub.add_parser(name)
        s.add_argument("--writers", type=int, default=3)
        s.add_argument("--size", default="small")
        s.add_argument("--write-mib-s", type=float, default=20)
        s.add_argument("--warm-secs", type=int, default=120)
        s.add_argument("--settle-secs", type=int, default=900)
        s.add_argument("--expect-clean", action="store_true")
        s.add_argument("--git-commit", default="")
        if name == "drive":
            s.add_argument("--host", required=True)
            s.add_argument("--out", required=True)
            s.add_argument("--stop-warm-secs", type=int, default=120)
            s.add_argument("--no-stop-timing", action="store_true")
            s.add_argument("--no-reboot", action="store_true", help="stop-timing only")
    args = p.parse_args()
    if args.cmd == "stop-timing":
        print(json.dumps(redact(stop_timing(args), control_env())))
    else:
        {"drive": drive, "before": before, "mark-reboot": mark_reboot, "after": after, "sampler": sampler,
         "cleanup": cleanup_command}[args.cmd](args)


if __name__ == "__main__":
    main()
