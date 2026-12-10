"""exp50 (from exp48's harness): the saves' copy depth and bursts against guests' synchronous writes, in both of the
drive's states, on bm-b; object storage elsewhere (`--s3-env`); the drive's await per window. exp48: the G1 heavy gate under
estimate (B, branch marks-4k), by measurement on one host; the harness of exp45 with an autosave-off phase. LAB ONLY: both builds carry
the lab patch (`spike/` lab_patch.py: they count their cuts in `ortam_capture::lab`,
`<state>/exp45-stats.jsonl`, and `small` is 1 vCPU and 1 GiB).

One Control and one node on a group of its own on `--pool-device`, taken and wiped once. With
the node stopped, the free extents are then preconditioned through a volume of the harness's own
(random bytes: a sequential fill, random 4 KiB writes until fio says steady; then zeros once, so
they read zero), removed without a discard. 48 `small` Sandboxes are created, started cold, their
writers' files written whole, and stopped; every run starts them warm. First a check of the marks
and copies in both builds (daily compares every minute, `validate`). Then per workload the runs
alternate the node's build (`--orders`, ABBA/BAAB): the node is restarted from the other binary
while every Sandbox is stopped, its granule checked.

Workloads (`--workloads`): 1: 24 random 4 KiB writers at 3,000 IOPS; 2: 48 at 300 IOPS;
3: one sequential writer of 1 MiB at `--seq-iops` and 47 random ones at 300 IOPS. Every write
has random content.

  python3 spike/exp45_mark_granule.py --git-commit <sha> --pool-device /dev/nvme1n1p3 --bin-b <dir> --out <dir>

Per run, in `--out/<workload>-<n>-<arm>.json`, and all of them in the receipt: saves (converged
share, outcomes, pauses, rounds, staged and uploaded bytes) by writer class; restore point ages
as status showed them every 5 s; the writers' rate and latency (p50/p99 from a histogram of
quarter octaves); the node's cuts (hold and its parts), copies, CPU and locked memory; the
marker's run time (bpf stats); the drive's own I/O.
"""

import argparse
import concurrent.futures
import hashlib
import json
import math
import os
import shutil
import re
import statistics
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lab_stack  # noqa: E402
import lab_units  # noqa: E402
from exp14_vertical_slice_2node import BIN_DIR, STATE_ROOT, autosaves_logged, epoch, writer_clock  # noqa: E402
from exp40_disks import outcome_of  # noqa: E402
from lab_stack import API, NODE_ID, Stack, http_json, run_cmd  # noqa: E402

# The guest's writer: exp14's WRITER_C with a mode (random or sequential), a write size, and a
# histogram of latencies in quarter octaves of microseconds per second ("bucket:count" pairs).
WRITER = r"""
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#define BUCKETS 128
#define POOL (16L << 20)
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static double iops, secs, start;
static int fd, threads, seq;
static long bs;
static off_t units;
static atomic_ullong n, gap_us, next_unit;
static uint64_t nonce;
static pthread_mutex_t lat_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned long long lat_sum_us, lat_count, lat_max_us, hist[BUCKETS];
static atomic_ullong since_us[64];
static unsigned long long us(double t) { return (unsigned long long)(t * 1e6); }
static int bucket(unsigned long long lat) {
    unsigned long long v = lat + 1;
    int i = 63 - __builtin_clzll(v);
    unsigned long long f = i >= 2 ? (v >> (i - 2)) & 3 : (v << (2 - i)) & 3;
    int b = 4 * i + (int)f;
    return b < BUCKETS ? b : BUCKETS - 1;
}
static void note_gap(unsigned long long g) {
    unsigned long long seen = atomic_load(&gap_us);
    while (g > seen && !atomic_compare_exchange_weak(&gap_us, &seen, g)) {}
}
static void *writer(void *arg) {
    int me = (int)(uintptr_t)arg - 1;
    uint64_t x = 88172645463325252ull ^ ((uint64_t)(uintptr_t)arg * 0x9E3779B97F4A7C15ull), mine = 0;
    void *buf;
    uint64_t *pool;
    if (posix_memalign(&buf, 4096, bs) || posix_memalign((void **)&pool, 4096, POOL)) exit(1);
    // Random bytes once per thread; each write takes a piece of them and stamps every 4 KiB with
    // the run's nonce and its own number: content new in every write and run, and incompressible.
    uint64_t y = nonce ^ ((uint64_t)(uintptr_t)arg * 0xD1B54A32D192ED03ull);
    for (long i = 0; i < POOL / 8; i++) { y ^= y << 13; y ^= y >> 7; y ^= y << 17; pool[i] = y; }
    double last = now(), rate = iops / threads;
    while (now() - start < secs) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        uint64_t piece = ((x >> 32) % (POOL / 4096)) * 4096, *word = buf;
        // A quarter of each 4 KiB random, the rest zeros: it compresses about 4:1, so that the
        // uploads of a run fit the lab's object store (incompressible, they did not: exp45 attempt 1).
        for (long done = 0; done < bs; done += 4096) {
            memcpy((char *)buf + done, (char *)pool + (piece + done) % POOL, 1024);
            memset((char *)buf + done + 1024, 0, 3072);
            word[done / 8] = nonce;
            word[done / 8 + 1] = ((uint64_t)me << 48) ^ mine;
        }
        off_t unit = seq ? (off_t)(atomic_fetch_add(&next_unit, 1) % (uint64_t)units) : (off_t)(x % (uint64_t)units);
        atomic_store(&since_us[me], us(last));
        double issued = now();
        if (pwrite(fd, buf, bs, unit * bs) != bs) { perror("pwrite"); exit(1); }
        double t = now();
        unsigned long long lat = us(t - issued);
        pthread_mutex_lock(&lat_lock);
        lat_sum_us += lat;
        lat_count++;
        if (lat > lat_max_us) lat_max_us = lat;
        hist[bucket(lat)]++;
        pthread_mutex_unlock(&lat_lock);
        atomic_store(&since_us[me], 0);
        mine++;
        atomic_fetch_add(&n, 1);
        note_gap(us(t - last));
        last = t;
        double ahead = mine / rate - (t - start);
        if (ahead > 0) { struct timespec w = { (time_t)ahead, (long)((ahead - (time_t)ahead) * 1e9) }; nanosleep(&w, 0); }
    }
    return 0;
}
int main(int argc, char **argv) {
    iops = atof(argv[1]); secs = atof(argv[2]); threads = atoi(argv[4]); seq = argv[5][0] == 's'; bs = atol(argv[6]);
    fd = open(argv[3], O_RDWR | O_DIRECT);
    if (fd < 0) { perror("open"); return 1; }
    units = lseek(fd, 0, SEEK_END) / bs;
    int log = open("/tmp/w.log", O_WRONLY | O_CREAT | O_TRUNC | O_APPEND, 0644);
    if (log < 0) { perror("log"); return 1; }
    start = now();
    struct timespec seed;
    clock_gettime(CLOCK_REALTIME, &seed);
    nonce = ((uint64_t)seed.tv_sec << 30) ^ (uint64_t)seed.tv_nsec ^ ((uint64_t)getpid() << 48);
    struct timespec wall1, wall2;
    clock_gettime(CLOCK_REALTIME, &wall1);
    double mono = now();
    clock_gettime(CLOCK_REALTIME, &wall2);
    FILE *began = fopen("/tmp/w.start", "w");
    if (!began) { perror("start"); return 1; }
    fprintf(began, "%.6f %.6f\n", wall1.tv_sec + wall1.tv_nsec / 1e9 - (mono - start), wall2.tv_sec + wall2.tv_nsec / 1e9 - (mono - start));
    fclose(began);
    pthread_t t[64];
    if (threads > 64) threads = 64;
    for (int i = 0; i < threads; i++) pthread_create(&t[i], 0, writer, (void *)(uintptr_t)(i + 1));
    for (int second = 1; now() - start < secs; second++) {
        double wake = start + second - now();
        if (wake > 0) { struct timespec w = { (time_t)wake, (long)((wake - (time_t)wake) * 1e9) }; nanosleep(&w, 0); }
        double t = now();
        for (int i = 0; i < threads; i++) {
            unsigned long long since = atomic_load(&since_us[i]);
            if (since && since < us(t)) note_gap(us(t) - since);
        }
        unsigned long long h[BUCKETS];
        pthread_mutex_lock(&lat_lock);
        unsigned long long sum = lat_sum_us, count = lat_count, top = lat_max_us;
        memcpy(h, hist, sizeof h);
        memset(hist, 0, sizeof hist);
        lat_sum_us = lat_count = lat_max_us = 0;
        pthread_mutex_unlock(&lat_lock);
        char line[4096];
        int len = snprintf(line, sizeof line, "%.0f %llu %llu %llu %llu %llu", t - start, (unsigned long long)atomic_load(&n),
                           (unsigned long long)atomic_exchange(&gap_us, 0) / 1000, sum, count, top);
        for (int b = 0; b < BUCKETS && len < (int)sizeof line - 32; b++)
            if (h[b]) len += snprintf(line + len, sizeof line - len, " %d:%llu", b, h[b]);
        line[len++] = '\n';
        if (write(log, line, len) != len) return 1;
    }
    for (int i = 0; i < threads; i++) pthread_join(t[i], 0);
    return 0;
}
"""

# Sums the writer's seconds FIRST to LAST in the guest: first and last second and count, the
# longest wait, the latencies' sum, count and maximum, and the histogram.
WRITER_SUM = r"""awk -v a=FIRST -v b=LAST '$1>=a && $1<=b {if (!s) {s=$1; n=$2} else {if ($3>g) g=$3; ls+=$4; lc+=$5; if ($6>lm) lm=$6; for (i=7;i<=NF;i++) {split($i,p,":"); h[p[1]]+=p[2]}}; e=$1; m=$2} END {printf "%.0f %.0f %.0f %.0f %.0f %.0f %.0f %.0f", s, n, e, m, g, ls, lc, lm; for (k in h) printf " %s:%.0f", k, h[k]; printf "\n"}' /tmp/w.log"""


def bucket_upper_us(b):
    """The largest latency in microseconds that bucket `b` holds. Writer and node bucket v = us + 1
    by its binary order i and two bits below the top one: v in [2^i + f 2^(i-2), 2^i + (f+1) 2^(i-2))."""
    i, f = divmod(b, 4)
    if i < 2:
        return {0: 0, 4: 1, 6: 2}.get(b, 2)
    return (5 + f) * 2 ** (i - 2) - 2


def quantile_of_hist(hist, q):
    total = sum(hist.values())
    if not total:
        return None
    reach, need = 0, q * total
    for b in sorted(hist):
        reach += hist[b]
        if reach >= need:
            return round(bucket_upper_us(b), 1)
    return round(bucket_upper_us(max(hist)), 1)


def writer_within(in_guest, clock, start, end):
    if clock is None or clock[1] - clock[0] > 6:
        return {"secs": 0, "clock_unsure": True}
    low, high = clock
    if high > start:
        return {"secs": 0, "started_late": True}
    first, last = math.ceil(start - low), math.floor(end - high)
    parts = in_guest(WRITER_SUM.replace("FIRST", str(first)).replace("LAST", str(last))).split()
    if len(parts) < 8 or not all(p.isdigit() for p in parts[:8]):
        return {"secs": 0, "unparsed": " ".join(parts[:12])}
    s0, n0, s1, n1, gap, lat_sum, lat_count, lat_max = (int(p) for p in parts[:8])
    hist = {int(k): int(v) for k, v in (p.split(":") for p in parts[8:])}
    return {
        "secs": s1 - s0,
        "writes": n1 - n0,
        "iops": round((n1 - n0) / (s1 - s0), 1) if s1 > s0 else None,
        "longest_gap_ms": gap,
        "mean_latency_us": round(lat_sum / lat_count, 1) if lat_count else None,
        "p50_latency_us": quantile_of_hist(hist, 0.50),
        "p99_latency_us": quantile_of_hist(hist, 0.99),
        "max_latency_us": lat_max,
        "hist": hist,
        "unsure_secs": round(high - low, 1),
    }


def write_file_once(stack, sbx, mode, region_mib):
    """The writer's file, written whole with random bytes once before any run, so that no run
    pays for ext4's first writes into unwritten extents."""
    script = f"dd if=/dev/urandom of=/home/developer/w{mode}.dat bs=1M count={region_mib} oflag=direct status=none && sync && echo written"
    info, out = stack.sh(sbx, script, timeout_secs=900)
    assert "written" in out, (info, out)


def start_writer(stack, sbx, kind, seconds):
    """`kind`: (iops, mode, write bytes, region MiB, threads)."""
    iops, mode, bs, region_mib, threads = kind
    script = (
        f"cat > /tmp/w.c <<'EOF'\n{WRITER}\nEOF\n"
        f"gcc -O2 -pthread -o /tmp/w /tmp/w.c && test $(stat -c %s /home/developer/w{mode}.dat) -eq {region_mib << 20} && "
        f"rm -f /tmp/w.log /tmp/w.start && (setsid nohup /tmp/w {iops} {seconds} /home/developer/w{mode}.dat {threads} {mode} {bs} > /tmp/w.err 2>&1 &) && "
        "for i in $(seq 1 50); do test -s /tmp/w.log && break; sleep 0.1; done; test -s /tmp/w.log && echo started"
    )
    info, out = stack.sh(sbx, script, timeout_secs=180)
    assert "started" in out, (info, out)


RANDOM_HEAVY = (3000, "rand", 4096, 1024, 8)
RANDOM_LIGHT = (300, "rand", 4096, 1024, 8)


def workloads(args):
    seq = (args.seq_iops, "seq", 1 << 20, args.seq_region_mib, 4)
    plans = {
        1: {"heavy": (24, RANDOM_HEAVY)},
        2: {"light": (48, RANDOM_LIGHT)},
        3: {"seq": (1, seq), "light": (47, RANDOM_LIGHT)},
        # ADR 0025's G1 heavy-writer gate: 47 light writers and one heavy one.
        "g1h": {"light": (47, RANDOM_LIGHT), "heavy": (1, RANDOM_HEAVY)},
        # The same on a host with 18 VM slots (bm-b: 12 threads): 17 light writers and one heavy one.
        "g1h18": {"light": (17, RANDOM_LIGHT), "heavy": (1, RANDOM_HEAVY)},
        # The check of the marks (`validate`): a few heavy and light writers, daily compares every minute.
        "check": {"heavy": (4, RANDOM_HEAVY), "light": (4, RANDOM_LIGHT)},
    }
    if args.smoke:
        plans = {w: {cls: (min(count, 2), kind) for cls, (count, kind) in plan.items()} for w, plan in plans.items()}
    return plans


def pause_of(attempt):
    """An attempt's longest hold in ms: Control logs it for a save that ended well, and the node's
    detail says it for one that was refused."""
    if attempt.get("pause_ms") is not None:
        return attempt["pause_ms"]
    found = re.search(r"longest hold (\d+) ms", json.dumps(attempt.get("host_detail") or ""))
    return int(found.group(1)) if found else None


def quantiles(xs):
    """Nearest-rank p50 and p99."""
    xs = sorted(x for x in xs if x is not None)
    if not xs:
        return None
    rank = lambda q: xs[max(0, math.ceil(q * len(xs)) - 1)]
    return {"n": len(xs), "p50": rank(0.5), "p99": rank(0.99), "max": xs[-1]}


LAST_COPY = re.compile(r"a last copy sandbox_id=(\S+) round=(\d+) estimate_ms=([\d.]+) budget_ms=([\d.]+) copy_ms=([\d.]+) capped=(true|false)")


def last_copies(text, class_of):
    """The node's "a last copy" lines that ended in the window (builds that log them; `None` for
    one that logs none), by writer class and in all: how many were admitted (a copy with work that
    neither failed nor was cancelled), how many took longer than their round's budget and by how
    much, in early (15 ms) and late (100 ms) rounds apart, how many the cutter stopped waiting for
    (the hold's cap), and how the copy's time compares with its estimate."""
    text = re.sub(r"\x1b\[[0-9;]*m", "", text)
    copies = [(class_of.get(m[1], "other"), int(m[2]), float(m[3]), float(m[4]), float(m[5]), m[6] == "true") for m in LAST_COPY.finditer(text)]
    if not copies:
        return None

    def of(cs):
        over = lambda early: [round(took - budget, 1) for _, rnd, _, budget, took, _ in cs if took > budget and (rnd <= 8) == early]
        return {"admitted": len(cs), "early_rounds": sum(1 for c in cs if c[1] <= 8),
                "over_budget": len(over(True)) + len(over(False)), "over_budget_ms_early": quantiles(over(True)), "over_budget_ms_late": quantiles(over(False)),
                "capped": sum(1 for c in cs if c[5]),
                "took_over_estimate": quantiles(round(took / est, 2) for _, _, est, _, took, _ in cs if est > 0),
                "copy_ms": quantiles(c[4] for c in cs)}
    return {"all": of(copies)} | {cls: of([c for c in copies if c[0] == cls]) for cls in sorted({c[0] for c in copies})}


def node_pid():
    return int(run_cmd(["systemctl", "show", "-p", "MainPID", "--value", "ortam-lab-node1.service"]).stdout.strip() or 0)


def proc_figures(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    ticks = os.sysconf("SC_CLK_TCK")
    status = dict(line.split(":", 1) for line in Path(f"/proc/{pid}/status").read_text().splitlines() if ":" in line)
    kib = lambda key: int(status.get(key, "0 kB").split()[0])
    return {"cpu_secs": (int(fields[11]) + int(fields[12])) / ticks, "vm_lck_kib": kib("VmLck"), "vm_rss_kib": kib("VmRSS")}


def bpf_figures():
    shown = json.loads(run_cmd(["bpftool", "prog", "show", "--json"]).stdout or "[]")
    marks = [p for p in shown if p.get("name") == "mark"]
    maps = json.loads(run_cmd(["bpftool", "map", "show", "--json"]).stdout or "[]")
    ids = {m for p in marks for m in p.get("map_ids", [])}
    return {"programs": len(marks), "ids": [p.get("id") for p in marks], "run_time_ns": sum(p.get("run_time_ns", 0) for p in marks),
            "run_cnt": sum(p.get("run_cnt", 0) for p in marks), "recursion_misses": sum(p.get("recursion_misses", 0) for p in marks),
            "map_bytes_memlock": sum(m.get("bytes_memlock", 0) for m in maps if m.get("id") in ids)}


def drive_figures(drive):
    f = [int(x) for x in Path(f"/sys/block/{drive}/stat").read_text().split()]
    return {"read_ios": f[0], "read_sectors": f[2], "read_ms": f[3], "write_ios": f[4], "write_sectors": f[6], "write_ms": f[7], "discard_sectors": f[13] if len(f) > 13 else 0}


def stats_lines(path):
    lines = []
    for text in Path(path).read_text(errors="replace").splitlines() if Path(path).exists() else []:
        try:
            lines.append(json.loads(text))
        except ValueError:
            pass
    return lines


TIMINGS = ("hold", "suspend", "exchange", "check", "last_copy", "resume")
COUNTERS = ("words", "overruns", "rate_learned", "disk_read_bytes", "lane_write_bytes", "disk_reads", "upload_read_bytes")


def lab_window(path, t0, t1, pid):
    """The node's counters over a span that covers [t0, t1]: the last line at or before t0 against
    the first at or after t1, of the one process; the longest of each timing from the lines after
    the first (each line's longest is since the line before it)."""
    lines = [line for line in stats_lines(path) if line.get("pid") == pid]
    before = [line for line in lines if line["at"] <= t0]
    after = [line for line in lines if line["at"] >= t1]
    if not before or not after:
        return {"invalid": "no stats lines around the window"}
    a, b = before[-1], after[0]
    inside = [line for line in lines if a["at"] < line["at"] <= b["at"]]
    out = {"granule": b["granule"], "span": [a["at"], b["at"]]}
    for key in COUNTERS:
        out[key] = b[key] - a[key]
        assert out[key] >= 0, (key, a[key], b[key])
    for name in TIMINGS:
        ta, tb = a[name], b[name]
        count = tb["count"] - ta["count"]
        hist = {i: tb["buckets"][i] - ta["buckets"][i] for i in range(len(tb["buckets"])) if tb["buckets"][i] - ta["buckets"][i]}
        out[name] = {
            "count": count,
            "mean_us": round((tb["sum_ns"] - ta["sum_ns"]) / count / 1000, 1) if count else None,
            "p50_us": quantile_of_hist(hist, 0.5),
            "p99_us": quantile_of_hist(hist, 0.99),
            "max_us": round(max((line[name]["max_ns"] for line in inside), default=0) / 1000, 1),
            "hist": hist,
        }
    return out


def cluster_node():
    st, cs = http_json("GET", f"{API}/v1/cluster/status")
    return next((n for n in cs.get("nodes", []) if n["node_id"] == NODE_ID), None) if st == 200 else None


def wait_node_online(since, timeout=300):
    """Until the node, started after `since`, has sent a heartbeat and has no storage fault."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        node = cluster_node()
        if node and node.get("status") == "online" and node.get("last_heartbeat_at") and epoch(node["last_heartbeat_at"]) > since + 1:
            assert not node.get("storage_fault"), f"the node reports a storage fault: {node.get('storage_fault')}"
            return node
        time.sleep(2)
    raise RuntimeError("the node did not come online")


def saves_idle(since, timeout=900):
    """Until a heartbeat sent after `since` shows no save in flight, waiting or uploading."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        node = cluster_node() or {}
        saves = node.get("saves")
        fresh = node.get("last_heartbeat_at") and epoch(node["last_heartbeat_at"]) > since + 1
        if fresh and saves is not None and not saves.get("in_flight") and not saves.get("waiting") and not saves.get("uploading"):
            return saves
        time.sleep(3)
    raise RuntimeError("saves did not drain")


def stop_all(stack, sandboxes):
    """Writers killed, Sandboxes stopped with their Final save uploaded, no save left."""
    def stop(s):
        stack.sh(s, "pkill -x w; for i in $(seq 1 50); do pgrep -x w >/dev/null || break; sleep 0.1; done; true")
        body = stack.stop(s)
        assert body.get("final_uploaded") is True, (s, body)
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        list(pool.map(stop, sandboxes))
    return saves_idle(time.time())


def precondition(stack, vg, drive, minutes_cap, out):
    """With the node stopped (it would take a volume it does not know as foreign and stop
    allocating from its extents): every free extent of the group written with random bytes,
    sequentially once and then at random in 4 KiB until fio finds the IOPS steady, then once
    more sequentially with zeros, so they read zero as the node relies on; the volume is removed
    without a discard. Then the node again."""
    lab_units._systemctl("stop", "ortam-lab-node1.service")
    lab_units._systemctl("stop", "ortam-lab-ssh-node1.service")
    lab_units.kill_nodes()
    free = int(run_cmd(["vgs", "--noheadings", "-o", "vg_free_count", vg]).stdout.strip())
    no_discard = "devices{issue_discards=0} activation{monitoring=0}"
    run_cmd(["lvcreate", "-q", "-y", "-Wn", "-Zn", "--config", no_discard, "-l", str(free), "-n", "exp45_fill", vg])
    path = f"/dev/{vg}/exp45_fill"
    size = int(run_cmd(["blockdev", "--getsize64", path]).stdout)
    results = {"extents": free, "volume_bytes": size}
    common = ["fio", "--output-format=json", f"--filename={path}", "--direct=1", "--ioengine=libaio", "--group_reporting"]

    def fio(name, extra):
        t = time.time()
        done = subprocess.run(common + [f"--name={name}"] + extra, capture_output=True, text=True, timeout=4 * 3600)
        assert done.returncode == 0, done.stderr[-2000:]
        job = json.loads(done.stdout)["jobs"][0]
        figures = {"secs": round(time.time() - t), "write_bytes": job["write"]["io_bytes"], "iops": round(job["write"]["iops"]),
                   "mb_per_s": round(job["write"]["bw_bytes"] / 1e6), "clat_p99_us": round(job["write"]["clat_ns"]["percentile"].get("99.000000", 0) / 1000)}
        if "steadystate" in job:
            figures["steadystate"] = {k: v for k, v in job["steadystate"].items() if k != "data"}
        return figures

    results["sequential_fill"] = fio("fill", ["--rw=write", "--bs=1M", "--iodepth=32", "--refill_buffers"])
    assert results["sequential_fill"]["write_bytes"] == size, results
    results["random_4k"] = fio("steady", ["--rw=randwrite", "--bs=4k", "--iodepth=32", "--numjobs=4", "--refill_buffers", "--time_based",
                                          f"--runtime={minutes_cap * 60}", "--steadystate=iops:10%", "--ss_dur=300", "--ss_ramp=900"])
    results["steady_attained"] = bool((results["random_4k"].get("steadystate") or {}).get("attained"))
    results["zero_pass"] = fio("zeros", ["--rw=write", "--bs=1M", "--iodepth=32", "--zero_buffers"])
    probe = f"for at in 0 $(( {size} / 3 )) $(( {size} - 1048576 )); do dd if={path} bs=1M count=1 skip=$(( at / 1048576 )) iflag=direct status=none | tr -d '\\000' | wc -c; done"
    sample = subprocess.run(["bash", "-c", probe], capture_output=True, text=True)
    results["zero_sample_nonzero_bytes"] = [int(x) for x in sample.stdout.split()]
    assert results["zero_sample_nonzero_bytes"] == [0, 0, 0], results
    run_cmd(["lvremove", "-q", "-y", "--config", no_discard, path])
    smart = run_cmd(["nvme", "smart-log", f"/dev/{drive}", "-o", "json"], check=False)
    if smart.returncode == 0:
        log = json.loads(smart.stdout)
        results["drive_after"] = {"data_units_written": log.get("data_units_written"), "percent_used": log.get("percent_used")}
    Path(out, "precondition.json").write_text(json.dumps(results, indent=1))
    since = time.time()
    stack.spawn_node()
    wait_node_online(since)
    return results


NODE_UNIT = "ortam-lab-node1.service"
VM_SLICE = "ortam.slice"


def arm_dir(args, arm):
    return Path(args.arm_of[arm][0])


def io_setting(args, arm):
    """The arm's I/O setting of the cgroups, for the pool drive only. This kernel (6.8, Ubuntu) has no io.latency
    (CONFIG_BLK_CGROUP_IOLATENCY is off), so the priority arm is io.cost: `cost` enables it with a linear model of
    this drive and QoS latency targets, and gives the VMs' slice the highest weight and system.slice (the node) the
    lowest; `max<MB>` caps the node's reads and writes on the drive at that many MB/s (io.max); none clears both.
    systemd sets weights and limits, so that it keeps them; io.cost's switch is the root's own file. IO accounting is
    on in every arm, so every arm has the io controller and its io.stat."""
    setting = args.arm_of[arm][1]
    dev = Path(f"/sys/block/{args.drive}/dev").read_text().strip()
    for unit in (VM_SLICE, NODE_UNIT, "system.slice"):
        run_cmd(["systemctl", "set-property", "--runtime", unit, "IOAccounting=yes"])
    Path("/sys/fs/cgroup/io.cost.model").write_text(f"{dev} ctrl=user model=linear rbps=3000000000 rseqiops=500000 rrandiops=500000 wbps=1500000000 wseqiops=120000 wrandiops=110000\n")
    cost = setting == "cost"
    Path("/sys/fs/cgroup/io.cost.qos").write_text(f"{dev} enable=1 ctrl=user rpct=95.00 rlat=5000 wpct=95.00 wlat=2000 min=10.00 max=100.00\n" if cost else f"{dev} enable=0\n")
    run_cmd(["systemctl", "set-property", "--runtime", VM_SLICE, f"IOWeight={10000 if cost else 100}"])
    run_cmd(["systemctl", "set-property", "--runtime", "system.slice", f"IOWeight={1 if cost else 100}"])
    cap = f"{int(setting[3:])}M" if setting.startswith("max") else "infinity"
    run_cmd(["systemctl", "set-property", "--runtime", NODE_UNIT, f"IOReadBandwidthMax=/dev/{args.drive} {cap}", f"IOWriteBandwidthMax=/dev/{args.drive} {cap}"])
    read = lambda path: Path(path).read_text().strip() if Path(path).exists() else None
    return {"setting": setting or "none", "io.cost.qos": read("/sys/fs/cgroup/io.cost.qos"), "io.cost.model": read("/sys/fs/cgroup/io.cost.model"),
            "vms_io.weight": read(f"/sys/fs/cgroup/{VM_SLICE}/io.weight"), "system_io.weight": read("/sys/fs/cgroup/system.slice/io.weight"),
            "node_io.max": read(f"/sys/fs/cgroup/system.slice/{NODE_UNIT}/io.max"),
            "root_subtree_control": read("/sys/fs/cgroup/cgroup.subtree_control")}


def io_stat(drive_dev):
    """rbytes, wbytes, rios, wios of the drive per cgroup of interest."""
    out = {}
    for name, path in (("node", f"system.slice/{NODE_UNIT}"), ("vms", VM_SLICE), ("system", "system.slice"), ("user", "user.slice")):
        p = Path(f"/sys/fs/cgroup/{path}/io.stat")
        line = next((l for l in (p.read_text().splitlines() if p.exists() else []) if l.startswith(drive_dev + " ")), "")
        out[name] = {k: int(v) for k, v in (kv.split("=", 1) for kv in line.split()[1:]) if v.isdigit()}
    return out


def proc_io(pid):
    return {k: int(v) for k, v in (l.split(": ") for l in Path(f"/proc/{pid}/io").read_text().splitlines())}


def restart_node(stack, arm, args):
    """With every Sandbox stopped: the node again from the arm's binary (`--bin-b`'s directory
    has the same other binaries), its granule checked in its first stats line."""
    lab_units._systemctl("stop", "ortam-lab-node1.service")
    lab_units._systemctl("stop", "ortam-lab-ssh-node1.service")
    lab_units.kill_nodes()
    since = time.time()
    stack.bin_dir = arm_dir(args, arm) if arm in getattr(args, "arm_of", {}) else Path(BIN_DIR if arm == "A" else args.bin_b)
    stack.spawn_node()
    if arm in getattr(args, "arm_of", {}):
        stack.io = io_setting(args, arm)
    node = wait_node_online(since)
    want = 4096 if arm in getattr(args, "arm_of", {}) else (65536 if arm == "A" else 4096)
    deadline = time.monotonic() + 30
    pid = node_pid()
    while time.monotonic() < deadline:
        lines = [line for line in stats_lines(stack.node_dir / "exp45-stats.jsonl") if line.get("pid") == pid]
        if lines:
            assert lines[-1]["granule"] == want, (arm, lines[-1]["granule"])
            return node
        time.sleep(1)
    raise RuntimeError("the node wrote no stats line")


def commit_ages(saves_by_sbx, looks):
    """At each look, how long ago the Sandbox's newest saved or unchanged save before it was
    committed (Control's log time), or since the run's writers began if none was: what the
    restore point lags by when its cut is taken as the commit."""
    ages = []
    for s, seen in looks.items():
        commits = sorted(epoch(a["at"]) for a in saves_by_sbx.get(s, []) if a["outcome"] in ("saved", "unchanged"))
        for look in seen:
            done = [c for c in commits if c <= look["at"]]
            ages.append(look["at"] - max(done[-1] if done else 0, look["writers_from"]))
    return ages


def members_of(plan, sandboxes):
    order, taken = [], 0
    for cls, (count, kind) in plan.items():
        order += [(s, cls, kind) for s in sandboxes[taken:taken + count]]
        taken += count
    return order


def run_one(stack, args, workload, arm, index, sandboxes, out_dir, minutes):
    plan = workloads(args)[workload]
    order = members_of(plan, sandboxes)
    names = [s for s, _, _ in order]
    # A local object store is on the root filesystem: a run that fills it breaks Control.
    free_gib = shutil.disk_usage(STATE_ROOT).free / 2**30
    assert args.s3_env or free_gib >= args.min_free_gib, f"only {free_gib:.0f} GiB free for the object store"
    # Every run begins after the same quiet time, whatever ran before it (the drive's own work).
    time.sleep(args.settle)
    restart_node(stack, arm, args)
    binary = arm_dir(args, arm) / "ortam-node"
    report = {"workload": workload, "arm": arm, "index": index, "node_binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
              "classes": {cls: {"sandboxes": count, "iops": kind[0], "mode": kind[1], "write_bytes": kind[2], "region_mib": kind[3], "threads": kind[4]} for cls, (count, kind) in plan.items()}}
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        list(pool.map(stack.start, names))
        list(pool.map(lambda o: start_writer(stack, o[0], o[2], args.warmup + minutes * 60 + 1800), order))
    writers_from = time.time()
    in_guest = lambda s: lambda command: stack.sh(s, command)[1]
    with concurrent.futures.ThreadPoolExecutor(16) as pool:
        clocks = dict(zip(names, pool.map(lambda s: writer_clock(in_guest(s)), names)))
    time.sleep(args.warmup)
    stats_path = stack.node_dir / "exp45-stats.jsonl"
    pid = node_pid()
    t0 = time.time()
    log0 = len(stack.node_log())
    dev = Path(f"/sys/block/{args.drive}/dev").read_text().strip()
    before = {"proc": proc_figures(pid), "bpf": bpf_figures(), "drive": drive_figures(args.drive), "saves": (cluster_node() or {}).get("saves"),
              "io_stat": io_stat(dev), "proc_io": proc_io(pid)}
    looks = {s: [] for s in names}
    polls_failed, faults, vm_lck_max = 0, [], before["proc"]["vm_lck_kib"]
    ends = time.monotonic() + minutes * 60
    while time.monotonic() < ends:
        for s in names:
            st, body = http_json("GET", f"{API}/v1/sandboxes/{s}")
            if st == 200:
                rp = body.get("restore_point") or {}
                looks[s].append({"at": time.time(), "age_secs": rp.get("age_secs"), "save_behind": body.get("save_behind"), "writers_from": writers_from})
            else:
                polls_failed += 1
        node = cluster_node()
        if not node or node.get("status") != "online" or node.get("storage_fault"):
            faults.append({"at": time.time(), "status": (node or {}).get("status"), "storage_fault": (node or {}).get("storage_fault")})
        vm_lck_max = max(vm_lck_max, proc_figures(pid)["vm_lck_kib"])
        time.sleep(5)
    t1 = time.time()
    log1 = len(stack.node_log())
    after_io, after_proc = io_stat(dev), proc_io(pid)
    after = {"proc": proc_figures(pid), "bpf": bpf_figures(), "drive": drive_figures(args.drive), "saves": (cluster_node() or {}).get("saves")}
    assert node_pid() == pid, "the node restarted during the run"
    # The stats thread writes every 5 s: a line after t1.
    time.sleep(6)
    with concurrent.futures.ThreadPoolExecutor(16) as pool:
        writes = dict(zip(names, pool.map(lambda s: writer_within(in_guest(s), clocks[s], t0, t1), names)))
    window = t1 - t0
    errors = {s: in_guest(s)("cat /tmp/w.err") for s in names if writes[s].get("secs", 0) < window - writes[s].get("unsure_secs", 0) - 3}
    logged = autosaves_logged(STATE_ROOT / "control.log")
    within = lambda a: t0 <= epoch(a["at"]) <= t1
    report.update({"root_free_gib_before": round(free_gib), "window": [round(t0, 1), round(t1, 1)], "window_secs": round(window), "polls_failed": polls_failed, "node_faults": faults,
                   "writer_errors": errors, "node_saves_before": before["saves"], "node_saves_after": after["saves"]})
    classes = {}
    for cls in plan:
        members = [s for s, c, _ in order if c == cls]
        saves = [a for s in members for a in logged.get(s, []) if within(a)]
        outcomes = {}
        for a in saves:
            outcomes[outcome_of(a)] = outcomes.get(outcome_of(a), 0) + 1
        converged = sum(1 for a in saves if a["outcome"] in ("saved", "unchanged"))
        done = [a for a in saves if a["outcome"] in ("saved", "unchanged")]
        per_sbx = {s: sum(1 for a in logged.get(s, []) if within(a) and a["outcome"] in ("saved", "unchanged")) for s in members}
        ages = [look["age_secs"] for s in members for look in looks[s] if look["age_secs"] is not None]
        lags = commit_ages({s: logged.get(s, []) for s in members}, {s: looks[s] for s in members})
        ws = [writes[s] for s in members]
        hist = {}
        for w in ws:
            for b, c in (w.get("hist") or {}).items():
                hist[b] = hist.get(b, 0) + c
        target = report["classes"][cls]["iops"]
        rates = [w.get("iops") or 0 for w in ws]
        classes[cls] = {
            "saves": len(saves),
            "converged": converged,
            "converged_share": round(converged / len(saves), 3) if saves else None,
            "outcomes": outcomes,
            "converged_per_sandbox_per_minute": round(statistics.mean(per_sbx.values()) / (window / 60), 3),
            "sandboxes_without_a_converged_save": sum(1 for v in per_sbx.values() if v == 0),
            "compared": sum(1 for a in saves if a.get("compared")),
            # Control logs a pause only for saves that ended well: the node's holds (`node.cuts.hold`) cover every cut.
            "pause_ms_reported": quantiles(a.get("pause_ms") for a in done),
            "pause_ms_all": quantiles(pause_of(a) for a in saves),
            "rounds_converged": quantiles(a.get("rounds") for a in done),
            "node_ms_converged": quantiles(a.get("node_ms") for a in done),
            "staged_bytes_converged": quantiles(a.get("staged_bytes") for a in done),
            "changed_bytes_converged": quantiles(a.get("changed_bytes") for a in done),
            "uploaded_bytes": sum(a.get("uploaded_bytes") or 0 for a in saves),
            "restore_point_age_secs": quantiles(ages),
            "since_last_commit_secs": quantiles(lags),
            "restore_point_shown_share": round(len(ages) / max(1, sum(len(looks[s]) for s in members)), 3),
            "save_behind_share": round(sum(1 for s in members for look in looks[s] if look["save_behind"]) / max(1, sum(len(looks[s]) for s in members)), 3),
            "writers": {
                "all_whole_window": all(w.get("secs", 0) >= window - w.get("unsure_secs", 0) - 3 for w in ws),
                "all_at_90_percent": all(r >= 0.9 * target for r in rates),
                "iops_mean": round(statistics.mean(rates), 1),
                "iops_min": min(rates),
                "latency_us_mean_of_means": round(statistics.mean(w["mean_latency_us"] for w in ws if w.get("mean_latency_us")), 1) if any(w.get("mean_latency_us") for w in ws) else None,
                "latency_us_p50_pooled": quantile_of_hist(hist, 0.5),
                "latency_us_p99_pooled": quantile_of_hist(hist, 0.99),
                "latency_us_p99_worst_writer": max((w["p99_latency_us"] for w in ws if w.get("p99_latency_us") is not None), default=None),
                "latency_us_max": max((w["max_latency_us"] for w in ws if w.get("max_latency_us") is not None), default=None),
                "longest_gap_ms": max((w["longest_gap_ms"] for w in ws if w.get("longest_gap_ms") is not None), default=None),
                "hist_pooled": hist,
            },
            "save_records": saves,
            "writer_records": {s: {k: v for k, v in writes[s].items() if k != "hist"} for s in members},
        }
    report["classes_measured"] = classes
    bpf_runs = after["bpf"]["run_cnt"] - before["bpf"]["run_cnt"]
    report["node"] = {
        "cpu_cores": round((after["proc"]["cpu_secs"] - before["proc"]["cpu_secs"]) / window, 3),
        "vm_lck_kib_max": vm_lck_max,
        "vm_rss_kib": after["proc"]["vm_rss_kib"],
        "bpf": {"same_program": before["bpf"]["ids"] == after["bpf"]["ids"] and after["bpf"]["programs"] == 1,
                "runs": bpf_runs, "run_time_ns": after["bpf"]["run_time_ns"] - before["bpf"]["run_time_ns"],
                "ns_per_run": round((after["bpf"]["run_time_ns"] - before["bpf"]["run_time_ns"]) / bpf_runs, 1) if bpf_runs else None,
                "cpu_share_of_one_core": round((after["bpf"]["run_time_ns"] - before["bpf"]["run_time_ns"]) / 1e9 / window, 5),
                "recursion_misses": after["bpf"]["recursion_misses"] - before["bpf"]["recursion_misses"],
                "map_bytes_memlock": after["bpf"]["map_bytes_memlock"]},
        "cuts": lab_window(stats_path, t0, t1, pid),
        "last_copies": last_copies(stack.node_log()[log0:log1], {s: c for s, c, _ in order}),
    }
    d0, d1 = before["drive"], after["drive"]
    report["drive"] = {
        "write_mb_per_s": round((d1["write_sectors"] - d0["write_sectors"]) * 512 / window / 1e6, 1),
        "write_iops": round((d1["write_ios"] - d0["write_ios"]) / window),
        "read_mb_per_s": round((d1["read_sectors"] - d0["read_sectors"]) * 512 / window / 1e6, 1),
        "read_iops": round((d1["read_ios"] - d0["read_ios"]) / window),
        "discard_mb": round((d1["discard_sectors"] - d0["discard_sectors"]) * 512 / 1e6, 1),
        "read_await_ms": round((d1["read_ms"] - d0["read_ms"]) / max(1, d1["read_ios"] - d0["read_ios"]), 3),
        "write_await_ms": round((d1["write_ms"] - d0["write_ms"]) / max(1, d1["write_ios"] - d0["write_ios"]), 3),
    }
    report["valid"] = bool(not faults and not polls_failed and not errors and report["node"]["bpf"]["same_program"]
                           and all(c["writers"]["all_whole_window"] for c in classes.values()))
    report["io"] = getattr(stack, "io", None)
    report["io_by_cgroup_mb_per_s"] = {g: {k: round((after_io[g].get(k, 0) - before["io_stat"][g].get(k, 0)) / window / (1e6 if "bytes" in k else 1), 1)
                                           for k in ("rbytes", "wbytes", "rios", "wios")} for g in after_io}
    report["node_proc_io_mb_per_s"] = {k: round((after_proc[k] - before["proc_io"][k]) / window / 1e6, 1) for k in ("read_bytes", "write_bytes")}
    report["io_stat_end"] = {name: next((l for l in (Path(f"/sys/fs/cgroup/{path}/io.stat").read_text().splitlines() if Path(f"/sys/fs/cgroup/{path}/io.stat").exists() else []) if l.startswith(dev + " ")), None)
                             for name, path in (("vms", VM_SLICE), ("system", "system.slice"), ("node", f"system.slice/{NODE_UNIT}"))}
    if args.off_minutes and "heavy" in plan:
        report["autosave_off"] = autosave_off(stack, args, [s for s, c, _ in order if c == "heavy"], writes, clocks, in_guest)
    report["saves_after_stop"] = stop_all(stack, names)
    Path(out_dir, f"w{workload}-{index}-{arm}.json").write_text(json.dumps(report, indent=1))
    summary = {cls: {k: c[k] for k in ("saves", "converged_share", "restore_point_age_secs", "since_last_commit_secs")} | {"iops_mean": c["writers"]["iops_mean"], "p99_us": c["writers"]["latency_us_p99_pooled"]} for cls, c in classes.items()}
    cuts = report["node"]["cuts"] or {}
    print(json.dumps({"workload": workload, "arm": arm, "index": index, "valid": report["valid"], "summary": summary,
                      "hold": {k: (cuts.get("hold") or {}).get(k) for k in ("count", "p50_us", "p99_us", "max_us")}, "overruns": cuts.get("overruns"),
                      "last_copies": report["node"]["last_copies"],
                      "not_converged": sum(c["outcomes"].get("not_converged", 0) for c in classes.values())}), flush=True)
    return report


def control_with_interval(stack, secs):
    at = stack.control_args.index("--autosave-interval-secs") + 1
    stack.control_args[at] = str(secs)
    stack.procs["control"].terminate()
    stack.procs["control"].wait(timeout=60)
    stack.spawn_control()


def autosave_off(stack, args, heavy, writes, clocks, in_guest):
    """ADR 0025's G1 heavy gate: the heavy writers' rate with saves (the measured window) against
    their rate with autosave off, same host, same limits: Control again with autosave off, every
    save in flight let end, then `--off-minutes` of the writers alone."""
    restarted = time.time()
    control_with_interval(stack, 0)
    drained = saves_idle(restarted, timeout=900)
    t2 = time.time()
    time.sleep(args.off_minutes * 60)
    t3 = time.time()
    with concurrent.futures.ThreadPoolExecutor(16) as pool:
        off = dict(zip(heavy, pool.map(lambda s: writer_within(in_guest(s), clocks[s], t2, t3), heavy)))
    control_with_interval(stack, args.interval)
    rates = {s: {"with_saves": writes[s].get("iops"), "autosave_off": off[s].get("iops")} for s in heavy}
    ratios = [r["with_saves"] / r["autosave_off"] for r in rates.values() if r["with_saves"] and r["autosave_off"]]
    return {
        "window": [round(t2, 1), round(t3, 1)],
        "drained_first": drained,
        "per_writer": rates,
        "ratio_mean": round(statistics.mean(ratios), 4) if ratios else None,
        "ratio_min": round(min(ratios), 4) if ratios else None,
        "within_5_percent": bool(ratios) and min(ratios) >= 0.95,
        "off_latency_us_mean": round(statistics.mean(o["mean_latency_us"] for o in off.values() if o.get("mean_latency_us")), 1) if any(o.get("mean_latency_us") for o in off.values()) else None,
    }


def validate(stack, args, sandboxes, out_dir):
    """The check of the marks and copies, both builds: writers for `--check-minutes` with daily
    compares every 60 s (`/run/ortam/exp45-audit-every-secs`), then the writers stopped and
    `--check-quiet` more seconds of saves. A compare of a disk nobody writes any more must find
    every slot as the last save by marks stored it; a slot that differs without a mark is counted
    by the node as `audit`: a mark or a copy that was wrong."""
    Path("/run/ortam/exp45-audit-every-secs").write_text("60\n")
    results = {}
    try:
        for arm in ("A", "B"):
            order = members_of(workloads(args)["check"], sandboxes)
            names = [s for s, _, _ in order]
            restart_node(stack, arm, args)
            t0 = time.time()
            audit_before = ((cluster_node() or {}).get("saves") or {}).get("audit", 0)
            log_before = stack.node_log().count("a slot differs that no mark accounts for")
            with concurrent.futures.ThreadPoolExecutor(8) as pool:
                list(pool.map(stack.start, names))
                list(pool.map(lambda o: start_writer(stack, o[0], o[2], 3600), order))
            time.sleep(args.check_minutes * 60)
            quiet_from = time.time()
            with concurrent.futures.ThreadPoolExecutor(8) as pool:
                list(pool.map(lambda s: stack.sh(s, "pkill -x w; true"), names))
            time.sleep(args.check_quiet)
            t1 = time.time()
            saves = autosaves_logged(STATE_ROOT / "control.log")
            got = {s: [a for a in saves.get(s, []) if t0 <= epoch(a["at"]) <= t1] for s in names}
            # A compare that began after the writers stopped.
            quiet = {s: [a for a in got[s] if a.get("compared") and a["outcome"] in ("saved", "unchanged") and epoch(a["at"]) - a.get("total_ms", 0) / 1000 > quiet_from + 2] for s in names}
            # ... after a save by marks of the written disk.
            by_marks = {s: [a for a in got[s] if a["outcome"] == "saved" and not a.get("compared") and epoch(a["at"]) <= quiet_from + 60] for s in names}
            node = cluster_node() or {}
            faults = ((node.get("saves") or {}).get("audit", 0) - audit_before, stack.node_log().count("a slot differs that no mark accounts for") - log_before)
            every = [a for v in got.values() for a in v]
            results[arm] = {
                "saves": len(every),
                "outcomes": {k: sum(1 for a in every if outcome_of(a) == k) for k in {outcome_of(a) for a in every}},
                "saved_by_marks": sum(len(v) for v in by_marks.values()),
                "compares": sum(1 for a in every if a.get("compared")),
                "sandboxes_with_a_save_by_marks_then_a_quiet_compare": {cls: sum(1 for s, c, _ in order if c == cls and by_marks[s] and quiet[s]) for cls in workloads(args)["check"]},
                "audit_faults_counted": faults[0],
                "audit_faults_logged": faults[1],
                # No fault, and the check reached most disks of each class (a heavy writer's save by marks may not converge).
                "passed": faults == (0, 0) and all(2 * sum(1 for s, c, _ in order if c == cls and by_marks[s] and quiet[s]) >= sum(1 for _, c, _ in order if c == cls) for cls in workloads(args)["check"]),
            }
            print(json.dumps({"validate": arm, **results[arm]}), flush=True)
            stop_all(stack, names)
    finally:
        Path("/run/ortam/exp45-audit-every-secs").unlink(missing_ok=True)
    Path(out_dir, "validate.json").write_text(json.dumps(results, indent=1))
    return results


class GcStack(Stack):
    """A Stack whose Control collects unreferenced packs `gc_secs` after they became so, with a
    backup reported every minute: the uploads of a whole experiment do not fit the lab's object
    store otherwise (exp45 attempt 2 filled most of it in five runs)."""

    gc_secs = 0

    def spawn_control(self):
        log = open(STATE_ROOT / "control.log", "ab")
        gc = ["--gc-interval-secs", str(self.gc_secs), "--gc-grace-secs", str(self.gc_secs)] if self.gc_secs else ["--gc-interval-secs", "0"]
        self.procs["control"] = subprocess.Popen(
            [str(self.bin_dir / "ortam-control"), *self.control_cli[1:], "--listen", "127.0.0.1:8080",
             "--internal-listen", lab_stack.INTERNAL_ADDR, *gc, *self.control_args],
            stdout=log, stderr=log,
        )
        lab_stack.slice.wait_http(f"{API}/health", timeout=20.0)
        if self.gc_secs and not getattr(self, "reporter", None):
            import threading

            def report():
                while True:
                    subprocess.run(self.control_cli + ["report-backup-ok", "--oldest-backup-start", str(int(time.time()))], capture_output=True)
                    time.sleep(30)
            self.reporter = threading.Thread(target=report, daemon=True)
            self.reporter.start()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--git-commit", required=True)
    ap.add_argument("--pool-device", default="", help="the node's group on this device; none: a loop file (a smoke run only)")
    ap.add_argument("--drive", default="nvme1n1", help="the drive the pool device is on, for its I/O figures")
    ap.add_argument("--bin-b", default="", help="exp46 only")
    ap.add_argument("--arm", action="append", default=[], help="name=release_dir[:setting], setting lat<us> or none")
    ap.add_argument("--workloads", default="1,3,g1h")
    ap.add_argument("--orders", required=True, help="per workload (comma-separated, in the order of --workloads), the arms' names in order, separated by /")
    ap.add_argument("--minutes", default="15,10,10", help="the measured window per workload")
    ap.add_argument("--off-minutes", type=int, default=5, help="the heavy writers with autosave off, after a window that has them")
    ap.add_argument("--warmup", type=int, default=240)
    ap.add_argument("--interval", type=int, default=60)
    ap.add_argument("--max-per-node", type=int, default=6)
    ap.add_argument("--disk-gib", type=int, default=10)
    ap.add_argument("--vcpus-per-thread", type=float, default=3.0)
    ap.add_argument("--seq-iops", type=int, default=300)
    ap.add_argument("--seq-region-mib", type=int, default=2048)
    ap.add_argument("--precondition-minutes", type=int, default=50)
    ap.add_argument("--check-minutes", type=int, default=5)
    ap.add_argument("--check-quiet", type=int, default=180)
    ap.add_argument("--skip-check", action="store_true")
    ap.add_argument("--min-free-gib", type=int, default=120, help="a run starts only with this much room for the object store")
    ap.add_argument("--settle", type=int, default=0, help="seconds of quiet before each run")
    ap.add_argument("--gc-secs", type=int, default=0, help="Control collects unreferenced packs after this many seconds (0: never)")
    ap.add_argument("--smoke", action="store_true", help="a check of the harness with 4 Sandboxes")
    ap.add_argument("--out", required=True)
    ap.add_argument("--note", action="append", default=[])
    ap.add_argument("--sandboxes", type=int, default=48, help="how many Sandboxes the workloads use (the host's VM slots)")
    ap.add_argument("--s3-env", default="", help="an env file with ORTAM_S3_ENDPOINT, _REGION, _ACCESS_KEY, _SECRET_KEY: the uploads go there, to a bucket made for the run and deleted after it (named from $ORTAM_LAB_BUCKET_PREFIX and random hex), not to a local RustFS")
    args = ap.parse_args()
    args.arm_of = {}
    for spec in args.arm:
        name, rest = spec.split("=", 1)
        path, _, setting = rest.partition(":")
        args.arm_of[name] = (path, setting)
    Path(args.out).mkdir(parents=True, exist_ok=True)
    count = 4 if args.smoke else args.sandboxes
    s3, bucket_cli = None, None
    if args.s3_env:
        import boto3
        from botocore.config import Config
        env = dict(line.strip().split("=", 1) for line in Path(args.s3_env).read_text().splitlines() if "=" in line and not line.startswith("#"))
        s3 = {"endpoint": env["ORTAM_S3_ENDPOINT"], "region": env["ORTAM_S3_REGION"], "access_key": env["ORTAM_S3_ACCESS_KEY"],
              "secret_key": env["ORTAM_S3_SECRET_KEY"], "bucket": os.environ["ORTAM_LAB_BUCKET_PREFIX"] + os.urandom(4).hex()}
        bucket_cli = boto3.client("s3", endpoint_url=s3["endpoint"], region_name=s3["region"], aws_access_key_id=s3["access_key"],
                                  aws_secret_access_key=s3["secret_key"], config=Config(signature_version="s3v4", s3={"addressing_style": "path"}))
        bucket_cli.create_bucket(Bucket=s3["bucket"])
    # The node's VM slots here (1 vCPU `small` at 3 per thread): the host's cleanup covers them all.
    lab_stack.slice.VM_SLOTS = max(lab_stack.slice.VM_SLOTS, count)
    stats_before = run_cmd(["sysctl", "-n", "kernel.bpf_stats_enabled"]).stdout.strip()
    run_cmd(["sysctl", "-q", "kernel.bpf_stats_enabled=1"])
    held = lab_units.hold_apt()
    control_args = ["--idle-stop-default-secs", "0", "--autosave-interval-secs", str(args.interval), "--autosave-max-per-node", str(args.max_per_node),
                    "--vcpus-per-thread", str(args.vcpus_per_thread), "--default-disk-gib", str(args.disk_gib)]
    try:
        GcStack.gc_secs = args.gc_secs
        with GcStack(args.git_commit, most_running=count, control_args=control_args, pool_devices=[args.pool_device] if args.pool_device else (), s3=s3) as stack:
            pre = precondition(stack, lab_stack.VG, args.drive, args.precondition_minutes, args.out) if args.precondition_minutes else None
            print(json.dumps({"precondition": pre}), flush=True)
            sandboxes = [stack.create(f"x45-{i}") for i in range(count)]
            # Started cold once, the writers' files written whole, and stopped: every run starts
            # them warm, with their marks known.
            with concurrent.futures.ThreadPoolExecutor(8) as pool:
                list(pool.map(stack.start, sandboxes))
                list(pool.map(lambda s: write_file_once(stack, s, "rand", 1024), sandboxes))
            write_file_once(stack, sandboxes[0], "seq", args.seq_region_mib)
            stop_all(stack, sandboxes)
            print(json.dumps({"prepared": len(sandboxes)}), flush=True)
            check = None if args.skip_check else validate(stack, args, sandboxes, args.out)
            runs = []
            orders = args.orders.split(",")
            minutes = [int(m) for m in args.minutes.split(",")]
            for n, workload in enumerate(int(w) if w.isdigit() else w for w in args.workloads.split(",")):
                for index, arm in enumerate(orders[n].split("/")):
                    runs.append(run_one(stack, args, workload, arm, index, sandboxes, args.out, minutes[n]))
            receipt = {
                "experiment": "exp50-copy-bursts",
                "object_storage": {"endpoint": s3["endpoint"], "region": s3["region"]} if s3 else "local RustFS",
                "git_commit": args.git_commit,
                "host_kernel": run_cmd(["uname", "-r"]).stdout.strip(),
                "args": {k: v for k, v in vars(args).items() if k not in ("out",)},
                "precondition": pre,
                "check": check,
                "runs": runs,
            }
            Path(args.out, "receipt.json").write_text(json.dumps(receipt, indent=1))
    finally:
        if bucket_cli:
            # The run's bucket goes, with everything in it, unfinished uploads too; a listing can
            # lag the writes just before it (one did, 2026-12-09), so it is tried again.
            for attempt in range(12):
                try:
                    for page in bucket_cli.get_paginator("list_objects_v2").paginate(Bucket=s3["bucket"]):
                        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                        if keys:
                            bucket_cli.delete_objects(Bucket=s3["bucket"], Delete={"Objects": keys, "Quiet": True})
                    for up in bucket_cli.list_multipart_uploads(Bucket=s3["bucket"]).get("Uploads", []):
                        bucket_cli.abort_multipart_upload(Bucket=s3["bucket"], Key=up["Key"], UploadId=up["UploadId"])
                    bucket_cli.delete_bucket(Bucket=s3["bucket"])
                    print(json.dumps({"bucket_deleted": True, "attempts": attempt + 1}), flush=True)
                    break
                except Exception as e:
                    print(json.dumps({"bucket_not_deleted_yet": type(e).__name__}), flush=True)
                    time.sleep(10)
            else:
                print(json.dumps({"bucket_left": True}), flush=True)
        lab_units.release_apt(held)
        run_cmd(["sysctl", "-q", f"kernel.bpf_stats_enabled={stats_before or 0}"], check=False)


if __name__ == "__main__":
    main()
