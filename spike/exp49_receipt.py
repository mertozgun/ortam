"""Makes exp49's receipt from the outputs of its three scripts: the generations of
spike/exp49_slow_start.py (each `label=commit=path`, its stdout), spike/exp49_layers.py's lines, the
directory spike/exp49_drive_only.sh wrote, and a JSON object of host facts read on the host.

  python3 spike/exp49_receipt.py --generation first=<sha>=twogens.jsonl --generation second=<sha>=twogens.jsonl \\
      --generation third=<sha>=gen3.jsonl --layers layers.jsonl --drive-only discard-check --host host.json > receipt.json

A minute is slow when the writers' mean write latency over it is above SLOW_US.
"""

import argparse
import collections
import glob
import itertools
import json
import re
import statistics

SLOW_US = 1000
SAMPLER_GAP_S = 75


def lines_of(path):
    """The JSON lines of a run's stdout, and how long the take's wipe took: the first wipe the
    Stack's text lines report (a second generation's wait prints the same line later)."""
    rows, wiped = [], None
    for line in open(path):
        if line.startswith("{"):
            rows.append(json.loads(line))
        elif (m := re.match(r"volume groups wiped after (\d+) s", line)) and wiped is None:
            wiped = int(m.group(1))
    return rows, wiped


def guest_pressure(text):
    out = {}
    for kind in ("cpu", "io"):
        m = re.search(rf"^{kind} some avg10=\S+ avg60=(\S+)", text, re.M)
        out[f"{kind}_some_avg60"] = float(m.group(1)) if m else None
    return out


def vda(text):
    """A guest's vda line in /proc/diskstats: (writes, ms writing)."""
    m = re.search(r"^\s*\d+\s+\d+ vda (.*)$", text, re.M)
    f = [int(x) for x in m.group(1).split()] if m else None
    return (f[4], f[7]) if f else None


def vda_write_await(before, now):
    """The probed guests' mean write await on vda over a minute (the same guests, in order)."""
    out = []
    for a, b in zip(before or [], now):
        a, b = vda(a), vda(b)
        if a and b and b[0] > a[0]:
            out.append((b[1] - a[1]) / (b[0] - a[0]))
    return round(statistics.mean(out), 3) if out else None


def host_pressure(p):
    return {k: float(re.search(r"avg60=(\S+)", v).group(1)) for k, v in p.items()}


def generation(path, label, commit):
    rows, wiped = lines_of(path)
    at = next(i for i, r in enumerate(rows) if r.get("generation") == label and "writers_from" in r)
    head = rows[at]
    # A generation after a take is one with no wait for a previous generation's wipe before it.
    taken = None if any("wiped_after_s" in r for r in rows[:at]) else next(r["taken_at"] for r in rows if "taken_at" in r)
    minutes, guests_before = [], None
    for r in rows:
        if r.get("generation") != label or "minute" not in r:
            continue
        h = r["host"]
        minutes.append({
            "minute": r["minute"],
            "since_boot_s": r["since_boot_s"],
            "writer_mean_latency_us": r["writer_mean_latency_us"],
            "writer_worst_mean_us": r["writer_worst_mean_us"],
            "writers_measured": r["writers_measured"],
            "node_read_mb": r["node_read_mb"],
            "node_write_mb": r["node_write_mb"],
            "saves_ended": r["saves_ended"],
            "saves_staged_mb": r["saves_staged_mb"],
            "drive_read_mb_s": h["drive_read_mb_s"],
            "drive_write_mb_s": h["drive_write_mb_s"],
            "drive_iops": h["drive_iops"],
            "drive_await_ms": h["drive_await_ms"],
            "drive_util": h["drive_util"],
            "host_busy": h["busy"],
            "host_iowait": h["iowait"],
            "host_pressure_avg60": host_pressure(h["pressure"]),
            "memory_dirty_mib": r["memory_mib"]["Dirty"],
            "memory_writeback_mib": r["memory_mib"]["Writeback"],
            "guests_pressure_avg60": [guest_pressure(g) for g in r["guests"]],
            "guests_vda_write_await_ms": vda_write_await(guests_before, r["guests"]),
        })
        guests_before = r["guests"]
    out = {"label": label, "git_commit": commit, "writers_from": head["writers_from"], "booted_at": head["booted_at"]}
    if taken is not None:
        # The run's `taken_at` is printed once the Stack is up, i.e. after the take's wipe ended; when
        # the node took the group is not recorded, only that it was about `take_wipe_s` earlier.
        out["wipe_ended_at"], out["take_wipe_s"] = taken, wiped
        out["writers_from_after_wipe_s"] = round(head["writers_from"] - taken)
    else:
        between = [r for r in rows[:at] if "wiped_after_s" in r]
        out["after"] = "the previous generation's Sandboxes deleted and their disks wiped; no take"
        out["previous_wiped_after_s"] = between[-1]["wiped_after_s"] if between else None
    out["minutes"] = minutes
    return out


def layer_rows(path, generations):
    """The sampler's rows from its last start on: a gap longer than SAMPLER_GAP_S between two rows
    is a restart of the sampler, and the rows before it came from an earlier version of it (here:
    one that did not find the Sandboxes' dm devices and counted the node's threads as the VMMs').
    A row's window runs from the row before it, or for the first row the sampler's minute, to its
    own `at`. A row belongs to the generation its whole window lies in, and names every generation
    minute its window overlaps; a summary uses a row only if all of them are its own."""
    read = [json.loads(line) for line in open(path)]
    restarts = [i for i in range(1, len(read)) if read[i]["at"] - read[i - 1]["at"] > SAMPLER_GAP_S]
    rows, disks_before, before = [], [None], None
    for r in read[restarts[-1] if restarts else 0:]:
        start = before if before is not None else r["at"] - 60
        before = r["at"]
        # The sampler's dm delta is wrong in a minute whose set of Sandbox disks changed and in the
        # next one (see exp49_layers.py); a set changed here whenever its count did, and the set the
        # sampler started from is not known, so its first two rows are left out too.
        disks_before = (disks_before + [r["sandbox_disks"]])[-3:]
        if len(set(disks_before)) > 1 or not r["sandbox_disks"]:
            r["dm"] = {"writes": None, "write_await_ms": None}
        where = next((g for g in generations if g["writers_from"] <= start and r["at"] <= g["writers_from"] + 60 * len(g["minutes"])), None)
        minutes = list(range(int((start - where["writers_from"]) // 60) + 1, int((r["at"] - where["writers_from"] - 1e-6) // 60) + 2)) if where else []
        threads = r["vmm_threads"]["by_name"]
        rows.append({
            "at": r["at"],
            "window_s": round(r["at"] - start),
            "generation": where["label"] if where else None,
            "minutes": minutes,
            "sandbox_disks": r["sandbox_disks"],
            "dm_writes": r["dm"]["writes"],
            "dm_write_await_ms": r["dm"]["write_await_ms"],
            "nvme_writes": r["nvme"]["writes"],
            "nvme_write_await_ms": r["nvme"]["write_await_ms"],
            "nvme_reads": r["nvme"]["reads"],
            "nvme_read_await_ms": r["nvme"]["read_await_ms"],
            "vmm_cpu_s": r["vmm_threads"]["cpu_s"],
            "vmm_run_delay_s": r["vmm_threads"]["run_delay_s"],
            "disk_queue_delay_ms_per_slice": (threads.get("_disk0_q0") or {}).get("delay_ms_per_slice"),
            "vm_cgroups_io_some_s": r["vm_cgroups"]["io_some_s"],
            "vm_cgroups_throttled_s": r["vm_cgroups"]["throttled_s"],
            "suspended_seen_max": r["suspended_seen"]["max"],
            "trash_volumes": int(r["trash_volumes"]),
        })
    return rows


def drive_only(out):
    phases = {}
    for phase in "ABC":
        per_min = collections.defaultdict(list)
        for path in glob.glob(f"{out}/{phase}-w*_lat.*.log"):
            for line in open(path):
                t, lat = line.split(",")[:2]
                # fio's averaged log has one line per full minute; a partial last one would skew it.
                assert abs(int(t) - 60000 * round(int(t) / 60000)) < 1000, (path, t)
                per_min[round(int(t) / 60000)].append(int(lat))
        stats = [line.split() for line in open(f"{out}/{phase}-diskstats.txt")]
        awaits = []
        for a, b in zip(stats, stats[1:]):
            # time, major, minor, name, reads, merged, sectors, ms, writes, merged, sectors, ms, ...
            reads, writes = int(b[4]) - int(a[4]), int(b[8]) - int(a[8])
            awaits.append({
                "read_await_ms": round((int(b[7]) - int(a[7])) / reads, 3) if reads else None,
                "write_await_ms": round((int(b[11]) - int(a[11])) / writes, 3) if writes else None,
            })
        text = open(f"{out}/{phase}.json").read()
        jobs = json.loads(text[text.index("{"):])["jobs"]
        writers = [j for j in jobs if j["jobname"].startswith("w")]
        reads = next(j for j in jobs if j["jobname"] == "reads")
        lanes = next(j for j in jobs if j["jobname"] == "lanes")
        phases[phase] = {
            "runtime_s": writers[0]["job_runtime"] / 1000,
            "writers_iops": round(sum(j["write"]["iops"] for j in writers)),
            "writers_mean_latency_us": round(statistics.mean(j["write"]["lat_ns"]["mean"] for j in writers) / 1000, 1),
            "reads_mb_s": round(reads["read"]["bw_bytes"] / 1e6),
            "reads_mean_latency_ms": round(reads["read"]["lat_ns"]["mean"] / 1e6, 2),
            "lanes_mb_s": round(lanes["write"]["bw_bytes"] / 1e6),
            "lanes_mean_latency_ms": round(lanes["write"]["lat_ns"]["mean"] / 1e6, 2),
            # The sampler starts a moment before fio: its minute m is about fio's minute m.
            "minutes": [{"minute": m, "writers_mean_latency_us": round(statistics.mean(per_min[m]) / 1000),
                         "drive": awaits[m - 1] if 0 < m <= len(awaits) else None} for m in sorted(per_min)],
        }
    return phases


def mean(xs):
    xs = [x for x in xs if x is not None]
    return round(statistics.mean(xs), 3) if xs else None


def summary(g, layers):
    ms = g["minutes"]
    assert all(m["writer_mean_latency_us"] is not None for m in ms), g["label"]
    slow = [m["minute"] for m in ms if m["writer_mean_latency_us"] > SLOW_US]
    first_run = 0
    while first_run < len(ms) and ms[first_run]["writer_mean_latency_us"] > SLOW_US:
        first_run += 1

    def over(minutes):
        picked = [m for m in ms if m["minute"] in minutes]
        lay = [r for r in layers if r["generation"] == g["label"] and set(r["minutes"]) <= minutes]
        dm = [r for r in lay if r["dm_writes"]]
        # The writers' latency over the minutes with sound dm figures, to set beside them.
        with_dm = {m for r in dm for m in r["minutes"]}
        return {
            "minutes": len(picked),
            "writer_mean_latency_us": mean(m["writer_mean_latency_us"] for m in picked),
            "guests_vda_write_await_ms": mean(m["guests_vda_write_await_ms"] for m in picked),
            "drive_read_mb_s": mean(m["drive_read_mb_s"] for m in picked),
            "drive_write_mb_s": mean(m["drive_write_mb_s"] for m in picked),
            "drive_await_ms": mean(m["drive_await_ms"] for m in picked),
            "node_read_mb_per_min": mean(m["node_read_mb"] for m in picked),
            "node_write_mb_per_min": mean(m["node_write_mb"] for m in picked),
            "saves_ended_per_min": mean(m["saves_ended"] for m in picked),
            "host_busy": mean(m["host_busy"] for m in picked),
            "layer_minutes": len(lay),
            "nvme_write_await_ms": mean(r["nvme_write_await_ms"] for r in lay),
            "nvme_read_await_ms": mean(r["nvme_read_await_ms"] for r in lay),
            "disk_queue_delay_ms_per_slice": mean(r["disk_queue_delay_ms_per_slice"] for r in lay),
            "vm_cgroups_throttled_s": mean(r["vm_cgroups_throttled_s"] for r in lay),
            "dm_minutes": len(dm),
            "dm_write_await_ms": mean(r["dm_write_await_ms"] for r in dm),
            "nvme_write_await_ms_dm_minutes": mean(r["nvme_write_await_ms"] for r in dm),
            "writer_mean_latency_us_dm_minutes": mean(m["writer_mean_latency_us"] for m in picked if m["minute"] in with_dm),
            "guests_vda_write_await_ms_dm_minutes": mean(m["guests_vda_write_await_ms"] for m in picked if m["minute"] in with_dm),
            "guests_vda_dm_minutes": sum(1 for m in picked if m["minute"] in with_dm and m["guests_vda_write_await_ms"] is not None),
        }

    return {
        "slow_minutes": slow,
        "slow_from_the_start": first_run,
        "first_run_slow": over(set(range(1, first_run + 1))),
        "after_first_run": over({m["minute"] for m in ms if m["minute"] > first_run}),
        "fast": over({m["minute"] for m in ms if m["writer_mean_latency_us"] <= SLOW_US}),
    }


def findings(gens, sums, drive, layers):
    by = {g["label"]: g for g in gens}
    first, second, third = sums["first"], sums["second"], sums["third"]
    f, t = first["first_run_slow"], third["first_run_slow"]
    fa, ta = first["after_first_run"], third["after_first_run"]
    us = lambda x: f"{round(x):,} µs"
    mb = lambda x: f"{round(x):,} MB/s"
    second_slow = [(m["minute"], m["writer_mean_latency_us"]) for m in by["second"]["minutes"] if m["minute"] in second["slow_minutes"]]
    worst_minute = {p: max(m["writers_mean_latency_us"] for m in drive[p]["minutes"]) for p in drive}
    throttled = max(r["vm_cgroups_throttled_s"] for r in layers if r["generation"] in ("first", "third"))
    run = first["slow_from_the_start"]
    g1 = {m["minute"]: m for m in by["first"]["minutes"]}
    load = lambda minutes: (mb(mean(g1[m]["drive_read_mb_s"] for m in minutes)), mb(mean(g1[m]["drive_write_mb_s"] for m in minutes)))
    early, late, change = load(range(1, 6)), load(range(run - 4, run)), load([run])
    # The drive alone: its read await sits at one of two levels for minutes at a time; the write
    # await at each level, and in the minutes between them.
    alone = [m["drive"] for p in drive for m in drive[p]["minutes"] if m["drive"]]
    at_ends = [d for d in alone if d["read_await_ms"] < 0.3 or d["read_await_ms"] > 8]
    between = [d for d in alone if d not in at_ends]
    low = [d["read_await_ms"] for d in at_ends if d["read_await_ms"] < 0.3]
    high = [d["read_await_ms"] for d in at_ends if d["read_await_ms"] > 8]
    second_run = max((len(list(r)) for slow, r in itertools.groupby(m["writer_mean_latency_us"] > SLOW_US for m in by["second"]["minutes"]) if slow), default=0)
    stack = lambda s: (f"the 47 writers {us(s['writer_mean_latency_us_dm_minutes'])}, 3 probed guests' vda write await "
                       f"{s['guests_vda_write_await_ms_dm_minutes']} ms ({s['guests_vda_dm_minutes']} minutes), the 47 dm devices' "
                       f"{s['dm_write_await_ms']} ms, the partition's (theirs and the copies' writes) {s['nvme_write_await_ms_dm_minutes']} ms")
    reads, lanes = drive["A"]["reads_mb_s"], drive["A"]["lanes_mb_s"]
    return {
        "measured": [
            f"After each take the node wiped its whole group ({by['first']['take_wipe_s']} s and {by['third']['take_wipe_s']} s, as the Stack waited for it), "
            f"and the writers began {by['first']['writers_from_after_wipe_s']} and {by['third']['writers_from_after_wipe_s']} s after the wipe ended. Counted "
            f"from the writers' start, their mean write latency was above {SLOW_US} µs for the first {run} minutes (generation 1, "
            f"mean {us(f['writer_mean_latency_us'])}) and {third['slow_from_the_start']} minutes (generation 3, {us(t['writer_mean_latency_us'])}); the last "
            f"of them is the change, and the {fa['minutes']} and {ta['minutes']} minutes after it were {us(fa['writer_mean_latency_us'])} and "
            f"{us(ta['writer_mean_latency_us'])}, none slow.",
            f"Without a take (generation 2: the same node, after generation 1's Sandboxes were deleted and the node's wipe of their disks, "
            f"{by['second']['previous_wiped_after_s']} s, ended), the slow minutes were "
            + ", ".join(f"{m} ({us(v)})" for m, v in second_slow)
            + f"; the other {second['fast']['minutes']} minutes {us(second['fast']['writer_mean_latency_us'])}.",
            f"Per layer, generation 1 then 3, slow run against the minutes after it, over the sampler's rows wholly inside each "
            f"({f['layer_minutes']} and {t['layer_minutes']} rows in the slow runs of {run} and {third['slow_from_the_start']} minutes, {fa['layer_minutes']} "
            f"and {ta['layer_minutes']} after them): the NVMe partition's write await {f['nvme_write_await_ms']} and "
            f"{t['nvme_write_await_ms']} ms against {fa['nvme_write_await_ms']} and {ta['nvme_write_await_ms']} ms, its read await "
            f"{f['nvme_read_await_ms']} and {t['nvme_read_await_ms']} ms against {fa['nvme_read_await_ms']} and {ta['nvme_read_await_ms']} ms; "
            f"the VMMs' disk queue threads waited {f['disk_queue_delay_ms_per_slice']} and {t['disk_queue_delay_ms_per_slice']} ms per run slice for a CPU "
            f"against {fa['disk_queue_delay_ms_per_slice']} and {ta['disk_queue_delay_ms_per_slice']} ms; in these generations' rows the VM cgroups were "
            f"{'never throttled' if not throttled else f'throttled at most {throttled} s in a minute'}. Over the sampler's rows among those with sound dm figures "
            f"({f['dm_minutes']} and {t['dm_minutes']} in the slow runs, {fa['dm_minutes']} and {ta['dm_minutes']} after them), and the writers and "
            f"guests over the minutes those rows overlap, generation 1's slow run: {stack(f)}; after it: {stack(fa)}. Generation 3's slow run: "
            f"{stack(t)}; after it: {stack(ta)}.",
            f"The load, generation 1: the drive read {early[0]} and wrote {early[1]} in minutes 1 to 5, {late[0]} and {late[1]} in minutes "
            f"{run - 4} to {run - 1}, {change[0]} and {change[1]} in the minute of the change ({run}), and {mb(fa['drive_read_mb_s'])} and "
            f"{mb(fa['drive_write_mb_s'])} after it; {round(f['saves_ended_per_min'], 1)} saves ended a minute in the slow run, "
            f"{round(fa['saves_ended_per_min'], 1)} after it; the host was {round(100 * f['host_busy'])}% and {round(100 * fa['host_busy'])}% busy.",
            f"The pace: generation 1 ran copies paced at 2 GB/s a node ({by['first']['git_commit']}), generation 3 at 500 MB/s "
            f"({by['third']['git_commit']}, since reverted). Generation 1 then 3: slow runs of {run} and {third['slow_from_the_start']} minutes; in them the "
            f"node read {mb(f['node_read_mb_per_min'] / 60)} and {mb(t['node_read_mb_per_min'] / 60)} and wrote {mb(f['node_write_mb_per_min'] / 60)} and "
            f"{mb(t['node_write_mb_per_min'] / 60)}, and the drive read {mb(f['drive_read_mb_s'])} and {mb(t['drive_read_mb_s'])}.",
            "The drive alone, on the same partition with no volume group (no VMs; fio: 47 writers of 4 KiB at 300 IOPS each, one write at a time "
            "with direct I/O, on 1 GiB each; 1 MiB reads paced at 1,000 MiB/s of another 60 GiB, written first; 1 MiB writes paced at 550 MiB/s), "
            f"three phases one "
            f"after the other (the reads read {reads:,} MB/s and the writes wrote {lanes} MB/s in phase A, about as much in the others): after a discard of the whole partition and the writing of the reads' 60 GiB, the writers' mean latency was "
            f"{drive['A']['writers_mean_latency_us']} µs over {round(drive['A']['runtime_s'] / 60)} minutes (worst minute {worst_minute['A']:,} µs); then "
            f"after a discard of the writers' 47 GiB only, {drive['B']['writers_mean_latency_us']} µs (worst minute {worst_minute['B']:,}); then with no "
            f"discard, {drive['C']['writers_mean_latency_us']} µs (worst minute {worst_minute['C']:,}). The drive's read await sat for minutes at a time "
            f"either at {min(low)} to {max(low)} ms or at {min(high)} to {max(high)} ms, and a phase began at the level the one before ended at; in "
            f"those {len(at_ends)} minutes its write await was at most {max(d['write_await_ms'] for d in at_ends)} ms, in the {len(between)} minutes "
            f"between the two at most {max(d['write_await_ms'] for d in between)} ms.",
        ],
        "inferred": [
            "The slow state is mostly below the guests: the Sandboxes' dm devices' write await is about two thirds of the writers' latency in it, "
            "the partition's write await (theirs and the copies' together) moves with it, and no CPU wait or throttling comes near it. Where the "
            "rest is added is not settled (see not_known).",
            "In the slow state the drive serves the reads ahead of the writes, then the writes ahead of the reads: the reads' await rises as the "
            "writes' falls.",
            f"The long slow run follows the take, not new Sandboxes: generation 2's new Sandboxes on new volumes had no slow run longer than "
            f"{second_run} minutes.",
            "The 500 MB/s pace barely changed what the copies did here (the node read and wrote about as much in both), so generation 3 says only "
            "that this setting does not remove the slow state, not whether a lighter load would.",
        ],
        "not_known": [
            "What the drive changes after about 30 minutes, and why. The drive-only mix did not reproduce the slow writes, and it differs from the "
            "full stack in more than one way: its writers write one at a time to the raw partition where the guests' writers have 8 threads "
            "each through ext4, virtio and dm; its reads read another area where the saves read the disks the writers write; its phases followed "
            "a discard (and in phase A a 60 GiB write) where the full stack followed the node's wipe of its group; it has no flushes and no dm "
            "suspends (the saves' cuts).",
            "Which part of a take starts the long slow run: generation 2 followed a wipe too (of generation 1's disks, shorter), and kept the "
            "node and its group.",
            "Why generation 2 was slow in minutes 1, 4 and 17 to 21.",
            "Where the rest of the slow writers' latency is added: the 3 probed guests' vda await is about 2 ms above the 47 dm devices' in the "
            "slow state and about 0.25 ms after it, but the two are different sets of writes (3 guests against all 47), so this does not place it "
            "in the VMM. Nor were the Sandboxes' own writes at the partition told apart from the copies' writes there, so what the dm devices "
            "add is not isolated either.",
            "Whether the slow run is set by time since the wipe or by what was written since: in both takes the writers began about a minute after "
            "the wipe, so the two go together.",
            "Whether the load or the latency moved first: they change in the same minute, and minutes cannot order them. The load fell slowly "
            "over the slow run before that minute, and the pace gave no lighter load to compare.",
            "Whether other drives, or other drives of this model and firmware, do the same: one drive on one host was measured.",
        ],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--generation", action="append", required=True, help="label=commit=path")
    ap.add_argument("--layers", required=True)
    ap.add_argument("--drive-only", required=True)
    ap.add_argument("--host", required=True)
    args = ap.parse_args()
    gens = [generation(path, label, commit) for label, commit, path in (g.split("=", 2) for g in args.generation)]
    layers = layer_rows(args.layers, gens)
    sums = {g["label"]: summary(g, layers) for g in gens}
    drive = drive_only(args.drive_only)
    print(json.dumps({
        "experiment": "exp49-slow-start-after-take",
        "scripts": ["spike/exp49_slow_start.py", "spike/exp49_layers.py", "spike/exp49_drive_only.sh", "spike/exp49_receipt.py"],
        "notes": "A diagnostic, not a gate. Its scripts ran from the lab's copy before they were committed; the committed ones differ "
                 "only in their docstrings and comments, in having their helpers in one file, and in the keyword exp49_slow_start.py "
                 "gives the Stack its pool device by. The sampler was restarted once, with fixes, early in generation 1; its rows "
                 "before that are left out. A take here is the lab Stack's: the node takes its "
                 "volume group and wipes it whole before the Sandboxes are made. The sampler's minutes are its own and not aligned with "
                 "the writers' minutes; each layer row names every generation minute its window overlaps, and a summary uses it only if they "
                 "all belong to the run summarised.",
        "host": json.load(open(args.host)),
        "slow_us": SLOW_US,
        "generations": gens,
        "summary": sums,
        "layers": layers,
        "drive_only": drive,
        "findings": findings(gens, sums, drive, layers),
    }, indent=1))


if __name__ == "__main__":
    main()
