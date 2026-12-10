"""What thin-pool metadata costs at worst, on a small pool of its own (never the lab's pool).

`ortam-node` refuses a pool with less than 256 bytes of metadata per chunk (4 MiB per GiB at
64 KiB chunks; `crates/node/src/lvm.rs`, `deploy/host-prepare.sh`). This script makes a pool
with exactly that much and drives it to the most mappings the capacity rule allows, in the
order that packs metadata worst (every chunk written once, in random order):

  disjoint   one disk and two snapshots of it that share no chunk: as many mappings as the
             pool has chunks, every one with a data chunk of its own.
  shared     one disk and two snapshots that share almost every chunk, after a write to every
             100th chunk of the disk between and after the snapshots: three mapping trees over
             one copy of the data.
  worst      on a pool with the least metadata a node accepts (145 bytes per chunk): the three
             disjoint copies, then two of every three chunks of each discarded so that the
             B-tree leaves are left a third full, then, with a metadata snapshot held as
             during a comparison of two snapshots, every chunk of the disk written again.

  pinned     does a held metadata snapshot keep the blocks of a volume removed while it is
             held? A volume is written full and removed, once with no metadata snapshot, once
             with one reserved, once with one reserved and a `thin_delta` of two other volumes
             read from it; the pool's data use is read before the removal, after it, and after
             the snapshot is released, and the removal is timed.

  ignored    a pool made as `deploy/host-prepare.sh` makes it, with `--discards ignore`: a
             volume is written full, then discarded (`BLKDISCARD`) and hole-punched
             (`fallocate --punch-hole`, what a hypervisor does with a write of zeroes that may
             unmap), then written again, with and without a metadata snapshot held. The pool's
             data use must not move.

For each of the first three it records data and metadata use after every step and the highest metadata use seen
while writing, and what one mapping cost.

Run as root on a lab host: python3 spike/exp22_pool_metadata.py --git-commit <sha>
"""

import argparse
import json
import mmap
import os
import random
import subprocess
import threading
import time
from pathlib import Path

VG, POOL = "ortam_m_vg", "thinpool"
BACKING = Path("/var/tmp/ortam-exp22-pool.img")
POOL_MIB, CHUNK = 8192, 64 * 1024
METADATA_BYTES_PER_CHUNK = 256
METADATA_BYTES_AT_LEAST = 145
BLKDISCARD = 0x1277
DISK_MIB = 2560  # three of them are 7680 MiB of the pool's 8192


def run(*cmd, check=True):
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True, check=check).stdout


def pool_status():
    """`(metadata blocks used, metadata blocks, data chunks used, data chunks)` from the kernel."""
    fields = run("dmsetup", "status", f"{VG}-{POOL}-tpool").split()
    used_meta, total_meta = map(int, fields[4].split("/"))
    used_data, total_data = map(int, fields[5].split("/"))
    return used_meta, total_meta, used_data, total_data


class Peak:
    """The highest metadata use seen while a step runs."""

    def __enter__(self):
        self.peak, self.stop = 0, threading.Event()

        def watch():
            while not self.stop.is_set():
                self.peak = max(self.peak, pool_status()[0])
                time.sleep(0.2)

        self.thread = threading.Thread(target=watch)
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join()
        self.peak = max(self.peak, pool_status()[0])


def write_chunks(lv, chunks, seed):
    """Writes each of `chunks` once, whole, in random order, past the page cache."""
    order = list(chunks)
    random.Random(seed).shuffle(order)
    block = mmap.mmap(-1, CHUNK)
    block.write(os.urandom(CHUNK))
    fd = os.open(f"/dev/{VG}/{lv}", os.O_WRONLY | os.O_DIRECT)
    try:
        for chunk in order:
            os.pwritev(fd, [block], chunk * CHUNK)
    finally:
        os.close(fd)
    run("sync")


def snapshot(of, name):
    run("lvcreate", "-s", "-kn", "-n", name, f"{VG}/{of}")
    run("lvchange", "-ay", "-K", f"{VG}/{name}")


def discard_two_of_three(lv, chunks):
    """Discards chunks 1 and 2 of every three, so that every leaf of the volume's mapping tree
    loses two thirds of its entries."""
    import fcntl
    import struct
    fd = os.open(f"/dev/{VG}/{lv}", os.O_WRONLY)
    try:
        for chunk in range(1, chunks - 1, 3):
            fcntl.ioctl(fd, BLKDISCARD, struct.pack("QQ", chunk * CHUNK, 2 * CHUNK))
    finally:
        os.close(fd)
    run("sync")


def metadata_snap(message):
    run("dmsetup", "message", f"{VG}-{POOL}-tpool", "0", message)


def make_pool(bytes_per_chunk=METADATA_BYTES_PER_CHUNK, discards="passdown"):
    remove_pool()
    metadata_mib = -(-POOL_MIB * 1024 * 1024 // CHUNK * bytes_per_chunk // (1024 * 1024))
    run("truncate", "-s", f"{POOL_MIB + 2 * metadata_mib + 64}M", BACKING)
    loop = run("losetup", "--find", "--show", BACKING).strip()
    run("vgcreate", VG, loop)
    run("lvcreate", "--type", "thin-pool", "-n", POOL, "-L", f"{POOL_MIB}m", "--poolmetadatasize", f"{metadata_mib}m",
        "--chunksize", "64k", "--zero", "y", "--discards", discards, VG)
    return metadata_mib


def remove_pool():
    run("vgremove", "-fy", VG, check=False)
    for loop in run("losetup", "-j", BACKING, "-O", "NAME", "--noheadings", check=False).split():
        run("pvremove", "-ffy", loop, check=False)
        run("losetup", "-d", loop, check=False)
    BACKING.unlink(missing_ok=True)


def case(name, steps, bytes_per_chunk=METADATA_BYTES_PER_CHUNK):
    metadata_mib = make_pool(bytes_per_chunk)
    run("lvcreate", "-V", f"{DISK_MIB}m", "-T", f"{VG}/{POOL}", "-n", "disk")
    chunks = DISK_MIB * 1024 * 1024 // CHUNK
    record, highest = [], 0
    for label, step in steps(chunks):
        with Peak() as peak:
            step()
        used_meta, total_meta, used_data, total_data = pool_status()
        highest = max(highest, peak.peak)
        record.append({
            "after": label,
            "data_pct": round(100 * used_data / total_data, 2),
            "metadata_pct": round(100 * used_meta / total_meta, 2),
            "metadata_pct_highest_during": round(100 * peak.peak / total_meta, 2),
        })
        print(name, json.dumps(record[-1]), flush=True)
    used_meta, total_meta, used_data, total_data = pool_status()
    mappings = 3 * chunks
    result = {
        "pool_mib": POOL_MIB,
        "metadata_mib": metadata_mib,
        "disk_mib": DISK_MIB,
        "volumes": 3,
        "mappings": mappings,
        "pool_chunks": total_data,
        "steps": record,
        "metadata_blocks": total_meta,
        "metadata_bytes_per_pool_chunk_highest": round(highest * 4096 / total_data, 1),
        "metadata_pct_highest": round(100 * highest / total_meta, 2),
        "pool_mode": run("dmsetup", "status", f"{VG}-{POOL}-tpool").split()[7],
    }
    remove_pool()
    return result


def disjoint(chunks):
    every = range(chunks)
    yield "disk written", lambda: write_chunks("disk", every, 1)
    yield "snapshot 1", lambda: snapshot("disk", "snap1")
    yield "disk rewritten", lambda: write_chunks("disk", every, 2)
    yield "snapshot 2", lambda: snapshot("disk", "snap2")
    yield "disk rewritten again", lambda: write_chunks("disk", every, 3)


def shared(chunks):
    yield "disk written", lambda: write_chunks("disk", range(chunks), 1)
    yield "snapshot 1", lambda: snapshot("disk", "snap1")
    yield "every 100th chunk rewritten", lambda: write_chunks("disk", range(0, chunks, 100), 2)
    yield "snapshot 2", lambda: snapshot("disk", "snap2")
    yield "every 100th chunk from the 50th rewritten", lambda: write_chunks("disk", range(50, chunks, 100), 3)


def worst(chunks):
    yield from disjoint(chunks)
    for lv in ("snap1", "snap2", "disk"):
        yield f"two of three chunks of {lv} discarded", lambda lv=lv: discard_two_of_three(lv, chunks)
    yield "metadata snapshot held", lambda: metadata_snap("reserve_metadata_snap")
    yield "the disk's remaining chunks rewritten while it is held", lambda: write_chunks("disk", range(0, chunks, 3), 4)
    yield "every chunk of the disk written while it is held", lambda: write_chunks("disk", range(chunks), 5)
    yield "metadata snapshot released", lambda: metadata_snap("release_metadata_snap")


def pinned():
    """What `lvremove` gives back while a metadata snapshot is held."""
    make_pool()
    tpool = f"{VG}-{POOL}-tpool"
    chunks = 1024 * 1024 * 1024 // CHUNK  # volumes of 1 GiB
    for lv in ("kept", "other"):
        run("lvcreate", "-V", "1024m", "-T", f"{VG}/{POOL}", "-n", lv)
        write_chunks(lv, range(chunks), 7)
    snapshot("kept", "kept_snap")
    ids = {lv: run("lvs", "--noheadings", "-o", "thin_id", f"{VG}/{lv}").strip() for lv in ("kept", "kept_snap")}
    results = {}
    for name in ("no metadata snapshot", "metadata snapshot held", "metadata snapshot held and read by thin_delta"):
        run("lvcreate", "-V", "1024m", "-T", f"{VG}/{POOL}", "-n", "victim")
        write_chunks("victim", range(chunks), 8)
        before = pool_status()[2]
        if name != "no metadata snapshot":
            metadata_snap("reserve_metadata_snap")
        if name.endswith("thin_delta"):
            run("thin_delta", "-m", "--snap1", ids["kept"], "--snap2", ids["kept_snap"], f"/dev/mapper/{VG}-{POOL}_tmeta")
        started = time.monotonic()
        run("lvremove", "-fy", f"{VG}/victim")
        removal_s = round(time.monotonic() - started, 3)
        run("sync")
        after_removal = pool_status()[2]
        if name != "no metadata snapshot":
            metadata_snap("release_metadata_snap")
        run("sync")
        time.sleep(1.5)  # the pool commits once a second
        after_release = pool_status()[2]
        results[name] = {
            "volume_chunks": chunks,
            "data_chunks_before_removal": before,
            "data_chunks_after_removal": after_removal,
            "data_chunks_after_release": after_release,
            "given_back_at_removal": before - after_removal,
            "given_back_by_the_release": after_removal - after_release,
            "lvremove_s": removal_s,
        }
        print("pinned", name, json.dumps(results[name]), flush=True)
    remove_pool()
    held = [results[n] for n in results if n != "no metadata snapshot"]
    results["a_held_metadata_snapshot_keeps_removed_blocks"] = all(r["given_back_at_removal"] == 0 and r["given_back_by_the_release"] == r["volume_chunks"] for r in held)
    return results


def ignored():
    """What discards do to a pool that ignores them."""
    make_pool(discards="ignore")
    tpool = f"{VG}-{POOL}-tpool"
    chunks = 1024 * 1024 * 1024 // CHUNK
    run("lvcreate", "-V", "1024m", "-T", f"{VG}/{POOL}", "-n", "disk")
    dev = f"/dev/{VG}/disk"
    results = {"pool_status_discards": run("dmsetup", "status", tpool).split()[8]}
    for name in ("no metadata snapshot", "metadata snapshot held"):
        write_chunks("disk", range(chunks), 9)
        steps = {"written": pool_status()[2]}
        if name != "no metadata snapshot":
            metadata_snap("reserve_metadata_snap")
        discarded = subprocess.run(["blkdiscard", dev], capture_output=True, text=True)
        run("sync")
        steps["after blkdiscard"] = pool_status()[2]
        punched = subprocess.run(["fallocate", "--punch-hole", "--offset", "0", "--length", str(chunks * CHUNK), dev], capture_output=True, text=True)
        run("sync")
        steps["after punch-hole"] = pool_status()[2]
        # What Cloud Hypervisor does with a write of zeroes that may not unmap: `BLKZEROOUT`.
        zeroed = subprocess.run(["blkdiscard", "--zeroout", dev], capture_output=True, text=True)
        run("sync")
        steps["after zero-out"] = pool_status()[2]
        write_chunks("disk", range(chunks), 10)
        time.sleep(1.5)
        steps["after rewrite"] = pool_status()[2]
        if name != "no metadata snapshot":
            metadata_snap("release_metadata_snap")
            time.sleep(1.5)
            steps["after release"] = pool_status()[2]
        results[name] = {
            "data_chunks": steps,
            "blkdiscard": discarded.stderr.strip() or f"exit {discarded.returncode}",
            "punch_hole": punched.stderr.strip() or f"exit {punched.returncode}",
            "zero_out": zeroed.stderr.strip() or f"exit {zeroed.returncode}",
            "data_use_never_moved": len(set(steps.values())) == 1,
        }
        print("ignored", name, json.dumps(results[name]), flush=True)
    remove_pool()
    results["discards_change_nothing"] = results["pool_status_discards"] == "ignore_discard" and all(
        results[n]["data_use_never_moved"] for n in ("no metadata snapshot", "metadata snapshot held")
    )
    return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--git-commit", required=True)
    args = ap.parse_args()
    assert os.geteuid() == 0, "run as root"
    assert not Path(f"/dev/{VG}").exists() or run("vgs", "--noheadings", "-o", "vg_name", VG, check=False).strip() == VG
    report = {
        "experiment": "exp22-pool-metadata",
        "git_commit": args.git_commit,
        "kernel": run("uname", "-r").strip(),
        "lvm": run("lvm", "version").splitlines()[0].split(":", 1)[1].strip(),
        "chunk_bytes": CHUNK,
        "metadata_bytes_per_pool_chunk_required": METADATA_BYTES_PER_CHUNK,
        "pool_on": "a loop device over a file on the root filesystem",
    }
    try:
        report["disjoint"] = case("disjoint", disjoint)
        report["shared"] = case("shared", shared)
        report["worst"] = case("worst", worst, METADATA_BYTES_AT_LEAST)
        report["pinned"] = pinned()
        report["ignored"] = ignored()
    finally:
        remove_pool()
    report["metadata_pct_highest"] = max(report[c]["metadata_pct_highest"] for c in ("disjoint", "shared"))
    report["metadata_pct_highest_at_the_least_metadata"] = report["worst"]["metadata_pct_highest"]
    report["metadata_bytes_per_pool_chunk_highest"] = max(report[c]["metadata_bytes_per_pool_chunk_highest"] for c in ("disjoint", "shared", "worst"))
    report["metadata_bytes_per_pool_chunk_derived_worst"] = 116
    # With what a node asks for, far from the 70% at which Control starts to evict; with the
    # least it accepts, below the 80% from which Starts are refused.
    report["passed"] = (
        report["metadata_pct_highest"] < 70.0
        and report["metadata_pct_highest_at_the_least_metadata"] < 80.0
        and all(report[c]["pool_mode"] == "rw" for c in ("disjoint", "shared", "worst"))
        and report["ignored"]["discards_change_nothing"]
    )
    out = Path(__file__).resolve().parent.parent / "docs/evidence" / f"exp22-pool-metadata-{args.git_commit[:7]}.json"
    out.write_text(json.dumps(report, indent=2) + "\n")
    print(f"RECEIPT_PATH={out}", flush=True)
    print(json.dumps({k: v for k, v in report.items() if k not in ("disjoint", "shared", "worst", "pinned", "ignored")}), flush=True)
    assert report["passed"], "metadata use reached a mark the pool is to stay below"


if __name__ == "__main__":
    main()
