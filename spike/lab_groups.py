"""The volume groups of the harness's nodes (ADR 0025): one group per node, on a sparse file
under the harness's state directory, attached as a loop device with direct I/O.

A node takes its empty group at its first start and wipes all of it before it allocates from
it, so a fresh group has room only once the node's wipe debt is back at 0 (`wait_wiped`): about
three seconds a GiB, and as much disk on the host as the group is large, since the zeros are
written into the file. `deploy/host-prepare.sh --lab` writes the udev rule for groups named
`ortam_vg*`; every group made here is named so.

The figures a node reports to Control (`figures`) are computed from `vgs` and `lvs` as the node
computes them (ADR 0025, point 9; `Volumes::space` in crates/node/src/volumes.rs)."""

import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

EXTENT_MIB = 4
NAME = re.compile(r"ortam_vg[a-z0-9_]*")
HEX32 = re.compile(r"[0-9a-f]{32}")
HEX16 = re.compile(r"[0-9a-f]{16}")


def _run(cmd, check=True, timeout=300):
    done = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, timeout=timeout)
    if check and done.returncode != 0:
        raise RuntimeError(f"{' '.join(map(str, cmd))} failed: {done.stderr.strip()}")
    return done


def disk(sandbox_id):
    """The volume of a Sandbox's disk."""
    return "sbx_" + sandbox_id.replace("-", "")


def unit(vg, sandbox_id):
    """The systemd unit of a Sandbox's VM on the node of `vg`."""
    return f"ortam-vm-{vg}-{sandbox_id.replace('-', '')[:12]}.service"


def file_of(root, vg):
    return Path(root) / f"{vg}.img"


def make(root, vg, gib, devices=()):
    """A group of `gib` GiB with nothing in it, 4 MiB extents. Returns its loop device. With
    `devices` (empty partitions or drives, one or more), the group is all of them instead, without
    a loop device or a filesystem under it, as on a server."""
    assert NAME.fullmatch(vg), f"{vg}: the udev rule of deploy/host-prepare.sh --lab covers groups named ortam_vg* only"
    assert _run(["vgs", vg], check=False).returncode != 0, f"a volume group {vg} exists: an earlier run left it (remove_all)"
    if devices:
        check_empty(devices)
        tried = []
        try:
            for device in devices:
                # Counted as tried before it runs: a pvcreate that fails or times out may have left
                # a label.
                tried.append(device)
                _run(["pvcreate", "-q", device])
            _run(["vgcreate", "-q", "-s", f"{EXTENT_MIB}m", "--addtag", "ortam.lab", vg, *devices])
        except BaseException:
            for device in tried:
                try:
                    _run(["pvremove", "-ff", "-y", device], check=False)
                except subprocess.TimeoutExpired:
                    pass
            raise
        return devices
    path = file_of(root, vg)
    path.parent.mkdir(parents=True, exist_ok=True)
    _run(["truncate", "-s", f"{gib}G", path])
    loop = _run(["losetup", "--direct-io=on", "--show", "-f", path]).stdout.strip()
    try:
        _run(["pvcreate", "-q", loop])
        # A lab group: the node takes a group on loop devices only with this tag.
        _run(["vgcreate", "-q", "-s", f"{EXTENT_MIB}m", "--addtag", "ortam.lab", vg, loop])
    except Exception:
        _run(["pvremove", "-ff", "-y", loop], check=False)
        _run(["losetup", "-d", loop], check=False)
        path.unlink()
        raise
    return loop


def _loops_below(root):
    """Loop devices whose file is under `root`, also a file that was deleted."""
    listed = json.loads(_run(["losetup", "-J", "-l"], check=False).stdout or '{"loopdevices": []}')
    loops = []
    for d in listed.get("loopdevices", []):
        back = (d.get("back-file") or "").removesuffix(" (deleted)")
        if back.startswith(f"{root}/"):
            loops.append((d["name"], back))
    return loops


def check_empty(devices):
    """Each of `devices` holds nothing: no signature (a filesystem, a PV, a RAID member, a
    partition table), no partition, no device built on it; and none is named twice."""
    real = [os.path.realpath(d) for d in devices]
    assert len(set(real)) == len(real), f"a device is named twice: {devices}"
    for device in devices:
        # wipefs lists every signature on the device itself; blkid -p would also answer for a bare
        # partition, with the partition table entry that names it.
        signatures = _run(["wipefs", "--noheadings", device]).stdout.strip()
        assert not signatures, f"{device} holds a filesystem, a PV or a partition table: {signatures}"
        holders = _run(["lsblk", "-nro", "NAME", device]).stdout.split()
        assert len(holders) == 1, f"{device} has partitions or holders: {holders}"


# What `remove_all` returns when it removed everything.
NOTHING_LEFT = {"volume_groups": [], "physical_volumes": [], "loop_devices": [], "files": []}


def remove_all(root, names=()):
    """Removes the groups under `root` and those named, their physical volumes and loop devices,
    and their files. Run only once nothing uses their volumes: the nodes and their VMs stopped.
    Returns what could not be removed: `NOTHING_LEFT` when all of it was."""
    root = Path(root).resolve() if Path(root).exists() else Path(root)
    on_loops = [_run(["pvs", "--noheadings", "-o", "vg_name", loop], check=False).stdout.strip() for loop, _ in _loops_below(root)]
    vgs = set(names) | {p.stem for p in root.glob("ortam_vg*.img")} | {vg for vg in on_loops if vg}
    pvs_left = []
    for vg in sorted(vgs):
        # A device a killed command left suspended would hold `vgremove` for ever.
        for device in _run(["dmsetup", "ls"], check=False).stdout.split():
            if device.startswith(f"{vg}-"):
                _run(["dmsetup", "resume", device], check=False, timeout=30)
        devices = _run(["pvs", "--noheadings", "-o", "pv_name", "-S", f"vg_name={vg}"], check=False).stdout.split()
        _run(["vgremove", "-ff", "-y", vg], check=False)
        if _run(["vgs", vg], check=False).returncode == 0:
            # Still there (a volume still open): its physical volumes stay with it.
            continue
        # A group on devices of its own (`make(devices=...)`) leaves them empty.
        for device in devices:
            if not device.startswith("/dev/loop"):
                _run(["pvremove", "-ff", "-y", device], check=False)
                if _run(["pvs", device], check=False).returncode == 0:
                    pvs_left.append(device)
    for loop, _ in _loops_below(root):
        _run(["pvremove", "-ff", "-y", loop], check=False)
        _run(["losetup", "-d", loop], check=False)
    # A file a loop device still holds stays: the next run finds its group by it.
    held = {back for _, back in _loops_below(root)}
    for path in root.glob("ortam_vg*.img"):
        if str(path) not in held:
            path.unlink()
    left = [vg for vg in sorted(vgs) if _run(["vgs", vg], check=False).returncode == 0]
    return {"volume_groups": left, "physical_volumes": pvs_left, "loop_devices": [loop for loop, _ in _loops_below(root)],
            "files": sorted(str(p) for p in root.glob("ortam_vg*.img"))}


def reattach(root):
    """Attaches the files under `root` that no loop device holds, as after a reboot of the host."""
    held = {back for _, back in _loops_below(root)}
    for path in sorted(Path(root).glob("ortam_vg*.img")):
        if str(path) not in held:
            _run(["losetup", "--direct-io=on", "-f", path])


def check_host_room(root, gib):
    """The filesystem that will hold the groups' files has room for all of them: wiping writes
    every byte of them."""
    where = Path(root)
    while not where.exists():
        where = where.parent
    free_gib = shutil.disk_usage(where).free / 2**30
    assert free_gib >= gib + 20, (
        f"{where} has {free_gib:.0f} GiB free; the nodes' volume groups need {gib} GiB and 20 GiB more for the rest of the run. "
        f"Free the space, or mount a larger filesystem at {root}")


def physical_volumes(vg):
    return _run(["pvs", "--noheadings", "-o", "pv_name", "-S", f"vg_name={vg}"]).stdout.split()


def volumes(vg):
    """`{name: (MiB, tags)}` of every volume of the group."""
    out = _run(["lvs", "--noheadings", "--units", "b", "--nosuffix", "--separator", "|", "-o", "lv_name,lv_size,lv_tags", vg]).stdout
    found = {}
    for line in out.splitlines():
        if line.strip():
            name, size, tags = line.strip().split("|")
            found[name] = (int(size) >> 20, [t for t in tags.split(",") if t])
    return found


def kind(name):
    """The kind of a volume by its name, as the node reads it (`Kind::of`)."""
    head, _, rest = name.partition("_")
    if name == "probe":
        return "probe"
    if head == "base" and rest:
        return "base"
    if head in ("sbx", "quar") and HEX32.fullmatch(rest):
        return head
    if head == "lane" and rest.isdigit() and str(int(rest)) == rest and int(rest) < 256:
        return "lane"
    if head == "trash" and HEX16.fullmatch(rest):
        return "trash"
    return "foreign"


def extents(vg):
    """`(extents, free extents)` of the group."""
    count, free = _run(["vgs", "--noheadings", "--separator", "|", "-o", "vg_extent_count,vg_free_count", vg]).stdout.strip().split("|")
    return int(count), int(free)


def in_use(state_dir):
    """The Sandboxes whose VMs the node of `state_dir` runs: its records in `vms/`."""
    return sorted(json.loads(p.read_text())["sandbox_id"] for p in (Path(state_dir) / "vms").glob("*.json"))


def figures(vg, running, lanes):
    """What the node of `vg` reports, from `vgs` and `lvs`: the group, what is free for its
    Sandboxes (the free extents, the lanes and the disks of `running`), each lane, what is being
    wiped, and what volumes that are not the node's hold."""
    count, free = extents(vg)
    found = volumes(vg)
    lane = lambda n: found.get(f"lane_{n}", (0, []))[0]
    in_use_mib = sum(found.get(disk(sid), (0, []))[0] for sid in running)
    of = lambda k: sum(mib for name, (mib, _) in found.items() if kind(name) == k)
    return {
        "total_disk_mib": count * EXTENT_MIB,
        "free_disk_mib": free * EXTENT_MIB + sum(lane(n) for n in range(lanes)) + in_use_mib,
        "lane_mib": [lane(n) for n in range(lanes)],
        "wipe_debt_mib": of("trash"),
        "foreign_disk_mib": of("foreign"),
    }


def room_needed_mib(disks_mib, largest_mib, lane_mib):
    """Control's and the node's rule (`ortam_proto::disk_room_needed_mib`): the disks, each lane
    as large as the largest disk or as it is, and 1 GiB."""
    return disks_mib + sum(max(lane, largest_mib) for lane in lane_mib) + 1024


def wait_wiped(nodes, wanted, timeout):
    """Waits until no `trash_` volume is left in the groups of `wanted` (`{node id: group}`), and
    Control's list of nodes (`nodes()`, the entries of `GET /v1/nodes`) shows each of those nodes
    online, with room, and with nothing left to wipe: a report from before the node gave a volume
    up counts for nothing. Prints how it goes."""
    t0 = last = time.monotonic()
    while True:
        seen = {n["id"]: n for n in nodes() if n["id"] in wanted}
        done = {nid for nid, n in seen.items() if n["status"] == "online" and n["wipe_debt_mib"] == 0 and n["free_disk_mib"] > 0
                and not any(kind(name) == "trash" for name in volumes(wanted[nid]))}
        if done == set(wanted):
            print(f"volume groups wiped after {time.monotonic() - t0:.0f} s:", {nid: seen[nid]["free_disk_mib"] for nid in wanted}, flush=True)
            return round(time.monotonic() - t0, 1)
        assert time.monotonic() - t0 < timeout, f"the nodes' groups were not wiped within {timeout} s: {seen}"
        if time.monotonic() - last >= 30:
            last = time.monotonic()
            progress = {nid: {k: n.get(k) for k in ("status", "free_disk_mib", "wipe_debt_mib")} for nid, n in seen.items()}
            print(f"wiping the nodes' volume groups, {last - t0:.0f} s:", json.dumps(progress), flush=True)
        time.sleep(2)
