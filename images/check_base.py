#!/usr/bin/env python3
"""Checks that a base image's files keep the base image contract, number 1
(docs/decisions/0023-base-image-contract.md). Prints what breaks it and exits 1. It reads files and
boots nothing: it finds the mistakes named below and proves nothing about the rest.

    check_base.py <directory the root filesystem is in or mounted at>

Run as root, so that every file can be read and has its real owner. Nothing under the directory is
changed or run, and a symbolic link is followed inside the directory, never to the host's files.
"""
import os
import re
import stat
import sys

ROOTFS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rootfs")
# Every base holds these with the bytes they have in rootfs/, and with these modes.
PLATFORM_FILES = {
    "usr/lib/ortam/contract": 0o644,
    "usr/lib/ortam/early": 0o755,
    "usr/lib/systemd/system/ortam-early.service": 0o644,
    "usr/lib/systemd/system/ortam-network.service": 0o644,
    "usr/lib/systemd/system/ortam-guest.service": 0o644,
    "usr/lib/systemd/system.conf.d/ortam.conf": 0o644,
    "etc/profile.d/zz-ortam.sh": 0o644,
    "etc/sudoers.d/developer": 0o440,
}
STARTED_BY = {
    "ortam-early.service": "sysinit.target",
    "ortam-network.service": "multi-user.target",
    "ortam-guest.service": "multi-user.target",
}
# What /usr/lib/ortam/early and ortam-guest run.
PROGRAMS = [
    "bin/sh", "bin/bash", "usr/bin/mkdir", "usr/bin/mount", "usr/bin/mountpoint", "usr/bin/systemctl", "sbin/modprobe", "usr/sbin/ip",
    "usr/bin/sudo", "usr/lib/openssh/sftp-server", "usr/lib/systemd/systemd-udevd",
]
# Where systemd takes a unit, its mask or its drop-ins from, the first before the others.
UNIT_DIRS = ["etc/systemd/system.control", "etc/systemd/system", "etc/systemd/system.attached", "usr/local/lib/systemd/system", "usr/lib/systemd/system"]
# What the boot has to reach.
TARGETS = ["sysinit.target", "basic.target", "multi-user.target", "graphical.target"]
DISK_BY_LETTER = re.compile(rb"/dev/vd[b-z]")
SETS_PATH = re.compile(r"(^|[\s;])PATH=")


def owner(path):
    st = os.lstat(path)
    return st.st_uid, st.st_gid


class Root:
    def __init__(self, directory):
        self.directory = os.path.abspath(directory)

    def path(self, name, links=40):
        """The file `name` of the image, with symbolic links followed inside the image."""
        at, todo = [], name.split("/")
        while todo:
            part = todo.pop(0)
            if part in ("", "."):
                continue
            if part == "..":
                at = at[:-1]
                continue
            here = os.path.join(self.directory, *at, part)
            if os.path.islink(here):
                links -= 1
                if links < 0:
                    raise OSError(f"/{name}: too many links")
                target = os.readlink(here)
                at = [] if target.startswith("/") else at
                todo = target.split("/") + todo
                continue
            at = [*at, part]
        return os.path.join(self.directory, *at)

    def itself(self, name):
        """The file `name` of the image, which may be a link."""
        return os.path.join(self.path(os.path.dirname(name)), os.path.basename(name))

    def has(self, name):
        """Whether the image has this name itself, be it a link to nowhere."""
        return os.path.lexists(self.itself(name))

    def is_file(self, name):
        """Whether `name` itself is a file and no link."""
        return os.path.isfile(self.itself(name)) and not os.path.islink(self.itself(name))

    def is_program(self, name):
        path = self.path(name)
        return os.path.isfile(path) and os.lstat(path).st_mode & 0o111 == 0o111

    def read(self, name):
        with open(self.path(name), "rb") as f:
            return f.read()

    def lines(self, name, comment="#"):
        """The lines that are neither empty nor a comment."""
        if not os.path.isfile(self.path(name)):
            return []
        lines = (line.strip() for line in self.read(name).decode().splitlines())
        return [line for line in lines if line and not line.startswith(comment)]

    def listed(self, name):
        path = self.path(name)
        return sorted(os.listdir(path)) if os.path.isdir(path) else []

    def files_below(self, name):
        """Every file below the directory, with the content of what a link there leads to."""
        top = self.path(name)
        for directory, _, files in os.walk(top):
            for file in files:
                path = os.path.join(name, os.path.relpath(os.path.join(directory, file), top))
                if os.path.isfile(self.path(path)):
                    yield path, self.read(path)


def problems(directory):
    root = Root(directory)
    found = []
    for name, mode in PLATFORM_FILES.items():
        path = os.path.join(root.directory, name)
        if root.path(name) != path or not root.is_file(name):
            found.append(f"/{name} is missing or behind a link")
            continue
        with open(os.path.join(ROOTFS, name), "rb") as wanted:
            if root.read(name) != wanted.read():
                found.append(f"/{name} is not images/rootfs/{name}")
        if stat.S_IMODE(os.lstat(path).st_mode) != mode or owner(path) != (0, 0):
            found.append(f"/{name} is not root's with mode {mode:o}")

    init = root.path("sbin/init")
    if not root.is_program("sbin/init") or init != root.path("usr/lib/systemd/systemd"):
        found.append("/sbin/init is not systemd")
    for unit, target in STARTED_BY.items():
        link = f"usr/lib/systemd/system/{target}.wants/{unit}"
        if not os.path.islink(root.itself(link)) or root.path(link) != root.path(f"usr/lib/systemd/system/{unit}"):
            found.append(f"/{link} does not start {unit}")
        for place in UNIT_DIRS:
            others = [f"{place}/{unit}.d", f"{place}/service.d", f"{place}/ortam-.service.d"]
            others += [] if place == "usr/lib/systemd/system" else [f"{place}/{unit}", f"{place}/{target}.wants/{unit}"]
            found += [f"/{other} changes {unit}" for other in others if root.has(other)]
    for target in TARGETS:
        for place in UNIT_DIRS:
            others = [f"{place}/{target}.d"] + ([] if place == "usr/lib/systemd/system" else [f"{place}/{target}"])
            found += [f"/{other} changes {target}" for other in others if root.has(other)]
    for target in TARGETS:
        if not root.is_file(f"usr/lib/systemd/system/{target}"):
            found.append(f"/usr/lib/systemd/system/{target} is missing")
    graphical = root.lines("usr/lib/systemd/system/graphical.target")
    reach = ["usr/lib/systemd/system/multi-user.target"]
    reach += ["usr/lib/systemd/system/graphical.target"] if "Requires=multi-user.target" in graphical else []
    defaults = [f"{place}/default.target" for place in UNIT_DIRS if root.has(f"{place}/default.target")]
    if not defaults or root.path(defaults[0]) not in [root.path(target) for target in reach]:
        found.append("the default target is neither multi-user.target nor a graphical.target that requires it")
    for place in ("etc/systemd", "usr/local/lib/systemd", "usr/lib/systemd"):
        for name in [f"{place}/system.conf", *(f"{place}/system.conf.d/{file}" for file in root.listed(f"{place}/system.conf.d"))]:
            if name == "usr/lib/systemd/system.conf.d/ortam.conf":
                continue
            if name.endswith("/ortam.conf"):
                found.append(f"/{name} is read in place of /usr/lib/systemd/system.conf.d/ortam.conf")
            if any(line.startswith("DefaultEnvironment") for line in root.lines(name)):
                found.append(f"/{name} sets DefaultEnvironment")

    for program in PROGRAMS:
        if not root.is_program(program):
            found.append(f"/{program} is missing or not executable")
    sudo = root.path("usr/bin/sudo")
    if root.is_program("usr/bin/sudo") and (not os.lstat(sudo).st_mode & stat.S_ISUID or owner(sudo) != (0, 0)):
        found.append("/usr/bin/sudo is not root's and setuid")

    # ortam-guest grows the filesystem to its disk.
    if [line.split()[1:2] for line in root.lines("etc/fstab")] != [["/"]]:
        found.append("/etc/fstab mounts something besides /")
    for place in ("etc", "usr/local/lib/systemd", "usr/lib/systemd/system", "usr/lib/ortam"):
        found += [f"/{name} names a disk by its letter" for name, content in root.files_below(place) if DISK_BY_LETTER.search(content)]

    users = [line.split(":") for line in root.lines("etc/passwd")]
    if [user[2:4] + user[5:7] for user in users if user[0] == "developer"] != [["1000", "1000", "/home/developer", "/bin/bash"]]:
        found.append("the user developer is not 1000:1000 with /home/developer and /bin/bash")
    if [user[0] for user in users if user[2] == "1000"] != ["developer"]:
        found.append("the user id 1000 is not developer's alone")
    if ["developer", "1000"] not in [line.split(":")[0:3:2] for line in root.lines("etc/group")]:
        found.append("the group developer is not 1000")
    if not os.path.isdir(root.path("home/developer")) or owner(root.path("home/developer")) != (1000, 1000):
        found.append("/home/developer is not the developer's directory")
    # sudo takes a later rule over an earlier one, so reading sudoers.d comes last. `#includedir` is
    # no comment to sudo.
    sudoers = [line for line in root.lines("etc/sudoers", comment="# ") if not re.match(r"#(?!include)", line)]
    if not sudoers or not re.fullmatch(r"[@#]includedir /etc/sudoers\.d", sudoers[-1]):
        found.append("/etc/sudoers does not end with reading /etc/sudoers.d")
    # A later file could take back what sudoers.d/developer gives.
    found += [f"/etc/sudoers.d/{name} is in the image" for name in root.listed("etc/sudoers.d") if name not in ("README", "developer")]
    profile = root.lines("etc/profile")
    reads = [n for n, line in enumerate(profile) if "/etc/profile.d/" in line]
    if not reads or any(SETS_PATH.search(line) for line in profile[reads[-1]:]):
        found.append("/etc/profile does not read /etc/profile.d, or sets PATH after it")
    # In the order of bytes or, as in a locale such as en_US.UTF-8, of letters and digits alone.
    orders = [str, lambda name: re.sub("[^a-z0-9]", "", name.lower())]
    later = [name for name in root.listed("etc/profile.d") if name.endswith(".sh") and any(order(name) > order("zz-ortam.sh") for order in orders)]
    found += [f"/etc/profile.d/{name} is read after zz-ortam.sh" for name in later]

    modules = root.path("lib/modules")
    if not os.path.isdir(modules) or os.listdir(modules):
        found.append("/lib/modules is not an empty directory")
    if not root.is_file("etc/machine-id") or os.path.getsize(root.itself("etc/machine-id")):
        found.append("/etc/machine-id is not an empty file")
    resolv_conf = root.itself("etc/resolv.conf")
    if not os.path.islink(resolv_conf) or os.readlink(resolv_conf) != "/run/ortam/resolv.conf":
        found.append("/etc/resolv.conf is not a link to /run/ortam/resolv.conf")
    found += [f"/etc/ssh/{name} is in the image" for name in root.listed("etc/ssh") if name.startswith("ssh_host_")]
    return found


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    broken = problems(sys.argv[1])
    for problem in broken:
        print(f"base image contract: {problem}", file=sys.stderr)
    sys.exit(1 if broken else 0)
