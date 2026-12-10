#!/usr/bin/env python3
"""Sets every timestamp under a directory to at most a given time, so that a filesystem made
from it does not carry the build time. Usage: clamp-times.py <directory> <unix time>

Nothing here follows a symbolic link. Following one gives it a new access time, and with
`os.walk`, which follows links to tell directories from files, whether a link that another
link points to was followed before or after its own clamp depended on the directory order of
the build host's filesystem: two servers built different images from the same inputs.
"""
import os
import sys

root, epoch = sys.argv[1], int(sys.argv[2])


def entries(d):
    # Reading a directory gives it a new access time as well, unless it is opened like this.
    fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_NOATIME)
    try:
        with os.scandir(fd) as it:
            return [(os.path.join(d, e.name), e.is_dir(follow_symlinks=False)) for e in it]
    finally:
        os.close(fd)


def clamp(path, is_dir):
    if is_dir:
        for child in entries(path):
            clamp(*child)
    t = min(int(os.lstat(path).st_mtime), epoch)
    os.utime(path, (t, t), follow_symlinks=False)


def touched_since(path, is_dir):
    """`path` and everything below it whose access time is no longer its modification time."""
    st = os.lstat(path)
    found = [path] if int(st.st_atime) != int(st.st_mtime) else []
    if is_dir:
        for child in entries(path):
            found += touched_since(*child)
    return found


clamp(root, True)
touched = touched_since(root, True)
if touched:
    sys.exit(f"the timestamps of {len(touched)} files changed after they were set, for example {touched[0]}")
