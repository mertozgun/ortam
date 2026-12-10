"""Item H's marker on a pool device: 4 KiB at every GiB from the first on, written before
host-prepare.sh takes the device, looked for after the node has wiped its group.

    python3 marker.py write <device> <seed>    prints how many blocks it wrote
    python3 marker.py read <device> <seed>     prints {"offsets": n, "marker": m, "zero": z}

The marker is built here from the seed, so no command line holds it whole.
"""

import json
import mmap
import os
import sys

BLOCK = 4096
GIB = 1 << 30


def line(seed):
    return ("ORTAM-QUALIFICATION-" + "MARKER-" + seed).encode()


def marker(seed):
    one = line(seed) + b"\n"
    return (one * (BLOCK // len(one) + 1))[:BLOCK]


def offsets(fd):
    """Every GiB from the first to one GiB before the end: LVM leaves a tail of less than an
    extent after its last one, which no wipe covers."""
    size = os.lseek(fd, 0, os.SEEK_END)
    return range(GIB, size - GIB + 1, GIB)


def main(argv):
    action, device, seed = argv[1:4]
    flags = getattr(os, "O_DIRECT", 0)
    buf = mmap.mmap(-1, BLOCK)  # page-aligned, as O_DIRECT needs
    if action == "write":
        buf.write(marker(seed))
        fd = os.open(device, os.O_RDWR | flags)
        try:
            places = offsets(fd)
            for at in places:
                if os.pwritev(fd, [buf], at) != BLOCK:
                    raise OSError(f"short write at {at}")
            os.fsync(fd)
        finally:
            os.close(fd)
        print(len(places))
        return 0
    if action == "read":
        want, found, zero = line(seed), 0, 0
        fd = os.open(device, os.O_RDONLY | flags)
        try:
            places = offsets(fd)
            for at in places:
                if os.preadv(fd, [buf], at) != BLOCK:
                    raise OSError(f"short read at {at}")
                data = bytes(buf)
                found += want in data  # any of it left, not only the whole block
                zero += data == bytes(BLOCK)
        finally:
            os.close(fd)
        print(json.dumps({"offsets": len(places), "marker": found, "zero": zero}))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
