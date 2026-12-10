"""Memory hog with a file-backed working set, run as developer inside a Sandbox.

hog.py <anon_target_mib> <file_mib> [ignore-term]: maps a file of <file_mib> MiB and touches every page of it in a
loop (the program text and sources a language server keeps reading), and grows anonymous memory
by 32 MiB every 0.2 s up to <anon_target_mib>, then keeps touching it (a language server's heap).
With `ignore-term` it ignores SIGTERM, so only SIGKILL ends it. With <file_mib> 0 it maps no file:
memory held and touched, and nothing to read back.
"""
import mmap
import os
import signal
import sys
import threading
import time

anon_target, file_mib = int(sys.argv[1]), int(sys.argv[2])
if sys.argv[3:] == ["ignore-term"]:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
path = os.path.expanduser("~/x36-ws.bin")
if file_mib and (not os.path.exists(path) or os.path.getsize(path) != file_mib << 20):
    with open(path + ".tmp", "wb") as f:
        for _ in range(file_mib):
            f.write(os.urandom(1 << 20))
    os.rename(path + ".tmp", path)


def file_set():
    with open(path, "rb") as f:
        m = mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ)
        total = 0
        while True:
            for off in range(0, len(m), 4096):
                total += m[off]
            time.sleep(0.5)


if file_mib:
    threading.Thread(target=file_set, daemon=True).start()
chunks = []
while sum(len(c) for c in chunks) < anon_target << 20:
    c = bytearray(32 << 20)
    for off in range(0, len(c), 4096):
        c[off] = 1
    chunks.append(c)
    time.sleep(0.2)
print("anon target reached", flush=True)
while True:
    for c in chunks:
        for off in range(0, len(c), 4096 * 16):
            c[off] = (c[off] + 1) & 0xFF
    time.sleep(1)
