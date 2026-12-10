import mmap
import os
import struct
import threading
import time

DEV = "/dev/ortam_vg/exp28_life"
now = time.monotonic


class Pulse(threading.Thread):
    """4 KiB O_DIRECT write every 5 ms; remembers the longest gap"""

    def __init__(self):
        super().__init__(daemon=True)
        self.stop, self.worst, self.n, self.err = False, 0.0, 0, 0

    def run(self):
        fd = os.open(DEV, os.O_WRONLY | os.O_DIRECT)
        b = mmap.mmap(-1, 4096)
        while not self.stop:
            b[:8] = struct.pack("Q", self.n)
            t = now()
            try:
                os.pwrite(fd, b, (self.n % 1000) * 4096)
            except OSError:
                self.err += 1
            self.worst = max(self.worst, now() - t)
            self.n += 1
            time.sleep(0.005)
        os.close(fd)


