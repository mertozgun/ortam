"""exp28: loads exp28_mark.bpf.o through libbpf.so.1 (ctypes), pins it in bpffs, and gives each running disk two live
generations of marks and one 'since the last commit' bitmap. Throwaway lab code."""
import ctypes
import mmap
import os
import struct

PIN = os.environ.get("X28PIN", "/sys/fs/bpf/exp28")
SLOTS = 64
CTL = 64
PAGE = 4096
L = ctypes.CDLL("libbpf.so.1", use_errno=True)
L_ORDER = ctypes.CDLL("/var/tmp/exp28/libx28.so", use_errno=True)
L_ORDER.x_take.restype = ctypes.c_long
L_ORDER.x_take.argtypes = [ctypes.c_void_p] * 4 + [ctypes.c_uint64, ctypes.c_int]
L_ORDER.x_gen.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
for f in ("bpf_object__open_file", "bpf_object__find_program_by_name", "bpf_object__find_map_by_name", "bpf_program__attach", "bpf_map__initial_value"):
    getattr(L, f).restype = ctypes.c_void_p
P = ctypes.c_void_p


def ck(r, what):
    if r is None or (isinstance(r, int) and -4096 < r < 0):
        e = ctypes.get_errno()
        raise OSError(e or -(r or 0), f"{what}: {os.strerror(e or -(r or 0))}")
    return r


class Marker:
    def __init__(self, words, obj="/var/tmp/exp28/mark.bpf.o", skip_every=0, pin=True):
        self.words = words  # per generation; must fill whole pages so that the map can be mmapped in slices
        self.o = P(ck(L.bpf_object__open_file(obj.encode(), None), "open"))
        m = P(ck(L.bpf_object__find_map_by_name(self.o, b"bits"), "map"))
        ck(L.bpf_map__set_max_entries(m, ctypes.c_uint32(SLOTS * 3 * words)), "max_entries")
        ro = P(ck(L.bpf_object__find_map_by_name(self.o, b".rodata"), "rodata"))
        sz = ctypes.c_size_t()
        p = ck(L.bpf_map__initial_value(ro, ctypes.byref(sz)), "rodata value")
        ctypes.memmove(p, struct.pack("II", words, skip_every), 8)
        ck(L.bpf_object__load(self.o), "load")
        self.prog = P(ck(L.bpf_object__find_program_by_name(self.o, b"mark"), "prog"))
        self.link = P(ck(L.bpf_program__attach(self.prog), "attach"))
        self.pinned = pin
        if pin:
            os.makedirs(PIN, exist_ok=True)
            ck(L.bpf_link__pin(self.link, f"{PIN}/link".encode()), "pin link")
            for n in ("devs", "ctls", "bits"):
                ck(L.bpf_map__pin(P(L.bpf_object__find_map_by_name(self.o, n.encode())), f"{PIN}/{n}".encode()), f"pin {n}")
        fd = lambda n: L.bpf_map__fd(P(L.bpf_object__find_map_by_name(self.o, n)))  # noqa: E731
        self.bitsfd = fd(b"bits")
        self.devm = mmap.mmap(fd(b"devs"), 4096 * 16)
        self.reg = {}
        self.stat0 = {}
        self.link0 = self.linkinfo(L.bpf_link__fd(self.link))
        self.ctl = mmap.mmap(fd(b"ctls"), (SLOTS * CTL + PAGE - 1) // PAGE * PAGE)
        self.bits = mmap.mmap(self.bitsfd, (SLOTS * 3 * words * 8 + PAGE - 1) // PAGE * PAGE)
        self.progfd = L.bpf_program__fd(self.prog)
        self.misses0 = self.info()["recursion_misses"]

    def info(self):
        buf = ctypes.create_string_buffer(256)
        n = ctypes.c_uint32(256)
        ck(L.bpf_prog_get_info_by_fd(self.progfd, buf, ctypes.byref(n)), "info")
        return {"id": struct.unpack_from("I", buf, 4)[0], "run_time_ns": struct.unpack_from("Q", buf, 192)[0], "run_cnt": struct.unpack_from("Q", buf, 200)[0],
                "recursion_misses": struct.unpack_from("Q", buf, 208)[0]}

    def words_at(self, slot, g):
        return ctypes.addressof(ctypes.c_char.from_buffer(self.bits, self.off(slot, g)))

    def attach_dev(self, slot, major, minor, shift, nbits):
        """a disk before its VM starts; refuses a slot or a device number that is still in use"""
        assert 0 <= slot < SLOTS and 0 <= minor < 4096 and 0 < nbits <= self.words * 64, (slot, minor, nbits)
        if self.entry(minor)[0] or slot in self.reg:
            raise RuntimeError(f"slot {slot} or device {major}:{minor} is still registered")
        for g in range(3):
            self.clear(slot, g)
        self.ctl[slot * CTL:slot * CTL + CTL] = bytes(CTL)
        self.reg[slot] = (major, minor, shift, nbits)
        self.stat0[slot] = self.stat(minor)
        on = 1 << 63 | major << 32 | slot << 8 | shift
        struct.pack_into("Q", self.devm, minor * 16 + 8, nbits)
        L_ORDER.x_gen(ctypes.addressof(ctypes.c_char.from_buffer(self.devm, minor * 16)), ctypes.c_uint64(on))

    def detach_dev(self, slot):
        """while the device still exists and is drained; before its number can be used again"""
        major, minor, shift, nbits = self.reg.pop(slot)
        L_ORDER.x_gen(ctypes.addressof(ctypes.c_char.from_buffer(self.devm, minor * 16)), ctypes.c_uint64(0))

    @staticmethod
    def stat(minor):
        f = open(f"/sys/block/dm-{minor}/stat").read().split()
        assert open(f"/sys/block/dm-{minor}/queue/iostats").read().strip() == "1"
        return int(f[6]) + int(f[13])

    def conserved(self, slot):
        """after a drain: sectors (written + discarded) the device accounted minus sectors the program marked; 0 = none missed"""
        return self.stat(self.reg[slot][1]) - self.stat0[slot] - self.counters(slot)["sectors"]

    def entry(self, minor):
        return struct.unpack_from("QQ", self.devm, minor * 16)

    def off(self, slot, g):
        return (slot * 3 + g) * self.words * 8

    def get(self, slot, g, nbits):
        o = self.off(slot, g)
        return bytes(self.bits[o:o + (nbits + 63) // 64 * 8])

    def clear(self, slot, g):
        o = self.off(slot, g)
        self.bits[o:o + self.words * 8] = bytes(self.words * 8)

    def gen(self, slot):
        return struct.unpack_from("Q", self.ctl, slot * CTL)[0] & 1

    def counters(self, slot):
        return dict(zip(("gen", "marks", "lost", "skipped", "sectors"), struct.unpack_from("QQQQQ", self.ctl, slot * CTL)))

    def take(self, slot, out, first):
        """the device must be suspended (drained): moves the marks into 'since', switches the generation; out gets this
        interval's marks, or with first everything since the last commit. Returns their number."""
        nbits = self.reg[slot][3]
        g = self.gen(slot)
        n = L_ORDER.x_take(ctypes.c_void_p(self.words_at(slot, g)), ctypes.c_void_p(self.words_at(slot, 1 - g)), ctypes.c_void_p(self.words_at(slot, 2)),
                           out, ctypes.c_uint64((nbits + 63) // 64), 1 if first else 0)
        L_ORDER.x_gen(ctypes.addressof(ctypes.c_char.from_buffer(self.ctl, slot * CTL)), ctypes.c_uint64(1 - g))
        return n

    def linkinfo(self, fd):
        buf = ctypes.create_string_buffer(64)
        n = ctypes.c_uint32(64)
        return struct.unpack_from("III", buf, 0) if L.bpf_link_get_info_by_fd(fd, buf, ctypes.byref(n)) == 0 else None

    def healthy(self, slot=None):
        """asked after the final drain: False = the marks of this interval cannot be trusted and the save must be a full
        compare. Misses, lost marks, the very same link and program, the disk's own entry unchanged."""
        try:
            i = self.info()
        except OSError:
            return False
        if i["recursion_misses"] != self.misses0:
            return False
        if self.pinned:
            fd = L.bpf_obj_get(f"{PIN}/link".encode())
            if fd < 0:
                return False
            li = self.linkinfo(fd)
            os.close(fd)
            if li is None or li != self.link0 or li[2] != i["id"]:
                return False
        for s, (major, minor, shift, nbits) in self.reg.items():
            if slot not in (None, s):
                continue
            if self.conserved(s) != 0 or self.counters(s)["lost"] or self.entry(minor) != (1 << 63 | major << 32 | s << 8 | shift, nbits):
                return False
        return True

    def close(self):
        if self.pinned:
            for n in ("link", "devs", "ctls", "bits"):
                try:
                    os.unlink(f"{PIN}/{n}")
                except FileNotFoundError:
                    pass
            os.rmdir(PIN)
        L.bpf_link__destroy(self.link)
        L.bpf_object__close(self.o)
