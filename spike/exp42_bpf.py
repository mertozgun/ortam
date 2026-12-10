"""exp42: loads exp42_mark.bpf.o through libbpf.so.1 (ctypes), pins it, and exposes each disk's marks as addresses for exp42_lib.c.
Lab code. The protocol (cuts, checks) is in exp42_lib.c."""
import ctypes
import mmap
import os
import struct

PIN = "/sys/fs/bpf/exp42"
SLOTS, CTL, PAGE = 64, 128, 4096
L = ctypes.CDLL("libbpf.so.1", use_errno=True)
P = ctypes.c_void_p
for f in ("bpf_object__open_file", "bpf_object__find_program_by_name", "bpf_object__find_map_by_name", "bpf_program__attach", "bpf_map__initial_value"):
    getattr(L, f).restype = ctypes.c_void_p


def ck(r, what):
    if r is None or (isinstance(r, int) and -4096 < r < 0):
        e = ctypes.get_errno() or -(r or 0)
        raise OSError(e, f"{what}: {os.strerror(e)}")
    return r


class Marker:
    def __init__(self, words, obj):
        self.words = words
        self.o = P(ck(L.bpf_object__open_file(obj.encode(), None), "open"))
        m = P(ck(L.bpf_object__find_map_by_name(self.o, b"bits"), "map"))
        ck(L.bpf_map__set_max_entries(m, ctypes.c_uint32(SLOTS * 3 * words)), "max_entries")
        ro = P(ck(L.bpf_object__find_map_by_name(self.o, b".rodata"), "rodata"))
        sz = ctypes.c_size_t()
        p = ck(L.bpf_map__initial_value(ro, ctypes.byref(sz)), "rodata value")
        ctypes.memmove(p, struct.pack("I", words), 4)
        ck(L.bpf_object__load(self.o), "load")
        prog = P(ck(L.bpf_object__find_program_by_name(self.o, b"mark"), "prog"))
        self.link = P(ck(L.bpf_program__attach(prog), "attach"))
        os.makedirs(PIN, exist_ok=True)
        ck(L.bpf_link__pin(self.link, f"{PIN}/link".encode()), "pin link")
        fd = lambda n: L.bpf_map__fd(P(L.bpf_object__find_map_by_name(self.o, n)))  # noqa: E731
        for n in ("devs", "ctls", "bits"):
            ck(L.bpf_map__pin(P(L.bpf_object__find_map_by_name(self.o, n.encode())), f"{PIN}/{n}".encode()), f"pin {n}")
        self.progfd = L.bpf_program__fd(prog)
        self.devm = mmap.mmap(fd(b"devs"), 4096 * 16)
        self.ctl = mmap.mmap(fd(b"ctls"), (SLOTS * CTL + PAGE - 1) // PAGE * PAGE)
        self.bits = mmap.mmap(fd(b"bits"), (SLOTS * 3 * words * 8 + PAGE - 1) // PAGE * PAGE)
        self.map_ids = [self.map_id(fd(n)) for n in (b"devs", b"ctls", b"bits")]
        self.link_id = self.link_info()[1]
        self.prog_id = self.link_info()[2]

    @staticmethod
    def map_id(fd):
        buf = ctypes.create_string_buffer(128)
        n = ctypes.c_uint32(128)
        ck(L.bpf_map_get_info_by_fd(fd, buf, ctypes.byref(n)), "map info")
        return struct.unpack_from("I", buf, 4)[0]

    def link_info(self):
        buf = ctypes.create_string_buffer(64)
        n = ctypes.c_uint32(64)
        ck(L.bpf_link_get_info_by_fd(L.bpf_link__fd(self.link), buf, ctypes.byref(n)), "link info")
        return struct.unpack_from("III", buf, 0)

    def addr(self, m, off):
        return ctypes.addressof(ctypes.c_char.from_buffer(m, off))

    def bits_at(self, slot, g):
        return self.addr(self.bits, (slot * 3 + g) * self.words * 8)

    def ctl_at(self, slot):
        return self.addr(self.ctl, slot * CTL)

    def dev_at(self, minor):
        return self.addr(self.devm, minor * 16)

    def attach(self, slot, major, minor, shift, nbits):
        assert struct.unpack_from("Q", self.devm, minor * 16)[0] == 0, "device number still registered"
        self.ctl[slot * CTL:slot * CTL + CTL] = bytes(CTL)
        for g in range(3):
            self.bits[(slot * 3 + g) * self.words * 8:(slot * 3 + g + 1) * self.words * 8] = bytes(self.words * 8)
        on = 1 << 63 | major << 32 | slot << 8 | shift
        struct.pack_into("Q", self.devm, minor * 16 + 8, nbits)
        struct.pack_into("Q", self.devm, minor * 16, on)
        return on

    def mutate(self, slot, how, every):
        """switches a mutation of the marker on for one disk (0, 0: off)"""
        struct.pack_into("Q", self.ctl, slot * CTL + 56, how << 32 | every)

    def detach(self, minor):
        struct.pack_into("Q", self.devm, minor * 16, 0)

    def counters(self, slot):
        return dict(zip(("gen", "marks", "lost", "skipped", "sectors", "wz", "dis", "mut", "done"), struct.unpack_from("QQQQQQQQQ", self.ctl, slot * CTL)))

    def close(self):
        for n in ("link", "devs", "ctls", "bits"):
            try:
                os.unlink(f"{PIN}/{n}")
            except FileNotFoundError:
                pass
        os.rmdir(PIN)
        L.bpf_link__destroy(self.link)
        L.bpf_object__close(self.o)
