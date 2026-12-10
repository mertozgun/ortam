// exp28: marks the 64 KiB granules a device-mapper device's writes touch, outside the I/O path's control flow.
// Hook: the block_bio_remap tracepoint, which dm_submit_bio_remap() fires for every clone a dm target remaps, with the
// dm device's number and the clone's sector on that device. By then the original bio is counted in the dm device's
// pending I/O (alloc_io), so a dm suspend waits for every write this program has marked, and the write has not been
// submitted below yet. Build: clang -O2 -g -target bpf -mcpu=v3 -c exp28_mark.bpf.c
typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef int __s32;
typedef long long __s64;
typedef __u16 __be16;
typedef __u32 __be32;
typedef __u32 __wsum;
enum { BPF_MAP_TYPE_ARRAY = 2 };
#define BPF_F_MMAPABLE (1U << 10)
#include <bpf/bpf_helpers.h>

struct bvec_iter {
    __u64 bi_sector;
    __u32 bi_size;
} __attribute__((preserve_access_index));
struct bio {
    __u32 bi_opf;
    struct bvec_iter bi_iter;
} __attribute__((preserve_access_index));

#define SLOTS 64
#define WORDS 1024  // 65,536 granules of 64 KiB = 4 GiB; the loader sets the real size through `words`
#define MINORS 4096
// A watched device. `on` is written last and cleared first; one u64 so that it cannot be seen half written:
// bit 63 set, dm major in bits 32-51, slot in bits 8-31, shift in bits 0-7.
struct dev { __u64 on, nbits; };
// sectors: sectors of write-like bios fully marked, to be compared at a drained cut with the device's own statistics
// (/sys/block/dm-N/stat): a run of this program that was missed for any reason shows up as a difference.
struct ctl { __u64 gen, marks, lost, skipped, sectors, r0, r1, r2; };

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(map_flags, BPF_F_MMAPABLE);
    __uint(max_entries, MINORS);
    __type(key, __u32);
    __type(value, struct dev);
} devs SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(map_flags, BPF_F_MMAPABLE);
    __uint(max_entries, SLOTS);
    __type(key, __u32);
    __type(value, struct ctl);
} ctls SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(map_flags, BPF_F_MMAPABLE);
    __uint(max_entries, 1);  // set by the loader: slots * 3 generations * words
    __type(key, __u32);
    __type(value, __u64);
} bits SEC(".maps");

const volatile __u32 words = WORDS;
const volatile __u32 skip_every = 0;  // mutation: leave out one mark in so many

struct lctx { __u64 first, last; __u32 base, bad; };
static long one(__u32 i, struct lctx *c) {
    __u64 w = (c->first >> 6) + i, lo = w << 6, hi = lo + 63, mask = ~0ULL;
    if (lo > c->last) return 1;
    if (c->first > lo) mask &= ~0ULL << (c->first & 63);
    if (c->last < hi) mask &= ~0ULL >> (63 - (c->last & 63));
    __u32 k = c->base + (__u32)w;
    __u64 *p = bpf_map_lookup_elem(&bits, &k);
    if (!p) { c->bad = 1; return 1; }
    __sync_fetch_and_or(p, mask);
    return 0;
}

SEC("tp_btf/block_bio_remap")
int mark(__u64 *ctx) {
    struct bio *bio = (struct bio *)ctx[0];
    __u32 dev = (__u32)ctx[1];
    __u64 from = ctx[2];
    __u32 op = bio->bi_opf, size = bio->bi_iter.bi_size;
    if (!(op & 1) || !size) return 0;  // op_is_write(): WRITE, DISCARD, SECURE_ERASE, WRITE_ZEROES, ZONE_*, DRV_OUT
    __u32 minor = dev & 0xfffff;
    struct dev *d = bpf_map_lookup_elem(&devs, &minor);
    if (!d) return 0;
    __u64 on = *(volatile __u64 *)&d->on;
    if (!(on >> 63) || (dev >> 20) != ((on >> 32) & 0xfffff)) return 0;
    __u32 slot = (on >> 8) & 0xffffff, shift = on & 0xff;
    struct ctl *c = bpf_map_lookup_elem(&ctls, &slot);
    if (!c) return 0;  // the loader refuses slots outside the map
    struct lctx l = { .first = from >> (shift & 31), .last = (from + ((size + 511) >> 9) - 1) >> (shift & 31) };
    if (l.last >= d->nbits) { __sync_fetch_and_add(&c->lost, 1); if (l.first >= d->nbits) return 0; l.last = d->nbits - 1; }
    __u64 n = __sync_fetch_and_add(&c->marks, 1);
    if (skip_every && n % skip_every == skip_every - 1) { __sync_fetch_and_add(&c->skipped, 1); return 0; }
    l.base = (slot * 3 + (__u32)(*(volatile __u64 *)&c->gen & 1)) * words;
    __u64 nw = (l.last >> 6) - (l.first >> 6) + 1;
    if (nw <= 2) {
        if (!one(0, &l) && nw == 2) one(1, &l);
    } else if (nw > (1 << 22) || bpf_loop((__u32)nw, one, &l, 0) < 0)
        l.bad = 1;
    if (l.bad) __sync_fetch_and_add(&c->lost, 1);
    else __sync_fetch_and_add(&c->sectors, size >> 9);
    return 0;
}
char LICENSE[] SEC("license") = "Dual MIT/GPL";
