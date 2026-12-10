// exp42: the marker of exp28 (exp28_mark.bpf.c: hook, rules, limits) with two changes: the size is rounded in 64 bits, and there
// are more mutations and a count of write-zeroes and discard bios. Build: clang -O2 -g -target bpf -mcpu=v3 -c exp42_mark.bpf.c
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
#include <bpf/bpf_core_read.h>

struct bvec_iter {
    __u64 bi_sector;
    __u32 bi_size;
} __attribute__((preserve_access_index));
struct bio {
    __u32 bi_opf;
    struct bvec_iter bi_iter;
} __attribute__((preserve_access_index));
enum req_op { REQ_OP_READ___x, REQ_OP_WRITE___x, REQ_OP_DISCARD = 3, REQ_OP_WRITE_ZEROES = 9 };

#define SLOTS 64
#define WORDS 1024
#define MINORS 4096
struct dev { __u64 on, nbits; };  // `on` last/first, see exp28_mark.bpf.c
// wz, dis: bios of REQ_OP_WRITE_ZEROES and REQ_OP_DISCARD that were marked
// mut: how << 32 | every, a mutation the harness switches on; 0 = none
// marks: counted first, done: counted last, so marks != done while a bio is inside the program
struct ctl { __u64 gen, marks, lost, skipped, sectors, wz, dis, mut, done, pad[7]; };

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
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} bits SEC(".maps");

const volatile __u32 words = WORDS;
// one in so many writes: 1: not marked, not counted; 2: counted, not marked; 3: counted, marked one granule to the right; 4: one MiB to the right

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
    if (!(op & 1) || !size) return 0;
    __u32 minor = dev & 0xfffff;
    struct dev *d = bpf_map_lookup_elem(&devs, &minor);
    if (!d) return 0;
    __u64 on = *(volatile __u64 *)&d->on;
    if (!(on >> 63) || (dev >> 20) != ((on >> 32) & 0xfffff)) return 0;
    __u32 slot = (on >> 8) & 0xffffff, shift = on & 0xff;
    struct ctl *c = bpf_map_lookup_elem(&ctls, &slot);
    if (!c) return 0;
    struct lctx l = { .first = from >> (shift & 31), .last = (from + (((__u64)size + 511) >> 9) - 1) >> (shift & 31) };
    if (l.last >= d->nbits) { __sync_fetch_and_add(&c->lost, 1); if (l.first >= d->nbits) return 0; l.last = d->nbits - 1; }
    __u64 n = __sync_fetch_and_add(&c->marks, 1);
    __u32 every = (__u32)c->mut, how = (__u32)(c->mut >> 32);
    __u32 m = every && n % every == every - 1 ? how : 0;
    if (m == 1) { __sync_fetch_and_add(&c->skipped, 1); __sync_fetch_and_add(&c->done, 1); return 0; }
    if (m == 2) { __sync_fetch_and_add(&c->skipped, 1); __sync_fetch_and_add(&c->sectors, size >> 9); __sync_fetch_and_add(&c->done, 1); return 0; }
    if (m >= 3) {
        __u64 by = m == 3 ? 1 : 16;
        __sync_fetch_and_add(&c->skipped, 1);
        if (l.last + by < d->nbits) { l.first += by; l.last += by; }  // the end of the disk is not moved: nothing is lost
    }
    __u32 code = op & 0xff;
    if (code == bpf_core_enum_value(enum req_op, REQ_OP_WRITE_ZEROES)) __sync_fetch_and_add(&c->wz, 1);
    if (code == bpf_core_enum_value(enum req_op, REQ_OP_DISCARD)) __sync_fetch_and_add(&c->dis, 1);
    l.base = (slot * 3 + (__u32)(*(volatile __u64 *)&c->gen & 1)) * words;
    __u64 nw = (l.last >> 6) - (l.first >> 6) + 1;
    if (nw <= 2) {
        if (!one(0, &l) && nw == 2) one(1, &l);
    } else if (nw > (1 << 22) || bpf_loop((__u32)nw, one, &l, 0) < 0)
        l.bad = 1;
    if (l.bad) __sync_fetch_and_add(&c->lost, 1);
    else __sync_fetch_and_add(&c->sectors, size >> 9);
    __sync_fetch_and_add(&c->done, 1);
    return 0;
}
char LICENSE[] SEC("license") = "Dual MIT/GPL";
