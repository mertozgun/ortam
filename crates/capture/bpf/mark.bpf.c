// SPDX-License-Identifier: MIT OR GPL-2.0-only
// Marks the 4 KiB blocks that writes through device-mapper touch on the physical volumes (ADR 0025, point 5).
//
// block_bio_remap fires for every clone a device-mapper target maps, after the mapping and before the clone is
// submitted below. The original bio is already counted as in flight on the dm device, so a suspend waits for every
// write marked here. The sectors are counted before the bits are set.
//
// Needs nothing but clang: the kernel's types are the three fields used, the helpers the two called.
typedef unsigned int u32;
typedef unsigned long long u64;

#define SEC(name) __attribute__((section(name), used))
#define CORE __attribute__((preserve_access_index))
#define uint(name, val) int(*name)[val]
#define type(name, val) typeof(val) *name

static void *(*lookup)(void *map, const void *key) = (void *)1;
static long (*loop)(u32 n, void *fn, void *ctx, u64 flags) = (void *)181;

struct block_device {
    u32 bd_dev;
} CORE;
struct bvec_iter {
    u64 bi_sector;
    u32 bi_size;
} CORE;
struct bio {
    struct block_device *bi_bdev;
    u32 bi_opf;
    struct bvec_iter bi_iter;
} CORE;

#define PVS 16
#define MINORS 4096
#define BLOCK_SHIFT 3 // sectors to blocks of 4 KiB
#define MAX_WORDS 16385 // 4 GiB, the longest bio, that is not aligned: 16384 words of 64 blocks, and one

// Written by the loader before the program is loaded. `first` is the sector of the first extent, `base` the index of
// its first word, `words` the number of words (16 per extent of 4 MiB, 64 blocks each).
struct pv {
    u64 first, base, words, dev;
};
const volatile struct pv pvs[PVS] = {};
const volatile u32 dm_major = 0;

// `before` and `seen`: what the last add and the last marks found, kept so that both are atomics that fetch: only those
// are ordered on every architecture (arm64 makes the others relaxed). So marks that can be seen mean that the write's
// count, and dm's count of it in flight, can be seen.
struct counter {
    u64 sectors, lost, before, seen, pad[4];
};
struct {
    uint(type, 2); // BPF_MAP_TYPE_ARRAY
    uint(map_flags, 1 << 10); // BPF_F_MMAPABLE
    uint(max_entries, MINORS);
    type(key, u32);
    type(value, struct counter);
} counters SEC(".maps");
struct {
    uint(type, 2);
    uint(map_flags, 1 << 10);
    uint(max_entries, 1); // set by the loader
    type(key, u32);
    type(value, u64);
} bits SEC(".maps");

struct run {
    u64 first, last, base, seen;
    u32 failed;
};
static long set_word(u32 i, struct run *r)
{
    u64 w = (r->first >> 6) + i, mask = ~0ULL;
    u32 key = r->base + w;
    u64 *word = lookup(&bits, &key);
    if (!word) {
        r->failed = 1;
        return 1;
    }
    if (w == r->first >> 6)
        mask &= ~0ULL << (r->first & 63);
    if (w == r->last >> 6)
        mask &= ~0ULL >> (63 - (r->last & 63));
    r->seen |= __sync_fetch_and_or(word, mask);
    return 0;
}

SEC("tp_btf/block_bio_remap")
int mark(u64 *ctx)
{
    struct bio *bio = (void *)ctx[0];
    u32 dev = ctx[1], minor = dev & 0xfffff, size = bio->bi_iter.bi_size, below, i;
    u64 sector, words;
    if (dev >> 20 != dm_major || !(bio->bi_opf & 1) || !size)
        return 0;
    struct counter *c = lookup(&counters, &minor);
    if (!c)
        return 0;
    below = bio->bi_bdev->bd_dev;
    sector = bio->bi_iter.bi_sector;
    for (i = 0; i < PVS; i++) {
        const volatile struct pv *pv = &pvs[i];
        if (!pv->dev)
            return 0;
        if (pv->dev != below)
            continue;
        struct run r = {
            .first = (sector - pv->first) >> BLOCK_SHIFT,
            .last = (sector - pv->first + ((size - 1) >> 9)) >> BLOCK_SHIFT,
            .base = pv->base,
        };
        words = (r.last >> 6) - (r.first >> 6) + 1;
        if (sector < pv->first || r.last >> 6 >= pv->words || words > MAX_WORDS) {
            c->before = __sync_fetch_and_add(&c->lost, 1);
            return 0;
        }
        // Counted before it is marked: marks that a cut takes belong to a write whose count it can see.
        c->before = __sync_fetch_and_add(&c->sectors, size >> 9);
        if (words <= 2)
            set_word(0, &r) || words == 1 || set_word(1, &r);
        else if (loop(words, set_word, &r, 0) < 0)
            r.failed = 1;
        c->seen = r.seen;
        if (r.failed)
            c->before = __sync_fetch_and_add(&c->lost, 1);
        return 0;
    }
    return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
