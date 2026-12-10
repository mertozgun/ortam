// exp28: reads dm-era's on-disk metadata (kernel 6.8 layout, drivers/md/dm-era-target.c) with O_DIRECT.
#pragma once
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
// ---------------------------------------------------------------- reading dm-era metadata through its metadata snapshot
typedef struct { int fd; uint32_t era, nr_blocks; uint8_t *bits; uint64_t set; int err; uint64_t reads; int eras_in_tree; uint8_t *cache[4096]; } erd;
#define MB 4096
#define RA 16  // blocks per read
static int rdblk(erd *e, uint64_t b, uint8_t *buf) {
    uint64_t c = b / RA;
    if (c >= 4096) { e->err = EFBIG; return -1; }
    if (!e->cache[c]) {
        void *p;
        if (posix_memalign(&p, MB, RA * MB)) { e->err = ENOMEM; return -1; }
        e->cache[c] = p;
        e->reads++;
        if (pread(e->fd, p, RA * MB, c * RA * MB) != RA * MB) { e->err = errno ? errno : EIO; return -1; }
    }
    memcpy(buf, e->cache[c] + (b % RA) * MB, MB);
    return 0;
}
static uint32_t g32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t g64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }
static void mark(erd *e, uint64_t b) { if (b < e->nr_blocks && !(e->bits[b >> 3] & (1 << (b & 7)))) { e->bits[b >> 3] |= 1 << (b & 7); e->set++; } }
// what: 0 = writeset tree (key era, value nr_bits + root), 1 = bitset array (u64 words), 2 = era array (u32)
static void walk(erd *e, uint64_t b, int what) {
    if (e->err) return;
    uint8_t *n = 0;
    if (posix_memalign((void **)&n, MB, MB) || rdblk(e, b, n)) { free(n); e->err = e->err ? e->err : ENOMEM; return; }
    if (g64(n + 8) != b) { e->err = EILSEQ; free(n); return; }
    uint32_t flags = g32(n + 4), nr = g32(n + 16), max = g32(n + 20), vs = g32(n + 24);
    if (nr > max || 32 + (uint64_t)max * (8 + vs) > MB) { e->err = EILSEQ; free(n); return; }
    const uint8_t *keys = n + 32, *vals = keys + (uint64_t)max * 8;
    for (uint32_t i = 0; i < nr && !e->err; i++) {
        uint64_t key = g64(keys + 8 * i);
        const uint8_t *v = vals + (uint64_t)vs * i;
        if (flags & 1) { walk(e, g64(v), what); continue; }
        if (what == 0) {
            if (key >= e->era) { e->eras_in_tree++; if (g64(v + 4) != 0) walk(e, g64(v + 4), 1); }
            continue;
        }
        uint8_t *a = 0;
        if (posix_memalign((void **)&a, MB, MB) || rdblk(e, g64(v), a)) { free(a); e->err = e->err ? e->err : ENOMEM; break; }
        if (g64(a + 16) != g64(v)) e->err = EILSEQ;
        uint32_t amax = g32(a + 4), ent = g32(a + 8), avs = g32(a + 12);
        for (uint32_t k = 0; k < ent && !e->err; k++) {
            uint64_t idx = key * amax + k;
            if (what == 1) { uint64_t w = g64(a + 24 + (uint64_t)k * avs); while (w) { int bit = __builtin_ctzll(w); w &= w - 1; mark(e, idx * 64 + bit); } }
            else if (g32(a + 24 + (uint64_t)k * avs) >= e->era) mark(e, idx);
        }
        free(a);
    }
    free(n);
}
// Blocks written in `era` or later, as the superblock at block `snap` knows them (0 = the live one: valid while nothing
// can make era commit, that is with the gate above it closed and no message on its way), into bits (nr_blocks bits,
// zeroed by the caller). Returns the number of blocks, or -errno.
long x_era_since(int fd, uint64_t snap, uint32_t era, uint8_t *bits, uint32_t nr_blocks, uint64_t *reads, int *eras_in_tree) {
    erd e = { .fd = fd, .era = era, .nr_blocks = nr_blocks, .bits = bits };
    uint8_t *sb = 0;
    if (posix_memalign((void **)&sb, MB, MB) || rdblk(&e, snap, sb)) { for (int i = 0; i < 4096; i++) free(e.cache[i]); return -EIO; }
    // superblock_disk: csum 0, flags 4, blocknr 8, uuid 16, magic 32, version 40, sm root 44..172, data bs 172, meta bs 176,
    // nr_blocks 180, current_era 184, current_writeset 188 (4 + 8), writeset_tree_root 200, era_array_root 208
    if (g64(sb + 8) != snap || g32(sb + 180) != nr_blocks) { free(sb); for (int i = 0; i < 4096; i++) free(e.cache[i]); return -EILSEQ; }
    walk(&e, g64(sb + 200), 0);
    walk(&e, g64(sb + 208), 2);
    free(sb);
    for (int i = 0; i < 4096; i++) free(e.cache[i]);
    if (reads) *reads = e.reads;
    if (eras_in_tree) *eras_in_tree = e.eras_in_tree;
    return e.err ? -e.err : (long)e.set;
}
// current era from the live superblock, or -errno
long x_era_current(int fd) {
    uint8_t *sb = 0;
    if (posix_memalign((void **)&sb, MB, MB)) return -ENOMEM;
    long r = pread(fd, sb, MB, 0) == MB && g64(sb + 8) == 0 && g64(sb + 32) == 2126579579ull ? (long)g32(sb + 184) : -EILSEQ;
    free(sb);
    return r;
}
