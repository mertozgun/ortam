// exp28: helpers for the pre-copy harness, loaded with ctypes: device-mapper ioctls (exp28_dm.h), granule copy, hashing.
#include "exp28_dm.h"
#include "exp28_era.h"
#include <pthread.h>
#include <stdatomic.h>
#include <sys/prctl.h>
#include <time.h>

typedef unsigned long long ull;
static ull ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (ull)t.tv_sec * 1000000000ull + t.tv_nsec; }

typedef struct {
    int src, dst;
    const uint64_t *off, *len;  // extents in bytes
    uint64_t n;
    uint64_t base_dst;
    _Atomic uint64_t next, done;
    _Atomic int err;
    double rate;  // bytes/s, 0 = none
    ull t0, deadline;
} cjob;
#define STEP (256 * 1024)
static void *cworker(void *a) {
    cjob *j = a;
    void *b;
    if (posix_memalign(&b, 4096, STEP)) { j->err = ENOMEM; return 0; }
    for (;;) {
        uint64_t i = atomic_fetch_add(&j->next, 1);
        if (i >= j->n || j->err) break;
        if (j->deadline && ns() > j->deadline) { j->err = ETIMEDOUT; break; }
        if (j->rate > 0) {
            double due = j->done / j->rate, el = (ns() - j->t0) / 1e9;
            if (due > el) { struct timespec t = { (time_t)(due - el), (long)((due - el - (time_t)(due - el)) * 1e9) }; nanosleep(&t, 0); }
        }
        for (uint64_t o = 0; o < j->len[i]; o += STEP) {
            uint64_t l = j->len[i] - o < STEP ? j->len[i] - o : STEP;
            if (j->deadline && ns() > j->deadline) { j->err = ETIMEDOUT; break; }
            if (pread(j->src, b, l, j->off[i] + o) != (ssize_t)l || pwrite(j->dst, b, l, j->off[i] + o) != (ssize_t)l) { j->err = errno ? errno : EIO; break; }
            j->done += l;
        }
    }
    free(b);
    return 0;
}
// Copies the extents (same offsets in both) with `threads` O_DIRECT workers. Returns 0 or errno.
int x_copy_dl(int src, int dst, const uint64_t *off, const uint64_t *len, uint64_t n, int threads, double rate, double limit_s) {
    cjob j = { .src = src, .dst = dst, .off = off, .len = len, .n = n, .rate = rate, .t0 = ns() };
    j.deadline = limit_s > 0 ? j.t0 + (ull)(limit_s * 1e9) : 0;
    pthread_t th[64];
    if (threads > 64) threads = 64;
    if ((uint64_t)threads > n) threads = n ? n : 1;
    int started = 0;
    for (int i = 0; i < threads; i++) if (!pthread_create(&th[started], 0, cworker, &j)) started++;
    for (int i = 0; i < started; i++) pthread_join(th[i], 0);
    if (!started && n) return EAGAIN;
    return j.err;
}
int x_copy(int src, int dst, const uint64_t *off, const uint64_t *len, uint64_t n, int threads, double rate) {
    return x_copy_dl(src, dst, off, len, n, threads, rate, 0);
}
typedef struct { int fd; uint64_t size, gran; uint64_t *out; _Atomic uint64_t next; _Atomic int err; } hjob;
static void *hworker(void *a) {
    hjob *j = a;
    const uint64_t big = 1 << 20;
    void *b;
    if (posix_memalign(&b, 4096, big)) { j->err = ENOMEM; return 0; }
    for (;;) {
        uint64_t o = atomic_fetch_add(&j->next, big);
        if (o >= j->size || j->err) break;
        uint64_t l = j->size - o < big ? j->size - o : big;
        if (pread(j->fd, b, l, o) != (ssize_t)l) { j->err = errno ? errno : EIO; break; }
        for (uint64_t g = 0; g < l; g += j->gran) {
            uint64_t h = 0x9E3779B97F4A7C15ull, e = g + j->gran < l ? g + j->gran : l;
            for (uint64_t k = g; k < e; k += 8) { h ^= *(uint64_t *)((char *)b + k); h *= 0xff51afd7ed558ccdull; h ^= h >> 32; }
            j->out[(o + g) / j->gran] = h;
        }
    }
    free(b);
    return 0;
}
// Ends an interval: everything in the live and in the other generation is moved (atomically, word by word) into since;
// what was in the live generation also goes to out. Returns the number of bits in out. Nothing is ever only cleared.
long x_take(uint64_t *live, uint64_t *other, uint64_t *since, uint64_t *out, uint64_t words, int out_is_since) {
    long n = 0;
    for (uint64_t i = 0; i < words; i++) {
        uint64_t v = __atomic_load_n(&live[i], __ATOMIC_SEQ_CST) | __atomic_load_n(&other[i], __ATOMIC_SEQ_CST);
        uint64_t s = __atomic_or_fetch(&since[i], v, __ATOMIC_SEQ_CST);
        uint64_t got = __atomic_exchange_n(&live[i], 0, __ATOMIC_SEQ_CST) | __atomic_exchange_n(&other[i], 0, __ATOMIC_SEQ_CST);
        if (got & ~v) { s = __atomic_or_fetch(&since[i], got, __ATOMIC_SEQ_CST); v |= got; }
        out[i] = out_is_since ? s : v;
        n += __builtin_popcountll(out[i]);
    }
    return n;
}
void x_gen(uint64_t *p, uint64_t v) { __atomic_store_n(p, v, __ATOMIC_SEQ_CST); }
// One 64-bit hash per granule of the device, O_DIRECT fd.
int x_hash(int fd, uint64_t size, uint64_t gran, uint64_t *out, int threads) {
    hjob j = { .fd = fd, .size = size, .gran = gran, .out = out };
    pthread_t th[64];
    int started = 0;
    for (int i = 0; i < threads; i++) if (!pthread_create(&th[started], 0, hworker, &j)) started++;
    for (int i = 0; i < started; i++) pthread_join(th[i], 0);
    return started ? j.err : EAGAIN;
}

