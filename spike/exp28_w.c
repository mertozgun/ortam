// exp28: guest-like writers. usage: exp28_w <seconds> <rate MiB/s> <iops> <threads per disk> <kinds> <region MiB> <dev>...
// One token bucket per device (1 s burst), the kind of device i is kinds[i % len]:
//  a 4 KiB random   b 1 MiB random   c 4 KiB-1 MiB   s 56 KiB straddling a 64 KiB granule boundary (3 granule edges)
//  l 4 KiB random at 300 op/s, whatever <iops> says   u 4 KiB random, one thread, no limit (QD1)   v the same, all threads (QD = threads)
//  q 1 MiB sequential   i idle (one 4 KiB write per second)   f buffered 64 KiB with fsync every 16
// Prints one JSON object: per device count, MiB/s, errors, p50/p99/p99.9/max latency, and every write over 100 ms
// with its start time (CLOCK_MONOTONIC seconds) so that pauses can be matched with it.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#define MiB (1ull << 20)
#define MAXD 64
#define MAXT 64
typedef unsigned long long ull;
static ull ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (ull)t.tv_sec * 1000000000ull + t.tv_nsec; }
static void nap(double s) { struct timespec t = { (time_t)s, (long)((s - (time_t)s) * 1e9) }; nanosleep(&t, 0); }
static ull xs(ull *s) { ull x = *s; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return *s = x; }
static int nd, nthr;
static double secs, rate, iops;
static ull region;
static char **devs, *kinds;
static volatile sig_atomic_t stopw = 0;
static void onsig(int s) { (void)s; stopw = 1; }
typedef struct { pthread_mutex_t mu; double btok, otok; ull last, seq; } bucket;
static bucket bk[MAXD];
static _Atomic ull hist[MAXD][512], cnt[MAXD], byt[MAXD], errs[MAXD], mx[MAXD];
static int ferr[MAXD];
typedef struct { ull s, e; int d; } slow;
static slow slows[4096];
static _Atomic int nslow;
static _Atomic ull over100, over500;
static int hb(ull us) { if (us < 8) return us; int e = 63 - __builtin_clzll(us), b = (e - 2) * 8 + ((us >> (e - 3)) & 7); return b > 511 ? 511 : b; }
static ull hv(int b) { return b < 8 ? (ull)b : (8ull + b % 8) << (b / 8 - 1); }
typedef struct { ull s; unsigned us, d; } lrec;
static FILE *logf;
static pthread_mutex_t logmu = PTHREAD_MUTEX_INITIALIZER;
static int take(int d, ull bytes, double cost) {
    bucket *b = &bk[d];
    while (!stopw) {
        pthread_mutex_lock(&b->mu);
        ull t = ns();
        double dt = (t - b->last) / 1e9, br = rate * MiB;
        b->last = t;
        b->btok += dt * br; if (b->btok > br) b->btok = br;
        b->otok += dt * iops; if (b->otok > iops) b->otok = iops;
        int ok = b->btok >= bytes && b->otok >= cost;
        if (ok) { b->btok -= bytes; b->otok -= cost; }
        pthread_mutex_unlock(&b->mu);
        if (ok) return 1;
        nap(0.0005);
    }
    return 0;
}
static void *writer(void *a) {
    int d = (int)(long)a >> 8, t = (int)(long)a & 255;
    char k = kinds[d % strlen(kinds)];
    int fd = open(devs[d], O_WRONLY | (k == 'f' ? 0 : O_DIRECT));
    void *b;
    if (fd < 0 || posix_memalign(&b, 4096, MiB)) { errs[d]++; ferr[d] = errno; return 0; }
    ull r = 1 + d * 1000003ull + t * 7919, i = 0;
    lrec nb[512];
    int nl = 0;
    for (ull j = 0; j < MiB; j += 8) *(ull *)((char *)b + j) = xs(&r);
    while (!stopw) {
        ull len = k == 'a' || k == 'i' || k == 'l' || k == 'u' || k == 'v' ? 4096 : k == 'b' || k == 'q' ? MiB : k == 's' ? 56 * 1024 : k == 'f' ? 65536 : 4096 * (1 + xs(&r) % 256), off;
        if (k == 'i') { if (t) break; nap(1); }
        else if (k == 'u') { if (t) break; }
        else if (k == 'v') {}
        else if (!take(d, len, k == 'l' ? iops / 300 : 1)) break;
        if (k == 's') off = (1 + xs(&r) % (region / 65536 - 2)) * 65536 - 28 * 1024;
        else if (k == 'q') { pthread_mutex_lock(&bk[d].mu); off = bk[d].seq; bk[d].seq += MiB; if (bk[d].seq + MiB > region) bk[d].seq = 0; pthread_mutex_unlock(&bk[d].mu); }
        else if (k == 'b') off = (xs(&r) % (region / MiB)) * MiB;
        else off = (xs(&r) % ((region - len) / 4096 + 1)) * 4096;
        for (ull p = 0; p < len; p += 4096) ((ull *)((char *)b + p))[0] = xs(&r);
        ull s = ns();
        ssize_t n = pwrite(fd, b, len, off);
        if (n == (ssize_t)len && k == 'f' && (++i % 16) == 0 && fsync(fd)) n = -1;
        ull e = ns() - s;
        if (n != (ssize_t)len) { if (!ferr[d]) ferr[d] = errno; errs[d]++; }
        cnt[d]++; byt[d] += len; hist[d][hb(e / 1000)]++;
        ull m = mx[d];
        while (e > m && !atomic_compare_exchange_weak(&mx[d], &m, e)) {}
        if (logf) { nb[nl++] = (lrec){ s, (unsigned)(e / 1000), (unsigned)d }; if (nl == 512) { pthread_mutex_lock(&logmu); fwrite(nb, sizeof *nb, nl, logf); pthread_mutex_unlock(&logmu); nl = 0; } }
        if (e > 100000000ull) over100++;
        if (e > 500000000ull) over500++;
        if (e > 100000000ull) { int x = atomic_fetch_add(&nslow, 1); if (x < 4096) slows[x] = (slow){ s, e, d }; }
    }
    if (logf && nl) { pthread_mutex_lock(&logmu); fwrite(nb, sizeof *nb, nl, logf); pthread_mutex_unlock(&logmu); }
    close(fd);
    return 0;
}
int main(int c, char **v) {
    if (c < 8) return 2;
    secs = atof(v[1]); rate = atof(v[2]); iops = atof(v[3]); nthr = atoi(v[4]); kinds = v[5]; region = strtoull(v[6], 0, 10) * MiB; devs = v + 7; nd = c - 7;
    if (getenv("X28LOG")) logf = fopen(getenv("X28LOG"), "w");
    struct sigaction sa = { 0 };
    sa.sa_handler = onsig;
    sigaction(SIGTERM, &sa, 0);
    sigaction(SIGINT, &sa, 0);
    static pthread_t th[MAXD * MAXT];
    int n = 0;
    ull t0 = ns();
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setstacksize(&at, 256 * 1024);
    for (int d = 0; d < nd; d++) { pthread_mutex_init(&bk[d].mu, 0); bk[d].last = t0; for (int k = 0; k < nthr; k++) pthread_create(&th[n++], &at, writer, (void *)(long)(d << 8 | k)); }
    while (!stopw && (ns() - t0) / 1e9 < secs) nap(0.02);
    stopw = 1;
    double el = (ns() - t0) / 1e9;
    for (int i = 0; i < n; i++) pthread_join(th[i], 0);
    if (logf) fclose(logf);
    printf("{\"elapsed_s\": %.2f, \"disks\": [", el);
    for (int d = 0; d < nd; d++) {
        ull acc = 0, p[4] = { 0 }, t = cnt[d];
        double q[3] = { 0.5, 0.99, 0.999 };
        int j = 0;
        for (int b = 0; b < 512 && t; b++) { acc += hist[d][b]; while (j < 3 && acc >= q[j] * t) p[j++] = hv(b); }
        printf("%s{\"kind\": \"%c\", \"n\": %llu, \"MiBs\": %.1f, \"iops\": %.0f, \"errors\": %llu, \"errno\": %d, \"p50_us\": %llu, \"p99_us\": %llu, \"p999_us\": %llu, \"max_ms\": %.1f}",
               d ? ", " : "", kinds[d % strlen(kinds)], t, byt[d] / el / MiB, t / el, errs[d] + 0ull, ferr[d], p[0], p[1], p[2], mx[d] / 1e6);
    }
    printf("], \"over100\": %llu, \"over500\": %llu, \"slow\": [", over100 + 0ull, over500 + 0ull);
    int s = nslow < 4096 ? nslow : 4096;
    for (int i = 0; i < s; i++) printf("%s[%.4f, %.1f, %d]", i ? ", " : "", slows[i].s / 1e9, slows[i].e / 1e6, slows[i].d);
    printf("]}\n");
    return 0;
}
