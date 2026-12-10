// exp42: /init of the test guest (static). Mounts /dev/vda (ext4, /data preallocated), writes 4 KiB direct to a window of /data at a given
// rate from 8 threads, and appends to /log with fsync every 100 ms. Every 5 s it prints one line "@{json}" on the console.
// kernel command line: x.iops= x.win=<MiB of /data> x.mix=<0|1> x.seed=
// mix=1: 56 KiB writes straddling 64 KiB edges + 1 MiB sequential + the appender, at x.mibs MiB/s
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
typedef unsigned long long ull;
static ull ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (ull)t.tv_sec * 1000000000ull + t.tv_nsec; }
static void nap(double s) { struct timespec t = { (time_t)s, (long)((s - (time_t)s) * 1e9) }; nanosleep(&t, 0); }
static double iops, mibs;
static long win;
static int mix;
static ull seed;
static char cmdl[4096];
static double arg(const char *k, double d) { char *p = strstr(cmdl, k); return p ? atof(p + strlen(k)) : d; }
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
struct bucket { double tok; ull last; };
static struct bucket bA, bB;  // 4 KiB writers (and the 56 KiB ones of the mix); the 1 MiB writer of the mix
static _Atomic ull hist[512], errs, cnt, maxw, fs_n, fs_max, fs_errs;
static int hb(ull us) { if (us < 8) return us; int e = 63 - __builtin_clzll(us), b = (e - 2) * 8 + ((us >> (e - 3)) & 7); return b > 511 ? 511 : b; }
static ull hv(int b) { return b < 8 ? (ull)b : (8ull + b % 8) << (b / 8 - 1); }
static void take(struct bucket *k, double cost, double rate) {
    for (;;) {
        pthread_mutex_lock(&mu);
        ull t = ns();
        k->tok += (t - k->last) / 1e9 * rate;
        if (k->tok > rate) k->tok = rate;
        k->last = t;
        int ok = k->tok >= cost;
        if (ok) k->tok -= cost;
        pthread_mutex_unlock(&mu);
        if (ok) return;
        nap(0.0005);
    }
}
static ull xs(ull *s) { ull x = *s; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return *s = x; }
static void fill(char *b, size_t n, ull *r) {  // half of the blocks incompressible, half about 3x
    for (size_t o = 0; o < n; o += 4096) {
        size_t k = xs(r) & 1 ? 4096 : 1344;
        for (size_t x = 0; x < k; x += 8) *(ull *)(b + o + x) = xs(r);
        if (k < 4096) memset(b + o + k, 'a' + (xs(r) & 7), 4096 - k);
    }
}
static void rec(ull t0) {
    ull us = (ns() - t0) / 1000, m;
    hist[hb(us)]++;
    cnt++;
    m = maxw;
    while (us > m && !atomic_compare_exchange_weak(&maxw, &m, us)) {}
}
static void *writer(void *a) {
    int t = (int)(long)a;
    int fd = open("/mnt/data", O_WRONLY | O_DIRECT);
    void *b;
    if (fd < 0 || posix_memalign(&b, 4096, 1 << 20)) { errs++; return 0; }
    ull r = seed * 1000003 + t * 7919 + 1, seq = 0;
    for (;;) {
        size_t len = 4096;
        off_t off;
        if (mix && t < 2) { len = 56 * 1024; off = (1 + xs(&r) % (win * 16 - 2)) * 65536 - 28 * 1024; off &= ~4095ll; take(&bA, len / 1048576.0, mibs * 0.5); }
        else if (mix && t == 2) { len = 1 << 20; off = (seq++ % win) << 20; take(&bB, 1, mibs * 0.5); }
        else if (mix) { return 0; }
        else { off = (xs(&r) % (ull)(win * 256)) * 4096; take(&bA, 1, iops); }
        fill(b, len, &r);
        ull t0 = ns();
        if (pwrite(fd, b, len, off) != (ssize_t)len) { errs++; fprintf(stderr, "write %d\n", errno); nap(0.1); }
        rec(t0);
    }
    return 0;
}
static void *appender(void *a) {
    (void)a;
    int fd = open("/mnt/log", O_WRONLY | O_CREAT, 0644);
    char b[4096];
    ull r = seed + 77, o = 0;
    for (;;) {
        fill(b, sizeof b, &r);
        ull t0 = ns();
        if (pwrite(fd, b, sizeof b, o) != (ssize_t)sizeof b || fsync(fd)) { fs_errs++; }
        ull us = (ns() - t0) / 1000, m = fs_max;
        while (us > m && !atomic_compare_exchange_weak(&fs_max, &m, us)) {}
        fs_n++;
        o = (o + 4096) % (64 << 20);
        nap(0.1);
    }
    return 0;
}
int main(void) {
    mkdir("/proc", 0755); mkdir("/dev", 0755); mkdir("/mnt", 0755); mkdir("/sys", 0755);
    mount("proc", "/proc", "proc", 0, 0);
    mount("sysfs", "/sys", "sysfs", 0, 0);
    mount("devtmpfs", "/dev", "devtmpfs", 0, 0);
    int f = open("/proc/cmdline", O_RDONLY);
    if (f >= 0) { ssize_t n = read(f, cmdl, sizeof cmdl - 1); if (n > 0) cmdl[n] = 0; close(f); }
    freopen("/dev/console", "w", stdout);
    iops = arg("x.iops=", 300); win = (long)arg("x.win=", 1024); mix = (int)arg("x.mix=", 0); mibs = arg("x.mibs=", 100); seed = (ull)arg("x.seed=", 1);
    for (int i = 0; i < 100 && mount("/dev/vda", "/mnt", "ext4", 0, 0); i++) nap(0.1);
    bA.last = bB.last = ns();
    printf("@{\"up\": 1}\n");
    fflush(stdout);
    pthread_t t;
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setstacksize(&at, 256 * 1024);
    for (long k = 0; k < 8; k++) pthread_create(&t, &at, writer, (void *)k);
    pthread_create(&t, &at, appender, 0);
    for (;;) {
        nap(5);
        ull n = atomic_exchange(&cnt, 0), h[512], acc = 0, p[3] = { 0 };
        for (int i = 0; i < 512; i++) h[i] = atomic_exchange(&hist[i], 0);
        double q[3] = { 0.5, 0.99, 0.999 };
        for (int i = 0, j = 0; i < 512 && n; i++) { acc += h[i]; while (j < 3 && acc >= q[j] * n) p[j++] = hv(i); }
        printf("@{\"n\": %llu, \"err\": %llu, \"p50_us\": %llu, \"p99_us\": %llu, \"p999_us\": %llu, \"max_ms\": %.1f, \"fs_n\": %llu, \"fs_max_ms\": %.1f, \"fs_err\": %llu}\n", n, errs + 0ull, p[0], p[1], p[2], atomic_exchange(&maxw, 0) / 1e3, atomic_exchange(&fs_n, 0), atomic_exchange(&fs_max, 0) / 1e3, fs_errs + 0ull);
        fflush(stdout);
    }
}
