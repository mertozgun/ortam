// exp41: measures how long writes to a volume hang. mlocked, real-time, OOM-protected by its caller. Lab code.
//   exp41_pulse <device> <offset MiB> <dm uuid> <stuck MiB or -1> <out file> [<stuck writes>]
// Every 5 ms a 4 KiB O_DIRECT write at <offset MiB>; every 2 ms (another thread) whether the device with <dm uuid> is suspended.
// With a stuck offset, so many threads keep one write each outstanding there (writes stuck below the volume).
// Until SIGTERM; then one JSON line to <out file>: longest write, writes over 100 ms with CLOCK_BOOTTIME start, suspend
// intervals seen, errors. Build: gcc -O2 -pthread.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/dm-ioctl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
static volatile sig_atomic_t stopw;
static void onsig(int s) { (void)s; stopw = 1; }
static uint64_t us(void) { struct timespec t; clock_gettime(CLOCK_BOOTTIME, &t); return t.tv_sec * 1000000ull + t.tv_nsec / 1000; }
static const char *uuid;
static const char *dev;
static long stuck;
static struct { uint64_t a, b; } iv[4096], sl[4096];
static int niv, nsl;
static void *poller(void *x) {
    (void)x;
    int ctl = open("/dev/mapper/control", O_RDWR | O_CLOEXEC);
    uint64_t from = 0;
    while (!stopw) {
        _Alignas(16) char b[16384];
        memset(b, 0, sizeof(struct dm_ioctl));
        struct dm_ioctl *d = (void *)b;
        d->version[0] = 4; d->data_size = sizeof b; d->data_start = sizeof *d;
        strncpy(d->uuid, uuid, sizeof d->uuid - 1);
        if (ioctl(ctl, DM_DEV_STATUS, b) < 0) { usleep(2000); continue; }  // not known: the state before stays
        int s = !!(d->flags & DM_SUSPEND_FLAG);
        if (s && !from) from = us();
        if (!s && from) { if (niv < 4096) { iv[niv].a = from; iv[niv++].b = us(); } from = 0; }
        usleep(2000);
    }
    if (from && niv < 4096) { iv[niv].a = from; iv[niv++].b = us(); }
    return 0;
}
static void *stuckw(void *x) {
    (void)x;
    void *b;
    if (posix_memalign(&b, 4096, 4096)) return 0;
    int fd = open(dev, O_WRONLY | O_DIRECT);
    while (!stopw) { if (pwrite(fd, b, 4096, (off_t)stuck << 20) < 0) usleep(100000); }
    return 0;
}
int main(int c, char **v) {
    if (c < 6) return 2;
    dev = v[1]; uuid = v[3]; stuck = atol(v[4]);
    off_t off = (off_t)atol(v[2]) << 20;
    mlockall(MCL_CURRENT | MCL_FUTURE);
    struct sched_param sp = { .sched_priority = 10 };
    sched_setscheduler(0, SCHED_FIFO, &sp);
    struct sigaction sa = { .sa_handler = onsig };
    sigaction(SIGTERM, &sa, 0);
    int fd = open(dev, O_WRONLY | O_DIRECT);
    FILE *f = fopen(v[5], "w");
    void *b;
    if (fd < 0 || !f || posix_memalign(&b, 4096, 4096)) return 3;
    memset(b, 7, 4096);
    pthread_t t;
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setstacksize(&at, 256 * 1024);  // locked in memory
    if (pthread_create(&t, &at, poller, 0)) return 4;
    for (int i = 0; stuck >= 0 && i < (c > 6 ? atoi(v[6]) : 1); i++) { pthread_t s; if (pthread_create(&s, &at, stuckw, 0)) return 5; }
    uint64_t worst = 0, n = 0, errs = 0;
    fprintf(f, "READY\n");
    fflush(f);
    while (!stopw) {
        uint64_t t0 = us();
        if (pwrite(fd, b, 4096, off) != 4096) errs++;
        uint64_t d = us() - t0;
        n++;
        if (d > worst) worst = d;
        if (d > 100000 && nsl < 4096) { sl[nsl].a = t0; sl[nsl++].b = t0 + d; }
        usleep(5000);
    }
    pthread_join(t, 0);
    fprintf(f, "{\"writes\": %llu, \"errors\": %llu, \"worst_ms\": %.1f, \"slow\": [", (unsigned long long)n, (unsigned long long)errs, worst / 1e3);
    for (int i = 0; i < nsl; i++) fprintf(f, "%s[%.1f, %.1f]", i ? ", " : "", sl[i].a / 1e3, (sl[i].b - sl[i].a) / 1e3);
    fprintf(f, "], \"suspended\": [");
    for (int i = 0; i < niv; i++) fprintf(f, "%s[%.1f, %.1f]", i ? ", " : "", iv[i].a / 1e3, (iv[i].b - iv[i].a) / 1e3);
    fprintf(f, "]}\n");
    fclose(f);
    _exit(0);  // a thread may still be stuck in a write
}
