// exp43: the neighbours of a wipe. One thread per device: random 4 KiB O_DIRECT writes at a fixed rate (catching up when
// late, as fio's rate_iops does) and an fdatasync after every <sync_every> writes, as exp39's fio jobs. Every write and
// every fdatasync is logged with its CLOCK_MONOTONIC start and its latency, so any window can be cut out afterwards.
//   exp43_nb <seconds> <iops> <sync_every> <out> <dev>...
// SIGINT ends the run early (the log is still written). Without EXP43_STAGGER every thread keeps the same 5 ms grid, so all 40
// fdatasyncs fall in the same instant every 80 ms; with it, thread i's grid starts i * (80 ms / threads) later, so they are spread
// evenly over the 80 ms (catching up keeps each thread on its own grid).
// out: records of {u64 start_ns, u64 lat_ns, u64 kind} (kind 0 write, 1 fdatasync); a failed I/O ends the run with exit 1.
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/fs.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>
typedef unsigned long long ull;
typedef struct { ull t, lat, kind; } rec;
static ull ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (ull)t.tv_sec * 1000000000ull + t.tv_nsec; }
static ull t0, end, interval;
static int sync_every;
static _Atomic int failed;
static volatile sig_atomic_t stop;
static void on_int(int x) { (void)x; stop = 1; }
typedef struct { const char *dev; rec *r; ull n, cap; ull seed, off; } job;
static void add(job *j, ull t, ull lat, ull kind) {
    if (j->n == j->cap) { j->cap *= 2; j->r = realloc(j->r, j->cap * sizeof(rec)); if (!j->r) { failed = 1; return; } }
    j->r[j->n++] = (rec){ t, lat, kind };
}
static void *work(void *a) {
    job *j = a;
    int fd = open(j->dev, O_RDWR | O_DIRECT);
    ull size;
    void *b;
    if (fd < 0 || ioctl(fd, BLKGETSIZE64, &size) || posix_memalign(&b, 4096, 4096)) { failed = 1; return 0; }
    memset(b, 0x3c, 4096);
    ull blocks = size / 4096, r = j->seed | 1, k = 0;
    for (;;) {
        ull due = t0 + j->off + k * interval, now = ns();
        if (now >= end || failed || stop) break;
        if (due > now) { struct timespec s = { (time_t)((due - now) / 1000000000ull), (long)((due - now) % 1000000000ull) }; nanosleep(&s, 0); }
        r ^= r << 13; r ^= r >> 7; r ^= r << 17;
        ull s0 = ns();
        if (pwrite(fd, b, 4096, (off_t)((r % blocks) * 4096)) != 4096) { failed = 1; break; }
        ull s1 = ns();
        add(j, s0, s1 - s0, 0);
        k++;
        if (k % sync_every == 0) {
            if (fdatasync(fd)) { failed = 1; break; }
            ull s2 = ns();
            add(j, s1, s2 - s1, 1);
        }
    }
    close(fd);
    free(b);
    return 0;
}
int main(int c, char **v) {
    if (c < 6) return 2;
    double secs = atof(v[1]);
    interval = (ull)(1e9 / atof(v[2]));
    sync_every = atoi(v[3]);
    int n = c - 5;
    job *js = calloc(n, sizeof(job));
    pthread_t *th = calloc(n, sizeof(pthread_t));
    signal(SIGINT, on_int);
    t0 = ns() + 100000000ull;
    end = t0 + (ull)(secs * 1e9);
    int stagger = getenv("EXP43_STAGGER") && !strcmp(getenv("EXP43_STAGGER"), "1");
    for (int i = 0; i < n; i++) {
        js[i] = (job){ v[5 + i], malloc(65536 * sizeof(rec)), 0, 65536, 0x9e3779b97f4a7c15ull * (i + 1), stagger ? i * interval * sync_every / n : 0 };
        if (pthread_create(&th[i], 0, work, &js[i])) return 3;
    }
    for (int i = 0; i < n; i++) pthread_join(th[i], 0);
    FILE *f = fopen(v[4], "w");
    if (!f) return 4;
    ull total = 0;
    for (int i = 0; i < n; i++) { fwrite(js[i].r, sizeof(rec), js[i].n, f); total += js[i].n; }
    fclose(f);
    printf("{\"t0_ns\": %llu, \"end_ns\": %llu, \"records\": %llu, \"failed\": %d}\n", t0, end, total, failed + 0);
    return failed ? 1 : 0;
}
