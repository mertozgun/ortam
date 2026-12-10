// exp39: the read-back of a wiped thick volume, for the gate G3. The volume is cut into 64 KiB granules; the even ones
// (disjoint, so N granules are N separate ranges) are the written ones. Lab code. Build: gcc -O2 -pthread.
//   exp39_wipe fill  <dev> <granules> <seed>             random data into the even granules (direct)
//   exp39_wipe check <dev> <granules> <MB/s> <threads>   reads the even granules, counts bytes that are not zero;
//                                                        a short or failed read is an error, not a clean result
//   exp39_wipe plant <dev> <granule> <byte>              one non-zero byte at the end of a granule (direct, fsync)
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
typedef unsigned long long ull;
#define G 65536ull
static ull ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (ull)t.tv_sec * 1000000000ull + t.tv_nsec; }
static int fd, rate;
static ull n, seed;
static _Atomic ull next, done_bytes, nonzero, errs, t0;
static int writing;
static void *work(void *a) {
    (void)a;
    void *b;
    if (posix_memalign(&b, 4096, G)) { errs++; return 0; }
    for (;;) {
        ull i = atomic_fetch_add(&next, 1);
        if (i >= n || errs) break;
        off_t off = (off_t)(i * 2 * G);
        if (writing) {
            ull r = seed * 2654435761ull + i + 1;
            for (ull k = 0; k < G; k += 8) { r ^= r << 13; r ^= r >> 7; r ^= r << 17; ((ull *)b)[k / 8] = r | 1; }
            if (pwrite(fd, b, G, off) != (ssize_t)G) { errs++; break; }
        } else {
            if (pread(fd, b, G, off) != (ssize_t)G) { errs++; fprintf(stderr, "short or failed read at %lld: %d\n", (long long)off, errno); break; }
            ull bad = 0;
            for (ull k = 0; k < G; k += 8) if (((ull *)b)[k / 8]) for (int x = 0; x < 8; x++) bad += ((unsigned char *)b)[k + x] != 0;
            nonzero += bad;
            done_bytes += G;
            if (rate > 0) {
                double due = done_bytes / (rate * 1e6), el = (ns() - t0) / 1e9;
                if (due > el) { struct timespec t = { (time_t)(due - el), (long)((due - el - (time_t)(due - el)) * 1e9) }; nanosleep(&t, 0); }
            }
        }
    }
    free(b);
    return 0;
}
int main(int c, char **v) {
    if (c < 4) return 2;
    fd = open(v[2], (strcmp(v[1], "check") ? O_RDWR : O_RDONLY) | O_DIRECT);
    if (fd < 0) { perror("open"); return 3; }
    if (!strcmp(v[1], "plant")) {
        ull g = strtoull(v[3], 0, 10);
        void *b;
        if (posix_memalign(&b, 4096, 4096)) return 4;
        memset(b, 0, 4096);
        ((unsigned char *)b)[4095] = strtoul(v[4], 0, 10);  // last byte of the last 4 KiB block of the granule
        if (pwrite(fd, b, 4096, (off_t)(g * 2 * G + G - 4096)) != 4096 || fsync(fd)) return 5;
        return 0;
    }
    n = strtoull(v[3], 0, 10);
    writing = !strcmp(v[1], "fill");
    if (writing) seed = strtoull(v[4], 0, 10);
    else rate = atoi(v[4]);
    int th = writing ? 16 : atoi(v[5]);
    pthread_t t[64];
    t0 = ns();
    for (int i = 0; i < th; i++) if (pthread_create(&t[i], 0, work, 0)) return 6;
    for (int i = 0; i < th; i++) pthread_join(t[i], 0);
    if (writing && fsync(fd)) errs++;
    double s = (ns() - t0) / 1e9;
    printf("{\"granules\": %llu, \"bytes\": %llu, \"nonzero_bytes\": %llu, \"errors\": %llu, \"seconds\": %.2f}\n", n, writing ? n * G : done_bytes + 0ull, nonzero + 0ull, errs + 0ull, s);
    return errs ? 1 : 0;
}
