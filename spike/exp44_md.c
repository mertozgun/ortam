// exp44: writes that overlap on an md RAID 1, as guests' writes reach a volume: <writers> threads write 4 KiB O_DIRECT, each with its
// own byte, to blocks drawn from the first <blocks> 4 KiB blocks, and <zeroers> threads zero 64 KiB ranges in the same blocks with
// BLKZEROOUT. With <overlap> 0 every thread has blocks of its own (thread i: blocks with block % threads == i), so nothing overlaps.
//   exp44_md <dev> <seconds> <writers> <zeroers> <blocks> <overlap 0|1>
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/fs.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>
typedef unsigned long long ull;
static int fd, writers, zeroers, overlap;
static ull blocks, end;
static _Atomic ull writes, zeroes, errs;
static ull ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (ull)t.tv_sec * 1000000000ull + t.tv_nsec; }
static ull pick(ull *r, int id) {
    *r ^= *r << 13; *r ^= *r >> 7; *r ^= *r << 17;
    int n = writers + zeroers;
    if (overlap) return *r % blocks;
    return (*r % (blocks / n)) * n + id;
}
static void *writer(void *a) {
    int id = (int)(long)a;
    void *b;
    if (posix_memalign(&b, 4096, 4096)) { errs++; return 0; }
    memset(b, 0x11 + id, 4096);
    ull r = 0x9e3779b97f4a7c15ull * (id + 1);
    while (ns() < end) {
        if (pwrite(fd, b, 4096, (off_t)(pick(&r, id) * 4096)) != 4096) { errs++; break; }
        writes++;
    }
    return 0;
}
static void *zeroer(void *a) {
    int id = (int)(long)a;
    ull r = 0x51ed27f1a2b3c4d5ull * (id + 1);
    while (ns() < end) {
        // 64 KiB at a block of this thread's (without overlap only its own blocks are hit: 1 block)
        ull blk = pick(&r, id);
        ull range[2] = { blk * 4096, overlap ? 65536 : 4096 };
        if (overlap && blk * 4096 + 65536 > blocks * 4096) range[0] = (blocks - 16) * 4096;
        if (ioctl(fd, BLKZEROOUT, range)) { errs++; break; }
        zeroes++;
    }
    return 0;
}
int main(int c, char **v) {
    if (c < 7) return 2;
    fd = open(v[1], O_RDWR | O_DIRECT);
    if (fd < 0) { perror("open"); return 3; }
    end = ns() + (ull)(atof(v[2]) * 1e9);
    writers = atoi(v[3]); zeroers = atoi(v[4]); blocks = strtoull(v[5], 0, 10); overlap = atoi(v[6]);
    pthread_t t[256];
    for (int i = 0; i < writers; i++) pthread_create(&t[i], 0, writer, (void *)(long)i);
    for (int i = 0; i < zeroers; i++) pthread_create(&t[writers + i], 0, zeroer, (void *)(long)(writers + i));
    for (int i = 0; i < writers + zeroers; i++) pthread_join(t[i], 0);
    if (fsync(fd)) errs++;
    printf("{\"writes\": %llu, \"zeroouts\": %llu, \"errors\": %llu}\n", writes + 0ull, zeroes + 0ull, errs + 0ull);
    return errs ? 1 : 0;
}
