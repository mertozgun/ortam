// exp43: the node's wipe as unit C's wipe.rs does it, with the read-back's rate and queue depth as knobs. Lab code.
//   exp43_wipe fill <dev> <granules> <seed>   random data into the even 64 KiB granules (direct, 16 threads, fsync): exp39's fill
//   exp43_wipe wipe <dev> <MB/s|0> <depth> <discard 0|1> <readback 0|1> [discard piece MiB (1024)] [ms between discard pieces (0)]
//   <discard> 2: zeros written instead, in 1 MiB O_DIRECT pieces paced to the 7th argument's MB/s (wipe.rs's fallback), then fsync
//     BLKDISCARD of the whole device in pieces (1 GiB, back to back, as wipe.rs), fsync, then all of it read back in 1 MiB O_DIRECT reads by <depth>
//     threads (each keeps one read in flight), paced to <MB/s> (0: not paced); each buffer is filled with 0xa5 before its
//     read; a short or failed read is an error. Prints CLOCK_MONOTONIC times of each phase.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>
typedef unsigned long long ull;
#define G 65536ull
#define PIECE (1ull << 20)
#define DPIECE (1ull << 30)
static ull ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (ull)t.tv_sec * 1000000000ull + t.tv_nsec; }
static int fd, rate;
static ull n, seed, size;
static _Atomic ull next, done_bytes, nonzero, errs, t0;
static void *fill(void *a) {
    (void)a;
    void *b;
    if (posix_memalign(&b, 4096, G)) { errs++; return 0; }
    for (;;) {
        ull i = atomic_fetch_add(&next, 1);
        if (i >= n || errs) break;
        ull r = seed * 2654435761ull + i + 1;
        for (ull k = 0; k < G; k += 8) { r ^= r << 13; r ^= r >> 7; r ^= r << 17; ((ull *)b)[k / 8] = r | 1; }
        if (pwrite(fd, b, G, (off_t)(i * 2 * G)) != (ssize_t)G) { errs++; break; }
    }
    free(b);
    return 0;
}
static void *readback(void *a) {
    (void)a;
    void *b;
    if (posix_memalign(&b, 4096, PIECE)) { errs++; return 0; }
    ull pieces = (size + PIECE - 1) / PIECE;
    for (;;) {
        ull i = atomic_fetch_add(&next, 1);
        if (i >= pieces || errs) break;
        ull off = i * PIECE, len = size - off < PIECE ? size - off : PIECE;
        memset(b, 0xa5, len);
        if (pread(fd, b, len, (off_t)off) != (ssize_t)len) { errs++; fprintf(stderr, "short or failed read at %llu: %d\n", off, errno); break; }
        ull bad = 0;
        for (ull k = 0; k < len; k += 8) if (((ull *)b)[k / 8]) for (int x = 0; x < 8; x++) bad += ((unsigned char *)b)[k + x] != 0;
        nonzero += bad;
        ull d = atomic_fetch_add(&done_bytes, len) + len;
        if (rate > 0) {
            double due = d / (rate * 1e6), el = (ns() - t0) / 1e9;
            if (due > el) { struct timespec t = { (time_t)(due - el), (long)((due - el - (time_t)(due - el)) * 1e9) }; nanosleep(&t, 0); }
        }
    }
    free(b);
    return 0;
}
int main(int c, char **v) {
    if (c < 5) return 2;
    fd = open(v[2], O_RDWR | O_DIRECT);
    if (fd < 0 || ioctl(fd, BLKGETSIZE64, &size)) { perror("open"); return 3; }
    pthread_t t[64];
    if (!strcmp(v[1], "fill")) {
        n = strtoull(v[3], 0, 10);
        seed = strtoull(v[4], 0, 10);
        ull a = ns();
        for (int i = 0; i < 16; i++) if (pthread_create(&t[i], 0, fill, 0)) return 6;
        for (int i = 0; i < 16; i++) pthread_join(t[i], 0);
        if (fsync(fd)) errs++;
        printf("{\"granules\": %llu, \"bytes\": %llu, \"errors\": %llu, \"seconds\": %.2f}\n", n, n * G, errs + 0ull, (ns() - a) / 1e9);
        return errs ? 1 : 0;
    }
    if (c < 7) return 2;
    rate = atoi(v[3]);
    int depth = atoi(v[4]), dis = atoi(v[5]), rb = atoi(v[6]);
    ull dpiece = c > 7 && dis == 1 ? strtoull(v[7], 0, 10) << 20 : DPIECE, gap_ms = c > 8 ? strtoull(v[8], 0, 10) : 0;
    ull ts = ns(), td = ts, tf = ts, te;
    if (dis == 2) {
        int wrate = atoi(v[7]);
        void *z;
        if (posix_memalign(&z, 4096, PIECE)) return 4;
        memset(z, 0, PIECE);
        for (ull off = 0, done = 0; off < size; off += PIECE) {
            ull len = size - off < PIECE ? size - off : PIECE;
            if (pwrite(fd, z, len, (off_t)off) != (ssize_t)len) { perror("zeros"); return 9; }
            done += len;
            double due = done / (wrate * 1e6), el = (ns() - ts) / 1e9;
            if (wrate > 0 && due > el) { struct timespec s = { (time_t)(due - el), (long)((due - el - (time_t)(due - el)) * 1e9) }; nanosleep(&s, 0); }
        }
        td = ns();
        if (fsync(fd)) { perror("fsync"); return 8; }
        tf = ns();
        dpiece = DPIECE;
        gap_ms = 0;
    } else if (dis) {
        for (ull off = 0; off < size; off += dpiece) {
            ull r[2] = { off, size - off < dpiece ? size - off : dpiece };
            if (off && gap_ms) { struct timespec g = { (time_t)(gap_ms / 1000), (long)(gap_ms % 1000) * 1000000 }; nanosleep(&g, 0); }
            if (ioctl(fd, BLKDISCARD, r)) { perror("discard"); return 7; }
        }
        td = ns();
        if (fsync(fd)) { perror("fsync"); return 8; }
        tf = ns();
    }
    if (rb) {
        t0 = ns();
        for (int i = 0; i < depth; i++) if (pthread_create(&t[i], 0, readback, 0)) return 6;
        for (int i = 0; i < depth; i++) pthread_join(t[i], 0);
    }
    te = ns();
    printf("{\"start_ns\": %llu, \"discarded_ns\": %llu, \"flushed_ns\": %llu, \"end_ns\": %llu, \"discard_s\": %.3f, \"flush_s\": %.3f, \"readback_s\": %.2f, \"wipe_s\": %.2f, "
           "\"bytes_read\": %llu, \"nonzero_bytes\": %llu, \"errors\": %llu, \"rate_mbps\": %d, \"depth\": %d, \"discard_piece_mib\": %llu, \"discard_gap_ms\": %llu}\n",
           ts, td, tf, te, (td - ts) / 1e9, (tf - td) / 1e9, (te - tf) / 1e9, (te - ts) / 1e9, done_bytes + 0ull, nonzero + 0ull, errs + 0ull, rate, depth, dpiece >> 20, gap_ms);
    return errs ? 1 : 0;
}
