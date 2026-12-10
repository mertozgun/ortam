// exp41: resumes the LVs a node holds suspended, by device-mapper uuid, without a shell, a child process, udev
// synchronisation or a memory allocation after start. Build: gcc -O2 -static. Lab code.
//   exp41_resume once  <table>        as ExecStopPost: everything in the table, until 300 ms passed with nothing left, at most 4 s
//   exp41_resume watch <table> <ms>   resident: what has been held for <ms>
// It touches only the devices the node has written into the table, never another suspended device of the same VG.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/dm-ioctl.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/file.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>
#include "exp41_held.h"

#define ONE (1 << 14)
static char one[ONE] __attribute__((aligned(16)));
static int ctl;
static struct held *tab;
static uint64_t ms(void) { struct timespec t; clock_gettime(CLOCK_BOOTTIME, &t); return t.tv_sec * 1000ull + t.tv_nsec / 1000000; }
static struct dm_ioctl *prep(const char *uuid, uint32_t flags) {
    memset(one, 0, sizeof(struct dm_ioctl));
    struct dm_ioctl *d = (void *)one;
    d->version[0] = 4;
    d->data_size = ONE;
    d->data_start = sizeof *d;
    d->flags = flags;
    strncpy(d->uuid, uuid, sizeof d->uuid - 1);
    return d;
}
// 1 suspended, 0 not (or the device does not exist), -1 not known: treated as suspended
static int suspended(const char *uuid) {
    struct dm_ioctl *o = prep(uuid, 0);
    if (ioctl(ctl, DM_DEV_STATUS, one) < 0) return errno == ENXIO ? 0 : -1;
    return !!(o->flags & DM_SUSPEND_FLAG);
}
static int resume(const char *uuid) {
    prep(uuid, 0);
    if (ioctl(ctl, DM_TABLE_CLEAR, one) < 0) return errno;  // a table that was loaded but not yet used must not become the live one
    struct dm_ioctl *d = prep(uuid, 0);
    d->event_nr = HELD_UDEV;
    return ioctl(ctl, DM_DEV_SUSPEND, one) < 0 ? errno : 0;
}
static uint64_t pause_ms;  // test only: between the claim and the resume
// Takes over what is held for `hold` ms or more and resumes it; also, in every later pass, when a suspend that was still
// under way ended late. The claim (BUSY) is kept until the resume has returned, so that no newer cut of this LV can begin
// in between; only then may the holder use the entry again.
static int pass(uint64_t hold) {
    int left = 0;
    for (int i = 0; i < HELD_N; i++) {
        uint64_t w = atomic_load(&tab[i].word), st = hstate(w), since = atomic_load(&tab[i].since), now = ms(), age = now > since ? now - since : 0;
        if (st == FREE || st == SETUP) continue;
        if (atomic_load(&tab[i].word) != w) { left++; continue; }
        if ((st == HELD || st == COPIED) && age < hold) { left++; continue; }
        if (st == GIVEN_UP && age < hold + 500) { left++; continue; }  // its holder resumes it
        uint64_t from = w;
        if (!atomic_compare_exchange_strong(&tab[i].word, &from, hword(w, BUSY))) { left++; continue; }
        uint64_t to = st == COPIED || st == TAKEN_COPIED ? TAKEN_COPIED : st == GIVEN_UP ? GIVEN_UP : TAKEN;  // BUSY (of a dead helper): TAKEN
        char uuid[80];
        memcpy(uuid, tab[i].uuid, sizeof uuid);
        uuid[79] = 0;
        if (pause_ms && (st == HELD || st == COPIED)) { struct timespec t = { pause_ms / 1000, pause_ms % 1000 * 1000000 }; nanosleep(&t, 0); }
        if (!strncmp(uuid, "LVM-", 4) && strlen(uuid) == 68 && suspended(uuid)) {
            int r = resume(uuid);
            char line[200];
            int l = snprintf(line, sizeof line, "exp41_resume %s state=%llu rc=%d\n", uuid, (unsigned long long)st, r);
            if (write(2, line, l) < 0) {}
            if (!r) atomic_store(&tab[i].resumed_ms, ms());
            if (r) { left++; to = st == BUSY ? TAKEN : st; }  // not resumed: the next pass does it again
        }
        from = hword(w, BUSY);
        atomic_compare_exchange_strong(&tab[i].word, &from, hword(w, to));
        if (to == TAKEN || to == TAKEN_COPIED) left += suspended(uuid) != 0;  // a suspend that was still under way
    }
    return left;
}
int main(int c, char **v) {
    if (c < 3) return 2;
    int oom = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);  // OOMScoreAdjust= of a unit is also its ExecStopPost's
    if (oom < 0 || write(oom, "-1000", 5) != 5) return 7;
    close(oom);
    if (mlockall(MCL_CURRENT | MCL_FUTURE) && write(2, "exp41_resume: mlockall failed\n", 30) < 0) {}  // not a reason to leave LVs suspended
    setpriority(PRIO_PROCESS, 0, -20);
    ctl = open("/dev/mapper/control", O_RDWR | O_CLOEXEC);
    if (ctl < 0) return 4;
    int tf = open(v[2], O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (tf < 0 || ftruncate(tf, sizeof(struct held) * HELD_N)) return 5;
    tab = mmap(0, sizeof(struct held) * HELD_N, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, tf, 0);
    if (tab == MAP_FAILED) return 6;
    for (size_t i = 0; i < ONE; i += 4096) one[i] = 1;  // the buffer is in memory before it is needed
    if (getenv("EXP41_PAUSE_MS")) pause_ms = strtoull(getenv("EXP41_PAUSE_MS"), 0, 10);
    int watch = !strcmp(v[1], "watch");
    // one helper at a time: whoever holds this lock may reclaim BUSY entries, because no live helper has them
    int lk = open("/run/exp41/helper.lock", O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (lk < 0) return 8;
    for (uint64_t t1 = ms(); flock(lk, LOCK_EX | LOCK_NB); ) {
        struct timespec n = { 0, 50000000 };
        if (!watch && ms() - t1 > 2000) return 9;
        nanosleep(&n, 0);
    }
    uint64_t hold = watch && c > 3 ? strtoull(v[3], 0, 10) : 0, t0 = ms();
    struct timespec nap = { 0, watch ? 100000000 : 20000000 };
    for (;;) {
        int left = pass(hold);
        if (!watch && !left && ms() - t0 > 300) return 0;
        if (!watch && ms() - t0 > 4000) return 1;
        nanosleep(&nap, 0);
    }
}
