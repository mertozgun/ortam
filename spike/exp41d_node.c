// exp41 way D: stand-in for the node. No table, no watchdog, no resume code for others' suspends: it knows only its own cuts.
// After a hold the device must still be suspended; if it is not, somebody (exp41d_poll.c) resumed it: the save is refused. Lab code.
//   exp41d_node <dm uuid> <staging device> <D-read device> [<second dm uuid>]   commands in /run/exp41/cmd, one word, "<word>@2" = the second device
//   good       suspend, 50 ms, resume          hold      holder never returns (user space)
//   late       holds 4.5 s                     race      holds 2.5 s               long       holds 0.6 s
//   holdD      a D-state read of <D-read device> while suspended
//   holdDs, copyDs   as holdD and copyDr, with 400 ms between the suspend and the read (copyDs: deadline 300 ms)
//   copyD      copy thread in D state in a write to <staging device>, holder's own deadline 0.5 s     copyDr   the same with a read
//   legit<N>   N cuts of 250 ms, 100 ms apart   rounds<N>  N times 12 cuts of 200 ms, 100 ms apart   loop<N>  N cuts of 50 ms, 1 s apart
// Two cuts of a device are at least 100 ms apart, one at a time per device, and a cut that took more than 700 ms is refused.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/dm-ioctl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static const char *uuid1, *uuid2, *staging, *dread;
static __thread const char *uuid;
static pthread_mutex_t cuts[2] = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER };  // one cut of a device at a time, until its holder has returned
static _Atomic int next_id;
static _Atomic uint64_t ended[2];  // when the last cut of the device ended
#define COOLDOWN_MS 100
#define CUT_MAX_MS 700  // a cut that took longer than this is refused (the poller acts after 1 s of suspension)
static int ctl, evfd, rdmode;
static _Atomic int quarantined;
static uint64_t ms(void) { struct timespec t; clock_gettime(CLOCK_BOOTTIME, &t); return t.tv_sec * 1000ull + t.tv_nsec / 1000000; }
static void ev(const char *w, int n) {
    char b[96];
    int l = snprintf(b, sizeof b, "%llu %s %d\n", (unsigned long long)ms(), w, n);
    if (write(evfd, b, l) < 0) {}
}
static int dm(unsigned long cmd, uint32_t flags) {
    _Alignas(16) char b[sizeof(struct dm_ioctl)];
    memset(b, 0, sizeof b);
    struct dm_ioctl *d = (void *)b;
    d->version[0] = 4;
    d->data_size = sizeof b;
    d->data_start = sizeof *d;
    d->flags = flags;
    strncpy(d->uuid, uuid, sizeof d->uuid - 1);
    int r = ioctl(ctl, cmd, b) < 0 ? -errno : 0;
    if (!r && cmd == DM_DEV_STATUS) return !!(d->flags & DM_SUSPEND_FLAG);
    return r;
}
static int suspended(void) { return dm(DM_DEV_STATUS, 0); }  // 1, 0, or -errno: only 1 means "still suspended"
static int resume(void) { return dm(DM_DEV_SUSPEND, 0); }
static void nothing(int s) { (void)s; }
static int suspend(int limit) {  // undone by the kernel when the signal comes (drain limit)
    struct sigevent se = { .sigev_notify = SIGEV_THREAD_ID, .sigev_signo = SIGUSR1 };
    se._sigev_un._tid = syscall(SYS_gettid);
    timer_t t;
    if (timer_create(CLOCK_MONOTONIC, &se, &t)) return -errno;
    struct itimerspec it = { { 0, 100000000 }, { limit / 1000, limit % 1000 * 1000000 } };
    timer_settime(t, 0, &it, NULL);
    int r = dm(DM_DEV_SUSPEND, DM_SUSPEND_FLAG | DM_SKIP_LOCKFS_FLAG);
    timer_delete(t);
    return r;
}
static void doze(long m) { struct timespec t = { m / 1000, m % 1000 * 1000000 }; while (nanosleep(&t, &t)) {} }

struct job { _Atomic int refs; pthread_mutex_t m; pthread_cond_t c; int done, ok; };
static pthread_mutex_t qm = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t qc = PTHREAD_COND_INITIALIZER;
static struct job *queued;
static void put(struct job *j) { if (atomic_fetch_sub(&j->refs, 1) == 1) free(j); }
static void *copier(void *a) {
    (void)a;
    void *b;
    if (posix_memalign(&b, 4096, 4096)) return 0;
    memset(b, 1, 4096);
    int fd = open(staging, O_WRONLY | O_DIRECT), rfd = open(dread, O_RDONLY | O_DIRECT);
    if (fd < 0 || rfd < 0) { ev("copy_open_failed", errno); exit(6); }
    for (;;) {
        pthread_mutex_lock(&qm);
        while (!queued) pthread_cond_wait(&qc, &qm);
        struct job *j = queued;
        queued = NULL;
        pthread_mutex_unlock(&qm);
        ev("copy_started", 0);
        int n = rdmode ? pread(rfd, b, 4096, 0) == 4096 : pwrite(fd, b, 4096, 0) == 4096;
        quarantined = 0;
        pthread_mutex_lock(&j->m);
        j->done = 1;
        j->ok = n;
        pthread_cond_broadcast(&j->c);
        pthread_mutex_unlock(&j->m);
        ev("copy_returned_ok", n);
        put(j);
    }
    return 0;
}
static int copy_with_deadline(int limit_ms) {
    struct job *j = calloc(1, sizeof *j);
    pthread_condattr_t ca;
    pthread_condattr_init(&ca);
    pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
    pthread_mutex_init(&j->m, 0);
    pthread_cond_init(&j->c, &ca);
    j->refs = 2;
    quarantined = 1;
    pthread_mutex_lock(&qm);
    queued = j;
    pthread_cond_signal(&qc);
    pthread_mutex_unlock(&qm);
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    t.tv_nsec += limit_ms * 1000000l;
    t.tv_sec += t.tv_nsec / 1000000000;
    t.tv_nsec %= 1000000000;
    pthread_mutex_lock(&j->m);
    while (!j->done && pthread_cond_timedwait(&j->c, &j->m, &t) == 0) {}
    int done = j->done && j->ok;
    pthread_mutex_unlock(&j->m);
    put(j);
    return done;
}
static void cooldown(int k) {
    uint64_t e = ended[k], n = ms();
    if (e && n < e + COOLDOWN_MS) doze(e + COOLDOWN_MS - n);
}
static void cut(const char *w, int dev) {
    int ok = 1, id = ++next_id;
    if (quarantined) { ev("refused_quarantine", 0); return; }
    cooldown(dev);
    if (suspended() != 0) { ev("refused_already_suspended", id); return; }  // the kernel says 0 for a suspend of a suspended device: it would not be ours
    ev("suspend_try", id);
    uint64_t t0 = ms();
    int r = suspend(1000);
    if (r) { ev("suspend_failed", -r); return; }
    ev("suspended", id);
    if (!strcmp(w, "good")) doze(50);
    else if (!strcmp(w, "long")) doze(600);
    else if (!strcmp(w, "hold")) for (;;) pause();
    else if (!strcmp(w, "late")) doze(4500);
    else if (!strcmp(w, "race")) doze(2500);
    else if (!strcmp(w, "holdD")) {
        void *b;
        int fd = open(dread, O_RDONLY | O_DIRECT);
        if (fd < 0 || posix_memalign(&b, 4096, 4096) || pread(fd, b, 4096, 0) != 4096) ev("dread_failed", errno);
    } else if (!strcmp(w, "holdDs")) {
        doze(400);  // the harness stalls the drive in this window
        void *b;
        int fd = open(dread, O_RDONLY | O_DIRECT);
        if (fd < 0 || posix_memalign(&b, 4096, 4096) || pread(fd, b, 4096, 0) != 4096) ev("dread_failed", errno);
    } else if (!strncmp(w, "copyD", 5)) {
        if (w[5] == 's') doze(400);  // the harness stalls the drive in this window
        rdmode = w[5] != 0;
        ok = copy_with_deadline(w[5] == 's' ? 300 : 500);
    }
    uint64_t took = ms() - t0;
    int still = suspended();
    ev(still != 1 ? "refused_resumed_by_somebody" : !ok ? "refused_deadline" : took > CUT_MAX_MS ? "refused_too_long" : "publishable", id);
    ev("resumed", -resume());
    ended[dev] = ms();
}
// many cuts in a row; the events carry how many were refused because somebody had resumed
static void many(int n, int per, int hold_ms, int gap_ms, int dev) {
    int refused = 0, failed = 0, cuts = 0, longest = 0;
    for (int i = 0; i < n; i++)
        for (int k = 0; k < per; k++) {
            cooldown(dev);
            if (suspend(1000)) { failed++; doze(gap_ms); continue; }
            uint64_t t0 = ms();
            doze(hold_ms);
            refused += suspended() != 1;
            resume();
            ended[dev] = ms();
            cuts++;
            if ((int)(ms() - t0) > longest) longest = ms() - t0;
            doze(gap_ms);
        }
    ev("many_cuts", cuts);
    ev("many_refused", refused);
    ev("many_suspend_failed", failed);
    ev("many_longest_ms", longest);
    ev("many_done", 1);
}
static void *holder(void *a) {
    char *w = a;
    uuid = uuid1;
    char *at = strchr(w, '@');
    if (at) { *at = 0; uuid = uuid2; }
    int n = 0, dev = at ? 1 : 0;
    pthread_mutex_lock(&cuts[dev]);
    if (sscanf(w, "legit%d", &n) == 1) many(n, 1, 250, 100, dev);
    else if (sscanf(w, "rounds%d", &n) == 1) many(n, 12, 200, 100, dev);
    else if (sscanf(w, "loop%d", &n) == 1) many(n, 1, 50, 1000, dev);
    else cut(w, dev);
    pthread_mutex_unlock(&cuts[dev]);
    free(w);
    return 0;
}
int main(int c, char **v) {
    if (c < 4) return 2;
    uuid1 = v[1];
    staging = v[2];
    dread = v[3];
    uuid2 = c > 4 ? v[4] : v[1];
    evfd = open("/run/exp41/events", O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    ctl = open("/dev/mapper/control", O_RDWR | O_CLOEXEC);
    int lk = open("/run/exp41/node.lock", O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (evfd < 0 || ctl < 0 || lk < 0) return 3;
    struct sigaction sa = { .sa_handler = nothing };
    sigaction(SIGUSR1, &sa, 0);
    ev("start", getpid());
    if (flock(lk, LOCK_EX | LOCK_NB)) {
        ev("lock_held_by_earlier_instance", 0);
        if (flock(lk, LOCK_EX)) return 8;
    }
    ev("lock", 0);
    pthread_t t;
    pthread_create(&t, 0, copier, 0);
    for (;;) {
        FILE *f = fopen("/run/exp41/cmd", "r");
        if (f) {
            char w[32] = "";
            int got = fscanf(f, "%31s", w) == 1;
            fclose(f);
            if (got) {
                unlink("/run/exp41/cmd");
                pthread_t h;
                if (pthread_create(&h, 0, holder, strdup(w))) ev("no_thread", errno);
                else pthread_detach(h);
            }
        }
        usleep(100000);
    }
}
