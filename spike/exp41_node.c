// exp41: stand-in for the node while a save holds a Sandbox's LV suspended. Lab code. Build: gcc -O2 -pthread.
//   exp41_node <dm uuid> <staging device> <D-read device>
// Takes commands from /run/exp41/cmd, one word:
//   good       holder: suspend, 50 ms, resume (control)
//   hold       holder never returns, sleeping in user space (the wedged owner; also for the SIGKILL and SIGSTOP cases)
//   long       suspend, 0.6 s, resume
//   late       the holder goes on after 4.5 s: it must find that its suspend was taken over
//   race       the same after 2.5 s
//   holdD      holder blocks in a D-state read of <D-read device> with the LV suspended
//   copyD      holder with its own deadline (1 s); a copy thread blocks in D state in a write to <staging device>
//   copyDr     the same with a read of <D-read device> (the read side of the copy)
// The holder's deadline is in the holding thread (timed wait), the copy threads exist before the suspend. A late copy
// thread keeps staging quarantined and its success changes nothing. The suspend ioctl is limited by a signal (the kernel
// undoes the suspend). Events: /run/exp41/events, "<CLOCK_BOOTTIME ms> <word> <n>".
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/dm-ioctl.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include "exp41_held.h"

static const char *uuid, *staging, *dread;
static int ctl, evfd;
static struct held *tab;        // this node uses entry 0
static _Atomic uint64_t since;  // ms when a suspend began, 0 when none is held
static _Atomic int quarantined;
static uint64_t ms(void) { struct timespec t; clock_gettime(CLOCK_BOOTTIME, &t); return t.tv_sec * 1000ull + t.tv_nsec / 1000000; }
static void ev(const char *w, int n) {
    char b[96];
    int l = snprintf(b, sizeof b, "%llu %s %d\n", (unsigned long long)ms(), w, n);
    if (write(evfd, b, l) < 0) {}
}
static int cas(uint64_t from, uint64_t to) { return atomic_compare_exchange_strong(&tab[0].word, &from, to); }
static int dm(unsigned long cmd, uint32_t flags, uint32_t event) {
    _Alignas(16) char b[16384];
    memset(b, 0, sizeof(struct dm_ioctl));
    struct dm_ioctl *d = (void *)b;
    d->version[0] = 4;
    d->data_size = sizeof b;
    d->data_start = sizeof *d;
    d->flags = flags;
    d->event_nr = event;
    strncpy(d->uuid, uuid, sizeof d->uuid - 1);
    return ioctl(ctl, cmd, b) < 0 ? -errno : 0;
}
static int resume(void) {
    int r = dm(DM_TABLE_CLEAR, 0, 0);
    return r ? r : dm(DM_DEV_SUSPEND, 0, HELD_UDEV);
}
static int is_suspended(void);
// The entry of the cut `w0` (its incarnation) goes back to FREE when the helper is not acting on it and the device is not
// suspended. A cut that was taken over is not resumed by its holder: the helper does it.
static void release(uint64_t w0) {
    for (int i = 0; i < 2000; i++) {
        uint64_t w = atomic_load(&tab[0].word), s = hstate(w);
        if (s == FREE || (w >> 8) != (w0 >> 8)) return;
        if (s != BUSY && is_suspended() == 0 && cas(w, hword(w, FREE))) return;
        usleep(5000);
    }
    ev("release_timeout", 0);
}
// 1 suspended, 0 not, -1 not known (the entry stays)
static int is_suspended(void) {
    _Alignas(16) char b[16384];
    memset(b, 0, sizeof(struct dm_ioctl));
    struct dm_ioctl *d = (void *)b;
    d->version[0] = 4;
    d->data_size = sizeof b;
    d->data_start = sizeof *d;
    strncpy(d->uuid, uuid, sizeof d->uuid - 1);
    if (ioctl(ctl, DM_DEV_STATUS, b) < 0) return -1;
    return !!(d->flags & DM_SUSPEND_FLAG);
}
static void nothing(int s) { (void)s; }
// suspend with a drain limit: SIGUSR1 to this thread from `limit` ms on, again every 100 ms (so that a signal that
// arrives just before the ioctl is not the only one)
static int suspend(int limit) {
    struct sigevent se = { .sigev_notify = SIGEV_THREAD_ID, .sigev_signo = SIGUSR1 };
    se._sigev_un._tid = syscall(SYS_gettid);
    timer_t t;
    if (timer_create(CLOCK_MONOTONIC, &se, &t)) return -errno;
    struct itimerspec it = { { 0, 100000000 }, { limit / 1000, limit % 1000 * 1000000 } };
    timer_settime(t, 0, &it, NULL);
    int r = dm(DM_DEV_SUSPEND, DM_SUSPEND_FLAG | DM_SKIP_LOCKFS_FLAG, 0);
    timer_delete(t);
    return r;
}
struct job { _Atomic int refs; pthread_mutex_t m; pthread_cond_t c; int done, ok; };
static pthread_mutex_t qm = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t qc = PTHREAD_COND_INITIALIZER;
static struct job *queued;
static int rdmode;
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
static int copy_with_deadline(void) {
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
    t.tv_sec += 1;
    pthread_mutex_lock(&j->m);
    while (!j->done && pthread_cond_timedwait(&j->c, &j->m, &t) == 0) {}
    int done = j->done && j->ok;
    pthread_mutex_unlock(&j->m);
    put(j);
    return done;
}
static void *holder(void *a) {
    char *w = a;
    int ok = 1;
    if (quarantined) { ev("refused_quarantine", 0); free(w); return 0; }  // a late copy thread may still write staging
    // the entry must be free: the helper may still be acting on the last cut of this LV
    ev("wants_entry", 0);
    uint64_t w0 = 0;
    for (int i = 0; i < 1000; i++) {
        uint64_t f = atomic_load(&tab[0].word);
        if (hstate(f) == FREE && cas(f, hnext(f, SETUP))) { w0 = hnext(f, SETUP); break; }
        usleep(10000);
    }
    if (!w0) { ev("refused_entry_busy", 0); free(w); return 0; }
    strcpy(tab[0].uuid, uuid);
    uint64_t my_since = ms();
    since = my_since;
    atomic_store(&tab[0].since, my_since);  // before the suspend: whatever happens from here on, the helper knows of it
    atomic_store(&tab[0].word, hword(w0, HELD));
    int r = suspend(1000);
    if (r) {
        ev("suspend_failed", -r);
        atomic_compare_exchange_strong(&since, &my_since, 0);
        release(w0);
        free(w);
        return 0;
    }
    ev("suspended", 0);
    if (!strcmp(w, "good")) usleep(50000);
    else if (!strcmp(w, "long")) { struct timespec t = { 0, 600000000 }; while (nanosleep(&t, &t)) {} }
    else if (!strcmp(w, "hold")) for (;;) pause();
    else if (!strcmp(w, "late") || !strcmp(w, "race")) { struct timespec t = { w[0] == 'l' ? 4 : 2, 500000000 }; while (nanosleep(&t, &t)) {} }
    else if (!strcmp(w, "holdD")) {
        void *b;
        int fd = open(dread, O_RDONLY | O_DIRECT);
        if (fd < 0) ev("dread_open_failed", errno);
        if (posix_memalign(&b, 4096, 4096) || pread(fd, b, 4096, 0) != 4096) ev("dread_failed", errno);
    } else if (!strncmp(w, "copyD", 5)) { rdmode = w[5] == 'r'; ok = copy_with_deadline(); }
    int mine = cas(hword(w0, HELD), hword(w0, ok ? COPIED : GIVEN_UP));
    ev(!mine ? "refused_taken_over" : ok ? "publishable" : "refused_deadline", 0);
    r = mine ? resume() : 0;  // taken over: the helper resumes it
    if (mine) ev("resumed", -r);
    // a failed resume keeps the timestamp: no pings any more, and the watchdog and ExecStopPost come
    if (!r) atomic_compare_exchange_strong(&since, &my_since, 0);
    release(w0);
    free(w);
    return 0;
}
static void notify(const char *m) {
    const char *a = getenv("NOTIFY_SOCKET");
    if (!a) return;
    int s = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    struct sockaddr_un u = { .sun_family = AF_UNIX };
    strncpy(u.sun_path, a, sizeof u.sun_path - 1);
    socklen_t l = offsetof(struct sockaddr_un, sun_path) + strlen(a);
    if (a[0] == '@') u.sun_path[0] = 0;
    sendto(s, m, strlen(m), 0, (void *)&u, l);
    close(s);
}
int main(int c, char **v) {
    if (c < 4) return 2;
    uuid = v[1];
    staging = v[2];
    dread = v[3];
    evfd = open("/run/exp41/events", O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    ctl = open("/dev/mapper/control", O_RDWR | O_CLOEXEC);
    if (evfd < 0 || ctl < 0) return 3;
    int tf = open("/run/exp41/held", O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (tf < 0 || ftruncate(tf, sizeof(struct held) * HELD_N)) return 4;
    tab = mmap(0, sizeof(struct held) * HELD_N, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, tf, 0);
    if (tab == MAP_FAILED) return 5;
    struct sigaction sa = { .sa_handler = nothing };
    sigaction(SIGUSR1, &sa, 0);
    int lk = open("/run/exp41/node.lock", O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    ev("start", getpid());
    // a new instance takes over and resumes what an earlier one left, before the lock of an instance that cannot be reaped
    if (!getenv("EXP41_NO_START_RESUME")) {  // off while the helper is qualified: it must do the work alone
        uint64_t w = atomic_load(&tab[0].word);
        if (hstate(w) == HELD) cas(w, hword(w, TAKEN));
        if (hstate(w) == COPIED) cas(w, hword(w, TAKEN_COPIED));
        if (hstate(w)) ev("start_resume", -resume());
    }
    for (int i = 0; i < 1200; i++) {  // the helper's work comes first: the entry must not be freed before it
        uint64_t s = hstate(atomic_load(&tab[0].word));
        if (s != HELD && s != COPIED && s != BUSY) break;
        usleep(10000);
    }
    if (lk < 0) { ev("lock_open_failed", errno); return 7; }
    if (flock(lk, LOCK_EX | LOCK_NB)) {
        ev("lock_held_by_earlier_instance", 0);
        if (flock(lk, LOCK_EX)) { ev("lock_failed", errno); return 8; }  // no save and no READY before the earlier instance is really gone
    }
    ev("lock", 0);
    release(atomic_load(&tab[0].word));
    notify("READY=1");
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
        uint64_t s = since;
        if (!s || ms() - s < 1500 || access("/run/exp41/keep_pinging", F_OK) == 0) notify("WATCHDOG=1");  // an overdue suspend: no ping
        usleep(200000);
    }
}
