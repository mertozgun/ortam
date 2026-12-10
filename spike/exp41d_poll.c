// exp41 way D: resumes volumes of this node that stay suspended, with no shared state, no shell, no child process and no allocation
// after start, independent of the node and of systemd's ideas about it. Static. Lab code.
//   exp41d_poll <period ms> <hold ms> <fast ms> <uuid prefix> <dm name prefix>...
// Two threads. Discovery (it alone makes the kernel allocate: DM_LIST_DEVICES) looks every <period>*4 ms for devices whose uuid starts with
// "LVM-" + the VG's 32 characters and whose name starts with a prefix, and publishes them; a failed look keeps the old set. The watcher
// asks DM_DEV_STATUS (by uuid; no parameter data, so no allocation) of each: every <period> ms, and, from the first time a device was seen
// suspended, every <fast> ms. Stuck: every answer for <hold> ms said suspended and no two answers were more than 4*<fast> ms apart. A
// running answer, a gap, or a resume that succeeded starts the count again: many short holds are not one long one, as long as a device
// runs at least 100 ms between two of its holds (a rule of the node; <fast> is 10 ms, so 4*<fast> is far less). A stuck device: look once
// more, clear its inactive table, resume it, by uuid; a failed resume is tried again at every answer. What it would do to devices the
// node suspends for other reasons (LVM operations) is excluded by a rule of the node: none of them on a running Sandbox's volume.
// A name argument that ends in * is a prefix, any other is the exact dm name (VG and LV names have every - doubled in it).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/dm-ioctl.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

#define MAXDEV 1024
#define LIST 262144
struct set { int n; char uuid[MAXDEV][80]; };
static struct set sets[2];
static _Atomic int cur;                 // the published set
static _Atomic uint64_t set_seq;        // bumped before and after a publication (odd while it is written)
static char list[LIST] __attribute__((aligned(16)));
static int ctl, period, hold, fast;
static char **pre;
static int npre;
static const char *uprefix;
static uint64_t now_ms(void) { struct timespec t; clock_gettime(CLOCK_BOOTTIME, &t); return t.tv_sec * 1000ull + t.tv_nsec / 1000000; }
static void nap(int ms) { struct timespec t = { ms / 1000, ms % 1000 * 1000000 }; nanosleep(&t, 0); }
static void say(const char *what, const char *uuid, int n) {
    char b[200];
    int l = snprintf(b, sizeof b, "exp41d_poll %llu %s %s %d\n", (unsigned long long)now_ms(), what, uuid, n);
    if (write(2, b, l) < 0) {}
}
static struct dm_ioctl *prep(char *b, size_t n, const char *uuid) {
    memset(b, 0, sizeof(struct dm_ioctl));
    struct dm_ioctl *d = (void *)b;
    d->version[0] = 4;
    d->data_size = n;
    d->data_start = sizeof *d;
    if (uuid) strncpy(d->uuid, uuid, sizeof d->uuid - 1);
    return d;
}
static __thread char one[sizeof(struct dm_ioctl)] __attribute__((aligned(16)));
// 1 suspended, 0 not or gone, -1 not known
static int state(const char *uuid) {
    struct dm_ioctl *d = prep(one, sizeof one, uuid);
    if (ioctl(ctl, DM_DEV_STATUS, one) < 0) return errno == ENXIO ? 0 : -1;
    return !!(d->flags & DM_SUSPEND_FLAG);
}
static int resume(const char *uuid) {
    prep(one, sizeof one, uuid);
    if (ioctl(ctl, DM_TABLE_CLEAR, one) < 0) return errno;  // a loaded but unused table must not become the live one
    prep(one, sizeof one, uuid);
    return ioctl(ctl, DM_DEV_SUSPEND, one) < 0 ? errno : 0;
}
static void *discovery(void *a) {
    (void)a;
    struct sched_param sp = { .sched_priority = 0 };
    pthread_setschedparam(pthread_self(), SCHED_OTHER, &sp);  // it may wait for memory: not in real time
    int shown = -1;
    for (;;) {
        struct dm_ioctl *d = prep(list, LIST, uprefix);  // the kernel filters by uuid prefix
        d->flags = DM_UUID_FLAG;
        if (ioctl(ctl, DM_LIST_DEVICES, list) < 0) say("list_failed", "-", errno);
        else if (d->flags & DM_BUFFER_FULL_FLAG) { say("list_buffer_full", "-", LIST); _exit(9); }  // devices would be left out: fail, and be seen
        else {
            struct set *s = &sets[!atomic_load(&cur)];
            s->n = 0;
            char *p = list + d->data_start;
            struct dm_name_list *e = (void *)p;
            if (d->data_size > d->data_start && e->dev) for (;;) {
                char *after = e->name + strlen(e->name) + 1;
                uint32_t *ev = (void *)(((uintptr_t)after + 7) & ~7ul);
                char *uuid = (char *)(((uintptr_t)(ev + 2) + 7) & ~7ul);
                int mine = 0;
                for (int i = 0; i < npre; i++) {
                    size_t l = strlen(pre[i]);
                    mine |= pre[i][l - 1] == '*' ? !strncmp(e->name, pre[i], l - 1) : !strcmp(e->name, pre[i]);
                }
                if (mine && ev[1] & DM_NAME_LIST_FLAG_HAS_UUID && !strncmp(uuid, "LVM-", 4) && strlen(uuid) == 68) {
                    if (s->n == MAXDEV) { say("inventory_full", "-", MAXDEV); _exit(9); }
                    strcpy(s->uuid[s->n++], uuid);
                }
                if (!e->next) break;
                p += e->next;
                e = (void *)p;
            }
            if (s->n != shown) { shown = s->n; say("watching", "-", shown); }
            atomic_fetch_add(&set_seq, 1);
            atomic_store(&cur, !atomic_load(&cur));
            atomic_fetch_add(&set_seq, 1);
        }
        nap(period * 4);
    }
    return 0;
}
static struct dev { char uuid[80]; uint64_t since, last, since_err; int acted; } dv[MAXDEV];
static struct set snap;
int main(int c, char **v) {
    if (c < 6) return 2;
    period = atoi(v[1]);
    hold = atoi(v[2]);
    fast = atoi(v[3]);
    uprefix = v[4];
    pre = v + 5;
    npre = c - 5;
    for (int i = 0; i < npre; i++) if (!pre[i][0]) return 2;
    if (strlen(uprefix) != 36 || fast < 10 || period < fast || hold < 4 * period) return 2;
    uint64_t gap = 4ull * fast;
    long pause_ms = getenv("EXP41_PAUSE_MS") ? atol(getenv("EXP41_PAUSE_MS")) : 0;  // test only: between the decision and the resume
    int oom = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
    if (oom < 0 || write(oom, "-1000", 5) != 5) return 7;
    close(oom);
    if (mlockall(MCL_CURRENT | MCL_FUTURE)) return 3;
    struct sched_param sp = { .sched_priority = 5 };
    if (sched_setscheduler(0, SCHED_FIFO, &sp)) setpriority(PRIO_PROCESS, 0, -20);  // a watcher that is not run in time only starts counting again
    ctl = open("/dev/mapper/control", O_RDWR | O_CLOEXEC);
    if (ctl < 0) return 4;
    fcntl(2, F_SETFL, fcntl(2, F_GETFL) | O_NONBLOCK);  // a stuck log must not hold up the watcher
    for (size_t i = 0; i < LIST; i += 4096) list[i] = 1;
    memset(sets, 0, sizeof sets);
    pthread_t t;
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setstacksize(&at, 128 * 1024);
    if (pthread_create(&t, &at, discovery, 0)) return 5;
    uint64_t seen = ~0ull, next_full = 0;
    for (;;) {
        uint64_t s0 = atomic_load(&set_seq);
        if (s0 != seen && !(s0 & 1)) {  // take over the published set; the devices it no longer has are dropped, the others keep their state
            struct set *s = &sets[atomic_load(&cur)];
            memcpy(&snap, s, sizeof snap);
            if (atomic_load(&set_seq) == s0) {
                seen = s0;
                for (int i = 0; i < MAXDEV; i++) {
                    if (!dv[i].uuid[0]) continue;
                    int k = 0;
                    while (k < snap.n && strcmp(snap.uuid[k], dv[i].uuid)) k++;
                    if (k == snap.n) dv[i].uuid[0] = 0;
                }
                for (int k = 0; k < snap.n; k++) {
                    int f = -1;
                    for (int i = 0; i < MAXDEV; i++) {
                        if (!dv[i].uuid[0]) { if (f < 0) f = i; }
                        else if (!strcmp(dv[i].uuid, snap.uuid[k])) { f = -2; break; }
                    }
                    if (f >= 0) { memset(&dv[f], 0, sizeof dv[f]); strcpy(dv[f].uuid, snap.uuid[k]); }
                }
            }
        }
        int near = 0;
        uint64_t top = now_ms();
        int full = top >= next_full;  // all devices every period; between two of these only those that were seen suspended
        if (full) next_full = top + period;
        for (int i = 0; i < MAXDEV; i++) {
            struct dev *d = &dv[i];
            if (!d->uuid[0] || (!full && !d->since)) continue;
            int s = state(d->uuid);
            uint64_t n = now_ms();
            if (s < 0) {  // not known: nothing changes but the gap
                if (n - d->since_err > 1000) { say("status_failed", d->uuid, errno); d->since_err = n; }
                near = 1;
                continue;
            }
            if (!s) {
                if (d->acted) say("running_again", d->uuid, d->acted);
                d->acted = 0;
                d->since = 0;
                d->last = n;
                continue;
            }
            near = 1;
            if (d->since && n - d->last > gap) d->since = 0;  // a gap: the chain begins again
            if (!d->since) d->since = n;
            d->last = n;
            if (n - d->since < (uint64_t)hold) continue;
            if (pause_ms && !d->acted) nap(pause_ms);
            if (state(d->uuid) != 1 || now_ms() - n > gap + (uint64_t)pause_ms) { d->since = 0; continue; }  // it runs, or this decision is old: nothing is cleared
            int r = resume(d->uuid);
            say(r ? "resume_failed" : "resumed", d->uuid, r ? r : (int)(n - d->since));
            if (!r) { d->since = 0; d->acted = 0; }  // resumed: what is suspended from here on is another suspend
            else d->acted = 1;
            d->last = now_ms();
        }
        nap(near ? fast : period);
    }
}
