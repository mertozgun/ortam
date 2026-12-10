// exp42: the critical section of a pre-copy save in one C call, for the gate G1. Lab code, loaded with ctypes.
// Build: gcc -O2 -shared -fPIC -pthread.
// x33_cut: suspend by uuid (drain limit by signal), take the marks, check, and, when the estimate fits the budget, the last copy with
// the device still suspended, the check again; resume. Way D of exp41: no table is shared with anybody. A cut is refused when the
// device is not suspended any more (the independent poller resumed it), when a mark was made after the suspend (counted before its
// bit is set: exp42_mark.bpf.c), when a live generation is not empty, or when the cut took longer than CUT_MAX_MS. Two cuts of a disk
// are at least COOLDOWN_MS apart, and a device that is already suspended is refused before the suspend.
// The copy threads exist before the first cut; a job is on the heap and counted, so a thread that is late (D state) keeps
// its staging quarantined (x33_busy) and can not touch freed memory. The holder waits no longer than `hard` for them.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/dm-ioctl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#define COOLDOWN_MS 100
#define CUT_MAX_MS 700

typedef uint64_t u64;
typedef unsigned long long ull;
static u64 ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000000ull + t.tv_nsec; }
static __thread char dmb[1 << 14] __attribute__((aligned(16)));
static int dm_ctl = -1;
static struct dm_ioctl *dm_init(const char *uuid, uint32_t flags) {
    memset(dmb, 0, sizeof(struct dm_ioctl));
    struct dm_ioctl *d = (void *)dmb;
    d->version[0] = 4;
    d->data_size = sizeof dmb;
    d->data_start = sizeof *d;
    d->flags = flags;
    strncpy(d->uuid, uuid, sizeof d->uuid - 1);
    return d;
}
static int dm_do(unsigned long cmd) {
    if (dm_ctl < 0) dm_ctl = open("/dev/mapper/control", O_RDWR | O_CLOEXEC);
    return ioctl(dm_ctl, cmd, dmb) < 0 ? -errno : 0;
}
static int dm_flags(const char *uuid) { dm_init(uuid, 0); int r = dm_do(DM_DEV_STATUS); return r ? r : (int)((struct dm_ioctl *)dmb)->flags & 0x7fffffff; }
// "start length type params;" of every target of the live table
static int dm_table(const char *uuid, char *out, int n) {
    struct dm_ioctl *d = dm_init(uuid, DM_NOFLUSH_FLAG | DM_STATUS_TABLE_FLAG);
    int r = dm_do(DM_TABLE_STATUS), k = 0;
    if (r) return r;
    if (d->flags & DM_BUFFER_FULL_FLAG) return -E2BIG;
    char *p = dmb + d->data_start;
    for (unsigned i = 0; i < d->target_count; i++) {
        struct dm_target_spec *t = (void *)p;
        k += snprintf(out + k, n > k ? n - k : 0, "%llu %llu %s %s;", (ull)t->sector_start, (ull)t->length, t->target_type, (char *)(t + 1));
        p = dmb + d->data_start + t->next;
    }
    if (d->flags & DM_INACTIVE_PRESENT_FLAG) k += snprintf(out + k, n > k ? n - k : 0, "inactive");
    return k >= n ? -E2BIG : k;
}
static void onsig(int s) { (void)s; }
static int suspend_limited(const char *uuid, int limit_ms) {
    struct sigevent se = { .sigev_notify = SIGEV_THREAD_ID, .sigev_signo = SIGUSR1 };
    se._sigev_un._tid = syscall(SYS_gettid);
    timer_t t;
    if (timer_create(CLOCK_MONOTONIC, &se, &t)) return -errno;
    struct itimerspec it = { { 0, 100000000 }, { limit_ms / 1000, limit_ms % 1000 * 1000000 } };
    timer_settime(t, 0, &it, NULL);
    dm_init(uuid, DM_SUSPEND_FLAG | DM_SKIP_LOCKFS_FLAG);
    int r = dm_do(DM_DEV_SUSPEND);
    timer_delete(t);
    return r;
}
static int resume_dev(const char *uuid) { dm_init(uuid, 0); return dm_do(DM_DEV_SUSPEND); }

struct x33_disk {
    char lv_uuid[80], twin_uuid[80], lv_table[512], twin_table[512];
    int twin_fd, stg_fd, stat_fd, prog_fd, link_pin_fd, pad0;
    u64 *live0, *live1, *since, *gen, *entry;  // mapped marker memory
    u64 *ctl;                                  // gen marks lost skipped sectors wz dis mut done
    u64 words, nbits, slots, stat0, misses0, entry_val, map_ids[3];
    uint32_t prog_id, link_id;
    u64 last_end;   // ns, when the last cut of this disk ended
    u64 marks0;     // the marker's count right after the suspend
    u64 sect0;      // the marker's sectors at the check before the copy: they are counted before a write is submitted
    long dev0;      // the device's own sectors then
    uint8_t *have;  // one byte per slot
    u64 gran, per_slot;
};
struct x33_req {
    int first, allow_final, force_overrun, oracle;  // oracle: hash the twin while suspended, into hash_out
    u64 budget_bytes, coop_ns, hard_ns;
    int drain_ms, threads;
    u64 *out;       // words
    u64 *hash_out;  // per granule
};
enum { X_ROUND = 1, X_FINAL = 2, X_SUSPEND_FAILED = 3, X_UNTRUSTED_PRE = 4, X_OVERRUN = 5, X_HARD = 6, X_TAKEN = 7, X_UNTRUSTED_POST = 8, X_COPY_ERR = 9, X_ENTRY_BUSY = 10, X_RESUME_FAILED = 11, X_ALREADY = 12, X_TOO_LONG = 13 };
struct x33_res {
    int status, err, why;
    u64 blocks, new_slots, copy_bytes, t_start, t_suspended, t_taken, t_checked, t_copied, t_resumed;
    long conserved;
    u64 misses;
};

// ---- checks: 0 = trusted, otherwise which check failed
static int info(int cmd, int fd, void *buf, uint32_t len, uint32_t *got) {
    union bpf_attr a;
    memset(&a, 0, sizeof a);
    a.info.bpf_fd = fd;
    a.info.info_len = len;
    a.info.info = (u64)(uintptr_t)buf;
    int r = syscall(SYS_bpf, cmd, &a, sizeof a);
    if (got) *got = a.info.info_len;
    return r;
}
// sectors written + discarded, of the device's own statistics
static long dev_sectors(int fd) {
    char b[512];
    int n = pread(fd, b, 511, 0);
    if (n <= 0) return -1;
    b[n] = 0;
    u64 f[17] = { 0 };
    int k = 0;
    char *sv = NULL;
    for (char *p = strtok_r(b, " \n", &sv); p && k < 17; p = strtok_r(0, " \n", &sv)) f[k++] = strtoull(p, 0, 10);
    return k > 13 ? (long)(f[6] + f[13]) : -1;
}
static int trust(struct x33_disk *d, int post, struct x33_res *r) {
    char t[512];
    int fl = dm_flags(d->lv_uuid);
    if (fl < 0 || !(fl & DM_SUSPEND_FLAG) || fl & DM_INACTIVE_PRESENT_FLAG) return 1;
    int ft = dm_flags(d->twin_uuid);
    if (ft < 0 || !(ft & DM_READONLY_FLAG) || ft & DM_INACTIVE_PRESENT_FLAG) return 2;
    if (dm_table(d->lv_uuid, t, 512) < 0 || strcmp(t, d->lv_table)) return 3;
    if (dm_table(d->twin_uuid, t, 512) < 0 || strcmp(t, d->twin_table)) return 4;
    struct bpf_prog_info pi;
    memset(&pi, 0, sizeof pi);
    uint32_t ids[16] = { 0 };
    pi.nr_map_ids = 16;
    pi.map_ids = (u64)(uintptr_t)ids;
    if (info(BPF_OBJ_GET_INFO_BY_FD, d->prog_fd, &pi, sizeof pi, 0) || pi.id != d->prog_id) return 5;
    r->misses = pi.recursion_misses;
    if (pi.recursion_misses != d->misses0) return 6;
    struct bpf_link_info li;
    memset(&li, 0, sizeof li);
    if (info(BPF_OBJ_GET_INFO_BY_FD, d->link_pin_fd, &li, sizeof li, 0) || li.id != d->link_id || li.prog_id != d->prog_id) return 7;
    for (int m = 0; m < 3; m++) {
        int ok = 0;
        for (unsigned i = 0; i < pi.nr_map_ids && i < 16; i++) ok |= ids[i] == d->map_ids[m];
        if (!ok) return 8;
    }
    if (*(volatile u64 *)d->entry != d->entry_val) return 9;
    if (d->ctl[2]) return 10;
    u64 mk = __atomic_load_n(&d->ctl[1], __ATOMIC_ACQUIRE), dn = __atomic_load_n(&d->ctl[8], __ATOMIC_ACQUIRE);
    if (mk != d->marks0 || dn != mk) return 13;  // a write was marked since the suspend, or is inside the marker's program
    long s = dev_sectors(d->stat_fd);
    if (!post) { d->sect0 = __atomic_load_n(&d->ctl[4], __ATOMIC_ACQUIRE); d->dev0 = s; }
    else if (__atomic_load_n(&d->ctl[4], __ATOMIC_ACQUIRE) != d->sect0 || s != d->dev0) return 14;  // a write went on while the device should have been suspended
    r->conserved = s < 0 ? -999 : s - (long)d->stat0 - (long)d->ctl[4];
    if (r->conserved) return 11;
    (void)post;
    for (u64 i = 0; i < d->words; i++) if (__atomic_load_n(&d->live0[i], __ATOMIC_ACQUIRE) | __atomic_load_n(&d->live1[i], __ATOMIC_ACQUIRE)) return 12;
    return 0;
}

// ---- copying: a fixed pool
struct piece { u64 off, len; };
struct job {
    _Atomic int refs, todo, cancel, err;
    _Atomic u64 next;
    int src, dst;
    u64 n;
    struct piece *p;
    pthread_mutex_t m;
    pthread_cond_t c;
};
#define POOL 24
#define STEP (256 * 1024)
static pthread_mutex_t qm = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t qc = PTHREAD_COND_INITIALIZER;
static struct job *queue[512];
static int qn, started;
static _Atomic int busy[4096];  // by file descriptor of the staging: copy threads that still have a job of it (quarantine)
static void jput(struct job *j) { if (atomic_fetch_sub(&j->refs, 1) == 1) { free(j->p); free(j); } }
static void *pool_thread(void *a) {
    (void)a;
    void *b;
    if (posix_memalign(&b, 4096, STEP)) return 0;
    for (;;) {
        pthread_mutex_lock(&qm);
        while (!qn) pthread_cond_wait(&qc, &qm);
        struct job *j = queue[--qn];
        pthread_mutex_unlock(&qm);
        for (;;) {
            u64 i = atomic_fetch_add(&j->next, 1);
            if (i >= j->n || j->err || j->cancel) break;
            for (u64 o = 0; o < j->p[i].len && !j->cancel; o += STEP) {
                u64 l = j->p[i].len - o < STEP ? j->p[i].len - o : STEP;
                if (pread(j->src, b, l, j->p[i].off + o) != (ssize_t)l || pwrite(j->dst, b, l, j->p[i].off + o) != (ssize_t)l) { j->err = errno ? errno : EIO; break; }
            }
        }
        pthread_mutex_lock(&j->m);
        if (atomic_fetch_sub(&j->todo, 1) == 1) pthread_cond_broadcast(&j->c);
        pthread_mutex_unlock(&j->m);
        atomic_fetch_sub(&busy[j->dst & 4095], 1);
        jput(j);
    }
    return 0;
}
int x33_start(int nthreads) {
    struct sigaction sa = { .sa_handler = onsig };
    sigaction(SIGUSR1, &sa, 0);
    if (nthreads > POOL) nthreads = POOL;
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setstacksize(&at, 256 * 1024);
    for (int i = 0; i < nthreads; i++) { pthread_t t; if (pthread_create(&t, &at, pool_thread, 0)) return -1; started++; }
    return 0;
}
int x33_busy(int dst) { return busy[dst & 4095]; }
static struct job *submit(int src, int dst, struct piece *p, u64 n, int threads) {
    struct job *j = calloc(1, sizeof *j);
    pthread_condattr_t ca;
    pthread_condattr_init(&ca);
    pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
    pthread_mutex_init(&j->m, 0);
    pthread_cond_init(&j->c, &ca);
    j->src = src; j->dst = dst; j->p = p; j->n = n;
    if (threads > started) threads = started;
    if ((u64)threads > n) threads = n ? n : 1;
    j->todo = threads;
    j->refs = threads + 1;
    atomic_fetch_add(&busy[dst & 4095], threads);
    pthread_mutex_lock(&qm);
    for (int i = 0; i < threads; i++) queue[qn++] = j;
    pthread_cond_broadcast(&qc);
    pthread_mutex_unlock(&qm);
    return j;
}
// waits until the job is done or `until` (ns); 1 = done
static int wait_job(struct job *j, u64 until) {
    struct timespec t = { until / 1000000000ull, until % 1000000000ull };
    pthread_mutex_lock(&j->m);
    int r = 0;
    while (j->todo && !r) r = until ? pthread_cond_timedwait(&j->c, &j->m, &t) : pthread_cond_wait(&j->c, &j->m);
    int done = !j->todo;
    pthread_mutex_unlock(&j->m);
    return done;
}
// the pieces of a round: a whole slot when it has not been staged, otherwise only its marked blocks. Returns bytes.
static u64 plan(struct x33_disk *d, const u64 *set, const uint8_t *extra, struct piece **out, u64 *n, u64 *new_slots) {
    struct piece *p = malloc(sizeof *p * (d->slots + 65536 + 16));
    u64 k = 0, bytes = 0, ns_ = 0, cap = d->slots + 65536 + 16, slot_bytes = d->gran * d->per_slot;
    for (u64 s = 0; s < d->slots; s++) {
        u64 base = s * d->per_slot, any = 0;
        for (u64 g = base; g < base + d->per_slot && g < d->nbits; g++) any |= set[g >> 6] >> (g & 63) & 1;
        int x = extra && extra[s] && !d->have[s];
        if (!any && !x) continue;
        if (!d->have[s]) {
            if (k + 1 >= cap) { p = realloc(p, sizeof *p * (cap *= 2)); }
            p[k].off = s * slot_bytes;
            p[k].len = (s + 1) * slot_bytes <= d->nbits * d->gran ? slot_bytes : d->nbits * d->gran - s * slot_bytes;
            bytes += p[k++].len;
            ns_++;
        } else
            for (u64 g = base; g < base + d->per_slot && g < d->nbits; g++)
                if (set[g >> 6] >> (g & 63) & 1) {
                    if (k + 1 >= cap) { p = realloc(p, sizeof *p * (cap *= 2)); }
                    p[k].off = g * d->gran;
                    p[k].len = d->gran;
                    bytes += p[k++].len;
                }
    }
    *out = p; *n = k; *new_slots = ns_;
    return bytes;
}
static void mark_have(struct x33_disk *d, const u64 *set, const uint8_t *extra) {
    for (u64 s = 0; s < d->slots; s++) {
        u64 base = s * d->per_slot, any = 0;
        for (u64 g = base; g < base + d->per_slot && g < d->nbits; g++) any |= set[g >> 6] >> (g & 63) & 1;
        if (any || (extra && extra[s])) d->have[s] = 1;
    }
}
// after the resume: the set of a round (and the extra slots of compaction) is copied whole before the next cut. Returns errno; bytes in *bytes.
int x33_copy_set(struct x33_disk *d, const u64 *set, const uint8_t *extra, int threads, double rate_mibs, u64 *bytes, double *secs) {
    struct piece *p;
    u64 n, nw, t0 = ns();
    *bytes = plan(d, set, extra, &p, &n, &nw);
    int err = 0;
    for (u64 at = 0; at < n && !err;) {  // in batches so that a rate can be kept
        u64 m = 0, b = 0;
        while (at + m < n && b < 64ull << 20) b += p[at + m++].len;
        struct piece *q = malloc(sizeof *q * (m ? m : 1));
        memcpy(q, p + at, sizeof *q * m);
        struct job *j = submit(d->twin_fd, d->stg_fd, q, m, threads);
        wait_job(j, 0);
        err = j->err;
        jput(j);
        at += m;
        if (rate_mibs > 0) {
            double due = 0;
            for (u64 i = 0; i < at; i++) due += p[i].len;
            due /= rate_mibs * 1048576.0;
            double el = (ns() - t0) / 1e9;
            if (due > el) { struct timespec t = { (time_t)(due - el), (long)((due - el - (time_t)(due - el)) * 1e9) }; nanosleep(&t, 0); }
        }
    }
    if (!err) mark_have(d, set, extra);  // only when every slot was copied whole
    free(p);
    *secs = (ns() - t0) / 1e9;
    return err;
}
// hash of the whole twin per granule, 8 threads
struct hj { int fd; u64 size, gran, *out; _Atomic u64 next; _Atomic int err; };
static void *hworker(void *a) {
    struct hj *j = a;
    void *b;
    if (posix_memalign(&b, 4096, 1 << 20)) { j->err = ENOMEM; return 0; }
    for (;;) {
        u64 o = atomic_fetch_add(&j->next, 1 << 20);
        if (o >= j->size || j->err) break;
        u64 l = j->size - o < 1 << 20 ? j->size - o : 1 << 20;
        if (pread(j->fd, b, l, o) != (ssize_t)l) { j->err = errno ? errno : EIO; break; }
        for (u64 g = 0; g < l; g += j->gran) {
            u64 h = 0x9E3779B97F4A7C15ull, e = g + j->gran < l ? g + j->gran : l;
            for (u64 k = g; k < e; k += 8) { h ^= *(u64 *)((char *)b + k); h *= 0xff51afd7ed558ccdull; h ^= h >> 32; }
            j->out[(o + g) / j->gran] = h;
        }
    }
    free(b);
    return 0;
}
int x33_hash(int fd, u64 size, u64 gran, u64 *out) {
    struct hj j = { .fd = fd, .size = size, .gran = gran, .out = out };
    pthread_t t[8];
    int n = 0;
    while (n < 8 && !pthread_create(&t[n], 0, hworker, &j)) n++;
    for (int i = 0; i < n; i++) pthread_join(t[i], 0);
    return n < 8 && !j.err ? EAGAIN : j.err;
}

int x33_cut(struct x33_disk *d, struct x33_req *q, struct x33_res *r) {
    memset(r, 0, sizeof *r);
    if (d->last_end && ns() < d->last_end + COOLDOWN_MS * 1000000ull) {
        struct timespec t = { 0, (long)(d->last_end + COOLDOWN_MS * 1000000ull - ns()) };
        nanosleep(&t, 0);
    }
    int fl = dm_flags(d->lv_uuid);
    if (fl < 0 || fl & DM_SUSPEND_FLAG) { r->err = fl < 0 ? -fl : EBUSY; return r->status = X_ALREADY; }  // the kernel would answer 0: it would not be ours
    r->t_start = ns();
    int e = suspend_limited(d->lv_uuid, q->drain_ms);
    if (e) { r->err = -e; r->t_resumed = ns(); return r->status = X_SUSPEND_FAILED; }
    r->t_suspended = ns();
    d->marks0 = __atomic_load_n(&d->ctl[1], __ATOMIC_ACQUIRE);
    // the marks of the interval that ends here
    u64 g = *d->gen & 1;
    u64 *live = g ? d->live1 : d->live0, *other = g ? d->live0 : d->live1, n = 0;
    for (u64 i = 0; i < d->words; i++) {
        u64 v = __atomic_load_n(&live[i], __ATOMIC_SEQ_CST) | __atomic_load_n(&other[i], __ATOMIC_SEQ_CST);
        u64 s = __atomic_or_fetch(&d->since[i], v, __ATOMIC_SEQ_CST);
        u64 got = __atomic_exchange_n(&live[i], 0, __ATOMIC_SEQ_CST) | __atomic_exchange_n(&other[i], 0, __ATOMIC_SEQ_CST);
        if (got & ~v) { s = __atomic_or_fetch(&d->since[i], got, __ATOMIC_SEQ_CST); v |= got; }
        q->out[i] = q->first ? s : v;
        n += __builtin_popcountll(q->out[i]);
    }
    __atomic_store_n(d->gen, 1 - g, __ATOMIC_SEQ_CST);
    r->blocks = n;
    r->t_taken = ns();
    int why = trust(d, 0, r);
    r->t_checked = ns();
    if (why) {
        r->why = why;
        e = resume_dev(d->lv_uuid);
        r->t_resumed = ns();
        r->err = -e;
        d->last_end = r->t_resumed;
        return r->status = X_UNTRUSTED_PRE;
    }
    struct piece *p = NULL;
    u64 np = 0;
    r->status = X_ROUND;
    if (q->allow_final) {
        r->copy_bytes = plan(d, q->out, NULL, &p, &np, &r->new_slots);
        if (r->copy_bytes <= q->budget_bytes || q->oracle == 2) r->status = X_FINAL;
        else { free(p); p = NULL; }
    }
    if (r->status == X_FINAL) {
        u64 t0 = ns();
        int hard = 0;
        struct job *j = np ? submit(d->twin_fd, d->stg_fd, p, np, q->threads) : NULL;
        if (!np) free(p);
        int done = 1;
        if (j) {
            done = wait_job(j, t0 + (q->force_overrun ? 1 : q->coop_ns));
            if (q->force_overrun && done) done = 0;  // the copy is treated as too slow: one more ordinary round follows
            if (!done) {
                j->cancel = 1;  // the threads stop at their next piece
                done = wait_job(j, t0 + q->hard_ns) ? 2 : 0;
                if (!done) hard = 1;
            }
            e = j->err;
            jput(j);
        } else {
            e = 0;
            if (q->force_overrun) done = 2;
        }
        r->t_copied = ns();
        if (done == 1 && !e && !hard) {
            if (q->oracle && x33_hash(d->twin_fd, d->nbits * d->gran, d->gran, q->hash_out)) e = EIO;
            if (!e) {
                why = trust(d, 1, r);
                if (why) r->status = X_UNTRUSTED_POST, r->why = why;
                else if (!q->oracle && ns() - r->t_start > CUT_MAX_MS * 1000000ull) r->status = X_TOO_LONG;
            }
        }
        if (hard) r->status = X_HARD;
        else if (done == 2) r->status = X_OVERRUN;
        else if (e && r->status != X_UNTRUSTED_POST) r->status = X_COPY_ERR, r->err = e;
    }
    e = resume_dev(d->lv_uuid);  // also when the poller has done it: it changes nothing then
    r->t_resumed = ns();
    d->last_end = r->t_resumed;
    if (e) r->err = -e, r->status = X_RESUME_FAILED;  // the poller does it: not a saved point
    if (r->status == X_FINAL) mark_have(d, q->out, NULL);
    return r->status;
}
// the saved point was made under its own suspend (checked again when the caller commits)
void x33_drop_since(struct x33_disk *d) { memset(d->since, 0, d->words * 8); }
void x33_all_marked(struct x33_disk *d) { for (u64 i = 0; i < d->nbits; i++) __atomic_fetch_or(&d->since[i >> 6], 1ull << (i & 63), __ATOMIC_SEQ_CST); }
int x33_table(const char *uuid, char *out, int n) { return dm_table(uuid, out, n); }
int x33_flags(const char *uuid) { return dm_flags(uuid); }
long x33_sectors(int fd) { return dev_sectors(fd); }
u64 x33_sizeof_disk(void) { return sizeof(struct x33_disk); }
int x33_misses(int prog_fd, u64 *misses, uint32_t *id, uint32_t *map_ids) {
    struct bpf_prog_info pi;
    memset(&pi, 0, sizeof pi);
    uint32_t ids[16] = { 0 };
    pi.nr_map_ids = 16;
    pi.map_ids = (u64)(uintptr_t)ids;
    if (info(BPF_OBJ_GET_INFO_BY_FD, prog_fd, &pi, sizeof pi, 0)) return -errno;
    *misses = pi.recursion_misses;
    *id = pi.id;
    memcpy(map_ids, ids, sizeof ids);
    return pi.nr_map_ids;
}
