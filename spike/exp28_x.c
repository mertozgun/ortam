// exp28: memory-pressure kill test of dm-era -> snapshot-origin -> thin with classic-snapshot captures.
// One binary: the test itself, the memory hog, the watchdog and (as /init of a small VM) the whole scenario.
//   exp28_x run  <raw device> key=value...   builds the stack on <raw device>, runs, prints JSON lines, tears down
//   exp28_x hog  <osc|steady> <target free KiB>
//   exp28_x wd   <seconds> <hog cgroup dir>  frees the hog after <seconds>, whatever else happens
// Everything on the raw device is carved with dm-linear: pool metadata, per-disk era metadata, stores, pool data.
// Writers stand for VMs: per disk a token bucket (150 MiB/s, 3,000 op/s, 1 s burst) shared by `threads` threads.
// probe=N: capture 0's store stops answering (its linear device is suspended) while disk 0 is written, so copies
// pile up beyond the kernel's reserves; pressure then acts for N seconds, the store is resumed, recovery is timed.
#include "exp28_dm.h"
#include "exp28_era.h"
#include <linux/bpf.h>
#include <linux/fs.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>

#define MiB (1ull << 20)
#define MAXD 64
#define MAXT 64
typedef unsigned long long ull;
static ull ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (ull)t.tv_sec * 1000000000ull + t.tv_nsec; }
static void nap(double s) { struct timespec t = { (time_t)s, (long)((s - (time_t)s) * 1e9) }; nanosleep(&t, 0); }
static ull xs(ull *s) { ull x = *s; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return *s = x; }
static void die(const char *fmt, ...) {
    va_list a;
    va_start(a, fmt);
    printf("{\"fatal\": \"");
    vprintf(fmt, a);
    printf("\"}\n");
    fflush(stdout);
    _exit(3);
}
#define CK(e) do { int _r = (e); if (_r < 0) die("%s: %s", #e, strerror(-_r)); } while (0)

// ------------------------------------------------------------------ options
static int nd = 8, nthr = 32, ncap = 4, chunk = 32, secs = 60, warm = 5, poll_ms = 50, pollmode = 0, over_pct = 50;
static int hold_s = 5, recover_s = 30, nhogs = 4, probe = 0;
static double disk_gib = 4, store_mib = 1024, small_mib = 64, rate = 150, iops = 3000, pool_gib = 0;
static char mode[16] = "classic", hogm[16] = "none", mix[16] = "abcs", cgdir[256] = "", tagname[32] = "t";
static int usebpf = 0, bpfwords = 0;
static char stackm[16] = "full";
static int ram = 0, gran = 2048, diag = 0, paced = 2, emeta = 16;
static long hog_target = 0;
static void opt(char *kv) {
    char *v = strchr(kv, '=');
    if (!v) return;
    *v++ = 0;
    int known = 0;
#define I(n, var) if (!strcmp(kv, n)) { var = atoi(v); known = 1; }
#define D(n, var) if (!strcmp(kv, n)) { var = atof(v); known = 1; }
#define S(n, var) if (!strcmp(kv, n)) { snprintf(var, sizeof var, "%s", v); known = 1; }
    I("disks", nd) I("threads", nthr) I("caps", ncap) I("chunk", chunk) I("secs", secs) I("warm", warm)
    I("pollms", poll_ms) I("poll", pollmode) I("over", over_pct) I("hold", hold_s) I("recover", recover_s)
    I("hogs", nhogs) I("probe", probe)
    D("gib", disk_gib) D("store", store_mib) D("small", small_mib) D("rate", rate) D("iops", iops) D("pool", pool_gib)
    S("stack", stackm) I("ram", ram) I("gran", gran)
    S("mode", mode) S("hog", hogm) S("mix", mix) S("cg", cgdir) S("tag", tagname)
    I("bpf", usebpf) I("words", bpfwords)
    I("diag", diag) I("pace", paced) I("emeta", emeta)
    if (!strcmp(kv, "target")) { hog_target = atol(v); known = 1; }
    if (!known) die("unknown option %s", kv);
}

// ------------------------------------------------------------------ devices
static char raw[128];
static int rawmaj, rawmin, dmmaj;
static ull rawsec, nextsec, disk_sec;
static int emeta_minor[MAXD];
static ull disk_start[MAXD];
// bpf: the marker is loaded and pinned by exp28_hold.py; here its maps are opened, the disks registered, generations flipped

static char bpfpin[128] = "/sys/fs/bpf/exp28";
static volatile ull *mdev, *mctl, *mbits;
static void *pinmap(const char *n, size_t len) {
    char p[200];
    union bpf_attr a;
    memset(&a, 0, sizeof a);
    snprintf(p, 200, "%s/%s", bpfpin, n);
    a.pathname = (ull)(unsigned long)p;
    int fd = syscall(SYS_bpf, BPF_OBJ_GET, &a, sizeof a);
    if (fd < 0) die("bpf map %s: %s", p, strerror(errno));
    void *m = mmap(0, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED) die("mmap %s: %s", p, strerror(errno));
    return m;
}
static void bpf_up(void) {
    mdev = pinmap("devs", 4096 * 16);
    mctl = pinmap("ctls", 4096);
    mbits = pinmap("bits", ((size_t)64 * 3 * bpfwords * 8 + 4095) / 4096 * 4096);
}
static ull bpf_cut(int d, ull *since) {  // suspended: live generation into since, flip; returns granules
    ull g = mctl[d * 8] & 1, n = 0;
    volatile ull *w = mbits + ((ull)d * 3 + g) * bpfwords;
    for (int i = 0; i < bpfwords; i++) { ull v = __atomic_exchange_n(&w[i], 0, __ATOMIC_SEQ_CST); n += __builtin_popcountll(v); since[i] |= v; }
    __atomic_store_n(&mctl[d * 8], 1 - g, __ATOMIC_SEQ_CST);
    return n;
}
static char N_[MAXD][3][64];  // era, origin, thin names
static int minorof[MAXD][3], store_big[MAXD], store_small[MAXD], poolminor;
static char eradev[MAXD][64], poolname[64];
static int nameminor(const char *n) { int m = dmx_minor(n, 0); if (m < 0) die("minor %s: %s", n, strerror(-m)); return m; }
static void mkdm(const char *name, ull sec, const char *type, const char *params, int ro) {
    char uuid[128];
    snprintf(uuid, sizeof uuid, "EXP28-%s", name);
    int r = dmx_create(name, uuid);
    if (r) die("create %s: %s", name, strerror(-r));
    r = dmx_load(name, sec, type, params, ro);
    if (r) { dmx_remove(name); die("load %s '%s': %s", name, params, strerror(-r)); }
    r = dmx_resume(name);
    if (r) { dmx_remove(name); die("resume %s: %s", name, strerror(-r)); }
}
static ull ramnext = 0;
static int carve_ram(const char *name, ull sec) {
    struct stat st;
    if (stat("/dev/ram0", &st)) die("no /dev/ram0");
    char p[64];
    snprintf(p, sizeof p, "%d:%d %llu", major(st.st_rdev), minor(st.st_rdev), ramnext);
    ramnext += sec;
    mkdm(name, sec, "linear", p, 0);
    return nameminor(name);
}
static int carve(const char *name, ull sec) {
    sec = (sec + 2047) / 2048 * 2048;
    if (nextsec + sec > rawsec) die("raw device too small for %s", name);
    char p[64];
    snprintf(p, sizeof p, "%d:%d %llu", rawmaj, rawmin, nextsec);
    nextsec += sec;
    mkdm(name, sec, "linear", p, 0);
    return nameminor(name);
}
static void devpath(int minor, char *out) {
    sprintf(out, "/dev/dm-%d", minor);
    for (int i = 0; i < 100 && access(out, F_OK); i++) nap(0.02);
}
static void zerohead(int minor) {
    char p[64];
    devpath(minor, p);
    int fd = open(p, O_WRONLY | O_DIRECT);
    void *b;
    if (posix_memalign(&b, 4096, 65536)) die("memalign");
    memset(b, 0, 65536);
    if (fd < 0 || pwrite(fd, b, 65536, 0) != 65536) die("zero %s: %s", p, strerror(errno));
    fsync(fd);
    close(fd);
    free(b);
}
static void *filler(void *a) {
    int d = (int)(long)a, fd = open(eradev[d], O_WRONLY | O_DIRECT);
    void *b;
    if (posix_memalign(&b, 4096, MiB)) die("memalign");
    ull r = 77 + d;
    for (ull i = 0; i < MiB; i += 8) *(ull *)((char *)b + i) = xs(&r);
    for (ull o = 0; o < disk_sec * 512; o += MiB)
        if (pwrite(fd, b, MiB, o) != (ssize_t)MiB) die("fill: %s", strerror(errno));
    fsync(fd);
    close(fd);
    free(b);
    return 0;
}
static void ramfill(void) {
    int fd = open("/dev/ram0", O_WRONLY | O_DIRECT);
    void *b;
    if (fd < 0 || posix_memalign(&b, 4096, MiB)) die("ram0");
    memset(b, 0, MiB);
    for (ull o = 0; pwrite(fd, b, MiB, o) == (ssize_t)MiB; o += MiB) {}
    close(fd);
    free(b);
}
static void build(void) {
    if (ram) ramfill();
    struct stat st;
    if (stat(raw, &st)) die("stat %s", raw);
    rawmaj = major(st.st_rdev);
    rawmin = minor(st.st_rdev);
    int fd = open(raw, O_RDONLY);
    ull sz = 0;
    ioctl(fd, BLKGETSIZE64, &sz);
    close(fd);
    rawsec = sz / 512;
    disk_sec = (ull)(disk_gib * 1024) * 2048;
    char nm[64], pr[256];
    snprintf(nm, 64, "x28%s_tmeta", tagname);
    int tm = carve(nm, 256 * 2048), em[MAXD];
    zerohead(tm);
    for (int i = 0; i < nd; i++) { snprintf(nm, 64, "x28%s_em%d", tagname, i); em[i] = (ram ? carve_ram : carve)(nm, (ull)emeta * 2048); zerohead(em[i]); }
    if (strcmp(stackm, "full")) {  // era or nothing over a linear volume: no pool, no snapshots
        for (int i = 0; i < nd; i++) {
            snprintf(N_[i][2], 64, "x28%s_l%d", tagname, i);
            disk_start[i] = nextsec;
            minorof[i][2] = carve(N_[i][2], disk_sec);
            dmx_minor(N_[i][2], &dmmaj);
            if (!strcmp(stackm, "linear")) {
                minorof[i][0] = minorof[i][2];
                devpath(minorof[i][0], eradev[i]);
                if (usebpf) { if (!i) bpf_up(); mdev[minorof[i][2] * 2 + 1] = disk_sec / 128; __atomic_store_n(&mdev[minorof[i][2] * 2], 1ull << 63 | (ull)dmmaj << 32 | (ull)i << 8 | 7, __ATOMIC_SEQ_CST); }
                continue;
            }
            snprintf(N_[i][0], 64, "x28%s_e%d", tagname, i);
            snprintf(pr, 256, "%d:%d %d:%d %d", dmmaj, em[i], dmmaj, minorof[i][2], gran);
            mkdm(N_[i][0], disk_sec, "era", pr, 0);
            minorof[i][0] = nameminor(N_[i][0]);
            snprintf(N_[i][1], 64, "x28%s_g%d", tagname, i);
            snprintf(pr, 256, "%d:%d 0", dmmaj, minorof[i][0]);
            mkdm(N_[i][1], disk_sec, "linear", pr, 0);
            minorof[i][1] = nameminor(N_[i][1]);
            devpath(minorof[i][1], eradev[i]);
            emeta_minor[i] = em[i];
        }
        for (int i = 0; i < ncap; i++) { snprintf(nm, 64, "x28%s_sb%d", tagname, i); store_big[i] = carve(nm, 1024 * 2048); }
        goto fill;
    }
    for (int i = 0; i < ncap; i++) {
        snprintf(nm, 64, "x28%s_sb%d", tagname, i);
        store_big[i] = carve(nm, (ull)store_mib * 2048);
        snprintf(nm, 64, "x28%s_ss%d", tagname, i);
        store_small[i] = carve(nm, (ull)small_mib * 2048);
    }
    ull need = pool_gib > 0 ? (ull)(pool_gib * 1024) * 2048 : disk_sec * nd * (strcmp(mode, "thin") ? 1 : 2);
    need += 1024 * 2048;
    snprintf(nm, 64, "x28%s_tdata", tagname);
    int td = carve(nm, need);
    dmx_minor(nm, &dmmaj);
    snprintf(poolname, 64, "x28%s_pool", tagname);
    snprintf(pr, 256, "%d:%d %d:%d 128 0 1 ignore_discard", dmmaj, tm, dmmaj, td);
    mkdm(poolname, need, "thin-pool", pr, 0);
    poolminor = nameminor(poolname);
    for (int i = 0; i < nd; i++) {
        char m[64];
        snprintf(m, 64, "create_thin %d", i);
        CK(dmx_message(poolname, m));
        snprintf(N_[i][2], 64, "x28%s_t%d", tagname, i);
        snprintf(pr, 256, "%d:%d %d", dmmaj, poolminor, i);
        mkdm(N_[i][2], disk_sec, "thin", pr, 0);
        minorof[i][2] = nameminor(N_[i][2]);
        snprintf(N_[i][1], 64, "x28%s_o%d", tagname, i);
        snprintf(pr, 256, "%d:%d", dmmaj, minorof[i][2]);
        mkdm(N_[i][1], disk_sec, "snapshot-origin", pr, 0);
        minorof[i][1] = nameminor(N_[i][1]);
        snprintf(N_[i][0], 64, "x28%s_e%d", tagname, i);
        snprintf(pr, 256, "%d:%d %d:%d 2048", dmmaj, em[i], dmmaj, minorof[i][1]);
        mkdm(N_[i][0], disk_sec, "era", pr, 0);
        minorof[i][0] = nameminor(N_[i][0]);
        devpath(minorof[i][0], eradev[i]);
    }
fill:;
    pthread_t th[MAXD];
    for (int i = 0; i < nd; i++) pthread_create(&th[i], 0, filler, (void *)(long)i);
    for (int i = 0; i < nd; i++) pthread_join(th[i], 0);
}
static void rm(const char *n) {
    for (int i = 0; i < 100; i++) { int r = dmx_remove(n); if (!r || r == -ENXIO) return; nap(0.1); }
    printf("{\"leftover\": \"%s\"}\n", n);
}
static void rmf(const char *fmt, int i) { char a[64], b[96]; snprintf(a, 64, "x28%s_", tagname); snprintf(b, 96, fmt, a, i); rm(b); }
static void teardown(void) {
    for (int i = 0; i < nd && usebpf; i++) __atomic_store_n(&mdev[minorof[i][2] * 2], 0, __ATOMIC_SEQ_CST);
    for (int i = 0; i < nd; i++) { if (!strcmp(stackm, "era")) rm(N_[i][1]); for (int j = 0; j < 3; j++) if (N_[i][j][0]) rm(N_[i][j]); }
    rm(poolname);
    rmf("%stdata", 0);
    rmf("%stmeta", 0);
    for (int i = 0; i < nd; i++) rmf("%sem%d", i);
    for (int i = 0; i < ncap; i++) { rmf("%ssb%d", i); rmf("%sss%d", i); }
}

// ------------------------------------------------------------------ writers
typedef struct { pthread_mutex_t mu; double btok, otok; ull last; } bucket;
static bucket bk[MAXD];
typedef struct { _Atomic ull start, maxdone, maxever, n, errs, bytes; int firsterr; pid_t tid; } wst;
static wst ws[MAXD][MAXT];
static _Atomic ull hist[MAXD][512];
static volatile int stopw = 0, stopc = 0;
static char kind[MAXD];
static int hb(ull us) {
    if (us < 8) return us;
    int e = 63 - __builtin_clzll(us), b = (e - 2) * 8 + ((us >> (e - 3)) & 7);
    return b > 511 ? 511 : b;
}
static ull hv(int b) { return b < 8 ? (ull)b : (8ull + b % 8) << (b / 8 - 1); }
static int take(int d, ull bytes) {
    bucket *b = &bk[d];
    while (!stopw) {
        pthread_mutex_lock(&b->mu);
        ull t = ns();
        double dt = (t - b->last) / 1e9, br = rate * MiB;
        b->last = t;
        b->btok += dt * br;
        if (b->btok > br) b->btok = br;
        b->otok += dt * iops;
        if (b->otok > iops) b->otok = iops;
        int ok = b->btok >= bytes && b->otok >= 1;
        if (ok) { b->btok -= bytes; b->otok -= 1; }
        pthread_mutex_unlock(&b->mu);
        if (ok) return 1;
        nap(0.001);
    }
    return 0;
}
// a: 4 KiB random; b: 1 MiB random; c: 4 KiB-1 MiB; s: 64 KiB across a 1 MiB slot boundary; f: buffered 64 KiB, fsync
static void *writer(void *a) {
    int d = (int)(long)a >> 8, t = (int)(long)a & 255;
    wst *w = &ws[d][t];
    w->tid = syscall(SYS_gettid);
    char k = kind[d];
    int fd = open(eradev[d], O_WRONLY | (k == 'f' ? 0 : O_DIRECT));
    if (fd < 0) die("open %s", eradev[d]);
    void *b;
    if (posix_memalign(&b, 4096, MiB)) die("memalign");
    ull r = 1 + d * 1000003ull + t * 7919, size = disk_sec * 512, i = 0;
    for (ull j = 0; j < MiB; j += 8) *(ull *)((char *)b + j) = xs(&r);
    while (!stopw) {
        ull len = k == 'a' ? 4096 : k == 'b' ? MiB : k == 's' || k == 'f' ? 65536 : 4096 * (1 + xs(&r) % 256);
        ull off = k == 's' ? (1 + xs(&r) % (size / MiB - 1)) * MiB - 32768
                : k == 'b' ? (xs(&r) % (size / MiB)) * MiB : (xs(&r) % ((size - len) / 4096)) * 4096;
        if (!take(d, len)) break;
        for (ull p = 0; p < len; p += 4096) ((ull *)((char *)b + p))[0] = xs(&r);
        ull s = ns();
        atomic_store(&w->start, s);
        ssize_t n = pwrite(fd, b, len, off);
        if (n == (ssize_t)len && k == 'f' && (++i % 16) == 0 && fsync(fd)) n = -1;
        ull e = ns() - s;
        atomic_store(&w->start, 0);
        if (n != (ssize_t)len) { if (!w->firsterr) w->firsterr = errno; w->errs++; }
        w->n++;
        w->bytes += len;
        hist[d][hb(e / 1000)]++;
        if (e > atomic_load(&w->maxdone)) atomic_store(&w->maxdone, e);
        if (e > atomic_load(&w->maxever)) atomic_store(&w->maxever, e);
    }
    close(fd);
    return 0;
}

// ------------------------------------------------------------------ captures
typedef struct { _Atomic ull done, invalid, failed, ok, polls, start, maxop, pausemax; int lasterr; const char *op; char lastop[32], errop[32]; pid_t tid; } cst;
static cst cs[MAXD];
static _Atomic int diskbusy[MAXD];
static volatile int emeta_used = 0;
static _Atomic ull sets_total = 0;
static int opst(cst *c, const char *op, int r, ull s) {
    ull e = ns() - s;
    if (e > c->maxop) { c->maxop = e; snprintf(c->lastop, 32, "%s", op); }
    if (r < 0) { c->lasterr = r; snprintf(c->errop, 32, "%s", op); c->failed++; }
    return r;
}
#define OP(c, nm, e) ({ ull _s = ns(); (c)->op = nm; (c)->start = _s; int _r = (e); (c)->start = 0; opst(c, nm, _r, _s); })
static int classic_take(cst *c, const char *snap, ull seq, int d, int store) {
    char uuid[96], pr[256];
    snprintf(uuid, 96, "EXP28-%s-%llu", snap, seq);
    if (OP(c, "create", dmx_create(snap, uuid)) < 0) return -1;
    snprintf(pr, 256, "%d:%d %d:%d N %d", dmmaj, minorof[d][2], dmmaj, store, chunk);
    if (OP(c, "load", dmx_load(snap, disk_sec, "snapshot", pr, 1)) < 0) { dmx_remove(snap); return -1; }
    ull p0 = ns();
    OP(c, "era_suspend", dmx_suspend(N_[d][0], 0));
    OP(c, "o_suspend", dmx_suspend(N_[d][1], 0));
    OP(c, "snap_resume", dmx_resume(snap));
    OP(c, "o_resume", dmx_resume(N_[d][1]));
    OP(c, "era_resume", dmx_resume(N_[d][0]));
    ull p = ns() - p0;
    if (p > c->pausemax) c->pausemax = p;
    return 0;
}
static void snap_remove(cst *c, const char *snap) {
    for (int i = 0; i < 500; i++) {
        ull s = ns();
        c->op = "remove";
        c->start = s;
        int x = dmx_remove(snap);
        c->start = 0;
        if (x == -EBUSY) { nap(0.02); continue; }
        opst(c, "remove", x, s);
        return;
    }
    opst(c, "remove", -EBUSY, ns());
}
static int poll_invalid(cst *c, const char *snap) {
    char st[256];
    c->polls++;
    if (pollmode == 0) return OP(c, "status", dmx_status(snap, st, 256, 1, 0)) == 0 && strstr(st, "Invalid") != 0;
    c->op = "events";
    return dmx_events(snap) > 0;
}
static void *capt(void *a) {
    int id = (int)(long)a;
    cst *c = &cs[id];
    c->tid = syscall(SYS_gettid);
    ull r = 99 + id;
    char snap[64], m[64];
    void *rb;
    if (posix_memalign(&rb, 4096, MiB)) die("memalign");
    snprintf(snap, 64, "x28%s_s%d", tagname, id);
    for (ull k = 0; !stopc; k++) {
        int d = xs(&r) % nd, exp = 0;
        if (probe && d == 0) { nap(0.01); continue; }
        if (!atomic_compare_exchange_strong(&diskbusy[d], &exp, 1)) { nap(0.01); continue; }
        if (!strcmp(mode, "thin")) {
            int tid = 1000 + id;
            ull p0 = ns();
            OP(c, "era_suspend", dmx_suspend(N_[d][0], 0));
            OP(c, "o_suspend", dmx_suspend(N_[d][1], 0));
            OP(c, "t_suspend", dmx_suspend(N_[d][2], 0));
            snprintf(m, 64, "create_snap %d %d", tid, d);
            OP(c, "create_snap", dmx_message(poolname, m));
            OP(c, "t_resume", dmx_resume(N_[d][2]));
            OP(c, "o_resume", dmx_resume(N_[d][1]));
            OP(c, "era_resume", dmx_resume(N_[d][0]));
            ull p = ns() - p0;
            if (p > c->pausemax) c->pausemax = p;
            for (int i = 0; i < hold_s * 20 && !stopc; i++) nap(0.05);
            snprintf(m, 64, "delete %d", tid);
            OP(c, "delete", dmx_message(poolname, m));
            c->done++;
            c->ok++;
        } else if (!strcmp(mode, "classic")) {
            int small = (int)(xs(&r) % 100) < over_pct;
            if (probe && id == 0) small = 1;
            if (classic_take(c, snap, k, d, small ? store_small[id] : store_big[id]) < 0) { atomic_store(&diskbusy[d], 0); nap(0.1); continue; }
            char sp[64];
            int fd = -1, mn = dmx_minor(snap, 0);
            if (mn >= 0) { devpath(mn, sp); fd = open(sp, O_RDONLY | O_DIRECT); }
            int inval = 0;
            ull until = ns() + hold_s * 1000000000ull, nextp = 0;
            while (ns() < until && !stopc && !inval) {
                if (fd >= 0) {  // a reader at about an upload's rate keeps tracked reads in flight
                    ull o = (xs(&r) % (disk_sec / 2048)) * MiB;
                    if (OP(c, "read", (int)pread(fd, rb, MiB, o)) < 0) { inval = 1; c->failed--; }
                }
                if (ns() > nextp) { nextp = ns() + poll_ms * 1000000ull; inval |= poll_invalid(c, snap); }
                nap(0.002);
            }
            if (fd >= 0) close(fd);
            if (!inval && dmx_events(snap) > 0) inval = 1;
            if (inval) c->invalid++; else c->ok++;
            snap_remove(c, snap);
            c->done++;
        } else if (!strcmp(mode, "roll")) {  // what a pre-copy save does: 5 rounds of gate-close, roll, read set, open, copy
            char lp[64], mp[64], sp[64];
            devpath(minorof[d][2], lp);
            devpath(emeta_minor[d], mp);
            devpath(store_big[id], sp);
            int fd = open(lp, O_RDONLY | O_DIRECT), mfd = open(mp, O_RDONLY | O_DIRECT), sfd = open(sp, O_WRONLY | O_DIRECT);
            if (fd < 0 || mfd < 0 || sfd < 0) die("open for roll");
            uint32_t nblk = disk_sec / gran, last = 0;
            uint8_t *bits = calloc(1, nblk / 8 + 8);
            for (int i = 0; i < 5 && !stopc; i++) {
                ull p0 = ns();
                int bad = OP(c, "gate_suspend", dmx_suspend(N_[d][1], 0)) < 0;
                bad |= OP(c, "checkpoint", dmx_message(N_[d][0], "checkpoint")) < 0;
                long cur = x_era_current(mfd), got = 0;
                memset(bits, 0, nblk / 8 + 8);
                if (cur > 0 && last) got = OP(c, "read_set", (int)x_era_since(mfd, 0, last, bits, nblk, 0, 0));
                if (OP(c, "gate_resume", dmx_resume(N_[d][1])) < 0) die("gate resume failed");
                ull p = ns() - p0;
                if (p > c->pausemax) c->pausemax = p;
                if (bad || cur < 0) { c->failed++; break; }
                last = cur;
                c->polls++;
                if (got > 0) sets_total += got;
                if (i % 3 == 1) {  // the metadata snapshot's life, too: its deletion walks the pinned trees
                    OP(c, "take_snap", dmx_message(N_[d][0], "take_metadata_snap"));
                    OP(c, "drop_snap", dmx_message(N_[d][0], "drop_metadata_snap"));
                }
                for (int j = 0; j < 64 && !stopc; j++) {
                    ull o = (xs(&r) % (disk_sec / 2048)) * MiB;
                    if (OP(c, "copy_read", (int)pread(fd, rb, MiB, o)) > 0) OP(c, "copy_write", (int)pwrite(sfd, rb, MiB, (o % (1024 * MiB))));
                }
                char est[256];
                if (dmx_status(N_[d][0], est, 256, 1, 0) == 0) { char *sl = strchr(est, ' '); int u = sl ? atoi(sl + 1) : 0; if (u > emeta_used) emeta_used = u; }
                nap(paced / 10.0);
            }
            free(bits);
            close(fd);
            close(mfd);
            close(sfd);
            c->done++;
        } else if (!strcmp(mode, "bpf")) {  // pre-copy rounds with the BPF marker: suspend the volume itself, flip, resume, copy
            char sp[64];
            devpath(store_big[id], sp);
            int fd = open(raw, O_RDONLY | O_DIRECT), sfd = open(sp, O_WRONLY | O_DIRECT);
            if (fd < 0 || sfd < 0) die("open for bpf");
            ull *since = calloc(bpfwords, 8);
            for (int i = 0; i < 5 && !stopc; i++) {
                ull p0 = ns();
                int bad = OP(c, "suspend", dmx_suspend(N_[d][2], 0)) < 0;
                sets_total += bpf_cut(d, since);
                if (OP(c, "resume", dmx_resume(N_[d][2])) < 0) die("resume failed");
                ull p = ns() - p0;
                if (p > c->pausemax) c->pausemax = p;
                if (bad) { c->failed++; break; }
                c->polls++;
                for (int j = 0; j < 64 && !stopc; j++) {
                    ull o = (xs(&r) % (disk_sec / 2048)) * MiB;
                    if (OP(c, "copy_read", (int)pread(fd, rb, MiB, disk_start[d] * 512 + o)) > 0) OP(c, "copy_write", (int)pwrite(sfd, rb, MiB, (o % (1024 * MiB))));
                }
                nap(paced / 10.0);
            }
            free(since);
            close(fd);
            close(sfd);
            c->done++;
        } else nap(0.2);
        atomic_store(&diskbusy[d], 0);
    }
    free(rb);
    return 0;
}
// probe: see the head of this file
static volatile int probe_phase = 0;  // 1 store held, 2 store resumed, 3 done
static double probe_first_ms = -1, probe_clear_ms = -1, probe_other_max_ms = 0;
static ull probe_resumed;
static void *probet(void *a) {
    (void)a;
    cst *c = &cs[MAXD - 1];
    char snap[64], store[64];
    c->tid = syscall(SYS_gettid);
    snprintf(snap, 64, "x28%s_probe", tagname);
    snprintf(store, 64, "x28%s_sb0", tagname);
    if (classic_take(c, snap, 0, 0, store_big[0]) < 0) die("probe capture");
    nap(0.2);
    OP(c, "store_suspend", dmx_suspend(store, 1));
    probe_phase = 1;
    ull until = ns() + probe * 1000000000ull;
    while (ns() < until) { if (pollmode == 0) poll_invalid(c, snap); nap(poll_ms / 1000.0); }
    ull n0 = 0, n1;
    for (int k = 0; k < nthr; k++) n0 += ws[0][k].n;
    OP(c, "store_resume", dmx_resume(store));
    probe_resumed = ns();
    probe_phase = 2;
    for (;;) {
        n1 = 0;
        ull t = ns(), old = 0;
        for (int k = 0; k < nthr; k++) { n1 += ws[0][k].n; ull s = atomic_load(&ws[0][k].start); if (s && t > s && t - s > old) old = t - s; }
        if (probe_first_ms < 0 && n1 > n0) probe_first_ms = (t - probe_resumed) / 1e6;
        if (n1 > n0 && old < t - probe_resumed) { probe_clear_ms = (t - probe_resumed) / 1e6; break; }
        if (t - probe_resumed > 300000000000ull) break;
        nap(0.002);
    }
    probe_phase = 3;
    while (!stopc) nap(0.05);
    snap_remove(c, snap);
    return 0;
}

// ------------------------------------------------------------------ hog, watchdog, reports
static long meminfo(const char *key) {
    char b[4096];
    int fd = open("/proc/meminfo", O_RDONLY), n = read(fd, b, 4095);
    close(fd);
    b[n > 0 ? n : 0] = 0;
    char *p = strstr(b, key);
    return p ? atol(p + strlen(key) + 1) : -1;
}
static long vmst(const char *key) {
    static __thread char b[32768];
    int fd = open("/proc/vmstat", O_RDONLY), n = read(fd, b, 32767);
    close(fd);
    b[n > 0 ? n : 0] = 0;
    long s = 0;
    for (char *p = b; (p = strstr(p, key)); p++)
        if (p == b || p[-1] == '\n') { char *q = strchr(p, ' '); if (q) s += atol(q); }
    return s;
}
static void wrfile(const char *f, const char *v) { int fd = open(f, O_WRONLY); if (fd >= 0) { if (write(fd, v, strlen(v)) < 0) {} close(fd); } }
static int hog(const char *m, long target) {
    wrfile("/proc/self/oom_score_adj", "1000");
    alarm(300);
    int steady = !strcmp(m, "steady"), mfd = open("/proc/meminfo", O_RDONLY);
    for (;;) {
        if (steady) {
            char b[256];
            int k = pread(mfd, b, 255, 0);
            b[k > 0 ? k : 0] = 0;
            char *p = strstr(b, "MemFree:");
            if (p && atol(p + 8) <= target) { nap(0.002); continue; }
        }
        ull sz = steady ? 256 * 1024 : MiB;
        if (mmap(0, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0) == MAP_FAILED) nap(0.01);
    }
    return 0;
}
static int watchdog(int s, const char *cg) {
    struct sched_param sp = { .sched_priority = 50 };
    int bad = sched_setscheduler(0, SCHED_FIFO, &sp) || mlockall(MCL_CURRENT | MCL_FUTURE);
    wrfile("/proc/self/oom_score_adj", "-1000");
    char p[300];
    snprintf(p, 300, "%s/cgroup.kill", cg);
    int k = open(p, O_WRONLY), h = open("/proc/sys/vm/nr_hugepages", O_WRONLY), q = open("/proc/sysrq-trigger", O_WRONLY);
    snprintf(p, 300, "%s/cgroup.procs", cg);
    int pr = open(p, O_RDONLY);
    static char b[4096];
    if (bad || k < 0 || h < 0 || q < 0 || pr < 0) { printf("watchdog: cannot open its fds\n"); return 1; }
    printf("watchdog armed for %d s\n", s);
    fflush(stdout);
    ull end = ns() + s * 1000000000ull;
    while (ns() < end) nap(0.1);
    for (int i = 0; i < 120; i++) {
        if (write(k, "1", 1)) {}
        if (i == 0 && write(h, "0", 1)) {}
        nap(0.5);
        if (i == 6 && pread(pr, b, 4095, 0) > 0 && write(q, "f", 1)) {}
    }
    printf("watchdog fired\n");
    return 0;
}
static ull gmax_inflight[MAXD], gmax_cap, pmax_inflight;
static char gop[64];
static int dumped = 0;
static void dump_stack(pid_t tid, const char *why, double ms) {
    if (dumped >= 8 || !tid) return;
    dumped++;
    char p[64], b[2048];
    snprintf(p, 64, "/proc/%d/stack", tid);
    int fd = open(p, O_RDONLY), n = fd >= 0 ? read(fd, b, 2047) : 0;
    if (fd >= 0) close(fd);
    b[n > 0 ? n : 0] = 0;
    for (char *q = b; *q; q++) if (*q == '\n' || *q == '"') *q = '|';
    printf("{\"stuck\": \"%s\", \"ms\": %.0f, \"tid\": %d, \"stack\": \"%s\"}\n", why, ms, tid, b);
    if (dumped == 1 && diag) wrfile("/proc/sysrq-trigger", "w");
}
static void *monitor(void *a) {  // 10 ms scan of the age of every operation in flight
    (void)a;
    struct sched_param sp = { .sched_priority = 10 };
    pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
    static ull reported[MAXD][MAXT];
    while (!stopw) {
        ull t = ns();
        for (int d = 0; d < nd; d++)
            for (int k = 0; k < nthr; k++) {
                ull s = atomic_load(&ws[d][k].start);
                if (!s || t <= s) continue;
                ull e = t - s;
                if (e > gmax_inflight[d]) gmax_inflight[d] = e;
                if (probe && d > 0 && probe_phase >= 1 && e / 1e6 > probe_other_max_ms) probe_other_max_ms = e / 1e6;
                if (e > 3000000000ull && reported[d][k] != s) { reported[d][k] = s; dump_stack(ws[d][k].tid, d == 0 && probe ? "probe disk write" : "write over 3 s", e / 1e6); }
            }
        for (int i = 0; i < MAXD; i++) {
            ull s = cs[i].start;
            if (s && t > s && t - s > gmax_cap) { gmax_cap = t - s; snprintf(gop, 64, "%s", cs[i].op ? cs[i].op : ""); if (gmax_cap > 3000000000ull) dump_stack(cs[i].tid, gop, gmax_cap / 1e6); }
        }
        nap(0.01);
    }
    return 0;
}
static void report(const char *phase, int t) {
    static ull lastn[MAXD], lastb[MAXD], lt;
    ull now = ns(), n = 0, b = 0, e = 0, mx = 0, fl = 0, cd = 0, ci = 0, cf = 0;
    double dt = lt ? (now - lt) / 1e9 : 1;
    int idle = 0;
    lt = now;
    for (int d = 0; d < nd; d++) {
        ull dn = 0, db = 0;
        for (int k = 0; k < nthr; k++) {
            dn += ws[d][k].n;
            db += ws[d][k].bytes;
            e += ws[d][k].errs;
            ull m = atomic_exchange(&ws[d][k].maxdone, 0), s = atomic_load(&ws[d][k].start);
            if (m > mx) mx = m;
            if (s && now > s && now - s > fl) fl = now - s;
        }
        if (dn == lastn[d]) idle++;
        n += dn - lastn[d];
        b += db - lastb[d];
        lastn[d] = dn;
        lastb[d] = db;
    }
    for (int i = 0; i < ncap; i++) { cd += cs[i].done; ci += cs[i].invalid; cf += cs[i].failed; }
    printf("{\"phase\": \"%s\", \"t\": %d, \"iops\": %.0f, \"MiBs\": %.0f, \"disks_without_progress\": %d, \"max_ms\": %.1f, \"inflight_ms\": %.1f, \"errs\": %llu, "
           "\"caps\": %llu, \"inval\": %llu, \"capfail\": %llu, \"probe_phase\": %d, \"free_kb\": %ld, \"avail_kb\": %ld, \"oom\": %ld, \"allocstall\": %ld}\n",
           phase, t, n / dt, b / dt / MiB, idle, mx / 1e6, fl / 1e6, e, cd, ci, cf, probe_phase, meminfo("MemFree"), meminfo("MemAvailable"), vmst("oom_kill"), vmst("allocstall"));
}
static pid_t hogp[64];
static volatile int hogrun = 0;
static pthread_t hogth;
static char selfexe[256];
static void *hogmgr(void *a) {  // restarts hogs the OOM killer took
    (void)a;
    static char cg[300], t[32];
    snprintf(cg, 300, "%s/cgroup.procs", cgdir);
    snprintf(t, 32, "%ld", hog_target);
    ull dead = ns() + (secs + 15) * 1000000000ull;
    while (hogrun && ns() < dead) {
        for (int i = 0; i < nhogs; i++) {
            if (hogp[i] > 0 && waitpid(hogp[i], 0, WNOHANG) == hogp[i]) hogp[i] = 0;
            if (!hogp[i] && hogrun) {
                pid_t p = vfork();
                if (!p) {
                    if (cgdir[0]) wrfile(cg, "0");
                    execl(selfexe, selfexe, "hog", hogm, t, (char *)0);
                    _exit(9);
                }
                hogp[i] = p;
            }
        }
        nap(0.05);
    }
    for (int i = 0; i < nhogs; i++) if (hogp[i] > 0) { kill(hogp[i], SIGKILL); waitpid(hogp[i], 0, 0); hogp[i] = 0; }
    return 0;
}
static int run(void) {
    build();
    dm_open_ctl();
    if (mlockall(MCL_CURRENT | MCL_FUTURE)) die("mlockall: %s", strerror(errno));
    wrfile("/proc/self/oom_score_adj", "-1000");
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setstacksize(&at, 256 * 1024);
    static pthread_t th[MAXD * MAXT], ct[MAXD];
    pthread_t mt, pt;
    int n = 0;
    for (int d = 0; d < nd; d++) { kind[d] = mix[d % strlen(mix)]; pthread_mutex_init(&bk[d].mu, 0); bk[d].last = ns(); }
    for (int d = 0; d < nd; d++) for (int k = 0; k < nthr; k++) { int x = pthread_create(&th[n++], &at, writer, (void *)(long)(d << 8 | k)); if (x) die("thread: %s", strerror(x)); }
    pthread_create(&mt, &at, monitor, 0);
    for (int i = 0; i < ncap; i++) pthread_create(&ct[i], &at, capt, (void *)(long)i);
    ull s0 = ns();
    printf("{\"start\": {\"stack\": \"%s\", \"ram\": %d, \"gran\": %d, \"mode\": \"%s\", \"hog\": \"%s\", \"target_kb\": %ld, \"disks\": %d, \"threads\": %d, \"caps\": %d, \"chunk_sectors\": %d, \"poll\": \"%s\", \"mix\": \"%s\", \"probe\": %d, \"free_kb\": %ld}}\n",
           stackm, ram, gran, mode, hogm, hog_target, nd, nthr, ncap, chunk, pollmode ? "events" : "status", mix, probe, meminfo("MemFree"));
    for (int t = 0; t < warm; t++) { nap(1); report("warm", t); }
    for (int d = 0; d < nd; d++) { if (gmax_inflight[d] > pmax_inflight) pmax_inflight = gmax_inflight[d]; gmax_inflight[d] = 0; }
    memset((void *)hist, 0, sizeof hist);
    for (int d = 0; d < nd; d++) for (int k = 0; k < nthr; k++) ws[d][k].maxever = 0;
    if (probe) { pthread_create(&pt, &at, probet, 0); while (probe_phase < 1) nap(0.05); nap(2); }
    long oom0 = vmst("oom_kill"), st0 = vmst("allocstall");
    if (strcmp(hogm, "none")) { hogrun = 1; pthread_create(&hogth, &at, hogmgr, 0); }
    for (int t = 0; t < secs; t++) { nap(1); report("pressure", t); }
    if (hogrun) { hogrun = 0; pthread_join(hogth, 0); }
    long oom1 = vmst("oom_kill"), st1 = vmst("allocstall");
    for (int t = 0; t < recover_s; t++) { nap(1); report("recover", t); }
    stopc = 1;
    for (int i = 0; i < ncap; i++) pthread_join(ct[i], 0);
    if (probe) pthread_join(pt, 0);
    stopw = 1;
    for (int i = 0; i < n; i++) pthread_join(th[i], 0);
    pthread_join(mt, 0);
    ull errs = 0, tot = 0, wm = 0, cd = 0, ci = 0, cf = 0, pm = 0, cm = 0, pl = 0;
    int fe = 0, le = 0;
    const char *lo = "", *eo = "";
    for (int d = 0; d < nd; d++) {
        for (int k = 0; k < nthr; k++) if (ws[d][k].maxever > gmax_inflight[d]) gmax_inflight[d] = ws[d][k].maxever;
        if (gmax_inflight[d] > wm && !(probe && d == 0)) wm = gmax_inflight[d];
        for (int k = 0; k < nthr; k++) { errs += ws[d][k].errs; tot += ws[d][k].n; if (ws[d][k].firsterr) fe = ws[d][k].firsterr; }
    }
    for (int i = 0; i < MAXD; i++) {
        cd += cs[i].done; ci += cs[i].invalid; cf += cs[i].failed; pl += cs[i].polls;
        if (cs[i].pausemax > pm) pm = cs[i].pausemax;
        if (cs[i].maxop > cm) { cm = cs[i].maxop; lo = cs[i].lastop; }
        if (cs[i].lasterr) { le = cs[i].lasterr; eo = cs[i].errop; }
    }
    printf("{\"result\": {\"mode\": \"%s\", \"hog\": \"%s\", \"poll\": \"%s\", \"chunk\": %d, \"secs\": %.0f, \"writes\": %llu, \"write_errors\": %llu, \"first_errno\": %d, "
           "\"max_write_inflight_ms_warm\": %.1f, \"max_write_inflight_ms\": %.1f, \"captures\": %llu, \"invalidated\": %llu, \"cap_op_failures\": %llu, \"cap_last_err\": %d, \"cap_err_op\": \"%s\", "
           "\"polls\": %llu, \"max_cap_op_ms\": %.1f, \"max_cap_op\": \"%s\", \"max_pause_ms\": %.1f, \"oom_kills\": %ld, \"allocstalls\": %ld, "
           "\"probe_first_ms\": %.1f, \"probe_clear_ms\": %.1f, \"probe_other_max_ms\": %.1f, \"granules_in_sets\": %llu, \"era_meta_used_max_blocks\": %d, \"era_meta_blocks\": %d, \"per_disk\": [",
           mode, hogm, pollmode ? "events" : "status", chunk, (ns() - s0) / 1e9, tot, errs, fe, pmax_inflight / 1e6, wm / 1e6, cd, ci, cf, le, eo, pl, cm / 1e6, lo, pm / 1e6,
           oom1 - oom0, st1 - st0, probe_first_ms, probe_clear_ms, probe_other_max_ms, sets_total + 0ull, emeta_used, emeta * 256);
    for (int d = 0; d < nd; d++) {
        ull c = 0, acc = 0, p[4] = { 0 };
        double q[4] = { 0.5, 0.99, 0.999, 1 };
        int j = 0;
        for (int b = 0; b < 512; b++) c += hist[d][b];
        for (int b = 0; b < 512 && c; b++) { acc += hist[d][b]; while (j < 4 && acc && acc >= q[j] * c) p[j++] = hv(b); }
        printf("%s{\"kind\": \"%c\", \"n\": %llu, \"p50_us\": %llu, \"p99_us\": %llu, \"p999_us\": %llu, \"max_ms\": %.1f}", d ? ", " : "", kind[d], c, p[0], p[1], p[2], gmax_inflight[d] / 1e6);
    }
    printf("]}}\n");
    fflush(stdout);
    teardown();
    return 0;
}

// ------------------------------------------------------------------ as /init of the VM
static void vminit(void) {
    mount("proc", "/proc", "proc", 0, 0);
    mount("sysfs", "/sys", "sysfs", 0, 0);
    mount("devtmpfs", "/dev", "devtmpfs", 0, 0);
    int c = open("/dev/console", O_RDWR);
    if (c >= 0) { dup2(c, 0); dup2(c, 1); dup2(c, 2); }
    static const char *mods[] = { "libcrc32c", "dm-bufio", "dm-persistent-data", "dm-bio-prison", "dm-thin-pool", "dm-snapshot", "dm-era", "brd" };
    for (unsigned i = 0; i < sizeof mods / sizeof *mods; i++) {
        char p[64];
        snprintf(p, 64, "/mod/%s.ko", mods[i]);
        int fd = open(p, O_RDONLY);
        if (fd < 0 || syscall(SYS_finit_module, fd, !strcmp(mods[i], "brd") ? "rd_nr=1 rd_size=65536" : "", 0)) printf("insmod %s: %s\n", p, strerror(errno));
        close(fd);
    }
    wrfile("/proc/sys/kernel/hung_task_timeout_secs", "10");
    wrfile("/proc/sys/kernel/hung_task_warnings", "100");
    wrfile("/proc/sys/kernel/printk", "8");
    char b[4096];
    int fd = open("/proc/cmdline", O_RDONLY), n = read(fd, b, 4095);
    b[n > 0 ? n : 0] = 0;
    close(fd);
    for (char *t = strtok(b, " \n"); t; t = strtok(0, " \n")) {
        if (!strncmp(t, "x.minfree=", 10)) wrfile("/proc/sys/vm/min_free_kbytes", t + 10);
        else if (!strncmp(t, "x.cow=", 6)) wrfile("/sys/module/dm_snapshot/parameters/snapshot_cow_threshold", t + 6);
        else if (!strncmp(t, "x.", 2)) opt(t + 2);
    }
    strcpy(selfexe, "/init");
    strcpy(raw, "/dev/vda");
    pid_t p = fork();
    if (!p) { run(); _exit(0); }
    int st;
    waitpid(p, &st, 0);
    printf("VM_DONE status %d\n", st);
    fflush(stdout);
    nap(0.5);
    reboot(RB_POWER_OFF);
    for (;;) pause();
}
int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IOLBF, 0);
    if (getpid() == 1) vminit();
    if (argc > 3 && !strcmp(argv[1], "hog")) return hog(argv[2], atol(argv[3]));
    if (argc > 3 && !strcmp(argv[1], "wd")) return watchdog(atoi(argv[2]), argv[3]);
    if (argc > 2 && !strcmp(argv[1], "run")) {
        if (readlink("/proc/self/exe", selfexe, 255) < 0) return 2;
        snprintf(raw, 128, "%s", argv[2]);
        for (int i = 3; i < argc; i++) opt(argv[i]);
        return run();
    }
    fprintf(stderr, "usage: see source\n");
    return 2;
}
