// exp28: device-mapper ioctls without udev synchronisation or child processes (throwaway lab code).
#pragma once
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/dm-ioctl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#define DMBUF 65536
static int dm_fd = -1;
static __thread char dm_buf[DMBUF] __attribute__((aligned(16)));

static int dm_open_ctl(void) {
    if (dm_fd >= 0) return 0;
    dm_fd = open("/dev/mapper/control", O_RDWR | O_CLOEXEC);
    if (dm_fd < 0) {
        mkdir("/dev/mapper", 0755);
        mknod("/dev/mapper/control", S_IFCHR | 0600, makedev(10, 236));
        dm_fd = open("/dev/mapper/control", O_RDWR | O_CLOEXEC);
    }
    return dm_fd < 0 ? -errno : 0;
}
static struct dm_ioctl *dm_init(const char *name, const char *uuid, uint32_t flags) {
    memset(dm_buf, 0, sizeof(struct dm_ioctl) + 512);
    struct dm_ioctl *d = (void *)dm_buf;
    d->version[0] = 4;
    d->data_size = DMBUF;
    d->data_start = sizeof *d;
    d->flags = flags;
    if (name) strncpy(d->name, name, sizeof d->name - 1);
    if (uuid) strncpy(d->uuid, uuid, sizeof d->uuid - 1);
    return d;
}
static int dm_do(unsigned long cmd) {
    dm_open_ctl();
    return ioctl(dm_fd, cmd, dm_buf) < 0 ? -errno : 0;
}

int dmx_create(const char *name, const char *uuid) { dm_init(name, uuid, 0); return dm_do(DM_DEV_CREATE); }
int dmx_load(const char *name, uint64_t sectors, const char *type, const char *params, int ro) {
    struct dm_ioctl *d = dm_init(name, NULL, ro ? DM_READONLY_FLAG : 0);
    struct dm_target_spec *t = (void *)(dm_buf + sizeof *d);
    memset(t, 0, sizeof *t);
    t->length = sectors;
    strncpy(t->target_type, type, sizeof t->target_type - 1);
    char *p = (char *)(t + 1);
    size_t n = strlen(params) + 1;
    memcpy(p, params, n);
    t->next = (sizeof *t + n + 7) & ~7u;
    d->target_count = 1;
    d->data_size = sizeof *d + t->next + 64;
    return dm_do(DM_TABLE_LOAD);
}
int dmx_suspend(const char *name, int noflush) {
    dm_init(name, NULL, DM_SUSPEND_FLAG | DM_SKIP_LOCKFS_FLAG | (noflush ? DM_NOFLUSH_FLAG : 0));
    return dm_do(DM_DEV_SUSPEND);
}
int dmx_resume(const char *name) { dm_init(name, NULL, 0); return dm_do(DM_DEV_SUSPEND); }
int dmx_remove(const char *name) { dm_init(name, NULL, 0); return dm_do(DM_DEV_REMOVE); }
int dmx_clear(const char *name) { dm_init(name, NULL, 0); return dm_do(DM_TABLE_CLEAR); }
int dmx_message(const char *name, const char *msg) {
    struct dm_ioctl *d = dm_init(name, NULL, 0);
    struct dm_target_msg *m = (void *)(dm_buf + sizeof *d);
    m->sector = 0;
    strcpy(m->message, msg);
    return dm_do(DM_TARGET_MSG);
}
// The device's event counter: takes no target lock. Negative errno on failure.
long dmx_events(const char *name) {
    dm_init(name, NULL, 0);
    int r = dm_do(DM_DEV_STATUS);
    return r ? r : (long)((struct dm_ioctl *)dm_buf)->event_nr;
}
int dmx_minor(const char *name, int *major_out) {
    dm_init(name, NULL, 0);
    int r = dm_do(DM_DEV_STATUS);
    if (r) return r;
    uint64_t dev = ((struct dm_ioctl *)dm_buf)->dev;
    if (major_out) *major_out = major(dev);
    return minor(dev);
}
// Every target of the live table: "start length type params;" each. Negative errno, or the length of the text.
int dmx_table(const char *name, char *out, int outlen) {
    struct dm_ioctl *d = dm_init(name, NULL, DM_NOFLUSH_FLAG | DM_STATUS_TABLE_FLAG);
    int r = dm_do(DM_TABLE_STATUS), n = 0;
    if (r) return r;
    if (d->flags & DM_BUFFER_FULL_FLAG) return -E2BIG;
    char *p = dm_buf + d->data_start;
    for (unsigned i = 0; i < d->target_count; i++) {
        struct dm_target_spec *t = (void *)p;
        n += snprintf(out + n, outlen > n ? outlen - n : 0, "%llu %llu %s %s;", (unsigned long long)t->sector_start, (unsigned long long)t->length, t->target_type, (char *)(t + 1));
        p = dm_buf + d->data_start + t->next;
    }
    if (d->flags & DM_INACTIVE_PRESENT_FLAG) n += snprintf(out + n, outlen > n ? outlen - n : 0, "inactive");
    return n >= outlen ? -E2BIG : n;
}
int dmx_suspended(const char *name) { dm_init(name, NULL, 0); int r = dm_do(DM_DEV_STATUS); return r ? r : !!(((struct dm_ioctl *)dm_buf)->flags & DM_SUSPEND_FLAG); }
// The first target's status line, or its table line.
int dmx_status(const char *name, char *out, int outlen, int noflush, int table) {
    struct dm_ioctl *d = dm_init(name, NULL, (noflush ? DM_NOFLUSH_FLAG : 0) | (table ? DM_STATUS_TABLE_FLAG : 0));
    int r = dm_do(DM_TABLE_STATUS);
    if (r) return r;
    if (!d->target_count) { out[0] = 0; return 0; }
    struct dm_target_spec *t = (void *)(dm_buf + d->data_start);
    snprintf(out, outlen, "%s", (char *)(t + 1));
    return 0;
}
