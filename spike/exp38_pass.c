// exp38: which NVMe and SCSI passthrough ioctls a process may send to a block device. READ COMMANDS ONLY: nothing here writes.
//   exp38_pass <device path | fd:N> <nsid>
// Prints one line of JSON: per call the return value, errno and, for an answered read, "answered". Lab code.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <linux/nvme_ioctl.h>
#include <scsi/sg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

static char buf[4096] __attribute__((aligned(4096)));
static int first = 1;
static void out(const char *name, int r) {
    printf("%s\"%s\": {\"rc\": %d, \"errno\": %d, \"error\": \"%s\"}", first ? "{" : ", ", name, r, r < 0 ? errno : 0, r < 0 ? strerrorname_np(errno) : r > 0 ? "NVME_STATUS" : "ANSWERED");
    first = 0;
}
// NVME_URING_CMD_IO as a read of one block at LBA 0; 0 when the command completed with status 0
static int uring_read(int fd, unsigned nsid) {
    struct io_uring_params p;
    memset(&p, 0, sizeof p);
    p.flags = IORING_SETUP_SQE128 | IORING_SETUP_CQE32;
    int ring = syscall(SYS_io_uring_setup, 4, &p);
    if (ring < 0) { errno = errno ? errno : ENOSYS; return -1; }
    size_t sz = p.sq_off.array + p.sq_entries * 4, cz = p.cq_off.cqes + p.cq_entries * 32;
    char *sq = mmap(0, sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, ring, IORING_OFF_SQ_RING);
    char *cq = mmap(0, cz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, ring, IORING_OFF_CQ_RING);
    char *sqe = mmap(0, p.sq_entries * 128, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, ring, IORING_OFF_SQES);
    if (sq == MAP_FAILED || cq == MAP_FAILED || sqe == MAP_FAILED) return -1;
    struct io_uring_sqe *e = (void *)sqe;
    memset(e, 0, 128);
    e->opcode = IORING_OP_URING_CMD;
    e->fd = fd;
    e->cmd_op = NVME_URING_CMD_IO;
    struct nvme_uring_cmd *c = (void *)e->cmd;
    c->opcode = 0x02;
    c->nsid = nsid;
    c->addr = (uintptr_t)buf;
    c->data_len = 512;
    c->cdw12 = 0;
    *(unsigned *)(sq + p.sq_off.array) = 0;
    __atomic_store_n((unsigned *)(sq + p.sq_off.tail), 1, __ATOMIC_RELEASE);
    int r = syscall(SYS_io_uring_enter, ring, 1, 1, IORING_ENTER_GETEVENTS, 0, 0);
    if (r < 0) return -1;
    struct io_uring_cqe *q = (void *)(cq + p.cq_off.cqes);
    if (q->res < 0) { errno = -q->res; return -1; }
    return 0;
}
int main(int c, char **v) {
    if (c < 3) return 2;
    unsigned nsid = atoi(v[2]);
    int fd = strncmp(v[1], "fd:", 3) ? open(v[1], O_RDWR) : atoi(v[1] + 3);
    if (fd < 0) { printf("{\"open\": {\"rc\": -1, \"errno\": %d}}\n", errno); return 0; }
    struct nvme_passthru_cmd a = { .opcode = 0x02, .nsid = nsid, .addr = (uintptr_t)buf, .data_len = 512, .cdw10 = 0, .cdw11 = 0, .cdw12 = 0 };
    out("NVME_IOCTL_IO_CMD_read", ioctl(fd, NVME_IOCTL_IO_CMD, &a));
    struct nvme_passthru_cmd64 a64 = { .opcode = 0x02, .nsid = nsid, .addr = (uintptr_t)buf, .data_len = 512 };
    out("NVME_IOCTL_IO64_CMD_read", ioctl(fd, NVME_IOCTL_IO64_CMD, &a64));
    struct nvme_user_io io = { .opcode = 0x02, .nblocks = 0, .addr = (uintptr_t)buf, .slba = 0 };
    out("NVME_IOCTL_SUBMIT_IO_read", ioctl(fd, NVME_IOCTL_SUBMIT_IO, &io));
    struct nvme_passthru_cmd ad = { .opcode = 0x06, .addr = (uintptr_t)buf, .data_len = 4096, .cdw10 = 1 };
    out("NVME_IOCTL_ADMIN_CMD_identify", ioctl(fd, NVME_IOCTL_ADMIN_CMD, &ad));
    out("NVME_URING_CMD_IO_read", uring_read(fd, nsid));
    unsigned char cdb[6] = { 0x12, 0, 0, 0, 36, 0 }, sense[32];
    sg_io_hdr_t h = { .interface_id = 'S', .dxfer_direction = SG_DXFER_FROM_DEV, .cmd_len = 6, .mx_sb_len = sizeof sense, .dxfer_len = 36, .dxferp = buf, .cmdp = cdb, .sbp = sense, .timeout = 5000 };
    out("SG_IO_inquiry", ioctl(fd, SG_IO, &h));
    printf("}\n");
    return 0;
}
