// killprivw.c -- a write removes a file's set-user-ID bit (file_remove_privs)
// before any data reaches it, once the write is checked and has bytes to
// write: so a write whose buffer faults (EFAULT) has still removed it, by
// write, pwrite, writev, an O_APPEND write; a write of no bytes removes
// nothing. Splice, sendfile and copy_file_range of bytes into the file, any
// fallocate and ftruncate remove it too, even one that changes nothing. The
// writer lacks CAP_FSETID; the checks run on the root filesystem and a tmpfs.
#include "t.h"
#include <linux/capability.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/uio.h>

static const char *at(const char *dir, const char *name) {
    static char bufs[8][512];
    static int n;
    char *b = bufs[n++ % 8];
    snprintf(b, sizeof bufs[0], "%s/%s", dir, name);
    return b;
}

static int modeOf(int fd) {
    struct stat st;
    return fstat(fd, &st) ? -1 : (int)(st.st_mode & 07777);
}

static int fresh(const char *p, int flags) {
    unlink(p);
    int fd = open(p, O_CREAT | O_RDWR | flags, 0755);
    if (fd >= 0 && (write(fd, "abcd", 4) != 4 || fchmod(fd, 04755) != 0)) return -1;
    return fd;
}

static void kept(const char *what, int fd) { CHECK(modeOf(fd) == 04755, "%s: mode %o", what, modeOf(fd)); }
static void removed(const char *what, int fd) { CHECK(modeOf(fd) == 0755, "%s: mode %o", what, modeOf(fd)); }

static void checks(const char *B) {
    const char *f = at(B, "f");
    int fd;

    fd = fresh(f, 0);
    CHECK(write(fd, "", 0) == 0, "empty write");
    kept("write of no bytes", fd);
    errno = 0;
    CHECK(write(fd, NULL, 4) == -1 && errno == EFAULT, "faulting write");
    removed("faulting write", fd);
    close(fd);

    fd = fresh(f, 0);
    errno = 0;
    CHECK(pwrite(fd, NULL, 4, 0) == -1 && errno == EFAULT, "faulting pwrite");
    removed("faulting pwrite", fd);
    close(fd);

    fd = fresh(f, 0);
    struct iovec iv[2] = {{NULL, 4}, {"x", 1}};
    errno = 0;
    CHECK(writev(fd, iv, 2) == -1 && errno == EFAULT, "faulting writev");
    removed("faulting writev", fd);
    close(fd);

    fd = fresh(f, O_APPEND);
    errno = 0;
    CHECK(write(fd, NULL, 4) == -1 && errno == EFAULT, "faulting append");
    removed("faulting append", fd);
    close(fd);

    fd = fresh(f, 0);
    CHECK(write(fd, "efgh", 4) == 4, "write");
    removed("write", fd);
    close(fd);

    int p[2];
    CHECK(pipe(p) == 0 && write(p[1], "xy", 2) == 2, "pipe");
    fd = fresh(f, 0);
    CHECK(splice(p[0], 0, fd, 0, 2, 0) == 2, "splice");
    removed("splice", fd);
    close(fd);

    int src = open(at(B, "src"), O_CREAT | O_RDWR, 0644);
    CHECK(src >= 0 && write(src, "data", 4) == 4, "source");
    fd = fresh(f, 0);
    off_t o = 0;
    CHECK(sendfile(fd, src, &o, 4) == 4, "sendfile");
    removed("sendfile", fd);
    close(fd);

    fd = fresh(f, 0);
    loff_t oi = 0;
    CHECK(copy_file_range(src, &oi, fd, 0, 4, 0) == 4, "copy_file_range");
    removed("copy_file_range", fd);
    close(fd);

    fd = fresh(f, 0);
    CHECK(fallocate(fd, 0, 0, 8192) == 0, "fallocate");
    removed("fallocate", fd);
    close(fd);

    fd = fresh(f, 0);
    CHECK(ftruncate(fd, 2) == 0, "ftruncate");
    removed("ftruncate", fd);
    close(fd);

    fd = fresh(f, 0);
    CHECK(ftruncate(fd, 4) == 0, "ftruncate to its size");
    removed("ftruncate to its size", fd);
    close(fd);

    fd = fresh(f, 0);
    CHECK(fallocate(fd, 0, 0, 2) == 0, "fallocate within");
    removed("fallocate within its size", fd);
    close(fd);

    fd = fresh(f, 0);
    CHECK(fallocate(fd, FALLOC_FL_KEEP_SIZE, 0, 8192) == 0, "fallocate keep size");
    removed("fallocate keeping its size", fd);
    close(fd);

    fd = fresh(f, 0);
    CHECK(fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0, 2) == 0, "punch");
    removed("punched hole", fd);
    close(fd);

    fd = fresh(f, 0);
    oi = 4;
    CHECK(copy_file_range(src, &oi, fd, 0, 4, 0) == 0, "copy_file_range at its end");
    kept("copy_file_range of nothing", fd);
    o = 4;
    CHECK(sendfile(fd, src, &o, 4) == 0, "sendfile at its end");
    kept("sendfile of nothing", fd);
    int q[2];
    CHECK(pipe2(q, O_NONBLOCK) == 0, "pipe2");
    errno = 0;
    CHECK(splice(q[0], 0, fd, 0, 4, SPLICE_F_NONBLOCK) == -1 && errno == EAGAIN, "splice of an empty pipe");
    kept("splice of nothing", fd);
    close(fd);
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    const char *B = argc > 1 ? argv[1] : "/kpw";
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(mkdir(B, 0755) == 0 || errno == EEXIST, "mkdir");
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2];
    CHECK(syscall(SYS_capget, &h, d) == 0, "capget");
    d[0].effective &= ~(1u << CAP_FSETID);
    CHECK(syscall(SYS_capset, &h, d) == 0, "capset");
    checks(B);
    CHECK(mount("none", B, "tmpfs", 0, 0) == 0, "tmpfs");
    checks(B);
    DONE();
}
