// ownerattr.c -- only an inode's owner, or a caller with CAP_FOWNER over its
// owner, may change its mode or set its times explicitly (EPERM otherwise);
// setting both times to now is also open to anyone who may write it (EACCES
// otherwise). A chmod drops set-group-ID unless the caller is in the file's
// group or holds CAP_FSETID over it; a chown drops set-user-ID, and
// set-group-ID by the same rule, which a caller that may not chmod the file
// may not do. A read-only mount refuses all of it EROFS first.
#include "t.h"
#include <grp.h>
#include <linux/capability.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/time.h>

static int e(long r) { return r < 0 ? errno : 0; }

static int dropcap(int cap) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2];
    if (syscall(SYS_capget, &h, d)) return -1;
    d[cap / 32].effective &= ~(1u << (cap % 32));
    return syscall(SYS_capset, &h, d);
}

static int wr(const char *p, const char *s) {
    int fd = open(p, O_WRONLY);
    if (fd < 0) return errno;
    int r = write(fd, s, strlen(s)), er = errno;
    close(fd);
    return r < 0 ? er : 0;
}

static int in(int (*fn)(void)) {
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) _exit(fn());
    int st = 0;
    waitpid(p, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

#define TRY(n, cond) \
    if (!(cond)) return n

static int modeOf(const char *p) {
    struct stat st;
    return stat(p, &st) ? -1 : (int)(st.st_mode & 07777);
}

static int become(uid_t u, gid_t g, int ngroups, gid_t *groups) {
    return setgroups(ngroups, groups) || setresgid(g, g, g) || setresuid(u, u, u);
}

static int rootPipe[2];

static int stranger(void) {
    TRY(1, become(2000, 2000, 0, 0) == 0);
    TRY(2, e(chmod("/tmp/o/f", 0600)) == EPERM);
    TRY(3, e(fchmodat(AT_FDCWD, "/tmp/o/f", 0600, 0)) == EPERM);
    int fd = open("/tmp/o/w", O_RDWR);
    TRY(4, fd >= 0);
    TRY(5, e(fchmod(fd, 0600)) == EPERM);
    struct timespec ts[2] = {{1000, 0}, {2000, 0}};
    TRY(6, e(utimensat(AT_FDCWD, "/tmp/o/f", ts, 0)) == EPERM);
    TRY(7, e(utimensat(AT_FDCWD, "/tmp/o/f", 0, 0)) == EACCES);
    struct timespec nows[2] = {{0, UTIME_NOW}, {0, UTIME_NOW}};
    TRY(8, e(utimensat(AT_FDCWD, "/tmp/o/f", nows, 0)) == EACCES);
    TRY(9, e(utimensat(AT_FDCWD, "/tmp/o/w", ts, 0)) == EPERM);
    TRY(10, e(futimens(fd, ts)) == EPERM);
    struct timeval tv[2] = {{1000, 0}, {2000, 0}};
    TRY(11, e(utimes("/tmp/o/w", tv)) == EPERM);
    struct timespec half[2] = {{0, UTIME_NOW}, {0, UTIME_OMIT}};
    TRY(12, e(utimensat(AT_FDCWD, "/tmp/o/w", half, 0)) == EPERM);
    TRY(13, e(utimensat(AT_FDCWD, "/tmp/o/w", 0, 0)) == 0);
    TRY(14, e(utimensat(AT_FDCWD, "/tmp/o/w", nows, 0)) == 0);
    TRY(15, e(futimens(fd, 0)) == 0);
    struct timespec omit[2] = {{0, UTIME_OMIT}, {0, UTIME_OMIT}};
    TRY(16, e(utimensat(AT_FDCWD, "/tmp/o/f", omit, 0)) == 0);
    TRY(17, e(fchmod(rootPipe[0], 0600)) == EPERM);
    int p[2];
    TRY(18, pipe(p) == 0 && e(fchmod(p[0], 0600)) == 0);
    TRY(19, modeOf("/tmp/o/f") == 0644 && modeOf("/tmp/o/w") == 0666);
    TRY(20, e(chmod("/mnt/f", 0600)) == EROFS && e(utimensat(AT_FDCWD, "/mnt/f", ts, 0)) == EROFS);
    TRY(21, e(chown("/mnt/f", 2000, -1)) == EROFS);
    TRY(22, e(chown("/tmp/o/s", -1, -1)) == EPERM && modeOf("/tmp/o/s") == 04755);
    TRY(23, e(chown("/tmp/o/f", -1, -1)) == 0);
    return 0;
}

static int owner(void) {
    TRY(30, become(2000, 2000, 0, 0) == 0);
    TRY(31, e(chmod("/tmp/o/g", 02755)) == 0 && modeOf("/tmp/o/g") == 0755);
    TRY(32, e(chmod("/tmp/o/g", 06755)) == 0 && modeOf("/tmp/o/g") == 04755);
    struct timespec ts[2] = {{1000, 0}, {2000, 0}};
    TRY(33, e(utimensat(AT_FDCWD, "/tmp/o/g", ts, 0)) == 0);
    struct stat st;
    TRY(34, stat("/tmp/o/g", &st) == 0 && st.st_atime == 1000 && st.st_mtime == 2000);
    TRY(35, e(chown("/tmp/o/k", -1, -1)) == 0 && modeOf("/tmp/o/k") == 0644);
    return 0;
}

static int ownerInGroup(void) {
    gid_t g = 1234;
    TRY(40, become(2000, 2000, 1, &g) == 0);
    TRY(41, e(chmod("/tmp/o/g", 02755)) == 0 && modeOf("/tmp/o/g") == 02755);
    return 0;
}

static int noFowner(void) {
    TRY(50, dropcap(CAP_FOWNER) == 0);
    TRY(51, e(chmod("/tmp/o/f", 0600)) == EPERM);
    struct timespec ts[2] = {{1000, 0}, {2000, 0}};
    TRY(52, e(utimensat(AT_FDCWD, "/tmp/o/f", ts, 0)) == EPERM);
    TRY(53, e(utimensat(AT_FDCWD, "/tmp/o/f", 0, 0)) == 0); // CAP_DAC_OVERRIDE writes it
    return 0;
}

static int noFsetid(void) {
    TRY(60, dropcap(CAP_FSETID) == 0);
    TRY(61, e(chmod("/tmp/o/f", 02644)) == 0 && modeOf("/tmp/o/f") == 0644);
    TRY(62, e(chmod("/tmp/o/r", 02644)) == 0 && modeOf("/tmp/o/r") == 02644);
    TRY(63, e(chown("/tmp/o/d", -1, -1)) == 0 && modeOf("/tmp/o/d") == 0644);
    return 0;
}

static int unmapped(void) {
    char b[64];
    uid_t u = geteuid();
    gid_t g = getegid();
    TRY(70, unshare(CLONE_NEWUSER) == 0);
    snprintf(b, sizeof b, "0 %d 1", u);
    TRY(71, wr("/proc/self/uid_map", b) == 0 && wr("/proc/self/setgroups", "deny") == 0);
    snprintf(b, sizeof b, "0 %d 1", g);
    TRY(72, wr("/proc/self/gid_map", b) == 0);
    TRY(73, e(chmod("/tmp/o/f", 0600)) == EPERM);
    struct timespec ts[2] = {{1000, 0}, {2000, 0}};
    TRY(74, e(utimensat(AT_FDCWD, "/tmp/o/f", ts, 0)) == EPERM);
    TRY(75, e(chmod("/tmp/o/r", 0640)) == 0);
    return 0;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    CHECK(mkdir("/tmp/o", 0755) == 0 || errno == EEXIST, "mkdir");
    writefile("/tmp/o/f", "f", 0644);
    writefile("/tmp/o/w", "w", 0666);
    writefile("/tmp/o/g", "g", 0755);
    writefile("/tmp/o/r", "r", 0644);
    writefile("/tmp/o/s", "s", 0644);
    writefile("/tmp/o/k", "k", 0644);
    writefile("/tmp/o/d", "d", 0644);
    writefile("/tmp/o/e", "e", 0644);
    CHECK(chmod("/tmp/o/w", 0666) == 0, "chmod w");
    CHECK(chown("/tmp/o/f", 1234, 1234) == 0 && chown("/tmp/o/w", 1234, 1234) == 0, "chown");
    CHECK(chown("/tmp/o/g", 2000, 1234) == 0, "chown g");
    CHECK(chown("/tmp/o/s", 1234, 1234) == 0 && chmod("/tmp/o/s", 04755) == 0, "a set-user-ID file");
    CHECK(chown("/tmp/o/k", 2000, 1234) == 0 && chmod("/tmp/o/k", 02644) == 0, "the owner's set-group-ID file");
    CHECK(chown("/tmp/o/d", 1234, 1234) == 0 && chmod("/tmp/o/d", 02644) == 0, "a set-group-ID file");
    CHECK(chown("/tmp/o/e", 1234, 1234) == 0 && chmod("/tmp/o/e", 02644) == 0, "another");
    CHECK(mount("/tmp/o", "/mnt", 0, MS_BIND, 0) == 0, "bind");
    CHECK(mount(0, "/mnt", 0, MS_BIND | MS_REMOUNT | MS_RDONLY, 0) == 0, "read-only");
    CHECK(pipe(rootPipe) == 0, "pipe");
    int st;
    CHECK((st = in(stranger)) == 0, "a stranger: step %d", st);
    CHECK((st = in(owner)) == 0, "the owner outside the group: step %d", st);
    CHECK((st = in(ownerInGroup)) == 0, "the owner in the group: step %d", st);
    CHECK((st = in(noFowner)) == 0, "root without CAP_FOWNER: step %d", st);
    CHECK((st = in(noFsetid)) == 0, "root without CAP_FSETID: step %d", st);
    CHECK((st = in(unmapped)) == 0, "root of a namespace not mapping the owner: step %d", st);
    CHECK(chown("/tmp/o/e", -1, -1) == 0 && modeOf("/tmp/o/e") == 02644, "root's chown keeps set-group-ID");
    CHECK(chown("/tmp/o/e", -1, -1) == 0 && chmod("/tmp/o/e", 02654) == 0 && chown("/tmp/o/e", -1, -1) == 0 &&
              modeOf("/tmp/o/e") == 0654,
          "but not of a group-executable file");
    CHECK(umount2("/mnt", 0) == 0, "umount");
    DONE();
}
