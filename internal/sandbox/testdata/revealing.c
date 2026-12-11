// revealing.c -- root of a new user namespace may mount proc or sysfs only
// where a mount of the same type in its mount namespace already shows the
// whole filesystem (mount_too_revealing): with flags no stricter than the new
// mount's, and no locked mount on it covering anything but a directory that
// is always empty. The new mount keeps that mount's locked read-only flag.
#include "t.h"
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/vfs.h>

#define RV "/tmp/rv"

static long fstype(const char *p) {
    struct statfs s;
    return statfs(p, &s) == 0 ? (long)s.f_type : -1;
}

static int e(long r) { return r < 0 ? errno : 0; }

static int wr(const char *p, const char *s) {
    int fd = open(p, O_WRONLY);
    if (fd < 0) return errno;
    int r = write(fd, s, strlen(s)), err = errno;
    close(fd);
    return r < 0 ? err : 0;
}

static int reap(pid_t p) {
    int st = 0;
    waitpid(p, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 100;
}

enum { PROC = 1, SYSRW = 2, SYSRO = 4, KEEPSRO = 8, ODD = 64 };

// try mounts fstype on RV with flags: bit if it may, 0 if EPERM.
static int try(const char *fstype, unsigned long flags, int bit) {
    int r = e(mount(fstype, RV, fstype, flags, 0));
    if (r == EPERM) return 0;
    if (r != 0) return ODD;
    if (bit == SYSRO && e(mount(0, RV, 0, MS_REMOUNT | MS_BIND, 0)) == EPERM) bit |= KEEPSRO;
    umount2(RV, MNT_DETACH);
    return bit;
}

// probe returns what pid 1 of a new user, mount, pid and network namespace
// may mount.
static int probe(void) {
    int ready[2], go[2];
    char b;
    CHECK(pipe(ready) == 0 && pipe(go) == 0, "pipes");
    pid_t c = fork();
    if (c == 0) {
        if (unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET) != 0) _exit(120);
        write(ready[1], "u", 1);
        if (read(go[0], &b, 1) != 1) _exit(121);
        if (setresuid(0, 0, 0) || setresgid(0, 0, 0)) _exit(122);
        pid_t k = fork();
        if (k == 0) _exit(try("proc", 0, PROC) | try("sysfs", 0, SYSRW) | try("sysfs", MS_RDONLY, SYSRO));
        _exit(reap(k));
    }
    CHECK(read(ready[0], &b, 1) == 1, "child in its namespaces");
    char p[64];
    snprintf(p, sizeof p, "/proc/%d/uid_map", c);
    CHECK(wr(p, "0 0 1\n") == 0, "uid_map");
    snprintf(p, sizeof p, "/proc/%d/setgroups", c);
    CHECK(wr(p, "deny") == 0, "setgroups");
    snprintf(p, sizeof p, "/proc/%d/gid_map", c);
    CHECK(wr(p, "0 0 1\n") == 0, "gid_map");
    write(go[1], "g", 1);
    close(ready[0]), close(ready[1]), close(go[0]), close(go[1]);
    return reap(c);
}

int main(void) {
    mkdir("/tmp", 01777);
    mkdir(RV, 0755);
    const int visible = PROC | SYSRO | KEEPSRO;
    int r = probe();
    CHECK(r == visible, "proc and read-only sysfs, read-only kept: %d", r);

    CHECK(unshare(CLONE_NEWNS) == 0 && mount(0, "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "own mount namespace");
    CHECK(mount("t", "/proc/sys", "tmpfs", 0, 0) == 0, "cover /proc/sys");
    CHECK(mount("t", "/sys/kernel", "tmpfs", 0, 0) == 0, "cover /sys/kernel");
    CHECK(fstype("/proc/sys") == 0x01021994 && fstype("/sys/kernel") == 0x01021994, "covered by tmpfs");
    r = probe();
    CHECK(r == 0, "neither with a locked mount covering their files: %d", r);
    CHECK(umount2("/proc/sys", 0) == 0, "uncover /proc/sys");
    CHECK(umount2("/sys/kernel", 0) == 0, "uncover /sys/kernel");
    CHECK(fstype("/proc/sys") == 0x9fa0 && fstype("/sys/kernel") == 0x62656572, "uncovered");

    CHECK(mount("t", "/proc/sys/fs/binfmt_misc", "tmpfs", 0, 0) == 0, "cover binfmt_misc");
    r = probe();
    CHECK(r == visible, "an always empty directory covered hides nothing: %d", r);
    DONE();
}
