// mntsbheld.c -- a read-only remount of the superblock refuses changes made
// through descriptors opened before it, as Linux's mnt_want_write checks the
// mount of a held path at each change: a create, mkdir, unlink, rename,
// link, chmod, chown or utimes relative to a held directory, a chown, utimes
// or xattr change of a held file or O_PATH descriptor, and statfs of one
// reports ST_RDONLY; in a copy of the mount namespace too. A remount
// read-write lets them change again.
#include "t.h"
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/xattr.h>

#define ST_RDONLY 1

static int mk(const char *p) { return mkdir(p, 0755) == 0 || errno == EEXIST; }
static int e(long r) { return r < 0 ? errno : 0; }

static int dfd, rfd, pfd;

static int creates(void) {
    int fd = openat(dfd, "new", O_CREAT | O_WRONLY, 0644);
    if (fd < 0) return errno;
    close(fd);
    unlinkat(dfd, "new", 0);
    return 0;
}

static int fdro(int fd) {
    struct statfs s;
    return fstatfs(fd, &s) == 0 && (s.f_flags & ST_RDONLY);
}

// refused counts the changes through the held descriptors that fail EROFS.
static int refused(void) {
    int n = 0;
    n += creates() == EROFS;
    n += e(mkdirat(dfd, "d2", 0755)) == EROFS;
    n += e(unlinkat(dfd, "g", 0)) == EROFS;
    n += e(unlinkat(dfd, "d", AT_REMOVEDIR)) == EROFS;
    n += e(renameat(dfd, "h", dfd, "h2")) == EROFS;
    n += e(linkat(dfd, "f", dfd, "l", 0)) == EROFS;
    n += e(symlinkat("x", dfd, "s")) == EROFS;
    n += e(fchmodat(dfd, "f", 0600, 0)) == EROFS;
    n += e(fchownat(dfd, "f", 0, 0, 0)) == EROFS;
    n += e(utimensat(dfd, "f", 0, 0)) == EROFS;
    n += e(fchmod(dfd, 0700)) == EROFS;
    n += e(fchown(rfd, 0, 0)) == EROFS;
    n += e(futimens(rfd, 0)) == EROFS;
    n += e(fchownat(pfd, "", 0, 0, AT_EMPTY_PATH)) == EROFS;
    n += e(fsetxattr(rfd, "user.x", "1", 1, 0)) == EROFS;
    n += e(fremovexattr(rfd, "user.x")) == EROFS;
    return n;
}
#define ALL 16

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(mk("/sb") && mk("/sb/a") && mount("none", "/sb/a", "tmpfs", 0, 0) == 0, "tmpfs");
    writefile("/sb/a/f", "x", 0644);
    writefile("/sb/a/g", "x", 0644);
    writefile("/sb/a/h", "x", 0644);
    CHECK(mk("/sb/a/d"), "a directory");
    dfd = open("/sb/a", O_RDONLY | O_DIRECTORY);
    rfd = open("/sb/a/f", O_RDONLY);
    pfd = open("/sb/a/f", O_PATH);
    CHECK(dfd >= 0 && rfd >= 0 && pfd >= 0, "held descriptors");
    CHECK(!fdro(dfd) && creates() == 0, "writable before the remount");

    CHECK(mount("none", "/sb/a", 0, MS_REMOUNT | MS_RDONLY, 0) == 0, "remount the superblock read-only");
    int n = refused();
    CHECK(n == ALL, "every change through a held descriptor is EROFS: %d of %d", n, ALL);
    CHECK(fdro(dfd) && fdro(rfd), "fstatfs reports ST_RDONLY");
    CHECK(e(setxattr("/sb/a/f", "user.x", "1", 1, 0)) == EROFS, "setxattr of a path is EROFS first");

    pid_t pid = fork();
    if (pid == 0) _exit(unshare(CLONE_NEWNS) == 0 && refused() == ALL ? 0 : 1);
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0, "and in a copy of the namespace: %#x", st);

    CHECK(mount("none", "/sb/a", 0, MS_REMOUNT, 0) == 0, "remount read-write");
    CHECK(!fdro(dfd) && creates() == 0, "a held directory creates again: %d", creates());
    CHECK(e(mkdirat(dfd, "d2", 0755)) == 0 && e(unlinkat(dfd, "d2", AT_REMOVEDIR)) == 0, "mkdirat and rmdir again");
    CHECK(e(fchown(rfd, 0, 0)) == 0 && e(futimens(rfd, 0)) == 0 && e(fchmod(dfd, 0755)) == 0, "a held file changes again");
    DONE();
}
