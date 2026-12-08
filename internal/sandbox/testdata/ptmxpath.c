// ptmxpath.c -- a terminal device opens only through its devpts, as Linux's
// drivers find it: a pty slave (136:N) on any other filesystem fails EIO
// (pts_unix98_lookup), and a ptmx (5:2) off devpts uses the devpts mounted
// at "pts" beside it in its mount (devpts_acquire): with no "pts" there, or a
// ptmx that is a mount's root (a bind of the node), ENOENT; with a "pts" that
// is not a devpts root, ENODEV. A bind of a slave or a ptmx of devpts opens.
// mknod'd nodes are checked where mknod is allowed (not in a user namespace).
#include "t.h"
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>

static const char *at(const char *dir, const char *name) {
    static char bufs[8][512];
    static int n;
    char *b = bufs[n++ % 8];
    snprintf(b, sizeof bufs[0], "%s/%s", dir, name);
    return b;
}

static int mk(const char *p) { return mkdir(p, 0755) == 0 || errno == EEXIST; }

static void opens(const char *what, const char *p, int want) {
    int fd = open(p, O_RDWR | O_NOCTTY);
    if (want == 0) CHECK(fd >= 0, "%s: open %s", what, p);
    else CHECK(fd < 0 && errno == want, "%s: open %s gave %d, want errno %d", what, p, fd, want);
    if (fd >= 0) close(fd);
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    const char *B = argc > 1 ? argv[1] : "/ptmxp";
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(mk(B) && mount("none", B, "tmpfs", 0, 0) == 0, "tmpfs");
    int m = posix_openpt(O_RDWR | O_NOCTTY);
    CHECK(m >= 0 && grantpt(m) == 0 && unlockpt(m) == 0, "openpt");
    char pts[64];
    snprintf(pts, sizeof pts, "%s", ptsname(m));
    struct stat ps;
    CHECK(stat(pts, &ps) == 0, "stat %s", pts);

    writefile(at(B, "slave"), "", 0644);
    CHECK(mount(pts, at(B, "slave"), 0, MS_BIND, 0) == 0, "bind pts");
    opens("bound slave", at(B, "slave"), 0);
    writefile(at(B, "ptmx"), "", 0644);
    CHECK(mount("/dev/ptmx", at(B, "ptmx"), 0, MS_BIND, 0) == 0, "bind ptmx");
    opens("bound ptmx", at(B, "ptmx"), ENOENT);
    CHECK(mk(at(B, "dp")) && mount("devpts", at(B, "dp"), "devpts", 0, "newinstance,ptmxmode=0666") == 0, "devpts");
    opens("ptmx of a devpts", at(B, "dp/ptmx"), 0);
    CHECK(mk(at(B, "rdv")) && mount("/dev", at(B, "rdv"), 0, MS_BIND | MS_REC, 0) == 0, "rbind /dev");
    opens("ptmx of a recursive bind of /dev", at(B, "rdv/ptmx"), 0);

    if (mknod(at(B, "s"), S_IFCHR | 0600, ps.st_rdev) == 0) {
        opens("mknod'd slave", at(B, "s"), EIO);
        CHECK(mk(at(B, "a")) && mknod(at(B, "a/ptmx"), S_IFCHR | 0666, makedev(5, 2)) == 0, "mknod ptmx");
        opens("mknod'd ptmx, no pts", at(B, "a/ptmx"), ENOENT);
        CHECK(mk(at(B, "a/pts")), "mkdir pts");
        opens("mknod'd ptmx, plain pts", at(B, "a/ptmx"), ENODEV);
        CHECK(mount("devpts", at(B, "a/pts"), "devpts", 0, "newinstance,ptmxmode=0666") == 0, "devpts at pts");
        opens("mknod'd ptmx beside a devpts", at(B, "a/ptmx"), 0);
        CHECK(umount2(at(B, "a/pts"), MNT_DETACH) == 0, "umount pts");
        writefile(at(B, "a/pts/x"), "", 0644);
        opens("mknod'd ptmx, pts unmounted", at(B, "a/ptmx"), ENODEV);
    } else {
        CHECK(errno == EPERM, "mknod");
        printf("mknod not allowed: its checks skipped\n");
    }
    DONE();
}
