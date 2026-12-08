// fdtty.c -- /proc/self/fd/<n> of a terminal reads as Linux's d_path of its
// open, as other devices' do (fdspecial.c): a pty slave opened at /dev/pts/N
// or through a bind of it, the controlling terminal through /dev/tty or a node
// mknod made for it, each at the path it was opened at; a detached bind's
// within its mount. fstat of the terminal is the node it was opened through,
// which a stat through its link finds.
#include "t.h"
#include <sched.h>
#include <sys/ioctl.h>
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

static const char *lnk(int fd) {
    static char bufs[4][512];
    static int n;
    char *b = bufs[n++ % 4], p[64];
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    int r = readlink(p, b, sizeof bufs[0] - 1);
    b[r < 0 ? 0 : r] = 0;
    return b;
}

static int same(struct stat *a, struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_rdev == b->st_rdev;
}

// expect checks fd's link reads as want and its fstat is the node at path,
// which stat of the link finds too.
static void expect(const char *what, int fd, const char *want, const char *path) {
    CHECK(fd >= 0, "%s: open", what);
    CHECK(!strcmp(lnk(fd), want), "%s: %s want %s", what, lnk(fd), want);
    char p[64];
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    struct stat a, b, c;
    CHECK(fstat(fd, &a) == 0 && stat(path, &b) == 0 && same(&a, &b), "%s: fstat is not %s", what, path);
    CHECK(stat(p, &c) == 0 && same(&a, &c), "%s: stat of its link", what);
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    const char *base = argc > 1 ? argv[1] : "/ttys";
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK((mkdir(base, 0755) == 0 || errno == EEXIST) && mount("none", base, "tmpfs", 0, 0) == 0, "tmpfs");
    int m = posix_openpt(O_RDWR | O_NOCTTY);
    CHECK(m >= 0 && grantpt(m) == 0 && unlockpt(m) == 0, "openpt");
    char pts[64];
    snprintf(pts, sizeof pts, "%s", ptsname(m));
    expect("pts", open(pts, O_RDWR | O_NOCTTY), pts, pts);

    writefile(at(base, "bt"), "", 0644);
    CHECK(mount(pts, at(base, "bt"), 0, MS_BIND, 0) == 0, "bind pts");
    int b = open(at(base, "bt"), O_RDWR | O_NOCTTY);
    expect("bound pts", b, at(base, "bt"), at(base, "bt"));
    CHECK(umount2(at(base, "bt"), MNT_DETACH) == 0, "detach");
    CHECK(!strcmp(lnk(b), "/"), "detached bound pts: %s", lnk(b));
    close(b);

    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        fails = 0;
        int s = -1;
        CHECK(setsid() > 0 && (s = open(pts, O_RDWR)) >= 0, "session with a terminal");
        expect("/dev/tty", open("/dev/tty", O_RDWR), "/dev/tty", "/dev/tty");
        if (mknod(at(base, "ctty"), S_IFCHR | 0666, makedev(5, 0)) == 0)
            expect("mknod /dev/tty", open(at(base, "ctty"), O_RDWR), at(base, "ctty"), at(base, "ctty"));
        else
            CHECK(errno == EPERM, "mknod");
        exit(fails != 0);
    }
    int st;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0, "child");
    DONE();
}
