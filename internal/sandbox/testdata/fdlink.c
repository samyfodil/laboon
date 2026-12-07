// fdlink.c -- /proc/self/fd/<n> of a file, a directory and an O_PATH
// descriptor whose mount has since moved or gone, as Linux has it: the link is
// d_path of the open file's mount and dentry from the reader's root. A mount
// detached by umount2(MNT_DETACH), its own or a parent's, leaves the path
// within that mount ("/f"); a mount moved with MS_MOVE shows where it is now;
// an unlinked file or removed directory adds " (deleted)". Following the link
// reaches the same object; a pipe's link keeps its "pipe:[ino]" name.
#include "t.h"
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>

static char S[256], B[256], M[256], T[256], P[256];

static int mk(const char *p) { return mkdir(p, 0755) == 0 || errno == EEXIST; }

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

// reaches is whether opening and stat'ing /proc/self/fd/<fd> both find the
// object fd has open.
static int reaches(int fd) {
    char p[64];
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    struct stat a, b, c;
    if (fstat(fd, &a) != 0) return 0;
    int o = open(p, O_RDONLY);
    if (o < 0) return 0;
    int ok = fstat(o, &b) == 0 && a.st_dev == b.st_dev && a.st_ino == b.st_ino;
    close(o);
    return ok && stat(p, &c) == 0 && a.st_dev == c.st_dev && a.st_ino == c.st_ino;
}

// fds is a regular file, a directory, and O_PATH descriptors of each.
struct fds {
    int f, d, pf, pd;
};

static struct fds openAll(const char *dir) {
    struct fds x = {
        open(at(dir, "f"), O_RDONLY),
        open(at(dir, "d"), O_RDONLY | O_DIRECTORY),
        open(at(dir, "f"), O_PATH),
        open(at(dir, "d"), O_PATH | O_DIRECTORY),
    };
    return x;
}

static void closeAll(struct fds x) {
    close(x.f);
    close(x.d);
    close(x.pf);
    close(x.pd);
}

// expect checks each link of x reads as dir's "f" or "d" with suffix, and
// that it reaches the object.
static void expect(const char *what, struct fds x, const char *dir, const char *suffix) {
    char f[512], d[512];
    snprintf(f, sizeof f, "%s%s", at(dir, "f"), suffix);
    snprintf(d, sizeof d, "%s%s", at(dir, "d"), suffix);
    CHECK(x.f >= 0 && x.d >= 0 && x.pf >= 0 && x.pd >= 0, "%s: open", what);
    CHECK(!strcmp(lnk(x.f), f), "%s file: %s", what, lnk(x.f));
    CHECK(!strcmp(lnk(x.d), d), "%s dir: %s", what, lnk(x.d));
    CHECK(!strcmp(lnk(x.pf), f), "%s O_PATH file: %s", what, lnk(x.pf));
    CHECK(!strcmp(lnk(x.pd), d), "%s O_PATH dir: %s", what, lnk(x.pd));
    CHECK(reaches(x.f), "%s: file link reaches it", what);
    CHECK(reaches(x.d), "%s: dir link reaches it", what);
    CHECK(reaches(x.pf), "%s: O_PATH file link reaches it", what);
    CHECK(reaches(x.pd), "%s: O_PATH dir link reaches it", what);
}

static int fill(const char *dir) {
    writefile(at(dir, "f"), "x", 0644);
    return mk(at(dir, "d"));
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    const char *base = argc > 1 ? argv[1] : "/fdl";
    snprintf(S, sizeof S, "%s/src", base);
    snprintf(B, sizeof B, "%s/b", base);
    snprintf(M, sizeof M, "%s/m", base);
    snprintf(T, sizeof T, "%s/t", base);
    snprintf(P, sizeof P, "%s/p", base);
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(mk(base) && mk(S) && mk(B) && mk(M) && mk(T) && mk(P) && fill(S), "dirs");

    struct fds x;
    CHECK(mount(S, B, 0, MS_BIND, 0) == 0, "bind");
    x = openAll(B);
    expect("bound", x, B, "");
    CHECK(umount2(B, MNT_DETACH) == 0, "detach b");
    expect("detached bind", x, "", "");
    closeAll(x);

    CHECK(mount("none", P, "tmpfs", 0, 0) == 0 && mk(at(P, "b")) && mount(S, at(P, "b"), 0, MS_BIND, 0) == 0, "bind under a tmpfs");
    x = openAll(at(P, "b"));
    CHECK(umount2(P, MNT_DETACH) == 0, "detach p");
    expect("bind on a detached mount", x, "", "");
    closeAll(x);

    CHECK(mount("none", T, "tmpfs", 0, 0) == 0 && mk(at(T, "s")) && fill(at(T, "s")), "tmpfs");
    x = openAll(at(T, "s"));
    CHECK(umount2(T, MNT_DETACH) == 0, "detach t");
    expect("detached tmpfs", x, "/s", "");
    closeAll(x);

    CHECK(mount(S, B, 0, MS_BIND, 0) == 0, "bind");
    x = openAll(B);
    CHECK(mount(B, M, 0, MS_MOVE, 0) == 0, "move b to m");
    expect("moved", x, M, "");
    closeAll(x);
    CHECK(umount2(M, 0) == 0, "unmount m");

    CHECK(mount(S, B, 0, MS_BIND, 0) == 0, "bind");
    x = openAll(B);
    CHECK(unlink(at(B, "f")) == 0 && rmdir(at(B, "d")) == 0, "unlink, rmdir");
    expect("removed", x, B, " (deleted)");
    closeAll(x);

    CHECK(fill(S), "refill");
    x = openAll(B);
    CHECK(unlink(at(S, "f")) == 0 && rmdir(at(S, "d")) == 0 && umount2(B, MNT_DETACH) == 0, "remove, detach");
    expect("removed and detached", x, "", " (deleted)");
    closeAll(x);

    int p[2];
    CHECK(pipe(p) == 0, "pipe");
    struct stat st;
    char want[64];
    fstat(p[0], &st);
    snprintf(want, sizeof want, "pipe:[%lu]", (unsigned long)st.st_ino);
    CHECK(!strcmp(lnk(p[0]), want), "pipe: %s want %s", lnk(p[0]), want);
    DONE();
}
