// fdspecial.c -- /proc/self/fd/<n> of a FIFO, a device and an O_PATH socket
// opened by path reads as Linux's d_path of the open object, as a regular
// file's does (fdlink.c): within a mount umount2(MNT_DETACH) detached, or the
// end of its mount namespace did, the path within that mount (" (deleted)"
// once unlinked); from a mount namespace the task left that lives on, the
// path there; from a chroot, the path below its root, or the full path of an
// object outside it. Following the link reaches the object.
#include "t.h"
#include <sched.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/un.h>

static char S[256], B[256], T[256], N[256], C[256];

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

// reaches is what stat'ing /proc/self/fd/<fd>, and opening it with flags
// unless they are negative, fail to find of the object fd has open: "" when
// both find it.
static const char *reaches(int fd, int flags) {
    char p[64];
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    struct stat a, b, c;
    if (fstat(fd, &a) != 0) return "fstat";
    if (stat(p, &c) != 0 || a.st_dev != c.st_dev || a.st_ino != c.st_ino) return "stat";
    if (flags < 0) return "";
    int o = open(p, flags);
    if (o < 0) return "open";
    int ok = fstat(o, &b) == 0 && a.st_dev == b.st_dev && a.st_ino == b.st_ino;
    close(o);
    return ok ? "" : "opened another object";
}

static void expect(const char *what, int fd, const char *want, int flags) {
    CHECK(fd >= 0, "%s: open", what);
    CHECK(!strcmp(lnk(fd), want), "%s: %s want %s", what, lnk(fd), want);
    const char *r = reaches(fd, flags);
    CHECK(!*r, "%s: link reaches it: %s", what, r);
}

static int fifo(const char *p) {
    unlink(p);
    return mkfifo(p, 0644) == 0;
}

static int sock(const char *p) {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    snprintf(a.sun_path, sizeof a.sun_path, "%s", p);
    unlink(p);
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    return s >= 0 && bind(s, (struct sockaddr *)&a, sizeof a) == 0 ? s : -1;
}

#define RD (O_RDONLY | O_NONBLOCK)

static void detached(void) {
    int f, d, p, s;
    d = open("/dev/null", O_RDWR);
    expect("/dev/null", d, "/dev/null", RD);
    close(d);
    CHECK(mount(S, B, 0, MS_BIND, 0) == 0, "bind");
    f = open(at(B, "fifo"), O_RDWR);
    expect("bound fifo", f, at(B, "fifo"), RD);
    s = sock(at(B, "sock"));
    p = open(at(B, "sock"), O_PATH);
    expect("bound O_PATH socket", p, at(B, "sock"), -1);
    CHECK(umount2(B, MNT_DETACH) == 0, "detach b");
    expect("detached fifo", f, "/fifo", RD);
    expect("detached O_PATH socket", p, "/sock", -1);
    struct stat st;
    char want[64];
    CHECK(fstat(s, &st) == 0, "fstat socket");
    snprintf(want, sizeof want, "socket:[%lu]", (unsigned long)st.st_ino);
    CHECK(!strcmp(lnk(s), want), "socket: %s want %s", lnk(s), want);
    close(f);
    close(p);
    close(s);

    CHECK(mount("none", T, "tmpfs", 0, 0) == 0 && mk(at(T, "s")) && fifo(at(T, "s/fifo")), "tmpfs");
    f = open(at(T, "s/fifo"), O_RDWR);
    d = -1;
    if (mknod(at(T, "s/null"), S_IFCHR | 0666, makedev(1, 3)) == 0) d = open(at(T, "s/null"), O_RDWR);
    else CHECK(errno == EPERM, "mknod");
    CHECK(umount2(T, MNT_DETACH) == 0, "detach t");
    expect("detached tmpfs fifo", f, "/s/fifo", RD);
    if (d >= 0) expect("detached tmpfs device", d, "/s/null", RD);
    close(f);
    close(d);

    CHECK(mount(S, B, 0, MS_BIND, 0) == 0, "bind");
    f = open(at(B, "fifo"), O_RDWR);
    CHECK(unlink(at(S, "fifo")) == 0 && umount2(B, MNT_DETACH) == 0, "unlink, detach");
    CHECK(f >= 0 && !strcmp(lnk(f), "/fifo (deleted)"), "unlinked detached fifo: %s", lnk(f));
    close(f);
    CHECK(fifo(at(S, "fifo")), "refifo");

    writefile(N, "", 0644);
    CHECK(mount("/dev/null", N, 0, MS_BIND, 0) == 0, "bind /dev/null");
    d = open(N, O_RDWR);
    expect("bound device", d, N, RD);
    CHECK(umount2(N, MNT_DETACH) == 0, "detach device");
    expect("detached device", d, "/", RD);
    close(d);
}

// namespaces checks a mount the task's old mount namespace holds: its path
// there while that namespace lives, within the mount once it ended.
static void namespaces(void) {
    CHECK(unshare(CLONE_NEWNS) == 0, "unshare");
    CHECK(mount(S, B, 0, MS_BIND, 0) == 0, "bind");
    int f = open(at(B, "fifo"), O_RDWR), r = open(at(B, "f"), O_RDONLY), d = open(B, O_RDONLY | O_DIRECTORY);
    int ns = open("/proc/self/ns/mnt", O_RDONLY);
    CHECK(ns >= 0 && unshare(CLONE_NEWNS) == 0, "unshare again");
    expect("copied namespace fifo", f, at(B, "fifo"), RD);
    CHECK(umount2(B, MNT_DETACH) == 0, "detach b");
    expect("left namespace fifo", f, at(B, "fifo"), RD);
    expect("left namespace file", r, at(B, "f"), O_RDONLY);
    expect("left namespace dir", d, B, O_RDONLY);
    close(ns);
    expect("ended namespace fifo", f, "/fifo", RD);
    expect("ended namespace file", r, "/f", O_RDONLY);
    expect("ended namespace dir", d, "/", O_RDONLY);
    close(f);
    close(r);
    close(d);
}

// chrooted checks links read in a chroot: below its root from there, the
// full path of an object outside it.
static void chrooted(const char *base) {
    char out[512], nb[512];
    snprintf(out, sizeof out, "%s/out", base);
    snprintf(nb, sizeof nb, "%s/nb", C);
    CHECK(mk(C) && mk(at(C, "proc")) && fifo(at(C, "fifo")) && fifo(out), "chroot dirs");
    writefile(nb, "", 0644);
    CHECK(mount("proc", at(C, "proc"), "proc", 0, 0) == 0, "mount proc");
    CHECK(mount("/dev/null", nb, 0, MS_BIND, 0) == 0, "bind /dev/null");
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        fails = 0;
        int in = open(at(C, "fifo"), O_RDWR), o = open(out, O_RDWR), d = open(nb, O_RDWR);
        CHECK(chroot(C) == 0 && chdir("/") == 0, "chroot");
        expect("chrooted fifo", in, "/fifo", RD);
        expect("chrooted device", d, "/nb", RD);
        CHECK(o >= 0 && !strcmp(lnk(o), out), "fifo outside the root: %s want %s", lnk(o), out);
        exit(fails != 0);
    }
    int st;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0, "chrooted child");
    umount2(nb, MNT_DETACH);
    umount2(at(C, "proc"), MNT_DETACH);
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    const char *base = argc > 1 ? argv[1] : "/fds";
    snprintf(S, sizeof S, "%s/src", base);
    snprintf(B, sizeof B, "%s/b", base);
    snprintf(T, sizeof T, "%s/t", base);
    snprintf(N, sizeof N, "%s/n", base);
    snprintf(C, sizeof C, "%s/c", base);
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(mk(base) && mk(S) && mk(B) && mk(T) && fifo(at(S, "fifo")), "dirs");
    writefile(at(S, "f"), "x", 0644);
    detached();
    namespaces();
    chrooted(base);
    DONE();
}
