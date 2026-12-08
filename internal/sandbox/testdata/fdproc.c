// fdproc.c -- /proc/self/fd/<n> of a /proc file or directory reads as Linux's
// d_path of its open, as other files' do (fdlink.c): at the proc mount it was
// opened in, within that mount once detached, below the reader's chroot. A
// namespace file reads as its nsfs name, opened or O_PATH, and as the path of
// a bind mount of it opened there. Following the link reaches the object.
#include "t.h"
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>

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

// pid is name with "%d" made the caller's pid.
static const char *pid(const char *name) {
    static char bufs[4][512];
    static int n;
    char *b = bufs[n++ % 4];
    snprintf(b, sizeof bufs[0], name, getpid());
    return b;
}

static void expect(const char *what, int fd, const char *want) {
    CHECK(fd >= 0, "%s: open", what);
    CHECK(!strcmp(lnk(fd), want), "%s: %s want %s", what, lnk(fd), want);
    char p[64];
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    struct stat a, b;
    CHECK(fstat(fd, &a) == 0 && stat(p, &b) == 0 && a.st_dev == b.st_dev && a.st_ino == b.st_ino, "%s: stat of its link", what);
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    const char *base = argc > 1 ? argv[1] : "/procs";
    char P[256], C[256];
    snprintf(P, sizeof P, "%s/p", base);
    snprintf(C, sizeof C, "%s/c", base);
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(mk(base) && mount("none", base, "tmpfs", 0, 0) == 0 && mk(P) && mk(C) && mk(at(C, "proc")), "dirs");

    expect("/proc file", open("/proc/self/status", O_RDONLY), pid("/proc/%d/status"));
    expect("/proc O_PATH file", open("/proc/self/status", O_PATH), pid("/proc/%d/status"));
    expect("/proc dir", open("/proc/self", O_RDONLY | O_DIRECTORY), pid("/proc/%d"));

    char ns[64] = "";
    CHECK(readlink("/proc/self/ns/net", ns, sizeof ns - 1) > 0, "readlink ns");
    int n = open("/proc/self/ns/net", O_RDONLY), np = open("/proc/self/ns/net", O_PATH);
    CHECK(n >= 0 && !strcmp(lnk(n), ns), "namespace file: %s want %s", lnk(n), ns);
    CHECK(np >= 0 && !strcmp(lnk(np), ns), "O_PATH namespace file: %s want %s", lnk(np), ns);
    writefile(at(base, "ns"), "", 0644);
    CHECK(mount("/proc/self/ns/net", at(base, "ns"), 0, MS_BIND, 0) == 0, "bind ns");
    expect("bound namespace file", open(at(base, "ns"), O_RDONLY), at(base, "ns"));

    CHECK(mount("proc", P, "proc", 0, 0) == 0, "mount proc");
    char want[512];
    snprintf(want, sizeof want, "%s/%d/stat", P, getpid());
    int f = open(at(P, "self/stat"), O_RDONLY), d = open(at(P, "self"), O_RDONLY | O_DIRECTORY);
    expect("other proc mount", f, want);
    snprintf(want, sizeof want, "%s/%d", P, getpid());
    expect("other proc mount dir", d, want);
    CHECK(umount2(P, MNT_DETACH) == 0, "detach proc");
    expect("detached proc file", f, pid("/%d/stat"));
    expect("detached proc dir", d, pid("/%d"));
    close(f);
    close(d);

    CHECK(mount("proc", at(C, "proc"), "proc", 0, 0) == 0, "mount chroot proc");
    fflush(stdout);
    pid_t c = fork();
    if (c == 0) {
        fails = 0;
        int in = open(at(C, "proc/self/status"), O_RDONLY), dir = open(at(C, "proc/self"), O_RDONLY | O_DIRECTORY);
        CHECK(chroot(C) == 0 && chdir("/") == 0, "chroot");
        expect("chrooted proc file", in, pid("/proc/%d/status"));
        expect("chrooted proc dir", dir, pid("/proc/%d"));
        exit(fails != 0);
    }
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0, "chrooted child");
    umount2(at(C, "proc"), MNT_DETACH);
    DONE();
}
