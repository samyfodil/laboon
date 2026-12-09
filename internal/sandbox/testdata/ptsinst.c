// ptsinst.c -- every devpts mount is an instance of its own, as on Linux
// since 4.7: its own pty index space, ptmx and device, and a pty made through
// one instance's ptmx shows only in that instance. /dev/ptmx makes its pty on
// the devpts mounted at "pts" beside it (devpts_acquire); TIOCGPTPEER opens
// the slave on the devpts devpts_mntget finds for the master, and fails with
// ENODEV on another instance and ENOENT with none; a session's controlling
// terminal can be any instance's.
#include "t.h"
#include <dirent.h>
#include <poll.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <termios.h>

static char B[256];

static int mk(const char *p) { return mkdir(p, 0755) == 0 || errno == EEXIST; }

static const char *at(const char *rel) {
    static char bufs[8][512];
    static int i;
    char *b = bufs[i++ % 8];
    snprintf(b, 512, "%s/%s", B, rel);
    return b;
}

static int ptn(int m) {
    unsigned n = 999;
    return ioctl(m, TIOCGPTN, &n) == 0 ? (int)n : -1;
}

static int master(const char *p) {
    int m = open(p, O_RDWR | O_NOCTTY), u = 0;
    CHECK(m >= 0, "open %s", p);
    if (m >= 0) CHECK(ioctl(m, TIOCSPTLCK, &u) == 0, "unlock %s", p);
    return m;
}

static int entries(const char *p) {
    DIR *d = opendir(p);
    int n = 0;
    struct dirent *e;
    while (d && (e = readdir(d)))
        if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) n++;
    if (d) closedir(d);
    return d ? n : -1;
}

static dev_t devof(const char *p) {
    struct stat st;
    CHECK(stat(p, &st) == 0, "stat %s", p);
    return st.st_dev;
}

// same is whether a line written to master m is read from slave s.
static int same(int m, int s) {
    char b[16] = "";
    struct pollfd pf = {s, POLLIN, 0};
    if (write(m, "ab\n", 3) != 3 || poll(&pf, 1, 5000) != 1) return 0;
    return read(s, b, sizeof b) == 3 && memcmp(b, "ab\n", 3) == 0;
}

static int linkis(int fd, const char *want) {
    char p[64], l[512] = "";
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    if (readlink(p, l, sizeof l - 1) < 0) return 0;
    if (strcmp(l, want)) printf("fd %d links to %s, want %s\n", fd, l, want);
    return strcmp(l, want) == 0;
}

static void slave(const char *dir, int idx, int m) {
    char p[512];
    snprintf(p, sizeof p, "%s/%d", dir, idx);
    struct stat st, f;
    CHECK(stat(p, &st) == 0 && S_ISCHR(st.st_mode) && st.st_rdev == makedev(136, idx) && st.st_dev == devof(dir), "%s: rdev %u:%u", p,
          major(st.st_rdev), minor(st.st_rdev));
    int s = open(p, O_RDWR | O_NOCTTY);
    CHECK(s >= 0 && fstat(s, &f) == 0 && f.st_dev == st.st_dev && f.st_rdev == st.st_rdev, "open %s", p);
    CHECK(same(m, s), "%s is not its master's slave", p);
    close(s);
}

static void instances(void) {
    const char *a = at("a"), *b = at("b");
    dev_t da = devof(a), db = devof(b), dp = devof("/dev/pts");
    CHECK(da != db && da != dp && db != dp, "instances share a device: %u:%u %u:%u %u:%u", major(da), minor(da), major(db), minor(db),
          major(dp), minor(dp));
    int ma = master(at("a/ptmx")), mb = master(at("b/ptmx")), mb1 = master(at("b/ptmx"));
    CHECK(ptn(ma) == 0 && ptn(mb) == 0 && ptn(mb1) == 1, "indexes %d %d %d, want 0 0 1", ptn(ma), ptn(mb), ptn(mb1));
    struct stat st;
    CHECK(stat(at("a/ptmx"), &st) == 0 && st.st_rdev == makedev(5, 2) && st.st_dev == da, "a/ptmx");
    CHECK(stat(at("a/1"), &st) != 0 && errno == ENOENT, "b's pty 1 shows in a");
    CHECK(entries(a) == 2 && entries(b) == 3, "a has %d entries, b %d", entries(a), entries(b));
    slave(a, 0, ma);
    slave(b, 0, mb);
    slave(b, 1, mb1);
    close(ma);
    CHECK(stat(at("a/0"), &st) != 0 && errno == ENOENT, "a/0 outlives its pty");
    ma = master(at("a/ptmx"));
    CHECK(ptn(ma) == 0, "a reuses index %d, want 0", ptn(ma));
    close(ma), close(mb), close(mb1);
}

static void peers(void) {
    int m = master(at("a/ptmx")), n = ptn(m);
    char want[512];
    int p = ioctl(m, TIOCGPTPEER, O_RDWR | O_NOCTTY);
    snprintf(want, sizeof want, "%s/a/%d", B, n);
    CHECK(p >= 0 && linkis(p, want) && same(m, p), "TIOCGPTPEER on a");
    close(p);

    // A bind of a's ptmx alone: the open is on a, the peer is looked for
    // beside the bind's mount point.
    int f = open(at("q/ptmx"), O_CREAT | O_WRONLY, 0644);
    CHECK(f >= 0 && close(f) == 0 && mount(at("a/ptmx"), at("q/ptmx"), 0, MS_BIND, 0) == 0, "bind ptmx");
    int q = master(at("q/ptmx")), k = ptn(q);
    CHECK(k == n + 1, "bound ptmx made index %d, want %d", k, n + 1);
    snprintf(want, sizeof want, "%s/a/%d", B, k);
    struct stat st;
    CHECK(stat(want, &st) == 0, "%s", want);
    CHECK(ioctl(q, TIOCGPTPEER, O_RDWR | O_NOCTTY) < 0 && errno == ENOENT, "peer with nothing beside");
    CHECK(mk(at("q/pts")) && mount("devpts", at("q/pts"), "devpts", 0, "ptmxmode=0666") == 0, "devpts beside");
    CHECK(ioctl(q, TIOCGPTPEER, O_RDWR | O_NOCTTY) < 0 && errno == ENODEV, "peer on another instance");
    CHECK(umount(at("q/pts")) == 0 && mount(at("a"), at("q/pts"), 0, MS_BIND, 0) == 0, "bind a beside");
    p = ioctl(q, TIOCGPTPEER, O_RDWR | O_NOCTTY);
    snprintf(want, sizeof want, "%s/q/pts/%d", B, k);
    CHECK(p >= 0 && linkis(p, want) && same(q, p), "peer through the bind of a");
    close(p), close(q), close(m);
}

// devptmx checks /dev/ptmx makes its pty on whichever devpts is at /dev/pts.
static void devptmx(void) {
    int m0 = master("/dev/ptmx");
    CHECK(mount("devpts", "/dev/pts", "devpts", 0, "ptmxmode=0666") == 0, "devpts on /dev/pts");
    int m = master("/dev/ptmx");
    CHECK(ptn(m) == 0, "/dev/ptmx made index %d on the new instance", ptn(m));
    slave("/dev/pts", 0, m);
    CHECK(entries("/dev/pts") == 2, "/dev/pts has %d entries", entries("/dev/pts"));
    CHECK(ioctl(m0, TIOCGPTPEER, O_RDWR | O_NOCTTY) < 0 && errno == ENODEV, "peer of a pty of the covered instance");
    int p = ioctl(m, TIOCGPTPEER, O_RDWR | O_NOCTTY);
    CHECK(p >= 0 && linkis(p, "/dev/pts/0") && same(m, p), "peer through /dev/ptmx");
    close(p), close(m0);

    pid_t c = fork();
    if (c == 0) {
        fails = 0;
        CHECK(setsid() == getpid(), "setsid");
        int s = open("/dev/pts/0", O_RDWR);
        int t = open("/dev/tty", O_RDWR | O_NOCTTY);
        CHECK(s >= 0 && t >= 0 && tcgetsid(t) == getpid(), "controlling terminal on an instance: %d %d", s, t);
        CHECK(same(m, t), "/dev/tty is not the instance's pty");
        _exit(fails);
    }
    int ws = -1;
    CHECK(c > 0 && waitpid(c, &ws, 0) == c && WIFEXITED(ws) && WEXITSTATUS(ws) == 0, "child: %x", ws);
    close(m);
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    snprintf(B, sizeof B, "%s", argc > 1 ? argv[1] : "/ptsinstb");
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(mk(B) && mount("none", B, "tmpfs", 0, 0) == 0, "tmpfs");
    CHECK(mk(at("a")) && mount("devpts", at("a"), "devpts", 0, "ptmxmode=0666") == 0, "devpts a");
    CHECK(mk(at("b")) && mount("devpts", at("b"), "devpts", 0, "newinstance,ptmxmode=0666") == 0, "devpts b");
    CHECK(mk(at("q")), "mkdir");
    instances();
    peers();
    devptmx();
    DONE();
}
