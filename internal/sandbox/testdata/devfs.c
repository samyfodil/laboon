// devfs.c -- /dev and its submounts are the filesystems Linux mounts there.
// statfs reports each one's own type and fields (tmpfs's for /dev and
// /dev/shm, devpts's for /dev/pts); stat's st_dev of each mount's objects is
// the device mountinfo shows for it, each devpts instance its own; a bind of
// /dev without MS_REC leaves /dev/pts's contents behind (do_loopback copies
// no submount); statx reports a birth time only from a filesystem that keeps
// one; and every anonymous-inode file is anon_inodefs's one inode.
#include "t.h"
#include <dirent.h>
#include <sched.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/mount.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>
#include <sys/timerfd.h>

#define TMPFS 0x01021994
#define DEVPTS 0x1cd1
#define MQUEUE 0x19800202
#define PROC 0x9fa0
#define SYSFS 0x62656572
#define BTIME 0x800U

static int master;

static int mk(const char *p) { return mkdir(p, 0755) == 0 || errno == EEXIST; }

// mountdev is the device mountinfo shows for the last mount at mp, 0 if none.
static dev_t mountdev(const char *mp) {
    FILE *f = fopen("/proc/self/mountinfo", "r");
    char l[2048], at[1024];
    unsigned ma, mi;
    dev_t d = 0;
    while (f && fgets(l, sizeof l, f))
        if (sscanf(l, "%*d %*d %u:%u %*s %1023s", &ma, &mi, at) == 3 && strcmp(at, mp) == 0) d = makedev(ma, mi);
    if (f) fclose(f);
    return d;
}

static int initns(void) {
    char b[128] = "";
    int fd = open("/proc/self/uid_map", O_RDONLY);
    if (fd >= 0) readall(fd, b, sizeof b), close(fd);
    unsigned a, c, n;
    return sscanf(b, "%u %u %u", &a, &c, &n) == 3 && a == 0 && c == 0 && n == 4294967295U;
}

static void fstype(const char *p, long want, int counted) {
    struct statfs s;
    if (statfs(p, &s) != 0) {
        CHECK(errno == ENOENT, "statfs %s", p);
        return;
    }
    CHECK(s.f_type == want && s.f_bsize == 4096 && s.f_namelen == 255, "statfs %s: type %lx bsize %ld namelen %ld, want %lx", p,
          (long)s.f_type, (long)s.f_bsize, (long)s.f_namelen, want);
    if (counted) CHECK(s.f_blocks > 0 && s.f_files > 0 && s.f_ffree <= s.f_files, "statfs %s: blocks %lu files %lu", p, s.f_blocks, s.f_files);
    else CHECK(s.f_blocks == 0 && s.f_bfree == 0 && s.f_files == 0 && s.f_ffree == 0, "statfs %s: blocks %lu files %lu", p, s.f_blocks, s.f_files);
}

static void ondev(const char *p, const char *mp) {
    struct stat st;
    if (stat(p, &st) != 0) {
        CHECK(errno == ENOENT, "stat %s", p);
        return;
    }
    dev_t m = mountdev(mp);
    CHECK(m != 0 && st.st_dev == m, "%s: st_dev %u:%u, mountinfo of %s %u:%u", p, major(st.st_dev), minor(st.st_dev), mp, major(m), minor(m));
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

// btime is whether statx of (dfd, p) reports a birth time.
static int btime(int dfd, const char *p) {
    unsigned char b[256];
    unsigned mask = 0;
    memset(b, 0, sizeof b);
    CHECK(syscall(SYS_statx, dfd, p, p[0] ? AT_SYMLINK_NOFOLLOW : AT_EMPTY_PATH, 0xfffU, b) == 0, "statx %s", p);
    memcpy(&mask, b, 4);
    long long sec;
    memcpy(&sec, b + 80, 8);
    if (!(mask & BTIME)) CHECK(sec == 0, "statx %s: btime %lld without STATX_BTIME", p, sec);
    return (mask & BTIME) != 0;
}

static void statfses(int pt) {
    fstype("/dev", TMPFS, 1);
    fstype("/dev/pts", DEVPTS, 0);
    fstype("/dev/shm", TMPFS, 1);
    fstype("/dev/mqueue", MQUEUE, 0);
    fstype("/proc", PROC, 0);
    fstype("/sys", SYSFS, 0);
    struct statfs s;
    int fd = open("/dev/null", O_RDONLY);
    CHECK(fd >= 0 && fstatfs(fd, &s) == 0 && s.f_type == TMPFS, "fstatfs /dev/null: %lx", (long)s.f_type);
    close(fd);
    CHECK(fstatfs(pt, &s) == 0 && s.f_type == DEVPTS, "fstatfs pty: %lx", (long)s.f_type);
}

static void devices(int pt, const char *B) {
    const char *mps[] = {"/dev", "/dev/pts", "/dev/shm", "/dev/mqueue", "/proc", "/sys", "/sys/fs/cgroup"};
    for (unsigned i = 0; i < sizeof mps / sizeof *mps; i++) ondev(mps[i], mps[i]);
    ondev("/dev/null", "/dev");
    ondev("/dev/pts/ptmx", "/dev/pts");
    ondev(ptsname(master), "/dev/pts");
    struct stat d, p, f;
    CHECK(stat("/dev", &d) == 0 && stat("/dev/pts", &p) == 0 && fstat(pt, &f) == 0, "stat");
    CHECK(d.st_dev != p.st_dev && f.st_dev == p.st_dev, "/dev %u:%u /dev/pts %u:%u pty %u:%u", major(d.st_dev), minor(d.st_dev),
          major(p.st_dev), minor(p.st_dev), major(f.st_dev), minor(f.st_dev));
    char dp[512];
    snprintf(dp, sizeof dp, "%s/dp", B);
    CHECK(mk(dp) && mount("devpts", dp, "devpts", 0, "newinstance,ptmxmode=0666") == 0, "devpts");
    ondev(dp, dp);
    struct stat n;
    CHECK(stat(dp, &n) == 0 && n.st_dev != p.st_dev && n.st_dev != d.st_dev, "new devpts %u:%u", major(n.st_dev), minor(n.st_dev));
    fstype(dp, DEVPTS, 0);

    snprintf(dp, sizeof dp, "%s/mq", B);
    CHECK(mk(dp), "mkdir");
    if (mount("mqueue", dp, "mqueue", 0, 0) != 0) {
        CHECK(errno == EPERM && !initns(), "mqueue");
        printf("mqueue of an ipc namespace another user namespace owns refused\n");
        return;
    }
    fstype(dp, MQUEUE, 0);
    ondev(dp, dp);
}

// binds checks a bind without MS_REC copies the one mount: the submount at
// pts is left behind, its mount point the source filesystem's own directory.
static void binds(const char *B) {
    char t[512], x[512], p[512];
    snprintf(t, sizeof t, "%s/t", B);
    snprintf(x, sizeof x, "%s/x", B);
    snprintf(p, sizeof p, "%s/t/pts", B);
    CHECK(mk(t) && mount("none", t, "tmpfs", 0, 0) == 0 && mk(p) && mount("devpts", p, "devpts", 0, "newinstance,ptmxmode=0666") == 0, "tmpfs with devpts");
    CHECK(mk(x) && mount(t, x, 0, MS_BIND, 0) == 0, "bind");
    snprintf(p, sizeof p, "%s/x/pts", B);
    struct stat a, b;
    CHECK(entries(p) == 0, "bind's pts has %d entries", entries(p));
    CHECK(stat(t, &a) == 0 && stat(p, &b) == 0 && a.st_dev == b.st_dev, "bind's pts is not the tmpfs's");

    snprintf(x, sizeof x, "%s/d", B);
    CHECK(mk(x), "mkdir");
    if (mount("/dev", x, 0, MS_BIND, 0) != 0) {
        // A user namespace may not take a mount from the locked mounts on it.
        CHECK(errno == EINVAL && !initns(), "bind /dev");
        printf("bind of /dev refused in a user namespace\n");
        return;
    }
    snprintf(p, sizeof p, "%s/d/pts", B);
    CHECK(entries(p) == 0, "bind of /dev: pts has %d entries", entries(p));
    CHECK(stat("/dev", &a) == 0 && stat(p, &b) == 0 && a.st_dev == b.st_dev, "bind of /dev: pts is on %u:%u", major(b.st_dev), minor(b.st_dev));
    snprintf(p, sizeof p, "%s/d/null", B);
    CHECK(stat(p, &b) == 0 && S_ISCHR(b.st_mode), "bind of /dev: null");
    snprintf(p, sizeof p, "%s/d/pts/ptmx", B);
    CHECK(stat(p, &b) != 0 && errno == ENOENT, "bind of /dev: pts/ptmx");
    struct statfs s;
    CHECK(statfs(x, &s) == 0 && s.f_type == TMPFS, "bind of /dev: statfs %lx", (long)s.f_type);
}

static void births(int pt, const char *B) {
    CHECK(btime(AT_FDCWD, "/dev"), "/dev");
    CHECK(btime(AT_FDCWD, "/dev/null"), "/dev/null");
    struct stat st;
    if (stat("/dev/shm", &st) == 0) CHECK(btime(AT_FDCWD, "/dev/shm"), "/dev/shm");
    char t[512];
    snprintf(t, sizeof t, "%s/t", B);
    CHECK(btime(AT_FDCWD, t), "tmpfs");
    CHECK(!btime(AT_FDCWD, "/dev/pts"), "/dev/pts");
    CHECK(!btime(AT_FDCWD, "/dev/pts/ptmx"), "/dev/pts/ptmx");
    CHECK(!btime(pt, ""), "pty");
    CHECK(!btime(AT_FDCWD, "/proc/self/status"), "/proc/self/status");
    CHECK(!btime(AT_FDCWD, "/proc"), "/proc");
    CHECK(!btime(AT_FDCWD, "/sys/kernel"), "/sys/kernel");
    if (stat("/dev/mqueue", &st) == 0) CHECK(!btime(AT_FDCWD, "/dev/mqueue"), "/dev/mqueue");
    int p[2];
    CHECK(pipe(p) == 0, "pipe");
    CHECK(!btime(p[0], ""), "pipe");
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(s >= 0 && !btime(s, ""), "socket");
    int e = eventfd(0, 0);
    CHECK(e >= 0 && !btime(e, ""), "eventfd");
    int m = syscall(SYS_memfd_create, "b", 0);
    CHECK(m >= 0 && btime(m, ""), "memfd");
    close(p[0]), close(p[1]), close(s), close(e), close(m);
}

// anons checks every anonymous-inode file is anon_inodefs's one inode: no
// file type, mode 0600, one link, owned by the initial namespace's root.
static void anons(void) {
    sigset_t ss;
    sigemptyset(&ss);
    sigaddset(&ss, SIGUSR1);
    int fds[] = {eventfd(0, 0), timerfd_create(CLOCK_MONOTONIC, 0), signalfd(-1, &ss, 0), epoll_create1(0), inotify_init1(0)};
    const char *names[] = {"eventfd", "timerfd", "signalfd", "epoll", "inotify"};
    uid_t root = 0;
    if (!initns()) {
        char b[32] = "";
        int fd = open("/proc/sys/kernel/overflowuid", O_RDONLY);
        if (fd >= 0) readall(fd, b, sizeof b), close(fd);
        root = atoi(b);
    }
    struct stat first, st, p;
    int pp[2];
    CHECK(pipe(pp) == 0 && fstat(pp[0], &p) == 0, "pipe");
    for (unsigned i = 0; i < sizeof fds / sizeof *fds; i++) {
        CHECK(fds[i] >= 0 && fstat(fds[i], &st) == 0, "%s", names[i]);
        CHECK(st.st_mode == 0600 && st.st_nlink == 1 && st.st_uid == root && st.st_gid == root && st.st_size == 0 && st.st_rdev == 0 &&
                  st.st_blksize == p.st_blksize,
              "%s: mode %o nlink %lu uid %u gid %u size %ld rdev %lx blksize %ld", names[i], st.st_mode, (unsigned long)st.st_nlink,
              st.st_uid, st.st_gid, (long)st.st_size, (unsigned long)st.st_rdev, (long)st.st_blksize);
        CHECK(major(st.st_dev) == 0 && st.st_dev != p.st_dev, "%s: st_dev %u:%u", names[i], major(st.st_dev), minor(st.st_dev));
        if (i == 0) first = st;
        else CHECK(st.st_dev == first.st_dev && st.st_ino == first.st_ino, "%s: %u:%u/%lu, eventfd %u:%u/%lu", names[i],
                   major(st.st_dev), minor(st.st_dev), (unsigned long)st.st_ino, major(first.st_dev), minor(first.st_dev),
                   (unsigned long)first.st_ino);
        close(fds[i]);
    }
    close(pp[0]), close(pp[1]);
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    const char *B = argc > 1 ? argv[1] : "/devfsb";
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(mk(B) && mount("none", B, "tmpfs", 0, 0) == 0, "tmpfs");
    master = posix_openpt(O_RDWR | O_NOCTTY);
    CHECK(master >= 0 && grantpt(master) == 0 && unlockpt(master) == 0, "openpt");
    int sl = open(ptsname(master), O_RDWR | O_NOCTTY);
    CHECK(sl >= 0, "open %s", ptsname(master));
    statfses(sl);
    devices(sl, B);
    binds(B);
    births(sl, B);
    anons();
    DONE();
}
