// sbdev.c -- each superblock has its own anonymous device, as on Linux:
// every tmpfs mount, every proc mount (since 5.8) and every devpts mount is a
// superblock of its own and nsfs is one; stat, fstat, statx and mountinfo
// agree on a mount's device, a FIFO's fstat too. proc and devpts have
// 1024-byte blocks, the others the page size; mqueue keeps no birth time. A
// /proc/<pid>/ns link is a proc inode, the file it names nsfs's.
#include "t.h"
#include <dirent.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>

#define BTIME 0x800U

static char B[256];

static int mk(const char *p) { return mkdir(p, 0755) == 0 || errno == EEXIST; }

static const char *at(const char *rel) {
    static char bufs[8][512];
    static int i;
    char *b = bufs[i++ % 8];
    snprintf(b, 512, "%s/%s", B, rel);
    return b;
}

static int initns(void) {
    char b[128] = "";
    int fd = open("/proc/self/uid_map", O_RDONLY);
    if (fd >= 0) readall(fd, b, sizeof b), close(fd);
    unsigned a, c, n;
    return sscanf(b, "%u %u %u", &a, &c, &n) == 3 && a == 0 && c == 0 && n == 4294967295U;
}

// mountdev is the device mountinfo shows for the last mount at mp, 0 if none.
static dev_t mountdev(const char *mp) {
    FILE *f = fopen("/proc/self/mountinfo", "r");
    char l[2048], p[1024];
    unsigned ma, mi;
    dev_t d = 0;
    while (f && fgets(l, sizeof l, f))
        if (sscanf(l, "%*d %*d %u:%u %*s %1023s", &ma, &mi, p) == 3 && strcmp(p, mp) == 0) d = makedev(ma, mi);
    if (f) fclose(f);
    return d;
}

static dev_t devof(const char *p) {
    struct stat st;
    CHECK(stat(p, &st) == 0, "stat %s", p);
    return st.st_dev;
}

// sx is statx of (dfd, p): its mask, device and block size.
static unsigned sx(int dfd, const char *p, dev_t *dev, unsigned *blksize) {
    unsigned char b[256];
    unsigned mask = 0, ma, mi;
    memset(b, 0, sizeof b);
    CHECK(syscall(SYS_statx, dfd, p, p[0] ? 0 : AT_EMPTY_PATH, 0xfffU, b) == 0, "statx %s", p);
    memcpy(&mask, b, 4);
    memcpy(blksize, b + 4, 4);
    memcpy(&ma, b + 136, 4);
    memcpy(&mi, b + 140, 4);
    *dev = makedev(ma, mi);
    return mask;
}

// agree checks stat, statx and fstat of p, and mountinfo of the mount mp it
// is on, all report device want.
static void agree(const char *p, const char *mp, dev_t want) {
    struct stat st, f;
    dev_t x;
    unsigned bs;
    CHECK(stat(p, &st) == 0 && st.st_dev == want, "stat %s: %u:%u, want %u:%u", p, major(st.st_dev), minor(st.st_dev), major(want),
          minor(want));
    sx(AT_FDCWD, p, &x, &bs);
    CHECK(x == want, "statx %s: %u:%u", p, major(x), minor(x));
    int fd = open(p, O_RDONLY);
    CHECK(fd >= 0 && fstat(fd, &f) == 0 && f.st_dev == want, "fstat %s: %u:%u", p, major(f.st_dev), minor(f.st_dev));
    close(fd);
    dev_t m = mountdev(mp);
    CHECK(m == want, "mountinfo of %s: %u:%u, want %u:%u", mp, major(m), minor(m), major(want), minor(want));
}

static void tmpfses(void) {
    CHECK(mk(at("t1")) && mount("none", at("t1"), "tmpfs", 0, 0) == 0, "tmpfs t1");
    CHECK(mk(at("t2")) && mount("none", at("t2"), "tmpfs", 0, 0) == 0, "tmpfs t2");
    dev_t b = devof(B), t1 = devof(at("t1")), t2 = devof(at("t2"));
    CHECK(major(t1) == 0 && t1 != t2 && t1 != b && t2 != b, "tmpfs devices %u:%u %u:%u %u:%u", major(b), minor(b), major(t1), minor(t1),
          major(t2), minor(t2));
    struct stat st;
    if (stat("/dev/shm", &st) == 0) CHECK(st.st_dev != t1 && st.st_dev != b, "/dev/shm shares a tmpfs's device");
    int fd = open(at("t1/f"), O_CREAT | O_RDWR, 0644);
    CHECK(fd >= 0 && write(fd, "x", 1) == 1, "create");
    close(fd);
    CHECK(mk(at("t1/d")), "mkdir");
    agree(at("t1"), at("t1"), t1);
    agree(at("t1/f"), at("t1"), t1);
    agree(at("t1/d"), at("t1"), t1);
    struct stat f;
    CHECK(mkfifo(at("t1/p"), 0644) == 0 && (fd = open(at("t1/p"), O_RDWR)) >= 0, "fifo");
    CHECK(fstat(fd, &f) == 0 && stat(at("t1/p"), &st) == 0 && f.st_dev == t1 && f.st_ino == st.st_ino, "fifo: fstat %u:%u/%lu, stat %u:%u/%lu",
          major(f.st_dev), minor(f.st_dev), (unsigned long)f.st_ino, major(st.st_dev), minor(st.st_dev), (unsigned long)st.st_ino);
    close(fd);
    agree(at("t2"), at("t2"), t2);
}

static void procs(void) {
    CHECK(mk(at("p1")) && mk(at("p2")), "mkdir");
    if (mount("proc", at("p1"), "proc", 0, 0) != 0) {
        CHECK(errno == EPERM && !initns(), "proc");
        printf("proc of a pid namespace another user namespace owns refused\n");
        return;
    }
    CHECK(mount("proc", at("p2"), "proc", 0, 0) == 0, "proc p2");
    dev_t p = devof("/proc"), p1 = devof(at("p1")), p2 = devof(at("p2"));
    CHECK(major(p1) == 0 && p1 != p2 && p1 != p && p2 != p, "proc devices %u:%u %u:%u %u:%u", major(p), minor(p), major(p1), minor(p1),
          major(p2), minor(p2));
    agree(at("p1"), at("p1"), p1);
    agree(at("p1/self/status"), at("p1"), p1);
    agree(at("p2/self/status"), at("p2"), p2);
}

// nslink: the link /proc/self/ns/<name> is a proc inode (lstat: proc's
// device and blocks, the inode readdir shows), the file it names nsfs's,
// whose inode is the number the link reads.
static void nslink(const char *src, const char *name, const struct stat *pr, const struct stat *ps) {
    struct stat ls, fs;
    char t[64] = "";
    unsigned long long n = 0;
    CHECK(readlink(src, t, sizeof t - 1) > 0 && sscanf(strchr(t, '[') ? strchr(t, '[') + 1 : "", "%llu", &n) == 1, "readlink %s: %s", src, t);
    CHECK(lstat(src, &ls) == 0 && S_ISLNK(ls.st_mode) && ls.st_dev == pr->st_dev && ls.st_blksize == 1024 && ls.st_ino != ps->st_ino,
          "lstat %s: mode %o %u:%u/%lu blksize %ld, proc %u:%u", src, ls.st_mode, major(ls.st_dev), minor(ls.st_dev), (unsigned long)ls.st_ino,
          (long)ls.st_blksize, major(pr->st_dev), minor(pr->st_dev));
    CHECK(S_ISREG(ps->st_mode) && (ps->st_mode & 07777) == 0444 && ps->st_ino == n && ps->st_dev != pr->st_dev && ps->st_blksize == 4096,
          "stat %s: mode %o ino %lu blksize %ld, link reads %s", src, ps->st_mode, (unsigned long)ps->st_ino, (long)ps->st_blksize, t);
    int fd = open(src, O_RDONLY);
    CHECK(fd >= 0 && fstat(fd, &fs) == 0 && fs.st_dev == ps->st_dev && fs.st_ino == ps->st_ino && fs.st_mode == ps->st_mode,
          "fstat %s: mode %o %u:%u/%lu", src, fs.st_mode, major(fs.st_dev), minor(fs.st_dev), (unsigned long)fs.st_ino);
    close(fd);
    fd = open(src, O_PATH | O_NOFOLLOW);
    CHECK(fd >= 0 && fstat(fd, &fs) == 0 && fs.st_dev == ls.st_dev && fs.st_ino == ls.st_ino && S_ISLNK(fs.st_mode),
          "fstat O_PATH|O_NOFOLLOW %s: mode %o %u:%u/%lu", src, fs.st_mode, major(fs.st_dev), minor(fs.st_dev), (unsigned long)fs.st_ino);
    close(fd);
    DIR *d = opendir("/proc/self/ns");
    struct dirent *e;
    unsigned long ino = 0;
    while (d && (e = readdir(d)))
        if (!strcmp(e->d_name, name)) ino = e->d_ino;
    if (d) closedir(d);
    CHECK(ino == ls.st_ino, "readdir /proc/self/ns: %s is inode %lu, lstat %lu", name, ino, (unsigned long)ls.st_ino);
}

static void nsfs(void) {
    const char *ns[] = {"net", "uts", "ipc"};
    struct stat pr, ps, st;
    dev_t d = 0;
    CHECK(stat("/proc", &pr) == 0, "stat /proc");
    for (int i = 0; i < 3; i++) {
        char src[64], dst[64];
        snprintf(src, sizeof src, "/proc/self/ns/%s", ns[i]);
        snprintf(dst, sizeof dst, "n%s", ns[i]);
        int fd = open(at(dst), O_CREAT | O_WRONLY, 0644);
        CHECK(fd >= 0 && close(fd) == 0 && mount(src, at(dst), 0, MS_BIND, 0) == 0, "bind %s", src);
        CHECK(stat(src, &ps) == 0 && stat(at(dst), &st) == 0 && ps.st_dev == st.st_dev && ps.st_ino == st.st_ino, "%s: %u:%u/%lu, bind %u:%u/%lu",
              src, major(ps.st_dev), minor(ps.st_dev), (unsigned long)ps.st_ino, major(st.st_dev), minor(st.st_dev),
              (unsigned long)st.st_ino);
        CHECK(st.st_dev != pr.st_dev && st.st_blksize == 4096, "%s on proc's device, blksize %ld", src, (long)st.st_blksize);
        if (i == 0) d = st.st_dev;
        CHECK(st.st_dev == d, "%s: nsfs is one superblock", src);
        dev_t m = mountdev(at(dst));
        CHECK(m == d, "mountinfo of the bind of %s: %u:%u", src, major(m), minor(m));
        nslink(src, ns[i], &pr, &ps);
    }
}

static void blocks(void) {
    const char *k[] = {"/proc", "/proc/self/status", "/proc/self", "/dev/pts", "/dev/pts/ptmx", 0};
    struct stat st;
    dev_t x;
    unsigned bs;
    for (int i = 0; k[i]; i++) {
        CHECK(stat(k[i], &st) == 0 && st.st_blksize == 1024, "%s: blksize %ld", k[i], (long)st.st_blksize);
        sx(AT_FDCWD, k[i], &x, &bs);
        CHECK(bs == 1024, "statx %s: blksize %u", k[i], bs);
    }
    int fd = open("/proc/self/status", O_RDONLY);
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && st.st_blksize == 1024, "fstat /proc/self/status: %ld", (long)st.st_blksize);
    close(fd);
    int m = posix_openpt(O_RDWR | O_NOCTTY);
    CHECK(m >= 0 && grantpt(m) == 0 && unlockpt(m) == 0, "openpt");
    fd = open(ptsname(m), O_RDWR | O_NOCTTY);
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && st.st_blksize == 1024, "fstat pty: %ld", (long)st.st_blksize);
    CHECK(stat(ptsname(m), &st) == 0 && st.st_blksize == 1024, "stat %s: %ld", ptsname(m), (long)st.st_blksize);
    close(fd), close(m);
    CHECK(stat("/sys/kernel", &st) == 0 && st.st_blksize == 4096, "/sys/kernel: %ld", (long)st.st_blksize);
}

static void mqueue(void) {
    CHECK(mk(at("m")), "mkdir");
    if (mount("mqueue", at("m"), "mqueue", 0, 0) != 0) {
        CHECK(errno == EPERM && !initns(), "mqueue");
        printf("mqueue of an ipc namespace another user namespace owns refused\n");
        return;
    }
    dev_t x;
    unsigned bs;
    CHECK(!(sx(AT_FDCWD, at("m"), &x, &bs) & BTIME), "mqueue root has a birth time");
    int fd = open(at("m/q"), O_CREAT | O_RDWR, 0600);
    CHECK(fd >= 0, "mqueue create");
    CHECK(!(sx(AT_FDCWD, at("m/q"), &x, &bs) & BTIME), "mqueue file has a birth time");
    CHECK(!(sx(fd, "", &x, &bs) & BTIME), "open mqueue file has a birth time");
    close(fd);
    fd = open(at("m"), O_RDONLY | O_DIRECTORY);
    CHECK(fd >= 0 && !(sx(fd, "", &x, &bs) & BTIME), "open mqueue root has a birth time");
    close(fd);
    CHECK(sx(AT_FDCWD, at("t1/f"), &x, &bs) & BTIME, "tmpfs keeps birth times");
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    snprintf(B, sizeof B, "%s", argc > 1 ? argv[1] : "/sbdevb");
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(mk(B) && mount("none", B, "tmpfs", 0, 0) == 0, "tmpfs");
    tmpfses();
    procs();
    nsfs();
    blocks();
    mqueue();
    DONE();
}
