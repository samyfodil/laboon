// statxmnt.c -- statx's stx_mnt_id is the id of the mount the object is on,
// the one mountinfo and fdinfo show: for a path, a descriptor (AT_EMPTY_PATH),
// the working directory, a bind, a detached mount, and an object of an
// internal mount (a pipe). STATX_MNT_ID_UNIQUE gives that mount's 64-bit
// unique id instead, reported by its own mask bit.
#include "t.h"
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>

#define STATX_BASIC 0x7ffU
#define MNT_ID 0x1000U
#define MNT_ID_UNIQUE 0x4000U

static int mk(const char *p) { return mkdir(p, 0755) == 0 || errno == EEXIST; }

static int fdmnt(int fd) {
    char p[64], b[1024];
    snprintf(p, sizeof p, "/proc/self/fdinfo/%d", fd);
    int f = open(p, O_RDONLY);
    if (f < 0) return -1;
    readall(f, b, sizeof b);
    close(f);
    char *m = strstr(b, "mnt_id:");
    return m ? atoi(m + 7) : -1;
}

static int shown(int id) {
    FILE *f = fopen("/proc/self/mountinfo", "r");
    char l[2048];
    int found = 0;
    while (f && fgets(l, sizeof l, f))
        if (atoi(l) == id) found = 1;
    if (f) fclose(f);
    return found;
}

// sx is statx's stx_mnt_id, with stx_mask in got: the struct read by its
// offsets, which every libc's header does not have.
static unsigned long long sx(int dfd, const char *p, int flags, unsigned mask, unsigned *got) {
    unsigned char b[256];
    memset(b, 0, sizeof b);
    if (syscall(SYS_statx, dfd, p, flags, mask, b) != 0) return 0;
    unsigned long long id;
    memcpy(got, b, 4);
    memcpy(&id, b + 144, 8);
    return id;
}

// same checks the object at (dfd, p) is on the mount of the descriptor fd,
// both plain and by unique id, and that unique ids differ by mount.
static void same(const char *what, int dfd, const char *p, int flags, int fd) {
    unsigned m = 0, mu = 0;
    unsigned long long id = sx(dfd, p, flags, STATX_BASIC | MNT_ID, &m);
    unsigned long long u = sx(dfd, p, flags, STATX_BASIC | MNT_ID_UNIQUE, &mu);
    CHECK(m & MNT_ID, "%s: mask %x", what, m);
    CHECK((mu & MNT_ID_UNIQUE) && !(mu & MNT_ID), "%s: unique mask %x", what, mu);
    CHECK(id == (unsigned long long)fdmnt(fd), "%s: stx_mnt_id %llu, fdinfo %d", what, id, fdmnt(fd));
    CHECK(u > 0xffffffffULL, "%s: unique id %llu", what, u);
}

static const char *at(const char *dir, const char *name) {
    static char bufs[8][512];
    static int n;
    char *b = bufs[n++ % 8];
    snprintf(b, sizeof bufs[0], "%s/%s", dir, name);
    return b;
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    const char *B = argc > 1 ? argv[1] : "/sxm";
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(mk(B) && mount("none", B, "tmpfs", 0, 0) == 0, "tmpfs");
    CHECK(mk(at(B, "d")) && mk(at(B, "b")) && mk(at(B, "t")), "dirs");
    writefile(at(B, "d/f"), "x", 0644);

    int f = open(at(B, "d/f"), O_RDONLY);
    same("file", AT_FDCWD, at(B, "d/f"), 0, f);
    same("descriptor", f, "", AT_EMPTY_PATH, f);
    CHECK(shown(fdmnt(f)), "tmpfs id %d not in mountinfo", fdmnt(f));
    int pr = open("/proc/self/status", O_RDONLY);
    same("/proc", AT_FDCWD, "/proc/self/status", 0, pr);
    int root = open("/", O_RDONLY | O_DIRECTORY);
    same("/", AT_FDCWD, "/", 0, root);
    CHECK(chdir(at(B, "d")) == 0, "chdir");
    same("cwd", AT_FDCWD, "", AT_EMPTY_PATH, f);
    same("relative", AT_FDCWD, "f", 0, f);

    CHECK(mount(at(B, "d"), at(B, "b"), 0, MS_BIND, 0) == 0, "bind");
    int bf = open(at(B, "b/f"), O_RDONLY);
    same("bound file", AT_FDCWD, at(B, "b/f"), 0, bf);
    unsigned m;
    CHECK(sx(AT_FDCWD, at(B, "b/f"), 0, MNT_ID, &m) != sx(AT_FDCWD, at(B, "d/f"), 0, MNT_ID, &m), "bind shares its source's id");
    CHECK(sx(AT_FDCWD, at(B, "b/f"), 0, MNT_ID_UNIQUE, &m) != sx(AT_FDCWD, at(B, "d/f"), 0, MNT_ID_UNIQUE, &m),
          "bind shares its source's unique id");

    CHECK(mount("none", at(B, "t"), "tmpfs", 0, 0) == 0, "tmpfs t");
    writefile(at(B, "t/x"), "y", 0644);
    int xf = open(at(B, "t/x"), O_RDONLY), was = fdmnt(xf);
    CHECK(umount2(at(B, "t"), MNT_DETACH) == 0, "detach");
    same("detached", xf, "", AT_EMPTY_PATH, xf);
    CHECK(fdmnt(xf) == was && !shown(was), "detached: %d, was %d", fdmnt(xf), was);

    int p[2];
    CHECK(pipe(p) == 0, "pipe");
    same("pipe", p[0], "", AT_EMPTY_PATH, p[0]);
    char l[64];
    snprintf(l, sizeof l, "/proc/self/fd/%d", p[0]);
    same("pipe through its link", AT_FDCWD, l, 0, p[0]);
    snprintf(l, sizeof l, "/proc/self/fd/%d", f);
    same("file through its link", AT_FDCWD, l, 0, f);
    unsigned char s[256];
    CHECK(syscall(SYS_statx, AT_FDCWD, "/", 0, 0x80000000U, s) == -1 && errno == EINVAL, "reserved mask bit");
    DONE();
}
