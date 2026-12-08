// fdmntid.c -- /proc/self/fdinfo/<n> mnt_id is the id of the mount the open
// file is on, as mountinfo shows that mount: the mount a file, directory, O_PATH
// descriptor or O_TMPFILE was opened through, a bind's own (of a namespace file
// too), /proc's and /dev's.
// A detached mount keeps its id, which mountinfo no longer shows, and a copy of
// the namespace gives its mounts new ids while older descriptors keep theirs.
// A pipe, a socket, an anonymous inode and a namespace file are on internal
// mounts of their kind, none of which mountinfo shows.
#include "t.h"
#include <sched.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>

static int mk(const char *p) { return mkdir(p, 0755) == 0 || errno == EEXIST; }

static const char *at(const char *dir, const char *name) {
    static char bufs[8][512];
    static int n;
    char *b = bufs[n++ % 8];
    snprintf(b, sizeof bufs[0], "%s/%s", dir, name);
    return b;
}

static int mntid(int fd) {
    char p[64], b[1024];
    snprintf(p, sizeof p, "/proc/self/fdinfo/%d", fd);
    int f = open(p, O_RDONLY);
    if (f < 0) return -1;
    readall(f, b, sizeof b);
    close(f);
    char *m = strstr(b, "mnt_id:");
    return m ? atoi(m + 7) : -1;
}

// covering is the id mountinfo shows for the topmost of the deepest mounts at
// or above p, -1 if none.
static int covering(const char *p) {
    FILE *f = fopen("/proc/self/mountinfo", "r");
    char l[2048], mp[1024];
    int id = -1, best = -1, a;
    while (f && fgets(l, sizeof l, f)) {
        if (sscanf(l, "%d %*d %*s %*s %1023s", &a, mp) != 2) continue;
        int n = strlen(mp);
        if (!strcmp(mp, "/")) n = 0;
        else if (strncmp(p, mp, n) || (p[n] && p[n] != '/')) continue;
        if (n >= best) best = n, id = a;
    }
    if (f) fclose(f);
    return id;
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

static void on(const char *what, int fd, const char *p) {
    CHECK(fd >= 0, "%s: open", what);
    int id = mntid(fd), want = covering(p);
    CHECK(id == want && shown(id), "%s: mnt_id %d want %d", what, id, want);
}

static void internal(const char *what, int fd) {
    CHECK(fd >= 0, "%s: open", what);
    int id = mntid(fd);
    CHECK(id >= 0 && !shown(id), "%s: mnt_id %d is in mountinfo", what, id);
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    const char *base = argc > 1 ? argv[1] : "/fdmnt";
    char T[256], B[256];
    snprintf(T, sizeof T, "%s/t", base);
    snprintf(B, sizeof B, "%s/b", base);
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(mk(base) && mount("none", base, "tmpfs", 0, 0) == 0, "tmpfs");
    CHECK(mk(at(base, "d")) && mk(T) && mk(B), "dirs");
    writefile(at(base, "d/f"), "x", 0644);

    on("file", open(at(base, "d/f"), O_RDONLY), base);
    on("directory", open(at(base, "d"), O_RDONLY | O_DIRECTORY), base);
    on("O_PATH", open(at(base, "d/f"), O_PATH), base);
    int tf = open(at(base, "d"), O_TMPFILE | O_RDWR, 0600);
    if (tf >= 0 || errno != EOPNOTSUPP) on("O_TMPFILE", tf, base);
    on("/proc file", open("/proc/self/status", O_RDONLY), "/proc/self/status");
    on("/proc dir", open("/proc/self", O_RDONLY | O_DIRECTORY), "/proc/self");
    on("/dev/null", open("/dev/null", O_RDONLY), "/dev/null");
    writefile(at(base, "ns"), "", 0644);
    CHECK(mount("/proc/self/ns/net", at(base, "ns"), 0, MS_BIND, 0) == 0, "bind ns");
    on("bound namespace file", open(at(base, "ns"), O_RDONLY), at(base, "ns"));

    CHECK(mount(at(base, "d"), B, 0, MS_BIND, 0) == 0, "bind");
    int bf = open(at(B, "f"), O_RDONLY);
    on("bound file", bf, B);
    CHECK(mntid(bf) != covering(base), "bind shares its source's id");
    CHECK(mount("none", T, "tmpfs", 0, 0) == 0, "tmpfs t");
    writefile(at(T, "x"), "y", 0644);
    int xf = open(at(T, "x"), O_RDONLY), xp = open(at(T, "x"), O_PATH), was = mntid(xf);
    on("tmpfs file", xf, T);
    CHECK(umount2(T, MNT_DETACH) == 0, "detach");
    CHECK(mntid(xf) == was && mntid(xp) == was && !shown(was), "detached: %d %d, was %d", mntid(xf), mntid(xp), was);

    int old = mntid(bf);
    CHECK(unshare(CLONE_NEWNS) == 0, "unshare again");
    CHECK(mntid(bf) == old && !shown(old), "copied namespace: %d, was %d", mntid(bf), old);
    int nf = open(at(B, "f"), O_RDONLY);
    on("file in the copy", nf, B);
    CHECK(mntid(nf) != old, "the copy's bind kept id %d", old);

    int p[2], q[2];
    CHECK(pipe(p) == 0 && pipe(q) == 0, "pipe");
    int s = socket(AF_UNIX, SOCK_STREAM, 0), ev = eventfd(0, 0), ep = epoll_create1(0);
    int ns = open("/proc/self/ns/net", O_RDONLY), mf = memfd_create("m", 0);
    internal("pipe", p[0]);
    internal("socket", s);
    internal("eventfd", ev);
    internal("namespace", ns);
    internal("memfd", mf);
    CHECK(mntid(p[0]) == mntid(p[1]) && mntid(p[0]) == mntid(q[0]), "pipes: %d %d %d", mntid(p[0]), mntid(p[1]), mntid(q[0]));
    CHECK(mntid(ev) == mntid(ep), "anon inodes: %d %d", mntid(ev), mntid(ep));
    int ids[] = {mntid(p[0]), mntid(s), mntid(ev), mntid(ns)};
    for (int i = 0; i < 4; i++)
        for (int j = i + 1; j < 4; j++) CHECK(ids[i] != ids[j], "kinds %d and %d share mnt_id %d", i, j, ids[i]);
    char l[64];
    snprintf(l, sizeof l, "/proc/self/fd/%d", p[0]);
    int op = open(l, O_PATH);
    CHECK(op >= 0 && mntid(op) == mntid(p[0]), "O_PATH of a pipe: %d want %d", mntid(op), mntid(p[0]));
    DONE();
}
