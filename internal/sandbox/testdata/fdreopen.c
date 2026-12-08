// fdreopen.c -- a walk through /proc/self/fd/<n> lands on the open object
// itself, as Linux's proc_fd_link does, also where no name reaches it: a pipe,
// a socket, a memfd, an unlinked FIFO or file, a file of a detached mount. An
// O_PATH open of the link is a descriptor of that object: its fstat, its own
// link and its mount are the object's, and a stat through either link finds
// it. Opening either link reopens the object where it can be opened: a pipe's
// end (the same pipe), a FIFO, a file; a socket fails ENXIO.
#include "t.h"
#include <sched.h>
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

static const char *fdp(int fd) {
    static char bufs[4][64];
    static int n;
    char *b = bufs[n++ % 4];
    snprintf(b, sizeof bufs[0], "/proc/self/fd/%d", fd);
    return b;
}

static const char *lnk(int fd) {
    static char bufs[4][512];
    static int n;
    char *b = bufs[n++ % 4];
    int r = readlink(fdp(fd), b, sizeof bufs[0] - 1);
    b[r < 0 ? 0 : r] = 0;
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

static int same(struct stat *a, struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_mode == b->st_mode;
}

// sameFd is whether fds a and b have the same object open.
static int sameFd(int a, int b) {
    struct stat x, y;
    return fstat(a, &x) == 0 && fstat(b, &y) == 0 && same(&x, &y);
}

// reaches is whether stat of the link of fd finds the object fd has open.
static int reaches(int fd) {
    struct stat a, b;
    return fstat(fd, &a) == 0 && stat(fdp(fd), &b) == 0 && same(&a, &b);
}

// opens checks open(2) of fd's link with flags: it opens fd's object, or fails
// with err.
static void opens(const char *what, int fd, int flags, int err) {
    int o = open(fdp(fd), flags);
    if (err) CHECK(o < 0 && errno == err, "%s: open %o: %d want errno %d", what, flags, o, err);
    else CHECK(o >= 0 && sameFd(fd, o), "%s: open %o reaches another object", what, flags);
    if (o >= 0) close(o);
}

// held checks an O_PATH open of fd's link, and returns the descriptor.
static int held(const char *what, int fd, const char *want) {
    CHECK(fd >= 0, "%s: open", what);
    CHECK(!strcmp(lnk(fd), want), "%s: link %s want %s", what, lnk(fd), want);
    CHECK(reaches(fd), "%s: stat of its link", what);
    int o = open(fdp(fd), O_PATH);
    CHECK(o >= 0, "%s: O_PATH open of its link", what);
    if (o < 0) return -1;
    CHECK(sameFd(fd, o), "%s: O_PATH open reaches another object", what);
    CHECK(!strcmp(lnk(o), want), "%s: O_PATH link %s want %s", what, lnk(o), want);
    CHECK(reaches(o), "%s: stat of the O_PATH link", what);
    CHECK(mntid(o) == mntid(fd), "%s: O_PATH mnt_id %d want %d", what, mntid(o), mntid(fd));
    char b[8];
    CHECK(read(o, b, 1) < 0 && errno == EBADF, "%s: O_PATH read", what);
    return o;
}

#define RD (O_RDONLY | O_NONBLOCK)
#define WR (O_WRONLY | O_NONBLOCK)

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    const char *base = argc > 1 ? argv[1] : "/fdre";
    char T[256], want[512];
    snprintf(T, sizeof T, "%s/t", base);
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(mk(base) && mount("none", base, "tmpfs", 0, 0) == 0 && mk(T), "dirs");

    int p[2];
    CHECK(pipe(p) == 0, "pipe");
    struct stat st;
    fstat(p[0], &st);
    snprintf(want, sizeof want, "pipe:[%lu]", (unsigned long)st.st_ino);
    int o = held("pipe", p[0], want);
    opens("pipe via O_PATH", o, RD, 0);
    int ow = open(fdp(p[0]), WR);
    CHECK(ow >= 0 && sameFd(p[1], ow), "pipe: open of the read end's link for writing is not the write end");
    close(ow);
    int w = open(fdp(o), O_WRONLY);
    CHECK(w >= 0 && write(w, "z", 1) == 1, "write through the reopened end");
    char c = 0;
    CHECK(read(p[0], &c, 1) == 1 && c == 'z', "the reopened end is the same pipe: %c", c);
    close(w);
    close(o);

    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    fstat(s, &st);
    snprintf(want, sizeof want, "socket:[%lu]", (unsigned long)st.st_ino);
    o = held("socket", s, want);
    opens("socket", s, RD, ENXIO);
    opens("socket via O_PATH", o, RD, ENXIO);
    close(o);

    int m = memfd_create("held", 0);
    CHECK(m >= 0 && write(m, "mm", 2) == 2, "memfd");
    o = held("memfd", m, "/memfd:held (deleted)");
    opens("memfd via O_PATH", o, O_RDONLY, 0);
    close(o);

    CHECK(mkfifo(at(base, "fifo"), 0644) == 0, "mkfifo");
    int f = open(at(base, "fifo"), O_RDWR);
    CHECK(unlink(at(base, "fifo")) == 0, "unlink fifo");
    snprintf(want, sizeof want, "%s (deleted)", at(base, "fifo"));
    o = held("unlinked fifo", f, want);
    opens("unlinked fifo via O_PATH", o, RD, 0);
    close(o);

    writefile(at(base, "u"), "u", 0644);
    int u = open(at(base, "u"), O_RDWR);
    CHECK(unlink(at(base, "u")) == 0, "unlink file");
    snprintf(want, sizeof want, "%s (deleted)", at(base, "u"));
    o = held("unlinked file", u, want);
    opens("unlinked file via O_PATH", o, O_RDONLY, 0);
    close(o);

    CHECK(mount("none", T, "tmpfs", 0, 0) == 0, "tmpfs");
    writefile(at(T, "x"), "x", 0644);
    int x = open(at(T, "x"), O_RDONLY), xp = open(at(T, "x"), O_PATH);
    CHECK(umount2(T, MNT_DETACH) == 0, "detach");
    o = held("detached file", x, "/x");
    opens("detached file via O_PATH", o, O_RDONLY, 0);
    close(o);
    o = held("detached O_PATH file", xp, "/x");
    opens("detached O_PATH file via O_PATH", o, O_RDONLY, 0);
    close(o);
    DONE();
}
