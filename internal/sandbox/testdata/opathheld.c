// opathheld.c -- an O_PATH descriptor opened through /proc/self/fd/<n> of an
// object no name reaches keeps that object, as Linux's O_PATH file keeps its
// inode, once every other descriptor of it is closed: fstat and a stat through
// its link find it, with its identity; its link reads as before; a file's data
// (unlinked, a memfd, an O_TMPFILE) reopens through it; a chmod through it
// changes the object. It keeps no open end: a pipe whose reader is closed
// refuses a write (EPIPE). A socket's reopen fails ENXIO, an eventfd's EACCES.
#include "t.h"
#include <signal.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>

static const char *lnk(int fd) {
    static char bufs[4][512];
    static int n;
    char *b = bufs[n++ % 4], p[64];
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    int r = readlink(p, b, sizeof bufs[0] - 1);
    b[r < 0 ? 0 : r] = 0;
    return b;
}

// held opens an O_PATH descriptor through fd's link and closes fd, checking
// the descriptor still has the object; it returns the O_PATH descriptor.
static int held(const char *what, int fd) {
    char p[64], was[512];
    CHECK(fd >= 0, "%s: open", what);
    struct stat a, b, c;
    CHECK(fstat(fd, &a) == 0, "%s: fstat", what);
    snprintf(was, sizeof was, "%s", lnk(fd));
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    int o = open(p, O_PATH);
    CHECK(o >= 0, "%s: O_PATH", what);
    close(fd);
    CHECK(fstat(o, &b) == 0 && b.st_ino == a.st_ino && b.st_dev == a.st_dev && b.st_mode == a.st_mode,
          "%s: fstat after close: ino %lu want %lu", what, (unsigned long)b.st_ino, (unsigned long)a.st_ino);
    snprintf(p, sizeof p, "/proc/self/fd/%d", o);
    CHECK(stat(p, &c) == 0 && c.st_ino == a.st_ino, "%s: stat through its link", what);
    CHECK(!strcmp(lnk(o), was), "%s: link %s want %s", what, lnk(o), was);
    return o;
}

static void reads(const char *what, int o, const char *want) {
    char p[64], b[16] = {0};
    snprintf(p, sizeof p, "/proc/self/fd/%d", o);
    int r = open(p, O_RDONLY);
    CHECK(r >= 0 && read(r, b, sizeof b - 1) == (int)strlen(want) && !strcmp(b, want), "%s: reopen read '%s'", what, b);
    close(r);
}

static void refused(const char *what, int o, int want) {
    char p[64];
    snprintf(p, sizeof p, "/proc/self/fd/%d", o);
    errno = 0;
    int r = open(p, O_RDONLY | O_NONBLOCK);
    CHECK(r == -1 && errno == want, "%s: reopen gave %d, want errno %d", what, r, want);
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    signal(SIGPIPE, SIG_IGN);
    const char *dir = argc > 1 ? argv[1] : "/tmp";
    char f[512];
    snprintf(f, sizeof f, "%s/opathheld-f", dir);

    int p[2];
    CHECK(pipe(p) == 0, "pipe");
    int op = held("pipe", p[0]);
    errno = 0;
    CHECK(write(p[1], "x", 1) == -1 && errno == EPIPE, "write to a pipe with only an O_PATH reader");
    close(p[1]);
    struct stat st;
    char l[64];
    snprintf(l, sizeof l, "/proc/self/fd/%d", op);
    CHECK(chmod(l, 0640) == 0 && fstat(op, &st) == 0 && (st.st_mode & 07777) == 0640, "chmod of a closed pipe: %o",
          st.st_mode & 07777);

    int s[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, s) == 0, "socketpair");
    close(s[1]);
    refused("socket", held("socket", s[0]), ENXIO);
    refused("eventfd", held("eventfd", eventfd(0, 0)), EACCES);

    int fd = open(f, O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(fd >= 0 && write(fd, "data", 4) == 4 && unlink(f) == 0, "unlinked file");
    reads("unlinked file", held("unlinked file", fd), "data");
    int m = memfd_create("opathheld", 0);
    CHECK(m >= 0 && write(m, "mem", 3) == 3, "memfd");
    reads("memfd", held("memfd", m), "mem");
    int t = open(dir, O_TMPFILE | O_RDWR, 0600);
    CHECK(t >= 0 && write(t, "tmp", 3) == 3, "O_TMPFILE");
    reads("O_TMPFILE", held("O_TMPFILE", t), "tmp");
    DONE();
}
