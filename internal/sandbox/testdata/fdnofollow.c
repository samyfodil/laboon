// fdnofollow.c -- /proc/self/fd/<n> is a symlink: an O_NOFOLLOW open of it
// fails ELOOP whatever the descriptor holds (a file, a pipe, a socket, an
// eventfd, a held object no name reaches, an O_PATH descriptor of one), while
// O_PATH|O_NOFOLLOW opens the link itself. Its mode is the descriptor's
// access, as Linux's: r-x read, -wx write, rwx both, none for O_PATH.
#include "t.h"
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>

static void nofollow(const char *what, int fd) {
    char p[64];
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    CHECK(fd >= 0, "%s: open", what);
    errno = 0;
    int r = open(p, O_RDONLY | O_NOFOLLOW);
    CHECK(r == -1 && errno == ELOOP, "%s: O_NOFOLLOW gave %d", what, r);
    errno = 0;
    r = open(p, O_WRONLY | O_NOFOLLOW | O_CREAT, 0600);
    CHECK(r == -1 && errno == ELOOP, "%s: O_NOFOLLOW|O_CREAT gave %d", what, r);
    int l = open(p, O_PATH | O_NOFOLLOW);
    struct stat st;
    CHECK(l >= 0 && fstat(l, &st) == 0 && S_ISLNK(st.st_mode), "%s: O_PATH|O_NOFOLLOW is not the link", what);
    close(l);
}

static void mode(const char *what, int fd, int want) {
    char p[64];
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    struct stat st;
    CHECK(lstat(p, &st) == 0 && st.st_mode == (unsigned)(S_IFLNK | want), "%s: mode %o want %o", what, st.st_mode, S_IFLNK | want);
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    const char *dir = argc > 1 ? argv[1] : "/tmp";
    char f[512], g[512];
    snprintf(f, sizeof f, "%s/fdnofollow-f", dir);
    snprintf(g, sizeof g, "%s/fdnofollow-g", dir);
    writefile(f, "x", 0644);
    writefile(g, "y", 0644);
    int rd = open(f, O_RDONLY), wr = open(f, O_WRONLY), rw = open(f, O_RDWR), op = open(f, O_PATH);
    nofollow("file", rd);
    nofollow("O_PATH file", op);
    int p[2], s[2];
    CHECK(pipe(p) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, s) == 0, "pipe, socketpair");
    nofollow("pipe", p[0]);
    nofollow("socket", s[0]);
    nofollow("eventfd", eventfd(0, 0));
    int gone = open(g, O_RDWR);
    CHECK(unlink(g) == 0, "unlink");
    nofollow("unlinked file", gone);
    char l[64];
    snprintf(l, sizeof l, "/proc/self/fd/%d", p[0]);
    int held = open(l, O_PATH);
    nofollow("O_PATH of a pipe", held);

    mode("read", rd, 0500);
    mode("write", wr, 0300);
    mode("read-write", rw, 0700);
    mode("O_PATH", op, 0);
    mode("pipe read end", p[0], 0500);
    mode("pipe write end", p[1], 0300);
    mode("socket", s[0], 0700);
    mode("O_PATH of a pipe", held, 0);
    unlink(f);
    DONE();
}
