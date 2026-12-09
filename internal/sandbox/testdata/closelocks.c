// closelocks.c -- closing any descriptor of a file drops the closing
// process's POSIX (F_SETLK) record locks on it, as Linux 6.8's filp_close
// (locks_remove_posix) does: close, dup2 and dup3 over a descriptor of the
// file, close_range, and exec's close-on-exec. A descriptor of another file
// replaced, CLOSE_RANGE_CLOEXEC, and an exec that closes no descriptor of the
// file keep them.
#include "t.h"
#include <linux/close_range.h>

static char F[64], G[64];

// held is whether another process finds a write lock on F's first byte.
static int held(void) {
    pid_t p = fork();
    if (p == 0) {
        int fd = open(F, O_RDWR);
        struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 1};
        if (fd < 0 || fcntl(fd, F_GETLK, &l) != 0) _exit(2);
        _exit(l.l_type != F_UNLCK);
    }
    int st = -1;
    waitpid(p, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

// lockF opens F and write-locks its first byte.
static int lockF(void) {
    int fd = open(F, O_RDWR | O_CLOEXEC);
    struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 1};
    CHECK(fd >= 0 && fcntl(fd, F_SETLK, &l) == 0, "lock");
    CHECK(held() == 1, "the lock is not held");
    return fd;
}

static void closes(void) {
    int a = lockF(), b = open(F, O_RDONLY | O_CLOEXEC), g = open(G, O_RDONLY | O_CLOEXEC);
    CHECK(dup2(g, b) == b, "dup2 over a descriptor of F");
    CHECK(held() == 0, "dup2 over a descriptor of F kept the lock");
    close(a);

    a = lockF();
    b = open(F, O_RDONLY | O_CLOEXEC);
    CHECK(dup3(g, b, O_CLOEXEC) == b, "dup3 over a descriptor of F");
    CHECK(held() == 0, "dup3 over a descriptor of F kept the lock");
    close(a);

    a = lockF();
    b = open(F, O_RDONLY | O_CLOEXEC);
    CHECK(dup2(a, b) == b, "dup2 of F over F");
    CHECK(held() == 0, "dup2 of a descriptor of F over another kept the lock");
    close(a);
    close(b);

    a = lockF();
    b = dup(g);
    CHECK(dup2(a, b) == b, "dup2 over a descriptor of G");
    CHECK(held() == 1, "dup2 over a descriptor of G dropped the lock");
    CHECK(syscall(SYS_close_range, b, b, CLOSE_RANGE_CLOEXEC) == 0 && held() == 1, "close_range CLOEXEC dropped the lock");
    CHECK(syscall(SYS_close_range, b, b, 0) == 0, "close_range");
    CHECK(held() == 0, "close_range kept the lock");
    close(a);

    a = lockF();
    b = dup(a);
    CHECK(close(b) == 0 && held() == 0, "close of a duplicate kept the lock");
    close(a);
    close(g);
}

// execs: a child locks F, opens it again close-on-exec or not, and execs
// this program, which reports in and waits; then the lock is held as the
// exec left it.
static void execs(const char *self) {
    for (int cloexec = 0; cloexec < 2; cloexec++) {
        int up[2], down[2];
        CHECK(pipe(up) == 0 && pipe(down) == 0, "pipes");
        pid_t p = fork();
        if (p == 0) {
            int a = open(F, O_RDWR);
            struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 1};
            if (a < 0 || fcntl(a, F_SETLK, &l) != 0) _exit(2);
            open(F, O_RDONLY | (cloexec ? O_CLOEXEC : 0));
            char u[16], d[16];
            snprintf(u, sizeof u, "%d", up[1]);
            snprintf(d, sizeof d, "%d", down[0]);
            close(up[0]);
            close(down[1]);
            execl(self, self, "wait", u, d, (char *)0);
            _exit(3);
        }
        close(up[1]);
        close(down[0]);
        char c = 0;
        CHECK(read(up[0], &c, 1) == 1 && c == 'r', "the exec'd child did not report");
        CHECK(held() == !cloexec, "after an exec %s a descriptor of F: held %d", cloexec ? "closing" : "keeping", held());
        close(down[1]);
        close(up[0]);
        int st = -1;
        waitpid(p, &st, 0);
        CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "child %#x", st);
    }
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc == 4 && !strcmp(argv[1], "wait")) {
        char c;
        write(atoi(argv[2]), "r", 1);
        read(atoi(argv[3]), &c, 1);
        return 0;
    }
    snprintf(F, sizeof F, "/tmp/closelocks.%d.f", getpid());
    snprintf(G, sizeof G, "/tmp/closelocks.%d.g", getpid());
    writefile(F, "f", 0644);
    writefile(G, "g", 0644);
    closes();
    execs(argv[0]);
    unlink(F);
    unlink(G);
    DONE();
}
