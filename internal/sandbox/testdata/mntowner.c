// mntowner.c -- setns into a mount namespace needs CAP_SYS_ADMIN over the
// user namespace it was made in, as well as CAP_SYS_CHROOT and CAP_SYS_ADMIN
// of the caller's own (Linux's mntns_install): a process with every
// capability in a user namespace of its own may not join a mount namespace
// made in another, nor the initial one, while root of the initial user
// namespace, and a process in the owning one, may.
#include "t.h"
#include <sched.h>

static int reap(pid_t pid) {
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 100;
}

static int nsfd(pid_t pid, const char *kind) {
    char p[64];
    snprintf(p, sizeof p, "/proc/%d/ns/%s", pid, kind);
    return open(p, O_RDONLY | O_CLOEXEC);
}

// joins is 0 when setns through fd succeeds, else its errno.
static int joins(int fd, int type) { return setns(fd, type) == 0 ? 0 : errno; }

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    int rdy[2], done[2];
    pipe(rdy);
    pipe(done);
    pid_t owner = fork();
    if (owner == 0) {
        // A mount namespace made in a user namespace of its own.
        char c;
        close(done[1]);
        if (unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0) _exit(1);
        write(rdy[1], "x", 1);
        read(done[0], &c, 1);
        _exit(0);
    }
    close(done[0]);
    char c;
    CHECK(read(rdy[0], &c, 1) == 1, "the owner is ready");

    pid_t p = fork();
    if (p == 0) {
        int fd = nsfd(owner, "mnt");
        _exit(fd >= 0 && joins(fd, CLONE_NEWNS) == 0 ? 0 : 1);
    }
    CHECK(reap(p) == 0, "root of the initial user namespace joins it");

    p = fork();
    if (p == 0) {
        int fd = nsfd(owner, "mnt"), mine = nsfd(getpid(), "mnt");
        if (fd < 0 || mine < 0 || unshare(CLONE_NEWUSER) != 0) _exit(2);
        if (joins(fd, CLONE_NEWNS) != EPERM) _exit(3);
        _exit(joins(mine, CLONE_NEWNS) == EPERM ? 0 : 4);
    }
    int st = reap(p);
    CHECK(st == 0, "every capability in another user namespace is not enough: %d", st);

    p = fork();
    if (p == 0) {
        int user = nsfd(owner, "user"), fd = nsfd(owner, "mnt");
        if (user < 0 || fd < 0 || joins(user, CLONE_NEWUSER) != 0) _exit(5);
        _exit(joins(fd, CLONE_NEWNS) == 0 ? 0 : 6);
    }
    CHECK(reap(p) == 0, "a process in the owning user namespace joins it");

    p = fork();
    if (p == 0) {
        int fd = nsfd(owner, "mnt");
        if (fd < 0 || setuid(1000) != 0) _exit(7);
        _exit(joins(fd, CLONE_NEWNS) == EPERM ? 0 : 8);
    }
    CHECK(reap(p) == 0, "a process without CAP_SYS_ADMIN may not");

    close(done[1]);
    CHECK(reap(owner) == 0, "owner");
    DONE();
}
