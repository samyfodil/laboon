// userns.c -- a user namespace is an object as Linux has it: a fork stays in
// its parent's (the same /proc/<pid>/ns/user), setns into the caller's own is
// EINVAL and into an ancestor EPERM, a process outside may join one below
// its own, and the uid and gid maps are the namespace's: written once from
// the parent namespace, shown to every process in it, and applied to each.
#include "t.h"
#include <sched.h>

static int link_of(pid_t pid, char *out, size_t n) {
    char p[64];
    snprintf(p, sizeof p, "/proc/%d/ns/user", pid);
    ssize_t r = readlink(p, out, n - 1);
    out[r < 0 ? 0 : r] = 0;
    return r > 0;
}

static int put(pid_t pid, const char *file, const char *map) {
    char p[64];
    snprintf(p, sizeof p, "/proc/%d/%s", pid, file);
    int fd = open(p, O_WRONLY);
    if (fd < 0) return errno;
    int r = write(fd, map, strlen(map)) == (ssize_t)strlen(map) ? 0 : errno;
    close(fd);
    return r;
}

static void get(const char *file, char *out, size_t n) {
    int fd = open(file, O_RDONLY);
    ssize_t r = fd < 0 ? -1 : read(fd, out, n - 1);
    out[r < 0 ? 0 : r] = 0;
    close(fd);
}

static int reap(pid_t pid) {
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 100;
}

// child runs in a fork of A, in A's user namespace, after the maps are set.
static int child(pid_t a) {
    char mine[64], as[64], m[256];
    CHECK(link_of(getpid(), mine, sizeof mine) && link_of(a, as, sizeof as) && strcmp(mine, as) == 0, "a fork is in its parent's user namespace: %s %s", mine, as);
    CHECK(getuid() == 5 && geteuid() == 5 && getgid() == 7, "the maps apply to a process already in the namespace: %d %d", getuid(), getgid());
    get("/proc/self/uid_map", m, sizeof m);
    CHECK(strcmp(m, "         5          0          1\n") == 0, "uid_map is the namespace's: %s", m);
    int own = open("/proc/self/ns/user", O_RDONLY | O_CLOEXEC);
    CHECK(setns(own, CLONE_NEWUSER) < 0 && errno == EINVAL, "setns into its own user namespace");
    pid_t c = fork();
    if (c == 0) {
        CHECK(unshare(CLONE_NEWUSER) == 0, "a nested user namespace");
        char nested[64];
        CHECK(link_of(getpid(), nested, sizeof nested) && strcmp(nested, as) != 0, "it is another: %s", nested);
        CHECK(setns(own, CLONE_NEWUSER) < 0 && errno == EPERM, "setns into an ancestor");
        get("/proc/self/uid_map", m, sizeof m);
        CHECK(m[0] == 0, "a new namespace has no map: %s", m);
        _exit(fails);
    }
    CHECK(reap(c) == 0, "nested");
    return fails;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    char init[64], m[256];
    CHECK(link_of(getpid(), init, sizeof init), "the initial user namespace");
    int go[2], rdy[2];
    pipe(go);
    pipe(rdy);
    pid_t a = fork();
    if (a == 0) {
        close(go[1]);
        close(rdy[0]);
        CHECK(unshare(CLONE_NEWUSER) == 0, "unshare a user namespace");
        pid_t me = getpid(), b = fork();
        char c;
        if (b == 0) {
            read(go[0], &c, 1);
            _exit(child(me));
        }
        write(rdy[1], "x", 1);
        read(go[0], &c, 1);
        CHECK(getuid() == 5 && getgid() == 7, "the maps apply to the process that made it: %d %d", getuid(), getgid());
        CHECK(reap(b) == 0, "its fork");
        _exit(fails);
    }
    close(go[0]);
    close(rdy[1]);
    char c;
    read(rdy[0], &c, 1);
    char as[64];
    CHECK(link_of(a, as, sizeof as) && strcmp(as, init) != 0, "a new user namespace: %s", as);
    CHECK(put(a, "uid_map", "5 0 1\n") == 0 && put(a, "gid_map", "7 0 1\n") == 0, "write its maps from the parent namespace");
    CHECK(put(a, "uid_map", "6 0 1\n") == EPERM, "a map is written once");
    CHECK(put(getpid(), "uid_map", "0 0 1\n") == EPERM, "the initial namespace's map is not written");
    get("/proc/self/uid_map", m, sizeof m);
    CHECK(strcmp(m, "         0          0 4294967295\n") == 0, "the initial map: %s", m);
    pid_t j = fork();
    if (j == 0) {
        char p[64], now[64];
        snprintf(p, sizeof p, "/proc/%d/ns/user", a);
        int fd = open(p, O_RDONLY | O_CLOEXEC);
        CHECK(setns(fd, CLONE_NEWUSER) == 0, "join a user namespace below");
        CHECK(link_of(getpid(), now, sizeof now) && strcmp(now, as) == 0, "in it: %s", now);
        _exit(fails);
    }
    CHECK(reap(j) == 0, "joiner");
    close(go[1]);
    CHECK(reap(a) == 0, "the namespace's processes");
    DONE();
}
