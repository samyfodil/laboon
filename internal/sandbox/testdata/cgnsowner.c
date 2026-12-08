// cgnsowner.c -- setns into a cgroup namespace needs CAP_SYS_ADMIN in the
// caller's user namespace and over the one the cgroup namespace was made in,
// as Linux's cgroupns_install: root of a new user namespace may not join one
// its parent or a sibling made, root of the parent may join both, and root
// without CAP_SYS_ADMIN none. Run natively under `unshare --map-auto -r`, as
// laboon runs it as root.
#include "t.h"
#include <linux/capability.h>
#include <sched.h>

static int wr(const char *p, const char *s) {
    int fd = open(p, O_WRONLY);
    if (fd < 0) return errno;
    int r = write(fd, s, strlen(s)), e = errno;
    close(fd);
    return r < 0 ? e : 0;
}

// enter makes the caller root of a new user namespace that maps its uid and
// gid alone, as 0.
static int enter(void) {
    char b[64];
    uid_t u = geteuid();
    gid_t g = getegid();
    if (unshare(CLONE_NEWUSER) != 0) return 1;
    snprintf(b, sizeof b, "0 %d 1", u);
    if (wr("/proc/self/uid_map", b) || wr("/proc/self/setgroups", "deny")) return 2;
    snprintf(b, sizeof b, "0 %d 1", g);
    return wr("/proc/self/gid_map", b) ? 3 : 0;
}

static int dropcap(int cap) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2];
    if (syscall(SYS_capget, &h, d)) return -1;
    d[cap / 32].effective &= ~(1u << (cap % 32));
    return syscall(SYS_capset, &h, d);
}

static int e(long r) { return r < 0 ? errno : 0; }

static int in(int (*fn)(void)) {
    pid_t p = fork();
    if (p == 0) _exit(fn());
    int st = 0;
    waitpid(p, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

#define TRY(n, cond) \
    if (!(cond)) return n

static int up[2], down[2];

// holder forks a child that enters a new cgroup namespace, in a new user
// namespace first when user, and waits to be let go.
static pid_t holder(int user) {
    pid_t p = fork();
    if (p == 0) {
        char c;
        if (user && enter() != 0) _exit(1);
        if (unshare(CLONE_NEWCGROUP) != 0) _exit(2);
        write(up[1], "x", 1);
        read(down[0], &c, 1);
        _exit(0);
    }
    return p;
}

static int fdParent, fdSibling;

static int fromChild(void) {
    TRY(10, enter() == 0);
    TRY(11, e(setns(fdParent, CLONE_NEWCGROUP)) == EPERM);
    TRY(12, e(setns(fdSibling, CLONE_NEWCGROUP)) == EPERM);
    TRY(13, e(unshare(CLONE_NEWCGROUP)) == 0);
    return 0;
}

static int fromParent(void) {
    TRY(20, e(setns(fdSibling, CLONE_NEWCGROUP)) == 0);
    TRY(21, e(setns(fdParent, CLONE_NEWCGROUP)) == 0);
    return 0;
}

static int noAdmin(void) {
    TRY(30, dropcap(CAP_SYS_ADMIN) == 0);
    TRY(31, e(setns(fdParent, CLONE_NEWCGROUP)) == EPERM);
    TRY(32, e(setns(fdSibling, CLONE_NEWCGROUP)) == EPERM);
    return 0;
}

static int nsfd(pid_t pid) {
    char p[64];
    snprintf(p, sizeof p, "/proc/%d/ns/cgroup", pid);
    return open(p, O_RDONLY);
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    CHECK(pipe(up) == 0 && pipe(down) == 0, "pipes");
    char c;
    pid_t a = holder(0), b = holder(1);
    CHECK(read(up[0], &c, 1) == 1 && read(up[0], &c, 1) == 1, "two processes in new cgroup namespaces");
    fdParent = nsfd(a);
    fdSibling = nsfd(b);
    CHECK(fdParent >= 0 && fdSibling >= 0, "their namespace files");
    int st;
    CHECK((st = in(fromChild)) == 0, "root of a new user namespace: step %d", st);
    CHECK((st = in(fromParent)) == 0, "root of the parent user namespace: step %d", st);
    CHECK((st = in(noAdmin)) == 0, "root without CAP_SYS_ADMIN: step %d", st);
    write(down[1], "xx", 2);
    waitpid(a, 0, 0);
    waitpid(b, 0, 0);
    DONE();
}
