// idmapopen.c -- a uid_map or gid_map write is checked against the
// credentials the file was opened with, as Linux's map_write and
// new_idmap_permitted check f_cred: an opener in the namespace's parent that
// owns it may hand the file to a process elsewhere to write its own euid,
// while a file opened from a sibling namespace refuses a write by anyone. A
// map of the parent's root needs CAP_SETFCAP, which the namespace's creator
// had for a writer inside it, else the opener has; a map already written
// refuses a second write EPERM before parsing it. /proc/<pid>/setgroups
// refuses a write open EACCES without CAP_SYS_ADMIN over the namespace.
#include "t.h"
#include <linux/capability.h>
#include <sched.h>
#include <sys/socket.h>

static int wr(const char *p, const char *s) {
    int fd = open(p, O_WRONLY);
    if (fd < 0) return -errno;
    int r = write(fd, s, strlen(s)), e = errno;
    close(fd);
    return r < 0 ? e : 0;
}

static int wrfd(int fd, const char *s) { return write(fd, s, strlen(s)) < 0 ? errno : 0; }

static void sendfd(int s, int fd) {
    char c = 0, buf[CMSG_SPACE(sizeof(int))];
    struct iovec iov = {&c, 1};
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = buf, .msg_controllen = sizeof buf};
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    h->cmsg_level = SOL_SOCKET;
    h->cmsg_type = SCM_RIGHTS;
    h->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(h), &fd, sizeof fd);
    sendmsg(s, &m, 0);
}

static int recvfd(int s) {
    char c, buf[CMSG_SPACE(sizeof(int))];
    struct iovec iov = {&c, 1};
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = buf, .msg_controllen = sizeof buf};
    if (recvmsg(s, &m, 0) != 1) return -1;
    int fd;
    memcpy(&fd, CMSG_DATA(CMSG_FIRSTHDR(&m)), sizeof fd);
    return fd;
}

static int dropcap(int cap) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2];
    if (syscall(SYS_capget, &h, d)) return -1;
    d[cap / 32].effective &= ~(1u << (cap % 32));
    return syscall(SYS_capset, &h, d);
}

// A child in a user namespace of its own that waits for a byte on its end
// of a socket pair, then exits with its uid.
struct kid {
    pid_t pid;
    int s;
    char uidmap[64], gidmap[64], setgroups[64];
};

static struct kid spawn(void) {
    struct kid k;
    int s[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, s);
    k.pid = fork();
    if (k.pid == 0) {
        char c;
        if (unshare(CLONE_NEWUSER) != 0) _exit(100);
        write(s[1], "x", 1);
        read(s[1], &c, 1);
        _exit(getuid() & 0xff);
    }
    char c;
    read(s[0], &c, 1);
    k.s = s[0];
    snprintf(k.uidmap, sizeof k.uidmap, "/proc/%d/uid_map", k.pid);
    snprintf(k.gidmap, sizeof k.gidmap, "/proc/%d/gid_map", k.pid);
    snprintf(k.setgroups, sizeof k.setgroups, "/proc/%d/setgroups", k.pid);
    return k;
}

// reap lets k exit and returns its uid.
static int reap(struct kid k) {
    int st = 0;
    write(k.s, "x", 1);
    waitpid(k.pid, &st, 0);
    close(k.s);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

// sibling runs fn in a child in a user namespace of its own, with the
// socket t, and returns its exit status.
static int sibling(int (*fn)(struct kid *, int), struct kid *k, int t) {
    pid_t q = fork();
    if (q == 0) _exit(unshare(CLONE_NEWUSER) == 0 ? fn(k, t) : 100);
    int st = 0;
    waitpid(q, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static int writeHanded(struct kid *k, int t) {
    int fd = recvfd(t);
    char b[32];
    snprintf(b, sizeof b, "7 %d 1", 0);
    return fd < 0 ? 99 : wrfd(fd, b);
}

static int openAndHand(struct kid *k, int t) {
    int fd = open(k->uidmap, O_WRONLY);
    if (fd < 0) return 99;
    sendfd(t, fd);
    return 0;
}

static int openSetgroups(struct kid *k, int t) {
    int fd = open(k->setgroups, O_WRONLY);
    return fd < 0 ? errno : 0;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    char own[32];
    snprintf(own, sizeof own, "7 %d 1", 0);
    int t[2];

    // The parent opens, a sibling writes the parent's own euid: permitted.
    struct kid k = spawn();
    socketpair(AF_UNIX, SOCK_STREAM, 0, t);
    int fd = open(k.uidmap, O_WRONLY);
    CHECK(fd >= 0, "open the child's uid_map");
    sendfd(t[0], fd);
    int st = sibling(writeHanded, &k, t[1]);
    CHECK(st == 0, "a sibling writes a map the owner opened: %d", st);
    CHECK(wr(k.uidmap, "0 0 1") == EPERM && wr(k.uidmap, "junk") == EPERM, "written once, a second write is EPERM before parsing");
    CHECK(reap(k) == 7, "the child has the uid");
    close(fd);
    close(t[0]);
    close(t[1]);

    // A sibling opens, the capable parent writes: refused.
    k = spawn();
    socketpair(AF_UNIX, SOCK_STREAM, 0, t);
    st = sibling(openAndHand, &k, t[1]);
    fd = recvfd(t[0]);
    CHECK(st == 0 && fd >= 0, "a sibling opens the child's uid_map: %d", st);
    CHECK(wrfd(fd, own) == EPERM, "the parent's write through it is EPERM");
    CHECK(wr(k.uidmap, own) == 0, "through its own open it is written");
    reap(k);
    close(fd);
    close(t[0]);
    close(t[1]);

    // setgroups: a write open needs CAP_SYS_ADMIN over the namespace.
    k = spawn();
    st = sibling(openSetgroups, &k, -1);
    CHECK(st == EACCES, "a sibling's write open of setgroups is EACCES: %d", st);
    fd = open(k.setgroups, O_RDONLY);
    CHECK(fd >= 0, "a read open is not checked");
    if (fd >= 0) close(fd);
    CHECK(wr(k.setgroups, "deny") == 0, "the owner denies setgroups");
    reap(k);

    // Mapping the parent's root needs CAP_SETFCAP.
    k = spawn();
    pid_t p = fork();
    if (p == 0) _exit(dropcap(CAP_SETFCAP) == 0 ? wr(k.uidmap, "0 0 1") : 99);
    waitpid(p, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == EPERM, "an opener without CAP_SETFCAP may not map root: %#x", st);
    CHECK(wr(k.uidmap, "0 0 1") == 0, "one with it may");
    reap(k);
    p = fork();
    if (p == 0) {
        if (dropcap(CAP_SETFCAP) != 0 || unshare(CLONE_NEWUSER) != 0) _exit(99);
        _exit(wr("/proc/self/uid_map", "0 0 1"));
    }
    waitpid(p, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == EPERM, "nor from inside a namespace whose creator lacked it: %#x", st);
    p = fork();
    if (p == 0) _exit(unshare(CLONE_NEWUSER) == 0 && wr("/proc/self/uid_map", "0 0 1") == 0 ? 0 : 1);
    waitpid(p, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "from inside one whose creator had it: %#x", st);
    DONE();
}
