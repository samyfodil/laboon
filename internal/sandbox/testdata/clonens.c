// clonens.c -- clone's CLONE_NEW* flags as Linux's copy_process and
// copy_namespaces take them: a thread made with CLONE_NEWUTS, CLONE_NEWNET,
// CLONE_NEWCGROUP or (without CLONE_FS) CLONE_NEWNS is in new namespaces of
// its own, and one made without CLONE_FS has its own working directory;
// CLONE_NEWPID or CLONE_NEWUSER with CLONE_THREAD, CLONE_NEWNS or
// CLONE_NEWUSER with CLONE_FS and CLONE_NEWIPC with CLONE_SYSVSEM are EINVAL,
// and a new namespace without CAP_SYS_ADMIN is EPERM.
#include "t.h"
#include <linux/capability.h>
#include <sched.h>
#include <signal.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/utsname.h>

#define THREAD (CLONE_THREAD | CLONE_SIGHAND | CLONE_VM | CLONE_FILES)

static int res[2];

// stk is a fresh stack's top for one clone, never reused.
static char *stk(void) { return (char *)malloc(1 << 16) + (1 << 16); }

struct seen {
    char uts[128], net[128], mnt[128], cg[128], node[65];
    int mounted;
};

static void link_of(const char *path, char *buf, int cap) {
    int n = readlink(path, buf, cap - 1);
    buf[n < 0 ? 0 : n] = 0;
}

static int exists(const char *p) {
    struct stat st;
    return stat(p, &st) == 0;
}

static void see(struct seen *s) {
    link_of("/proc/thread-self/ns/uts", s->uts, sizeof s->uts);
    link_of("/proc/thread-self/ns/net", s->net, sizeof s->net);
    link_of("/proc/thread-self/ns/mnt", s->mnt, sizeof s->mnt);
    link_of("/proc/thread-self/ns/cgroup", s->cg, sizeof s->cg);
    struct utsname u;
    uname(&u);
    strcpy(s->node, u.nodename);
}

static int ns_thread(void *arg) {
    (void)arg;
    struct seen s = {0};
    sethostname("thr", 3);
    mount("none", "/", 0, MS_REC | MS_PRIVATE, 0);
    s.mounted = mount("none", "/cn-m", "tmpfs", 0, 0) == 0 && close(open("/cn-m/f", O_CREAT | O_WRONLY, 0644)) == 0;
    chdir("/tmp");
    see(&s);
    write(res[1], &s, sizeof s);
    return 0;
}

static int fs_thread(void *arg) {
    (void)arg;
    struct seen s = {0};
    chdir("/tmp");
    write(res[1], &s, sizeof s);
    return 0;
}

static void thread_ns(void) {
    struct seen before, after, t;
    see(&before);
    char cwd[256];
    int tid = clone(ns_thread, stk(), THREAD | CLONE_NEWUTS | CLONE_NEWNET | CLONE_NEWNS | CLONE_NEWCGROUP, 0);
    CHECK(tid > 0, "clone thread with new namespaces");
    if (tid <= 0) return;
    CHECK(read(res[0], &t, sizeof t) == sizeof t, "thread result");
    see(&after);
    CHECK(strcmp(t.node, "thr") == 0 && strcmp(after.node, before.node) == 0, "nodename thread %s, caller %s was %s", t.node, after.node, before.node);
    CHECK(strcmp(t.uts, before.uts) != 0 && strcmp(after.uts, before.uts) == 0, "uts thread %s caller %s", t.uts, after.uts);
    CHECK(strcmp(t.net, before.net) != 0 && strcmp(after.net, before.net) == 0, "net thread %s caller %s", t.net, after.net);
    CHECK(strcmp(t.mnt, before.mnt) != 0 && strcmp(after.mnt, before.mnt) == 0, "mnt thread %s caller %s", t.mnt, after.mnt);
    CHECK(strcmp(t.cg, before.cg) != 0 && strcmp(after.cg, before.cg) == 0, "cgroup thread %s caller %s", t.cg, after.cg);
    CHECK(t.mounted && !exists("/cn-m/f"), "the thread's mount is its own: %d", t.mounted);
    CHECK(getcwd(cwd, sizeof cwd) && strcmp(cwd, "/") == 0, "the thread's chdir moved the caller to %s", cwd);
}

static void thread_fs(void) {
    struct seen t;
    char cwd[256];
    int tid = clone(fs_thread, stk(), THREAD, 0);
    CHECK(tid > 0 && read(res[0], &t, sizeof t) == sizeof t, "clone thread without CLONE_FS");
    CHECK(getcwd(cwd, sizeof cwd) && strcmp(cwd, "/") == 0, "a thread without CLONE_FS moved the caller to %s", cwd);
}

static int nop(void *arg) {
    (void)arg;
    return 0;
}

static int einval(int flags) {
    errno = 0;
    int r = clone(nop, stk(), flags | SIGCHLD, 0);
    if (r > 0) {
        if (!(flags & CLONE_THREAD)) waitpid(r, 0, 0);
        return 0;
    }
    return errno == EINVAL;
}

static void refused(void) {
    CHECK(einval(THREAD | CLONE_FS | CLONE_NEWPID), "CLONE_NEWPID with CLONE_THREAD");
    CHECK(einval(THREAD | CLONE_FS | CLONE_NEWUSER), "CLONE_NEWUSER with CLONE_THREAD");
    CHECK(einval(THREAD | CLONE_FS | CLONE_NEWNS), "CLONE_NEWNS with CLONE_FS");
    CHECK(einval(CLONE_FS | CLONE_NEWUSER), "CLONE_NEWUSER with CLONE_FS");
    CHECK(einval(CLONE_NEWIPC | CLONE_SYSVSEM), "CLONE_NEWIPC with CLONE_SYSVSEM");
}

static void unprivileged(void) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
        struct __user_cap_data_struct d[2] = {{0}};
        if (syscall(SYS_capset, &h, d) != 0) _exit(10);
        errno = 0;
        int c = clone(nop, stk(), CLONE_NEWUTS | SIGCHLD, 0);
        if (c > 0 || errno != EPERM) _exit(11);
        errno = 0;
        if (unshare(CLONE_NEWNET) == 0 || errno != EPERM) _exit(12);
        _exit(0);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "without CAP_SYS_ADMIN: status %#x", st);
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    if (pipe(res)) return 1;
    mkdir("/cn-m", 0755);
    chdir("/");
    thread_ns();
    thread_fs();
    refused();
    unprivileged();
    DONE();
}
