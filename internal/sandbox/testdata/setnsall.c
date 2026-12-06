// setnsall.c -- setns joins every namespace kind a namespace file or a
// pidfd names, as on Linux: a mount namespace (whose mounts an open file of it
// keeps, and which moves the root and working directory to its root), a UTS,
// cgroup and pid namespace (pid_for_children), all of a pidfd's or none, and
// refuses a mount namespace to a task sharing its root and working directory,
// an ancestor pid namespace, and the caller's own user namespace.
#include "t.h"
#include <pthread.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/utsname.h>

static int go[2], back[2];

static void signal_fd(int fd) { char c = 1; write(fd, &c, 1); }
static void await_fd(int fd) { char c; read(fd, &c, 1); }

static void link_of(const char *path, char *buf, int cap) {
    int n = readlink(path, buf, cap - 1);
    buf[n < 0 ? 0 : n] = 0;
}

static int exists(const char *p) {
    struct stat st;
    return stat(p, &st) == 0;
}

static void nodename(char *buf) {
    struct utsname u;
    uname(&u);
    strcpy(buf, u.nodename);
}

static int nsfd(pid_t pid, const char *kind) {
    char p[64];
    snprintf(p, sizeof p, "/proc/%d/ns/%s", pid, kind);
    return open(p, O_RDONLY);
}

// helper forks a child that enters new namespaces (flags), mounts a tmpfs
// holding /setns-m/f, names its host "inner", starts a new pid namespace's
// init, signals, and waits to be let go.
static pid_t helper(int flags) {
    pid_t pid = fork();
    if (pid == 0) {
        if (unshare(flags) != 0) _exit(1);
        if (flags & CLONE_NEWNS) {
            mount("none", "/", 0, MS_REC | MS_PRIVATE, 0);
            mount("none", "/setns-m", "tmpfs", 0, 0);
            close(open("/setns-m/f", O_CREAT | O_WRONLY, 0644));
        }
        if (flags & CLONE_NEWUTS) sethostname("inner", 5);
        if (flags & CLONE_NEWPID) {
            // The namespace's init: until it has one, its file names none.
            pid_t init = fork();
            if (init == 0) {
                signal_fd(back[1]);
                await_fd(go[0]);
                _exit(0);
            }
            waitpid(init, 0, 0);
            _exit(0);
        }
        signal_fd(back[1]);
        await_fd(go[0]);
        _exit(0);
    }
    await_fd(back[0]);
    return pid;
}

static void done(pid_t pid) {
    signal_fd(go[1]);
    waitpid(pid, 0, 0);
}

// Each case runs in a child of its own, so joining leaves the test's
// namespaces as they were.
static int in_child(void (*f)(void)) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        fails = 0;
        f();
        _exit(fails);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 100;
}

static void mnt_file(void) {
    char want[128], got[128], cwd[256];
    pid_t h = helper(CLONE_NEWNS);
    char p[64];
    snprintf(p, sizeof p, "/proc/%d/ns/mnt", h);
    link_of(p, want, sizeof want);
    int fd = nsfd(h, "mnt");
    CHECK(fd >= 0, "open mnt");
    done(h);
    CHECK(!exists("/setns-m/f"), "the helper's mount is its own");
    CHECK(chdir("/tmp") == 0, "chdir");
    CHECK(setns(fd, CLONE_NEWNS) == 0, "setns mnt, its last task gone");
    link_of("/proc/self/ns/mnt", got, sizeof got);
    CHECK(strcmp(got, want) == 0, "in %s, want %s", got, want);
    CHECK(exists("/setns-m/f"), "an open namespace file keeps its mounts");
    CHECK(getcwd(cwd, sizeof cwd) && strcmp(cwd, "/") == 0, "cwd %s, want the namespace root", cwd);
    close(fd);
}

static int tfd, tres, terr;

static void *setns_thread(void *arg) {
    (void)arg;
    errno = 0;
    tres = setns(tfd, CLONE_NEWNS);
    terr = errno;
    return 0;
}

static void *unshared_thread(void *arg) {
    (void)arg;
    unshare(CLONE_FS);
    tres = setns(tfd, CLONE_NEWNS);
    terr = errno;
    tres = tres == 0 && exists("/setns-m/f") ? 0 : -1;
    return 0;
}

static void mnt_shared_fs(void) {
    pid_t h = helper(CLONE_NEWNS);
    tfd = nsfd(h, "mnt");
    pthread_t t;
    pthread_create(&t, 0, setns_thread, 0);
    pthread_join(t, 0);
    CHECK(tres == -1 && terr == EINVAL, "a thread sharing its fs: %d errno %d", tres, terr);
    CHECK(!exists("/setns-m/f"), "a refused setns leaves the mount namespace");
    pthread_create(&t, 0, unshared_thread, 0);
    pthread_join(t, 0);
    CHECK(tres == 0, "a thread with its own fs joins: %d errno %d", tres, terr);
    CHECK(!exists("/setns-m/f"), "the thread's join is its own");
    done(h);
}

static void uts_file(void) {
    char before[65], after[65];
    nodename(before);
    pid_t h = helper(CLONE_NEWUTS);
    int fd = nsfd(h, "uts");
    CHECK(setns(fd, CLONE_NEWUTS) == 0, "setns uts");
    nodename(after);
    CHECK(strcmp(after, "inner") == 0, "nodename %s, was %s", after, before);
    done(h);
}

static void cgroup_file(void) {
    char want[128], got[128], p[64];
    pid_t h = helper(CLONE_NEWCGROUP);
    snprintf(p, sizeof p, "/proc/%d/ns/cgroup", h);
    link_of(p, want, sizeof want);
    link_of("/proc/self/ns/cgroup", got, sizeof got);
    CHECK(strcmp(got, want) != 0, "the helper's cgroup namespace is its own");
    CHECK(setns(nsfd(h, "cgroup"), CLONE_NEWCGROUP) == 0, "setns cgroup");
    link_of("/proc/self/ns/cgroup", got, sizeof got);
    CHECK(strcmp(got, want) == 0, "in %s, want %s", got, want);
    done(h);
}

static void pid_file(void) {
    char want[128], got[128], p[64];
    int outer = open("/proc/self/ns/pid", O_RDONLY);
    pid_t h = helper(CLONE_NEWPID);
    snprintf(p, sizeof p, "/proc/%d/ns/pid_for_children", h);
    link_of(p, want, sizeof want);
    CHECK(setns(nsfd(h, "pid_for_children"), CLONE_NEWPID) == 0, "setns pid");
    link_of("/proc/self/ns/pid_for_children", got, sizeof got);
    CHECK(strcmp(got, want) == 0, "pid_for_children %s, want %s", got, want);
    int pp[2];
    pipe(pp);
    pid_t c = fork();
    if (c == 0) {
        int r = getpid();
        errno = 0;
        int e = setns(outer, CLONE_NEWPID) == -1 && errno == EINVAL;
        write(pp[1], &r, sizeof r);
        write(pp[1], &e, sizeof e);
        _exit(0);
    }
    int r = 0, e = 0;
    read(pp[0], &r, sizeof r);
    read(pp[0], &e, sizeof e);
    waitpid(c, 0, 0);
    CHECK(r == 2, "the first child joining the pid namespace is pid %d, after its init", r);
    CHECK(e, "joining an ancestor pid namespace is EINVAL");
    done(h);
}

static void pidfd_all(void) {
    char want[128], got[128], node[65], before[65], p[64];
    pid_t h = helper(CLONE_NEWNS | CLONE_NEWUTS);
    int pfd = syscall(SYS_pidfd_open, h, 0);
    nodename(before);
    errno = 0;
    CHECK(setns(pfd, CLONE_NEWUTS | CLONE_NEWUSER) == -1 && errno == EINVAL, "own user namespace with uts");
    nodename(node);
    CHECK(strcmp(node, before) == 0, "a refused pidfd setns joined uts: %s", node);
    snprintf(p, sizeof p, "/proc/%d/ns/mnt", h);
    link_of(p, want, sizeof want);
    CHECK(chdir("/tmp") == 0, "chdir");
    CHECK(setns(pfd, CLONE_NEWNS | CLONE_NEWUTS) == 0, "setns pidfd mnt|uts");
    nodename(node);
    link_of("/proc/self/ns/mnt", got, sizeof got);
    CHECK(strcmp(node, "inner") == 0 && strcmp(got, want) == 0, "joined %s %s, want inner %s", node, got, want);
    CHECK(exists("/setns-m/f"), "the helper's mount");
    char cwd[256];
    CHECK(getcwd(cwd, sizeof cwd) && strcmp(cwd, "/") == 0, "cwd %s", cwd);
    done(h);
}

static void user_own(void) {
    int fd = open("/proc/self/ns/user", O_RDONLY);
    errno = 0;
    CHECK(setns(fd, CLONE_NEWUSER) == -1 && errno == EINVAL, "own user namespace");
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    if (pipe(go) || pipe(back)) return 1;
    mkdir("/setns-m", 0755);
    void (*cases[])(void) = {mnt_file, mnt_shared_fs, uts_file, cgroup_file, pid_file, pidfd_all, user_own};
    for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++)
        fails += in_child(cases[i]);
    DONE();
}
