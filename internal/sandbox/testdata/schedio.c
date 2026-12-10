// schedio: sched_* permissions and attributes, CLONE_IO's shared I/O
// context, the sizes /proc's links report, and an AF_UNIX connect to a full
// backlog, as Linux 6.8. It starts as root; "privileged" is root of the
// initial user namespace (CAP_SYS_NICE and CAP_SYS_RESOURCE there).
// libc: musl
#include "t.h"
#include <stddef.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>

#ifndef SCHED_IDLE
#define SCHED_IDLE 5
#endif
#ifndef SCHED_BATCH
#define SCHED_BATCH 3
#endif
#ifndef SCHED_DEADLINE
#define SCHED_DEADLINE 6
#endif
#ifndef SCHED_RESET_ON_FORK
#define SCHED_RESET_ON_FORK 0x40000000
#endif
#ifndef CLONE_IO
#define CLONE_IO 0x80000000
#endif
#define F_RESET 0x01
#define F_KEEP_POLICY 0x08
#define F_KEEP_PARAMS 0x10
#define F_UTIL_MIN 0x20
#define F_UTIL_MAX 0x40
#define BIGPID 4000000
#define BE(n) (2 << 13 | (n))

struct sattr {
    uint32_t size, policy;
    uint64_t flags;
    int32_t nice;
    uint32_t prio;
    uint64_t runtime, deadline, period;
    uint32_t umin, umax;
};

static int privileged;

static int setsched(int pid, int policy, int prio) {
    struct sched_param p = {.sched_priority = prio};
    return syscall(SYS_sched_setscheduler, pid, policy, &p);
}
static int setparam(int pid, int prio) {
    struct sched_param p = {.sched_priority = prio};
    return syscall(SYS_sched_setparam, pid, &p);
}
static int getsched(int pid) { return syscall(SYS_sched_getscheduler, pid); }
static int getprio(int pid) {
    struct sched_param p = {.sched_priority = -1};
    return syscall(SYS_sched_getparam, pid, &p) ? -1 : p.sched_priority;
}
static int setattr(int pid, struct sattr *a) { return syscall(SYS_sched_setattr, pid, a, 0); }
static int getattr(int pid, struct sattr *a) {
    memset(a, 0, sizeof *a);
    return syscall(SYS_sched_getattr, pid, a, sizeof *a, 0);
}
static struct sattr attr(int policy, uint64_t flags, int nice, int prio) {
    struct sattr a = {.size = sizeof a, .policy = policy, .flags = flags, .nice = nice, .prio = prio};
    return a;
}
static int nice_(int pid) {
    errno = 0;
    return getpriority(PRIO_PROCESS, pid);
}
static long ioget(int pid) { return syscall(SYS_ioprio_get, 1, pid); }
static long ioset(int pid, int prio) { return syscall(SYS_ioprio_set, 1, pid, prio); }
static int tid(void) { return syscall(SYS_gettid); }
#define ERR(call, e) ((call) == -1 && errno == (e))

static int waitOK(pid_t p) {
    int st;
    return waitpid(p, &st, 0) == p && WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

// exitOf is p's exit status, -1 if it did not exit.
static int exitOf(pid_t p) {
    int st;
    return waitpid(p, &st, 0) == p && WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

// drop makes the caller uid 1001 with no capabilities.
static void drop(int uid) {
    if (syscall(SYS_setresgid, uid, uid, uid) || syscall(SYS_setresuid, uid, uid, uid)) {
        printf("FAIL drop to %d errno %d\n", uid, errno);
        _exit(1);
    }
}

// parked forks a child with ids r/e/s that waits until released, returning
// its pid and the pipe end that releases it.
static pid_t parked(int r, int e, int s, int *release) {
    int go[2], ready[2];
    pipe(go);
    pipe(ready);
    pid_t p = fork();
    if (p == 0) {
        close(go[1]);
        close(ready[0]);
        if (syscall(SYS_setresgid, r, e, s) || syscall(SYS_setresuid, r, e, s)) _exit(1);
        write(ready[1], "r", 1);
        char b;
        read(go[0], &b, 1);
        _exit(0);
    }
    close(go[0]);
    close(ready[1]);
    char b;
    read(ready[0], &b, 1);
    close(ready[0]);
    *release = go[1];
    return p;
}

static void errorOrder(void) {
    struct sched_param p = {0};
    CHECK(ERR(syscall(SYS_sched_setscheduler, 0, -1, &p), EINVAL), "negative policy");
    CHECK(ERR(syscall(SYS_sched_setscheduler, BIGPID, -1, &p), EINVAL), "negative policy before ESRCH");
    CHECK(ERR(syscall(SYS_sched_setscheduler, -1, SCHED_OTHER, &p), EINVAL), "negative pid");
    CHECK(ERR(syscall(SYS_sched_setscheduler, BIGPID, SCHED_OTHER, NULL), EINVAL), "NULL param before ESRCH");
    CHECK(ERR(syscall(SYS_sched_setscheduler, 0, SCHED_OTHER, (void *)8), EFAULT), "bad param EFAULT");
    CHECK(ERR(syscall(SYS_sched_setscheduler, BIGPID, 9, &p), ESRCH), "ESRCH before policy check");
    CHECK(ERR(setsched(0, 9, 0), EINVAL), "policy 9");
    CHECK(ERR(setsched(0, SCHED_DEADLINE, 0), EINVAL), "SCHED_DEADLINE without parameters");
    CHECK(ERR(setsched(0, SCHED_FIFO, 0), EINVAL), "FIFO priority 0");
    CHECK(ERR(setsched(0, SCHED_FIFO, 100), EINVAL), "FIFO priority 100");
    CHECK(ERR(setsched(0, SCHED_OTHER, 1), EINVAL), "OTHER priority 1");
    CHECK(ERR(setsched(0, SCHED_OTHER, -1), EINVAL), "OTHER priority -1");
    CHECK(ERR(syscall(SYS_sched_setparam, 0, NULL), EINVAL), "setparam NULL");
    CHECK(ERR(setparam(BIGPID, 0), ESRCH), "setparam ESRCH");
    CHECK(ERR(getsched(-1), EINVAL) && ERR(getsched(BIGPID), ESRCH), "getscheduler errors");
    CHECK(ERR(syscall(SYS_sched_getparam, 0, NULL), EINVAL), "getparam NULL");
    CHECK(sched_get_priority_max(SCHED_DEADLINE) == 0 && sched_get_priority_min(SCHED_DEADLINE) == 0,
          "SCHED_DEADLINE priority range");
}

static void attrSizes(void) {
    unsigned char buf[80];
    struct sattr *a = (struct sattr *)buf;
    memset(buf, 0xaa, sizeof buf);
    CHECK(syscall(SYS_sched_getattr, 0, buf, 48, 0) == 0 && a->size == 48 && buf[48] == 0xaa &&
              a->policy == SCHED_OTHER && a->nice == nice_(0) && a->prio == 0,
          "getattr in 48 bytes: size %u policy %u nice %d byte48 %x", a->size, a->policy, a->nice, buf[48]);
    memset(buf, 0xaa, sizeof buf);
    CHECK(syscall(SYS_sched_getattr, 0, buf, 64, 0) == 0 && a->size == 56 && a->umin == 0 && a->umax == 1024 &&
              buf[56] == 0xaa,
          "getattr in 64 bytes: size %u clamps %u %u", a->size, a->umin, a->umax);
    CHECK(ERR(syscall(SYS_sched_getattr, 0, buf, 47, 0), EINVAL), "getattr size 47");
    CHECK(ERR(syscall(SYS_sched_getattr, 0, buf, 4097, 0), EINVAL), "getattr size 4097");
    CHECK(ERR(syscall(SYS_sched_getattr, 0, buf, 56, 1), EINVAL), "getattr flags");
    CHECK(ERR(syscall(SYS_sched_getattr, BIGPID, buf, 56, 0), ESRCH), "getattr ESRCH");

    struct sattr s = attr(SCHED_OTHER, 0, nice_(0), 0);
    CHECK(ERR(syscall(SYS_sched_setattr, 0, &s, 1), EINVAL), "setattr flags");
    CHECK(ERR(syscall(SYS_sched_setattr, 0, NULL, 0), EINVAL), "setattr NULL");
    s.size = 40;
    CHECK(ERR(setattr(0, &s), E2BIG) && s.size == 56, "setattr size 40: E2BIG, size %u", s.size);
    memset(buf, 0, sizeof buf);
    *a = attr(SCHED_OTHER, 0, nice_(0), 0);
    a->size = 64;
    CHECK(setattr(0, a) == 0, "setattr size 64, zero tail");
    buf[60] = 1;
    CHECK(ERR(setattr(0, a), E2BIG) && a->size == 56, "setattr nonzero tail: size %u", a->size);
    s = attr(SCHED_OTHER, 0, nice_(0), 0);
    s.size = 0;
    CHECK(setattr(0, &s) == 0, "setattr size 0 is the first version");
    s = attr(-1, 0, 0, 0);
    CHECK(ERR(setattr(0, &s), EINVAL), "setattr negative policy");
    s = attr(SCHED_OTHER, F_UTIL_MIN, nice_(0), 0);
    s.size = 48;
    CHECK(ERR(setattr(0, &s), EINVAL), "clamps need the second version");
}

static void *idleThread(void *arg) {
    int *t = arg;
    CHECK(setsched(0, SCHED_IDLE, 0) == 0, "thread to SCHED_IDLE");
    __atomic_store_n(t, tid(), __ATOMIC_SEQ_CST);
    while (__atomic_load_n(t, __ATOMIC_SEQ_CST) != 0) syscall(SYS_futex, t, 0 /* FUTEX_WAIT */, __atomic_load_n(t, __ATOMIC_SEQ_CST), 0, 0, 0);
    return 0;
}

static void perTask(void) {
    int t = 0;
    pthread_t th;
    pthread_create(&th, 0, idleThread, &t);
    while (__atomic_load_n(&t, __ATOMIC_SEQ_CST) == 0) sched_yield();
    int tt = t;
    struct sattr a;
    CHECK(getsched(tt) == SCHED_IDLE && getsched(0) == SCHED_OTHER, "policy per task: thread %d main %d",
          getsched(tt), getsched(0));
    CHECK(getattr(tt, &a) == 0 && a.policy == SCHED_IDLE, "getattr of the thread: %u", a.policy);
    CHECK(getattr(0, &a) == 0 && a.policy == SCHED_OTHER, "getattr of main: %u", a.policy);
    CHECK(setparam(tt, 0) == 0 && getsched(tt) == SCHED_IDLE, "setparam keeps the thread's policy");
    __atomic_store_n(&t, 0, __ATOMIC_SEQ_CST);
    syscall(SYS_futex, &t, 1 /* FUTEX_WAKE */, 1, 0, 0, 0);
    pthread_join(th, 0);
}

// unprivileged runs as uid 1001 without capabilities.
static int unprivileged(pid_t root, pid_t peer, pid_t other) {
    int f0 = fails;
    struct sattr a;
    drop(1001);
    CHECK(ERR(setsched(0, SCHED_FIFO, 1), EPERM), "FIFO beyond RLIMIT_RTPRIO 0");
    CHECK(ERR(setsched(0, SCHED_FIFO, 100), EINVAL), "EINVAL before EPERM");
    a = attr(SCHED_DEADLINE, 0, 0, 0);
    a.runtime = 10000000, a.deadline = 30000000, a.period = 30000000;
    CHECK(ERR(setattr(0, &a), EPERM), "SCHED_DEADLINE needs CAP_SYS_NICE");
    a.runtime = 40000000;
    CHECK(ERR(setattr(0, &a), EINVAL), "runtime past deadline is EINVAL first");

    CHECK(ERR(setsched(root, SCHED_OTHER, 0), EPERM), "root's task is not ours");
    CHECK(ERR(setparam(root, 0), EPERM), "setparam on root's task");
    a = attr(SCHED_OTHER, 0, 0, 0);
    CHECK(ERR(setattr(root, &a), EPERM), "setattr on root's task");
    CHECK(getsched(root) == SCHED_OTHER && getprio(root) == 0, "reading root's task needs no permission");
    CHECK(setsched(peer, SCHED_BATCH, 0) == 0 && getsched(peer) == SCHED_BATCH,
          "a task whose real uid is our euid is ours");
    CHECK(ERR(setsched(other, SCHED_BATCH, 0), EPERM), "uid 1002's task is not ours");

    a = attr(SCHED_OTHER, 0, 5, 0);
    CHECK(setattr(0, &a) == 0 && nice_(0) == 5, "setattr raises nice to 5: %d", nice_(0));
    a.nice = 3;
    CHECK(ERR(setattr(0, &a), EPERM) && nice_(0) == 5, "setattr cannot lower nice past RLIMIT_NICE 0");
    a.nice = 40;
    CHECK(setattr(0, &a) == 0 && nice_(0) == 19, "setattr clamps nice 40 to 19: %d", nice_(0));
    CHECK(setsched(0, SCHED_BATCH, 0) == 0 && nice_(0) == 19, "setscheduler keeps nice");
    CHECK(getattr(0, &a) == 0 && a.policy == SCHED_BATCH && a.nice == 19 && a.prio == 0, "getattr BATCH nice %d",
          a.nice);

    a = attr(SCHED_BATCH, F_UTIL_MIN | F_UTIL_MAX, 19, 0);
    a.umin = 600, a.umax = 500;
    CHECK(ERR(setattr(0, &a), EINVAL), "clamp minimum above maximum");
    a.umin = 2000, a.umax = 2000;
    CHECK(ERR(setattr(0, &a), EINVAL), "clamp past 1024");
    a = attr(SCHED_BATCH, F_UTIL_MIN, 19, 0);
    a.umin = 100;
    CHECK(setattr(0, &a) == 0 && getattr(0, &a) == 0 && a.umin == 100 && a.umax == 1024, "clamp min 100: %u %u",
          a.umin, a.umax);
    a = attr(SCHED_OTHER, 0, 19, 0);
    CHECK(setattr(0, &a) == 0 && getattr(0, &a) == 0 && a.policy == SCHED_OTHER && a.umin == 100,
          "a set clamp stays: %u", a.umin);
    a = attr(SCHED_BATCH, F_KEEP_POLICY | F_KEEP_PARAMS, 0, 0);
    CHECK(setattr(0, &a) == 0 && getsched(0) == SCHED_OTHER && nice_(0) == 19, "keep policy and parameters");
    a = attr(SCHED_OTHER, F_UTIL_MIN, 19, 0);
    a.umin = (uint32_t)-1;
    CHECK(setattr(0, &a) == 0 && getattr(0, &a) == 0 && a.umin == 0, "clamp -1 resets: %u", a.umin);

    CHECK(setsched(0, SCHED_IDLE, 0) == 0 && getsched(0) == SCHED_IDLE, "to SCHED_IDLE");
    CHECK(setsched(0, SCHED_IDLE, 0) == 0, "IDLE to IDLE");
    CHECK(ERR(setsched(0, SCHED_OTHER, 0), EPERM) && ERR(setsched(0, SCHED_BATCH, 0), EPERM),
          "leaving SCHED_IDLE needs RLIMIT_NICE");
    fflush(stdout);
    return fails != f0;
}

static int resetOnFork(void) {
    int f0 = fails;
    drop(1001);
    CHECK(setsched(0, SCHED_OTHER | SCHED_RESET_ON_FORK, 0) == 0 &&
              getsched(0) == (SCHED_OTHER | SCHED_RESET_ON_FORK),
          "reset-on-fork set: %x", getsched(0));
    struct sattr a;
    CHECK(getattr(0, &a) == 0 && a.flags == F_RESET, "getattr flags %llx", (unsigned long long)a.flags);
    CHECK(ERR(setsched(0, SCHED_OTHER, 0), EPERM), "an unprivileged task cannot clear reset-on-fork");
    a = attr(SCHED_OTHER, 0, 0, 0);
    CHECK(ERR(setattr(0, &a), EPERM), "nor through setattr");
    CHECK(setparam(0, 0) == 0 && getsched(0) == (SCHED_OTHER | SCHED_RESET_ON_FORK), "setparam keeps it");
    CHECK(setsched(0, SCHED_BATCH | SCHED_RESET_ON_FORK, 0) == 0, "BATCH with reset-on-fork");
    pid_t c = fork();
    if (c == 0) _exit(getsched(0) != SCHED_BATCH);
    CHECK(waitOK(c), "the child has BATCH without the flag");
    fflush(stdout);
    return fails != f0;
}

// rtLimits checks RLIMIT_RTPRIO and RLIMIT_NICE as an unprivileged task's
// allowance, which only a privileged parent can raise.
static int rtLimits(void) {
    int f0 = fails;
    struct rlimit rt = {5, 5}, ni = {25, 25};
    int ok = setrlimit(RLIMIT_RTPRIO, &rt) == 0 && setrlimit(RLIMIT_NICE, &ni) == 0;
    CHECK(ok == privileged, "raising hard limits: %d", ok);
    if (!ok) return fails != f0;
    drop(1001);
    struct sattr a;
    CHECK(setsched(0, SCHED_FIFO, 5) == 0 && getsched(0) == SCHED_FIFO && getprio(0) == 5, "FIFO 5 within the limit");
    CHECK(getattr(0, &a) == 0 && a.prio == 5 && a.umin == 1024 && a.nice == 0,
          "a real-time task's default clamp: prio %u min %u", a.prio, a.umin);
    CHECK(ERR(setparam(0, 6), EPERM), "FIFO 6 beyond it");
    CHECK(setparam(0, 3) == 0 && setsched(0, SCHED_RR, 4) == 0 && getprio(0) == 4, "lower, then RR 4");
    CHECK(setsched(0, SCHED_OTHER, 0) == 0 && getattr(0, &a) == 0 && a.umin == 0, "back to OTHER, clamp %u", a.umin);
    CHECK(setsched(0, SCHED_FIFO | SCHED_RESET_ON_FORK, 2) == 0 && setpriority(PRIO_PROCESS, 0, 3) == 0,
          "FIFO with reset-on-fork");
    pid_t c = fork();
    if (c == 0) _exit(getsched(0) != SCHED_OTHER || getprio(0) != 0 || nice_(0) != 0);
    CHECK(waitOK(c), "reset-on-fork takes a real-time child to OTHER at nice 0");
    CHECK(setpriority(PRIO_PROCESS, 0, 4) == 0 && setsched(0, SCHED_IDLE | SCHED_RESET_ON_FORK, 0) == 0,
          "to IDLE at nice 4");
    CHECK(setsched(0, SCHED_OTHER | SCHED_RESET_ON_FORK, 0) == 0, "RLIMIT_NICE 25 lets nice 4 leave SCHED_IDLE");
    a = attr(SCHED_OTHER, F_RESET, -5, 0);
    CHECK(setattr(0, &a) == 0 && nice_(0) == -5, "nice -5 within RLIMIT_NICE 25: %d", nice_(0));
    a.nice = -6;
    CHECK(ERR(setattr(0, &a), EPERM), "nice -6 beyond it");
    fflush(stdout);
    return fails != f0;
}

static void privilegedOverride(pid_t other) {
    int r = setsched(other, SCHED_FIFO, 10);
    if (privileged)
        CHECK(r == 0 && getsched(other) == SCHED_FIFO && getprio(other) == 10, "CAP_SYS_NICE sets another's FIFO");
    else
        CHECK(r == -1 && errno == EPERM, "CAP_SYS_NICE of a user namespace does not: %d", r);
}

static void schedTests(void) {
    errorOrder();
    attrSizes();
    perTask();
    pid_t me = getpid();
    int rp, ro;
    pid_t peer = parked(1001, 1002, 1002, &rp), other = parked(1002, 1002, 1002, &ro);
    pid_t c = fork();
    if (c == 0) _exit(unprivileged(me, peer, other));
    CHECK(waitOK(c), "unprivileged checks");
    CHECK(getsched(0) == SCHED_OTHER && getsched(other) == SCHED_OTHER, "untouched: %d %d", getsched(0),
          getsched(other));
    privilegedOverride(other);
    close(rp);
    close(ro);
    CHECK(waitOK(peer) && waitOK(other), "parked children");
    c = fork();
    if (c == 0) _exit(resetOnFork());
    CHECK(waitOK(c), "reset-on-fork checks");
    c = fork();
    if (c == 0) _exit(rtLimits());
    CHECK(waitOK(c), "limit checks");
}

static int cloneIO(int flags) { return syscall(SYS_clone, flags | SIGCHLD, 0, 0, 0, 0, 0); }

static void ioTests(void) {
    CHECK(ioset(0, BE(3)) == 0 && ioget(0) == BE(3), "ioprio BE/3");
    int go[2], ready[2];
    pipe(go);
    pipe(ready);
    pid_t c = cloneIO(CLONE_IO);
    if (c == 0) {
        char b;
        int bad = ioget(0) != BE(3);
        write(ready[1], "r", 1);
        read(go[0], &b, 1);
        bad |= (ioget(0) != BE(2)) << 1;
        pid_t g = fork();
        if (g == 0) _exit(ioget(0) != BE(2) || ioset(0, BE(7)) != 0);
        bad |= (!waitOK(g)) << 2;
        bad |= (ioget(0) != BE(2)) << 3;
        bad |= (ioset(0, BE(6)) != 0) << 4;
        _exit(bad);
    }
    char b;
    read(ready[0], &b, 1);
    CHECK(ioset(0, BE(2)) == 0, "parent BE/2");
    write(go[1], "g", 1);
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0, "CLONE_IO child: status %x", st);
    CHECK(ioget(0) == BE(6), "the CLONE_IO child's ioprio_set is the parent's: %lx", ioget(0));
    c = cloneIO(0);
    if (c == 0) _exit(ioget(0) != BE(6) || ioset(0, BE(1)) != 0);
    CHECK(waitOK(c), "plain child");
    CHECK(ioget(0) == BE(6), "a plain child's is its own: %lx", ioget(0));
    close(go[0]);
    close(go[1]);
    close(ready[0]);
    close(ready[1]);
}

static long lsize(const char *p) {
    struct stat st;
    return lstat(p, &st) ? -1 : (long)st.st_size;
}

static void procLinks(void) {
    char p[128];
    int pfd[2];
    pipe(pfd);
    CHECK(lsize("/proc/self") == 0 && lsize("/proc/thread-self") == 0, "self %ld thread-self %ld",
          lsize("/proc/self"), lsize("/proc/thread-self"));
    CHECK(lsize("/proc/mounts") == 11, "/proc/mounts %ld", lsize("/proc/mounts"));
    const char *zero[] = {"cwd", "root", "exe", "ns/net", "ns/pid", "ns/mnt", "ns/user"};
    for (unsigned i = 0; i < sizeof zero / sizeof *zero; i++) {
        snprintf(p, sizeof p, "/proc/self/%s", zero[i]);
        CHECK(lsize(p) == 0, "%s %ld", p, lsize(p));
    }
    snprintf(p, sizeof p, "/proc/%d/task/%d/cwd", getpid(), tid());
    CHECK(lsize(p) == 0, "%s %ld", p, lsize(p));
    int fd = open("/", O_RDONLY | O_DIRECTORY);
    int fds[] = {fd, pfd[0], 1};
    for (unsigned i = 0; i < 3; i++) {
        snprintf(p, sizeof p, "/proc/self/fd/%d", fds[i]);
        CHECK(lsize(p) == 64, "%s %ld", p, lsize(p));
        snprintf(p, sizeof p, "/proc/%d/task/%d/fd/%d", getpid(), tid(), fds[i]);
        CHECK(lsize(p) == 64, "%s %ld", p, lsize(p));
    }
    char t[64];
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    CHECK(readlink(p, t, sizeof t) == 1 && t[0] == '/', "readlink still reads the target");
    close(fd);
    close(pfd[0]);
    close(pfd[1]);
}

static int unixSock(int nonblock) {
    int s = socket(AF_UNIX, SOCK_STREAM | (nonblock ? SOCK_NONBLOCK : 0), 0);
    return s;
}

static int sndtimeo(int s, int ms) {
    struct timeval tv = {ms / 1000, ms % 1000 * 1000};
    return setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

static int connectTo(int s, struct sockaddr_un *a, socklen_t n) { return connect(s, (struct sockaddr *)a, n); }

// fill connects n nonblocking clients, returning how many got in before the
// first failure, whose errno stays.
static int fill(struct sockaddr_un *a, socklen_t n, int *c, int max) {
    for (int i = 0; i < max; i++) {
        c[i] = unixSock(1);
        if (connectTo(c[i], a, n)) {
            int e = errno;
            close(c[i]);
            errno = e;
            return i;
        }
    }
    return max;
}

static void backlog(void) {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    snprintf(a.sun_path, sizeof a.sun_path, "/tmp/schedio.%d", getpid());
    unlink(a.sun_path);
    int l = unixSock(0), c[8];
    CHECK(bind(l, (struct sockaddr *)&a, sizeof a) == 0 && listen(l, 1) == 0, "listen 1");
    int n = fill(&a, sizeof a, c, 8);
    CHECK(n == 2 && errno == EAGAIN, "backlog 1 queues 2, then EAGAIN: %d", n);
    int s = unixSock(0);
    CHECK(sndtimeo(s, 100) == 0, "SO_SNDTIMEO");
    double t0 = now();
    CHECK(ERR(connectTo(s, &a, sizeof a), EAGAIN) && now() - t0 >= 0.05,
          "a blocking connect waits out SO_SNDTIMEO, then EAGAIN: %.3fs", now() - t0);
    close(s);

    int ready[2];
    pipe(ready);
    pid_t k = fork();
    if (k == 0) {
        close(l);
        for (int i = 0; i < n; i++) close(c[i]);
        int s = unixSock(0);
        sndtimeo(s, 30000);
        write(ready[1], "r", 1);
        _exit(connectTo(s, &a, sizeof a) != 0);
    }
    char b;
    read(ready[0], &b, 1);
    int x = accept(l, 0, 0);
    CHECK(x >= 0, "accept");
    CHECK(waitOK(k), "an accept lets the waiting connect in");
    close(x);
    for (int i = 0; i < n; i++) close(c[i]);
    fcntl(l, F_SETFL, O_NONBLOCK);
    while ((x = accept(l, 0, 0)) >= 0) close(x);
    fcntl(l, F_SETFL, 0);

    n = fill(&a, sizeof a, c, 8);
    CHECK(n == 2, "full again: %d", n);
    k = fork();
    if (k == 0) {
        close(l);
        for (int i = 0; i < n; i++) close(c[i]);
        int s = unixSock(0);
        sndtimeo(s, 30000);
        write(ready[1], "r", 1);
        _exit(connectTo(s, &a, sizeof a) == 0 ? 255 : errno == ECONNREFUSED ? 0 : errno);
    }
    read(ready[0], &b, 1);
    close(l);
    int st = exitOf(k);
    CHECK(st == 0, "closing the listener refuses the waiting connect: %s", st == 255 ? "it connected" : strerror(st));
    for (int i = 0; i < n; i++) close(c[i]);
    unlink(a.sun_path);

    struct sockaddr_un ab = {.sun_family = AF_UNIX};
    int an = snprintf(ab.sun_path + 1, sizeof ab.sun_path - 1, "schedio.%d", getpid()) + 1;
    socklen_t al = offsetof(struct sockaddr_un, sun_path) + an;
    l = unixSock(0);
    CHECK(bind(l, (struct sockaddr *)&ab, al) == 0 && listen(l, 0) == 0, "abstract listen 0");
    n = fill(&ab, al, c, 8);
    CHECK(n == 1 && errno == EAGAIN, "backlog 0 queues 1, then EAGAIN: %d", n);
    close(l);
    for (int i = 0; i < n; i++) close(c[i]);
    close(ready[0]);
    close(ready[1]);
}

static int initNS(void) {
    char b[128];
    int fd = open("/proc/self/uid_map", O_RDONLY);
    if (fd < 0) return 0;
    readall(fd, b, sizeof b);
    close(fd);
    unsigned long in, out, n;
    return sscanf(b, "%lu %lu %lu", &in, &out, &n) == 3 && in == 0 && out == 0 && n == 4294967295UL;
}

int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0);
    if (geteuid() != 0) {
        printf("FAIL not root\n");
        return 1;
    }
    privileged = initNS();
    printf("privileged %d\n", privileged);
    schedTests();
    ioTests();
    procLinks();
    backlog();
    DONE();
}
