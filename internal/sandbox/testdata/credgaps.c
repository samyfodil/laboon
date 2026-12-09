// credgaps.c -- what Linux keeps on the task, not the process: the
// parent-death signal (set and read per thread, cleared for a new thread, a
// fork and a thread's own id change, and fired when the thread that forked
// the child exits), nice and the I/O priority (per thread, named by tid, by
// process group over every thread, by user over every thread's real uid,
// judged by the target thread's ids), a kill or sigqueue naming a tid
// (judged by that thread's ids), si_uid and si_pid of kill, tgkill, sigqueue
// and SIGCHLD, and the pid arguments of priority and limit calls taken in the
// caller's pid namespace.
// Run as root (natively: unshare --map-auto --map-root-user).
// libc: musl
#include "t.h"
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/resource.h>

#ifndef SYS_pidfd_send_signal
#define SYS_pidfd_send_signal 424
#endif
#define WHO_PROCESS 1
#define WHO_PGRP 2
#define WHO_USER 3
#define BE(l) (2 << 13 | (l))

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static void (*job)(void);
static int jobDone;
static pid_t me, mtid, ttid;

static pid_t tid(void) { return syscall(SYS_gettid); }

static void *worker(void *a) {
    (void)a;
    pthread_mutex_lock(&mu);
    ttid = tid();
    pthread_cond_broadcast(&cv);
    for (;;) {
        while (!job) pthread_cond_wait(&cv, &mu);
        void (*f)(void) = job;
        pthread_mutex_unlock(&mu);
        f();
        pthread_mutex_lock(&mu);
        job = 0;
        jobDone = 1;
        pthread_cond_broadcast(&cv);
    }
    return 0;
}

// onT runs f on the worker thread T and waits for it.
static void onT(void (*f)(void)) {
    pthread_mutex_lock(&mu);
    jobDone = 0;
    job = f;
    pthread_cond_broadcast(&cv);
    while (!jobDone) pthread_cond_wait(&cv, &mu);
    pthread_mutex_unlock(&mu);
}

static int pdeath(void) {
    int s = -1;
    prctl(PR_GET_PDEATHSIG, &s);
    return s;
}

// nice is the nice value of task who (which PRIO_*), or -100 on error.
static int nice_(int which, int who) {
    long r = syscall(SYS_getpriority, which, who);
    return r < 0 ? -100 : 20 - (int)r;
}

static int setnice(int which, int who, int n) { return syscall(SYS_setpriority, which, who, n); }
static long ioget(int which, int who) { return syscall(SYS_ioprio_get, which, who); }
static long ioset(int which, int who, int p) { return syscall(SYS_ioprio_set, which, who, p); }

// statNice is field 19 of a /proc stat file.
static int statNice(const char *path) {
    char b[1024];
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -100;
    readall(fd, b, sizeof b);
    close(fd);
    char *p = strrchr(b, ')');
    if (!p) return -100;
    p += 2;
    for (int f = 3; f < 19; f++) {
        p = strchr(p, ' ');
        if (!p) return -100;
        p++;
    }
    return atoi(p);
}

static int taskNice(pid_t t) {
    char path[64];
    snprintf(path, sizeof path, "/proc/self/task/%d/stat", t);
    return statNice(path);
}

static int waitOK(pid_t p) {
    int st = -1;
    return waitpid(p, &st, 0) == p && WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

static siginfo_t take(int sig) {
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, sig);
    siginfo_t si;
    memset(&si, 0, sizeof si);
    if (sigwaitinfo(&s, &si) != sig) si.si_signo = -1;
    return si;
}

// drain discards pending instances of sig.
static void drain(int sig) {
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, sig);
    struct timespec zero = {0, 0};
    while (sigtimedwait(&s, 0, &zero) == sig) {
    }
}

// ---- 1. the parent-death signal is the task's ------------------------------------

static void tPdeathSet(void) {
    CHECK(pdeath() == 0, "T starts with M's pdeathsig");
    CHECK(prctl(PR_SET_PDEATHSIG, SIGUSR2) == 0 && pdeath() == SIGUSR2, "T sets its own");
}

static void tPdeathCred(void) {
    CHECK(syscall(SYS_setresuid, -1, 1001, -1) == 0 && pdeath() == 0, "T's euid change clears its pdeathsig");
    CHECK(syscall(SYS_setresuid, -1, 0, -1) == 0, "T back to euid 0");
    CHECK(prctl(PR_SET_PDEATHSIG, SIGUSR2) == 0, "T sets it again");
}

static void *readPdeath(void *a) {
    *(int *)a = pdeath();
    return 0;
}

static int kReady[2], xReady[2], xHold[2];

static void *xThread(void *a) {
    (void)a;
    prctl(PR_SET_PDEATHSIG, SIGUSR1);
    write(xReady[1], "x", 1);
    char b;
    read(xHold[0], &b, 1);
    return 0;
}

// pChild is the child P forks: a thread of its own (not its main) asks for
// SIGUSR1 at its parent's death, which comes when P, not P's process, exits.
static int pChild(int pnice) {
    int bad = 0;
    pipe(xReady);
    pipe(xHold);
    if (pdeath() != 0) bad |= 1;
    if (nice_(PRIO_PROCESS, 0) != pnice) bad |= 2;
    pthread_t x;
    pthread_create(&x, 0, xThread, 0);
    char b;
    read(xReady[0], &b, 1);
    if (pdeath() != 0) bad |= 4;
    write(kReady[1], "k", 1);
    siginfo_t si = take(SIGUSR1);
    if (si.si_signo != SIGUSR1 || si.si_code != SI_USER || si.si_pid != me || si.si_uid != 0) bad |= 8;
    if (getppid() != me) bad |= 16;
    if (bad) printf("FAIL pdeath child: bad %x code %d pid %d uid %d ppid %d\n", bad, si.si_code, si.si_pid, si.si_uid, getppid());
    fflush(stdout);
    _exit(bad);
}

static pid_t kPid;

static void *pThread(void *a) {
    int n = *(int *)a;
    setnice(PRIO_PROCESS, 0, n);
    kPid = fork();
    if (kPid == 0) pChild(n);
    char b;
    read(kReady[0], &b, 1);
    return 0;
}

// k2Child is forked by M, with SIGUSR1 at its parent's death: another
// thread's exit is not its parent's, so M's SIGUSR2 comes first.
static pid_t k2Child(void) {
    pid_t c = fork();
    if (c == 0) {
        prctl(PR_SET_PDEATHSIG, SIGUSR1);
        write(kReady[1], "k", 1);
        sigset_t s;
        sigemptyset(&s);
        sigaddset(&s, SIGUSR1);
        sigaddset(&s, SIGUSR2);
        int sig = sigwaitinfo(&s, 0);
        if (sig != SIGUSR2) printf("FAIL k2 took %d\n", sig);
        fflush(stdout);
        _exit(sig != SIGUSR2);
    }
    char b;
    read(kReady[0], &b, 1);
    return c;
}

static void pdeathTests(void) {
    CHECK(prctl(PR_SET_PDEATHSIG, SIGHUP) == 0 && pdeath() == SIGHUP, "M sets SIGHUP");
    onT(tPdeathSet);
    CHECK(pdeath() == SIGHUP, "M keeps its own after T's set");
    int got = -1;
    pthread_t t;
    pthread_create(&t, 0, readPdeath, &got);
    pthread_join(t, 0);
    CHECK(got == 0, "a new thread starts with none, got %d", got);
    onT(tPdeathCred);
    CHECK(pdeath() == SIGHUP, "T's id change leaves M's");

    pid_t c = fork();
    if (c == 0) _exit(pdeath() != 0);
    CHECK(waitOK(c), "a fork child starts with none");
    CHECK(prctl(PR_SET_PDEATHSIG, 0) == 0, "M clears");

    pipe(kReady);
    pid_t k2 = k2Child();
    int pn = nice_(PRIO_PROCESS, 0) + 1;
    pthread_create(&t, 0, pThread, &pn);
    pthread_join(t, 0);
    CHECK(waitOK(kPid), "the child of an exited thread got its thread's SIGUSR1");
    CHECK(kill(k2, SIGUSR2) == 0 && waitOK(k2), "M's child took no SIGUSR1 at another thread's exit");
}

// ---- 2-4. priorities, signals and their senders by task ----------------------------

static void tNice5(void) { CHECK(setnice(PRIO_PROCESS, 0, 5) == 0, "T nice 5"); }
static void tIoprio(void) { CHECK(ioset(WHO_PROCESS, 0, BE(3)) == 0, "T ioprio BE/3"); }

static void tDrop(void) {
    CHECK(syscall(SYS_setresuid, 1001, 1001, 0) == 0, "T to uid 1001");
}

// tDropAll drops T's saved root id too, and with it T's permitted
// capabilities, which a nice or ioprio change by an unprivileged task needs
// to cover (cap_safe_nice).
static void tDropAll(void) {
    CHECK(syscall(SYS_setresuid, -1, -1, 1001) == 0, "T saved uid 1001");
}

static void tSigs(void) {
    errno = 0;
    siginfo_t q = {0};
    q.si_code = SI_USER;
    CHECK(syscall(SYS_rt_sigqueueinfo, getpid(), 0, &q) < 0 && errno == EPERM, "T queues a kernel code to its tgid");
    CHECK(syscall(SYS_rt_sigqueueinfo, ttid, 0, &q) == 0, "T queues a kernel code to itself");
    CHECK(syscall(SYS_rt_tgsigqueueinfo, getpid(), ttid, 0, &q) == 0, "T tg-queues a kernel code to itself");
    CHECK(syscall(SYS_tgkill, getpid(), mtid, SIGUSR1) == 0, "T tgkills M");
    CHECK(kill(getpid(), SIGUSR2) == 0, "T kills its process");
}

// tkillCode is a tgkill's si_code: SI_TKILL, or SI_USER from kernels whose
// do_tkill took prepare_kill_siginfo before it took the code to fill.
static int tkillCode(int code) { return code == SI_TKILL || code == SI_USER; }

static siginfo_t tGot;
static int cGo[2];
static void tTake(void) { tGot = take(SIGUSR1); }

// cChild runs as uid 1001 (euid 1001, saved 1002) against M (root) and T
// (uid 1001), then with euid 1002.
static int cChild(void) {
    int f0 = fails;
    pid_t pp = getppid();
    CHECK(syscall(SYS_setresuid, 1001, 1001, 1002) == 0, "C setresuid");
    CHECK(setnice(PRIO_PROCESS, ttid, 11) == 0, "C nices T");
    errno = 0;
    CHECK(setnice(PRIO_PROCESS, pp, 11) < 0 && errno == EPERM, "C nices M");
    CHECK(ioset(WHO_PROCESS, ttid, BE(6)) == 0, "C ioprio on T");
    errno = 0;
    CHECK(ioset(WHO_PROCESS, pp, BE(6)) < 0 && errno == EPERM, "C ioprio on M");
    CHECK(kill(ttid, 0) == 0, "C kill T's tid");
    errno = 0;
    CHECK(kill(pp, 0) < 0 && errno == EPERM, "C kill M");
    siginfo_t q = {0};
    q.si_code = SI_QUEUE;
    CHECK(syscall(SYS_rt_sigqueueinfo, ttid, 0, &q) == 0, "C sigqueue T's tid");
    errno = 0;
    CHECK(syscall(SYS_rt_sigqueueinfo, pp, 0, &q) < 0 && errno == EPERM, "C sigqueue M");
    char path[64];
    snprintf(path, sizeof path, "/proc/%d", ttid);
    int fd = open(path, O_RDONLY | O_DIRECTORY);
    CHECK(fd >= 0 && syscall(SYS_pidfd_send_signal, fd, 0, 0, 0) == 0, "C pidfd_send_signal by /proc/<T>");
    close(fd);
    snprintf(path, sizeof path, "/proc/%d", pp);
    fd = open(path, O_RDONLY | O_DIRECTORY);
    errno = 0;
    CHECK(fd >= 0 && syscall(SYS_pidfd_send_signal, fd, 0, 0, 0) < 0 && errno == EPERM, "C pidfd_send_signal by /proc/<M>");
    close(fd);
    CHECK(setnice(PRIO_USER, 1001, 13) == 0, "C nices uid 1001");
    CHECK(nice_(PRIO_PROCESS, 0) == 13, "C nice by its uid");
    CHECK(nice_(PRIO_USER, 1001) == 13, "uid 1001's best nice");

    CHECK(syscall(SYS_setresuid, -1, 1002, -1) == 0, "C euid 1002");
    CHECK(nice_(PRIO_USER, 0) == 13, "PRIO_USER 0 is the real uid's tasks: %d", nice_(PRIO_USER, 0));
    CHECK(ioget(WHO_USER, 0) == BE(6), "IOPRIO_WHO_USER 0 is the real uid's tasks: %lx", ioget(WHO_USER, 0));
    errno = 0;
    CHECK(setnice(PRIO_PROCESS, ttid, 14) < 0 && errno == EPERM, "C (euid 1002) nices T");
    CHECK(kill(ttid, SIGUSR2) == 0, "C kills T's tid with SIGUSR2");
    CHECK(syscall(SYS_tgkill, pp, ttid, SIGUSR1) == 0, "C tgkills T");
    raise(SIGSTOP);
    char b;
    read(cGo[0], &b, 1);
    fflush(stdout);
    return fails != f0;
}

static void taskTests(void) {
    onT(tNice5);
    CHECK(nice_(PRIO_PROCESS, 0) == 0 && nice_(PRIO_PROCESS, me) == 0, "M keeps nice 0");
    CHECK(nice_(PRIO_PROCESS, ttid) == 5, "T's nice %d", nice_(PRIO_PROCESS, ttid));
    CHECK(taskNice(ttid) == 5 && taskNice(mtid) == 0 && statNice("/proc/self/stat") == 0,
          "stat nice T %d M %d process %d", taskNice(ttid), taskNice(mtid), statNice("/proc/self/stat"));
    CHECK(setnice(PRIO_PROCESS, 0, 7) == 0, "M nice 7");
    CHECK(nice_(PRIO_PGRP, 0) == 5, "process group's best is T's 5: %d", nice_(PRIO_PGRP, 0));
    CHECK(ioget(WHO_PGRP, 0) == BE(5), "group ioprio from nice: %lx", ioget(WHO_PGRP, 0));
    CHECK(setnice(PRIO_PGRP, 0, 9) == 0, "group nice 9");
    CHECK(nice_(PRIO_PROCESS, ttid) == 9 && nice_(PRIO_PROCESS, 0) == 9, "both 9");
    long io0 = ioget(WHO_PROCESS, 0);
    onT(tIoprio);
    CHECK(ioget(WHO_PROCESS, 0) == io0 && ioget(WHO_PROCESS, ttid) == BE(3), "ioprio per thread: M %lx T %lx",
          ioget(WHO_PROCESS, 0), ioget(WHO_PROCESS, ttid));

    onT(tDrop);
    onT(tSigs);
    siginfo_t si = take(SIGUSR1);
    CHECK(tkillCode(si.si_code) && si.si_pid == me && si.si_uid == 1001, "T's tgkill: code %d pid %d uid %d", si.si_code, si.si_pid, si.si_uid);
    si = take(SIGUSR2);
    CHECK(si.si_code == SI_USER && si.si_pid == me && si.si_uid == 1001, "T's kill: code %d pid %d uid %d", si.si_code, si.si_pid, si.si_uid);
    siginfo_t q = {0};
    q.si_code = SI_USER;
    errno = 0;
    CHECK(syscall(SYS_rt_tgsigqueueinfo, me, ttid, 0, &q) < 0 && errno == EPERM, "M tg-queues a kernel code to T");

    pid_t c1 = fork();
    if (c1 == 0) {
        int f0 = fails;
        CHECK(syscall(SYS_setresuid, 1001, 1001, 1001) == 0, "C1 setresuid");
        errno = 0;
        CHECK(setnice(PRIO_PROCESS, ttid, 10) < 0 && errno == EPERM, "C1 nices T, which holds capabilities");
        errno = 0;
        CHECK(ioset(WHO_PROCESS, ttid, BE(6)) < 0 && errno == EPERM, "C1 ioprio on T, which holds capabilities");
        CHECK(kill(ttid, 0) == 0, "C1 kill T's tid");
        _exit(fails != f0);
    }
    CHECK(waitOK(c1), "C1's checks");
    onT(tDropAll);

    drain(SIGCHLD);
    pipe(cGo);
    pid_t c = fork();
    if (c == 0) _exit(cChild());
    si = take(SIGCHLD);
    CHECK(si.si_code == CLD_STOPPED && si.si_pid == c && si.si_uid == 1001 && si.si_status == SIGSTOP,
          "SIGCHLD stop: code %d pid %d uid %d status %d", si.si_code, si.si_pid, si.si_uid, si.si_status);
    int st;
    CHECK(waitpid(c, &st, WUNTRACED) == c && WIFSTOPPED(st), "C stopped");
    CHECK(kill(c, SIGCONT) == 0, "M continues C");
    si = take(SIGCHLD);
    CHECK(si.si_code == CLD_CONTINUED && si.si_pid == c && si.si_uid == 1001, "SIGCHLD continue: code %d pid %d uid %d", si.si_code, si.si_pid, si.si_uid);
    write(cGo[1], "c", 1);
    si = take(SIGCHLD);
    CHECK(si.si_code == CLD_EXITED && si.si_pid == c && si.si_uid == 1001 && si.si_status == 0,
          "SIGCHLD exit: code %d pid %d uid %d status %d", si.si_code, si.si_pid, si.si_uid, si.si_status);
    CHECK(waitOK(c), "C's checks");
    si = take(SIGUSR2);
    CHECK(si.si_code == SI_USER && si.si_pid == c && si.si_uid == 1001, "C's kill: code %d pid %d uid %d", si.si_code, si.si_pid, si.si_uid);
    onT(tTake);
    CHECK(tkillCode(tGot.si_code) && tGot.si_pid == c && tGot.si_uid == 1001, "C's tgkill: code %d pid %d uid %d", tGot.si_code, tGot.si_pid, tGot.si_uid);
    CHECK(nice_(PRIO_PROCESS, ttid) == 13 && nice_(PRIO_PROCESS, 0) == 9, "C's nice: T %d M %d", nice_(PRIO_PROCESS, ttid), nice_(PRIO_PROCESS, 0));
    CHECK(ioget(WHO_PROCESS, ttid) == BE(6) && ioget(WHO_PROCESS, 0) == io0, "C's ioprio: T %lx M %lx", ioget(WHO_PROCESS, ttid), ioget(WHO_PROCESS, 0));
}

// ---- 5. pid arguments in the caller's pid namespace -----------------------------

static int nReady[2], nHold[2];

static void *nThread(void *a) {
    *(pid_t *)a = tid();
    write(nReady[1], "n", 1);
    char b;
    read(nHold[0], &b, 1);
    return 0;
}

static int nsChild(void) {
    int f0 = fails;
    CHECK(getpid() == 1, "pid %d in the new namespace", getpid());
    CHECK(setpgid(0, 0) == 0, "own group");
    CHECK(setnice(PRIO_PROCESS, 1, 15) == 0 && nice_(PRIO_PROCESS, 0) == 15, "nice by pid 1: %d", nice_(PRIO_PROCESS, 0));
    CHECK(nice_(PRIO_PROCESS, 1) == 15, "getpriority of pid 1");
    struct rlimit r, o;
    getrlimit(RLIMIT_NOFILE, &r);
    r.rlim_cur = 200;
    CHECK(prlimit(1, RLIMIT_NOFILE, &r, 0) == 0 && getrlimit(RLIMIT_NOFILE, &o) == 0 && o.rlim_cur == 200, "prlimit by pid 1: %ld", (long)o.rlim_cur);
    CHECK(ioset(WHO_PROCESS, 1, BE(2)) == 0 && ioget(WHO_PROCESS, 0) == BE(2), "ioprio by pid 1: %lx", ioget(WHO_PROCESS, 0));
    pipe(nReady);
    pipe(nHold);
    pid_t t = 0;
    pthread_t th;
    pthread_create(&th, 0, nThread, &t);
    char b;
    read(nReady[0], &b, 1);
    CHECK(setnice(PRIO_PROCESS, t, 17) == 0 && nice_(PRIO_PROCESS, t) == 17 && nice_(PRIO_PROCESS, 0) == 15, "nice by tid %d", t);
    CHECK(nice_(PRIO_PGRP, 1) == 15, "group 1's best: %d", nice_(PRIO_PGRP, 1));
    write(nHold[1], "n", 1);
    pthread_join(th, 0);
    fflush(stdout);
    return fails != f0;
}

static void nsTests(void) {
    pid_t m = fork();
    if (m == 0) {
        if (unshare(CLONE_NEWPID) != 0) {
            printf("FAIL unshare(CLONE_NEWPID) errno %d\n", errno);
            _exit(1);
        }
        pid_t n = fork();
        if (n == 0) _exit(nsChild());
        _exit(!waitOK(n));
    }
    CHECK(waitOK(m), "pid namespace checks");
    CHECK(nice_(PRIO_PROCESS, 0) == 9, "M's nice stays 9: %d", nice_(PRIO_PROCESS, 0));
}

int main(void) {
    if (geteuid() != 0) {
        printf("FAIL not root\n");
        return 1;
    }
    setvbuf(stdout, 0, _IOLBF, 0);
    me = getpid();
    mtid = tid();
    setpgid(0, 0); // a session leader (pid 1 of a run) leads its group already
    if (getpgrp() != me) {
        printf("FAIL not a process group leader\n");
        return 1;
    }
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGUSR1);
    sigaddset(&s, SIGUSR2);
    sigaddset(&s, SIGCHLD);
    sigprocmask(SIG_BLOCK, &s, 0);
    pthread_t t;
    pthread_create(&t, 0, worker, 0);
    pthread_mutex_lock(&mu);
    while (!ttid) pthread_cond_wait(&cv, &mu);
    pthread_mutex_unlock(&mu);

    pdeathTests();
    taskTests();
    nsTests();
    DONE();
}
