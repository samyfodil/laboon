// tcreds.c -- credentials are per thread, as Linux's struct cred hangs off
// the task: a raw set*id or capset changes the calling thread alone, which
// its own getres*id, capget and /proc/self/task/<tid>/status show while the
// other threads and /proc/self/status keep theirs; file access, kill, capset
// and prlimit judge by the acting thread's ids; a fork takes the forking
// thread's; an exec from a thread makes its ids the process's; and libc's
// setuid/setgid, which broadcast to every thread, change them all.
// Run as root (natively: unshare --map-auto --map-root-user).
// libc: musl
#include "t.h"
#include <grp.h>
#include <linux/capability.h>
#include <pthread.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/stat.h>

#define D "/tmp/tcreds.d"
#define ALLC ((1ULL << (CAP_LAST_CAP + 1)) - 1)

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static void (*job)(void);
static int jobDone, quit;
static pid_t mtid, ttid;

static pid_t tid(void) { return syscall(SYS_gettid); }

static void *worker(void *a) {
    (void)a;
    pthread_mutex_lock(&mu);
    ttid = tid();
    pthread_cond_broadcast(&cv);
    for (;;) {
        while (!job && !quit) pthread_cond_wait(&cv, &mu);
        if (quit) break;
        void (*f)(void) = job;
        pthread_mutex_unlock(&mu);
        f();
        pthread_mutex_lock(&mu);
        job = 0;
        jobDone = 1;
        pthread_cond_broadcast(&cv);
    }
    pthread_mutex_unlock(&mu);
    return 0;
}

// onT runs f on the worker thread and waits for it.
static void onT(void (*f)(void)) {
    pthread_mutex_lock(&mu);
    jobDone = 0;
    job = f;
    pthread_cond_broadcast(&cv);
    while (!jobDone) pthread_cond_wait(&cv, &mu);
    pthread_mutex_unlock(&mu);
}

static int ids(int gid, unsigned v[3]) {
    return syscall(gid ? SYS_getresgid : SYS_getresuid, &v[0], &v[1], &v[2]);
}

static int is3(int gid, unsigned r, unsigned e, unsigned s) {
    unsigned v[3];
    return ids(gid, v) == 0 && v[0] == r && v[1] == e && v[2] == s;
}

// status reads a key's numbers from a /proc status file.
static int status(const char *path, const char *key, unsigned long long v[4], int hex) {
    char b[8192];
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    readall(fd, b, sizeof b);
    close(fd);
    char *p = strstr(b, key);
    if (!p) return -1;
    p += strlen(key);
    for (int i = 0; i < 4; i++) {
        char *e;
        v[i] = strtoull(p, &e, hex ? 16 : 10);
        if (e == p) return i;
        p = e;
    }
    return 4;
}

static int taskIs(pid_t t, const char *key, unsigned a, unsigned b, unsigned c, unsigned d) {
    char path[64];
    unsigned long long v[4];
    snprintf(path, sizeof path, "/proc/self/task/%d/status", t);
    return status(path, key, v, 0) == 4 && v[0] == a && v[1] == b && v[2] == c && v[3] == d;
}

static int fileIs(const char *path, const char *key, unsigned a, unsigned b, unsigned c, unsigned d) {
    unsigned long long v[4];
    return status(path, key, v, 0) == 4 && v[0] == a && v[1] == b && v[2] == c && v[3] == d;
}

static unsigned long long capEffOf(pid_t t) {
    char path[64];
    unsigned long long v[4];
    snprintf(path, sizeof path, "/proc/self/task/%d/status", t);
    return status(path, "CapEff:", v, 1) >= 1 ? v[0] : ~0ULL;
}

static int capGet(pid_t pid, unsigned long long *eff, unsigned long long *prm) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, pid};
    struct __user_cap_data_struct d[2];
    if (syscall(SYS_capget, &h, d)) return -1;
    *eff = d[0].effective | (unsigned long long)d[1].effective << 32;
    *prm = d[0].permitted | (unsigned long long)d[1].permitted << 32;
    return 0;
}

// capSetSame sets the calling thread's capabilities to what it has, naming pid.
static int capSetSame(pid_t pid) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2];
    if (syscall(SYS_capget, &h, d)) return -2;
    h.pid = pid;
    return syscall(SYS_capset, &h, d);
}

static int prlim(pid_t pid) {
    struct rlimit r;
    return syscall(SYS_prlimit64, pid, RLIMIT_NOFILE, 0, &r);
}

// ---- the worker drops to 1001/1002 with a saved root id -----------------------

static void tDrop(void) {
    CHECK(syscall(SYS_setresgid, 1002, 1002, 0) == 0, "T setresgid");
    CHECK(syscall(SYS_setresuid, 1001, 1001, 0) == 0, "T setresuid");
    CHECK(is3(0, 1001, 1001, 0) && is3(1, 1002, 1002, 0), "T ids after raw set");
    unsigned long long e = 0, p = 0;
    CHECK(capGet(0, &e, &p) == 0 && e == 0 && p == ALLC, "T caps eff %llx prm %llx", e, p);
    CHECK(capGet(mtid, &e, &p) == 0 && e == ALLC, "T reads M caps eff %llx", e);
    CHECK(fileIs("/proc/thread-self/status", "Uid:", 1001, 1001, 0, 1001), "T thread-self status");
    CHECK(fileIs("/proc/self/status", "Uid:", 0, 0, 0, 0), "T reads leader status");
}

static void tFiles(void) {
    errno = 0;
    CHECK(open(D "/secret", O_RDONLY) < 0 && errno == EACCES, "T opens root 0600 file");
    errno = 0;
    CHECK(access(D "/secret", R_OK) < 0 && errno == EACCES, "T access");
    int fd = open(D "/pub", O_RDONLY);
    CHECK(fd >= 0, "T opens 0644 file");
    close(fd);
    errno = 0;
    CHECK(open(D "/tfile", O_CREAT | O_WRONLY, 0644) < 0 && errno == EACCES, "T creates in a root 0755 dir");
    fd = open(D "/open/tfile", O_CREAT | O_WRONLY, 0644);
    CHECK(fd >= 0, "T creates in a 0777 dir");
    close(fd);
    struct stat st;
    CHECK(stat(D "/open/tfile", &st) == 0 && st.st_uid == 1001 && st.st_gid == 1002, "T's file owner %u:%u", st.st_uid, st.st_gid);
}

static pid_t rootChild, tChild;
static int rootPipe[2], tPipe[2];

// waiter blocks until the pipe closes, then exits 0 when it has want ids.
static pid_t waiter(int p[2], unsigned want, unsigned wantg) {
    pid_t c = fork();
    if (c == 0) {
        close(p[1]);
        char b;
        while (read(p[0], &b, 1) > 0) {
        }
        _exit(is3(0, want, want, 0) && is3(1, wantg, wantg, 0) && fileIs("/proc/self/status", "Uid:", want, want, 0, want) ? 0 : 1);
    }
    close(p[0]);
    return c;
}

static void tKill(void) {
    errno = 0;
    CHECK(kill(rootChild, 0) < 0 && errno == EPERM, "T kills a root process");
    errno = 0;
    CHECK(kill(rootChild, SIGTERM) < 0 && errno == EPERM, "T kills a root process (SIGTERM)");
    CHECK(syscall(SYS_tgkill, getpid(), mtid, 0) == 0, "T signals M (same thread group)");
    pipe(tPipe);
    tChild = waiter(tPipe, 1001, 1002); // a fork takes the forking thread's ids
    CHECK(tChild > 0 && kill(tChild, 0) == 0, "T signals its own child");
}

static void tCaps(void) {
    errno = 0;
    CHECK(capSetSame(getpid()) == -1 && errno == EPERM, "T capset names the leader");
    CHECK(capSetSame(ttid) == 0, "T capset names itself");
    CHECK(capSetSame(0) == 0, "T capset of self");
    errno = 0;
    CHECK(prlim(getpid()) < 0 && errno == EPERM, "T prlimit on the leader");
    CHECK(prlim(0) == 0 && prlim(ttid) == 0, "T prlimit on itself");
}

static void tRestore(void) {
    CHECK(syscall(SYS_setresuid, 0, 0, 0) == 0 && syscall(SYS_setresgid, 0, 0, 0) == 0, "T back to root");
    unsigned long long e = 0, p = 0;
    CHECK(capGet(0, &e, &p) == 0 && e == ALLC, "T caps back %llx", e);
}

static void tAfterLibc(void) {
    CHECK(is3(0, 1003, 1003, 1003) && is3(1, 1003, 1003, 1003), "T ids after libc setuid");
    CHECK(fileIs("/proc/thread-self/status", "Uid:", 1003, 1003, 1003, 1003), "T thread-self after libc setuid");
}

// ---- exec from a thread --------------------------------------------------------

static void *execer(void *a) {
    (void)a;
    if (syscall(SYS_setresgid, 1005, 1005, 1005) || syscall(SYS_setresuid, 1004, 1004, 1004)) _exit(3);
    execl(D "/self", "tcreds", "exec-check", (char *)0);
    _exit(4);
}

static int execCheck(void) {
    if (!is3(0, 1004, 1004, 1004) || !is3(1, 1005, 1005, 1005)) return 1;
    if (!fileIs("/proc/self/status", "Uid:", 1004, 1004, 1004, 1004)) return 2;
    if (!fileIs("/proc/self/status", "Gid:", 1005, 1005, 1005, 1005)) return 3;
    if (tid() != getpid()) return 4;
    return 0;
}

static void execFromThread(void) {
    pid_t p = fork();
    if (p == 0) {
        pthread_t t;
        pthread_create(&t, 0, execer, 0);
        pthread_join(t, 0);
        _exit(5);
    }
    int st = 0;
    CHECK(waitpid(p, &st, 0) == p && WIFEXITED(st) && WEXITSTATUS(st) == 0, "exec from a thread: status %x", st);
}

static void copySelf(const char *dst) {
    int in = open("/proc/self/exe", O_RDONLY), out = open(dst, O_CREAT | O_WRONLY | O_TRUNC, 0755);
    char b[65536];
    int n;
    CHECK(in >= 0 && out >= 0, "copy self");
    while ((n = read(in, b, sizeof b)) > 0) write(out, b, n);
    close(in);
    close(out);
    chmod(dst, 0755);
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "exec-check") == 0) return execCheck();
    setvbuf(stdout, 0, _IONBF, 0);
    if (getuid() != 0) {
        printf("FAIL not root\n");
        return 1;
    }
    CHECK(setgroups(0, 0) == 0, "setgroups");
    mtid = tid();
    mkdir(D, 0755);
    chmod(D, 0755);
    mkdir(D "/open", 0777);
    chmod(D "/open", 0777);
    writefile(D "/secret", "s", 0600);
    writefile(D "/pub", "p", 0644);
    copySelf(D "/self");

    pthread_t t;
    pthread_create(&t, 0, worker, 0);
    pthread_mutex_lock(&mu);
    while (!ttid) pthread_cond_wait(&cv, &mu);
    pthread_mutex_unlock(&mu);

    onT(tDrop);
    CHECK(is3(0, 0, 0, 0) && is3(1, 0, 0, 0), "M keeps root");
    CHECK(taskIs(ttid, "Uid:", 1001, 1001, 0, 1001) && taskIs(ttid, "Gid:", 1002, 1002, 0, 1002), "T's task status");
    CHECK(taskIs(mtid, "Uid:", 0, 0, 0, 0) && taskIs(mtid, "Gid:", 0, 0, 0, 0), "M's task status");
    CHECK(fileIs("/proc/self/status", "Uid:", 0, 0, 0, 0), "process status is the leader's");
    CHECK(capEffOf(ttid) == 0 && capEffOf(mtid) == ALLC, "task CapEff %llx %llx", capEffOf(ttid), capEffOf(mtid));
    unsigned long long e = 0, p = 0;
    CHECK(capGet(ttid, &e, &p) == 0 && e == 0 && p == ALLC, "M reads T caps eff %llx prm %llx", e, p);

    int fd = open(D "/secret", O_RDONLY);
    CHECK(fd >= 0, "M opens root 0600 file");
    close(fd);
    onT(tFiles);

    pipe(rootPipe);
    rootChild = waiter(rootPipe, 0, 0);
    onT(tKill);
    CHECK(kill(rootChild, 0) == 0 && kill(tChild, 0) == 0, "M signals both children");
    CHECK(syscall(SYS_tgkill, getpid(), ttid, 0) == 0, "M signals T");
    close(rootPipe[1]);
    close(tPipe[1]);
    int st = 0;
    CHECK(waitpid(rootChild, &st, 0) == rootChild && WIFEXITED(st) && WEXITSTATUS(st) == 0, "root child ids %x", st);
    CHECK(waitpid(tChild, &st, 0) == tChild && WIFEXITED(st) && WEXITSTATUS(st) == 0, "T's child has T's ids %x", st);

    errno = 0;
    CHECK(capSetSame(ttid) == -1 && errno == EPERM, "M capset names T");
    CHECK(capSetSame(getpid()) == 0, "M capset names itself");
    onT(tCaps);
    CHECK(prlim(ttid) == 0, "M prlimit on T");

    execFromThread();

    unlink(D "/open/tfile");
    rmdir(D "/open");
    unlink(D "/secret");
    unlink(D "/pub");
    unlink(D "/self");
    rmdir(D);

    onT(tRestore);
    CHECK(setgid(1003) == 0 && setuid(1003) == 0, "libc setgid/setuid");
    CHECK(is3(0, 1003, 1003, 1003) && is3(1, 1003, 1003, 1003), "M ids after libc setuid");
    onT(tAfterLibc);
    CHECK(taskIs(ttid, "Uid:", 1003, 1003, 1003, 1003) && taskIs(mtid, "Uid:", 1003, 1003, 1003, 1003), "task statuses after libc setuid");

    pthread_mutex_lock(&mu);
    quit = 1;
    pthread_cond_broadcast(&cv);
    pthread_mutex_unlock(&mu);
    pthread_join(t, 0);
    DONE();
}
