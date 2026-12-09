// stackrlim.c -- the initial stack is as Linux sets it up (setup_arg_pages):
// a small [stack] (the argument pages plus 128 KiB) that grows down on a
// fault (expand_stack) up to RLIMIT_STACK as it is at the fault
// (acct_stack_growth), never to within stack_guard_gap of an accessible
// mapping below; a fault past the limit is SIGSEGV. /proc/self/status VmStk
// follows it. RLIMIT_STACK also bounds execve's strings (bprm_stack_limits)
// and picks the mmap layout (arch_pick_mmap_layout). mlockall(MCL_CURRENT)
// fits the default 8 MiB RLIMIT_MEMLOCK.
// cross: x64
#include "t.h"
#include <linux/capability.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/resource.h>

static unsigned long page;
#define GAP (256 * page)
#define KB 1024UL
#define MB (1024 * KB)

static char *slurp(const char *path) {
    static char buf[64 << 10];
    int fd = open(path, O_RDONLY);
    size_t n = 0;
    ssize_t r;
    while (fd >= 0 && n < sizeof buf - 1 && (r = read(fd, buf + n, sizeof buf - 1 - n)) > 0) n += r;
    if (fd >= 0) close(fd);
    buf[n] = 0;
    return buf;
}

static int stackVma(unsigned long *lo, unsigned long *hi) {
    char *save, *line;
    for (line = strtok_r(slurp("/proc/self/maps"), "\n", &save); line; line = strtok_r(0, "\n", &save))
        if (strstr(line, "[stack]") && sscanf(line, "%lx-%lx", lo, hi) == 2) return 1;
    return 0;
}

static long vmstk(void) {
    char *p = strstr(slurp("/proc/self/status"), "VmStk:");
    return p ? strtol(p + 6, 0, 10) : -1;
}

static void touch(unsigned long a) { *(volatile char *)a = 1; }

static volatile int stage, want;
static volatile unsigned long expect;

static void onsegv(int sig, siginfo_t *si, void *uc) {
    unsigned long a = (unsigned long)si->si_addr;
    _exit(stage == want && si->si_code == SEGV_MAPERR && a >= expect && a < expect + page ? 42 : 50 + stage);
}

static void altstack(void) {
    static char alt[64 << 10];
    stack_t ss = {.ss_sp = alt, .ss_size = sizeof alt};
    struct sigaction sa = {.sa_sigaction = onsegv, .sa_flags = SA_SIGINFO | SA_ONSTACK};
    sigaltstack(&ss, 0);
    sigaction(SIGSEGV, &sa, 0);
}

static void faultAt(unsigned long a, int st) {
    want = stage = st;
    expect = a & ~(page - 1);
    touch(a);
    stage = 0;
}

static int child(void (*fn)(void)) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        altstack();
        fn();
        fflush(stdout);
        _exit(fails ? 1 : 0);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

static void setStack(unsigned long cur) {
    struct rlimit r;
    getrlimit(RLIMIT_STACK, &r);
    r.rlim_cur = cur;
    CHECK(setrlimit(RLIMIT_STACK, &r) == 0, "setrlimit %lx", cur);
}

// initial: [stack] is the argument pages plus stack_expand, and VmStk is it.
static void initial(void) {
    unsigned long lo, hi;
    CHECK(stackVma(&lo, &hi), "no [stack]");
    CHECK(hi - lo > 128 * KB && hi - lo <= 1 * MB, "initial [stack] %lu KiB", (hi - lo) / KB);
    CHECK(vmstk() == (long)((hi - lo) / KB), "VmStk %ld, [stack] %lu KiB", vmstk(), (hi - lo) / KB);
}

// grow: a touch below the stack grows it to the page touched.
static void grow(void) {
    unsigned long lo, hi, lo2, hi2;
    CHECK(stackVma(&lo, &hi), "no [stack]");
    unsigned long a = hi - 2 * MB - 100;
    touch(a);
    CHECK(stackVma(&lo2, &hi2) && hi2 == hi && lo2 == (a & ~(page - 1)), "grown [stack] %lx-%lx, touched %lx", lo2, hi2, a);
    CHECK(vmstk() == (long)((hi2 - lo2) / KB), "VmStk %ld, [stack] %lu KiB", vmstk(), (hi2 - lo2) / KB);
}

// limit: growth is bounded by RLIMIT_STACK as it is when the stack grows.
static void limitFn(void) {
    unsigned long lo, hi;
    stackVma(&lo, &hi);
    setStack(1 * MB);
    touch(hi - 512 * KB);
    setStack(4 * MB);
    touch(hi - 3 * MB);
    CHECK(stackVma(&lo, &hi) && hi - lo == 3 * MB, "[stack] %lu KiB", (hi - lo) / KB);
    setStack(1 * MB);
    faultAt(hi - 3 * MB - 2 * page, 1);
    _exit(1);
}

// pastLimit: a fault past the limit with the stack still small.
static void pastLimit(void) {
    unsigned long lo, hi;
    stackVma(&lo, &hi);
    setStack(256 * KB);
    touch(hi - 200 * KB);
    faultAt(hi - 300 * KB, 1);
    _exit(1);
}

// gapFixed: MAP_FIXED may map into the guard gap, and an accessible mapping
// there stops the stack growing.
static void gapFixed(void) {
    unsigned long lo, hi;
    stackVma(&lo, &hi);
    void *f = mmap((void *)(lo - 64 * page), page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    CHECK(f == (void *)(lo - 64 * page), "MAP_FIXED in the gap: %p", f);
    if (f == MAP_FAILED) _exit(1);
    faultAt(lo - page, 1);
    _exit(1);
}

// gapNone: a PROT_NONE mapping in the gap does not stop it.
static void gapNone(void) {
    unsigned long lo, hi;
    stackVma(&lo, &hi);
    void *f = mmap((void *)(lo - 64 * page), page, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    CHECK(f == (void *)(lo - 64 * page), "MAP_FIXED PROT_NONE in the gap: %p", f);
    touch(lo - 63 * page);
    unsigned long lo2, hi2;
    CHECK(stackVma(&lo2, &hi2) && lo2 == lo - 63 * page, "[stack] %lx-%lx", lo2, hi2);
}

// gapFarther: an accessible mapping just below the gap leaves room to grow
// to the gap.
static void gapFarther(void) {
    unsigned long lo, hi;
    stackVma(&lo, &hi);
    unsigned long m = lo - 64 * page - GAP;
    void *f = mmap((void *)m, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    CHECK(f == (void *)m, "MAP_FIXED below the gap: %p", f);
    touch(lo - 63 * page);
    faultAt(lo - 64 * page, 1);
    _exit(1);
}

// hints: a hint in the guard gap is not taken; one below it is.
static void hints(void) {
    unsigned long lo, hi;
    CHECK(stackVma(&lo, &hi), "no [stack]");
    unsigned long h = lo - 128 * page;
    unsigned long a = (unsigned long)mmap((void *)h, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(a != (unsigned long)MAP_FAILED && a != h && (a + page <= lo - GAP || a >= hi), "hint in the gap placed at %lx (stack %lx)", a, lo);
    munmap((void *)a, page);
    h = lo - GAP - 2 * page;
    a = (unsigned long)mmap((void *)h, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(a == h, "hint below the gap placed at %lx, not %lx", a, h);
    munmap((void *)a, page);
}

// dropLock gives up CAP_IPC_LOCK, which lifts RLIMIT_MEMLOCK.
static void dropLock(void) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2];
    if (syscall(SYS_capget, &h, d) != 0) return;
    d[0].effective &= ~(1u << CAP_IPC_LOCK);
    d[0].permitted &= ~(1u << CAP_IPC_LOCK);
    d[0].inheritable &= ~(1u << CAP_IPC_LOCK);
    CHECK(syscall(SYS_capset, &h, d) == 0, "capset");
}

// lockAll: MCL_CURRENT locks a small process under the default 8 MiB.
static void lockAll(void) {
    dropLock();
    struct rlimit r = {8 * MB, 8 * MB};
    CHECK(setrlimit(RLIMIT_MEMLOCK, &r) == 0, "setrlimit memlock");
    CHECK(mlockall(MCL_CURRENT) == 0, "mlockall(MCL_CURRENT) under 8 MiB");
}

static char *self;

// execArgs runs self "args" with n strings of 50000 bytes under a stack
// limit of lim, returning the child's status, or 200 + errno when execve
// failed.
static int execArgs(unsigned long lim, int n) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        static char *argv[16];
        static char s[8][50001];
        setStack(lim);
        argv[0] = self;
        argv[1] = "args";
        for (int i = 0; i < n; i++) {
            memset(s[i], 'a' + i, 50000);
            argv[2 + i] = s[i];
        }
        char *env[] = {"A=1", 0};
        execve("/proc/self/exe", argv, env);
        _exit(200 + errno);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

// execLayout runs self "layout" under a stack limit of lim.
static int execLayout(unsigned long lim) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        setStack(lim);
        char *argv[] = {self, "layout", lim == RLIM_INFINITY ? "inf" : "16m", 0};
        execv("/proc/self/exe", argv);
        _exit(200 + errno);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

// layout: an unlimited stack moves the mmap area low (the legacy bottom-up
// layout, or on x86-64 mmap_base at its lowest), a limited one keeps it high
// under the stack; the unlimited stack grows past 8 MiB.
static int layout(const char *how) {
    altstack();
    unsigned long lo, hi;
    if (!stackVma(&lo, &hi)) return 3;
    unsigned long m = (unsigned long)mmap(0, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (strcmp(how, "inf") == 0) {
        if (m >= hi / 2) return 4;
        touch(hi - 16 * MB);
        if (!stackVma(&lo, &hi) || hi - lo != 16 * MB) return 5;
    } else if (m < hi / 2) {
        return 6;
    }
    return 9;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    page = sysconf(_SC_PAGESIZE);
    if (argc > 1 && strcmp(argv[1], "args") == 0) return 7;
    if (argc > 2 && strcmp(argv[1], "layout") == 0) return layout(argv[2]);
    self = argv[0];
    initial();
    int st;
    CHECK((st = child(lockAll)) == 0, "mlockall child %d", st);
    CHECK((st = child(pastLimit)) == 42, "past a 256 KiB limit: %d", st);
    CHECK((st = child(limitFn)) == 42, "setrlimit at run time: %d", st);
    CHECK((st = child(gapFixed)) == 42, "growth into an accessible mapping's gap: %d", st);
    CHECK((st = child(gapNone)) == 0, "growth past a PROT_NONE mapping: %d", st);
    CHECK((st = child(gapFarther)) == 42, "growth to the gap: %d", st);
    CHECK((st = execArgs(1 * MB, 6)) == 200 + E2BIG, "300 KB of strings under 1 MiB: %d", st);
    CHECK((st = execArgs(1 * MB, 4)) == 7, "200 KB of strings under 1 MiB: %d", st);
    CHECK((st = execArgs(8 * MB, 6)) == 7, "300 KB of strings under 8 MiB: %d", st);
    CHECK((st = execLayout(RLIM_INFINITY)) == 9, "unlimited stack layout: %d", st);
    CHECK((st = execLayout(16 * MB)) == 9, "16 MiB stack layout: %d", st);
    hints();
    grow();
    hints();
    DONE();
}
