// stacklate.c -- RLIMIT_STACK is the limit as it is when the stack grows
// (acct_stack_growth): one another process sets with prlimit holds from the
// target's next growth on, raised or lowered. The stack grows as far as its
// limit, past 128 MiB, or unlimited; a touch past the limit is SIGSEGV.
// cross: x64
#include "t.h"
#include <signal.h>
#include <sys/resource.h>

#define KB 1024UL
#define MB (1024 * KB)

static unsigned long page;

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

static void touch(unsigned long a) { *(volatile char *)a = 1; }

static volatile unsigned long expect;

static void onsegv(int sig, siginfo_t *si, void *uc) {
    unsigned long a = (unsigned long)si->si_addr;
    _exit(si->si_code == SEGV_MAPERR && a >= expect && a < expect + page ? 42 : 50);
}

static void altstack(void) {
    static char alt[64 << 10];
    stack_t ss = {.ss_sp = alt, .ss_size = sizeof alt};
    struct sigaction sa = {.sa_sigaction = onsegv, .sa_flags = SA_SIGINFO | SA_ONSTACK};
    sigaltstack(&ss, 0);
    sigaction(SIGSEGV, &sa, 0);
}

static int status(pid_t pid) {
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

// late runs a child that, once its parent has set its stack limit to lim
// with prlimit, touches its stack depth below the top: its status, 42 for
// SIGSEGV there.
static int late(unsigned long lim, unsigned long depth) {
    int p[2];
    CHECK(pipe(p) == 0, "pipe");
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        altstack();
        char c;
        close(p[1]);
        if (read(p[0], &c, 1) != 1) _exit(3);
        unsigned long lo, hi;
        if (!stackVma(&lo, &hi)) _exit(4);
        expect = (hi - depth) & ~(page - 1);
        touch(hi - depth);
        _exit(0);
    }
    close(p[0]);
    struct rlimit r;
    getrlimit(RLIMIT_STACK, &r);
    r.rlim_cur = lim;
    CHECK(prlimit(pid, RLIMIT_STACK, &r, 0) == 0, "prlimit %lu: %s", lim, strerror(errno));
    CHECK(write(p[1], "x", 1) == 1, "write");
    close(p[1]);
    return status(pid);
}

// big touches the stack 200 MiB down and, when it has a limit, a page in the
// stack guard gap below it, which the mmap area leaves free.
static int big(const char *how) {
    altstack();
    unsigned long lo, hi;
    if (!stackVma(&lo, &hi)) return 3;
    touch(hi - 200 * MB);
    if (!stackVma(&lo, &hi) || lo != ((hi - 200 * MB) & ~(page - 1))) return 4;
    if (strcmp(how, "inf") == 0) return 9;
    expect = (hi - 256 * MB - 64 * page) & ~(page - 1);
    touch(expect);
    return 5;
}

static char *self;

// execBig runs self "big" under a stack limit of lim.
static int execBig(unsigned long lim) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        struct rlimit r;
        getrlimit(RLIMIT_STACK, &r);
        r.rlim_cur = lim;
        if (setrlimit(RLIMIT_STACK, &r) != 0) _exit(201);
        char *argv[] = {self, "big", lim == RLIM_INFINITY ? "inf" : "256m", 0};
        execv("/proc/self/exe", argv);
        _exit(200);
    }
    return status(pid);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    page = sysconf(_SC_PAGESIZE);
    if (argc > 2 && strcmp(argv[1], "big") == 0) return big(argv[2]);
    self = argv[0];
    struct rlimit r;
    getrlimit(RLIMIT_STACK, &r);
    r.rlim_cur = 8 * MB;
    CHECK(setrlimit(RLIMIT_STACK, &r) == 0, "setrlimit 8 MiB");
    int st;
    CHECK((st = late(8 * MB, 9 * MB)) == 42, "9 MiB down under 8 MiB: %d", st);
    CHECK((st = late(32 * MB, 20 * MB)) == 0, "20 MiB down, raised to 32 MiB by the parent: %d", st);
    CHECK((st = late(1 * MB, 2 * MB)) == 42, "2 MiB down, lowered to 1 MiB by the parent: %d", st);
    CHECK((st = execBig(256 * MB)) == 42, "256 MiB stack: %d", st);
    CHECK((st = execBig(RLIM_INFINITY)) == 9, "unlimited stack: %d", st);
    DONE();
}
