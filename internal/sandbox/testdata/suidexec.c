// suidexec.c -- execve's credential computation (bprm_fill_uid and
// cap_bprm_creds_from_file). A set-user-ID or set-group-ID (with group
// execute) file runs with its owner or group as the effective and saved ids,
// unless the mount is nosuid, the task has no_new_privs, the ids are not
// mapped in its user namespace, or a tracer without CAP_SYS_PTRACE (or a
// shared fs struct) makes the exec unsafe. File capabilities
// (security.capability, v2 or v3 with a namespaced root id) give permitted
// (fP | pI & fI), effective with the file's flag, and clear the ambient set;
// root gets the bounding set unless SECBIT_NOROOT. A privileged exec sets
// AT_SECURE, clears dumpable (/proc/self then belongs to root), the
// personality's PER_CLEAR_ON_SETID bits and the parent-death signal, and caps
// RLIMIT_STACK at 8 MiB. Writing, truncating or chowning a file drops its
// capabilities; a write or truncate by one without CAP_FSETID drops its
// set-user-ID bit. Runs as root with every capability.
#include "t.h"
#include <grp.h>
#include <linux/capability.h>
#include <linux/securebits.h>
#include <sched.h>
#include <signal.h>
#include <sys/auxv.h>
#include <sys/fsuid.h>
#include <sys/mount.h>
#include <sys/personality.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/xattr.h>

#define D "/tmp/sx"
#define KILLC (1ULL << CAP_KILL)
#define RAW (1ULL << CAP_NET_RAW)
#define ALLC ((1ULL << (CAP_LAST_CAP + 1)) - 1)

typedef struct {
    unsigned r, e, s, fs, rg, eg, sg, fsg;
    unsigned long long prm, eff, inh, amb;
    unsigned long sec;
    int dump, pdeath;
    unsigned pers, procuid, pfile;
    unsigned long long stk;
} rep;

static int capsGet(unsigned long long *e, unsigned long long *p, unsigned long long *i) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2];
    if (syscall(SYS_capget, &h, d)) return -1;
    *e = d[0].effective | (unsigned long long)d[1].effective << 32;
    *p = d[0].permitted | (unsigned long long)d[1].permitted << 32;
    *i = d[0].inheritable | (unsigned long long)d[1].inheritable << 32;
    return 0;
}

static int capsSet(unsigned long long e, unsigned long long p, unsigned long long i) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2] = {{e, p, i}, {e >> 32, p >> 32, i >> 32}};
    return syscall(SYS_capset, &h, d);
}

static int report(void) {
    rep x;
    memset(&x, 0, sizeof x);
    getresuid(&x.r, &x.e, &x.s);
    x.fs = setfsuid(-1);
    getresgid(&x.rg, &x.eg, &x.sg);
    x.fsg = setfsgid(-1);
    capsGet(&x.eff, &x.prm, &x.inh);
    for (int c = 0; c <= CAP_LAST_CAP; c++)
        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, c, 0, 0) == 1) x.amb |= 1ULL << c;
    x.sec = getauxval(AT_SECURE);
    x.dump = prctl(PR_GET_DUMPABLE);
    x.pers = personality(0xffffffff);
    prctl(PR_GET_PDEATHSIG, &x.pdeath);
    struct stat st;
    x.procuid = stat("/proc/self", &st) ? 77777 : st.st_uid;
    x.pfile = stat("/proc/self/status", &st) ? 77777 : st.st_uid;
    struct rlimit rl;
    getrlimit(RLIMIT_STACK, &rl);
    x.stk = rl.rlim_cur;
    return write(1, &x, sizeof x) == sizeof x ? 0 : 1;
}

static int become(uid_t u) {
    return setgroups(0, 0) || setresgid(u, u, u) || setresuid(u, u, u);
}

// launch execs path (report mode) after setup in a child, reading its report.
static int launch(const char *path, int (*setup)(void), rep *x) {
    int p[2];
    if (pipe(p)) return -1;
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        close(p[0]);
        dup2(p[1], 1);
        if (setup && setup()) _exit(98);
        execl(path, "x", "report", (char *)0);
        _exit(99);
    }
    close(p[1]);
    memset(x, 0, sizeof *x);
    int n = 0, r;
    while (n < (int)sizeof *x && (r = read(p[0], (char *)x + n, sizeof *x - n)) > 0) n += r;
    close(p[0]);
    int st = 0;
    waitpid(pid, &st, 0);
    return n == sizeof *x && WIFEXITED(st) && WEXITSTATUS(st) == 0 ? 0 : (WIFEXITED(st) ? WEXITSTATUS(st) + 1000 : -2);
}

static char self[1 << 22];
static int selfLen;

static void place(const char *path, uid_t u, gid_t g, int mode) {
    unlink(path);
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0700);
    CHECK(fd >= 0 && write(fd, self, selfLen) == selfLen, "write %s", path);
    close(fd);
    CHECK(chown(path, u, g) == 0 && chmod(path, mode) == 0, "chown/chmod %s", path);
}

static int setfcap(const char *p, unsigned long long prm, unsigned long long inh, int eff) {
    struct vfs_cap_data d;
    d.magic_etc = VFS_CAP_REVISION_2 | (eff ? VFS_CAP_FLAGS_EFFECTIVE : 0);
    d.data[0].permitted = prm, d.data[1].permitted = prm >> 32;
    d.data[0].inheritable = inh, d.data[1].inheritable = inh >> 32;
    return setxattr(p, "security.capability", &d, XATTR_CAPS_SZ_2, 0);
}

static int s2000(void) { return become(2000); }

static int s2000priv(void) {
    struct rlimit rl = {64 << 20, RLIM_INFINITY};
    return setrlimit(RLIMIT_STACK, &rl) || personality(ADDR_NO_RANDOMIZE) == -1 || become(2000) ||
           prctl(PR_SET_PDEATHSIG, SIGUSR1);
}

static int s2000nnp(void) { return become(2000) || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); }

static int s2000noroot(void) {
    return prctl(PR_SET_SECUREBITS, SECBIT_NOROOT) || become(2000);
}

static int s2000inh(void) {
    unsigned long long e, p, i;
    return capsGet(&e, &p, &i) || capsSet(e, p, KILLC) || become(2000);
}

static int s2000amb(void) {
    unsigned long long e, p, i;
    return prctl(PR_SET_KEEPCAPS, 1) || capsGet(&e, &p, &i) || capsSet(e, p, KILLC) || become(2000) ||
           capsSet(KILLC, KILLC, KILLC) || prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_KILL, 0, 0);
}

static int sBset(void) { return prctl(PR_CAPBSET_DROP, CAP_SYS_MODULE); }

static int sRootEuid(void) { return setresuid(0, 2000, 0); }

static int s2000pdeath(void) {
    int sig = -1;
    if (prctl(PR_SET_PDEATHSIG, SIGUSR1) || become(2000) || prctl(PR_GET_PDEATHSIG, &sig) || sig != 0) return 1;
    if (prctl(PR_SET_DUMPABLE, 1) || prctl(PR_SET_PDEATHSIG, SIGUSR1) || setresuid(2000, 2000, 2000) ||
        prctl(PR_GET_PDEATHSIG, &sig) || sig != SIGUSR1 || prctl(PR_GET_DUMPABLE) != 1)
        return 2;
    return 0;
}

static void plain(void) {
    rep x;
    int r = launch(D "/plain", s2000pdeath, &x);
    CHECK(r == 0, "cred change clears pdeath %d", r);
    CHECK(launch(D "/plain", s2000, &x) == 0, "plain");
    CHECK(x.r == 2000 && x.e == 2000 && x.s == 2000 && x.fs == 2000 && x.eg == 2000, "plain ids %u %u %u", x.r, x.e, x.s);
    CHECK(x.prm == 0 && x.eff == 0 && x.sec == 0 && x.dump == 1 && x.procuid == 2000 && x.pfile == 2000, "plain prm %llx sec %lu dump %d procuid %u %u", x.prm, x.sec, x.dump, x.procuid, x.pfile);
    CHECK(launch(D "/plain", 0, &x) == 0, "root plain");
    CHECK(x.r == 0 && x.e == 0 && x.prm == ALLC && x.eff == ALLC && x.sec == 0 && x.dump == 1, "root plain prm %llx eff %llx sec %lu", x.prm, x.eff, x.sec);
    CHECK(launch(D "/plain", sBset, &x) == 0, "root bset");
    CHECK(x.prm == (ALLC & ~(1ULL << CAP_SYS_MODULE)) && x.eff == x.prm && x.sec == 0, "root bset prm %llx", x.prm);
    CHECK(launch(D "/plain", sRootEuid, &x) == 0, "root ruid");
    CHECK(x.r == 0 && x.e == 2000 && x.s == 2000 && x.prm == ALLC && x.eff == 0 && x.sec == 1 && x.dump != 1, "root ruid e %u s %u prm %llx eff %llx sec %lu dump %d", x.e, x.s, x.prm, x.eff, x.sec, x.dump);
}

static void setid(void) {
    rep x;
    CHECK(launch(D "/suid", s2000priv, &x) == 0, "suid");
    CHECK(x.r == 2000 && x.e == 1000 && x.s == 1000 && x.fs == 1000, "suid uids %u %u %u %u", x.r, x.e, x.s, x.fs);
    CHECK(x.rg == 2000 && x.eg == 2000 && x.sg == 2000, "suid gids %u %u %u", x.rg, x.eg, x.sg);
    CHECK(x.prm == 0 && x.eff == 0 && x.sec == 1 && x.dump != 1 && x.procuid == 1000 && x.pfile == 0, "suid prm %llx sec %lu dump %d procuid %u %u", x.prm, x.sec, x.dump, x.procuid, x.pfile);
    CHECK(x.pers == 0 && x.pdeath == 0 && x.stk == 8 << 20, "suid pers %x pdeath %d stk %llu", x.pers, x.pdeath, x.stk);
    CHECK(launch(D "/plain", s2000priv, &x) == 0, "plain kept");
    CHECK(x.pers == ADDR_NO_RANDOMIZE && x.pdeath == SIGUSR1 && x.stk == 64 << 20, "plain kept pers %x pdeath %d stk %llu", x.pers, x.pdeath, x.stk);

    CHECK(launch(D "/sgid", s2000, &x) == 0, "sgid");
    CHECK(x.e == 2000 && x.rg == 2000 && x.eg == 1000 && x.sg == 1000 && x.fsg == 1000 && x.sec == 1 && x.dump != 1, "sgid e %u eg %u sg %u sec %lu", x.e, x.eg, x.sg, x.sec);
    CHECK(launch(D "/sgidnox", s2000, &x) == 0, "sgidnox");
    CHECK(x.eg == 2000 && x.sec == 0 && x.dump == 1, "sgidnox eg %u sec %lu", x.eg, x.sec);

    CHECK(launch(D "/suidroot", s2000, &x) == 0, "suidroot");
    CHECK(x.r == 2000 && x.e == 0 && x.s == 0 && x.prm == ALLC && x.eff == ALLC && x.sec == 1, "suidroot e %u prm %llx eff %llx", x.e, x.prm, x.eff);
    CHECK(launch(D "/suidroot", s2000noroot, &x) == 0, "noroot");
    CHECK(x.e == 0 && x.prm == 0 && x.eff == 0 && x.sec == 1, "noroot e %u prm %llx eff %llx", x.e, x.prm, x.eff);

    CHECK(launch(D "/suid", s2000nnp, &x) == 0, "nnp");
    CHECK(x.e == 2000 && x.s == 2000 && x.sec == 0 && x.dump == 1, "nnp e %u sec %lu", x.e, x.sec);
    CHECK(launch(D "/fcap", s2000nnp, &x) == 0, "nnp fcap");
    CHECK(x.prm == 0 && x.eff == 0, "nnp fcap prm %llx", x.prm);

    CHECK(launch(D "/script", s2000, &x) == 0, "script");
    CHECK(x.e == 2000 && x.sec == 0, "script e %u", x.e);
}

static int traceeExec(const char *path, int asStranger) {
    int p[2];
    if (pipe(p)) return 1;
    pid_t b = fork();
    if (b == 0) {
        close(p[0]);
        if (asStranger && become(2000)) _exit(96);
        if (ptrace(PTRACE_TRACEME, 0, 0, 0)) _exit(97);
        raise(SIGSTOP);
        dup2(p[1], 1);
        execl(path, "x", "report", (char *)0);
        _exit(99);
    }
    close(p[1]);
    int st;
    for (;;) {
        if (waitpid(b, &st, 0) != b) return 2;
        if (!WIFSTOPPED(st)) break;
        ptrace(PTRACE_CONT, b, 0, 0);
    }
    rep x;
    int n = 0, r;
    while (n < (int)sizeof x && (r = read(p[0], (char *)&x + n, sizeof x - n)) > 0) n += r;
    return n == sizeof x && write(1, &x, sizeof x) == sizeof x ? 0 : 3;
}

static int tracer2000(void) {
    if (become(2000)) return 1;
    _exit(traceeExec(D "/suid", 0));
}

static int tracerRoot(void) { _exit(traceeExec(D "/suid", 1)); }

static int attach(void) {
    int p[2], sync[2], go[2];
    if (pipe(p) || pipe(sync) || pipe(go)) return 1;
    pid_t b = fork();
    if (b == 0) {
        char ch;
        close(p[0]);
        if (become(2000)) _exit(96);
        write(sync[1], "x", 1);
        if (read(go[0], &ch, 1) != 1) _exit(95);
        dup2(p[1], 1);
        execl(D "/suid", "x", "report", (char *)0);
        _exit(99);
    }
    close(p[1]);
    char ch;
    if (read(sync[0], &ch, 1) != 1 || ptrace(PTRACE_ATTACH, b, 0, 0)) return 2;
    int st, first = 1;
    for (;;) {
        if (waitpid(b, &st, 0) != b) return 3;
        if (!WIFSTOPPED(st)) break;
        ptrace(PTRACE_CONT, b, 0, WSTOPSIG(st) == SIGSTOP || WSTOPSIG(st) == SIGTRAP ? 0 : WSTOPSIG(st));
        if (first) {
            first = 0;
            write(go[1], "x", 1);
        }
    }
    rep x;
    int n = 0, r;
    while (n < (int)sizeof x && (r = read(p[0], (char *)&x + n, sizeof x - n)) > 0) n += r;
    return n == sizeof x && write(1, &x, sizeof x) == sizeof x ? 0 : 4;
}

static int attacher(void) { _exit(attach()); }

static char cstack[1 << 16];
static int shareFs(void *arg) {
    if (become(2000)) _exit(98);
    dup2(*(int *)arg, 1);
    execl(D "/suid", "x", "report", (char *)0);
    _exit(99);
}

static void unsafe(void) {
    rep x;
    int r;
    r = launch(D "/plain", tracer2000, &x);
    CHECK(r == 0, "traced %d", r);
    CHECK(x.r == 2000 && x.e == 2000 && x.s == 2000 && x.prm == 0 && x.sec == 1, "traced e %u s %u sec %lu", x.e, x.s, x.sec);
    // PTRACE_TRACEME links the tracee with its own credentials.
    CHECK(launch(D "/plain", tracerRoot, &x) == 0, "traceme under root");
    CHECK(x.r == 2000 && x.e == 2000 && x.sec == 1, "traceme under root e %u sec %lu", x.e, x.sec);
    r = launch(D "/plain", attacher, &x);
    CHECK(r == 0, "attached by root %d", r);
    CHECK(x.r == 2000 && x.e == 1000 && x.s == 1000 && x.sec == 1, "attached by root e %u sec %lu", x.e, x.sec);

    int p[2];
    CHECK(pipe(p) == 0, "pipe");
    pid_t c = clone(shareFs, cstack + sizeof cstack, CLONE_FS | SIGCHLD, &p[1]);
    CHECK(c > 0, "clone");
    close(p[1]);
    int n = 0;
    while (n < (int)sizeof x && (r = read(p[0], (char *)&x + n, sizeof x - n)) > 0) n += r;
    close(p[0]);
    waitpid(c, 0, 0);
    CHECK(n == sizeof x && x.e == 2000 && x.s == 2000 && x.sec == 1, "shared fs n %d e %u sec %lu", n, x.e, x.sec);
}

static void fcaps(void) {
    rep x;
    CHECK(setfcap(D "/fcap", RAW | KILLC, 0, 1) == 0, "setfcap");
    CHECK(setfcap(D "/fcapnoeff", RAW, 0, 0) == 0, "setfcap noeff");
    CHECK(setfcap(D "/fcapinh", 0, KILLC, 0) == 0, "setfcap inh");
    char b[64], names[256];
    CHECK(getxattr(D "/fcap", "security.capability", 0, 0) == XATTR_CAPS_SZ_2, "getxattr size");
    struct vfs_ns_cap_data *v = (void *)b;
    CHECK(getxattr(D "/fcap", "security.capability", b, sizeof b) == XATTR_CAPS_SZ_2 &&
              v->magic_etc == (VFS_CAP_REVISION_2 | VFS_CAP_FLAGS_EFFECTIVE) && v->data[0].permitted == (RAW | KILLC),
          "getxattr %x", v->magic_etc);
    errno = 0;
    CHECK(getxattr(D "/fcap", "security.capability", b, 4) == -1 && errno == ERANGE, "getxattr small");
    ssize_t ln = listxattr(D "/fcap", names, sizeof names);
    CHECK(ln == 20 && strcmp(names, "security.capability") == 0, "listxattr %zd", ln);
    errno = 0;
    CHECK(getxattr(D "/plain", "security.capability", b, sizeof b) == -1 && errno == ENODATA, "no caps");
    errno = 0;
    CHECK(setxattr(D "/fcap", "security.capability", b, 12, 0) == -1 && errno == EINVAL, "short caps");
    errno = 0;
    CHECK(setfcap(D "/fcap", RAW, 0, 1) == 0 && getxattr(D "/fcap", "security.capability", b, sizeof b) == 20 && v->data[0].permitted == RAW, "replace");
    CHECK(setfcap(D "/fcap", RAW | KILLC, 0, 1) == 0, "setfcap again");

    CHECK(launch(D "/fcap", s2000, &x) == 0, "fcap");
    CHECK(x.e == 2000 && x.prm == (RAW | KILLC) && x.eff == x.prm && x.sec == 1 && x.dump != 1 && x.procuid == 2000 && x.pfile == 0, "fcap prm %llx eff %llx sec %lu dump %d", x.prm, x.eff, x.sec, x.dump);
    CHECK(launch(D "/fcapnoeff", s2000, &x) == 0, "fcapnoeff");
    CHECK(x.prm == RAW && x.eff == 0 && x.sec == 1, "fcapnoeff prm %llx eff %llx sec %lu", x.prm, x.eff, x.sec);
    CHECK(launch(D "/fcapinh", s2000, &x) == 0, "fcapinh none");
    CHECK(x.prm == 0 && x.sec == 0 && x.dump == 1, "fcapinh none prm %llx sec %lu", x.prm, x.sec);
    CHECK(launch(D "/fcapinh", s2000inh, &x) == 0, "fcapinh");
    CHECK(x.prm == KILLC && x.eff == 0 && x.inh == KILLC && x.sec == 1, "fcapinh prm %llx eff %llx inh %llx", x.prm, x.eff, x.inh);
    CHECK(launch(D "/plain", s2000amb, &x) == 0, "ambient");
    CHECK(x.prm == KILLC && x.eff == KILLC && x.amb == KILLC && x.sec == 0 && x.dump == 1, "ambient prm %llx eff %llx amb %llx sec %lu", x.prm, x.eff, x.amb, x.sec);
    CHECK(launch(D "/fcapnoeff", s2000amb, &x) == 0, "ambient fcap");
    CHECK(x.prm == RAW && x.eff == 0 && x.amb == 0 && x.sec == 1, "ambient fcap prm %llx eff %llx amb %llx", x.prm, x.eff, x.amb);
    CHECK(launch(D "/suid", s2000amb, &x) == 0, "ambient suid");
    CHECK(x.e == 1000 && x.prm == 0 && x.amb == 0, "ambient suid prm %llx amb %llx", x.prm, x.amb);
    CHECK(launch(D "/fcap", sRootEuid, &x) == 0, "root fcap");
    CHECK(x.r == 0 && x.prm == ALLC && x.eff == ALLC && x.amb == 0, "root fcap prm %llx eff %llx", x.prm, x.eff);
}

static int strangerSet(void) {
    if (become(2000)) return 1;
    char b[64];
    if (setfcap(D "/own", RAW, 0, 1) != -1 || errno != EPERM) return 2;
    if (removexattr(D "/fcapnoeff", "security.capability") != -1 || errno != EPERM) return 3;
    if (getxattr(D "/fcapnoeff", "security.capability", b, sizeof b) != XATTR_CAPS_SZ_2) return 4;
    int fd = open(D "/wsuid", O_WRONLY);
    if (fd < 0 || write(fd, "", 1) != 1) return 5;
    close(fd);
    if (truncate(D "/wfcap", 1)) return 6;
    return 0;
}

static int modeOf(const char *p) {
    struct stat st;
    return stat(p, &st) ? -1 : (int)(st.st_mode & 07777);
}

static void drops(void) {
    rep x;
    char b[64];
    place(D "/own", 2000, 2000, 0755);
    place(D "/wsuid", 1000, 1000, 04757);
    place(D "/wfcap", 0, 0, 0757);
    CHECK(setfcap(D "/wfcap", RAW, 0, 1) == 0, "setfcap wfcap");
    int st = launch(D "/plain", strangerSet, &x);
    CHECK(st == 0, "stranger %d", st);
    CHECK(modeOf(D "/wsuid") == 0757, "write drops suid %o", modeOf(D "/wsuid"));
    errno = 0;
    CHECK(getxattr(D "/wfcap", "security.capability", b, sizeof b) == -1 && errno == ENODATA, "truncate drops caps");
    CHECK(setfcap(D "/wfcap", RAW, 0, 1) == 0, "setfcap wfcap");
    int fd = open(D "/wfcap", O_WRONLY);
    CHECK(fd >= 0 && write(fd, "x", 1) == 1, "root write");
    close(fd);
    errno = 0;
    CHECK(getxattr(D "/wfcap", "security.capability", b, sizeof b) == -1 && errno == ENODATA, "root write drops caps");
    CHECK(setfcap(D "/wfcap", RAW, 0, 1) == 0 && chown(D "/wfcap", 0, 0) == 0, "chown");
    errno = 0;
    CHECK(getxattr(D "/wfcap", "security.capability", b, sizeof b) == -1 && errno == ENODATA, "chown drops caps");
    CHECK(setfcap(D "/wfcap", RAW, 0, 1) == 0 && chmod(D "/wfcap", 0755) == 0 &&
              getxattr(D "/wfcap", "security.capability", b, sizeof b) == XATTR_CAPS_SZ_2,
          "chmod keeps caps");
    CHECK(removexattr(D "/wfcap", "security.capability") == 0, "removexattr");
    errno = 0;
    CHECK(removexattr(D "/wfcap", "security.capability") == -1 && errno == ENODATA, "removexattr again");
    errno = 0;
    CHECK(setxattr(D "/wfcap", "security.capability", b, XATTR_CAPS_SZ_2, XATTR_REPLACE) == -1 && errno == ENODATA, "replace absent");
    CHECK(setfcap(D "/wfcap", RAW, 0, 1) == 0, "setfcap");
    errno = 0;
    CHECK(setxattr(D "/wfcap", "security.capability", b, XATTR_CAPS_SZ_2, XATTR_CREATE) == -1 && errno == EEXIST, "create present");
}

static int mapPipe[2], goPipe[2];

static int inNs(int (*fn)(void)) {
    if (pipe(mapPipe) || pipe(goPipe)) return -1;
    fflush(stdout);
    pid_t c = fork();
    if (c == 0) {
        char ch;
        if (unshare(CLONE_NEWUSER)) _exit(90);
        write(mapPipe[1], "x", 1);
        if (read(goPipe[0], &ch, 1) != 1) _exit(91);
        int r = fn();
        fflush(stdout);
        _exit(r);
    }
    char ch, path[64];
    read(mapPipe[0], &ch, 1);
    snprintf(path, sizeof path, "/proc/%d/uid_map", c);
    int fd = open(path, O_WRONLY);
    write(fd, "0 1000 10", 9);
    close(fd);
    snprintf(path, sizeof path, "/proc/%d/gid_map", c);
    fd = open(path, O_WRONLY);
    write(fd, "0 1000 10", 9);
    close(fd);
    write(goPipe[1], "x", 1);
    int st = 0;
    waitpid(c, &st, 0);
    close(mapPipe[0]), close(mapPipe[1]), close(goPipe[0]), close(goPipe[1]);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static int nsSet(void) {
    char b[64];
    if (setfcap(D "/nsfcap", RAW, 0, 1)) return 1;
    if (getxattr(D "/nsfcap", "security.capability", b, sizeof b) != XATTR_CAPS_SZ_2) return 2;
    if (setfcap(D "/plain", RAW, 0, 1) != -1 || errno != EPERM) return 3;
    return 0;
}

static int nsRun(void) {
    rep x;
    if (become(0) || launch(D "/nsfcap", 0, &x)) return 1;
    if (x.r != 0 || x.prm != ALLC) {
        printf("ns root r %u e %u prm %llx eff %llx sec %lu\n", x.r, x.e, x.prm, x.eff, x.sec);
        return 2;
    }
    int r = 0;
    pid_t c = fork();
    if (c == 0) {
        if (become(5)) _exit(3);
        if (launch(D "/nsfcap", 0, &x)) _exit(4);
        if (x.r != 5 || x.e != 5 || x.prm != RAW || x.eff != RAW || x.sec != 1) {
            printf("ns run r %u e %u prm %llx eff %llx sec %lu\n", x.r, x.e, x.prm, x.eff, x.sec);
            _exit(5);
        }
        if (launch(D "/nssuid", 0, &x)) _exit(6);
        if (x.e != 3 || x.eg != 4 || x.sec != 1) {
            printf("ns suid e %u eg %u\n", x.e, x.eg);
            _exit(7);
        }
        if (launch(D "/nshalf", 0, &x)) _exit(8);
        if (x.e != 5 || x.sec != 0) {
            printf("ns unmapped suid e %u sec %lu\n", x.e, x.sec);
            _exit(9);
        }
        _exit(0);
    }
    int st = 0;
    waitpid(c, &st, 0);
    r = WIFEXITED(st) ? WEXITSTATUS(st) : 50;
    return r ? 10 + r : 0;
}

static void userns(void) {
    rep x;
    char b[64];
    place(D "/nsfcap", 1000, 1000, 0755);
    place(D "/nssuid", 1003, 1004, 06755);
    place(D "/nshalf", 1003, 3000, 06755);
    int r = inNs(nsSet);
    CHECK(r == 0, "ns set %d", r);
    struct vfs_ns_cap_data *v = (void *)b;
    CHECK(getxattr(D "/nsfcap", "security.capability", b, sizeof b) == XATTR_CAPS_SZ_3 &&
              v->magic_etc == (VFS_CAP_REVISION_3 | VFS_CAP_FLAGS_EFFECTIVE) && v->rootid == 1000 && v->data[0].permitted == RAW,
          "v3 %x rootid %u", v->magic_etc, v->rootid);
    CHECK(launch(D "/nsfcap", s2000, &x) == 0 && x.prm == 0 && x.sec == 0, "v3 outside prm %llx", x.prm);
    r = inNs(nsRun);
    CHECK(r == 0, "ns run %d", r);
    // A v3 value written from here names its root id as this namespace does.
    v->magic_etc = VFS_CAP_REVISION_3 | VFS_CAP_FLAGS_EFFECTIVE, v->rootid = 1000;
    CHECK(setxattr(D "/plain2", "security.capability", b, XATTR_CAPS_SZ_3, 0) == 0, "set v3");
    CHECK(getxattr(D "/plain2", "security.capability", b, sizeof b) == XATTR_CAPS_SZ_3 && v->rootid == 1000, "get v3 %u", v->rootid);
    CHECK(removexattr(D "/plain2", "security.capability") == 0, "rm v3");
}

static void nosuid(void) {
    rep x;
    CHECK(mkdir(D "/ns", 0755) == 0 && mount("t", D "/ns", "tmpfs", MS_NOSUID, "mode=755") == 0, "mount nosuid");
    place(D "/ns/suid", 1000, 1000, 04755);
    place(D "/ns/fcap", 0, 0, 0755);
    CHECK(setfcap(D "/ns/fcap", RAW, 0, 1) == 0, "setfcap on tmpfs");
    CHECK(launch(D "/ns/suid", s2000, &x) == 0 && x.e == 2000 && x.sec == 0, "nosuid e %u", x.e);
    CHECK(launch(D "/ns/fcap", s2000, &x) == 0 && x.prm == 0 && x.sec == 0, "nosuid fcap prm %llx", x.prm);
    CHECK(mount(0, D "/ns", 0, MS_REMOUNT | MS_BIND, 0) == 0, "remount suid");
    CHECK(launch(D "/ns/suid", s2000, &x) == 0 && x.e == 1000 && x.sec == 1, "tmpfs suid e %u", x.e);
    CHECK(launch(D "/ns/fcap", s2000, &x) == 0 && x.prm == RAW && x.sec == 1, "tmpfs fcap prm %llx", x.prm);
    umount(D "/ns");
}

static void execat(void) {
    rep x;
    int fd = open(D "/suid", O_PATH);
    CHECK(fd >= 0, "open");
    int p[2];
    pipe(p);
    pid_t c = fork();
    if (c == 0) {
        if (become(2000)) _exit(98);
        dup2(p[1], 1);
        char *argv[] = {"x", "report", 0};
        syscall(SYS_execveat, fd, "", argv, environ, AT_EMPTY_PATH);
        _exit(99);
    }
    close(p[1]);
    int n = 0, r;
    while (n < (int)sizeof x && (r = read(p[0], (char *)&x + n, sizeof x - n)) > 0) n += r;
    close(p[0]);
    waitpid(c, 0, 0);
    CHECK(n == sizeof x && x.e == 1000 && x.sec == 1, "execveat e %u", x.e);
    close(fd);
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "report") == 0) return report();
    int fd = open("/proc/self/exe", O_RDONLY);
    selfLen = readall(fd, self, sizeof self);
    close(fd);
    mkdir(D, 0755);
    place(D "/plain", 0, 0, 0755);
    place(D "/plain2", 0, 0, 0755);
    place(D "/suid", 1000, 1000, 04755);
    place(D "/sgid", 1000, 1000, 02755);
    place(D "/sgidnox", 1000, 1000, 02705);
    place(D "/suidroot", 0, 0, 04755);
    place(D "/fcap", 0, 0, 0755);
    place(D "/fcapnoeff", 0, 0, 0755);
    place(D "/fcapinh", 0, 0, 0755);
    writefile(D "/script", "#!" D "/plain report\n", 0755);
    CHECK(chown(D "/script", 1000, 1000) == 0 && chmod(D "/script", 04755) == 0, "script");
    plain();
    fcaps();
    setid();
    unsafe();
    drops();
    userns();
    nosuid();
    execat();
    DONE();
}
