// execfn.c -- AT_EXECFN names the filename the exec was given (the kernel's
// bprm->filename), not argv[0]: the path as passed, unresolved;
// /dev/fd/<n>/<path> or /dev/fd/<n> for an execveat from a descriptor; a #!
// script's own path. Its string lies above the environment's, as the kernel
// copies it first. Forked children exec; then the process execs itself in
// place, which reports.
// libc: musl
#include "t.h"
#include <libgen.h>
#include <sys/auxv.h>
#include <sys/stat.h>

extern char **environ;

static int check(const char *want) {
    const char *got = (const char *)getauxval(AT_EXECFN);
    if (!got || strcmp(got, want)) {
        printf("FAIL execfn %s want %s\n", got ? got : "(none)", want);
        return 1;
    }
    for (char **e = environ; *e; e++)
        if (got < *e) {
            printf("FAIL execfn %p below an environment string %p\n", (void *)got, (void *)*e);
            return 1;
        }
    return 0;
}

static char self[4096];

// child forks and runs exec in the child, which must start the program in
// "child" mode checking for want.
static void child(const char *what, int (*exec)(const char *want, char **argv), const char *want) {
    char *argv[] = {"zero", "child", (char *)want, 0};
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        exec(want, argv);
        printf("FAIL %s: exec errno %d\n", what, errno);
        fflush(stdout);
        _exit(127);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "%s: status %#x", what, st);
}

static int byPath(const char *want, char **argv) { return execve(want, argv, environ); }

static int dirfd_, selffd;
static char base[256];

static int byDirfd(const char *want, char **argv) {
    return syscall(SYS_execveat, dirfd_, base, argv, environ, 0);
}

static int byFd(const char *want, char **argv) {
    return syscall(SYS_execveat, selffd, "", argv, environ, AT_EMPTY_PATH);
}

static int byScript(const char *want, char **argv) {
    char *sargv[] = {"script-zero", 0};
    return execve(want, sargv, environ);
}

int main(int argc, char **argv) {
    if (argc >= 3 && (!strcmp(argv[1], "child") || !strcmp(argv[1], "scr")))
        return check(argv[2]);
    if (argc >= 4 && !strcmp(argv[1], "final")) {
        fails = atoi(argv[3]) + check(argv[2]);
        DONE();
    }
    printf("initial execfn=%s\n", (const char *)getauxval(AT_EXECFN));
    int n = readlink("/proc/self/exe", self, sizeof self - 1);
    CHECK(n > 0, "readlink /proc/self/exe");
    if (n <= 0)
        DONE();
    self[n] = 0;

    child("absolute", byPath, self);

    char dir[4096];
    strcpy(dir, self);
    strcpy(dir, dirname(dir));
    char tmp[4096];
    strcpy(tmp, self);
    snprintf(base, sizeof base, "%s", basename(tmp));
    char rel[512];
    snprintf(rel, sizeof rel, "./%s", base);
    CHECK(chdir(dir) == 0, "chdir %s", dir);
    child("relative", byPath, rel);

    dirfd_ = open(dir, O_RDONLY | O_DIRECTORY);
    CHECK(dirfd_ >= 0, "open %s", dir);
    char want[512];
    snprintf(want, sizeof want, "/dev/fd/%d/%s", dirfd_, base);
    child("execveat dirfd", byDirfd, want);

    selffd = open(self, O_RDONLY);
    CHECK(selffd >= 0, "open self");
    snprintf(want, sizeof want, "/dev/fd/%d", selffd);
    child("execveat AT_EMPTY_PATH", byFd, want);

    unlink("/tmp/execfn-link");
    CHECK(symlink(self, "/tmp/execfn-link") == 0, "symlink");
    child("symlink", byPath, "/tmp/execfn-link");

    char script[4200];
    snprintf(script, sizeof script, "#!%s scr\n", self);
    writefile("/tmp/execfn.sh", script, 0755);
    child("script", byScript, "/tmp/execfn.sh");

    char nfails[16];
    snprintf(nfails, sizeof nfails, "%d", fails);
    char *fargv[] = {"zero", "final", self, nfails, 0};
    fflush(stdout);
    execve(self, fargv, environ);
    CHECK(0, "exec in place");
    DONE();
}
