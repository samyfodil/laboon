// noexecfd.c -- a noexec mount refuses what Linux's path_noexec refuses
// through a descriptor too: execveat(AT_EMPTY_PATH) of an open or O_PATH
// descriptor and execve of its /proc/self/fd link are EACCES, and an
// executable mapping of a file on it, shared or private, is EPERM. A
// remount without noexec lets each through.
#include "t.h"
#include <sched.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>

extern char **environ;

static int mk(const char *p) { return mkdir(p, 0755) == 0 || errno == EEXIST; }

static int copy(const char *from, const char *to) {
    int in = open(from, O_RDONLY), out = open(to, O_CREAT | O_WRONLY | O_TRUNC, 0755);
    char buf[65536];
    int n, ok = in >= 0 && out >= 0;
    while (ok && (n = read(in, buf, sizeof buf)) > 0) ok = write(out, buf, n) == n;
    close(in);
    close(out);
    return ok;
}

// runs is 0 when the exec (by fd with AT_EMPTY_PATH, or by path when path is
// set) runs the program, which exits 42, else the exec's errno.
static int runs(int fd, const char *path) {
    int p[2];
    pipe(p);
    pid_t pid = fork();
    if (pid == 0) {
        close(p[0]);
        char *argv[] = {"prog", "child", 0};
        if (path)
            execve(path, argv, environ);
        else
            syscall(SYS_execveat, fd, "", argv, environ, AT_EMPTY_PATH);
        int e = errno;
        write(p[1], &e, sizeof e);
        _exit(1);
    }
    close(p[1]);
    int e = 0;
    read(p[0], &e, sizeof e);
    close(p[0]);
    int st = 0;
    waitpid(pid, &st, 0);
    return e ? e : WIFEXITED(st) && WEXITSTATUS(st) == 42 ? 0 : -1;
}

// maps is 0 when fd maps with prot and flags, else the errno.
static int maps(int fd, int prot, int flags) {
    void *p = mmap(0, 4096, prot, flags, fd, 0);
    if (p == MAP_FAILED) return errno;
    munmap(p, 4096);
    return 0;
}

static int all(int fd, int pfd, const char *link) {
    return runs(fd, 0) == EACCES && runs(pfd, 0) == EACCES && runs(0, link) == EACCES &&
           maps(fd, PROT_READ | PROT_EXEC, MAP_PRIVATE) == EPERM && maps(fd, PROT_READ | PROT_EXEC, MAP_SHARED) == EPERM &&
           maps(fd, PROT_READ, MAP_PRIVATE) == 0;
}

static int none(int fd, int pfd, const char *link) {
    return runs(fd, 0) == 0 && runs(pfd, 0) == 0 && runs(0, link) == 0 &&
           maps(fd, PROT_READ | PROT_EXEC, MAP_PRIVATE) == 0 && maps(fd, PROT_READ | PROT_EXEC, MAP_SHARED) == 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "child") == 0) return 42;
    setvbuf(stdout, 0, _IONBF, 0);
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(mk("/nx") && mount("none", "/nx", "tmpfs", MS_NOEXEC, 0) == 0, "noexec tmpfs");
    CHECK(copy(argv[0], "/nx/prog"), "copy the program");
    int fd = open("/nx/prog", O_RDONLY | O_CLOEXEC), pfd = open("/nx/prog", O_PATH | O_CLOEXEC);
    CHECK(fd >= 0 && pfd >= 0, "open it");
    char link[64];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    CHECK(all(fd, pfd, link), "noexec refuses: execveat %d, O_PATH %d, link %d, mmap private %d, shared %d, read %d",
          runs(fd, 0), runs(pfd, 0), runs(0, link), maps(fd, PROT_READ | PROT_EXEC, MAP_PRIVATE),
          maps(fd, PROT_READ | PROT_EXEC, MAP_SHARED), maps(fd, PROT_READ, MAP_PRIVATE));
    CHECK(mount("none", "/nx", 0, MS_REMOUNT, 0) == 0, "remount without noexec");
    CHECK(none(fd, pfd, link), "each runs: execveat %d, O_PATH %d, link %d, mmap private %d, shared %d", runs(fd, 0),
          runs(pfd, 0), runs(0, link), maps(fd, PROT_READ | PROT_EXEC, MAP_PRIVATE),
          maps(fd, PROT_READ | PROT_EXEC, MAP_SHARED));
    CHECK(mount("none", "/nx", 0, MS_REMOUNT | MS_NOEXEC, 0) == 0 && all(fd, pfd, link), "noexec again");
    DONE();
}
