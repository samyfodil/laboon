// mapwriter.c -- a mapping of a file made from a description open for
// writing, shared or private, is a writer of the file for as long as it
// lives, after the description is closed, as Linux's VMA holds its file:
// MS_REMOUNT|MS_BIND|MS_RDONLY of the mount it was opened through fails
// EBUSY until the mapping goes. One made from a read-only description holds
// nothing. argv[1] is the directory whose file is mapped, /tmp by default.
#include "t.h"
#include <sched.h>
#include <sys/mman.h>
#include <sys/mount.h>

static const char *M;

static int ro(void) {
    if (mount("none", M, 0, MS_REMOUNT | MS_BIND | MS_RDONLY, 0) != 0) return errno;
    if (mount("none", M, 0, MS_REMOUNT | MS_BIND, 0) != 0) return -1;
    return 0;
}

static char *mapped(int flags, int prot, int shared) {
    char p[256];
    snprintf(p, sizeof p, "%s/f", M);
    int fd = open(p, flags | O_CREAT, 0644);
    if (fd < 0) return MAP_FAILED;
    if (flags != O_RDONLY && ftruncate(fd, 4096) != 0) return MAP_FAILED;
    char *m = mmap(0, 4096, prot, shared ? MAP_SHARED : MAP_PRIVATE, fd, 0);
    close(fd);
    return m;
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    M = argc > 1 ? argv[1] : "/tmp";
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(mount(M, M, 0, MS_BIND, 0) == 0, "a mount of its own");
    CHECK(ro() == 0, "nothing open: %d", ro());

    char *p = mapped(O_RDWR, PROT_READ | PROT_WRITE, 1);
    CHECK(p != MAP_FAILED, "a writable shared mapping");
    CHECK(ro() == EBUSY, "the shared mapping: %d", ro());
    if (p != MAP_FAILED) p[0] = 'w';
    munmap(p, 4096);
    CHECK(ro() == 0, "unmapped: %d", ro());

    p = mapped(O_RDWR, PROT_READ, 0);
    CHECK(p != MAP_FAILED && p[0] == 'w', "a private mapping");
    CHECK(ro() == EBUSY, "the private mapping: %d", ro());
    munmap(p, 4096);
    CHECK(ro() == 0, "unmapped: %d", ro());

    p = mapped(O_RDONLY, PROT_READ, 1);
    CHECK(p != MAP_FAILED && p[0] == 'w' && ro() == 0, "a read-only mapping holds nothing: %d", ro());
    munmap(p, 4096);

    p = mapped(O_RDWR, PROT_READ | PROT_WRITE, 1);
    pid_t pid = fork();
    if (pid == 0) {
        munmap(p, 4096);
        _exit(ro() == EBUSY ? 0 : 1);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the parent's mapping after the child unmapped its copy");
    munmap(p, 4096);
    CHECK(ro() == 0, "unmapped: %d", ro());
    DONE();
}
