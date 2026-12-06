// setnsbad.c -- setns joins only through a namespace file of the kind it
// names, or a pidfd with the kinds named; any other descriptor, or a
// namespace file of another kind, is EINVAL and leaves the caller where it was.
#include "t.h"
#include <sched.h>
#include <sys/stat.h>

#ifndef CLONE_NEWTIME
#define CLONE_NEWTIME 0x80
#endif

static ino_t ino(const char *p) {
    struct stat st;
    return stat(p, &st) == 0 ? st.st_ino : 0;
}

static int einval(int fd, int nstype) {
    errno = 0;
    return syscall(SYS_setns, fd, nstype) == -1 && errno == EINVAL;
}

int main(void) {
    ino_t net = ino("/proc/self/ns/net"), uts = ino("/proc/self/ns/uts");
    CHECK(net != 0 && uts != 0, "namespace files");
    int dir = open("/", O_RDONLY | O_DIRECTORY);
    int reg = open("/setnsbad", O_RDONLY);
    int nfd = open("/proc/self/ns/net", O_RDONLY);
    int ufd = open("/proc/self/ns/uts", O_RDONLY);
    int pfd = syscall(SYS_pidfd_open, getpid(), 0);
    CHECK(dir >= 0 && reg >= 0 && nfd >= 0 && ufd >= 0 && pfd >= 0, "open");
    CHECK(einval(dir, CLONE_NEWNET), "a directory with CLONE_NEWNET");
    CHECK(einval(dir, 0), "a directory with 0");
    CHECK(einval(reg, CLONE_NEWNET), "a regular file with CLONE_NEWNET");
    CHECK(einval(reg, CLONE_NEWNS), "a regular file with CLONE_NEWNS");
    CHECK(einval(ufd, CLONE_NEWNET), "a uts namespace file with CLONE_NEWNET");
    CHECK(einval(nfd, CLONE_NEWUTS), "a net namespace file with CLONE_NEWUTS");
    CHECK(einval(nfd, 1), "an unknown nstype");
    CHECK(einval(pfd, 0), "a pidfd with 0");
    CHECK(einval(pfd, 1), "a pidfd with an unknown nstype");
    CHECK(ino("/proc/self/ns/net") == net && ino("/proc/self/ns/uts") == uts, "a refused setns leaves the caller where it was");
    CHECK(syscall(SYS_setns, nfd, CLONE_NEWNET) == 0, "a net namespace file with CLONE_NEWNET");
    CHECK(syscall(SYS_setns, nfd, 0) == 0, "a net namespace file with 0");
    CHECK(syscall(SYS_setns, ufd, CLONE_NEWUTS) == 0, "a uts namespace file with CLONE_NEWUTS");
    CHECK(syscall(SYS_setns, pfd, CLONE_NEWNET) == 0, "a pidfd with CLONE_NEWNET");
    CHECK(ino("/proc/self/ns/net") == net, "joining its own namespaces keeps the caller there");
    printf("SETNSBAD-%s\n", fails ? "FAILED" : "OK");
    DONE();
}
