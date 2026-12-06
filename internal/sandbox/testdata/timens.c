// timens.c -- setns into a time namespace is EUSERS for a multithreaded
// process, as Linux's timens_install, through a namespace file or a pidfd,
// and succeeds for a single-threaded one.
#include "t.h"
#include <pthread.h>
#include <sched.h>

#ifndef CLONE_NEWTIME
#define CLONE_NEWTIME 0x80
#endif

static int pipefd[2];

static void *wait_pipe(void *arg) {
    char c;
    read(pipefd[0], &c, 1);
    return arg;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    int fd = open("/proc/self/ns/time", O_RDONLY | O_CLOEXEC);
    int pidfd = syscall(SYS_pidfd_open, getpid(), 0);
    CHECK(fd >= 0 && pidfd >= 0, "open the time namespace and a pidfd");
    CHECK(setns(fd, CLONE_NEWTIME) == 0, "single-threaded setns");
    pipe(pipefd);
    pthread_t t;
    CHECK(pthread_create(&t, 0, wait_pipe, 0) == 0, "start a thread");
    CHECK(setns(fd, CLONE_NEWTIME) < 0 && errno == EUSERS, "multithreaded setns is EUSERS");
    CHECK(setns(fd, 0) < 0 && errno == EUSERS, "with nstype 0 too");
    CHECK(setns(pidfd, CLONE_NEWTIME) < 0 && errno == EUSERS, "through a pidfd");
    write(pipefd[1], "x", 1);
    pthread_join(t, 0);
    DONE();
}
