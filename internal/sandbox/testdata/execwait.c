// execwait.c -- an exec from one thread while others wait on close-on-exec
// descriptors (an epoll instance and a pipe): the waiters end with the old
// image inside their waits, as Linux's de_thread ends them before it closes
// close-on-exec descriptors. A waiter that saw its descriptor closed under it
// returns from the wait and prints WOKE before the new image starts.
#include "t.h"
#include <pthread.h>
#include <sys/epoll.h>

static int ep, rd, ready[2];

static void up(void) {
    char c = 1;
    CHECK(write(ready[1], &c, 1) == 1, "ready: %d", errno);
}

static void *epwaiter(void *a) {
    struct epoll_event ev;
    up();
    int n = epoll_wait(ep, &ev, 1, -1);
    printf("WOKE epoll_wait=%d errno=%d\n", n, errno);
    fflush(stdout);
    for (;;) pause();
}

static void *rdwaiter(void *a) {
    char c;
    up();
    ssize_t n = read(rd, &c, 1);
    printf("WOKE read=%zd errno=%d\n", n, errno);
    fflush(stdout);
    for (;;) pause();
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IOLBF, 0);
    if (argc > 1 && !strcmp(argv[1], "after")) {
        DONE();
    }
    int p[2];
    CHECK(pipe2(p, O_CLOEXEC) == 0, "pipe2: %d", errno);
    rd = p[0];
    ep = epoll_create1(EPOLL_CLOEXEC);
    CHECK(ep >= 0, "epoll_create1: %d", errno);
    struct epoll_event ev = {.events = EPOLLIN, .data.fd = rd};
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, rd, &ev) == 0, "epoll_ctl: %d", errno);
    CHECK(pipe2(ready, O_CLOEXEC) == 0, "pipe2: %d", errno);
    pthread_t t[2];
    CHECK(pthread_create(&t[0], 0, epwaiter, 0) == 0, "pthread_create");
    CHECK(pthread_create(&t[1], 0, rdwaiter, 0) == 0, "pthread_create");
    char c[2];
    for (int got = 0; got < 2;) {
        ssize_t n = read(ready[0], c, 2 - got);
        CHECK(n > 0, "ready read: %d", errno);
        got += n;
    }
    execl(argv[0], argv[0], "after", (char *)0);
    printf("exec failed %d\n", errno);
    return 9;
}
