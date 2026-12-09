// tfdcancel.c -- TFD_TIMER_CANCEL_ON_SET: an absolute CLOCK_REALTIME timerfd
// armed with it is canceled when the clock is set (fs/timerfd.c): it turns
// readable, a read reports ECANCELED once, and an arming reports it if no read
// has; a disarmed setting with the flags is canceled too, and no other timer
// is. Run with "wait", it arms them, says "armed" and waits for a set of the
// clock, which only privilege can make.
#include "t.h"
#include <poll.h>
#include <sys/epoll.h>
#include <sys/timerfd.h>

#define ABS TFD_TIMER_ABSTIME
#define CANCEL TFD_TIMER_CANCEL_ON_SET

static int tfd(int clock, int flags, time_t at) {
    int fd = timerfd_create(clock, TFD_NONBLOCK);
    CHECK(fd >= 0, "timerfd_create");
    struct itimerspec v = {{0, 0}, {at, 0}};
    CHECK(timerfd_settime(fd, flags, &v, 0) == 0, "settime flags %#x", flags);
    return fd;
}

static int rd(int fd) {
    unsigned long long n;
    errno = 0;
    return read(fd, &n, sizeof n) < 0 ? errno : 0;
}

int main(int argc, char **argv) {
    time_t never = time(0) + 1000000;
    int on = tfd(CLOCK_REALTIME, ABS | CANCEL, never);
    CHECK(rd(on) == EAGAIN, "read before a set: %d", rd(on));
    struct itimerspec v = {{0, 0}, {never, 0}};
    CHECK(timerfd_settime(on, ABS | CANCEL | 4, &v, 0) < 0 && errno == EINVAL, "unknown flag");
    if (argc < 2 || strcmp(argv[1], "wait"))
        DONE();

    int blocking = tfd(CLOCK_REALTIME, ABS | CANCEL, never);
    fcntl(blocking, F_SETFL, 0);
    int arming = tfd(CLOCK_REALTIME, ABS | CANCEL, never);
    int disarmed = tfd(CLOCK_REALTIME, ABS | CANCEL, 0);
    int mono = tfd(CLOCK_MONOTONIC, ABS | CANCEL, never);
    int plain = tfd(CLOCK_REALTIME, ABS, never);
    int rel = tfd(CLOCK_REALTIME, CANCEL, 1000000);
    int ep = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLIN, .data.fd = on};
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, on, &ev) == 0, "epoll_ctl");
    printf("armed\n");
    fflush(stdout);

    struct pollfd pf = {blocking, POLLIN, 0};
    CHECK(poll(&pf, 1, -1) == 1 && pf.revents == POLLIN, "poll %#x", pf.revents);
    CHECK(rd(blocking) == ECANCELED, "blocking read %d", errno);
    fcntl(blocking, F_SETFL, O_NONBLOCK);
    CHECK(rd(blocking) == EAGAIN, "read after the cancel %d", errno);
    CHECK(timerfd_settime(blocking, ABS | CANCEL, &v, 0) == 0, "settime after the cancel");

    CHECK(epoll_wait(ep, &ev, 1, 0) == 1 && ev.data.fd == on, "epoll");
    CHECK(rd(on) == ECANCELED, "read %d", errno);

    struct itimerspec old;
    errno = 0;
    CHECK(timerfd_settime(arming, ABS | CANCEL, &v, &old) < 0 && errno == ECANCELED, "arming");
    CHECK(rd(arming) == EAGAIN, "read after an arming reported it: %d", errno);

    CHECK(rd(disarmed) == ECANCELED, "disarmed %d", errno);
    CHECK(rd(mono) == EAGAIN, "monotonic %d", errno);
    CHECK(rd(plain) == EAGAIN, "no CANCEL_ON_SET %d", errno);
    CHECK(rd(rel) == EAGAIN, "relative %d", errno);
    DONE();
}
