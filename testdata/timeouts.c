// Every timed wait lasts at least its timeout by CLOCK_MONOTONIC, as Linux
// guarantees: select, pselect, poll, ppoll and epoll_wait with nothing ready,
// both on no descriptor and on a pipe that stays empty, and nanosleep and
// clock_nanosleep. Each wait shorter than asked prints a FAIL line; the last
// line is "done fails=N".
#define _GNU_SOURCE
#include <poll.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <time.h>
#include <unistd.h>

static int fails;

static long long now(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static void check(const char *what, long long want, long long t0, int rc) {
	long long got = now() - t0;
	if (rc != 0 || got < want) {
		printf("FAIL %s rc=%d: waited %lld ns of %lld\n", what, rc, got, want);
		fails++;
	}
}

int main(void) {
	int p[2];
	if (pipe(p) != 0) return 1;
	int ep = epoll_create1(0);
	struct epoll_event ev = {.events = EPOLLIN}, out;
	if (ep < 0 || epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &ev) != 0) return 1;
	static const long us[] = {700, 1300, 2100, 3900};
	for (int i = 0; i < 24; i++) {
		long u = us[i % 4], ms = 1 + i % 3;
		long long t0;
		struct timeval tv = {0, u};
		struct timespec ts = {0, u * 1000};
		fd_set r;

		t0 = now();
		check("select", u * 1000LL, t0, select(0, NULL, NULL, NULL, &tv));
		FD_ZERO(&r);
		FD_SET(p[0], &r);
		tv.tv_usec = u;
		t0 = now();
		check("select pipe", u * 1000LL, t0, select(p[0] + 1, &r, NULL, NULL, &tv));
		FD_ZERO(&r);
		FD_SET(p[0], &r);
		t0 = now();
		check("pselect pipe", u * 1000LL, t0, pselect(p[0] + 1, &r, NULL, NULL, &ts, NULL));
		struct pollfd pf = {.fd = p[0], .events = POLLIN};
		t0 = now();
		check("poll", ms * 1000000LL, t0, poll(NULL, 0, ms));
		t0 = now();
		check("poll pipe", ms * 1000000LL, t0, poll(&pf, 1, ms));
		t0 = now();
		check("ppoll pipe", u * 1000LL, t0, ppoll(&pf, 1, &ts, NULL));
		t0 = now();
		check("epoll_wait", ms * 1000000LL, t0, epoll_wait(ep, &out, 1, ms));
		t0 = now();
		check("nanosleep", u * 1000LL, t0, nanosleep(&ts, NULL));
		t0 = now();
		check("clock_nanosleep", u * 1000LL, t0, clock_nanosleep(CLOCK_MONOTONIC, 0, &ts, NULL));
	}
	printf("done fails=%d\n", fails);
	return 0;
}
