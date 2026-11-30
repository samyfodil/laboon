// The anonymous-inode kinds (eventfd, timerfd, signalfd, pidfd, inotify,
// epoll) as Linux reports them through poll and epoll: their exact poll masks,
// level, edge and oneshot triggering, nested epoll, EPOLLEXCLUSIVE's rules,
// and their survival across fork and exec (FD_CLOEXEC). Returns 0 on success,
// else the line number of the failed check.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "eventkinds: line %d errno %d\n", __LINE__, errno); return __LINE__; } } while (0)

static short pollone(int fd, short ev, int ms) {
	struct pollfd p = { .fd = fd, .events = ev };
	if (poll(&p, 1, ms) < 0)
		return -1;
	return p.revents;
}

static int waitone(int ep, int ms, struct epoll_event *out) {
	return epoll_wait(ep, out, 1, ms);
}

static int eventfds(void) {
	int e = eventfd(0, EFD_NONBLOCK | EFD_SEMAPHORE);
	CHECK(e >= 0);
	// An eventfd reports POLLIN and POLLOUT alone, never the RDNORM/WRNORM forms.
	CHECK(pollone(e, POLLIN | POLLOUT | POLLRDNORM | POLLWRNORM, 0) == POLLOUT);
	uint64_t v = 3;
	CHECK(write(e, &v, 8) == 8);
	CHECK(pollone(e, POLLIN | POLLRDNORM, 0) == POLLIN);
	// Semaphore mode: each read takes 1.
	for (int i = 0; i < 3; i++) {
		CHECK(read(e, &v, 8) == 8 && v == 1);
	}
	CHECK(read(e, &v, 8) < 0 && errno == EAGAIN);
	// A read split across two iovecs gets the 8 bytes across both.
	int plain = eventfd(0, EFD_NONBLOCK);
	CHECK(plain >= 0);
	v = 0x0102030405060708ull;
	CHECK(write(plain, &v, 8) == 8);
	unsigned char a[3], b[5];
	struct iovec iov[2] = { { a, 3 }, { b, 5 } };
	CHECK(readv(plain, iov, 2) == 8 && a[0] == 8 && a[2] == 6 && b[0] == 5 && b[4] == 1);
	CHECK(read(plain, &v, 8) < 0 && errno == EAGAIN);
	close(plain);
	unsigned char small[4];
	CHECK(read(e, small, 4) < 0 && errno == EINVAL);
	CHECK(lseek(e, 0, SEEK_CUR) == 0);
	CHECK(pread(e, &v, 8, 0) < 0 && errno == ESPIPE);
	struct stat st;
	CHECK(fstat(e, &st) == 0 && (st.st_mode & S_IFMT) == 0);

	// Level, edge and oneshot.
	int ep = epoll_create1(EPOLL_CLOEXEC);
	CHECK(ep >= 0);
	struct epoll_event ev = { .events = EPOLLIN | EPOLLET, .data.u64 = 7 }, out;
	CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, e, &ev) == 0);
	CHECK(waitone(ep, 0, &out) == 0);
	v = 1;
	CHECK(write(e, &v, 8) == 8);
	CHECK(waitone(ep, 1000, &out) == 1 && out.data.u64 == 7 && out.events == EPOLLIN);
	CHECK(waitone(ep, 0, &out) == 0); // the edge was reported once
	CHECK(write(e, &v, 8) == 8);       // a new write is a new edge, though it was readable
	CHECK(waitone(ep, 0, &out) == 1);
	ev.events = EPOLLIN | EPOLLONESHOT;
	CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, e, &ev) == 0);
	CHECK(waitone(ep, 0, &out) == 1);
	CHECK(waitone(ep, 0, &out) == 0); // disabled until modified
	CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, e, &ev) == 0);
	CHECK(waitone(ep, 0, &out) == 1);
	ev.events = EPOLLIN;
	CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, e, &ev) == 0);
	CHECK(waitone(ep, 0, &out) == 1 && waitone(ep, 0, &out) == 1); // level: every wait
	while (read(e, &v, 8) == 8) {
	}
	CHECK(waitone(ep, 0, &out) == 0);

	// A wait blocked in another thread of control (a child) wakes on a write.
	pid_t c = fork();
	CHECK(c >= 0);
	if (c == 0) {
		v = 5;
		_exit(write(e, &v, 8) == 8 ? 0 : 1);
	}
	CHECK(waitone(ep, 5000, &out) == 1);
	int status;
	CHECK(waitpid(c, &status, 0) == c && WIFEXITED(status) && WEXITSTATUS(status) == 0);
	CHECK(read(e, &v, 8) == 8 && v == 1);

	// EPOLLEXCLUSIVE: only on an add, without oneshot, not on an epoll.
	int e2 = eventfd(0, EFD_NONBLOCK);
	CHECK(e2 >= 0);
	ev.events = EPOLLIN | EPOLLONESHOT | EPOLLEXCLUSIVE;
	CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, e2, &ev) < 0 && errno == EINVAL);
	ev.events = EPOLLIN | EPOLLEXCLUSIVE;
	CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, e2, &ev) == 0);
	CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, e2, &ev) < 0 && errno == EINVAL);
	ev.events = EPOLLIN;
	CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, e2, &ev) < 0 && errno == EINVAL);
	int inner = epoll_create1(0);
	CHECK(inner >= 0);
	ev.events = EPOLLIN | EPOLLEXCLUSIVE;
	CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, inner, &ev) < 0 && errno == EINVAL);

	// Nested: an epoll holding an eventfd is readable in another epoll and in
	// poll exactly while the eventfd is.
	while (read(e, &v, 8) == 8) {
	}
	ev.events = EPOLLIN;
	CHECK(epoll_ctl(inner, EPOLL_CTL_ADD, e, &ev) == 0);
	int outer = epoll_create1(0);
	CHECK(outer >= 0);
	ev.data.u64 = 9;
	CHECK(epoll_ctl(outer, EPOLL_CTL_ADD, inner, &ev) == 0);
	CHECK(waitone(outer, 0, &out) == 0);
	CHECK(pollone(inner, POLLIN, 0) == 0);
	v = 1;
	CHECK(write(e, &v, 8) == 8);
	CHECK(waitone(outer, 1000, &out) == 1 && out.data.u64 == 9);
	CHECK(pollone(inner, POLLIN, 0) == POLLIN);
	CHECK(waitone(inner, 0, &out) == 1);
	CHECK(waitone(outer, 0, &out) == 1); // still level-ready
	CHECK(read(e, &v, 8) == 8);
	close(outer);
	close(inner);
	close(e2);
	close(ep);
	close(e);
	return 0;
}

static int timerfds(void) {
	int t = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
	CHECK(t >= 0);
	CHECK(pollone(t, POLLIN | POLLOUT, 0) == 0); // never writable
	struct timespec now;
	clock_gettime(CLOCK_MONOTONIC, &now);
	struct itimerspec its = { .it_value = now };
	its.it_value.tv_sec += 3600;
	CHECK(timerfd_settime(t, TFD_TIMER_ABSTIME, &its, NULL) == 0);
	uint64_t n;
	CHECK(read(t, &n, 8) < 0 && errno == EAGAIN);
	its.it_value = now;
	its.it_value.tv_nsec += 20000000;
	if (its.it_value.tv_nsec >= 1000000000) {
		its.it_value.tv_sec++;
		its.it_value.tv_nsec -= 1000000000;
	}
	CHECK(timerfd_settime(t, TFD_TIMER_ABSTIME, &its, NULL) == 0);
	int ep = epoll_create1(0);
	struct epoll_event ev = { .events = EPOLLIN | EPOLLET }, out;
	CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, t, &ev) == 0);
	CHECK(waitone(ep, 5000, &out) == 1 && out.events == EPOLLIN);
	CHECK(pollone(t, POLLIN | POLLRDNORM, 0) == POLLIN);
	CHECK(read(t, &n, 8) == 8 && n == 1);
	CHECK(write(t, &n, 8) < 0 && errno == EINVAL);
	CHECK(waitone(ep, 0, &out) == 0);
	// A periodic timer counts every expiry.
	struct itimerspec per = { .it_interval = { 0, 5000000 }, .it_value = { 0, 5000000 } };
	CHECK(timerfd_settime(t, 0, &per, NULL) == 0);
	for (int i = 0; i < 2; i++) {
		CHECK(pollone(t, POLLIN, 5000) == POLLIN);
		CHECK(read(t, &n, 8) == 8 && n >= 1);
	}
	close(ep);
	close(t);
	return 0;
}

static int signalfds(void) {
	sigset_t m;
	sigemptyset(&m);
	sigaddset(&m, SIGUSR1);
	CHECK(sigprocmask(SIG_BLOCK, &m, NULL) == 0);
	int s = signalfd(-1, &m, SFD_NONBLOCK);
	CHECK(s >= 0);
	CHECK(pollone(s, POLLIN, 0) == 0);
	int ep = epoll_create1(0);
	struct epoll_event ev = { .events = EPOLLIN }, out;
	CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, s, &ev) == 0);
	CHECK(waitone(ep, 0, &out) == 0);
	CHECK(kill(getpid(), SIGUSR1) == 0);
	CHECK(waitone(ep, 1000, &out) == 1 && out.events == EPOLLIN);
	CHECK(pollone(s, POLLIN | POLLRDNORM, 0) == POLLIN);
	struct signalfd_siginfo si;
	CHECK(read(s, &si, sizeof si) == sizeof si && si.ssi_signo == SIGUSR1);
	CHECK(waitone(ep, 0, &out) == 0);
	CHECK(pollone(s, POLLIN, 0) == 0);
	// A signal sent while a wait blocks wakes it.
	pid_t me = getpid(), c = fork();
	CHECK(c >= 0);
	if (c == 0) {
		_exit(kill(me, SIGUSR1) == 0 ? 0 : 1);
	}
	CHECK(pollone(s, POLLIN, 5000) == POLLIN);
	int status;
	CHECK(waitpid(c, &status, 0) == c && WEXITSTATUS(status) == 0);
	CHECK(read(s, &si, sizeof si) == sizeof si);
	close(ep);
	close(s);
	CHECK(sigprocmask(SIG_UNBLOCK, &m, NULL) == 0);
	return 0;
}

static int pidfds(void) {
	int r[2];
	CHECK(pipe(r) == 0);
	pid_t c = fork();
	CHECK(c >= 0);
	if (c == 0) {
		char b;
		_exit(read(r[0], &b, 1) == 1 ? 3 : 4);
	}
	int p = syscall(SYS_pidfd_open, c, 0);
	CHECK(p >= 0);
	CHECK(pollone(p, POLLIN, 0) == 0);
	int ep = epoll_create1(0);
	struct epoll_event ev = { .events = EPOLLIN }, out;
	CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, p, &ev) == 0);
	CHECK(waitone(ep, 0, &out) == 0);
	CHECK(write(r[1], "x", 1) == 1);
	CHECK(waitone(ep, 5000, &out) == 1 && (out.events & EPOLLIN));
	CHECK(pollone(p, POLLIN, 0) & POLLIN);
	char b[8];
	CHECK(read(p, b, 8) < 0 && errno == EINVAL);
	CHECK(lseek(p, 0, SEEK_CUR) < 0 && errno == ESPIPE);
	int status;
	CHECK(waitpid(c, &status, 0) == c && WEXITSTATUS(status) == 3);
	close(ep);
	close(p);
	close(r[0]);
	close(r[1]);
	return 0;
}

static int inotifys(void) {
	int in = inotify_init1(IN_NONBLOCK);
	CHECK(in >= 0);
	mkdir("/tmp/ek", 0755);
	CHECK(inotify_add_watch(in, "/tmp/ek", IN_MODIFY | IN_CREATE) >= 0);
	CHECK(pollone(in, POLLIN, 0) == 0);
	int ep = epoll_create1(0);
	struct epoll_event ev = { .events = EPOLLIN | EPOLLET }, out;
	CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, in, &ev) == 0);
	int f = open("/tmp/ek/f", O_CREAT | O_WRONLY | O_TRUNC, 0644);
	CHECK(f >= 0);
	CHECK(waitone(ep, 1000, &out) == 1 && out.events == EPOLLIN);
	CHECK(pollone(in, POLLIN | POLLRDNORM, 0) == (POLLIN | POLLRDNORM));
	// Identical consecutive modifications coalesce into one event.
	CHECK(write(f, "a", 1) == 1);
	CHECK(write(f, "b", 1) == 1);
	int q = -1;
	CHECK(ioctl(in, FIONREAD, &q) == 0);
	char buf[4096];
	ssize_t n = read(in, buf, sizeof buf);
	CHECK(n == q);
	int creates = 0, modifies = 0;
	for (char *p = buf; p < buf + n;) {
		struct inotify_event *e = (struct inotify_event *)p;
		if (e->mask & IN_CREATE)
			creates++;
		if (e->mask & IN_MODIFY)
			modifies++;
		p += sizeof *e + e->len;
	}
	CHECK(creates == 1 && modifies == 1);
	CHECK(pollone(in, POLLIN, 0) == 0);
	CHECK(read(in, buf, sizeof buf) < 0 && errno == EAGAIN);
	close(f);
	unlink("/tmp/ek/f");
	close(ep);
	close(in);
	return 0;
}

// execs checks the kinds across exec: a close-on-exec one is gone in the new
// image, the others stay and keep working.
// What every file supports works on these kinds as on Linux: signalfd's
// re-mask, the /proc/self/fd link, and locks on the one anon inode they share.
static int fdops(void) {
	sigset_t m;
	sigemptyset(&m);
	sigaddset(&m, SIGUSR1);
	CHECK(sigprocmask(SIG_BLOCK, &m, NULL) == 0);
	int s = signalfd(-1, &m, SFD_NONBLOCK);
	CHECK(s >= 0);
	sigaddset(&m, SIGUSR2);
	CHECK(sigprocmask(SIG_BLOCK, &m, NULL) == 0);
	CHECK(signalfd(s, &m, 0) == s);
	int e = eventfd(0, EFD_NONBLOCK);
	CHECK(e >= 0);
	errno = 0;
	CHECK(signalfd(e, &m, 0) == -1 && errno == EINVAL);
	CHECK(kill(getpid(), SIGUSR2) == 0);
	struct signalfd_siginfo si;
	CHECK(read(s, &si, sizeof si) == sizeof si && si.ssi_signo == SIGUSR2);
	CHECK(sigprocmask(SIG_UNBLOCK, &m, NULL) == 0);
	int t = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
	CHECK(t >= 0);
	int fds[] = { e, t, s };
	const char *names[] = { "anon_inode:[eventfd]", "anon_inode:[timerfd]", "anon_inode:[signalfd]" };
	for (int i = 0; i < 3; i++) {
		char p[64], b[64];
		snprintf(p, sizeof p, "/proc/self/fd/%d", fds[i]);
		ssize_t n = readlink(p, b, sizeof b - 1);
		CHECK(n > 0);
		b[n] = 0;
		CHECK(strcmp(b, names[i]) == 0);
	}
	CHECK(flock(e, LOCK_EX | LOCK_NB) == 0);
	errno = 0;
	CHECK(flock(t, LOCK_SH | LOCK_NB) == -1 && errno == EWOULDBLOCK);
	CHECK(flock(e, LOCK_UN) == 0);
	CHECK(flock(t, LOCK_SH | LOCK_NB) == 0);
	CHECK(flock(t, LOCK_UN) == 0);
	struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
	CHECK(fcntl(e, F_SETLK, &fl) == 0);
	fl.l_type = F_UNLCK;
	CHECK(fcntl(e, F_SETLK, &fl) == 0);
	close(t);
	close(e);
	close(s);
	return 0;
}

// A kind with only ->read or ->write (signalfd, timerfd and inotify reads,
// eventfd writes) takes a vector one buffer at a time, as Linux's
// do_loop_readv_writev does; an eventfd read takes it whole.
static int vectors(void) {
	int e = eventfd(0, EFD_NONBLOCK);
	CHECK(e >= 0);
	uint64_t a = 1, c = 2, v = 0;
	struct iovec w2[2] = { { &a, 8 }, { &c, 8 } };
	CHECK(writev(e, w2, 2) == 16);
	uint32_t h[2] = { 1, 0 };
	struct iovec hw[2] = { { &h[0], 4 }, { &h[1], 4 } };
	errno = 0;
	CHECK(writev(e, hw, 2) == -1 && errno == EINVAL);
	struct iovec hr[2] = { { &h[0], 4 }, { &h[1], 4 } };
	CHECK(readv(e, hr, 2) == 8);
	memcpy(&v, h, 8);
	CHECK(v == 3);
	int t = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
	CHECK(t >= 0);
	struct itimerspec it = { .it_value = { 0, 1000 } };
	CHECK(timerfd_settime(t, 0, &it, NULL) == 0);
	CHECK(pollone(t, POLLIN, 5000) == POLLIN);
	errno = 0;
	CHECK(readv(t, hr, 2) == -1 && errno == EINVAL);
	CHECK(read(t, &v, 8) == 8 && v == 1);
	sigset_t m;
	sigemptyset(&m);
	sigaddset(&m, SIGUSR1);
	CHECK(sigprocmask(SIG_BLOCK, &m, NULL) == 0);
	int s = signalfd(-1, &m, SFD_NONBLOCK);
	CHECK(s >= 0);
	CHECK(kill(getpid(), SIGUSR1) == 0);
	char b[256];
	struct iovec s2[2] = { { b, 64 }, { b + 64, 64 } };
	errno = 0;
	CHECK(readv(s, s2, 2) == -1 && errno == EINVAL);
	struct signalfd_siginfo si;
	CHECK(read(s, &si, sizeof si) == sizeof si);
	CHECK(sigprocmask(SIG_UNBLOCK, &m, NULL) == 0);
	int in = inotify_init1(IN_NONBLOCK);
	CHECK(in >= 0);
	CHECK(mkdir("/tmp/ekvec", 0700) == 0 || errno == EEXIST);
	CHECK(inotify_add_watch(in, "/tmp/ekvec", IN_CREATE) >= 0);
	int f = open("/tmp/ekvec/x", O_CREAT | O_WRONLY, 0600);
	CHECK(f >= 0);
	close(f);
	struct iovec i2[2] = { { b, 16 }, { b + 16, 200 } };
	errno = 0;
	CHECK(readv(in, i2, 2) == -1 && errno == EINVAL);
	struct iovec i3[2] = { { b, 200 }, { b + 200, 50 } };
	CHECK(readv(in, i3, 2) == 32);
	errno = 0;
	CHECK(write(in, b, 1) == -1 && errno == EBADF); // opened for reading only
	errno = 0;
	CHECK(writev(in, i3, 2) == -1 && errno == EBADF);
	errno = 0;
	CHECK(pwrite(in, b, 1, 0) == -1 && errno == ESPIPE);
	errno = 0;
	CHECK(write(t, b, 8) == -1 && errno == EINVAL); // opened read-write, with no write
	errno = 0;
	CHECK(write(s, b, 8) == -1 && errno == EINVAL);
	unlink("/tmp/ekvec/x");
	rmdir("/tmp/ekvec");
	close(in);
	close(s);
	close(t);
	close(e);
	return 0;
}

static int execs(const char *self) {
	int keep = eventfd(0, EFD_NONBLOCK), gone = eventfd(0, EFD_CLOEXEC);
	int tk = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC);
	int ep = epoll_create1(0);
	CHECK(keep >= 0 && gone >= 0 && tk >= 0 && ep >= 0);
	struct epoll_event ev = { .events = EPOLLIN }, out;
	CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, keep, &ev) == 0);
	pid_t c = fork();
	CHECK(c >= 0);
	if (c == 0) {
		char a[16], b[16], t[16], e[16];
		snprintf(a, sizeof a, "%d", keep);
		snprintf(b, sizeof b, "%d", gone);
		snprintf(t, sizeof t, "%d", tk);
		snprintf(e, sizeof e, "%d", ep);
		execl(self, self, "child", a, b, t, e, (char *)NULL);
		_exit(100);
	}
	int status;
	CHECK(waitpid(c, &status, 0) == c && WIFEXITED(status));
	CHECK(WEXITSTATUS(status) == 0);
	CHECK(waitone(ep, 0, &out) == 1);
	uint64_t v;
	CHECK(read(keep, &v, 8) == 8 && v == 42);
	close(keep);
	close(gone);
	close(tk);
	close(ep);
	return 0;
}

static int child(char **argv) {
	int keep = atoi(argv[2]), gone = atoi(argv[3]), tk = atoi(argv[4]), ep = atoi(argv[5]);
	if (fcntl(gone, F_GETFD) != -1 || errno != EBADF)
		return 10;
	if (fcntl(tk, F_GETFD) != -1 || errno != EBADF)
		return 11;
	if (fcntl(keep, F_GETFD) != 0)
		return 12;
	struct epoll_event out;
	if (epoll_wait(ep, &out, 1, 0) != 0) // the inherited epoll still watches keep
		return 13;
	uint64_t v = 42;
	if (write(keep, &v, 8) != 8)
		return 14;
	if (epoll_wait(ep, &out, 1, 1000) != 1)
		return 15;
	return 0;
}

// Epolls holding epolls: an inner epoll stops being readable the moment its
// last ready file is drained, also after an outer one reported it (level);
// chains nest at most five epolls deep and never in a loop.
static int epolls(void) {
	int e = eventfd(0, EFD_NONBLOCK), inner = epoll_create1(0), outer = epoll_create1(0);
	CHECK(e >= 0 && inner >= 0 && outer >= 0);
	struct epoll_event ev = {.events = EPOLLIN}, out;
	CHECK(epoll_ctl(inner, EPOLL_CTL_ADD, e, &ev) == 0 && epoll_ctl(outer, EPOLL_CTL_ADD, inner, &ev) == 0);
	uint64_t v = 1;
	CHECK(write(e, &v, 8) == 8);
	CHECK(waitone(outer, 0, &out) == 1 && pollone(inner, POLLIN, 0) == POLLIN);
	CHECK(read(e, &v, 8) == 8);
	CHECK(pollone(inner, POLLIN, 0) == 0);
	CHECK(waitone(outer, 0, &out) == 0 && pollone(outer, POLLIN, 0) == 0);
	CHECK(write(e, &v, 8) == 8);
	CHECK(pollone(outer, POLLIN, 0) == POLLIN && waitone(outer, 0, &out) == 1);
	CHECK(epoll_ctl(inner, EPOLL_CTL_ADD, inner, &ev) < 0 && errno == EINVAL);
	CHECK(epoll_ctl(inner, EPOLL_CTL_ADD, outer, &ev) < 0 && errno == ELOOP);
	close(outer);
	close(inner);
	close(e);

	CHECK(epoll_create1(1) < 0 && errno == EINVAL);
	int c[8];
	for (int i = 0; i < 8; i++)
		CHECK((c[i] = epoll_create1(0)) >= 0);
	for (int i = 0; i < 4; i++)
		CHECK(epoll_ctl(c[i], EPOLL_CTL_ADD, c[i + 1], &ev) == 0);
	CHECK(epoll_ctl(c[4], EPOLL_CTL_ADD, c[5], &ev) < 0 && errno == ELOOP);
	CHECK(epoll_ctl(c[5], EPOLL_CTL_ADD, c[0], &ev) < 0 && errno == ELOOP);
	CHECK(epoll_ctl(c[6], EPOLL_CTL_ADD, c[7], &ev) == 0 && epoll_ctl(c[5], EPOLL_CTL_ADD, c[6], &ev) == 0);
	CHECK(epoll_ctl(c[4], EPOLL_CTL_ADD, c[6], &ev) < 0 && errno == ELOOP);
	CHECK(epoll_ctl(c[3], EPOLL_CTL_ADD, c[6], &ev) < 0 && errno == ELOOP);
	CHECK(epoll_ctl(c[2], EPOLL_CTL_ADD, c[6], &ev) == 0);
	for (int i = 0; i < 8; i++)
		close(c[i]);
	return 0;
}

int main(int argc, char **argv) {
	if (argc > 5 && strcmp(argv[1], "child") == 0)
		return child(argv);
	int r;
	if ((r = eventfds()) || (r = timerfds()) || (r = signalfds()) || (r = pidfds()) || (r = inotifys()) || (r = fdops()) || (r = vectors()) || (r = epolls()))
		return r;
	if ((r = execs("/proc/self/exe")))
		return r;
	puts("eventkinds OK");
	return 0;
}
