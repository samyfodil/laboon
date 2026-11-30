// kindio: pipes, a FIFO, unix sockets of each type and a loopback UDP socket
// in one epoll set, filled by a forked child, one of them a pipe passed back
// with SCM_RIGHTS. Each kind reports its readiness through epoll, poll and
// select, its queued bytes through FIONREAD, and no file offset, flush or
// filesystem of a regular file.
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf(" (errno %d)\n", errno); } } while (0)

enum { PIPE, FIFO, STREAM, DGRAM, SEQ, UDP, PASSED, N };
static const char *names[N] = {"pipe", "fifo", "stream", "dgram", "seqpacket", "udp", "passed"};

static int sendfd(int s, int fd) {
	char c = 'r';
	struct iovec iov = {&c, 1};
	char cbuf[CMSG_SPACE(sizeof(int))];
	memset(cbuf, 0, sizeof cbuf);
	struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = cbuf, .msg_controllen = sizeof cbuf};
	struct cmsghdr *h = CMSG_FIRSTHDR(&m);
	h->cmsg_level = SOL_SOCKET;
	h->cmsg_type = SCM_RIGHTS;
	h->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(h), &fd, sizeof fd);
	return sendmsg(s, &m, 0) == 1 ? 0 : -1;
}

static int recvfd(int s) {
	char c;
	struct iovec iov = {&c, 1};
	char cbuf[CMSG_SPACE(sizeof(int))];
	struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = cbuf, .msg_controllen = sizeof cbuf};
	if (recvmsg(s, &m, 0) != 1)
		return -1;
	struct cmsghdr *h = CMSG_FIRSTHDR(&m);
	if (!h || h->cmsg_type != SCM_RIGHTS)
		return -1;
	int fd;
	memcpy(&fd, CMSG_DATA(h), sizeof fd);
	return fd;
}

int main(void) {
	int fd[N], peer[N];
	int p[2];
	CHECK(pipe(p) == 0, "pipe");
	fd[PIPE] = p[0], peer[PIPE] = p[1];

	char fifo[64];
	snprintf(fifo, sizeof fifo, "/tmp/kindio.%d", getpid());
	unlink(fifo);
	CHECK(mkfifo(fifo, 0600) == 0, "mkfifo");
	fd[FIFO] = open(fifo, O_RDONLY | O_NONBLOCK);
	peer[FIFO] = open(fifo, O_WRONLY);
	CHECK(fd[FIFO] >= 0 && peer[FIFO] >= 0, "fifo open");

	int sv[2];
	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "stream");
	fd[STREAM] = sv[0], peer[STREAM] = sv[1];
	CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0, "dgram");
	fd[DGRAM] = sv[0], peer[DGRAM] = sv[1];
	CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) == 0, "seqpacket");
	fd[SEQ] = sv[0], peer[SEQ] = sv[1];

	struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	socklen_t al = sizeof a;
	fd[UDP] = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(bind(fd[UDP], (void *)&a, sizeof a) == 0 && getsockname(fd[UDP], (void *)&a, &al) == 0, "udp bind");
	peer[UDP] = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(connect(peer[UDP], (void *)&a, sizeof a) == 0, "udp connect");

	int ep = epoll_create1(0);
	for (int i = 0; i < PASSED; i++) {
		struct epoll_event e = {.events = EPOLLIN, .data.u32 = i};
		CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, fd[i], &e) == 0, "add %s", names[i]);
	}
	struct epoll_event out[N];
	CHECK(epoll_wait(ep, out, N, 0) == 0, "nothing ready before the child writes");

	pid_t c = fork();
	if (c == 0) {
		int q[2];
		if (pipe(q) != 0 || sendfd(peer[STREAM], q[0]) != 0)
			_exit(2);
		for (int i = 0; i < PASSED; i++) {
			char m[16];
			int n = snprintf(m, sizeof m, "%s!", names[i]);
			if (write(peer[i], m, n) != n)
				_exit(3);
		}
		if (write(q[1], "passed!", 7) != 7)
			_exit(4);
		_exit(0);
	}
	int st;
	CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0, "child status %x", st);

	char r;
	fd[PASSED] = recvfd(fd[STREAM]);
	CHECK(fd[PASSED] >= 0, "SCM_RIGHTS pipe");
	struct epoll_event e = {.events = EPOLLIN, .data.u32 = PASSED};
	CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, fd[PASSED], &e) == 0, "add passed");

	unsigned seen = 0;
	for (int tries = 0; seen != (1u << N) - 1 && tries < 50; tries++) {
		int n = epoll_wait(ep, out, N, 1000);
		for (int i = 0; i < n; i++)
			if (out[i].events & EPOLLIN)
				seen |= 1u << out[i].data.u32;
	}
	CHECK(seen == (1u << N) - 1, "epoll readiness %x", seen);

	struct pollfd pf[N];
	fd_set rs;
	FD_ZERO(&rs);
	int maxfd = 0;
	for (int i = 0; i < N; i++) {
		pf[i] = (struct pollfd){.fd = fd[i], .events = POLLIN};
		FD_SET(fd[i], &rs);
		if (fd[i] > maxfd)
			maxfd = fd[i];
	}
	CHECK(poll(pf, N, 0) == N, "poll");
	for (int i = 0; i < N; i++)
		CHECK(pf[i].revents & POLLIN, "poll %s %x", names[i], pf[i].revents);
	struct timeval tv = {0};
	CHECK(select(maxfd + 1, &rs, 0, 0, &tv) == N, "select");

	for (int i = 0; i < N; i++) {
		char want[16], got[32];
		int n = snprintf(want, sizeof want, "%s!", names[i]);
		int q = -1;
		CHECK(ioctl(fd[i], FIONREAD, &q) == 0 && q == n, "FIONREAD %s %d", names[i], q);
		errno = 0;
		CHECK(lseek(fd[i], 0, SEEK_CUR) < 0 && errno == ESPIPE, "lseek %s", names[i]);
		errno = 0;
		CHECK(pread(fd[i], got, 1, 0) < 0 && errno == ESPIPE, "pread %s", names[i]);
		errno = 0;
		CHECK(fsync(fd[i]) < 0 && errno == EINVAL, "fsync %s", names[i]);
		struct statfs sf;
		long magic = i == PIPE || i == PASSED ? 0x50495045 : i == FIFO ? 0 : 0x534f434b;
		CHECK(fstatfs(fd[i], &sf) == 0 && (magic == 0 || sf.f_type == magic), "fstatfs %s %lx", names[i], (long)sf.f_type);
		struct stat s;
		mode_t kind = i == PIPE || i == PASSED || i == FIFO ? S_IFIFO : S_IFSOCK;
		CHECK(fstat(fd[i], &s) == 0 && (s.st_mode & S_IFMT) == kind, "fstat %s %o", names[i], s.st_mode);
		struct iovec v[2] = {{got, 2}, {got + 2, sizeof got - 2}};
		ssize_t m = readv(fd[i], v, 2);
		CHECK(m == n && memcmp(got, want, n) == 0, "readv %s %zd", names[i], m);
	}

	static const int queued[] = {STREAM, DGRAM, SEQ, UDP};
	for (int k = 0; k < 4; k++) {
		int i = queued[k];
		CHECK(write(peer[i], "ab", 2) == 2 && write(peer[i], "cde", 3) == 3, "two writes %s", names[i]);
		struct pollfd w = {.fd = fd[i], .events = POLLIN};
		CHECK(poll(&w, 1, 1000) == 1, "poll %s", names[i]);
		int q = -1, want = i == DGRAM || i == UDP ? 2 : 5;
		CHECK(ioctl(fd[i], FIONREAD, &q) == 0 && q == want, "FIONREAD of two writes %s %d", names[i], q);
		char got[8];
		while (recv(fd[i], got, sizeof got, MSG_DONTWAIT) > 0)
			;
	}

	errno = 0;
	CHECK(write(fd[PIPE], "x", 1) < 0 && errno == EBADF, "write to a read end");
	close(peer[PIPE]);
	struct pollfd h = {.fd = fd[PIPE], .events = POLLIN};
	CHECK(poll(&h, 1, 1000) == 1 && (h.revents & POLLHUP), "pipe hangup %x", h.revents);
	CHECK(read(fd[PIPE], &r, 1) == 0, "pipe end of file");
	unlink(fifo);
	printf("kindio fails=%d\n", fails);
	return fails != 0;
}
