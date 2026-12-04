// fdpass: descriptors passed over AF_UNIX with SCM_RIGHTS stay the sender's
// open file descriptions (offset, status flags), within a process and across
// fork, over socketpairs of each type and named stream and datagram sockets;
// fds that do not fit the receiver's control buffer are closed with
// MSG_CTRUNC, as are those still queued when their socket goes. Also a pipe's
// queued bytes (FIONREAD, poll) and its capacity (F_GETPIPE_SZ, F_SETPIPE_SZ).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf(" (errno %d)\n", errno); } } while (0)

static int sendfds(int s, const int *fds, int n) {
	char c = 'r';
	struct iovec iov = {&c, 1};
	char cbuf[CMSG_SPACE(4 * sizeof(int))];
	memset(cbuf, 0, sizeof cbuf);
	struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = cbuf, .msg_controllen = CMSG_SPACE(n * sizeof(int))};
	struct cmsghdr *h = CMSG_FIRSTHDR(&m);
	h->cmsg_level = SOL_SOCKET;
	h->cmsg_type = SCM_RIGHTS;
	h->cmsg_len = CMSG_LEN(n * sizeof(int));
	memcpy(CMSG_DATA(h), fds, n * sizeof(int));
	return sendmsg(s, &m, 0) == 1 ? 0 : -1;
}

static int sendfd(int s, int fd) { return sendfds(s, &fd, 1); }

// recvfds receives one byte and up to max fds with room bytes of control
// space, returning the fd count and the message flags in *flags.
static int recvfds(int s, int *fds, int max, size_t room, int rflags, int *flags) {
	char c;
	struct iovec iov = {&c, 1};
	char cbuf[CMSG_SPACE(4 * sizeof(int))];
	memset(cbuf, 0, sizeof cbuf);
	struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = room ? cbuf : NULL, .msg_controllen = room};
	if (recvmsg(s, &m, rflags) != 1)
		return -1;
	*flags = m.msg_flags;
	int n = 0;
	for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h)) {
		if (h->cmsg_level != SOL_SOCKET || h->cmsg_type != SCM_RIGHTS)
			continue;
		int k = (h->cmsg_len - CMSG_LEN(0)) / sizeof(int);
		for (int i = 0; i < k && n < max; i++)
			memcpy(&fds[n++], CMSG_DATA(h) + i * sizeof(int), sizeof(int));
	}
	return n;
}

static int recvfd(int s) {
	int fd, flags;
	return recvfds(s, &fd, 1, CMSG_SPACE(sizeof(int)), 0, &flags) == 1 ? fd : -1;
}

// scratch opens a fresh file holding "0123456789" at offset 0.
static int scratch(const char *name) {
	int fd = open(name, O_RDWR | O_CREAT | O_TRUNC, 0600);
	if (fd < 0 || write(fd, "0123456789", 10) != 10 || lseek(fd, 0, SEEK_SET) != 0)
		return -1;
	unlink(name);
	return fd;
}

// eof reports whether the pipe read end r sees end of file now (its write
// ends all closed) rather than EAGAIN.
static int eof(int r) {
	char c;
	fcntl(r, F_SETFL, O_NONBLOCK);
	return read(r, &c, 1) == 0;
}

static int inflight(int r) {
	char c;
	fcntl(r, F_SETFL, O_NONBLOCK);
	return read(r, &c, 1) == -1 && errno == EAGAIN;
}

static void shared(void) {
	int sv[2];
	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "socketpair");
	int fd = scratch("/tmp/fdpass.shared");
	CHECK(fd >= 0, "tmpfile");
	CHECK(sendfd(sv[0], fd) == 0, "sendmsg");
	int r = recvfd(sv[1]);
	CHECK(r >= 0 && r != fd, "received %d for %d", r, fd);
	char b[4] = {0};
	CHECK(read(r, b, 3) == 3 && memcmp(b, "012", 3) == 0, "read %s", b);
	CHECK(lseek(fd, 0, SEEK_CUR) == 3, "sender offset %ld", (long)lseek(fd, 0, SEEK_CUR));
	CHECK(lseek(fd, 7, SEEK_SET) == 7 && read(r, b, 1) == 1 && b[0] == '7', "offset back %c", b[0]);
	CHECK(fcntl(r, F_SETFL, O_NONBLOCK | O_APPEND) == 0, "setfl");
	int fl = fcntl(fd, F_GETFL);
	CHECK((fl & (O_NONBLOCK | O_APPEND)) == (O_NONBLOCK | O_APPEND), "sender flags %#x", fl);
	CHECK(fcntl(r, F_GETFD) == 0 && fcntl(fd, F_GETFD) == 0, "fd flags");
	close(r);

	int pk = -1, n, flags;
	CHECK(sendfd(sv[0], fd) == 0, "sendmsg again");
	CHECK(recvfds(sv[1], &pk, 1, CMSG_SPACE(sizeof(int)), MSG_PEEK | MSG_CMSG_CLOEXEC, &flags) == 1, "peek");
	r = recvfd(sv[1]);
	CHECK(pk >= 0 && r >= 0 && pk != r, "peeked %d received %d", pk, r);
	CHECK(fcntl(pk, F_GETFD) == FD_CLOEXEC && fcntl(r, F_GETFD) == 0, "cloexec %d %d", fcntl(pk, F_GETFD), fcntl(r, F_GETFD));
	CHECK(lseek(pk, 2, SEEK_SET) == 2 && lseek(r, 0, SEEK_CUR) == 2 && lseek(fd, 0, SEEK_CUR) == 2, "peeked offset");
	close(pk);
	close(r);

	int e = eventfd(0, EFD_NONBLOCK);
	CHECK(sendfd(sv[0], e) == 0, "send eventfd");
	r = recvfd(sv[1]);
	uint64_t v = 5;
	CHECK(write(e, &v, 8) == 8 && read(r, &v, 8) == 8 && v == 5, "eventfd counter %lu", (unsigned long)v);
	CHECK(read(e, &v, 8) == -1 && errno == EAGAIN, "eventfd drained");
	close(e);
	close(r);

	int s2[2];
	CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, s2) == 0, "dgram pair");
	CHECK(sendfd(sv[0], s2[0]) == 0, "send socket");
	r = recvfd(sv[1]);
	CHECK(r >= 0 && write(r, "s", 1) == 1 && read(s2[1], b, 1) == 1 && b[0] == 's', "passed socket");
	close(r);
	close(s2[0]);
	close(s2[1]);

	CHECK(sendfd(sv[0], fd) == 0, "send for none");
	CHECK((n = recvfds(sv[1], &pk, 1, 0, 0, &flags)) == 0 && (flags & MSG_CTRUNC), "no room: n %d flags %#x", n, flags);
	close(fd);
	close(sv[0]);
	close(sv[1]);
}

// ready waits until fd is readable, or until the child holding ex's write
// end ends: 1 for fd, 0 for a child that ended without getting to it.
static int ready(int fd, int ex[2]) {
	close(ex[1]);
	struct pollfd p[2] = {{.fd = fd, .events = POLLIN}, {.fd = ex[0], .events = POLLIN}};
	int n = poll(p, 2, -1);
	close(ex[0]);
	return n > 0 && (p[0].revents & POLLIN);
}

// forked passes a file from a child to its parent over a socketpair and a
// named stream socket, the two sharing its offset afterwards.
static void forked(void) {
	int sv[2], go[2];
	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0 && pipe(go) == 0, "pair");
	pid_t pid = fork();
	if (pid == 0) {
		int fd = scratch("/tmp/fdpass.child");
		char c;
		if (fd < 0 || lseek(fd, 5, SEEK_SET) != 5 || sendfd(sv[0], fd) || read(go[0], &c, 1) != 1)
			_exit(1);
		_exit(lseek(fd, 0, SEEK_CUR) == 7 ? 0 : 2);
	}
	int r = recvfd(sv[1]), st;
	char b[2];
	CHECK(r >= 0 && read(r, b, 2) == 2 && memcmp(b, "56", 2) == 0, "parent read");
	CHECK(write(go[1], "g", 1) == 1, "go");
	CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0, "child status %#x", st);
	close(r);
	close(sv[0]);
	close(sv[1]);

	struct sockaddr_un a = {.sun_family = AF_UNIX};
	strcpy(a.sun_path, "/tmp/fdpass.sock");
	unlink(a.sun_path);
	int l = socket(AF_UNIX, SOCK_STREAM, 0);
	CHECK(l >= 0 && bind(l, (struct sockaddr *)&a, sizeof a) == 0 && listen(l, 4) == 0, "listen");
	int ex[2];
	CHECK(pipe(ex) == 0, "exit pipe");
	pid = fork();
	if (pid == 0) {
		int p[2], c = socket(AF_UNIX, SOCK_STREAM, 0);
		char m[3] = {0};
		if (pipe(p) || connect(c, (struct sockaddr *)&a, sizeof a) || sendfd(c, p[1]))
			_exit(1);
		close(p[1]);
		if (read(p[0], m, 2) != 2 || strcmp(m, "hi") || read(p[0], m, 1) != 0)
			_exit(2);
		_exit(0);
	}
	int c = -1;
	r = -1;
	if (ready(l, ex)) {
		c = accept(l, NULL, NULL);
		r = recvfd(c);
	}
	CHECK(r >= 0 && write(r, "hi", 2) == 2, "write passed pipe");
	close(r);
	CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0, "named child status %#x", st);
	close(c);
	close(l);
	unlink(a.sun_path);

	strcpy(a.sun_path, "/tmp/fdpass.dgram");
	unlink(a.sun_path);
	int d = socket(AF_UNIX, SOCK_DGRAM, 0);
	CHECK(d >= 0 && bind(d, (struct sockaddr *)&a, sizeof a) == 0, "bind dgram");
	CHECK(pipe(ex) == 0, "exit pipe");
	pid = fork();
	if (pid == 0) {
		int s = socket(AF_UNIX, SOCK_DGRAM, 0), fd = scratch("/tmp/fdpass.dchild");
		if (connect(s, (struct sockaddr *)&a, sizeof a) || lseek(fd, 4, SEEK_SET) != 4 || sendfd(s, fd))
			_exit(1);
		_exit(0);
	}
	r = ready(d, ex) ? recvfd(d) : -1;
	CHECK(r >= 0 && read(r, b, 1) == 1 && b[0] == '4', "dgram passed file %c", b[0]);
	CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0, "dgram child status %#x", st);
	close(r);
	close(d);
	unlink(a.sun_path);
}

// truncated receives three pipes' write ends with room for one: the other
// two are closed, so their pipes see end of file.
static void truncated(void) {
	int sv[2], p[3][2], w[3];
	CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) == 0, "seqpacket pair");
	for (int i = 0; i < 3; i++) {
		CHECK(pipe(p[i]) == 0, "pipe");
		w[i] = p[i][1];
	}
	CHECK(sendfds(sv[0], w, 3) == 0, "send three");
	for (int i = 0; i < 3; i++)
		close(p[i][1]);
	int got[3] = {-1, -1, -1}, flags, n;
	n = recvfds(sv[1], got, 3, CMSG_LEN(sizeof(int)), 0, &flags);
	CHECK(n == 1 && (flags & MSG_CTRUNC), "truncated: n %d flags %#x", n, flags);
	CHECK(inflight(p[0][0]), "the received end lives");
	CHECK(eof(p[1][0]) && eof(p[2][0]), "the dropped ends are closed");
	close(got[0]);
	CHECK(eof(p[0][0]), "closed after use");
	for (int i = 0; i < 3; i++)
		close(p[i][0]);

	char c;
	CHECK(pipe(p[0]) == 0 && sendfd(sv[0], p[0][1]) == 0, "send for read");
	close(p[0][1]);
	CHECK(recv(sv[1], &c, 1, MSG_PEEK) == 1 && inflight(p[0][0]), "peeked without control");
	CHECK(read(sv[1], &c, 1) == 1 && eof(p[0][0]), "read without control");
	close(p[0][0]);
	close(sv[0]);
	close(sv[1]);
}

// unreceived: a write end queued on a socket stays open until the socket
// holding the message goes, whatever its type and however it was reached.
static void unreceived(void) {
	int types[] = {SOCK_STREAM, SOCK_DGRAM, SOCK_SEQPACKET};
	for (int t = 0; t < 3; t++) {
		int sv[2], p[2];
		CHECK(socketpair(AF_UNIX, types[t], 0, sv) == 0 && pipe(p) == 0, "pair %d", t);
		CHECK(send(sv[0], "", 0, 0) == 0, "send empty %d", t);
		CHECK(sendfd(sv[0], p[1]) == 0, "send %d", t);
		close(p[1]);
		CHECK(inflight(p[0]), "in flight %d", t);
		close(sv[0]);
		CHECK(inflight(p[0]), "sender gone %d", t);
		close(sv[1]);
		CHECK(eof(p[0]), "receiver gone %d", t);
		close(p[0]);
	}

	struct sockaddr_un a = {.sun_family = AF_UNIX};
	strcpy(a.sun_path, "/tmp/fdpass.udg");
	unlink(a.sun_path);
	int d = socket(AF_UNIX, SOCK_DGRAM, 0), s = socket(AF_UNIX, SOCK_DGRAM, 0), p[2];
	CHECK(bind(d, (struct sockaddr *)&a, sizeof a) == 0 && connect(s, (struct sockaddr *)&a, sizeof a) == 0 && pipe(p) == 0, "named dgram");
	CHECK(sendfd(s, p[1]) == 0, "send named dgram");
	close(p[1]);
	close(s);
	CHECK(inflight(p[0]), "queued named dgram");
	close(d);
	CHECK(eof(p[0]), "named dgram receiver gone");
	close(p[0]);
	unlink(a.sun_path);

	strcpy(a.sun_path, "/tmp/fdpass.uls");
	unlink(a.sun_path);
	int l = socket(AF_UNIX, SOCK_STREAM, 0), c = socket(AF_UNIX, SOCK_STREAM, 0);
	CHECK(bind(l, (struct sockaddr *)&a, sizeof a) == 0 && listen(l, 4) == 0 && pipe(p) == 0, "listener");
	CHECK(connect(c, (struct sockaddr *)&a, sizeof a) == 0 && sendfd(c, p[1]) == 0, "send unaccepted");
	close(p[1]);
	close(c);
	CHECK(inflight(p[0]), "queued unaccepted");
	close(l);
	CHECK(eof(p[0]), "listener gone");
	close(p[0]);
	unlink(a.sun_path);

	l = socket(AF_UNIX, SOCK_SEQPACKET, 0);
	c = socket(AF_UNIX, SOCK_SEQPACKET, 0);
	CHECK(bind(l, (struct sockaddr *)&a, sizeof a) == 0 && listen(l, 4) == 0 && pipe(p) == 0, "seqpacket listener");
	CHECK(connect(c, (struct sockaddr *)&a, sizeof a) == 0 && sendfd(c, p[1]) == 0, "send unaccepted seqpacket");
	close(p[1]);
	CHECK(inflight(p[0]), "queued unaccepted seqpacket");
	close(l);
	CHECK(eof(p[0]), "seqpacket listener gone");
	char ch;
	errno = 0;
	ssize_t r = recv(c, &ch, 1, MSG_DONTWAIT);
	CHECK(r == 0 || (r < 0 && errno == ECONNRESET), "connector sees its peer gone: %zd", r);
	close(c);
	close(p[0]);
	unlink(a.sun_path);

	int sv[2];
	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0 && pipe(p) == 0, "fork pair");
	pid_t pid = fork();
	if (pid == 0) {
		close(p[0]);
		_exit(sendfd(sv[0], p[1]) ? 1 : 0);
	}
	int st;
	close(p[1]);
	close(sv[0]);
	CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0, "sender child %#x", st);
	CHECK(inflight(p[0]), "child's message queued");
	close(sv[1]);
	CHECK(eof(p[0]), "child's message dropped");
	close(p[0]);
}

// waitall: a MSG_WAITALL stream read stops at a message carrying
// descriptors and delivers them, as Linux's unix_stream_read_generic.
static void waitall(void) {
	int sv[2], p[2];
	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0 && pipe(p) == 0, "waitall pair");
	CHECK(write(sv[0], "ab", 2) == 2 && sendfd(sv[0], p[1]) == 0 && write(sv[0], "cd", 2) == 2, "waitall send");
	close(p[1]);
	char b[16];
	char cbuf[CMSG_SPACE(sizeof(int))];
	struct iovec iov = {b, sizeof b};
	struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = cbuf, .msg_controllen = sizeof cbuf};
	ssize_t n = recvmsg(sv[1], &m, MSG_WAITALL);
	struct cmsghdr *h = CMSG_FIRSTHDR(&m);
	int fd = -1;
	if (h && h->cmsg_type == SCM_RIGHTS)
		memcpy(&fd, CMSG_DATA(h), sizeof fd);
	CHECK(n == 3 && memcmp(b, "abr", 3) == 0 && fd >= 0, "waitall stops at the descriptors: %zd fd %d", n, fd);
	CHECK(inflight(p[0]), "waitall's descriptor received");
	close(fd);
	CHECK(eof(p[0]), "waitall's descriptor closed");
	CHECK(recv(sv[1], b, sizeof b, MSG_DONTWAIT) == 2 && memcmp(b, "cd", 2) == 0, "the rest follows");
	close(p[0]);
	close(sv[0]);
	close(sv[1]);
}

static void pipes(void) {
	int p[2], n = -1;
	CHECK(pipe(p) == 0, "pipe");
	struct pollfd pf = {p[0], POLLIN, 0};
	CHECK(poll(&pf, 1, 0) == 0 && ioctl(p[0], FIONREAD, &n) == 0 && n == 0, "empty: n %d", n);
	CHECK(write(p[1], "hello", 5) == 5, "write");
	CHECK(poll(&pf, 1, 0) == 1 && pf.revents == POLLIN, "readable %#x", pf.revents);
	CHECK(ioctl(p[0], FIONREAD, &n) == 0 && n == 5, "queued %d", n);
	char b[8];
	CHECK(read(p[0], b, 2) == 2 && ioctl(p[0], FIONREAD, &n) == 0 && n == 3, "after read %d", n);
	int sv[2];
	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0 && sendfd(sv[0], p[0]) == 0, "pass read end");
	int r = recvfd(sv[1]);
	CHECK(r >= 0 && ioctl(r, FIONREAD, &n) == 0 && n == 3, "passed end queued %d", n);
	CHECK(read(r, b, 8) == 3 && poll(&pf, 1, 0) == 0, "drained through the passed end");
	close(sv[0]);
	close(sv[1]);

	CHECK(fcntl(p[0], F_GETPIPE_SZ) == 65536, "default size %d", fcntl(p[0], F_GETPIPE_SZ));
	CHECK(fcntl(r, F_SETPIPE_SZ, 5000) == 8192, "rounded size");
	CHECK(fcntl(p[1], F_GETPIPE_SZ) == 8192, "shared size %d", fcntl(p[1], F_GETPIPE_SZ));
	fcntl(p[1], F_SETFL, O_NONBLOCK);
	static char big[16384];
	n = write(p[1], big, sizeof big);
	CHECK(n == 8192, "filled with %d", n);
	CHECK(write(p[1], big, 1) == -1 && errno == EAGAIN, "full");
	pf = (struct pollfd){p[1], POLLOUT, 0};
	CHECK(poll(&pf, 1, 0) == 0, "not writable %#x", pf.revents);
	CHECK(fcntl(p[1], F_SETPIPE_SZ, 4096) == -1 && errno == EBUSY, "shrink below held");
	CHECK(fcntl(p[1], F_SETPIPE_SZ, 65536) == 65536 && write(p[1], big, 1) == 1, "grown");
	CHECK(ioctl(p[0], FIONREAD, &n) == 0 && n == 8192 + 1, "held %d", n);
	int fd = scratch("/tmp/fdpass.size");
	CHECK(fcntl(fd, F_GETPIPE_SZ) == -1 && errno == EBADF, "not a pipe");
	close(fd);
	close(r);
	close(p[0]);
	close(p[1]);

	char fifo[] = "/tmp/fdpass.fifo";
	unlink(fifo);
	CHECK(mkfifo(fifo, 0600) == 0, "mkfifo");
	int f = open(fifo, O_RDWR | O_NONBLOCK);
	CHECK(f >= 0 && fcntl(f, F_SETPIPE_SZ, 4096) == 4096 && fcntl(f, F_GETPIPE_SZ) == 4096, "fifo size");
	CHECK(write(f, "ab", 2) == 2 && ioctl(f, FIONREAD, &n) == 0 && n == 2, "fifo queued %d", n);
	close(f);
	unlink(fifo);
}

// stdin reads the caller's pipe on stdin: "hello" waits before the run, and
// "x" arrives once the guest has said so on stdout, followed by end of file.
static void stdinpipe(void) {
	struct pollfd pf = {0, POLLIN, 0};
	int n = -1;
	char b[8];
	CHECK(poll(&pf, 1, -1) == 1 && pf.revents == POLLIN, "stdin ready %#x", pf.revents);
	CHECK(ioctl(0, FIONREAD, &n) == 0 && n == 5, "stdin queued %d", n);
	CHECK(read(0, b, 2) == 2 && ioctl(0, FIONREAD, &n) == 0 && n == 3, "stdin after read %d", n);
	CHECK(poll(&pf, 1, 0) == 1 && pf.revents == POLLIN, "still ready %#x", pf.revents);
	CHECK(read(0, b, 8) == 3 && memcmp(b, "llo", 3) == 0, "rest");
	CHECK(poll(&pf, 1, 0) == 0 && ioctl(0, FIONREAD, &n) == 0 && n == 0, "drained %#x %d", pf.revents, n);
	printf("ready\n");
	fflush(stdout);
	CHECK(poll(&pf, 1, -1) == 1 && (pf.revents & POLLIN), "more %#x", pf.revents);
	CHECK(read(0, b, 8) == 1 && b[0] == 'x', "x");
	CHECK(poll(&pf, 1, -1) == 1 && pf.revents == POLLHUP, "hung up %#x", pf.revents);
	CHECK(read(0, b, 8) == 0, "eof");
}

int main(int argc, char **argv) {
	setvbuf(stdout, NULL, _IONBF, 0);
	if (argc > 1 && strcmp(argv[1], "stdin") == 0) {
		stdinpipe();
		printf("fdpass stdin fails=%d\n", fails);
		return fails != 0;
	}
	shared();
	forked();
	truncated();
	unreceived();
	waitall();
	pipes();
	printf("fdpass fails=%d\n", fails);
	return fails != 0;
}
