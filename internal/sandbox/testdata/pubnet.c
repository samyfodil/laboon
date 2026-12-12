// The guest side of a published port (publish_test.go): a TCP server on the
// run's loopback that the host reaches through the supervisor, reporting
// what Linux shows it of each connection.
// Usage: pubnet serve ADDR PORT [v6only]  accept one connection, print its
//                                         names, echo it to its end, close
//        pubnet halfclose ADDR PORT       send, shut writing, read to the end
//        pubnet reset ADDR PORT read|write|soerror
//                                         take the host's reset
//        pubnet abort ADDR PORT linger|unread|close
//                                         close: with a reset, or not
//        pubnet drop ADDR PORT            close the listener with a connection
//                                         queued, then wait for stdin to end
//        pubnet idle                      no listener, until stdin ends
//        pubnet egress PORT               reach out: an outside address, and
//                                         the host's PORT on 127.0.0.1
// Each server prints READY once it listens.
// libc: musl
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void name(const struct sockaddr_storage *ss, char *out, size_t n) {
	char ip[INET6_ADDRSTRLEN];
	if (ss->ss_family == AF_INET) {
		const struct sockaddr_in *a = (const void *)ss;
		inet_ntop(AF_INET, &a->sin_addr, ip, sizeof ip);
		snprintf(out, n, "%s:%d", ip, ntohs(a->sin_port));
	} else {
		const struct sockaddr_in6 *a = (const void *)ss;
		inet_ntop(AF_INET6, &a->sin6_addr, ip, sizeof ip);
		snprintf(out, n, "[%s]:%d", ip, ntohs(a->sin6_port));
	}
}

static const char *errname(int e) {
	switch (e) {
	case 0: return "0";
	case ECONNRESET: return "ECONNRESET";
	case EPIPE: return "EPIPE";
	case ECONNREFUSED: return "ECONNREFUSED";
	case ENETUNREACH: return "ENETUNREACH";
	case EPERM: return "EPERM";
	case EAFNOSUPPORT: return "EAFNOSUPPORT";
	}
	return strerror(e);
}

// rw is a read or write's result as text: its count, or its error's name.
static const char *rw(ssize_t r) {
	static char buf[4][32];
	static int i;
	char *b = buf[i++ % 4];
	if (r < 0)
		return errname(errno);
	snprintf(b, sizeof buf[0], "%zd", r);
	return b;
}

static int listener(const char *addr, int port, int v6only) {
	struct sockaddr_storage ss;
	memset(&ss, 0, sizeof ss);
	socklen_t len;
	int family = strchr(addr, ':') ? AF_INET6 : AF_INET;
	if (family == AF_INET) {
		struct sockaddr_in *a = (void *)&ss;
		a->sin_family = AF_INET;
		a->sin_port = htons(port);
		inet_pton(AF_INET, addr, &a->sin_addr);
		len = sizeof *a;
	} else {
		struct sockaddr_in6 *a = (void *)&ss;
		a->sin6_family = AF_INET6;
		a->sin6_port = htons(port);
		inet_pton(AF_INET6, addr, &a->sin6_addr);
		len = sizeof *a;
	}
	int l = socket(family, SOCK_STREAM, 0);
	int on = 1;
	setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
	if (family == AF_INET6)
		setsockopt(l, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof v6only);
	if (l < 0 || bind(l, (void *)&ss, len) < 0 || listen(l, 16) < 0) {
		printf("listen %s:%d: %s\n", addr, port, strerror(errno));
		exit(1);
	}
	printf("READY\n");
	fflush(stdout);
	return l;
}

static int serve(const char *addr, int port, int v6only) {
	int l = listener(addr, port, v6only);
	int c = accept(l, NULL, NULL);
	if (c < 0) {
		printf("accept: %s\n", strerror(errno));
		exit(1);
	}
	close(l);
	return c;
}

static void names(int c) {
	struct sockaddr_storage p, s;
	socklen_t pl = sizeof p, sl = sizeof s;
	char pn[64], sn[64];
	getpeername(c, (void *)&p, &pl);
	getsockname(c, (void *)&s, &sl);
	name(&p, pn, sizeof pn);
	name(&s, sn, sizeof sn);
	printf("peer=%s local=%s\n", pn, sn);
}

static int readall(int c, char *buf, size_t n) {
	size_t got = 0;
	for (;;) {
		ssize_t r = read(c, buf + got, n - got);
		if (r <= 0)
			return r < 0 ? -1 : (int)got;
		got += r;
	}
}

static void waitin(int c) {
	struct pollfd p = {c, POLLIN, 0};
	poll(&p, 1, -1);
}

static void drain(void) {
	char b[64];
	while (read(0, b, sizeof b) > 0) {
	}
}

int main(int argc, char **argv) {
	signal(SIGPIPE, SIG_IGN);
	if (argc < 2)
		return 2;
	const char *mode = argv[1];
	if (!strcmp(mode, "idle")) {
		printf("READY\n");
		fflush(stdout);
		drain();
		return 0;
	}
	if (!strcmp(mode, "egress")) {
		struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(80)};
		inet_pton(AF_INET, "1.1.1.1", &a.sin_addr);
		int s = socket(AF_INET, SOCK_STREAM, 0);
		int r = connect(s, (void *)&a, sizeof a);
		printf("outside=%s\n", r == 0 ? "connected" : errname(errno));
		close(s);
		a.sin_port = htons(atoi(argv[2]));
		inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
		s = socket(AF_INET, SOCK_STREAM, 0);
		r = connect(s, (void *)&a, sizeof a);
		printf("hostport=%s\n", r == 0 ? "connected" : errname(errno));
		return 0;
	}
	if (argc < 4)
		return 2;
	if (!strcmp(mode, "drop")) {
		int l = listener(argv[2], atoi(argv[3]), 0);
		waitin(l);
		close(l);
		printf("dropped\n");
		fflush(stdout);
		drain();
		return 0;
	}
	int c = serve(argv[2], atoi(argv[3]), argc > 4 && !strcmp(argv[4], "v6only"));
	if (!strcmp(mode, "serve")) {
		names(c);
		static char buf[1 << 16];
		long long total = 0;
		for (;;) {
			ssize_t r = read(c, buf, sizeof buf);
			if (r < 0) {
				printf("read: %s\n", strerror(errno));
				return 1;
			}
			if (r == 0)
				break;
			for (ssize_t off = 0; off < r;) {
				ssize_t w = write(c, buf + off, r - off);
				if (w < 0) {
					printf("write: %s\n", strerror(errno));
					return 1;
				}
				off += w;
			}
			total += r;
		}
		printf("echoed=%lld\n", total);
		close(c);
		return 0;
	}
	if (!strcmp(mode, "halfclose")) {
		const char hello[] = "from the guest";
		if (write(c, hello, sizeof hello - 1) < 0)
			return 1;
		shutdown(c, SHUT_WR);
		char buf[256];
		int n = readall(c, buf, sizeof buf - 1);
		buf[n < 0 ? 0 : n] = 0;
		printf("got=%s\n", buf);
		close(c);
		return 0;
	}
	if (!strcmp(mode, "reset") && argc > 4) {
		const char *op = argv[4];
		char b[8];
		if (!strcmp(op, "read")) {
			ssize_t r1 = read(c, b, sizeof b);
			if (write(c, "k", 1) != 1)
				return 1;
			ssize_t r2 = read(c, b, sizeof b);
			const char *s2 = rw(r2);
			ssize_t r3 = read(c, b, sizeof b);
			const char *s3 = rw(r3);
			ssize_t w = write(c, "z", 1);
			printf("read1=%s read2=%s read3=%s write=%s\n", rw(r1), s2, s3, rw(w));
		} else if (!strcmp(op, "write")) {
			struct pollfd p = {c, POLLIN, 0};
			poll(&p, 1, -1);
			ssize_t w = write(c, "z", 1);
			const char *sw = rw(w);
			ssize_t r = read(c, b, sizeof b);
			printf("pollerr=%d write=%s read=%s\n", !!(p.revents & POLLERR), sw, rw(r));
		} else {
			waitin(c);
			int e = -1;
			socklen_t el = sizeof e;
			getsockopt(c, SOL_SOCKET, SO_ERROR, &e, &el);
			ssize_t r = read(c, b, sizeof b);
			printf("soerror=%s read=%s\n", errname(e), rw(r));
		}
		return 0;
	}
	if (!strcmp(mode, "abort") && argc > 4) {
		if (!strcmp(argv[4], "linger")) {
			struct linger lg = {1, 0};
			setsockopt(c, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
		} else if (!strcmp(argv[4], "unread")) {
			waitin(c);
		}
		close(c);
		printf("closed\n");
		return 0;
	}
	return 2;
}
