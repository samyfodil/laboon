#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/syscall.h>
#include <unistd.h>

// A regular file and a directory have no poll of their own: poll and select
// report them readable and writable at once, and epoll refuses them (EPERM).
// FIONREAD on a regular file is what is left before end of file. Host bind /w
// and the overlay /tmp.
static int bad;

static void check(const char *what, int cond) {
	if (!cond) {
		printf("%s: %s\n", what, strerror(errno));
		bad = 1;
	}
}

static void probe(const char *dir) {
	char p[64];
	snprintf(p, sizeof p, "%s/f", dir);
	int f = open(p, O_RDWR | O_CREAT | O_TRUNC, 0644);
	check("open file", f >= 0);
	check("write", write(f, "0123456789", 10) == 10);
	check("lseek", lseek(f, 3, SEEK_SET) == 3);
	int n = -1;
	check("FIONREAD", ioctl(f, FIONREAD, &n) == 0 && n == 7);
	int d = open(dir, O_RDONLY | O_DIRECTORY);
	check("open dir", d >= 0);

	struct pollfd pf[2] = {{f, POLLIN | POLLOUT | POLLRDNORM, 0}, {d, POLLIN | POLLPRI, 0}};
	check("poll", poll(pf, 2, -1) == 2);
	check("poll file revents", pf[0].revents == (POLLIN | POLLOUT | POLLRDNORM));
	check("poll dir revents", pf[1].revents == POLLIN);

	fd_set r, w;
	FD_ZERO(&r);
	FD_ZERO(&w);
	FD_SET(f, &r);
	FD_SET(d, &w);
	check("select", select((f > d ? f : d) + 1, &r, &w, NULL, NULL) == 2 && FD_ISSET(f, &r) && FD_ISSET(d, &w));

	int ep = epoll_create1(0);
	struct epoll_event ev = {.events = EPOLLIN};
	errno = 0;
	check("epoll file EPERM", epoll_ctl(ep, EPOLL_CTL_ADD, f, &ev) < 0 && errno == EPERM);
	errno = 0;
	check("epoll dir EPERM", epoll_ctl(ep, EPOLL_CTL_ADD, d, &ev) < 0 && errno == EPERM);
	errno = 0;
	check("read dir EISDIR", read(d, p, 1) < 0 && errno == EISDIR);
	errno = 0;
	check("lseek dir end", lseek(d, 0, SEEK_END) < 0 && errno == EINVAL);
	errno = 0;
	check("ftruncate dir", ftruncate(d, 0) < 0 && errno == EINVAL);
	check("fsync dir", fsync(d) == 0);
	check("fdatasync dir", fdatasync(d) == 0);
	check("fsync file", fsync(f) == 0);
	errno = 0;
	check("getdents file", syscall(SYS_getdents64, f, p, sizeof p) < 0 && errno == ENOTDIR);
	close(ep);
	close(d);
	close(f);
	unlink(p);
}

int main(void) {
	probe("/w");
	probe("/tmp");
	if (!bad)
		printf("FILEOPS-OK\n");
	return bad;
}
