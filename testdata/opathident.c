// An O_PATH descriptor names the object it was opened on, not its name: after
// the file is renamed and another file takes its name, fstat, a reopen through
// /proc/self/fd and the link's text all still reach the original; once it is
// unlinked it reports no links and a "(deleted)" link, and still reopens. Run
// in a plain directory, a tmpfs and a bind mount, all under argv[1] ("" for /).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <poll.h>
#include <sys/mount.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <unistd.h>

static int bad;

static void put(const char *p, const char *s) {
	int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0 || write(fd, s, strlen(s)) != (ssize_t)strlen(s)) {
		printf("put %s: %s\n", p, strerror(errno));
		bad = 1;
	}
	close(fd);
}

static int reopen(int pfd, int flags) {
	char p[64];
	snprintf(p, sizeof p, "/proc/self/fd/%d", pfd);
	return open(p, flags);
}

static void want(const char *where, int pfd, const char *s) {
	char b[32] = {0};
	int fd = reopen(pfd, O_RDONLY);
	if (fd < 0 || read(fd, b, sizeof b - 1) < 0 || strcmp(b, s)) {
		printf("%s: reopen read fd %d errno %d got %s want %s\n", where, fd, errno, b, s);
		bad = 1;
	}
	close(fd);
}

static void run(const char *dir) {
	char a[256], b[256], l[64], t[512];
	snprintf(a, sizeof a, "%s/a", dir);
	snprintf(b, sizeof b, "%s/b", dir);
	put(a, "one");
	int p = open(a, O_PATH);
	if (p < 0) {
		printf("%s: O_PATH: %s\n", dir, strerror(errno));
		bad = 1;
		return;
	}
	struct stat s0, s1, s2;
	fstat(p, &s0);
	struct pollfd pf = {.fd = p, .events = POLLIN | POLLOUT};
	if (poll(&pf, 1, 0) != 1 || pf.revents != POLLNVAL) {
		printf("%s: poll of an O_PATH fd: revents %#x\n", dir, pf.revents);
		bad = 1;
	}
	fd_set rs;
	FD_ZERO(&rs);
	FD_SET(p, &rs);
	struct timeval tv = {0, 0};
	int sr = select(p + 1, &rs, NULL, NULL, &tv);
	if (sr != 1 || !FD_ISSET(p, &rs)) {
		printf("%s: select of an O_PATH fd: %d errno %d\n", dir, sr, errno);
		bad = 1;
	}
	if (rename(a, b)) {
		printf("%s: rename: %s\n", dir, strerror(errno));
		bad = 1;
	}
	put(a, "two");
	if (fstat(p, &s1) || stat(b, &s2) || s1.st_ino != s0.st_ino || s1.st_ino != s2.st_ino) {
		printf("%s: fstat after rename: ino %lu, was %lu, renamed file %lu\n", dir,
		       (unsigned long)s1.st_ino, (unsigned long)s0.st_ino, (unsigned long)s2.st_ino);
		bad = 1;
	}
	want(dir, p, "one");
	int w = reopen(p, O_WRONLY | O_APPEND);
	if (w < 0 || write(w, "+", 1) != 1) {
		printf("%s: reopen write fd %d errno %d\n", dir, w, errno);
		bad = 1;
	}
	close(w);
	want(dir, p, "one+");
	if (unlink(b)) {
		printf("%s: unlink: %s\n", dir, strerror(errno));
		bad = 1;
	}
	if (fstat(p, &s1) || s1.st_nlink != 0 || s1.st_ino != s0.st_ino) {
		printf("%s: fstat after unlink: nlink %lu ino %lu\n", dir, (unsigned long)s1.st_nlink,
		       (unsigned long)s1.st_ino);
		bad = 1;
	}
	want(dir, p, "one+");
	snprintf(l, sizeof l, "/proc/self/fd/%d", p);
	ssize_t n = readlink(l, t, sizeof t - 1);
	t[n < 0 ? 0 : n] = 0;
	if (n < 0 || !strstr(t, " (deleted)")) {
		printf("%s: link after unlink: %s\n", dir, t);
		bad = 1;
	}
	close(p);
	unlink(a);
}

int main(int argc, char **argv) {
	const char *base = argc > 1 ? argv[1] : "";
	char d[256], m[256], src[256], bd[256];
	snprintf(d, sizeof d, "%s/tmp/oi", base);
	snprintf(m, sizeof m, "%s/tmp/oim", base);
	snprintf(src, sizeof src, "%s/tmp/oisrc", base);
	snprintf(bd, sizeof bd, "%s/tmp/oib", base);
	mkdir(d, 0755);
	mkdir(m, 0755);
	mkdir(src, 0755);
	mkdir(bd, 0755);
	run(d);
	if (mount("none", m, "tmpfs", 0, NULL)) {
		printf("tmpfs: %s\n", strerror(errno));
		bad = 1;
	} else {
		run(m);
		umount(m);
	}
	if (mount(src, bd, NULL, MS_BIND, NULL)) {
		printf("bind: %s\n", strerror(errno));
		bad = 1;
	} else {
		run(bd);
		umount(bd);
	}
	if (!bad)
		printf("OPATH-IDENT-OK\n");
	return bad;
}
