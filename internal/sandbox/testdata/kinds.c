// Open files of the remaining kinds behave as Linux's: synthetic /proc files
// (seq_file reads, tunables, procfs attribute rules) and /proc directories.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/signalfd.h>
#include <sys/timerfd.h>
#include <sys/ioctl.h>
#include <sys/sendfile.h>
#include <sys/mman.h>
#include <sys/sysmacros.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/xattr.h>
#include <unistd.h>

static int fails;
#define CHECK(c)                                                         \
	do {                                                                 \
		if (!(c)) {                                                      \
			printf("FAIL %s:%d %s errno=%d\n", what, __LINE__, #c, errno); \
			fails++;                                                     \
		}                                                                \
	} while (0)

static void synth(void) {
	const char *what = "synth";
	int fd = open("/proc/self/status", O_RDONLY);
	CHECK(fd >= 0);
	char a[64], b[64], c[16];
	CHECK(read(fd, a, 5) == 5 && memcmp(a, "Name:", 5) == 0);
	CHECK(lseek(fd, 0, SEEK_CUR) == 5);
	CHECK(lseek(fd, 0, SEEK_END) == -1 && errno == EINVAL);
	CHECK(lseek(fd, 0, SEEK_SET) == 0);
	struct iovec iov[2] = {{b, 3}, {c, 2}};
	CHECK(readv(fd, iov, 2) == 5 && memcmp(b, "Nam", 3) == 0 && memcmp(c, "e:", 2) == 0);
	CHECK(pread(fd, a, 4, 1) == 4 && memcmp(a, "ame:", 4) == 0);
	CHECK(lseek(fd, 0, SEEK_CUR) == 5);
	CHECK(pread(fd, a, 4, -1) == -1 && errno == EINVAL);
	CHECK(write(fd, "x", 1) == -1 && errno == EBADF);
	CHECK(pwrite(fd, "x", 1, 0) == -1 && errno == ESPIPE);
	CHECK(fsync(fd) == -1 && errno == EINVAL);
	CHECK(ftruncate(fd, 0) == -1 && errno == EINVAL);
	CHECK(fallocate(fd, 0, 0, 1) == -1 && errno == EBADF);
	CHECK(fchmod(fd, 0600) == -1 && errno == EPERM);
	CHECK(chmod("/proc/self/status", 0600) == -1 && errno == EPERM);
	CHECK(fchown(fd, getuid(), getgid()) == 0);
	struct timespec ts[2] = {{1000, 0}, {2000, 0}};
	CHECK(futimens(fd, ts) == 0);
	CHECK(syscall(SYS_getdents64, fd, a, sizeof a) == -1 && errno == ENOTDIR);
	int q = 0;
	CHECK(ioctl(fd, FIONREAD, &q) == 0 && q == -5);
	CHECK(ioctl(fd, TCGETS, a) == -1 && errno == ENOTTY);
	struct stat st;
	CHECK(fstat(fd, &st) == 0 && S_ISREG(st.st_mode));
	int ep = epoll_create1(0);
	struct epoll_event ev = {.events = EPOLLIN};
	CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == -1 && errno == EPERM);
	close(ep);
	close(fd);

	fd = open("/proc/self/oom_score_adj", O_RDWR);
	CHECK(fd >= 0);
	char v[16] = {0};
	ssize_t n = read(fd, v, sizeof v - 1);
	CHECK(n > 0);
	CHECK(pwrite(fd, v, n, 0) == n);
	CHECK(pwrite(fd, v, n, 7) == n);
	CHECK(ftruncate(fd, 0) == 0);
	CHECK(fallocate(fd, 0, 0, 1) == -1 && errno == EOPNOTSUPP);
	close(fd);
}

static void procdir(void) {
	const char *what = "procdir";
	int fd = open("/proc/self", O_RDONLY | O_DIRECTORY);
	CHECK(fd >= 0);
	struct stat st;
	CHECK(fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) && (st.st_mode & 0777) == 0555);
	char buf[4096];
	long n = syscall(SYS_getdents64, fd, buf, sizeof buf);
	int status = 0;
	for (long o = 0; o < n;) {
		struct dirent *e = (struct dirent *)(buf + o);
		if (strcmp(e->d_name, "status") == 0)
			status = 1;
		o += e->d_reclen;
	}
	CHECK(n > 0 && status);
	CHECK(read(fd, buf, 1) == -1 && errno == EISDIR);
	CHECK(fchmod(fd, 0755) == -1 && errno == EPERM);
	CHECK(lseek(fd, 0, SEEK_SET) == 0);
	int sfd = openat(fd, "status", O_RDONLY);
	CHECK(sfd >= 0 && read(sfd, buf, 5) == 5 && memcmp(buf, "Name:", 5) == 0);
	close(sfd);
	close(fd);
}

static void pty(void) {
	const char *what = "pty";
	int m = posix_openpt(O_RDWR | O_NOCTTY);
	CHECK(m >= 0);
	CHECK(grantpt(m) == 0 && unlockpt(m) == 0);
	int s = open(ptsname(m), O_RDWR | O_NOCTTY);
	CHECK(s >= 0);
	struct pollfd p = {.fd = m, .events = POLLIN | POLLOUT};
	CHECK(poll(&p, 1, 0) == 1 && p.revents == POLLOUT);
	int ep = epoll_create1(0);
	struct epoll_event ev = {.events = EPOLLIN | EPOLLET, .data.fd = m}, out;
	CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, m, &ev) == 0);
	CHECK(epoll_wait(ep, &out, 1, 0) == 0);
	struct iovec w[2] = {{"ab", 2}, {"c\n", 2}};
	CHECK(writev(s, w, 2) == 4);
	CHECK(epoll_wait(ep, &out, 1, 1000) == 1 && out.data.fd == m && (out.events & EPOLLIN));
	CHECK(epoll_wait(ep, &out, 1, 0) == 0);
	p.revents = 0;
	CHECK(poll(&p, 1, 1000) == 1 && (p.revents & POLLIN));
	int q = 0;
	CHECK(ioctl(m, FIONREAD, &q) == 0 && q > 0);
	char b[16];
	CHECK(read(m, b, sizeof b) >= 4);
	CHECK(lseek(m, 0, SEEK_SET) == -1 && errno == ESPIPE);
	CHECK(pread(s, b, 1, 0) == -1 && errno == ESPIPE);
	CHECK(fsync(s) == -1 && errno == EINVAL);
	CHECK(ftruncate(s, 0) == -1 && errno == EINVAL);
	CHECK(fallocate(s, 0, 0, 1) == -1 && errno == ENODEV);
	int ro = open(ptsname(m), O_RDONLY | O_NOCTTY), wo = open(ptsname(m), O_WRONLY | O_NOCTTY | O_NONBLOCK);
	CHECK(ro >= 0 && wo >= 0);
	errno = 0;
	CHECK(write(ro, "x", 1) == -1 && errno == EBADF);
	errno = 0;
	CHECK(read(wo, b, 1) == -1 && errno == EBADF);
	close(ro);
	close(wo);
	struct stat st, sn;
	CHECK(fstat(s, &st) == 0 && S_ISCHR(st.st_mode) && stat(ptsname(m), &sn) == 0 && st.st_rdev == sn.st_rdev);
	close(s);
	p.revents = 0;
	CHECK(poll(&p, 1, 1000) == 1 && (p.revents & POLLHUP));
	close(ep);
	close(m);
}

static void unnamed(void) {
	const char *what = "unnamed";
	int fd = memfd_create("k", MFD_ALLOW_SEALING);
	CHECK(fd >= 0);
	CHECK(write(fd, "abc", 3) == 3);
	CHECK(fcntl(fd, F_ADD_SEALS, F_SEAL_GROW) == 0);
	CHECK(write(fd, "d", 1) == -1 && errno == EPERM);
	CHECK(pwrite(fd, "B", 1, 1) == 1);
	CHECK(pwrite(fd, "xy", 2, 2) == -1 && errno == EPERM);
	CHECK(lseek(fd, 0, SEEK_SET) == 0 && write(fd, "AB", 2) == 2);
	CHECK(ftruncate(fd, 10) == -1 && errno == EPERM);
	CHECK(fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK) == 0);
	CHECK(ftruncate(fd, 1) == -1 && errno == EPERM);
	CHECK(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE) == 0);
	CHECK(pwrite(fd, "z", 1, 0) == -1 && errno == EPERM);
	char b[8] = {0};
	CHECK(pread(fd, b, sizeof b, 0) == 3 && memcmp(b, "ABc", 3) == 0);
	CHECK(fcntl(fd, F_GET_SEALS) == (F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_WRITE));
	struct stat st;
	CHECK(fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size == 3);
	char p[64];
	snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
	int r = open(p, O_RDONLY);
	CHECK(r >= 0 && read(r, b, 3) == 3 && memcmp(b, "ABc", 3) == 0);
	close(r);
	close(fd);

	fd = open("/tmp", O_TMPFILE | O_RDWR, 0640);
	CHECK(fd >= 0);
	struct iovec w[2] = {{"he", 2}, {"llo", 3}};
	CHECK(writev(fd, w, 2) == 5);
	CHECK(fstat(fd, &st) == 0 && st.st_size == 5 && (st.st_mode & 0777) == 0640);
	CHECK(fchmod(fd, 0600) == 0 && fstat(fd, &st) == 0 && (st.st_mode & 0777) == 0600);
	snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
	unlink("/tmp/kinds-linked");
	CHECK(linkat(AT_FDCWD, p, AT_FDCWD, "/tmp/kinds-linked", AT_SYMLINK_FOLLOW) == 0);
	close(fd);
	fd = open("/tmp/kinds-linked", O_RDONLY);
	CHECK(fd >= 0 && read(fd, b, 5) == 5 && memcmp(b, "hello", 5) == 0);
	close(fd);
	unlink("/tmp/kinds-linked");
}

// Kinds with no filesystem name: readahead and fadvise by kind, attributes
// of pipe and socket inodes, the anonymous inode's refusals, /dev/random's
// poll and ioctls, synthetic /dev times. Checked as root of a user namespace.
static void nameless(void) {
	const char *what = "nameless";
	int p[2], s[2];
	CHECK(pipe(p) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, s) == 0);
	int ev = eventfd(0, 0);
	int f = open("/tmp/kinds-ra", O_RDWR | O_CREAT | O_TRUNC, 0644);
	int wo = open("/tmp/kinds-ra", O_WRONLY);
	int dir = open("/tmp", O_RDONLY | O_DIRECTORY);
	int pr = open("/proc/self/status", O_RDONLY);
	CHECK(ev >= 0 && f >= 0 && wo >= 0 && dir >= 0 && pr >= 0);
	CHECK(readahead(f, 0, 100) == 0 && readahead(pr, 0, 100) == 0 && readahead(f, -5, 100) == 0);
	CHECK(readahead(wo, 0, 100) == -1 && errno == EBADF);
	CHECK(readahead(p[0], 0, 100) == -1 && errno == EINVAL);
	CHECK(readahead(s[0], 0, 100) == -1 && errno == EINVAL);
	CHECK(readahead(ev, 0, 100) == -1 && errno == EINVAL);
	CHECK(readahead(dir, 0, 100) == -1 && errno == EINVAL);
	CHECK(readahead(f, 0, (size_t)-1) == -1 && errno == EINVAL);
	CHECK(posix_fadvise(p[0], 0, 0, POSIX_FADV_NORMAL) == ESPIPE);
	CHECK(posix_fadvise(s[0], 0, 0, POSIX_FADV_NORMAL) == 0);
	CHECK(posix_fadvise(ev, 0, 0, POSIX_FADV_NORMAL) == 0);

	struct stat st;
	CHECK(fchmod(p[0], 0600) == 0 && fstat(p[1], &st) == 0 && (st.st_mode & 07777) == 0600);
	CHECK(fchmod(s[0], 0640) == 0 && fstat(s[0], &st) == 0 && (st.st_mode & 07777) == 0640);
	CHECK(fchown(p[0], -1, -1) == 0 && fchown(s[0], -1, -1) == 0);
	struct timespec ts[2] = {{1000, 0}, {2000, 0}};
	CHECK(futimens(p[0], ts) == 0 && fstat(p[1], &st) == 0 && st.st_atime == 1000 && st.st_mtime == 2000);
	CHECK(futimens(s[0], NULL) == 0 && fstat(s[0], &st) == 0 && st.st_mtime > 2000);
	CHECK(fchmod(ev, 0600) == -1 && errno == EPERM);
	CHECK(fchown(ev, -1, -1) == 0);
	CHECK(futimens(ev, NULL) == -1 && errno == EACCES);
	CHECK(futimens(ev, ts) == -1 && errno == EPERM);
	char path[64];
	snprintf(path, sizeof path, "/proc/self/fd/%d", ev);
	CHECK(open(path, O_RDONLY) == -1 && errno == EACCES);
	int ep = epoll_create1(0);
	snprintf(path, sizeof path, "/proc/self/fd/%d", ep);
	CHECK(open(path, O_RDONLY) == -1 && errno == EACCES);

	int rnd = open("/dev/random", O_RDONLY), urnd = open("/dev/urandom", O_RDONLY);
	CHECK(rnd >= 0 && urnd >= 0);
	struct epoll_event e = {.events = EPOLLIN | EPOLLOUT}, out[2];
	CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, rnd, &e) == 0);
	CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, urnd, &e) == -1 && errno == EPERM);
	CHECK(epoll_wait(ep, out, 2, 0) == 1 && out[0].events == EPOLLIN);
	struct pollfd pf[2] = {{rnd, POLLIN | POLLOUT}, {urnd, POLLIN | POLLOUT}};
	CHECK(poll(pf, 2, 0) == 2 && pf[0].revents == POLLIN && pf[1].revents == (POLLIN | POLLOUT));
	int cnt = 8;
	CHECK(ioctl(rnd, 0x80045200, &cnt) == 0);            /* RNDGETENTCNT */
	CHECK(ioctl(rnd, 0x40045201, &cnt) == -1 && errno == EPERM); /* RNDADDTOENTCNT */
	CHECK(ioctl(urnd, 0x5204, 0) == -1 && errno == EPERM);       /* RNDZAPENTCNT */
	CHECK(ioctl(rnd, 0x5206, 0) == -1 && errno == EPERM);        /* RNDCLEARPOOL */
	CHECK(ioctl(rnd, 0x5207, 0) == -1 && errno == EPERM);        /* RNDRESEEDCRNG */
	CHECK(ioctl(rnd, 0x5401, 0) == -1 && errno == EINVAL);
	int nul = open("/dev/null", O_RDONLY);
	CHECK(nul >= 0 && fstat(nul, &st) == 0 && st.st_mtime != 0 && st.st_ctime != 0);
	CHECK(stat("/proc/self/status", &st) == 0 && st.st_mtime != 0);
	unlink("/tmp/kinds-ra");
}

/* Attributes of inodes that keep none: Linux's xattr_permission (user.* only
   on regular files and directories, trusted.* only for the initial
   namespace's root), the capability rule for security.*, anon_inodefs's
   permission refusal, and sockfs's system.sockprotoname. Checked as root of a
   user namespace. */
static void xattrIs(const char *what, int fd, int user, int sec, int other) {
	char b[32];
	errno = 0;
	CHECK(fgetxattr(fd, "user.a", b, sizeof b) == -1 && errno == ENODATA);
	errno = 0;
	CHECK(fsetxattr(fd, "user.a", "v", 1, 0) == -1 && errno == user);
	errno = 0;
	CHECK(fremovexattr(fd, "trusted.a") == -1 && errno == EPERM);
	errno = 0;
	CHECK(fgetxattr(fd, "trusted.a", b, sizeof b) == -1 && errno == ENODATA);
	errno = 0;
	CHECK(fgetxattr(fd, "security.a", b, sizeof b) == -1 && errno == EOPNOTSUPP);
	errno = 0;
	CHECK(fsetxattr(fd, "security.a", "v", 1, 0) == -1 && errno == sec);
	errno = 0;
	CHECK(fgetxattr(fd, "system.a", b, sizeof b) == -1 && errno == EOPNOTSUPP);
	errno = 0;
	CHECK(fgetxattr(fd, "foo.a", b, sizeof b) == -1 && errno == other);
	errno = 0;
	CHECK(fsetxattr(fd, "foo.a", "v", 1, 0) == -1 && errno == other);
	errno = 0;
	CHECK(fsetxattr(fd, "user.a", "v", 1, 8) == -1 && errno == EINVAL);
	errno = 0;
	CHECK(fgetxattr(fd, "", b, sizeof b) == -1 && errno == ERANGE);
}

static void xattrs(void) {
	const char *what = "xattr";
	int p[2], s[2], d[2];
	char b[64];
	CHECK(pipe(p) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, s) == 0 && socketpair(AF_UNIX, SOCK_DGRAM, 0, d) == 0);
	int ev = eventfd(0, 0);
	xattrIs("xattr-pipe", p[0], EPERM, EPERM, EOPNOTSUPP);
	xattrIs("xattr-sock", s[0], EPERM, EPERM, EOPNOTSUPP);
	xattrIs("xattr-ev", ev, EPERM, EOPNOTSUPP, EACCES);
	CHECK(flistxattr(p[0], b, sizeof b) == 0 && flistxattr(ev, NULL, 0) == 0);
	CHECK(flistxattr(s[0], NULL, 0) == 21 && flistxattr(s[0], b, sizeof b) == 21 && strcmp(b, "system.sockprotoname") == 0);
	errno = 0;
	CHECK(flistxattr(s[0], b, 4) == -1 && errno == ERANGE);
	CHECK(fgetxattr(s[0], "system.sockprotoname", b, sizeof b) == 12 && strcmp(b, "UNIX-STREAM") == 0);
	CHECK(fgetxattr(d[0], "system.sockprotoname", b, sizeof b) == 5 && strcmp(b, "UNIX") == 0);
	errno = 0;
	CHECK(fgetxattr(s[0], "system.sockprotoname", b, 4) == -1 && errno == ERANGE);
	errno = 0;
	CHECK(fsetxattr(s[0], "system.sockprotoname", "v", 1, 0) == -1 && errno == EOPNOTSUPP);
	errno = 0;
	CHECK(fgetxattr(p[0], "system.sockprotoname", b, sizeof b) == -1 && errno == EOPNOTSUPP);
	int t = socket(AF_INET, SOCK_STREAM, 0), u = socket(AF_INET6, SOCK_DGRAM, 0);
	CHECK(t >= 0 && fgetxattr(t, "system.sockprotoname", b, 4) == 4 && strcmp(b, "TCP") == 0);
	CHECK(u >= 0 && fgetxattr(u, "system.sockprotoname", b, sizeof b) == 6 && strcmp(b, "UDPv6") == 0);
	errno = 0;
	CHECK(getxattr("/dev/null", "user.a", b, sizeof b) == -1 && errno == ENODATA);
	errno = 0;
	CHECK(setxattr("/dev/null", "user.a", "v", 1, 0) == -1 && errno == EPERM);
	errno = 0;
	CHECK(getxattr("/dev/null", "foo.a", b, sizeof b) == -1 && errno == EOPNOTSUPP);
	CHECK(listxattr("/dev/null", NULL, 0) == 0);
	static char big[65537];
	errno = 0;
	CHECK(fsetxattr(p[0], "user.a", big, sizeof big, 0) == -1 && errno == E2BIG);
	errno = 0;
	CHECK(fsetxattr(ev, "security.a", big, sizeof big, 0) == -1 && errno == E2BIG);
	errno = 0;
	CHECK(fsetxattr(s[0], "user.a", "v", 1, 4) == -1 && errno == EINVAL);
	close(p[0]), close(p[1]), close(s[0]), close(s[1]), close(d[0]), close(d[1]), close(ev), close(t), close(u);
}

/* An epoll holding an epoll sees a write into a pipe the inner one watches at
   once, as the kernel's synchronous wake-up puts it there: level-triggered
   while the pipe holds bytes, edge-triggered once per write, nothing once it
   is drained. */
static int epReady(int ep) {
	struct epoll_event e[4];
	int n = epoll_wait(ep, e, 4, 0);
	return n <= 0 ? n : (int)e[0].events;
}

static void nestedEpoll(void) {
	const char *what = "nested-epoll";
	int p[2];
	char c;
	CHECK(pipe(p) == 0);
	int in = epoll_create1(0), lt = epoll_create1(0), et = epoll_create1(0);
	struct epoll_event e = {.events = EPOLLIN};
	CHECK(epoll_ctl(in, EPOLL_CTL_ADD, p[0], &e) == 0 && epoll_ctl(lt, EPOLL_CTL_ADD, in, &e) == 0);
	e.events = EPOLLIN | EPOLLET;
	CHECK(epoll_ctl(et, EPOLL_CTL_ADD, in, &e) == 0);
	CHECK(epReady(lt) == 0 && epReady(et) == 0);
	CHECK(write(p[1], "x", 1) == 1);
	CHECK(epReady(lt) == EPOLLIN);
	CHECK(epReady(et) == EPOLLIN);
	CHECK(epReady(lt) == EPOLLIN);
	CHECK(epReady(et) == 0);
	CHECK(read(p[0], &c, 1) == 1);
	CHECK(epReady(lt) == 0 && epReady(et) == 0);
	CHECK(write(p[1], "x", 1) == 1);
	CHECK(epReady(in) == EPOLLIN);
	CHECK(read(p[0], &c, 1) == 1);
	CHECK(epReady(lt) == 0 && epReady(et) == 0 && epReady(in) == 0);
	close(p[0]), close(p[1]), close(in), close(lt), close(et);
}

static int raceEp[2], raceRet[2];
static volatile int raceGo[2], raceDone[2];

static void *nestRacer(void *arg) {
	int i = (int)(long)arg;
	for (int gen = 1;; gen++) {
		while (__atomic_load_n(&raceGo[i], __ATOMIC_ACQUIRE) < gen)
			;
		if (raceEp[0] < 0)
			return 0;
		struct epoll_event e = {.events = EPOLLIN};
		raceRet[i] = epoll_ctl(raceEp[i], EPOLL_CTL_ADD, raceEp[1 - i], &e);
		__atomic_store_n(&raceDone[i], gen, __ATOMIC_RELEASE);
	}
}

static void nestLoopRace(void) {
	const char *what = "nest-loop-race";
	pthread_t t[2];
	for (long i = 0; i < 2; i++)
		CHECK(pthread_create(&t[i], 0, nestRacer, (void *)i) == 0);
	int both = 0;
	for (int gen = 1; gen <= 3000; gen++) {
		raceEp[0] = epoll_create1(0), raceEp[1] = epoll_create1(0);
		for (int i = 0; i < 2; i++)
			__atomic_store_n(&raceGo[i], gen, __ATOMIC_RELEASE);
		for (int i = 0; i < 2; i++)
			while (__atomic_load_n(&raceDone[i], __ATOMIC_ACQUIRE) < gen)
				;
		both += raceRet[0] == 0 && raceRet[1] == 0;
		close(raceEp[0]), close(raceEp[1]);
	}
	CHECK(both == 0);
	raceEp[0] = -1;
	for (int i = 0; i < 2; i++)
		__atomic_store_n(&raceGo[i], 3001, __ATOMIC_RELEASE);
	pthread_join(t[0], 0), pthread_join(t[1], 0);
}

static int fdinfo(int fd, char *b, int n) {
	char p[64];
	snprintf(p, sizeof p, "/proc/self/fdinfo/%d", fd);
	int f = open(p, O_RDONLY);
	int r = f < 0 ? -1 : read(f, b, n - 1);
	b[r > 0 ? r : 0] = 0;
	close(f);
	return r;
}

// /proc/self/fdinfo of the anonymous kinds: the common lines with the shared
// inode and the open flags, then each kind's own.
static void fdinfos(void) {
	const char *what = "fdinfo";
	char b[1024], want[128];
	struct stat st;
	int ev = eventfd(3, EFD_SEMAPHORE);
	CHECK(fstat(ev, &st) == 0 && fdinfo(ev, b, sizeof b) > 0);
	snprintf(want, sizeof want, "ino:\t%lu\n", (unsigned long)st.st_ino);
	CHECK(strstr(b, "pos:\t0\nflags:\t02\n") != NULL && strstr(b, want) != NULL);
	CHECK(strstr(b, "eventfd-count:                3\n") && strstr(b, "eventfd-id: ") && strstr(b, "eventfd-semaphore: 1\n"));
	/* eventfd ids are the lowest free, as the kernel's ida hands them out:
	   a closed eventfd's id goes to the next one */
	int e1 = eventfd(0, 0), e2 = eventfd(0, 0), id1 = -1, id2 = -2, id3 = -3;
	CHECK(fdinfo(e1, b, sizeof b) > 0 && sscanf(strstr(b, "eventfd-id: "), "eventfd-id: %d", &id1) == 1);
	CHECK(fdinfo(e2, b, sizeof b) > 0 && sscanf(strstr(b, "eventfd-id: "), "eventfd-id: %d", &id2) == 1 && id2 != id1);
	close(e1);
	e1 = eventfd(0, 0);
	CHECK(fdinfo(e1, b, sizeof b) > 0 && sscanf(strstr(b, "eventfd-id: "), "eventfd-id: %d", &id3) == 1 && id3 == id1);
	close(e1), close(e2);
	sigset_t m;
	sigemptyset(&m);
	sigaddset(&m, SIGUSR1);
	int sf = signalfd(-1, &m, SFD_CLOEXEC);
	CHECK(fdinfo(sf, b, sizeof b) > 0 && strstr(b, "flags:\t02000002\n") && strstr(b, "sigmask:\t0000000000000200\n"));
	int tf = timerfd_create(CLOCK_MONOTONIC, 0);
	struct itimerspec it = {{1, 0}, {50, 0}};
	CHECK(timerfd_settime(tf, 0, &it, 0) == 0 && fdinfo(tf, b, sizeof b) > 0);
	/* the time left is at most the 50 s set: a coarse host clock may not have moved */
	CHECK(strstr(b, "clockid: 1\nticks: 0\nsettime flags: 00\nit_value: (") && strstr(b, "it_interval: (1, 0)\n"));
	CHECK(strstr(b, "it_value: (49, ") || strstr(b, "it_value: (50, 0)"));
	int in = inotify_init1(IN_NONBLOCK);
	CHECK(fdinfo(in, b, sizeof b) > 0 && strstr(b, "flags:\t04000\n"));
	/* inotify watches: newest first, the watched inode and its device, the
	   user's mask; the file handle that may follow depends on the filesystem */
	struct stat dst, sst;
	CHECK(stat("/tmp", &dst) == 0 && stat("/", &sst) == 0);
	CHECK(inotify_add_watch(in, "/tmp", IN_CREATE | IN_DELETE) == 1 && inotify_add_watch(in, "/", IN_ACCESS | IN_ONESHOT) == 2);
	CHECK(inotify_add_watch(in, "/tmp", IN_MODIFY | IN_MASK_ADD) == 1 && fdinfo(in, b, sizeof b) > 0);
	snprintf(want, sizeof want, "inotify wd:2 ino:%lx sdev:%x mask:80000001 ignored_mask:0 ", (unsigned long)sst.st_ino,
		(unsigned)(major(sst.st_dev) << 20 | minor(sst.st_dev)));
	char *w2 = strstr(b, want);
	snprintf(want, sizeof want, "inotify wd:1 ino:%lx sdev:%x mask:302 ignored_mask:0 ", (unsigned long)dst.st_ino,
		(unsigned)(major(dst.st_dev) << 20 | minor(dst.st_dev)));
	char *w1 = strstr(b, want);
	CHECK(w2 && w1 && w2 < w1);
	int pf = syscall(SYS_pidfd_open, getpid(), 0);
	snprintf(want, sizeof want, "Pid:\t%d\nNSpid:\t%d\n", getpid(), getpid());
	CHECK(fdinfo(pf, b, sizeof b) > 0 && strstr(b, "flags:\t02000002\n") && strstr(b, want));
	int ep = epoll_create1(0);
	struct epoll_event e = {.events = EPOLLIN | EPOLLET, .data.u64 = 0x1234567890};
	CHECK(ep >= 0 && epoll_ctl(ep, EPOLL_CTL_ADD, ev, &e) == 0 && fdinfo(ep, b, sizeof b) > 0);
	snprintf(want, sizeof want, "tfd: %8d events: %8x data: %16llx  pos:0 ino:%lx sdev:%x\n", ev, EPOLLIN | EPOLLET | EPOLLERR | EPOLLHUP, 0x1234567890ULL,
		(unsigned long)st.st_ino, (unsigned)(major(st.st_dev) << 20 | minor(st.st_dev)));
	CHECK(strstr(b, want) != NULL);
	close(ep);
	int p[2];
	CHECK(pipe(p) == 0 && fdinfo(p[0], b, sizeof b) > 0 && strstr(b, "flags:\t00\n"));
	CHECK(fdinfo(p[1], b, sizeof b) > 0 && strstr(b, "flags:\t01\n"));
	/* flags are the guest architecture's own bits, as F_GETFL gives them */
	int mf = memfd_create("fi", 0);
	snprintf(want, sizeof want, "flags:\t0%o\n", fcntl(mf, F_GETFL));
	CHECK(mf >= 0 && fdinfo(mf, b, sizeof b) > 0 && strstr(b, want));
	close(mf);
	close(ev), close(sf), close(tf), close(in), close(pf), close(p[0]), close(p[1]);
}

/* A pipe's or socket's /proc/self/fd link names its inode as fstat reports
   it; a socket cannot be opened through it; a lock on a stream is relative to
   an offset of 0 and a size of 0. */
static void streams(void) {
	const char *what = "streams";
	int p[2], s[2];
	CHECK(pipe(p) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, s) == 0);
	struct stat st;
	char path[64], link[64], want[64];
	CHECK(fstat(p[0], &st) == 0);
	snprintf(path, sizeof path, "/proc/self/fd/%d", p[0]);
	snprintf(want, sizeof want, "pipe:[%lu]", (unsigned long)st.st_ino);
	ssize_t n = readlink(path, link, sizeof link - 1);
	CHECK(n > 0 && (link[n] = 0, strcmp(link, want) == 0));
	CHECK(fstat(s[0], &st) == 0);
	snprintf(path, sizeof path, "/proc/self/fd/%d", s[0]);
	snprintf(want, sizeof want, "socket:[%lu]", (unsigned long)st.st_ino);
	n = readlink(path, link, sizeof link - 1);
	CHECK(n > 0 && (link[n] = 0, strcmp(link, want) == 0));
	CHECK(open(path, O_RDWR) == -1 && errno == ENXIO);
	snprintf(path, sizeof path, "/proc/self/fd/%d", p[1]);
	int w = open(path, O_WRONLY);
	CHECK(w >= 0 && write(w, "ab", 2) == 2);
	int q = -1;
	CHECK(ioctl(p[0], FIONREAD, &q) == 0 && q == 2);
	struct flock fl = {.l_type = F_RDLCK, .l_whence = SEEK_CUR, .l_start = 0, .l_len = 1};
	CHECK(fcntl(p[0], F_SETLK, &fl) == 0);
	fl = (struct flock){.l_type = F_WRLCK, .l_whence = SEEK_END, .l_start = 0, .l_len = 1};
	CHECK(fcntl(w, F_GETLK, &fl) == 0 && fl.l_type == F_UNLCK);
	CHECK(lseek(p[0], 0, SEEK_CUR) == -1 && errno == ESPIPE);
	close(w), close(p[0]), close(p[1]), close(s[0]), close(s[1]);
}

/* A pipe's two ends are one pipefs inode: their fstat, their /proc/self/fd
   links and a stat through them, their fdinfo's ino and mnt_id, and an end
   reopened through a link all name it. */
static void pipeInode(void) {
	const char *what = "pipeinode";
	int p[2];
	CHECK(pipe(p) == 0);
	struct stat r, w, st;
	CHECK(fstat(p[0], &r) == 0 && fstat(p[1], &w) == 0);
	CHECK(r.st_ino == w.st_ino && r.st_dev == w.st_dev && S_ISFIFO(w.st_mode));
	char path[2][64], link[2][64], info[2][256], want[64];
	snprintf(want, sizeof want, "pipe:[%lu]", (unsigned long)r.st_ino);
	for (int i = 0; i < 2; i++) {
		snprintf(path[i], sizeof path[i], "/proc/self/fd/%d", p[i]);
		ssize_t n = readlink(path[i], link[i], sizeof link[i] - 1);
		CHECK(n > 0 && (link[i][n] = 0, strcmp(link[i], want) == 0));
		CHECK(stat(path[i], &st) == 0 && st.st_ino == r.st_ino && st.st_dev == r.st_dev);
		CHECK(fdinfo(p[i], info[i], sizeof info[i]) > 0 && strstr(info[i], "mnt_id:"));
	}
	char *m0 = strstr(info[0], "mnt_id:"), *m1 = strstr(info[1], "mnt_id:");
	CHECK(m0 && m1 && strcmp(m0, m1) == 0);
	snprintf(want, sizeof want, "\nino:\t%lu\n", (unsigned long)r.st_ino);
	CHECK(strstr(info[0], want) != NULL);
	int o = open(path[1], O_RDONLY);
	CHECK(o >= 0 && fstat(o, &st) == 0 && st.st_ino == r.st_ino && st.st_dev == r.st_dev);
	close(o), close(p[0]), close(p[1]);
}

/* splice waits as the file read from does: SPLICE_F_NONBLOCK reaches a pipe
   and a unix stream socket; a wait for data is cut short by a signal whose
   handler does not restart calls (EINTR). A periodic timer makes the signal
   arrive while the call waits. */
static void onAlarm(int sig) { (void)sig; }

static void splices(void) {
	const char *what = "splice";
	int p[2], q[2], s[2];
	CHECK(pipe(p) == 0 && pipe(q) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, s) == 0);
	errno = 0;
	CHECK(splice(s[1], NULL, p[1], NULL, 4, SPLICE_F_NONBLOCK) == -1 && errno == EAGAIN);
	errno = 0;
	CHECK(splice(q[0], NULL, p[1], NULL, 4, SPLICE_F_NONBLOCK) == -1 && errno == EAGAIN);
	struct sigaction sa = {.sa_handler = onAlarm}, old;
	CHECK(sigaction(SIGALRM, &sa, &old) == 0);
	struct itimerval it = {{0, 20000}, {0, 20000}}, off = {{0, 0}, {0, 0}};
	CHECK(setitimer(ITIMER_REAL, &it, NULL) == 0);
	errno = 0;
	CHECK(splice(s[1], NULL, p[1], NULL, 4, 0) == -1 && errno == EINTR);
	errno = 0;
	CHECK(splice(q[0], NULL, s[0], NULL, 4, 0) == -1 && errno == EINTR);
	errno = 0;
	CHECK(splice(q[0], NULL, p[1], NULL, 4, 0) == -1 && errno == EINTR);
	CHECK(setitimer(ITIMER_REAL, &off, NULL) == 0 && sigaction(SIGALRM, &old, NULL) == 0);
	close(p[0]), close(p[1]), close(q[0]), close(q[1]), close(s[0]), close(s[1]);
}

/* splice from a pipe takes only what the output took, the rest stays in the
   pipe; into a pipe it moves at most the pipe's room. The O_NONBLOCK of the
   side that is not a pipe, or of either pipe, makes it nonblocking. */
static void spliceKeeps(void) {
	const char *what = "splicekeep";
	static char page[4096];
	int p[2], q[2], s[2], n = 0;
	char b[16];
	CHECK(pipe(p) == 0 && pipe(q) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, s) == 0);
	CHECK(fcntl(s[1], F_SETFL, O_NONBLOCK) == 0);
	while (write(s[1], page, sizeof page) > 0) {
	}
	CHECK(write(p[1], "abc", 3) == 3);
	errno = 0;
	CHECK(splice(p[0], NULL, s[1], NULL, 3, 0) == -1 && errno == EAGAIN);
	CHECK(ioctl(p[0], FIONREAD, &n) == 0 && n == 3);
	CHECK(fcntl(q[1], F_SETFL, O_NONBLOCK) == 0);
	while (write(q[1], page, sizeof page) > 0) {
	}
	errno = 0;
	CHECK(splice(p[0], NULL, q[1], NULL, 3, 0) == -1 && errno == EAGAIN);
	CHECK(ioctl(p[0], FIONREAD, &n) == 0 && n == 3);
	CHECK(read(p[0], b, sizeof b) == 3 && memcmp(b, "abc", 3) == 0);
	CHECK(fcntl(q[1], F_SETFL, 0) == 0);
	CHECK(read(q[0], page, sizeof page) == 4096);
	CHECK(write(p[1], page, sizeof page) == 4096 && write(p[1], page, sizeof page) == 4096);
	CHECK(splice(p[0], NULL, q[1], NULL, 8192, 0) == 4096);
	CHECK(ioctl(p[0], FIONREAD, &n) == 0 && n == 4096);
	CHECK(read(q[0], page, sizeof page) == 4096);
	int f = open("/proc/self/exe", O_RDONLY);
	CHECK(f >= 0 && splice(f, NULL, q[1], NULL, 65536, 0) == 4096);
	CHECK(lseek(f, 0, SEEK_CUR) == 4096);
	errno = 0;
	CHECK(splice(p[0], NULL, p[1], NULL, 1, 0) == -1 && errno == EINVAL);
	close(f), close(p[0]), close(p[1]), close(q[0]), close(q[1]), close(s[0]), close(s[1]);
}

/* tee duplicates a pipe's bytes into another pipe without taking them. It
   waits, as splice does, for bytes in and room out; it moves nothing between
   one pipe's ends or anything but pipes. */
static volatile int pipes;
static void onPipe(int sig) { (void)sig, pipes++; }

static void tees(void) {
	const char *what = "tee";
	int p[2], q[2], s[2];
	char b[8];
	CHECK(pipe(p) == 0 && pipe(q) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, s) == 0);
	errno = 0;
	CHECK(tee(p[0], q[1], 4, SPLICE_F_NONBLOCK) == -1 && errno == EAGAIN);
	CHECK(tee(p[0], q[1], 0, 0) == 0);
	CHECK(write(p[1], "hello", 5) == 5);
	CHECK(tee(p[0], q[1], 3, 0) == 3);
	CHECK(read(q[0], b, sizeof b) == 3 && memcmp(b, "hel", 3) == 0);
	CHECK(tee(p[0], q[1], 64, 0) == 5);
	CHECK(read(q[0], b, sizeof b) == 5 && memcmp(b, "hello", 5) == 0);
	CHECK(read(p[0], b, sizeof b) == 5 && memcmp(b, "hello", 5) == 0);
	errno = 0;
	CHECK(tee(p[0], p[1], 4, 0) == -1 && errno == EINVAL);
	errno = 0;
	CHECK(tee(s[0], q[1], 4, 0) == -1 && errno == EINVAL);
	errno = 0;
	CHECK(tee(p[0], s[0], 4, 0) == -1 && errno == EINVAL);
	errno = 0;
	CHECK(tee(p[1], q[1], 4, 0) == -1 && errno == EBADF);
	errno = 0;
	CHECK(tee(p[0], q[0], 4, 0) == -1 && errno == EBADF);
	errno = 0;
	CHECK(tee(p[0], q[1], 4, 0x10) == -1 && errno == EINVAL);
	CHECK(fcntl(q[1], F_SETFL, O_NONBLOCK) == 0);
	static char page[4096];
	while (write(q[1], page, sizeof page) > 0) {
	}
	CHECK(fcntl(q[1], F_SETFL, 0) == 0);
	CHECK(write(p[1], "x", 1) == 1);
	errno = 0;
	CHECK(tee(p[0], q[1], 1, SPLICE_F_NONBLOCK) == -1 && errno == EAGAIN);
	struct sigaction sa = {.sa_handler = onAlarm}, old;
	CHECK(sigaction(SIGALRM, &sa, &old) == 0);
	struct itimerval it = {{0, 20000}, {0, 20000}}, off = {{0, 0}, {0, 0}};
	CHECK(setitimer(ITIMER_REAL, &it, NULL) == 0);
	errno = 0;
	CHECK(tee(p[0], q[1], 1, 0) == -1 && errno == EINTR);
	CHECK(setitimer(ITIMER_REAL, &off, NULL) == 0 && sigaction(SIGALRM, &old, NULL) == 0);
	struct sigaction pa = {.sa_handler = onPipe}, pold;
	CHECK(sigaction(SIGPIPE, &pa, &pold) == 0);
	pipes = 0;
	close(q[0]);
	errno = 0;
	CHECK(tee(p[0], q[1], 1, 0) == -1 && errno == EPIPE && pipes == 1);
	close(p[1]);
	CHECK(read(p[0], b, 1) == 1);
	errno = 0;
	CHECK(tee(p[0], q[1], 1, 0) == -1 && errno == EPIPE && pipes == 2);
	close(q[1]);
	CHECK(pipe(q) == 0);
	CHECK(tee(p[0], q[1], 1, 0) == 0);
	close(q[0]);
	errno = 0;
	CHECK(splice(p[0], NULL, q[1], NULL, 1, 0) == -1 && errno == EPIPE && pipes == 3);
	int r[2];
	CHECK(pipe(r) == 0 && write(r[1], "y", 1) == 1);
	errno = 0;
	CHECK(splice(r[0], NULL, q[1], NULL, 1, 0) == -1 && errno == EPIPE && pipes == 4);
	CHECK(write(r[1], "y", 1) == 1);
	close(s[0]);
	errno = 0;
	CHECK(splice(r[0], NULL, s[1], NULL, 1, 0) == -1 && errno == EPIPE && pipes == 5);
	int f = open("/proc/self/exe", O_RDONLY);
	errno = 0;
	CHECK(f >= 0 && sendfile(q[1], f, NULL, 1) == -1 && errno == EPIPE && pipes == 6);
	errno = 0;
	CHECK(sendfile(s[1], f, NULL, 1) == -1 && errno == EPIPE && pipes == 7);
	struct iovec iv = {"z", 1};
	errno = 0;
	CHECK(vmsplice(q[1], &iv, 1, 0) == -1 && errno == EPIPE && pipes == 8);
	CHECK(sigaction(SIGPIPE, &pold, NULL) == 0);
	close(f), close(p[0]), close(q[1]), close(r[0]), close(r[1]), close(s[1]);
}

int main(void) {
	tees();
	splices();
	spliceKeeps();
	synth();
	streams();
	pipeInode();
	procdir();
	pty();
	unnamed();
	nameless();
	fdinfos();
	xattrs();
	nestedEpoll();
	nestLoopRace();
	printf("kinds fails=%d\n", fails);
	return fails != 0;
}
