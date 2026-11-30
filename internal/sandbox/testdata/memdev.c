// The memory devices behave as Linux's drivers/char/mem.c and random.c: null
// reads end of file and takes any write, zero and full read zeros, full fails
// writes with ENOSPC, the random devices read random bytes, every lseek leaves
// the position at 0, a mapping of /dev/zero is zeroed anonymous memory (shared
// across fork when MAP_SHARED), the same holds for a mknod'd node and a
// /proc/self/fd reopen, and none of them can be truncated, fsync'd or polled
// by epoll. /dev/tty with no controlling terminal is ENXIO.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
#define CHECK(c)                                                       \
	do {                                                               \
		if (!(c)) {                                                    \
			printf("FAIL %s:%d %s errno=%d\n", path, __LINE__, #c, errno); \
			fails++;                                                   \
		}                                                              \
	} while (0)

static int allzero(const unsigned char *b, int n) {
	for (int i = 0; i < n; i++)
		if (b[i])
			return 0;
	return 1;
}

static void dev(const char *path, int minor) {
	struct stat st;
	CHECK(stat(path, &st) == 0 && S_ISCHR(st.st_mode) && major(st.st_rdev) == 1 && minor(st.st_rdev) == (unsigned)minor);
	int fd = open(path, O_RDWR);
	CHECK(fd >= 0);
	if (fd < 0)
		return;
	CHECK(fstat(fd, &st) == 0 && S_ISCHR(st.st_mode) && minor(st.st_rdev) == (unsigned)minor);
	unsigned char b[3000];
	memset(b, 0xaa, sizeof b);
	ssize_t r = read(fd, b, sizeof b);
	switch (minor) {
	case 3:
		CHECK(r == 0);
		break;
	case 5:
	case 7:
		CHECK(r == (ssize_t)sizeof b && allzero(b, sizeof b));
		break;
	default:
		CHECK(r == (ssize_t)sizeof b && !allzero(b, sizeof b));
	}
	memset(b, 0x55, sizeof b);
	struct iovec iov[2] = {{b, 10}, {b + 100, 20}};
	r = readv(fd, iov, 2);
	CHECK(r == (minor == 3 ? 0 : 30));
	if (minor == 5)
		CHECK(allzero(b, 10) && allzero(b + 100, 20) && b[10] == 0x55);
	r = pread(fd, b, 7, 12345);
	CHECK(r == (minor == 3 ? 0 : 7));
	errno = 0;
	r = write(fd, "hello", 5);
	if (minor == 7)
		CHECK(r == -1 && errno == ENOSPC);
	else
		CHECK(r == 5);
	r = pwrite(fd, "hello", 5, 99);
	CHECK(minor == 7 ? r == -1 && errno == ENOSPC : r == 5);
	CHECK(lseek(fd, 100, SEEK_SET) == 0);
	CHECK(lseek(fd, 0, SEEK_CUR) == 0);
	CHECK(lseek(fd, 0, 99) == -1 && errno == EINVAL);
	// write(2) of nothing still reaches the driver; writev of nothing does not.
	errno = 0;
	r = write(fd, "", 0);
	CHECK(minor == 7 ? r == -1 && errno == ENOSPC : r == 0);
	struct iovec none = {b, 0};
	CHECK(writev(fd, &none, 1) == 0 && pwritev(fd, &none, 1, 0) == 0);
	CHECK(ftruncate(fd, 0) == -1 && errno == EINVAL);
	CHECK(fsync(fd) == -1 && errno == EINVAL);
	int n;
	CHECK(ioctl(fd, FIONREAD, &n) == -1 && errno == (minor >= 8 ? EINVAL : ENOTTY));
	int ep = epoll_create1(0);
	struct epoll_event ev = {.events = EPOLLIN};
	if (minor < 8)
		CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == -1 && errno == EPERM);
	close(ep);
	// A reopen through /proc/self/fd is a new description of the same device.
	char p[64];
	snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
	int fd2 = open(p, O_RDONLY);
	CHECK(fd2 >= 0);
	CHECK(read(fd2, b, 4) == (minor == 3 ? 0 : 4));
	CHECK(write(fd2, "x", 1) == -1 && errno == EBADF);
	close(fd2);
	CHECK(flock(fd, LOCK_EX | LOCK_NB) == 0 && flock(fd, LOCK_UN) == 0);
	struct flock fl = {.l_type = F_RDLCK, .l_whence = SEEK_SET};
	CHECK(fcntl(fd, F_SETLK, &fl) == 0);
	int wo = open(path, O_WRONLY);
	CHECK(wo >= 0 && read(wo, b, 1) == -1 && errno == EBADF);
	close(wo);
	close(fd);
}

int main(void) {
	const char *path = "main";
	dev("/dev/null", 3);
	dev("/dev/zero", 5);
	dev("/dev/full", 7);
	dev("/dev/random", 8);
	dev("/dev/urandom", 9);

	// A node made with mknod is the same device.
	CHECK(mknod("/tmp/myzero", S_IFCHR | 0666, makedev(1, 5)) == 0 || errno == EEXIST);
	CHECK(mknod("/tmp/myfull", S_IFCHR | 0666, makedev(1, 7)) == 0 || errno == EEXIST);
	dev("/tmp/myzero", 5);
	dev("/tmp/myfull", 7);

	// mmap of /dev/zero: anonymous memory; MAP_SHARED is shared with a fork child.
	int z = open("/dev/zero", O_RDWR);
	CHECK(z >= 0);
	unsigned char *m = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE, z, 0);
	CHECK(m != MAP_FAILED);
	if (m != MAP_FAILED) {
		CHECK(allzero(m, 8192));
		m[100] = 7;
		CHECK(m[100] == 7);
	}
	volatile unsigned char *s = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, z, 0);
	CHECK(s != MAP_FAILED);
	if (s != MAP_FAILED) {
		pid_t c = fork();
		if (c == 0) {
			s[5] = 42;
			_exit(0);
		}
		int wst;
		waitpid(c, &wst, 0);
		CHECK(s[5] == 42);
	}
	int nul = open("/dev/null", O_RDWR);
	CHECK(mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, nul, 0) == MAP_FAILED && errno == ENODEV);

	// sendfile into /dev/null and from /dev/zero; splice from /dev/zero.
	int f = open("/tmp/memdev.dat", O_RDWR | O_CREAT | O_TRUNC, 0644);
	CHECK(f >= 0 && write(f, "abcdefgh", 8) == 8);
	off_t off = 0;
	CHECK(sendfile(nul, f, &off, 8) == 8 && off == 8);
	CHECK(sendfile(f, z, NULL, 16) == 16);
	int pp[2];
	CHECK(pipe(pp) == 0);
	CHECK(splice(z, NULL, pp[1], NULL, 32, 0) == 32);
	unsigned char b[32];
	memset(b, 1, sizeof b);
	CHECK(read(pp[0], b, 32) == 32 && allzero(b, 32));
	CHECK(splice(pp[0], NULL, nul, NULL, 1, SPLICE_F_NONBLOCK) == -1 && errno == EAGAIN);

	// No controlling terminal: /dev/tty has no device behind it.
	setsid();
	CHECK(open("/dev/tty", O_RDWR) == -1 && errno == ENXIO);
	CHECK(mknod("/tmp/mytty", S_IFCHR | 0666, makedev(5, 0)) == 0 || errno == EEXIST);
	CHECK(open("/tmp/mytty", O_RDWR) == -1 && errno == ENXIO);
	CHECK(mknod("/tmp/mystrange", S_IFCHR | 0666, makedev(10, 200)) == 0 || errno == EEXIST);
	CHECK(open("/tmp/mystrange", O_RDWR) == -1 && errno == ENXIO);

	if (fails == 0)
		printf("MEMDEV-OK\n");
	return fails != 0;
}
