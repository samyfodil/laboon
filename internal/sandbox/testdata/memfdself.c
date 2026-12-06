// A container runtime's self-clone (crun, runc): copy this binary into a
// sealed memfd and execveat it with AT_EMPTY_PATH. The new image's
// /proc/self/exe is that memfd: opening it gives the same sealed file, its
// link reads "/memfd:<name> (deleted)", and its identity is the memfd's.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define SEALS (F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE)
#define KEEP 9

extern char **environ;
static int fails;
#define CHECK(c)                                                                          \
	do {                                                                                  \
		if (!(c)) {                                                                       \
			printf("FAIL line %d: %s (errno %d %s)\n", __LINE__, #c, errno, strerror(errno)); \
			fails++;                                                                      \
		}                                                                                 \
	} while (0)

static int child(void) {
	int fd = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
	CHECK(fd >= 0);
	CHECK(fcntl(fd, F_GET_SEALS) == SEALS);
	char l[256] = {0};
	CHECK(readlink("/proc/self/exe", l, sizeof l - 1) > 0);
	CHECK(strcmp(l, "/memfd:laboon-self (deleted)") == 0);
	struct stat a, b, c;
	CHECK(fstat(fd, &a) == 0 && fstat(KEEP, &b) == 0 && stat("/proc/self/exe", &c) == 0);
	CHECK(a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_size == b.st_size);
	CHECK(c.st_dev == b.st_dev && c.st_ino == b.st_ino);
	char kp[32];
	snprintf(kp, sizeof kp, "/proc/self/fd/%d", KEEP);
	CHECK(stat(kp, &c) == 0 && c.st_dev == b.st_dev && c.st_ino == b.st_ino);
	CHECK(a.st_nlink == 0);
	char h[4];
	CHECK(pread(fd, h, 4, 0) == 4 && memcmp(h, "\177ELF", 4) == 0);
	errno = 0;
	CHECK(fcntl(fd, F_ADD_SEALS, F_SEAL_FUTURE_WRITE) == -1 && errno == EPERM);
	printf(fails ? "FAILED %d\n" : "MEMFDSELF-OK\n", fails);
	return fails != 0;
}

int main(int argc, char **argv) {
	if (argc > 1 && strcmp(argv[1], "cloned") == 0)
		return child();
	int self = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
	CHECK(self >= 0);
	errno = 0;
	CHECK(fcntl(self, F_GET_SEALS) == -1 && errno == EINVAL);
	int mfd = memfd_create("laboon-self", MFD_ALLOW_SEALING | MFD_CLOEXEC);
	CHECK(mfd >= 0);
	char buf[65536];
	ssize_t n;
	while ((n = read(self, buf, sizeof buf)) > 0)
		CHECK(write(mfd, buf, n) == n);
	close(self);
	CHECK(fcntl(mfd, F_ADD_SEALS, SEALS) == 0);
	CHECK(fcntl(mfd, F_GET_SEALS) == SEALS);
	CHECK(dup2(mfd, KEEP) == KEEP);
	if (fails) {
		printf("FAILED %d\n", fails);
		return 1;
	}
	char *av[] = {argv[0], "cloned", 0};
	syscall(SYS_execveat, mfd, "", av, environ, AT_EMPTY_PATH);
	perror("execveat");
	return 1;
}
