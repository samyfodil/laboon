// memfd seals hold whichever call writes: F_SEAL_GROW refuses a write past
// the end (write, pwrite, writev) but not one inside it, F_SEAL_SHRINK a
// smaller ftruncate, F_SEAL_WRITE every write.
// Linking an O_TMPFILE file gives its bytes a name.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

static int fails;
#define CHECK(c)                                                                          \
	do {                                                                                  \
		if (!(c)) {                                                                       \
			printf("FAIL line %d: %s (errno %d %s)\n", __LINE__, #c, errno, strerror(errno)); \
			fails++;                                                                      \
		}                                                                                 \
	} while (0)

int main(void) {
	int fd = memfd_create("seal", MFD_ALLOW_SEALING);
	CHECK(fd >= 0);
	CHECK(write(fd, "abcd", 4) == 4);
	CHECK(fcntl(fd, F_ADD_SEALS, F_SEAL_GROW | F_SEAL_SHRINK) == 0);
	CHECK(pwrite(fd, "XY", 2, 1) == 2);
	errno = 0;
	CHECK(pwrite(fd, "XY", 2, 3) == -1 && errno == EPERM);
	errno = 0;
	CHECK(write(fd, "e", 1) == -1 && errno == EPERM);
	struct iovec v[2] = {{"1", 1}, {"2", 1}};
	CHECK(lseek(fd, 2, SEEK_SET) == 2 && writev(fd, v, 2) == 2);
	errno = 0;
	CHECK(writev(fd, v, 2) == -1 && errno == EPERM);
	errno = 0;
	CHECK(ftruncate(fd, 2) == -1 && errno == EPERM);
	char b[8] = {0};
	CHECK(pread(fd, b, sizeof b, 0) == 4 && memcmp(b, "aX12", 4) == 0);

	CHECK(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE) == 0);
	errno = 0;
	CHECK(pwrite(fd, "z", 1, 0) == -1 && errno == EPERM);
	char *m = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0);
	CHECK(m != MAP_FAILED && memcmp(m, "aX12", 4) == 0);
	CHECK(fcntl(fd, F_GET_SEALS) == (F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_WRITE));
	close(fd);

	int t = open("/tmp", O_TMPFILE | O_RDWR, 0640);
	CHECK(t >= 0);
	CHECK(writev(t, v, 2) == 2);
	unlink("/tmp/memfdseal-linked");
	char pp[64];
	snprintf(pp, sizeof pp, "/proc/self/fd/%d", t);
	CHECK(linkat(AT_FDCWD, pp, AT_FDCWD, "/tmp/memfdseal-linked", AT_SYMLINK_FOLLOW) == 0);
	int l = open("/tmp/memfdseal-linked", O_RDONLY);
	memset(b, 0, sizeof b);
	CHECK(l >= 0 && read(l, b, sizeof b) == 2 && memcmp(b, "12", 2) == 0);
	unlink("/tmp/memfdseal-linked");

	if (fails == 0)
		printf("MEMFDSEAL-OK\n");
	return fails != 0;
}
