// A FIFO under a read-only mount still carries data: Linux refuses a write
// open there only for regular files, directories and symlinks. The FIFO is
// argv[1], a regular file beside it argv[2].
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int fails;
#define CHECK(c)                                                                          \
	do {                                                                                  \
		if (!(c)) {                                                                       \
			printf("FAIL line %d: %s (errno %d %s)\n", __LINE__, #c, errno, strerror(errno)); \
			fails++;                                                                      \
		}                                                                                 \
	} while (0)

int main(int argc, char **argv) {
	if (argc != 3)
		return 2;
	errno = 0;
	CHECK(open(argv[2], O_WRONLY) == -1 && errno == EROFS);

	int rw = open(argv[1], O_RDWR | O_NONBLOCK);
	CHECK(rw >= 0);
	CHECK(write(rw, "ab", 2) == 2);
	char b[4] = {0};
	CHECK(read(rw, b, sizeof b) == 2 && memcmp(b, "ab", 2) == 0);

	int r = open(argv[1], O_RDONLY | O_NONBLOCK);
	int w = open(argv[1], O_WRONLY | O_NONBLOCK);
	CHECK(r >= 0 && w >= 0);
	CHECK(write(w, "c", 1) == 1);
	CHECK(read(r, b, sizeof b) == 1 && b[0] == 'c');
	close(rw);
	close(w);
	errno = 0;
	CHECK(read(r, b, sizeof b) == 0);
	close(r);

	if (fails == 0)
		printf("ROFIFO-OK\n");
	return fails != 0;
}
