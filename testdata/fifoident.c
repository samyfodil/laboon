// fifoident: a FIFO open meets the FIFO object, not its name. A writer opens
// through a second hard link of a FIFO whose reader opened the first; once the
// FIFO is renamed away and another takes its name, a nonblocking writer of the
// name finds no reader, while its new name still reaches the first reader.
// Runs below argv[1] (default /tmp). Prints "done fails=N".
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int fails;

#define CHECK(c, ...)                                   \
	do {                                            \
		if (!(c)) {                             \
			fails++;                        \
			printf("FAIL %d: ", __LINE__);  \
			printf(__VA_ARGS__);            \
			printf(" (errno %d)\n", errno); \
		}                                       \
	} while (0)

int main(int argc, char **argv) {
	const char *dir = argc > 1 ? argv[1] : "/tmp";
	char p[256], p2[256], q[256];
	snprintf(p, sizeof p, "%s/fifo", dir);
	snprintf(p2, sizeof p2, "%s/fifo2", dir);
	snprintf(q, sizeof q, "%s/moved", dir);
	unlink(p);
	unlink(p2);
	unlink(q);
	CHECK(mkfifo(p, 0644) == 0, "mkfifo");
	CHECK(link(p, p2) == 0, "link");
	int r = open(p, O_RDONLY | O_NONBLOCK);
	CHECK(r >= 0, "open reader");
	int w = open(p2, O_WRONLY | O_NONBLOCK);
	CHECK(w >= 0, "writer through the second link finds the reader");
	if (w >= 0)
		close(w);

	CHECK(rename(p, q) == 0, "rename");
	CHECK(mkfifo(p, 0644) == 0, "mkfifo impostor");
	w = open(p, O_WRONLY | O_NONBLOCK);
	CHECK(w < 0 && errno == ENXIO, "writer of the new fifo finds no reader: %d", w);
	if (w >= 0)
		close(w);
	w = open(q, O_WRONLY | O_NONBLOCK);
	CHECK(w >= 0, "writer through the moved name finds the reader");
	if (w >= 0) {
		CHECK(write(w, "hi", 2) == 2, "write");
		char b[4] = {0};
		CHECK(read(r, b, sizeof b) == 2 && memcmp(b, "hi", 2) == 0, "read %s", b);
		close(w);
	}
	close(r);
	unlink(p);
	unlink(p2);
	unlink(q);
	printf("done fails=%d\n", fails);
	return fails != 0;
}
