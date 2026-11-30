// handlecount: opens, closes, creates, renames, removes and lookups leave
// the supervisor's host descriptors where they were. Below argv[1] it makes
// KEEP files once, then runs two rounds; each round looks every kept file up
// and runs N iterations of create, O_PATH open, reopen, rename, unlink, mkdir
// and rmdir of fresh names, prints "round K" and waits for a line on stdin,
// so the test can count its descriptors between rounds. Prints the first
// failed check and "done fails=N".
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define N 12000
#define KEEP 10000

static int fails;

#define CHECK(c, ...)                                           \
	do {                                                    \
		if (!(c)) {                                     \
			if (fails++ < 5) {                      \
				printf("FAIL %d: ", __LINE__);  \
				printf(__VA_ARGS__);            \
				printf(" (errno %d)\n", errno); \
			}                                       \
		}                                               \
	} while (0)

static void round_(int r) {
	char a[64], b[64], p[64];
	struct stat st;
	for (int i = 0; i < KEEP; i++) {
		snprintf(a, sizeof a, "k%d", i);
		CHECK(stat(a, &st) == 0, "stat %s", a);
	}
	for (int i = 0; i < N; i++) {
		snprintf(a, sizeof a, "f%d.%d", r, i);
		snprintf(b, sizeof b, "g%d.%d", r, i);
		int fd = open(a, O_CREAT | O_EXCL | O_WRONLY, 0644);
		CHECK(fd >= 0, "create %s", a);
		CHECK(write(fd, "x", 1) == 1, "write %s", a);
		close(fd);
		int o = open(a, O_PATH);
		CHECK(o >= 0, "O_PATH %s", a);
		snprintf(p, sizeof p, "/proc/self/fd/%d", o);
		fd = open(p, O_RDONLY);
		CHECK(fd >= 0, "reopen %s", a);
		close(fd);
		CHECK(rename(a, b) == 0, "rename %s", a);
		CHECK(fstat(o, &st) == 0 && st.st_size == 1, "fstat O_PATH %s", a);
		if (i % 2) {
			CHECK(unlink(b) == 0, "unlink %s", b);
			fd = open(p, O_RDONLY);
			CHECK(fd >= 0, "reopen unlinked %s", a);
			close(fd);
		}
		close(o);
		if (!(i % 2))
			CHECK(unlink(b) == 0, "unlink %s", b);
		fd = open("keep", O_RDONLY);
		CHECK(fd >= 0, "open keep");
		close(fd);
		snprintf(a, sizeof a, "d%d.%d", r, i);
		CHECK(mkdir(a, 0755) == 0, "mkdir %s", a);
		CHECK(stat(a, &st) == 0, "stat %s", a);
		CHECK(rmdir(a) == 0, "rmdir %s", a);
	}
}

int main(int argc, char **argv) {
	const char *base = argc > 1 ? argv[1] : "/tmp";
	char dir[256];
	snprintf(dir, sizeof dir, "%s/handlecount", base);
	if (mkdir(dir, 0755) != 0 || chdir(dir) != 0) {
		printf("setup %s: errno %d\n", dir, errno);
		return 1;
	}
	int fd = open("keep", O_CREAT | O_WRONLY, 0644);
	CHECK(fd >= 0, "create keep");
	close(fd);
	for (int i = 0; i < KEEP; i++) {
		char a[64];
		snprintf(a, sizeof a, "k%d", i);
		fd = open(a, O_CREAT | O_WRONLY, 0644);
		CHECK(fd >= 0, "create %s", a);
		close(fd);
	}
	char line[16];
	for (int r = 1; r <= 2; r++) {
		round_(r);
		printf("round %d\n", r);
		fflush(stdout);
		if (!fgets(line, sizeof line, stdin))
			break;
	}
	printf("done fails=%d\n", fails);
	return 0;
}
