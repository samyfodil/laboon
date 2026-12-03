// fdjump: /proc/self/fd/N of a regular file is the kernel's magic link to
// the open file's inode. Opening it reaches that file after it is renamed,
// after another file takes its old name, and after its last name is
// unlinked, for writing too when the file's permissions allow it, whatever
// the descriptor's own access; a followed stat reports it; readlink shows its
// name, its new one,
// or the old one marked " (deleted)". Runs below the directory given as
// argv[1] (default /tmp). Prints the failed checks and "done fails=N".
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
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

static char base[PATH_MAX / 2];

static const char *at(const char *rel) {
	static char b[4][PATH_MAX];
	static int i;
	i = (i + 1) % 4;
	snprintf(b[i], sizeof b[i], "%s/%s", base, rel);
	return b[i];
}

static const char *link_of(int fd) {
	static char p[64];
	snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
	return p;
}

static const char *shown(int fd) {
	static char t[PATH_MAX];
	ssize_t n = readlink(link_of(fd), t, sizeof t - 1);
	t[n > 0 ? n : 0] = 0;
	return t;
}

// reached checks that opening fd's link with flags reaches the open file:
// the same inode, holding the content it was written.
static void reached(int fd, int flags, const char *want, const char *when) {
	struct stat a, b;
	CHECK(fstat(fd, &a) == 0, "fstat %s", when);
	int r = open(link_of(fd), flags);
	CHECK(r >= 0, "open its link %s", when);
	if (r < 0)
		return;
	CHECK(fstat(r, &b) == 0 && a.st_ino == b.st_ino && a.st_dev == b.st_dev, "the reopened file is another %s", when);
	char buf[16] = {0};
	CHECK(pread(r, buf, sizeof buf - 1, 0) == (ssize_t)strlen(want) && strcmp(buf, want) == 0, "reopened content %s: %s", when, buf);
	if ((flags & O_ACCMODE) != O_RDONLY) {
		CHECK(pwrite(r, "W", 1, 0) == 1, "write through the reopened link %s", when);
		CHECK(pread(fd, buf, 1, 0) == 1 && buf[0] == 'W', "the write reached the open file %s", when);
		CHECK(pwrite(r, want, 1, 0) == 1, "restore %s", when);
	}
	CHECK(stat(link_of(fd), &b) == 0 && a.st_ino == b.st_ino && a.st_dev == b.st_dev, "stat of its link is another %s", when);
	close(r);
}

int main(int argc, char **argv) {
	snprintf(base, sizeof base, "%s/fdjump", argc > 1 ? argv[1] : "/tmp");
	mkdir(base, 0755);
	int fd = open(at("f"), O_CREAT | O_RDWR | O_TRUNC, 0644);
	CHECK(fd >= 0 && write(fd, "one", 3) == 3, "create f");
	CHECK(strcmp(shown(fd), at("f")) == 0, "link of f: %s", shown(fd));
	reached(fd, O_RDONLY, "one", "named");

	CHECK(rename(at("f"), at("g")) == 0, "rename f g");
	CHECK(strcmp(shown(fd), at("g")) == 0, "link after rename: %s", shown(fd));
	reached(fd, O_RDWR, "one", "after a rename");

	int o = open(at("f"), O_CREAT | O_RDWR | O_TRUNC, 0644);
	CHECK(o >= 0 && write(o, "other", 5) == 5, "create another f");
	close(o);
	reached(fd, O_RDONLY, "one", "with another file at its old name");

	CHECK(rename(at("f"), at("g")) == 0, "rename the other file onto g");
	const char *s = shown(fd);
	size_t n = strlen(s);
	CHECK(n > 10 && strcmp(s + n - 10, " (deleted)") == 0, "link of a replaced file: %s", s);
	reached(fd, O_RDONLY, "one", "replaced");
	reached(fd, O_RDWR, "one", "replaced, for writing");

	int ro = open(at("g"), O_RDONLY);
	CHECK(ro >= 0, "open g");
	CHECK(strcmp(shown(ro), at("g")) == 0, "link of g: %s", shown(ro));
	CHECK(unlink(at("g")) == 0, "unlink g");
	reached(ro, O_RDONLY, "other", "unlinked");
	reached(ro, O_RDWR, "other", "unlinked, for writing through a read-only descriptor's link");
	s = shown(ro);
	n = strlen(s);
	CHECK(n > 10 && strcmp(s + n - 10, " (deleted)") == 0, "link of an unlinked file: %s", s);
	close(ro);
	close(fd);
	rmdir(base);
	printf("done fails=%d\n", fails);
	return fails != 0;
}
