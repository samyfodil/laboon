// fdjump: /proc/self/fd/N of a regular file is the kernel's magic link to
// the open file's inode. Opening it reaches that file after it is renamed,
// after another file takes its old name, and after its last name is
// unlinked, for writing too when the file's permissions allow it, whatever
// the descriptor's own access; a followed stat reports it; readlink shows its
// name, its new one,
// or the old one marked " (deleted)". The same holds for a file of the image
// root's read-only layer (/fdjump-lower, /fdjump-lower2), except that one
// whose last name is gone opens for writing no more (EEXIST: its copy-up
// finds the whiteout at its name, as Linux's does). execve of a file, by its
// name or its link, fails with ETXTBSY while a file is open on it for
// writing, a program of the image renamed after its copy-up (/fdjump-lowexe)
// an unnamed file or a memfd reopened for writing too, and a memfd's
// reopen shares its seals. Runs below the directory given as argv[1] (default /tmp). Prints
// the failed checks and "done fails=N".
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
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

// runs runs p in a child: its exit status, or -errno where execve failed.
static int runs(const char *p) {
	int pfd[2];
	if (pipe2(pfd, O_CLOEXEC) != 0)
		return -1000;
	pid_t c = fork();
	if (c == 0) {
		char *av[] = {"fdjump", "-run", 0};
		execv(p, av);
		int e = errno;
		write(pfd[1], &e, sizeof e);
		_exit(99);
	}
	close(pfd[1]);
	int e = 0, st = 0;
	ssize_t n = read(pfd[0], &e, sizeof e);
	close(pfd[0]);
	waitpid(c, &st, 0);
	if (n == sizeof e)
		return -e;
	return WIFEXITED(st) ? WEXITSTATUS(st) : -2000;
}

// busy checks that a program open for writing does not run, by its name or
// by its link, until its writer is closed.
static void busy(void) {
	int src = open("/proc/self/exe", O_RDONLY);
	int w = open(at("x"), O_CREAT | O_WRONLY | O_TRUNC, 0755);
	CHECK(src >= 0 && w >= 0, "open the program and x");
	char buf[65536];
	ssize_t n;
	while ((n = read(src, buf, sizeof buf)) > 0)
		CHECK(write(w, buf, n) == n, "copy the program");
	close(src);
	int r = open(at("x"), O_RDONLY);
	CHECK(r >= 0, "open x");
	int e = runs(link_of(w));
	CHECK(e == -ETXTBSY, "exec the link of a file open for writing: %d", e);
	e = runs(at("x"));
	CHECK(e == -ETXTBSY, "exec a file open for writing: %d", e);
	e = runs(link_of(r));
	CHECK(e == -ETXTBSY, "exec the read-only link of a file open for writing: %d", e);
	close(w);
	e = runs(link_of(r));
	CHECK(e == 7, "exec the link of a file with no writer: %d", e);
	e = runs(at("x"));
	CHECK(e == 7, "exec a file with no writer: %d", e);
	close(r);
	unlink(at("x"));
}

// lower checks the links of files of the image root's read-only layer.
static void lower(void) {
	int fd = open("/fdjump-lower", O_RDONLY);
	CHECK(fd >= 0, "open a file of the image");
	CHECK(rename("/fdjump-lower", "/fdjump-moved") == 0, "rename a file of the image");
	CHECK(strcmp(shown(fd), "/fdjump-moved") == 0, "link of a renamed file of the image: %s", shown(fd));
	int r = open(link_of(fd), O_RDWR);
	CHECK(r >= 0, "open the link of a renamed file of the image for writing");
	char buf[16] = {0};
	CHECK(r >= 0 && pread(r, buf, sizeof buf - 1, 0) == 3 && strcmp(buf, "low") == 0, "its content: %s", buf);
	CHECK(r >= 0 && pwrite(r, "W", 1, 0) == 1, "write through its link");
	close(r);
	r = open("/fdjump-moved", O_RDONLY);
	memset(buf, 0, sizeof buf);
	CHECK(r >= 0 && pread(r, buf, sizeof buf - 1, 0) == 3 && strcmp(buf, "Wow") == 0, "the write reached its new name: %s", buf);
	close(r);
	close(fd);
	unlink("/fdjump-moved");

	fd = open("/fdjump-lower2", O_RDONLY);
	CHECK(fd >= 0, "open another file of the image");
	CHECK(unlink("/fdjump-lower2") == 0, "unlink a file of the image");
	r = open(link_of(fd), O_RDONLY);
	memset(buf, 0, sizeof buf);
	CHECK(r >= 0 && pread(r, buf, sizeof buf - 1, 0) == 4 && strcmp(buf, "low2") == 0, "the link of an unlinked file of the image: %s", buf);
	close(r);
	CHECK(strcmp(shown(fd), "/fdjump-lower2 (deleted)") == 0, "link of an unlinked file of the image: %s", shown(fd));
	r = open(link_of(fd), O_RDWR);
	CHECK(r < 0 && errno == EEXIST, "open the link of an unlinked file of the image for writing: %d", r);
	if (r >= 0)
		close(r);
	close(fd);

	int w = open("/fdjump-lowexe", O_WRONLY);
	CHECK(w >= 0, "open a program of the image for writing");
	int e = runs("/fdjump-lowexe");
	CHECK(e == -ETXTBSY, "exec a program of the image open for writing: %d", e);
	CHECK(rename("/fdjump-lowexe", "/fdjump-lowexe2") == 0, "rename a program of the image");
	e = runs("/fdjump-lowexe2");
	CHECK(e == -ETXTBSY, "exec a renamed program of the image open for writing: %d", e);
	close(w);
	e = runs("/fdjump-lowexe2");
	CHECK(e == 7, "exec a renamed program of the image with no writer: %d", e);
	unlink("/fdjump-lowexe2");
}

// tmpbusy checks that a writable reopen of an unnamed file's link counts as
// a writer of it.
static void tmpbusy(void) {
	int src = open("/proc/self/exe", O_RDONLY);
	int t = open(base, O_TMPFILE | O_RDWR, 0755);
	CHECK(src >= 0 && t >= 0, "open the program and an unnamed file");
	char buf[65536];
	ssize_t n;
	while ((n = read(src, buf, sizeof buf)) > 0)
		CHECK(write(t, buf, n) == n, "copy the program");
	close(src);
	int ro = open(link_of(t), O_RDONLY);
	int rw = open(link_of(t), O_RDWR);
	CHECK(ro >= 0 && rw >= 0, "reopen the unnamed file's link");
	close(t);
	int e = runs(link_of(ro));
	CHECK(e == -ETXTBSY, "exec an unnamed file reopened for writing: %d", e);
	close(rw);
	e = runs(link_of(ro));
	CHECK(e == 7, "exec an unnamed file with no writer: %d", e);
	close(ro);
}

// memfdbusy checks that a memfd reopened through its link shares its seals
// and, unlike the memfd itself, counts as a writer of it.
static void memfdbusy(void) {
	int src = open("/proc/self/exe", O_RDONLY);
	int m = memfd_create("prog", 0);
	CHECK(src >= 0 && m >= 0, "open the program and a memfd");
	char buf[65536];
	ssize_t n;
	while ((n = read(src, buf, sizeof buf)) > 0)
		CHECK(write(m, buf, n) == n, "copy the program");
	close(src);
	int rw = open(link_of(m), O_RDWR);
	CHECK(rw >= 0, "reopen the memfd's link");
	CHECK(fcntl(rw, F_GET_SEALS) == F_SEAL_SEAL, "seals of a reopened memfd: %d", fcntl(rw, F_GET_SEALS));
	CHECK(fcntl(rw, F_ADD_SEALS, F_SEAL_GROW) == -1 && errno == EPERM, "seal a reopened memfd made without sealing");
	int e = runs(link_of(m));
	CHECK(e == -ETXTBSY, "exec a memfd reopened for writing: %d", e);
	close(rw);
	e = runs(link_of(m));
	CHECK(e == 7, "exec a memfd with no reopened writer: %d", e);
	close(m);
	int s = memfd_create("seal", MFD_ALLOW_SEALING);
	int r = open(link_of(s), O_RDWR);
	CHECK(s >= 0 && r >= 0 && fcntl(r, F_ADD_SEALS, F_SEAL_GROW) == 0, "seal a sealable memfd through its link");
	CHECK(fcntl(s, F_GET_SEALS) == F_SEAL_GROW, "seals the memfd sees: %d", fcntl(s, F_GET_SEALS));
	close(r);
	close(s);
}

int main(int argc, char **argv) {
	if (argc > 1 && strcmp(argv[1], "-run") == 0)
		return 7;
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

	int u = open(at("u"), O_CREAT | O_WRONLY | O_TRUNC, 0644);
	CHECK(u >= 0 && write(u, "uuu", 3) == 3, "create u");
	close(u);
	u = open(at("u"), O_RDONLY);
	CHECK(u >= 0, "open u");
	CHECK(unlink(at("u")) == 0, "unlink u");
	reached(u, O_RDWR, "uuu", "unlinked before its link was used, for writing through a read-only descriptor's link");
	close(u);

	busy();
	tmpbusy();
	memfdbusy();
	lower();
	rmdir(base);
	printf("done fails=%d\n", fails);
	return fails != 0;
}
