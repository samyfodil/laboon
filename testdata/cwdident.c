// cwdident: the working directory is the directory the process entered, not
// its path. A rename above it moves it along; once it is removed (rmdir, or a
// rename onto its name) getcwd fails ENOENT, no name below it resolves even
// after a new directory takes its old path, and ".." still leaves it for its
// parent; unsharing the descriptor table keeps it. Runs below the directory
// given as argv[1] (default /tmp). Prints the first failed check and
// "done fails=N".
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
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

static void follows_rename(void) {
	char buf[PATH_MAX];
	CHECK(mkdir(at("a"), 0755) == 0, "mkdir a");
	CHECK(mkdir(at("a/b"), 0755) == 0, "mkdir a/b");
	CHECK(chdir(at("a/b")) == 0, "chdir a/b");
	CHECK(rename(at("a"), at("z")) == 0, "rename a z");
	CHECK(getcwd(buf, sizeof buf) && strcmp(buf, at("z/b")) == 0, "getcwd after rename: %s", buf);
	int fd = open("f", O_CREAT | O_WRONLY, 0644);
	CHECK(fd >= 0, "create in moved cwd");
	close(fd);
	struct stat st;
	CHECK(stat(at("z/b/f"), &st) == 0, "file landed in the moved cwd");
	CHECK(chdir(base) == 0, "chdir base");
}

static void removed_cwd(void) {
	char buf[PATH_MAX];
	struct stat parent, dotdot, st;
	CHECK(mkdir(at("r"), 0755) == 0, "mkdir r");
	CHECK(chdir(at("r")) == 0, "chdir r");
	CHECK(rmdir(at("r")) == 0, "rmdir r");
	errno = 0;
	CHECK(getcwd(buf, sizeof buf) == NULL && errno == ENOENT, "getcwd of a removed cwd");
	CHECK(open("x", O_CREAT | O_WRONLY, 0644) < 0 && errno == ENOENT, "create in a removed cwd");
	CHECK(mkdir(at("r"), 0755) == 0, "mkdir r again");
	CHECK(open("x", O_CREAT | O_WRONLY, 0644) < 0 && errno == ENOENT, "create reached the new r");
	CHECK(stat(at("r/x"), &st) < 0, "a file appeared in the new r");
	errno = 0;
	CHECK(getcwd(buf, sizeof buf) == NULL && errno == ENOENT, "getcwd took the new r: %s", buf);
	char link[PATH_MAX];
	ssize_t n = readlink("/proc/self/cwd", link, sizeof link - 1);
	link[n > 0 ? n : 0] = 0;
	CHECK(n > 0 && strstr(link, " (deleted)"), "/proc/self/cwd of a removed cwd: %s", link);
	CHECK(stat(base, &parent) == 0 && stat("..", &dotdot) == 0 && parent.st_ino == dotdot.st_ino, "stat .. of a removed cwd");
	CHECK(chdir("..") == 0, "chdir .. from a removed cwd");
	CHECK(getcwd(buf, sizeof buf) && strcmp(buf, base) == 0, "getcwd after leaving: %s", buf);
}

static void replaced_cwd(void) {
	char buf[PATH_MAX];
	CHECK(mkdir(at("s"), 0755) == 0, "mkdir s");
	CHECK(mkdir(at("t"), 0755) == 0, "mkdir t");
	CHECK(chdir(at("t")) == 0, "chdir t");
	CHECK(rename(at("s"), at("t")) == 0, "rename s onto t");
	errno = 0;
	CHECK(getcwd(buf, sizeof buf) == NULL && errno == ENOENT, "getcwd of a replaced cwd: %s", buf);
	CHECK(open("y", O_CREAT | O_WRONLY, 0644) < 0 && errno == ENOENT, "create reached the dir renamed onto the cwd");
	CHECK(chdir(base) == 0, "chdir base");
}

// unshared_fds checks that unsharing the descriptor table (close_range with
// CLOSE_RANGE_UNSHARE) leaves the working directory where it was.
static void unshared_fds(void) {
	char buf[PATH_MAX];
	CHECK(mkdir(at("u"), 0755) == 0, "mkdir u");
	CHECK(chdir(at("u")) == 0, "chdir u");
	CHECK(syscall(436, 3u, ~0u, 2u) == 0, "close_range unshare");
	CHECK(getcwd(buf, sizeof buf) && strcmp(buf, at("u")) == 0, "getcwd after unsharing fds: %s", buf);
	CHECK(chdir(base) == 0, "chdir base");
}

int main(int argc, char **argv) {
	snprintf(base, sizeof base, "%s/cwdident", argc > 1 ? argv[1] : "/tmp");
	if (mkdir(base, 0755) != 0) {
		perror("mkdir base");
		return 1;
	}
	follows_rename();
	removed_cwd();
	replaced_cwd();
	unshared_fds();
	printf("done fails=%d\n", fails);
	return fails != 0;
}
