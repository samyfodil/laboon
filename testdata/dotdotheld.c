// dotdotheld: ".." from a held directory that was removed goes where Linux's
// follow_dotdot takes it, the removed dentry's d_parent: the directory it was
// last in, wherever that directory is now. A rename before the removal moves
// it; a rename of the parent after the removal is followed; from a removed
// directory whose parent was removed too, ".." is that parent and "../.."
// its parent. A directory a rename replaced is removed as well. Checked from
// the working directory, an O_PATH descriptor and an opened directory. Runs
// below the directory given as argv[1] (default /tmp). Prints the failed
// checks and "done fails=N".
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

static ino_t ino(const char *p) {
	struct stat st;
	return stat(p, &st) == 0 ? st.st_ino : 0;
}

static ino_t inoat(int dfd, const char *p) {
	struct stat st;
	return fstatat(dfd, p, &st, 0) == 0 ? st.st_ino : 0;
}

// held enters dir and opens it O_PATH and O_DIRECTORY.
static void held(const char *dir, int *pfd, int *dfd) {
	CHECK(chdir(dir) == 0, "chdir %s", dir);
	*pfd = open(dir, O_PATH | O_DIRECTORY);
	*dfd = open(dir, O_RDONLY | O_DIRECTORY);
	CHECK(*pfd >= 0 && *dfd >= 0, "open %s", dir);
}

// up checks that ".." from the working directory and from pfd and dfd is
// want, and that the working directory leaves for it.
static void up(int pfd, int dfd, const char *rel, const char *want, const char *when) {
	ino_t w = ino(want);
	CHECK(w != 0, "stat %s %s", want, when);
	CHECK(ino(rel) == w, "%s of the cwd %s", rel, when);
	CHECK(inoat(pfd, rel) == w, "%s of an O_PATH fd %s", rel, when);
	CHECK(inoat(dfd, rel) == w, "%s of a directory fd %s", rel, when);
	int r = openat(dfd, rel, O_RDONLY | O_DIRECTORY);
	struct stat st;
	CHECK(r >= 0 && fstat(r, &st) == 0 && st.st_ino == w, "open %s of a directory fd %s", rel, when);
	if (r >= 0)
		close(r);
	char buf[PATH_MAX];
	CHECK(chdir(rel) == 0 && getcwd(buf, sizeof buf) && strcmp(buf, want) == 0, "chdir %s %s: %s", rel, when, buf);
	close(pfd);
	close(dfd);
}

int main(int argc, char **argv) {
	snprintf(base, sizeof base, "%s/dotdotheld", argc > 1 ? argv[1] : "/tmp");
	mkdir(base, 0755);
	int pfd, dfd;

	CHECK(mkdir(at("p"), 0755) == 0 && mkdir(at("p/c"), 0755) == 0, "mkdir p/c");
	held(at("p/c"), &pfd, &dfd);
	CHECK(rmdir(at("p/c")) == 0, "rmdir p/c");
	up(pfd, dfd, "..", at("p"), "after a removal");

	CHECK(mkdir(at("p/c"), 0755) == 0, "mkdir p/c again");
	held(at("p/c"), &pfd, &dfd);
	CHECK(rmdir(at("p/c")) == 0, "rmdir p/c again");
	CHECK(rename(at("p"), at("q")) == 0, "rename p q");
	CHECK(mkdir(at("p"), 0755) == 0, "mkdir a new p");
	up(pfd, dfd, "..", at("q"), "after its parent moved");

	CHECK(mkdir(at("a"), 0755) == 0 && mkdir(at("a/x"), 0755) == 0 && mkdir(at("b"), 0755) == 0, "mkdir a/x b");
	held(at("a/x"), &pfd, &dfd);
	CHECK(rename(at("a/x"), at("b/x")) == 0, "rename a/x b/x");
	CHECK(rmdir(at("b/x")) == 0, "rmdir b/x");
	up(pfd, dfd, "..", at("b"), "after a rename and a removal");

	CHECK(mkdir(at("m"), 0755) == 0 && mkdir(at("m/n"), 0755) == 0, "mkdir m/n");
	held(at("m/n"), &pfd, &dfd);
	CHECK(rmdir(at("m/n")) == 0 && rmdir(at("m")) == 0, "rmdir m/n m");
	CHECK(mkdir(at("m"), 0755) == 0, "mkdir a new m");
	ino_t newm = ino(at("m"));
	CHECK(ino("..") != newm && inoat(pfd, "..") != newm, ".. of a removed dir in a removed parent is the new m");
	errno = 0;
	CHECK(fstatat(dfd, "../x", &(struct stat){0}, 0) < 0 && errno == ENOENT, "a name below the removed parent resolves");
	up(pfd, dfd, "../..", base, "with its parent removed too");

	CHECK(mkdir(at("r1"), 0755) == 0 && mkdir(at("r1/d"), 0755) == 0, "mkdir r1/d");
	CHECK(mkdir(at("s1"), 0755) == 0 && mkdir(at("s1/d"), 0755) == 0, "mkdir s1/d");
	held(at("r1/d"), &pfd, &dfd);
	CHECK(rename(at("s1/d"), at("r1/d")) == 0, "rename s1/d onto r1/d");
	CHECK(rename(at("r1"), at("r2")) == 0, "rename r1 r2");
	up(pfd, dfd, "..", at("r2"), "after a rename replaced it and its parent moved");

	CHECK(mkdir(at("t1"), 0755) == 0 && mkdir(at("t1/d"), 0755) == 0, "mkdir t1/d");
	CHECK(mkdir(at("u1"), 0755) == 0 && mkdir(at("u1/d"), 0755) == 0, "mkdir u1/d");
	held(at("t1/d"), &pfd, &dfd);
	CHECK(rename(at("u1/d"), at("t1/d")) == 0, "rename u1/d onto t1/d");
	CHECK(rename(at("t1/d"), at("u1/e")) == 0, "rename its replacement to u1/e");
	up(pfd, dfd, "..", at("t1"), "after a rename replaced it and its replacement moved away");

	CHECK(chdir("/") == 0, "chdir /");
	rmdir(at("r2/d"));
	rmdir(at("r2"));
	rmdir(at("s1"));
	rmdir(at("u1/e"));
	rmdir(at("u1"));
	rmdir(at("t1"));
	rmdir(at("m"));
	rmdir(at("p"));
	rmdir(at("q"));
	rmdir(at("a"));
	rmdir(at("b"));
	rmdir(base);
	printf("done fails=%d\n", fails);
	return fails != 0;
}
