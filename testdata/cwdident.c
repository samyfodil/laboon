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
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/un.h>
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

// files_follow_rename checks that the process's own rename of a directory
// above files it holds open moves them along: an O_PATH, a read and a write
// description and a shared mapping of files below it keep working there.
static void files_follow_rename(void) {
	char buf[PATH_MAX], link[64];
	struct stat st, w;
	CHECK(mkdir(at("h"), 0755) == 0, "mkdir h");
	CHECK(mkdir(at("h/i"), 0755) == 0, "mkdir h/i");
	int c = open(at("h/i/g"), O_CREAT | O_WRONLY, 0644);
	CHECK(c >= 0 && write(c, "before", 6) == 6, "create h/i/g");
	close(c);
	c = open(at("h/i/m"), O_CREAT | O_RDWR, 0644);
	CHECK(c >= 0 && ftruncate(c, 4096) == 0, "create h/i/m");
	char *m = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, c, 0);
	CHECK(m != MAP_FAILED, "map h/i/m");
	close(c);
	int pfd = open(at("h/i/g"), O_PATH);
	int rfd = open(at("h/i/g"), O_RDONLY);
	int wfd = open(at("h/i/g"), O_WRONLY | O_APPEND);
	CHECK(pfd >= 0 && rfd >= 0 && wfd >= 0, "open h/i/g");
	CHECK(rename(at("h"), at("k")) == 0, "rename h k above open files");
	snprintf(link, sizeof link, "/proc/self/fd/%d", pfd);
	ssize_t n = readlink(link, buf, sizeof buf - 1);
	buf[n > 0 ? n : 0] = 0;
	CHECK(strcmp(buf, at("k/i/g")) == 0, "O_PATH fd link after the rename: %s", buf);
	CHECK(fstat(pfd, &st) == 0 && stat(at("k/i/g"), &w) == 0 && st.st_ino == w.st_ino, "fstat O_PATH after the rename");
	CHECK(pread(rfd, buf, 6, 0) == 6 && memcmp(buf, "before", 6) == 0, "read after the rename");
	CHECK(write(wfd, "after", 5) == 5, "write after the rename");
	c = open(at("k/i/g"), O_RDONLY);
	CHECK(c >= 0 && pread(c, buf, 11, 0) == 11 && memcmp(buf, "beforeafter", 11) == 0, "the write landed in k/i/g");
	close(c);
	if (m != MAP_FAILED) {
		memcpy(m, "mapped", 6);
		c = open(at("k/i/m"), O_RDONLY);
		CHECK(c >= 0 && pread(c, buf, 6, 0) == 6 && memcmp(buf, "mapped", 6) == 0, "a store to the mapping lands in k/i/m");
		close(c);
	}
	CHECK(rename(at("k"), at("h")) == 0, "rename k back to h above open files");
	CHECK(pread(rfd, buf, 6, 0) == 6 && memcmp(buf, "before", 6) == 0, "read after renaming back");
	close(pfd);
	close(rfd);
	close(wfd);
	if (m != MAP_FAILED)
		munmap(m, 4096);
}

// dead_dot checks that "." and an empty path name the removed working
// directory itself: it stats with no links, opens, and lists nothing.
static void dead_dot(ino_t ino, const char *when) {
	struct stat st;
	char dents[512];
	CHECK(stat(".", &st) == 0 && st.st_ino == ino && st.st_nlink == 0, "stat . of a removed cwd %s: ino %d nlink %d", when, (int)st.st_ino, (int)st.st_nlink);
	CHECK(fstatat(AT_FDCWD, "", &st, AT_EMPTY_PATH) == 0 && st.st_ino == ino, "AT_EMPTY_PATH of a removed cwd %s", when);
	CHECK(access(".", F_OK) == 0, "access . of a removed cwd %s", when);
	errno = 0;
	CHECK(stat("./x", &st) < 0 && errno == ENOENT, "./x in a removed cwd %s", when);
	errno = 0;
	CHECK(mkdir("d", 0755) < 0 && errno == ENOENT, "mkdir in a removed cwd %s", when);
	int fd = open(".", O_RDONLY | O_DIRECTORY);
	CHECK(fd >= 0 && fstat(fd, &st) == 0 && st.st_ino == ino, "open . of a removed cwd %s", when);
	errno = 0;
	CHECK(syscall(SYS_getdents64, fd, dents, sizeof dents) < 0 && errno == ENOENT, "getdents of a removed cwd %s", when);
	close(fd);
}

static void removed_cwd(void) {
	char buf[PATH_MAX];
	struct stat parent, dotdot, st;
	CHECK(mkdir(at("r"), 0755) == 0, "mkdir r");
	CHECK(chdir(at("r")) == 0, "chdir r");
	CHECK(stat(".", &st) == 0, "stat r");
	ino_t ino = st.st_ino;
	CHECK(rmdir(at("r")) == 0, "rmdir r");
	errno = 0;
	CHECK(getcwd(buf, sizeof buf) == NULL && errno == ENOENT, "getcwd of a removed cwd");
	CHECK(open("x", O_CREAT | O_WRONLY, 0644) < 0 && errno == ENOENT, "create in a removed cwd");
	dead_dot(ino, "");
	CHECK(mkdir(at("r"), 0755) == 0, "mkdir r again");
	CHECK(open("x", O_CREAT | O_WRONLY, 0644) < 0 && errno == ENOENT, "create reached the new r");
	CHECK(stat(at("r/x"), &st) < 0, "a file appeared in the new r");
	dead_dot(ino, "after a new r");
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
// CLOSE_RANGE_UNSHARE) leaves the rest of the process as it was: the working
// directory, a System V attach, and the address space a shared file mapping
// goes into.
static void unshared_fds(void) {
	char buf[PATH_MAX];
	struct shmid_ds ds;
	CHECK(mkdir(at("u"), 0755) == 0, "mkdir u");
	CHECK(chdir(at("u")) == 0, "chdir u");
	int id = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
	CHECK(id >= 0, "shmget: %s", strerror(errno));
	void *seg = shmat(id, 0, 0);
	CHECK(seg != (void *)-1, "shmat: %s", strerror(errno));
	CHECK(syscall(436, 3u, ~0u, 2u) == 0, "close_range unshare");
	CHECK(getcwd(buf, sizeof buf) && strcmp(buf, at("u")) == 0, "getcwd after unsharing fds: %s", buf);
	CHECK(shmctl(id, IPC_STAT, &ds) == 0 && ds.shm_nattch == 1, "shm_nattch after unsharing fds: %d", (int)ds.shm_nattch);
	shmdt(seg);
	shmctl(id, IPC_RMID, 0);
	int fd = open("m", O_RDWR | O_CREAT, 0644);
	CHECK(fd >= 0 && ftruncate(fd, 4096) == 0, "create m: %s", strerror(errno));
	char *m = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	CHECK(m != MAP_FAILED, "shared mapping after unsharing fds: %s", strerror(errno));
	if (m != MAP_FAILED) {
		memcpy(m, "mapped", 6);
		CHECK(pread(fd, buf, 6, 0) == 6 && memcmp(buf, "mapped", 6) == 0, "shared mapping writes the file");
		munmap(m, 4096);
	}
	close(fd);
	CHECK(chdir(base) == 0, "chdir base");
}

// moved_outside checks that the working directory follows a rename made by
// someone else: it prints "ready" and waits for a line on stdin, while which
// the caller renames base/o to base/q. With dirs, directory descriptions of
// o and o/p opened before follow it too; with files, an O_PATH and a read
// description of o/p/g do.
static void moved_outside(int dirs, int files) {
	char buf[PATH_MAX], c;
	struct stat st;
	CHECK(mkdir(at("o"), 0755) == 0, "mkdir o");
	CHECK(mkdir(at("o/p"), 0755) == 0, "mkdir o/p");
	CHECK(chdir(at("o/p")) == 0, "chdir o/p");
	int dfd = -1, pfd = -1, gfd = -1, rfd = -1;
	if (dirs) {
		dfd = open(at("o"), O_RDONLY | O_DIRECTORY);
		CHECK(dfd >= 0, "open o");
		pfd = open(at("o/p"), O_RDONLY | O_DIRECTORY);
		CHECK(pfd >= 0, "open o/p");
	}
	if (files) {
		int g = open(at("o/p/g"), O_CREAT | O_WRONLY, 0644);
		CHECK(g >= 0, "create o/p/g");
		close(g);
		gfd = open(at("o/p/g"), O_PATH);
		CHECK(gfd >= 0, "open o/p/g O_PATH");
		rfd = open(at("o/p/g"), O_RDONLY);
		CHECK(rfd >= 0, "open o/p/g");
	}
	printf("ready\n");
	fflush(stdout);
	CHECK(read(0, &c, 1) == 1, "read the go-ahead");
	struct sockaddr_un sa = {.sun_family = AF_UNIX};
	strcpy(sa.sun_path, "s");
	int ls = socket(AF_UNIX, SOCK_STREAM, 0);
	CHECK(ls >= 0 && bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(ls, 1) == 0, "bind a socket in a cwd moved outside");
	CHECK(stat(at("q/p/s"), &st) == 0 && S_ISSOCK(st.st_mode), "socket landed in the cwd moved outside");
	int cs = socket(AF_UNIX, SOCK_STREAM, 0);
	CHECK(cs >= 0 && connect(cs, (struct sockaddr *)&sa, sizeof sa) == 0, "connect to a socket in a cwd moved outside");
	close(cs);
	close(ls);
	CHECK(getcwd(buf, sizeof buf) && strcmp(buf, at("q/p")) == 0, "getcwd after an outside rename: %s", buf);
	int fd = open("f", O_CREAT | O_WRONLY, 0644);
	CHECK(fd >= 0, "create in a cwd moved outside");
	close(fd);
	CHECK(stat(at("q/p/f"), &st) == 0, "file landed in the cwd moved outside");
	struct stat q;
	CHECK(stat("..", &st) == 0 && stat(at("q"), &q) == 0 && st.st_ino == q.st_ino, "stat .. of a cwd moved outside");
	CHECK(chdir("..") == 0 && getcwd(buf, sizeof buf) && strcmp(buf, at("q")) == 0, "chdir .. of a cwd moved outside: %s", buf);
	char link[64];
	if (dirs) {
		snprintf(link, sizeof link, "/proc/self/fd/%d", dfd);
		ssize_t n = readlink(link, buf, sizeof buf - 1);
		buf[n > 0 ? n : 0] = 0;
		CHECK(strcmp(buf, at("q")) == 0, "fd link of a directory moved outside: %s", buf);
		CHECK(fstatat(dfd, "p/f", &st, 0) == 0, "a name below a directory fd moved outside");
		CHECK(fstatat(dfd, "../q/p/f", &st, 0) == 0, "../ from a directory fd moved outside");
		struct stat pq;
		CHECK(fstatat(pfd, "..", &st, 0) == 0 && stat(at("q"), &pq) == 0 && st.st_ino == pq.st_ino, "stat .. of a directory fd moved outside");
		close(pfd);
		close(dfd);
	}
	if (files) {
		snprintf(link, sizeof link, "/proc/self/fd/%d", gfd);
		ssize_t n = readlink(link, buf, sizeof buf - 1);
		buf[n > 0 ? n : 0] = 0;
		CHECK(strcmp(buf, at("q/p/g")) == 0, "O_PATH fd link of a file moved outside: %s", buf);
		snprintf(link, sizeof link, "/proc/self/fd/%d", rfd);
		n = readlink(link, buf, sizeof buf - 1);
		buf[n > 0 ? n : 0] = 0;
		CHECK(strcmp(buf, at("q/p/g")) == 0, "fd link of a file moved outside: %s", buf);
		struct stat g1, g2;
		CHECK(linkat(AT_FDCWD, link, AT_FDCWD, at("q/g2"), AT_SYMLINK_FOLLOW) == 0, "link a file moved outside through its fd");
		CHECK(stat(at("q/g2"), &g2) == 0 && fstat(rfd, &g1) == 0 && g1.st_ino == g2.st_ino, "the link reaches the open file");
		close(rfd);
		close(gfd);
	}
	CHECK(chdir(base) == 0, "chdir base");
}

int main(int argc, char **argv) {
	snprintf(base, sizeof base, "%s/cwdident", argc > 1 ? argv[1] : "/tmp");
	if (mkdir(base, 0755) != 0) {
		perror("mkdir base");
		return 1;
	}
	if (argc > 2 && strncmp(argv[2], "outside", 7) == 0) {
		moved_outside(strcmp(argv[2], "outside-fd") == 0, strcmp(argv[2], "outside-file") == 0);
		printf("done fails=%d\n", fails);
		return fails != 0;
	}
	follows_rename();
	files_follow_rename();
	removed_cwd();
	replaced_cwd();
	unshared_fds();
	printf("done fails=%d\n", fails);
	return fails != 0;
}
