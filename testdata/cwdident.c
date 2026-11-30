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
