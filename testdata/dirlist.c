// dirlist: getdents64 lists the directory a descriptor opened, wherever its
// name went. Below argv[1] (default /tmp) it opens directories, renames them
// or a directory above them, puts an impostor at the old name and checks each
// descriptor still lists its own entries, the impostor's never, with "." its
// own inode and ".." its parent's now. With argv[2]:
//   alias=DIR  DIR is a second mount of argv[1]'s tree: the rename is made
//              through it, so no path the descriptor was opened by moves.
//   bind=DIR   the same, with DIR a bind mount of argv[1] the guest makes.
//   lower=DIR  DIR is a directory of the image's lower layer holding "lo":
//              renaming it copies it up, and the descriptor lists "lo" and a
//              name made through it after.
//   outside    print "ready" and wait for a line on stdin, while which the
//              caller renames o to q, makes an impostor o and adds q/host.
//   removed    the same, while which the caller removes o: the descriptor
//              stats with no links and lists nothing (ENOENT).
//   proc       descriptors of a child's /proc/<pid>, its task and fd
//              directories list nothing (ENOENT) once the child is reaped.
// A directory the guest removes stats with no links and lists nothing too.
// Prints the first failed check and "done fails=N".
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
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

static const char *at(const char *b, const char *rel) {
	static char out[4][PATH_MAX];
	static int i;
	i = (i + 1) % 4;
	snprintf(out[i], sizeof out[i], "%s/%s", b, rel);
	return out[i];
}

struct de64 {
	unsigned long long ino;
	long long off;
	unsigned short reclen;
	unsigned char type;
	char name[];
};

// ino is the d_ino of name in fd's listing, 0 when it is not listed. The
// listing is read from the start each time.
static unsigned long long ino(int fd, const char *name) {
	char buf[8192];
	lseek(fd, 0, SEEK_SET);
	for (;;) {
		long n = syscall(SYS_getdents64, fd, buf, sizeof buf);
		if (n <= 0)
			return 0;
		for (long o = 0; o < n;) {
			struct de64 *d = (struct de64 *)(buf + o);
			if (strcmp(d->name, name) == 0)
				return d->ino;
			o += d->reclen;
		}
	}
}

static void mkfile(const char *p) {
	int fd = open(p, O_CREAT | O_WRONLY, 0644);
	CHECK(fd >= 0, "create %s", p);
	close(fd);
}

// own checks fd lists want, not the impostor, "." as itself and ".." as the
// directory at parent.
static void own(int fd, const char *want, const char *parent, const char *what) {
	struct stat st, pst;
	CHECK(ino(fd, want) != 0, "%s lists %s", what, want);
	CHECK(ino(fd, "impostor") == 0, "%s lists the impostor", what);
	CHECK(fstat(fd, &st) == 0 && ino(fd, ".") == st.st_ino, "%s: . is itself", what);
	CHECK(stat(parent, &pst) == 0 && ino(fd, "..") == pst.st_ino, "%s: .. is %s", what, parent);
}

// moved renames a to c through mv (base, or a second mount of it), with a/b
// open, puts an impostor at a and checks both descriptors.
static void moved(const char *mv) {
	CHECK(mkdir(at(base, "a"), 0755) == 0, "mkdir a");
	mkfile(at(base, "a/k1"));
	CHECK(mkdir(at(base, "a/b"), 0755) == 0, "mkdir a/b");
	mkfile(at(base, "a/b/k2"));
	int fa = open(at(base, "a"), O_RDONLY | O_DIRECTORY);
	int fb = open(at(base, "a/b"), O_RDONLY | O_DIRECTORY);
	CHECK(fa >= 0 && fb >= 0, "open a, a/b");
	CHECK(ino(fa, "k1") != 0 && ino(fb, "k2") != 0, "list before the rename");
	CHECK(rename(at(mv, "a"), at(mv, "c")) == 0, "rename a c through %s", mv);
	CHECK(mkdir(at(base, "a"), 0755) == 0, "mkdir the impostor a");
	mkfile(at(base, "a/impostor"));
	CHECK(mkdir(at(base, "a/b"), 0755) == 0, "mkdir the impostor a/b");
	mkfile(at(base, "a/b/impostor"));
	own(fa, "k1", base, "a moved");
	own(fb, "k2", at(base, "c"), "a/b below a moved");
	int fn = openat(fa, "made", O_CREAT | O_WRONLY, 0644);
	CHECK(fn >= 0, "create through a moved");
	close(fn);
	CHECK(ino(fa, "made") != 0, "a moved lists what was made through it");
	close(fa);
	close(fb);
}

// lower renames dir, a lower-layer directory, which copies it up.
static void lower(const char *dir) {
	char to[PATH_MAX];
	snprintf(to, sizeof to, "%s.moved", dir);
	int fd = open(dir, O_RDONLY | O_DIRECTORY);
	CHECK(fd >= 0, "open %s", dir);
	CHECK(ino(fd, "lo") != 0, "%s lists lo", dir);
	CHECK(rename(dir, to) == 0, "rename %s", dir);
	CHECK(mkdir(dir, 0755) == 0, "mkdir the impostor %s", dir);
	mkfile(at(dir, "impostor"));
	char parent[PATH_MAX];
	snprintf(parent, sizeof parent, "%s", dir);
	*strrchr(parent, '/') = 0;
	own(fd, "lo", parent[0] ? parent : "/", "a lower dir moved");
	int fn = openat(fd, "made", O_CREAT | O_WRONLY, 0644);
	CHECK(fn >= 0, "create through a lower dir moved");
	close(fn);
	CHECK(ino(fd, "made") != 0 && ino(fd, "lo") != 0, "a lower dir moved lists lo and made");
	struct stat st;
	CHECK(stat(at(to, "made"), &st) == 0, "made landed in the moved dir");
	close(fd);
}

// gone checks fd, a directory removed, as Linux has it.
static void gone(int fd, const char *what) {
	struct stat st;
	char buf[1024];
	CHECK(fstat(fd, &st) == 0 && st.st_nlink == 0, "%s: nlink %d", what, (int)st.st_nlink);
	lseek(fd, 0, SEEK_SET);
	errno = 0;
	CHECK(syscall(SYS_getdents64, fd, buf, sizeof buf) < 0 && errno == ENOENT, "%s lists", what);
}

static void removed(void) {
	CHECK(mkdir(at(base, "r"), 0755) == 0, "mkdir r");
	int fd = open(at(base, "r"), O_RDONLY | O_DIRECTORY);
	CHECK(fd >= 0, "open r");
	CHECK(rmdir(at(base, "r")) == 0, "rmdir r");
	gone(fd, "r removed");
	close(fd);
}

static void outside(int rm) {
	char c;
	CHECK(mkdir(at(base, "o"), 0755) == 0, "mkdir o");
	mkfile(at(base, "o/k1"));
	int fd = open(at(base, "o"), O_RDONLY | O_DIRECTORY);
	CHECK(fd >= 0 && ino(fd, "k1") != 0, "open o");
	printf("ready\n");
	fflush(stdout);
	CHECK(read(0, &c, 1) == 1, "read the go-ahead");
	if (rm) {
		gone(fd, "o removed outside");
	} else {
		own(fd, "k1", base, "o moved outside");
		CHECK(ino(fd, "host") != 0, "o moved outside lists what the host made in it");
	}
	close(fd);
}

static void reaped(void) {
	int pfd[2];
	CHECK(pipe(pfd) == 0, "pipe");
	pid_t pid = fork();
	if (pid == 0) {
		char c;
		close(pfd[1]);
		read(pfd[0], &c, 1);
		_exit(0);
	}
	close(pfd[0]);
	const char *sub[] = {"", "/task", "/fd"};
	int fds[3];
	char p[64], tid[16];
	snprintf(tid, sizeof tid, "%d", (int)pid);
	for (int i = 0; i < 3; i++) {
		snprintf(p, sizeof p, "/proc/%d%s", (int)pid, sub[i]);
		fds[i] = open(p, O_RDONLY | O_DIRECTORY);
		CHECK(fds[i] >= 0, "open %s", p);
	}
	CHECK(ino(fds[0], "status") != 0, "/proc/<child> lists status");
	CHECK(ino(fds[1], tid) != 0, "/proc/<child>/task lists the child");
	close(pfd[1]);
	int st;
	CHECK(waitpid(pid, &st, 0) == pid, "waitpid");
	for (int i = 0; i < 3; i++) {
		char buf[1024];
		lseek(fds[i], 0, SEEK_SET);
		errno = 0;
		CHECK(syscall(SYS_getdents64, fds[i], buf, sizeof buf) < 0 && errno == ENOENT, "/proc/<child>%s lists after the reap", sub[i]);
		close(fds[i]);
	}
}

int main(int argc, char **argv) {
	snprintf(base, sizeof base, "%s/dirlist", argc > 1 ? argv[1] : "/tmp");
	if (mkdir(base, 0755) != 0) {
		perror("mkdir base");
		return 1;
	}
	const char *mode = argc > 2 ? argv[2] : "";
	if (strcmp(mode, "outside") == 0 || strcmp(mode, "removed") == 0) {
		outside(strcmp(mode, "removed") == 0);
	} else if (strncmp(mode, "alias=", 6) == 0) {
		char mv[PATH_MAX];
		snprintf(mv, sizeof mv, "%s/dirlist", mode + 6);
		moved(mv);
	} else if (strncmp(mode, "bind=", 5) == 0) {
		char mv[PATH_MAX];
		if (mount(argc > 1 ? argv[1] : "/tmp", mode + 5, NULL, MS_BIND, NULL) != 0) {
			perror("mount");
			return 1;
		}
		snprintf(mv, sizeof mv, "%s/dirlist", mode + 5);
		moved(mv);
	} else if (strcmp(mode, "proc") == 0) {
		reaped();
	} else if (strncmp(mode, "lower=", 6) == 0) {
		lower(mode + 6);
	} else {
		moved(base);
		removed();
	}
	printf("done fails=%d\n", fails);
	return fails != 0;
}
