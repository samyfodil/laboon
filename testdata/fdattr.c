#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/xattr.h>
#include <unistd.h>

// Metadata changes through a descriptor act on the open object itself, through
// each backend: a directory fd and a file fd on the host bind /w, on the
// overlay root's /tmp and on a guest tmpfs, an O_TMPFILE and a memfd; a
// directory fd and a file fd on the read-only host bind /ro and the read-only
// in-memory /rom refuse every change with EROFS. fstatfs answers for each, and
// for a pipe with pipefs.
static int bad;

static void fail(const char *what, const char *where, int r) {
	printf("%s %s: %d (%s)\n", what, where, r, r < 0 ? strerror(errno) : "ok");
	bad = 1;
}

static void ok(const char *what, const char *where, int r) {
	if (r < 0)
		fail(what, where, r);
}

static void erofs(const char *what, const char *where, int r) {
	if (r >= 0 || errno != EROFS)
		fail(what, where, r);
}

static void changes(const char *where, int fd, mode_t mode) {
	struct timespec ts[2] = {{1000, 0}, {2000, 0}};
	struct stat st;
	struct statfs sf;
	ok("fchmod", where, fchmod(fd, mode));
	ok("futimens", where, futimens(fd, ts));
	ok("fstat", where, fstat(fd, &st));
	if ((st.st_mode & 07777) != mode || st.st_mtim.tv_sec != 2000) {
		printf("fstat %s: mode %o mtime %ld\n", where, st.st_mode & 07777, (long)st.st_mtim.tv_sec);
		bad = 1;
	}
	ok("fstatfs", where, fstatfs(fd, &sf));
	int r = fsetxattr(fd, "user.k", "v", 1, 0);
	if (r < 0 && errno != EOPNOTSUPP)
		fail("fsetxattr", where, r);
	if (r == 0) {
		char v[4];
		if (fgetxattr(fd, "user.k", v, sizeof v) != 1 || v[0] != 'v')
			fail("fgetxattr", where, -1);
		ok("fremovexattr", where, fremovexattr(fd, "user.k"));
	}
}

static void writable(const char *dir) {
	char f[128];
	int fd = open(dir, O_RDONLY | O_DIRECTORY);
	ok("open", dir, fd);
	changes(dir, fd, 0751);
	close(fd);
	snprintf(f, sizeof f, "%s/fdattr-f", dir);
	fd = open(f, O_RDWR | O_CREAT, 0644);
	ok("open", f, fd);
	changes(f, fd, 0640);
	close(fd);
	unlink(f);
	fd = open(dir, O_RDWR | O_TMPFILE, 0600);
	if (fd >= 0) {
		changes("O_TMPFILE", fd, 0604);
		close(fd);
	} else if (errno != EOPNOTSUPP) {
		fail("O_TMPFILE", dir, fd);
	}
}

static void readonly(const char *where, int fd) {
	struct timespec ts[2] = {{1000, 0}, {2000, 0}};
	struct statfs sf;
	erofs("fchmod", where, fchmod(fd, 0700));
	erofs("futimens", where, futimens(fd, ts));
	erofs("fchown", where, fchown(fd, 1, 1));
	int r = fsetxattr(fd, "user.k", "v", 1, 0);
	if (r >= 0 || (errno != EROFS && errno != EOPNOTSUPP))
		fail("fsetxattr", where, r);
	ok("fstatfs", where, fstatfs(fd, &sf));
}

int main(void) {
	writable("/w");
	writable("/tmp");
	if (mkdir("/mnt/t", 0755) < 0 && errno != EEXIST)
		fail("mkdir", "/mnt/t", -1);
	ok("mount tmpfs", "/mnt/t", mount("tmpfs", "/mnt/t", "tmpfs", 0, NULL));
	writable("/mnt/t");

	int fd = open("/ro", O_RDONLY | O_DIRECTORY);
	ok("open", "/ro", fd);
	readonly("/ro", fd);
	close(fd);
	fd = open("/ro/f", O_RDONLY);
	ok("open", "/ro/f", fd);
	readonly("/ro/f", fd);
	close(fd);
	fd = open("/rom", O_RDONLY | O_DIRECTORY);
	ok("open", "/rom", fd);
	readonly("/rom", fd);
	close(fd);
	fd = open("/rom/f", O_RDONLY);
	ok("open", "/rom/f", fd);
	readonly("/rom/f", fd);
	close(fd);

	fd = memfd_create("fdattr", 0);
	ok("memfd_create", "", fd);
	changes("memfd", fd, 0600);
	close(fd);

	int p[2];
	struct statfs sf;
	ok("pipe", "", pipe(p));
	ok("fstatfs", "pipe", fstatfs(p[0], &sf));
	if (sf.f_type != 0x50495045) {
		printf("fstatfs pipe: type %lx\n", (long)sf.f_type);
		bad = 1;
	}
	if (!bad)
		printf("FDATTR-OK\n");
	return bad;
}
