// crun's self-clone without a memfd: bind /proc/self/exe onto a file, remount
// the bind read-only, hold it O_PATH, detach it and execveat the held file. The
// new image's /proc/self/exe is on a read-only mount, as fstatfs tells. A
// read-only bind remount refuses writes until a remount makes it writable.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>

extern char **environ;
static int fails;
#define CHECK(c)                                                                          \
	do {                                                                                  \
		if (!(c)) {                                                                       \
			printf("FAIL line %d: %s (errno %d %s)\n", __LINE__, #c, errno, strerror(errno)); \
			fails++;                                                                      \
		}                                                                                 \
	} while (0)

static int child(const char *self) {
	int fd = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
	CHECK(fd >= 0);
	errno = 0;
	CHECK(fcntl(fd, F_GET_SEALS) == -1 && errno == EINVAL);
	struct statfs sf;
	CHECK(fstatfs(fd, &sf) == 0 && (sf.f_flags & ST_RDONLY));
	struct stat a, b;
	CHECK(fstat(fd, &a) == 0 && stat(self, &b) == 0);
	CHECK(a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_nlink == b.st_nlink);
	char l[256] = {0};
	CHECK(readlink("/proc/self/exe", l, sizeof l - 1) > 0);
	printf(fails ? "FAILED %d\n" : "BINDEXE-OK\n", fails);
	return fails != 0;
}

static int writable(const char *p) {
	int fd = open(p, O_WRONLY);
	if (fd < 0)
		return -errno;
	int n = write(fd, "x", 1);
	close(fd);
	return n == 1 ? 1 : -errno;
}

static int rdonly(const char *p) {
	struct statfs sf;
	return statfs(p, &sf) == 0 && (sf.f_flags & ST_RDONLY);
}

int main(int argc, char **argv) {
	if (argc > 2 && strcmp(argv[1], "cloned") == 0)
		return child(argv[2]);
	char self[256] = {0};
	CHECK(readlink("/proc/self/exe", self, sizeof self - 1) > 0);

	int s = open("/tmp/src", O_CREAT | O_RDWR, 0644), t = open("/tmp/dst", O_CREAT | O_RDWR, 0644);
	CHECK(s >= 0 && t >= 0);
	close(s);
	close(t);
	CHECK(mount("/tmp/src", "/tmp/dst", NULL, MS_BIND, NULL) == 0);
	CHECK(writable("/tmp/dst") == 1 && !rdonly("/tmp/dst"));
	CHECK(mount(NULL, "/tmp/dst", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL) == 0);
	CHECK(writable("/tmp/dst") == -EROFS && rdonly("/tmp/dst"));
	CHECK(writable("/tmp/src") == 1 && !rdonly("/tmp/src"));
	CHECK(mount(NULL, "/tmp/dst", NULL, MS_REMOUNT | MS_BIND, NULL) == 0);
	CHECK(writable("/tmp/dst") == 1 && !rdonly("/tmp/dst"));
	CHECK(umount2("/tmp/dst", MNT_DETACH) == 0);

	int c = open("/tmp/clone", O_CREAT | O_RDWR | O_CLOEXEC, 0600);
	CHECK(c >= 0);
	close(c);
	CHECK(mount("/proc/self/exe", "/tmp/clone", NULL, MS_BIND, NULL) == 0);
	CHECK(mount(NULL, "/tmp/clone", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL) == 0);
	int fd = open("/tmp/clone", O_PATH | O_CLOEXEC);
	CHECK(fd >= 0);
	CHECK(umount2("/tmp/clone", MNT_DETACH) == 0);
	CHECK(unlink("/tmp/clone") == 0);
	if (fails) {
		printf("FAILED %d\n", fails);
		return 1;
	}
	char *av[] = {argv[0], "cloned", self, 0};
	syscall(SYS_execveat, fd, "", av, environ, AT_EMPTY_PATH);
	perror("execveat");
	return 1;
}
