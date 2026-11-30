// Opening a special file: a socket and a block device with no driver are
// ENXIO for every access mode, as Linux's may_open/sock_no_open give; an
// O_PATH open of either still works. A FIFO end's fstat is the FIFO node's
// (type, identity, the mode fchmod gave it), and an opened directory's fstat
// is the directory's, its listing and fchdir its own.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <unistd.h>

static int fails;
#define CHECK(c)                                                                          \
	do {                                                                                  \
		if (!(c)) {                                                                       \
			printf("FAIL line %d: %s (errno %d %s)\n", __LINE__, #c, errno, strerror(errno)); \
			fails++;                                                                      \
		}                                                                                 \
	} while (0)

static void enxio(const char *p) {
	int modes[] = {O_RDONLY, O_WRONLY, O_RDWR, O_RDONLY | O_NONBLOCK, O_WRONLY | O_NONBLOCK};
	for (unsigned i = 0; i < sizeof modes / sizeof modes[0]; i++) {
		errno = 0;
		int fd = open(p, modes[i] | O_CLOEXEC);
		CHECK(fd == -1 && errno == ENXIO);
		if (fd >= 0)
			close(fd);
	}
	int fd = open(p, O_PATH);
	CHECK(fd >= 0);
	struct stat a, b;
	CHECK(fstat(fd, &a) == 0 && stat(p, &b) == 0 && a.st_ino == b.st_ino && a.st_mode == b.st_mode);
	close(fd);
}

int main(void) {
	const char *dir = "/tmp/specialopen";
	mkdir(dir, 0755);

	char sp[64];
	snprintf(sp, sizeof sp, "%s/sock", dir);
	unlink(sp);
	int s = socket(AF_UNIX, SOCK_STREAM, 0);
	struct sockaddr_un sa = {.sun_family = AF_UNIX};
	strcpy(sa.sun_path, sp);
	CHECK(s >= 0 && bind(s, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(s, 1) == 0);
	enxio(sp);
	close(s);
	unlink(sp);

	char bp[64];
	snprintf(bp, sizeof bp, "%s/blk", dir);
	unlink(bp);
	CHECK(mknod(bp, S_IFBLK | 0660, makedev(7, 200)) == 0);
	enxio(bp);
	unlink(bp);

	char fp[64];
	snprintf(fp, sizeof fp, "%s/fifo", dir);
	unlink(fp);
	CHECK(mkfifo(fp, 0640) == 0);
	int r = open(fp, O_RDONLY | O_NONBLOCK);
	int w = open(fp, O_WRONLY | O_NONBLOCK);
	CHECK(r >= 0 && w >= 0);
	struct stat a, b;
	CHECK(fstat(r, &a) == 0 && stat(fp, &b) == 0);
	CHECK(S_ISFIFO(a.st_mode) && a.st_ino == b.st_ino && a.st_dev == b.st_dev && (a.st_mode & 07777) == 0640);
	CHECK(fchmod(w, 0604) == 0);
	CHECK(stat(fp, &b) == 0 && (b.st_mode & 07777) == 0604);
	CHECK(fstat(r, &a) == 0 && (a.st_mode & 07777) == 0604);
	CHECK(write(w, "x", 1) == 1);
	char c;
	CHECK(read(r, &c, 1) == 1 && c == 'x');
	close(r);
	close(w);
	unlink(fp);

	char dp[64], sub[80];
	snprintf(dp, sizeof dp, "%s/d", dir);
	snprintf(sub, sizeof sub, "%s/child", dp);
	mkdir(dp, 0750);
	mkdir(sub, 0700);
	int d = open(dp, O_RDONLY | O_DIRECTORY);
	CHECK(d >= 0);
	CHECK(fstat(d, &a) == 0 && stat(dp, &b) == 0);
	CHECK(S_ISDIR(a.st_mode) && a.st_ino == b.st_ino && a.st_dev == b.st_dev && (a.st_mode & 07777) == 0750);
	CHECK(fchmod(d, 0751) == 0 && stat(dp, &b) == 0 && (b.st_mode & 07777) == 0751);
	DIR *ls = fdopendir(dup(d));
	int seen = 0;
	for (struct dirent *e; ls && (e = readdir(ls));)
		seen += strcmp(e->d_name, "child") == 0;
	CHECK(seen == 1);
	if (ls)
		closedir(ls);
	CHECK(fchdir(d) == 0);
	CHECK(stat("child", &b) == 0 && S_ISDIR(b.st_mode));
	char renamed[80];
	snprintf(renamed, sizeof renamed, "%s/d2", dir);
	CHECK(rename(dp, renamed) == 0);
	CHECK(fstat(d, &a) == 0 && stat(renamed, &b) == 0 && a.st_ino == b.st_ino && (a.st_mode & 07777) == 0751);
	CHECK(openat(d, "child", O_RDONLY | O_DIRECTORY) >= 0);
	chdir("/");
	close(d);
	snprintf(sub, sizeof sub, "%s/child", renamed);
	rmdir(sub);
	rmdir(renamed);

	if (fails == 0)
		printf("SPECIALOPEN-OK\n");
	return fails != 0;
}
