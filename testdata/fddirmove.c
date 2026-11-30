#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>

// A directory descriptor names the directory it opened, not a path: after the
// directory is renamed and another made at its old name, fstat, fchmod,
// futimens and fstatfs through the descriptor, and through its reopening by
// /proc/self/fd, act on the renamed one (host bind /w); after it is removed
// they still act on it. The same holds on an in-memory mount (/m), whose
// directories have no host descriptor. On the overlay root, a lower directory's descriptor sees a change
// made to it by path (its copy-up), and a change through it shows by path.
static int bad;

static void check(const char *what, int cond) {
	if (!cond) {
		printf("%s: %s\n", what, strerror(errno));
		bad = 1;
	}
}

static mode_t modeOf(const char *p) {
	struct stat st;
	if (stat(p, &st) < 0)
		return (mode_t)-1;
	return st.st_mode & 07777;
}

int main(void) {
	struct stat st, st2;
	struct statfs sf;
	struct timespec ts[2] = {{1000, 0}, {2000, 0}};

	umask(022);
	check("mkdir /w/a", mkdir("/w/a", 0755) == 0);
	int fd = open("/w/a", O_RDONLY | O_DIRECTORY);
	check("open /w/a", fd >= 0);
	check("fstat", fstat(fd, &st) == 0);
	check("rename", rename("/w/a", "/w/b") == 0);
	check("mkdir impostor", mkdir("/w/a", 0755) == 0);
	check("fstat moved", fstat(fd, &st2) == 0 && st2.st_ino == st.st_ino);
	check("fchmod moved", fchmod(fd, 0700) == 0);
	check("fchmod reached the moved dir", modeOf("/w/b") == 0700);
	check("fchmod spared the impostor", modeOf("/w/a") == 0755);
	check("fstat mode", fstat(fd, &st2) == 0 && (st2.st_mode & 07777) == 0700);
	check("futimens moved", futimens(fd, ts) == 0);
	check("futimens reached the moved dir", stat("/w/b", &st2) == 0 && st2.st_mtim.tv_sec == 2000);
	check("futimens spared the impostor", stat("/w/a", &st2) == 0 && st2.st_mtim.tv_sec != 2000);
	check("fstatfs moved", fstatfs(fd, &sf) == 0);
	char self[64];
	snprintf(self, sizeof self, "/proc/self/fd/%d", fd);
	int fd2 = open(self, O_RDONLY | O_DIRECTORY);
	check("reopen moved", fd2 >= 0);
	check("fchmod reopened", fchmod(fd2, 0710) == 0);
	check("fchmod reopened reached the moved dir", modeOf("/w/b") == 0710);
	check("fchmod reopened spared the impostor", modeOf("/w/a") == 0755);
	close(fd2);
	close(fd);

	check("mkdir /w/c", mkdir("/w/c", 0755) == 0);
	fd = open("/w/c", O_RDONLY | O_DIRECTORY);
	check("open /w/c", fd >= 0);
	check("fstat /w/c", fstat(fd, &st) == 0);
	check("rmdir /w/c", rmdir("/w/c") == 0);
	check("fstat removed", fstat(fd, &st2) == 0 && st2.st_ino == st.st_ino && S_ISDIR(st2.st_mode));
	check("fchmod removed", fchmod(fd, 0700) == 0);
	check("fstat removed mode", fstat(fd, &st2) == 0 && (st2.st_mode & 07777) == 0700);
	check("futimens removed", futimens(fd, ts) == 0);
	check("fstat removed mtime", fstat(fd, &st2) == 0 && st2.st_mtim.tv_sec == 2000);
	close(fd);

	check("mkdir /m/a", mkdir("/m/a", 0755) == 0);
	fd = open("/m/a", O_RDONLY | O_DIRECTORY);
	check("open /m/a", fd >= 0);
	check("fstat /m/a", fstat(fd, &st) == 0);
	check("rename /m", rename("/m/a", "/m/b") == 0);
	check("mkdir /m impostor", mkdir("/m/a", 0755) == 0);
	check("chmod /m/b by path", chmod("/m/b", 0700) == 0);
	check("fstat /m moved", fstat(fd, &st2) == 0 && st2.st_ino == st.st_ino && (st2.st_mode & 07777) == 0700);
	check("fchmod /m moved", fchmod(fd, 0710) == 0);
	check("fchmod reached the moved /m dir", modeOf("/m/b") == 0710);
	check("fchmod spared the /m impostor", modeOf("/m/a") == 0755);
	check("chmod /m/b again", chmod("/m/b", 0750) == 0);
	check("rmdir /m/b", rmdir("/m/b") == 0);
	check("fstat /m removed", fstat(fd, &st2) == 0 && st2.st_ino == st.st_ino && S_ISDIR(st2.st_mode) && (st2.st_mode & 07777) == 0750);
	check("fchmod /m removed", fchmod(fd, 0700) == 0);
	check("fstat /m removed mode", fstat(fd, &st2) == 0 && (st2.st_mode & 07777) == 0700);
	close(fd);

	fd = open("/mnt", O_RDONLY | O_DIRECTORY);
	check("open /mnt", fd >= 0);
	check("chmod /mnt", chmod("/mnt", 0711) == 0);
	check("fstat after chmod by path", fstat(fd, &st2) == 0 && (st2.st_mode & 07777) == 0711);
	check("fchmod /mnt", fchmod(fd, 0750) == 0);
	check("chmod through fd shows by path", modeOf("/mnt") == 0750);
	check("fstat after fchmod", fstat(fd, &st2) == 0 && (st2.st_mode & 07777) == 0750);
	close(fd);

	if (!bad)
		printf("FDDIRMOVE-OK\n");
	return bad;
}
