// linkfd links an open file through /proc/self/fd/N: the link is the open
// object, whatever its name became, and a file whose name is gone (even when
// another file took it) cannot be linked (ENOENT).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int fails;

static void want(const char *what, int got, int err) {
	if (got != err) {
		printf("FAIL %s: errno %d, want %d\n", what, got, err);
		fails++;
	}
}

static int try(int r) { return r ? errno : 0; }

static int linkfd(int fd, const char *to) {
	char p[64];
	snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
	return try(linkat(AT_FDCWD, p, AT_FDCWD, to, AT_SYMLINK_FOLLOW));
}

int main(int argc, char **argv) {
	if (argc < 2 || chdir(argv[1])) {
		printf("FAIL chdir\n");
		return 1;
	}
	mkdir("lf", 0755);
	if (chdir("lf")) {
		printf("FAIL chdir lf\n");
		return 1;
	}
	unlink("f");
	unlink("g");
	unlink("h");
	unlink("k");
	int fd = open("f", O_CREAT | O_RDWR, 0644);
	struct stat a, b;
	fstat(fd, &a);
	want("rename the open file", try(rename("f", "h")), 0);
	want("link it through its fd", linkfd(fd, "g"), 0);
	if (stat("g", &b) == 0 && (a.st_ino != b.st_ino || a.st_dev != b.st_dev)) {
		printf("FAIL the link is another object\n");
		fails++;
	}
	unlink("g");
	unlink("h");
	want("an unlinked file cannot be linked", linkfd(fd, "g"), ENOENT);
	close(open("h", O_CREAT | O_RDWR, 0644));
	want("nor when another file took its name", linkfd(fd, "k"), ENOENT);
	char p[64], t[512];
	snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
	ssize_t n = readlink(p, t, sizeof t - 1);
	t[n > 0 ? n : 0] = 0;
	if (n < 10 || strcmp(t + n - 10, " (deleted)")) {
		printf("FAIL its fd link names the new file: %s\n", t);
		fails++;
	}
	want("so no link is made", try(access("k", F_OK)), ENOENT);
	printf("done fails=%d\n", fails);
	return fails != 0;
}
