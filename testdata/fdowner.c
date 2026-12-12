#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

// A user other than root changes the mode and group of a file and a directory
// it made, through their descriptors, in each directory its arguments name, as
// apt's _apt fchmods its downloads: fstat and stat agree on the owner and on
// each change, a change the user may not make fails with EPERM, and the
// descriptor keeps its object's owner after a rename and an unlink.
static int bad;

static void check(const char *what, const char *where, int r) {
	if (r < 0) {
		printf("%s %s: %s\n", what, where, strerror(errno));
		bad = 1;
	}
}

static void eperm(const char *what, const char *where, int r) {
	if (r == 0 || errno != EPERM) {
		printf("%s %s: %d (%s), want EPERM\n", what, where, r, r < 0 ? strerror(errno) : "ok");
		bad = 1;
	}
}

static void want(const char *what, const char *where, int fd, const char *p, uid_t uid, gid_t gid, mode_t mode) {
	struct stat fs, ps;
	if (fstat(fd, &fs) < 0) {
		check("fstat", where, -1);
		return;
	}
	if (fs.st_uid != uid || fs.st_gid != gid || (fs.st_mode & 07777) != mode) {
		printf("%s: fstat %s: %u:%u %o, want %u:%u %o\n", what, where, fs.st_uid, fs.st_gid, fs.st_mode & 07777, uid, gid, mode);
		bad = 1;
	}
	if (!p)
		return;
	if (stat(p, &ps) < 0) {
		check("stat", p, -1);
		return;
	}
	if (ps.st_uid != fs.st_uid || ps.st_gid != fs.st_gid || ps.st_mode != fs.st_mode) {
		printf("%s: stat %s: %u:%u %o, fstat %u:%u %o\n", what, p, ps.st_uid, ps.st_gid, ps.st_mode, fs.st_uid, fs.st_gid, fs.st_mode);
		bad = 1;
	}
}

static void user(const char *dir) {
	char f[256], g[256], tmpl[256], sub[256], theirs[256];
	snprintf(f, sizeof f, "%s/u/f", dir);
	snprintf(g, sizeof g, "%s/u/g", dir);
	snprintf(tmpl, sizeof tmpl, "%s/u/tmp.XXXXXX", dir);
	snprintf(sub, sizeof sub, "%s/u/dir", dir);
	snprintf(theirs, sizeof theirs, "%s/u/root", dir);

	int fd = mkstemp(tmpl);
	check("mkstemp", tmpl, fd);
	if (fd >= 0) {
		want("mkstemp", tmpl, fd, tmpl, 42, 42, 0600);
		check("fchmod 0644", tmpl, fchmod(fd, 0644));
		want("fchmod 0644", tmpl, fd, tmpl, 42, 42, 0644);
		close(fd);
	}

	fd = open(f, O_CREAT | O_EXCL | O_RDWR, 0600);
	check("open", f, fd);
	if (fd < 0)
		return;
	want("create", f, fd, f, 42, 42, 0600);
	check("fchmod 0400", f, fchmod(fd, 0400));
	want("fchmod 0400", f, fd, f, 42, 42, 0400);
	check("fchown -1:2000", f, fchown(fd, -1, 2000));
	want("fchown -1:2000", f, fd, f, 42, 2000, 0400);
	eperm("fchown 0", f, fchown(fd, 0, -1));
	eperm("fchown -1:3000", f, fchown(fd, -1, 3000));
	check("fchown 42:42", f, fchown(fd, 42, 42));
	check("chmod 0640", f, chmod(f, 0640));
	want("chmod 0640", f, fd, f, 42, 42, 0640);

	check("rename", g, rename(f, g));
	check("fchmod 0604 after rename", g, fchmod(fd, 0604));
	want("fchmod 0604 after rename", g, fd, g, 42, 42, 0604);
	check("unlink", g, unlink(g));
	check("fchmod 0600 after unlink", g, fchmod(fd, 0600));
	want("fchmod 0600 after unlink", g, fd, NULL, 42, 42, 0600);
	close(fd);

	check("mkdir", sub, mkdir(sub, 0755));
	int dfd = open(sub, O_RDONLY | O_DIRECTORY);
	check("open", sub, dfd);
	if (dfd >= 0) {
		check("fchmod 0700", sub, fchmod(dfd, 0700));
		check("fchown -1:2000", sub, fchown(dfd, -1, 2000));
		want("dir fchmod 0700 fchown -1:2000", sub, dfd, sub, 42, 2000, 0700);
		close(dfd);
	}

	int rfd = open(theirs, O_RDONLY);
	check("open", theirs, rfd);
	if (rfd >= 0) {
		want("root's file", theirs, rfd, theirs, 0, 0, 0644);
		eperm("fchmod root's file", theirs, fchmod(rfd, 0666));
		eperm("fchown root's file", theirs, fchown(rfd, 42, -1));
		close(rfd);
	}
}

int main(int argc, char **argv) {
	for (int i = 1; i < argc; i++) {
		char u[256], theirs[256];
		snprintf(u, sizeof u, "%s/u", argv[i]);
		snprintf(theirs, sizeof theirs, "%s/u/root", argv[i]);
		if (mkdir(u, 0777) < 0 || chmod(u, 0777) < 0) {
			printf("mkdir %s: %s\n", u, strerror(errno));
			return 1;
		}
		int fd = open(theirs, O_CREAT | O_WRONLY, 0644);
		if (fd < 0) {
			printf("open %s: %s\n", theirs, strerror(errno));
			return 1;
		}
		close(fd);
	}
	gid_t groups[] = {2000};
	if (setgroups(1, groups) < 0 || setresgid(42, 42, 42) < 0 || setresuid(42, 42, 42) < 0) {
		printf("drop to 42: %s\n", strerror(errno));
		return 1;
	}
	umask(022);
	for (int i = 1; i < argc; i++)
		user(argv[i]);
	if (bad)
		return 1;
	printf("FDOWNER-OK\n");
	return 0;
}
