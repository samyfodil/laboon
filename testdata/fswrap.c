// Mounts the embedder wrapped: "harden DIR TYPE STATFS" checks that
// renameat2's exchange reaches the host directory under a hardened mount and
// that its statfs is the host's (TYPE: f_type in hex, 0 where the host names
// none; STATFS: f_blocks, and f_fsid's words in hex); "ro DIR" checks that a read-only one reads, follows its symlinks and
// reports its statfs, and refuses every change, an O_TMPFILE file and a bound
// socket included; "remount" checks that the symlinks of a tmpfs the guest
// remounts read-only, and of a read-only bind of it, resolve.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/xattr.h>
#include <unistd.h>

#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE (1 << 1)
#endif

static int bad;

static void check(int ok, const char *what) {
	if (!ok) {
		printf("FAIL %s: errno %d %s\n", what, errno, strerror(errno));
		bad = 1;
	}
}

static void refused(long r, const char *what) {
	if (r != -1 || errno != EROFS) {
		printf("FAIL %s: %ld errno %d %s, want EROFS\n", what, r, errno, strerror(errno));
		bad = 1;
	}
}

static const char *at(const char *dir, const char *name) {
	static char buf[4][256];
	static int i;
	char *b = buf[i++ & 3];
	snprintf(b, 256, "%s/%s", dir, name);
	return b;
}

static int exchange(const char *a, const char *b) {
	return syscall(SYS_renameat2, AT_FDCWD, a, AT_FDCWD, b, RENAME_EXCHANGE);
}

static void harden(const char *dir, const char *type, const char *want) {
	int fd = open(at(dir, "a"), O_CREAT | O_WRONLY | O_TRUNC, 0644);
	check(fd >= 0 && write(fd, "A", 1) == 1 && close(fd) == 0, "make a");
	check(mkdir(at(dir, "b"), 0755) == 0, "mkdir b");
	check(exchange(at(dir, "a"), at(dir, "b")) == 0, "renameat2 exchange");
	struct stat st;
	check(stat(at(dir, "a"), &st) == 0 && S_ISDIR(st.st_mode), "a is the directory");
	check(stat(at(dir, "b"), &st) == 0 && S_ISREG(st.st_mode) && st.st_size == 1, "b is the file");
	struct statfs sf;
	check(statfs(dir, &sf) == 0, "statfs");
	unsigned long t = strtoul(type, 0, 16);
	if (t && (unsigned long)sf.f_type != t) {
		printf("FAIL statfs f_type %lx, want %lx\n", (unsigned long)sf.f_type, t);
		bad = 1;
	}
	char got[128];
	snprintf(got, sizeof got, "%llu:%x:%x", (unsigned long long)sf.f_blocks, (unsigned)sf.f_fsid.__val[0],
		 (unsigned)sf.f_fsid.__val[1]);
	if (strcmp(got, want)) {
		printf("FAIL statfs %s, want %s\n", got, want);
		bad = 1;
	}
}

static void readonly(const char *dir) {
	char b[8] = {0};
	int fd = open(at(dir, "f"), O_RDONLY);
	check(fd >= 0 && read(fd, b, sizeof b) == 4 && !memcmp(b, "data", 4), "read f");
	fd = open(at(dir, "l/g"), O_RDONLY);
	check(fd >= 0 && read(fd, b, sizeof b) == 1 && b[0] == 'g' && close(fd) == 0, "read through the symlink l");
	struct statfs sf;
	check(statfs(dir, &sf) == 0 && (sf.f_flags & 1), "statfs, ST_RDONLY");
	refused(open(at(dir, "f"), O_WRONLY), "open f for writing");
	refused(open(at(dir, "n"), O_CREAT | O_WRONLY, 0644), "create n");
	refused(open(dir, O_TMPFILE | O_RDWR, 0644), "O_TMPFILE");
	refused(mkdir(at(dir, "m"), 0755), "mkdir");
	refused(symlink("f", at(dir, "s")), "symlink");
	refused(link(at(dir, "f"), at(dir, "h")), "link");
	refused(unlink(at(dir, "f")), "unlink");
	refused(rename(at(dir, "f"), at(dir, "r")), "rename");
	refused(exchange(at(dir, "f"), at(dir, "d")), "renameat2 exchange");
	refused(truncate(at(dir, "f"), 0), "truncate");
	refused(chmod(at(dir, "f"), 0600), "chmod");
	refused(setxattr(at(dir, "f"), "user.x", "1", 1, 0), "setxattr");
	fd = open(at(dir, "f"), O_RDONLY);
	refused(fsetxattr(fd, "user.x", "1", 1, 0), "fsetxattr");
	refused(fchmod(fd, 0600), "fchmod");
	int s = socket(AF_UNIX, SOCK_STREAM, 0);
	struct sockaddr_un sa = {.sun_family = AF_UNIX};
	snprintf(sa.sun_path, sizeof sa.sun_path, "%s", at(dir, "sock"));
	refused(bind(s, (struct sockaddr *)&sa, sizeof sa), "bind a socket");
}

static void remount(void) {
	check(mkdir("/t", 0755) == 0 && mount("tmpfs", "/t", "tmpfs", 0, 0) == 0, "mount a tmpfs");
	check(mkdir("/t/d", 0755) == 0 && symlink("d", "/t/l") == 0, "make d and l");
	int fd = open("/t/d/f", O_CREAT | O_WRONLY, 0644);
	check(fd >= 0 && close(fd) == 0, "make d/f");
	check(mount(0, "/t", 0, MS_REMOUNT | MS_RDONLY, 0) == 0, "remount read-only");
	fd = open("/t/l/f", O_RDONLY);
	check(fd >= 0 && close(fd) == 0, "open through the symlink of the read-only tmpfs");
	check(mkdir("/b", 0755) == 0 && mount("/t", "/b", 0, MS_BIND, 0) == 0, "bind");
	check(mount(0, "/b", 0, MS_REMOUNT | MS_BIND | MS_RDONLY, 0) == 0, "make the bind read-only");
	fd = open("/b/l/f", O_RDONLY);
	check(fd >= 0 && close(fd) == 0, "open through the symlink of the read-only bind");
}

int main(int argc, char **argv) {
	if (argc == 5 && !strcmp(argv[1], "harden"))
		harden(argv[2], argv[3], argv[4]);
	else if (argc == 3 && !strcmp(argv[1], "ro"))
		readonly(argv[2]);
	else if (argc == 2 && !strcmp(argv[1], "remount"))
		remount();
	else
		return 2;
	if (!bad)
		printf("FSWRAP-OK\n");
	return bad;
}
