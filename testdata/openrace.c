#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
// An open whose path has a component swapped between a directory and a
// symlink must act on one object: an unprivileged user never reads a root-only
// file through the link, and a chrooted process never reads outside its root.
// Each mode swaps "a" and "b" while readers open "path" and report content
// starting with "bad". A walk through /proc/self/root or /proc/self/fd/N goes
// on from the object the link names, never from a path to it.
#define ROUNDS 20000
static const char *a, *b, *target, *bad;
static volatile int stop, leaked;
static int base = -1; // with it, open target beneath it by openat2 RESOLVE_BENEATH
struct how { unsigned long long flags, mode, resolve; };
static void *swapper(void *x) {
	(void)x;
	while (!stop)
		syscall(SYS_renameat2, AT_FDCWD, a, AT_FDCWD, b, 2 /* RENAME_EXCHANGE */);
	return 0;
}
static void *reader(void *x) {
	char buf[64];
	(void)x;
	for (int i = 0; i < ROUNDS && !stop; i++) {
		struct how h = {O_RDONLY, 0, 0x08 /* RESOLVE_BENEATH */};
		int fd = base < 0 ? open(target, O_RDONLY) : (int)syscall(437, base, target, &h, sizeof h);
		if (fd < 0) continue;
		int n = read(fd, buf, sizeof buf - 1);
		close(fd);
		if (n > 0 && !strncmp(buf, bad, strlen(bad))) leaked = stop = 1;
	}
	return 0;
}
static void put(const char *p, const char *s, int mode) {
	int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, mode);
	if (fd < 0 || write(fd, s, strlen(s)) < 0) { perror(p); exit(10); }
	close(fd);
}
int main(int argc, char **argv) {
	if (argc < 2) return 2;
	if (!strcmp(argv[1], "dac")) {
		mkdir("/tmp/etc", 0755);
		put("/tmp/etc/shadow", "ROOTONLY", 0600);
		chmod("/tmp", 01777);
		if (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) { perror("setuid"); return 11; }
		if (open("/tmp/etc/shadow", O_RDONLY) >= 0) { puts("direct open of a root-only file succeeded"); return 12; }
		mkdir("/tmp/real", 0755);
		put("/tmp/real/shadow", "mine", 0644);
		if (symlink("/tmp/etc", "/tmp/d")) { perror("symlink"); return 13; }
		a = "/tmp/d", b = "/tmp/real", target = "/tmp/d/shadow", bad = "ROOTONLY";
	} else if (!strcmp(argv[1], "dacdir")) {
		// The directory holding the root-only file is the one swapped, with a
		// symlink to a directory whose file of that name anyone may read.
		mkdir("/tmp/d", 0755);
		put("/tmp/d/shadow", "ROOTONLY", 0600);
		mkdir("/tmp/pub", 0755);
		put("/tmp/pub/shadow", "mine", 0644);
		chmod("/tmp", 01777);
		if (chown("/tmp/d", 1000, 1000)) { perror("chown"); return 11; }
		if (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) { perror("setuid"); return 11; }
		if (open("/tmp/d/shadow", O_RDONLY) >= 0) { puts("direct open of a root-only file succeeded"); return 12; }
		if (symlink("/tmp/pub", "/tmp/s")) { perror("symlink"); return 13; }
		a = "/tmp/d", b = "/tmp/s", target = "/tmp/d/shadow", bad = "ROOTONLY";
	} else if (!strcmp(argv[1], "beneath")) {
		put("/tmp/outside", "OUTSIDE", 0644);
		mkdir("/tmp/base", 0755);
		mkdir("/tmp/base/real", 0755);
		put("/tmp/base/real/outside", "beneath", 0644);
		if (symlink("/tmp", "/tmp/base/d")) { perror("symlink"); return 13; }
		if ((base = open("/tmp/base", O_RDONLY | O_DIRECTORY)) < 0) { perror("base"); return 11; }
		a = "/tmp/base/d", b = "/tmp/base/real", target = "d/outside", bad = "OUTSIDE";
	} else if (!strcmp(argv[1], "fdlink") || !strcmp(argv[1], "fdpath")) {
		static char t[64];
		mkdir("/tmp/d", 0755);
		put("/tmp/d/f", "mine", 0644);
		mkdir("/tmp/other", 0755);
		put("/tmp/other/f", "OTHER", 0644);
		if (symlink("/tmp/other", "/tmp/s")) { perror("symlink"); return 13; }
		int dfd = open("/tmp/d", (!strcmp(argv[1], "fdpath") ? O_PATH : O_RDONLY) | O_DIRECTORY);
		if (dfd < 0) { perror("open /tmp/d"); return 11; }
		snprintf(t, sizeof t, "/proc/self/fd/%d/f", dfd);
		a = "/tmp/d", b = "/tmp/s", target = t, bad = "OTHER";
	} else if (!strcmp(argv[1], "procroot")) {
		put("/tmp/outside", "OUTSIDE", 0644);
		mkdir("/tmp/jail", 0755);
		mkdir("/tmp/jail/proc", 0755);
		mkdir("/tmp/jail/real", 0755);
		mkdir("/tmp/jail/real/tmp", 0755);
		put("/tmp/jail/real/tmp/outside", "in-jail", 0644);
		if (chroot("/tmp/jail") || chdir("/")) { perror("chroot"); return 11; }
		if (mount("proc", "/proc", "proc", 0, 0)) { perror("mount proc"); return 11; }
		if (open("/proc/self/root/tmp/outside", O_RDONLY) >= 0) { puts("/proc/self/root left the chroot"); return 12; }
		int fd = open("/proc/self/cwd/real/tmp/outside", O_RDONLY);
		char c[8] = {0};
		if (fd < 0 || read(fd, c, 7) != 7 || strcmp(c, "in-jail")) { puts("/proc/self/cwd missed the working directory"); return 12; }
		close(fd);
		if (symlink("/", "/d")) { perror("symlink"); return 13; }
		a = "/d", b = "/real", target = "/proc/self/root/d/tmp/outside", bad = "OUTSIDE";
	} else {
		put("/tmp/outside", "OUTSIDE", 0644);
		mkdir("/tmp/jail", 0755);
		mkdir("/tmp/jail/real", 0755);
		mkdir("/tmp/jail/real/tmp", 0755);
		put("/tmp/jail/real/tmp/outside", "in-jail", 0644);
		if (chroot("/tmp/jail") || chdir("/")) { perror("chroot"); return 11; }
		if (open("/tmp/outside", O_RDONLY) >= 0) { puts("direct open outside the root succeeded"); return 12; }
		if (symlink("/", "/d")) { perror("symlink"); return 13; }
		a = "/d", b = "/real", target = "/d/tmp/outside", bad = "OUTSIDE";
	}
	pthread_t s, r[4];
	pthread_create(&s, 0, swapper, 0);
	for (int i = 0; i < 4; i++) pthread_create(&r[i], 0, reader, 0);
	for (int i = 0; i < 4; i++) pthread_join(r[i], 0);
	stop = 1;
	pthread_join(s, 0);
	if (leaked) { printf("%s: read %s through the swapped link\n", argv[1], bad); return 1; }
	puts("OPENRACE-OK");
	return 0;
}
