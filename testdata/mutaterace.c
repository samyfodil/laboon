#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/stat.h>
#include <sys/syscall.h>
// A path-mutating syscall must act inside the same chroot its path resolved
// under. This guest, chrooted in /tmp/jail, races a path component between a
// real directory and a symlink to "/" (the namespace root, above the jail)
// while worker threads mkdir or chmod through it. A re-walk that followed the
// swapped-in link unclamped would create or chmod outside the jail. The guest
// watches for that through a dirfd it opened at the namespace root before
// chroot: if the escape artifact appears there, it was not confined.
#define ROUNDS 40000
static const char *a, *b, *op;
static volatile int stop, escaped;
static int chmodmode, statmode, rootfd;
static const char *outName; // name to watch for at the namespace root
#define OUTSIZE 111 // the outside victim's distinctive size, for stat mode

static void *swapper(void *x) {
	(void)x;
	while (!stop)
		syscall(SYS_renameat2, AT_FDCWD, a, AT_FDCWD, b, 2 /* RENAME_EXCHANGE */);
	return 0;
}
static void *worker(void *x) {
	(void)x;
	struct stat st;
	for (int i = 0; i < ROUNDS && !stop; i++) {
		if (statmode) {
			if (stat(op, &st) == 0 && st.st_size == OUTSIZE) { escaped = stop = 1; return 0; }
		} else if (chmodmode)
			chmod(op, 0777);
		else
			mkdir(op, 0777);
	}
	return 0;
}
static void *watcher(void *x) {
	(void)x;
	if (statmode) return 0; // stat mode: the worker observes the leak directly
	struct stat st;
	while (!stop) {
		if (syscall(SYS_newfstatat, rootfd, outName, &st, 0) == 0) {
			if (!chmodmode || (st.st_mode & 0777) == 0777) {
				escaped = stop = 1;
				return 0;
			}
		}
	}
	return 0;
}
int main(int argc, char **argv) {
	if (argc < 2)
		return 2;
	chmodmode = !strcmp(argv[1], "chmod");
	statmode = !strcmp(argv[1], "stat");
	if (chmodmode || statmode) {
		// The victim lives outside the jail, at the namespace root.
		char big[OUTSIZE]; memset(big, 'x', sizeof big);
		int fd = open("/victim", O_WRONLY | O_CREAT | O_TRUNC, 0600);
		if (fd < 0) { perror("/victim"); return 10; }
		if (statmode && write(fd, big, sizeof big) != sizeof big) { perror("write"); return 10; }
		close(fd);
		outName = "victim";
		op = "/real/victim";
	} else {
		outName = "PWNED";
		op = "/real/PWNED";
	}
	if ((rootfd = open("/", O_RDONLY | O_DIRECTORY)) < 0) { perror("rootfd"); return 10; }
	mkdir("/tmp/jail", 0755);
	mkdir("/tmp/jail/real", 0755);
	if (chmodmode || statmode) {
		// A decoy of the same name inside the jail (size 0, so stat mode tells it
		// from the outside victim), so the clamped first walk finds the file and
		// the race is over its parent, not the leaf.
		int fd = open("/tmp/jail/real/victim", O_WRONLY | O_CREAT | O_TRUNC, 0600);
		if (fd < 0) { perror("decoy"); return 10; }
		close(fd);
	}
	if (chroot("/tmp/jail") || chdir("/")) { perror("chroot"); return 11; }
	if (symlink("/", "/d")) { perror("symlink"); return 13; }
	a = "/real", b = "/d";
	pthread_t s, wch, w[4];
	pthread_create(&s, 0, swapper, 0);
	pthread_create(&wch, 0, watcher, 0);
	for (int i = 0; i < 4; i++)
		pthread_create(&w[i], 0, worker, 0);
	for (int i = 0; i < 4; i++)
		pthread_join(w[i], 0);
	stop = 1;
	pthread_join(s, 0);
	pthread_join(wch, 0);
	if (escaped) {
		printf("%s: escaped the chroot through the swapped link\n", argv[1]);
		return 1;
	}
	puts("MUTRACE-OK");
	return 0;
}
