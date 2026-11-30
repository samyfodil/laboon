// mountfollow checks that a mount stays on its directory whoever moves it.
// "ns": a mount made in a child mount namespace follows a rename the parent
// namespace makes above it, and is detached when the parent removes its
// directory. "outside": a mount follows a rename made by another program
// (the test renames base/mf/a to base/mf/b once this prints "ready").
// "bind": base/bind is a mount holding a file "marker"; a rename of base
// carries it along.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
static char d[128], a[160], m[192], b[160], bm[192], f[256];

static void want(const char *what, int got, int err) {
	if (got != err) {
		printf("FAIL %s: errno %d, want %d\n", what, got, err);
		fflush(stdout);
		fails++;
	}
}

static int try(int r) { return r ? errno : 0; }

static int exists(const char *p) {
	struct stat st;
	return try(stat(p, &st));
}

static void put(int fd) {
	char c = 0;
	if (write(fd, &c, 1) != 1) {
		printf("FAIL sync write\n");
		fails++;
	}
}

static void get(int fd) {
	char c;
	if (read(fd, &c, 1) != 1) {
		printf("FAIL sync read\n");
		fails++;
	}
}

static int setup(const char *base) {
	snprintf(d, sizeof d, "%s/mf", base);
	snprintf(a, sizeof a, "%s/a", d);
	snprintf(m, sizeof m, "%s/a/m", d);
	snprintf(b, sizeof b, "%s/b", d);
	snprintf(bm, sizeof bm, "%s/b/m", d);
	mkdir(d, 0755);
	mkdir(a, 0755);
	if (mkdir(m, 0755)) {
		printf("FAIL mkdir %s: %s\n", m, strerror(errno));
		return 1;
	}
	return 0;
}

static int mountHere(void) {
	if (mount("none", m, "tmpfs", 0, NULL)) {
		printf("FAIL mount: %s\n", strerror(errno));
		return 1;
	}
	snprintf(f, sizeof f, "%s/f", m);
	close(open(f, O_CREAT | O_WRONLY, 0644));
	return 0;
}

static int nsMode(void) {
	int up[2], down[2];
	if (pipe(up) || pipe(down)) {
		printf("FAIL pipe\n");
		return 1;
	}
	pid_t pid = fork();
	if (pid == 0) {
		if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) {
			printf("FAIL unshare: %s\n", strerror(errno));
			_exit(1);
		}
		if (mountHere())
			_exit(1);
		put(up[1]);
		get(down[0]);
		snprintf(f, sizeof f, "%s/f", bm);
		want("the mount moved with the other namespace's rename", exists(f), 0);
		put(up[1]);
		get(down[0]);
		want("a mount point removed in another namespace", exists(bm), ENOENT);
		want("its mount detached", exists(f), ENOENT);
		_exit(fails != 0);
	}
	get(up[0]);
	snprintf(f, sizeof f, "%s/f", m);
	want("the child's mount is not seen here", exists(f), ENOENT);
	want("rename above another namespace's mount", try(rename(a, b)), 0);
	put(down[1]);
	get(up[0]);
	want("rmdir another namespace's mount point", try(rmdir(bm)), 0);
	put(down[1]);
	int st;
	if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		printf("FAIL child status %x\n", st);
		fails++;
	}
	return 0;
}

static int outsideMode(void) {
	if (mountHere())
		return 1;
	printf("ready\n");
	fflush(stdout);
	char c;
	if (read(0, &c, 1) != 1) {
		printf("FAIL stdin\n");
		fails++;
	}
	snprintf(f, sizeof f, "%s/f", bm);
	want("the mount moved with an outside rename", exists(f), 0);
	snprintf(f, sizeof f, "%s/f", m);
	want("nothing left at the old path", exists(f), ENOENT);
	want("umount at the new path", try(umount(bm)), 0);
	snprintf(f, sizeof f, "%s/f", bm);
	want("the directory under the mount", exists(f), ENOENT);
	return 0;
}

static int bindMode(const char *base) {
	char to[160], mk[192];
	snprintf(to, sizeof to, "%s2", base);
	want("rename above a bind", try(rename(base, to)), 0);
	snprintf(mk, sizeof mk, "%s/bind/marker", to);
	want("the bind moved along", exists(mk), 0);
	snprintf(mk, sizeof mk, "%s/bind/marker", base);
	want("nothing left at the old path", exists(mk), ENOENT);
	snprintf(mk, sizeof mk, "%s/bind", to);
	want("the bind point cannot be removed", try(rmdir(mk)), EBUSY);
	printf("done fails=%d\n", fails);
	return fails != 0;
}

int main(int argc, char **argv) {
	const char *base = argc > 1 ? argv[1] : "/tmp";
	const char *mode = argc > 2 ? argv[2] : "ns";
	if (!strcmp(mode, "bind"))
		return bindMode(base);
	if (setup(base))
		return 1;
	int r = strcmp(mode, "outside") ? nsMode() : outsideMode();
	printf("done fails=%d\n", fails);
	return r || fails != 0;
}
