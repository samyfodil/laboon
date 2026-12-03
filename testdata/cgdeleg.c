// Delegating a cgroup subtree to an unprivileged user, as a rootless container
// runtime gets one: root chowns a cgroup's directory, cgroup.procs and
// cgroup.threads to uid 1000 and puts a process there; as uid 1000 it creates
// cgroups below, which it owns, and moves itself between them, while the
// delegated cgroup's own resource files stay root's and a move whose common
// ancestor is above the delegation is refused. A cgroup namespace rooted at a
// cgroup keeps that cgroup's resource files from its processes (nsdelegate).
// A write is checked with the credentials the file was opened with: root
// writing through a cgroup.procs uid 1000 opened moves only what uid 1000 may.
// Each step is printed as it is taken.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define CG "/sys/fs/cgroup"

static const char *res(int r) { return r == 0 ? "ok" : strerror(errno); }

static const char *wr(const char *p, const char *v) {
	int fd = open(p, O_WRONLY);
	if (fd < 0)
		return strerror(errno);
	ssize_t n = write(fd, v, strlen(v));
	int e = errno;
	close(fd);
	errno = e;
	return n < 0 ? strerror(errno) : "ok";
}

static const char *own(const char *p) {
	static char bs[8][64];
	static int i;
	char *b = bs[i++ % 8];
	struct stat st;
	if (stat(p, &st) != 0)
		return strerror(errno);
	snprintf(b, 64, "%u:%u %o", st.st_uid, st.st_gid, st.st_mode & 07777);
	return b;
}

static const char *cg(void) {
	static char b[256];
	int fd = open("/proc/self/cgroup", O_RDONLY);
	ssize_t n = read(fd, b, sizeof b - 1);
	close(fd);
	b[n > 0 ? n - 1 : 0] = 0;
	return b;
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	printf("mkdir d: %s", res(mkdir(CG "/d", 0755)));
	printf(", e: %s\n", res(mkdir(CG "/e", 0755)));
	printf("d: %s\n", own(CG "/d"));
	printf("chown d: %s", res(chown(CG "/d", 1000, 1000)));
	int d = open(CG "/d", O_RDONLY | O_DIRECTORY);
	printf(", procs: %s", res(fchownat(d, "cgroup.procs", 1000, 1000, 0)));
	int t = open(CG "/d/cgroup.threads", O_RDONLY);
	printf(", threads: %s\n", res(fchown(t, 1000, -1) || fchown(t, -1, 1000)));
	close(t);
	close(d);
	int e = open(CG "/e", O_RDONLY | O_DIRECTORY);
	printf("chown e: %s", res(fchown(e, 1000, 1000)));
	close(e);
	printf(", procs: %s\n", res(chown(CG "/e/cgroup.procs", 1000, 1000)));
	printf("d: %s, procs %s, threads %s, pids.max %s, subtree_control %s\n", own(CG "/d"), own(CG "/d/cgroup.procs"),
	       own(CG "/d/cgroup.threads"), own(CG "/d/pids.max"), own(CG "/d/cgroup.subtree_control"));

	pid_t u = fork();
	if (u == 0) {
		printf("join d: %s\n", wr(CG "/d/cgroup.procs", "0"));
		if (setgid(1000) != 0 || setuid(1000) != 0) {
			printf("setuid: %s\n", strerror(errno));
			_exit(1);
		}
		printf("as 1000: mkdir d/w1 %s", res(mkdir(CG "/d/w1", 0755)));
		printf(", d/w2 %s\n", res(mkdir(CG "/d/w2", 0700)));
		printf("d/w1: %s, d/w2: %s, d/w1/pids.max: %s\n", own(CG "/d/w1"), own(CG "/d/w2"), own(CG "/d/w1/pids.max"));
		printf("join d/w1: %s", wr(CG "/d/w1/cgroup.procs", "0"));
		printf(", %s\n", cg());
		printf("join d/w2: %s", wr(CG "/d/w2/cgroup.procs", "0"));
		printf(", %s\n", cg());
		printf("d/w1 pids.max: %s\n", wr(CG "/d/w1/pids.max", "7"));
		printf("d pids.max: %s", wr(CG "/d/pids.max", "7"));
		printf(", d subtree_control: %s\n", wr(CG "/d/cgroup.subtree_control", "+pids"));
		printf("join e: %s", wr(CG "/e/cgroup.procs", "0"));
		printf(", the root: %s", wr(CG "/cgroup.procs", "0"));
		printf(", %s\n", cg());
		printf("chown d/pids.max: %s", res(chown(CG "/d/pids.max", 1000, 1000)));
		printf(", d/w1 to 2000: %s", res(chown(CG "/d/w1", 2000, -1)));
		printf(", d/cgroup.procs to root: %s", res(chown(CG "/d/cgroup.procs", 0, -1)));
		printf(", d/w1 group 1000: %s\n", res(chown(CG "/d/w1", -1, 1000)));
		printf("mkdir at the root: %s", res(mkdir(CG "/x", 0755)));
		printf(", rmdir d/w1: %s\n", res(rmdir(CG "/d/w1")));
		_exit(0);
	}
	waitpid(u, NULL, 0);
	printf("d/w2: %s\n", own(CG "/d/w2"));

	pid_t n = fork();
	if (n == 0) {
		printf("join d/w2: %s", wr(CG "/d/w2/cgroup.procs", "0"));
		printf(", unshare: %s", res(unshare(CLONE_NEWCGROUP)));
		printf(", %s\n", cg());
		printf("root of its namespace: pids.max %s", wr(CG "/d/w2/pids.max", "9"));
		printf(", cgroup.max.depth %s", wr(CG "/d/w2/cgroup.max.depth", "3"));
		printf(", cgroup.subtree_control %s", wr(CG "/d/w2/cgroup.subtree_control", "+pids"));
		printf(", cgroup.procs %s\n", wr(CG "/d/w2/cgroup.procs", "0"));
		printf("mkdir d/w2/y: %s", res(mkdir(CG "/d/w2/y", 0755)));
		printf(", its pids.max %s\n", wr(CG "/d/w2/y/pids.max", "9"));
		rmdir(CG "/d/w2/y");
		_exit(0);
	}
	waitpid(n, NULL, 0);

	pid_t o = fork();
	if (o == 0) {
		if (seteuid(1000) != 0) {
			printf("seteuid: %s\n", strerror(errno));
			_exit(1);
		}
		int fd = open(CG "/d/cgroup.procs", O_WRONLY);
		int oe = errno;
		if (seteuid(0) != 0 || fd < 0) {
			printf("open as 1000: %s\n", strerror(oe));
			_exit(1);
		}
		printf("opened as 1000, written as root: %s", write(fd, "0", 1) < 0 ? strerror(errno) : "ok");
		printf(", %s\n", cg());
		_exit(0);
	}
	waitpid(o, NULL, 0);
	printf("as root: d pids.max %s", wr(CG "/d/pids.max", "7"));
	printf(", rmdir d/w2 %s", res(rmdir(CG "/d/w2")));
	printf(", d %s", res(rmdir(CG "/d")));
	printf(", e %s\n", res(rmdir(CG "/e")));
	return 0;
}
