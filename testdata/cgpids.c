// The cgroup v2 pids controller: a process moved through cgroup.procs, the
// counts each cgroup's pids.current keeps (zombies included), pids.max
// refusing a fork in a cgroup below it with EAGAIN and counting it in
// pids.events, a busy cgroup's rmdir, a cgroup namespace's view, and an
// unprivileged process refused the root-owned control files.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define CG "/sys/fs/cgroup"

static const char *rd(const char *p) {
	static char b[256];
	int fd = open(p, O_RDONLY);
	ssize_t n = fd < 0 ? -1 : read(fd, b, sizeof b - 1);
	if (fd >= 0)
		close(fd);
	b[n > 0 ? n : 0] = 0;
	if (n > 0 && b[n - 1] == '\n')
		b[n - 1] = 0;
	for (char *c = b; *c; c++)
		if (*c == '\n')
			*c = ' ';
	return n >= 0 ? b : strerror(errno);
}

static const char *wr(const char *p, const char *v) {
	int fd = open(p, O_WRONLY);
	if (fd < 0)
		return strerror(errno);
	ssize_t n = write(fd, v, strlen(v));
	int e = errno;
	close(fd);
	return n < 0 ? strerror(e) : "ok";
}

static void current(void) {
	printf("current root %s", rd(CG "/pids.current"));
	printf(" a %s", rd(CG "/a/pids.current"));
	printf(" a/b %s\n", rd(CG "/a/b/pids.current"));
}

static const char *res(int r) { return r == 0 ? "ok" : strerror(errno); }

int main(void) {
	char p[128];
	setvbuf(stdout, NULL, _IONBF, 0);
	printf("self: %s\n", rd("/proc/self/cgroup"));
	printf("mkdir a: %s\n", res(mkdir(CG "/a", 0755)));
	printf("mkdir a/b: %s\n", res(mkdir(CG "/a/b", 0755)));
	printf("a pids.max: %s\n", rd(CG "/a/pids.max"));
	printf("set a pids.max 4: %s\n", wr(CG "/a/pids.max", "4\n"));
	printf("set a/b pids.max 10: %s\n", wr(CG "/a/b/pids.max", "10"));
	printf("set a pids.max junk: %s\n", wr(CG "/a/pids.max", "junk"));
	printf("move to a/b: %s\n", wr(CG "/a/b/cgroup.procs", "0"));
	printf("move a pid that is not there: %s\n", wr(CG "/a/b/cgroup.procs", "999999"));
	printf("self: %s\n", rd("/proc/self/cgroup"));
	snprintf(p, sizeof p, "%d", getpid());
	printf("a/b procs is me: %s\n", strcmp(rd(CG "/a/b/cgroup.procs"), p) == 0 ? "yes" : rd(CG "/a/b/cgroup.procs"));
	printf("root procs: [%s]\n", rd(CG "/cgroup.procs"));
	printf("a populated: %s\n", rd(CG "/a/cgroup.events"));
	current();

	int hold[2];
	pipe(hold);
	pid_t kids[8];
	int n = 0, e = 0;
	for (; n < 8; n++) {
		pid_t c = fork();
		if (c == 0) {
			char x;
			close(hold[1]);
			read(hold[0], &x, 1);
			_exit(0);
		}
		if (c < 0) {
			e = errno;
			break;
		}
		kids[n] = c;
	}
	printf("forks in a/b under a's 4: %d, then %s\n", n, strerror(e));
	current();
	printf("events root [%s]", rd(CG "/pids.events"));
	printf(" a [%s]", rd(CG "/a/pids.events"));
	printf(" a/b [%s]\n", rd(CG "/a/b/pids.events"));
	snprintf(p, sizeof p, "%d", kids[0]);
	printf("move a child to the root: %s\n", wr(CG "/cgroup.procs", p));
	printf("current a %s\n", rd(CG "/a/pids.current"));
	close(hold[0]);
	close(hold[1]);
	for (int i = 1; i < n; i++)
		waitpid(kids[i], NULL, __WALL);
	printf("reaped but one: current a %s\n", rd(CG "/a/pids.current"));
	waitpid(kids[0], NULL, 0);

	pid_t z = fork();
	if (z == 0)
		_exit(0);
	siginfo_t si;
	waitid(P_PID, z, &si, WEXITED | WNOWAIT);
	printf("zombie counts: a/b %s\n", rd(CG "/a/b/pids.current"));
	waitpid(z, NULL, 0);
	printf("reaped: a/b %s\n", rd(CG "/a/b/pids.current"));

	printf("rmdir busy a/b: %s\n", res(rmdir(CG "/a/b")));
	int ready[2], go[2];
	pipe(ready);
	pipe(go);
	pid_t c = fork();
	if (c == 0) {
		char x;
		close(go[1]);
		if (unshare(CLONE_NEWCGROUP) != 0) {
			printf("unshare: %s\n", strerror(errno));
			_exit(1);
		}
		printf("in its namespace: %s\n", rd("/proc/self/cgroup"));
		write(ready[1], "r", 1);
		read(go[0], &x, 1);
		printf("the moved parent from it: %s\n", rd("/proc/1/cgroup"));
		printf("mount: %s\n", res(mount("cgroup2", "/mnt", "cgroup2", 0, NULL)));
		printf("its mount's pids.max: %s\n", rd("/mnt/pids.max"));
		printf("mkdir in its mount: %s", res(mkdir("/mnt/c", 0755)));
		printf(", seen at %s\n", access(CG "/a/b/c", F_OK) == 0 ? "a/b/c" : "nowhere");
		rmdir("/mnt/c");
		umount("/mnt");
		_exit(0);
	}
	char x;
	read(ready[0], &x, 1);
	snprintf(p, sizeof p, "/proc/%d/cgroup", c);
	printf("its cgroup from the root: %s\n", rd(p));
	printf("move back: %s\n", wr(CG "/cgroup.procs", "0"));
	write(go[1], "g", 1);
	waitpid(c, NULL, 0);

	printf("a populated: %s\n", rd(CG "/a/cgroup.events"));

	pid_t u = fork();
	if (u == 0) {
		if (setgid(1000) != 0 || setuid(1000) != 0) {
			printf("setuid: %s\n", strerror(errno));
			_exit(1);
		}
		printf("as uid 1000: join a/b %s", wr(CG "/a/b/cgroup.procs", "0"));
		printf(", a pids.max %s", wr(CG "/a/pids.max", "max"));
		printf(", mkdir %s\n", res(mkdir(CG "/a/x", 0755)));
		_exit(0);
	}
	waitpid(u, NULL, 0);
	printf("a pids.max: %s\n", rd(CG "/a/pids.max"));

	struct {
		unsigned long long flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls, set_tid, set_tid_size, cgroup;
	} args = {.flags = 0x200000000ULL /* CLONE_INTO_CGROUP */, .exit_signal = SIGCHLD};
	args.cgroup = open(CG "/a/b", O_RDONLY | O_DIRECTORY);
	pid_t k = syscall(435 /* clone3 */, &args, sizeof args);
	if (k == 0) {
		printf("cloned into: %s\n", rd("/proc/self/cgroup"));
		_exit(0);
	}
	if (k < 0)
		printf("clone3 into a/b: %s\n", strerror(errno));
	waitpid(k, NULL, 0);
	close(args.cgroup);

	printf("rmdir a/b: %s\n", res(rmdir(CG "/a/b")));
	printf("rmdir a: %s\n", res(rmdir(CG "/a")));
	printf("self: %s\n", rd("/proc/self/cgroup"));
	return 0;
}
