// Under a cap of 8 tasks (the root cgroup's pids.max): creates 3 threads, then
// forks children that exit at once and are left unreaped, until each fails.
// It reads the root cgroup's pids files, reaps the children and forks once
// more, which must succeed, forks a chain of children that each fork at once,
// filling the cap exactly, then creates threads until that fails.
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static void *idle(void *a) {
	pause();
	return a;
}

// chain forks a child that forks the next at once, depth deep; it is the
// errno of a fork that failed, or 0.
static int chain(int depth) {
	if (depth == 0)
		return 0;
	pid_t c = fork();
	if (c < 0)
		return errno;
	if (c == 0)
		_exit(chain(depth - 1));
	int st;
	waitpid(c, &st, 0);
	return WEXITSTATUS(st);
}

static void show(const char *name) {
	char p[64], b[64];
	snprintf(p, sizeof p, "/sys/fs/cgroup/%s", name);
	int fd = open(p, O_RDONLY);
	ssize_t n = fd < 0 ? -1 : read(fd, b, sizeof b - 1);
	if (fd >= 0)
		close(fd);
	b[n > 0 ? n : 0] = 0;
	printf("%s: %s", name, n > 0 ? b : "?\n");
}

int main(void) {
	int threads = 0, zombies = 0;
	pthread_t t;
	while (threads < 3 && pthread_create(&t, NULL, idle, NULL) == 0)
		threads++;
	int e = 0;
	for (;;) {
		pid_t c = fork();
		if (c == 0)
			_exit(0);
		if (c < 0) {
			e = errno;
			break;
		}
		if (++zombies == 64)
			break;
	}
	printf("threads %d zombies %d errno %s\n", threads, zombies, strerror(e));
	show("pids.max");
	show("pids.current");
	show("pids.events");
	int fd = open("/sys/fs/cgroup/pids.max", O_WRONLY);
	printf("raise pids.max: %s\n", write(fd, "max", 3) < 0 ? strerror(errno) : "ok");
	close(fd);
	while (wait(NULL) > 0)
		;
	show("pids.current");
	pid_t c = fork();
	if (c == 0)
		_exit(0);
	printf("after reaping: %s\n", c > 0 ? "fork ok" : strerror(errno));
	waitpid(c, NULL, 0);
	int ce = 0;
	for (int i = 0; i < 20 && ce == 0; i++)
		ce = chain(4);
	printf("chains of 4 forks: %s\n", ce ? strerror(ce) : "ok");
	int more = 0, r;
	while (more < 64 && (r = pthread_create(&t, NULL, idle, NULL)) == 0)
		more++;
	printf("thread bomb: %d more, then %s\n", more, strerror(r));
	return 0;
}
