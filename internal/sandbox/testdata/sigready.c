// A signal that comes with what a wait waits for does not cut the wait
// short, as on Linux: a FIFO read open whose writer arrives with a signal, and
// a read of it whose data arrives with another (the test's hooks bring both),
// succeed, and the handler (no SA_RESTART) runs for each.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t got;

static void on(int sig) {
	(void)sig;
	got++;
}

int main(void) {
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = on;
	sigaction(SIGUSR1, &sa, 0);
	int hold[2];
	if (pipe(hold) != 0 || mkfifo("/tmp/sr", 0600) != 0) {
		perror("setup");
		return 1;
	}
	pid_t w = fork();
	if (w == 0) {
		close(hold[1]);
		int fd = open("/tmp/sr", O_WRONLY);
		char c;
		while (fd >= 0 && read(hold[0], &c, 1) > 0) {
		}
		_exit(fd < 0);
	}
	close(hold[0]);
	int fd = open("/tmp/sr", O_RDONLY);
	printf("open %s\n", fd < 0 ? strerror(errno) : "ok");
	char b[4];
	ssize_t n = read(fd, b, sizeof b);
	printf("read %s\n", n < 0 ? strerror(errno) : n == 1 && b[0] == 'x' ? "x" : "?");
	printf("signals %d\n", (int)got);
	close(hold[1]);
	int st;
	waitpid(w, &st, 0);
	return !WIFEXITED(st) || WEXITSTATUS(st) != 0;
}
