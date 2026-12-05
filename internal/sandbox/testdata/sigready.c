// A signal that comes with what a wait waits for does not cut the wait
// short, as on Linux: a FIFO read open whose writer arrives with a signal, a
// read of it whose data arrives with another, and a read of a socket whose
// data arrives with a third (the test's hooks bring all three) succeed, and
// the handler (no SA_RESTART) runs for each. The writer opens once a byte
// comes on fd 22, which the test sends as the read open starts.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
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
	if (pipe(hold) != 0 || dup2(hold[1], 22) != 22 || mkfifo("/tmp/sr", 0600) != 0) {
		perror("setup");
		return 1;
	}
	close(hold[1]);
	hold[1] = 22;
	pid_t w = fork();
	if (w == 0) {
		close(hold[1]);
		char c;
		int fd = read(hold[0], &c, 1) == 1 ? open("/tmp/sr", O_WRONLY) : -1;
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
	int sv[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0 || dup2(sv[0], 20) != 20 || dup2(sv[1], 21) != 21) {
		perror("socketpair");
		return 1;
	}
	close(sv[0]);
	close(sv[1]);
	n = read(20, b, sizeof b);
	printf("recv %s\n", n < 0 ? strerror(errno) : n == 1 && b[0] == 'y' ? "y" : "?");
	printf("signals %d\n", (int)got);
	close(hold[1]);
	int st;
	waitpid(w, &st, 0);
	return !WIFEXITED(st) || WEXITSTATUS(st) != 0;
}
