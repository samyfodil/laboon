/* epoll_pwait under a mask that lets SIGUSR2 in and keeps SIGUSR1 out is
   interrupted by a process-wide SIGUSR2 that a sibling in sigwaitinfo takes
   first, so the call fails with EINTR with no handler run. A SIGUSR1 sent
   before the thread's own mask, which lets it in, is back is taken before the
   call returns to the guest. The test orders the two takes and sends that
   SIGUSR1 (sigTakeHook); run alone, the takes may come in either order, and
   the program says so. First, a ppoll under the same mask that returns a
   ready descriptor puts the real mask back. Prints "sigrestore: ok". */
// cross: x64
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <unistd.h>

static volatile sig_atomic_t got1, got2;
static int pfd[2];

static void on_usr1(int s)
{
	(void)s;
	got1 = 1;
}

static void on_usr2(int s)
{
	(void)s;
	got2 = 1;
}

static void *waiter(void *arg)
{
	sigset_t w;
	siginfo_t si;
	(void)arg;
	sigemptyset(&w);
	sigaddset(&w, SIGUSR2);
	long s = sigwaitinfo(&w, &si);
	write(pfd[1], "x", 1);
	return (void *)s;
}

int main(void)
{
	struct sigaction sa = {0};
	sa.sa_handler = on_usr1;
	sigaction(SIGUSR1, &sa, NULL);
	sa.sa_handler = on_usr2;
	sigaction(SIGUSR2, &sa, NULL);
	sigset_t usr2, temp;
	sigemptyset(&usr2);
	sigaddset(&usr2, SIGUSR2);
	pthread_sigmask(SIG_BLOCK, &usr2, NULL);
	sigemptyset(&temp);
	sigaddset(&temp, SIGUSR1);

	int q[2];
	if (pipe(pfd) != 0 || pipe(q) != 0 || write(q[1], "x", 1) != 1) {
		perror("pipe");
		return 1;
	}
	struct pollfd pf = {.fd = q[0], .events = POLLIN};
	sigset_t cur;
	if (ppoll(&pf, 1, NULL, &temp) != 1 || sigprocmask(SIG_BLOCK, NULL, &cur) != 0 || sigismember(&cur, SIGUSR1)) {
		printf("sigrestore: the temporary mask outlived ppoll\n");
		return 1;
	}
	pid_t c = fork();
	if (c < 0) {
		perror("fork");
		return 1;
	}
	if (c == 0) {
		kill(getppid(), SIGUSR2);
		_exit(0);
	}
	pthread_t th;
	if (pthread_create(&th, NULL, waiter, NULL) != 0) {
		printf("sigrestore: pthread_create failed\n");
		return 1;
	}
	int ep = epoll_create1(0);
	struct epoll_event ev = {.events = EPOLLIN};
	epoll_ctl(ep, EPOLL_CTL_ADD, pfd[0], &ev);
	int r = epoll_pwait(ep, &ev, 1, -1, &temp);
	int e = errno;
	int g1 = got1, g2 = got2;
	if (g2)
		pthread_kill(th, SIGUSR2);
	void *ws;
	pthread_join(th, &ws);
	if (g2 || r == 1) {
		printf("sigrestore: unordered: %s\n", g2 ? "the handler took SIGUSR2" : "the call saw the waiter's write");
		return 0;
	}
	if (r != -1 || e != EINTR) {
		printf("sigrestore: epoll_pwait = %d, errno %d\n", r, e);
		return 1;
	}
	if ((long)ws != SIGUSR2) {
		printf("sigrestore: sigwaitinfo = %ld\n", (long)ws);
		return 1;
	}
	if (!g1) {
		printf("sigrestore: SIGUSR1 left pending as the call returned\n");
		return 1;
	}
	printf("sigrestore: ok\n");
	return 0;
}
