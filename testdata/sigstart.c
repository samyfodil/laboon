/* Each new thread is signalled as soon as pthread_create returns, while it may
   still be starting. Its handler runs, and the thread then returns its own
   argument. Prints "sigstart: N threads ok". */
// cross: x64
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>

static volatile int got;

static void on_usr1(int s)
{
	(void)s;
	got = 1;
}

static void *run(void *arg)
{
	while (!got)
		;
	return arg;
}

int main(int argc, char **argv)
{
	int n = argc > 1 ? atoi(argv[1]) : 2000;
	struct sigaction sa = {.sa_handler = on_usr1};
	sigaction(SIGUSR1, &sa, NULL);
	for (long i = 0; i < n; i++) {
		got = 0;
		pthread_t t;
		void *r;
		if (pthread_create(&t, NULL, run, (void *)i) != 0) {
			printf("sigstart: pthread_create failed at %ld\n", i);
			return 1;
		}
		pthread_kill(t, SIGUSR1);
		pthread_join(t, &r);
		if ((long)r != i) {
			printf("sigstart: thread %ld returned %ld\n", i, (long)r);
			return 1;
		}
	}
	printf("sigstart: %d threads ok\n", n);
	return 0;
}
