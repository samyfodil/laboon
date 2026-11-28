// A multithreaded guest that execs while its threads keep cloning, as gosu,
// su-exec and Go/Java launchers do. Run with no argument it spawns churning
// threads and then execs itself with "x"; run with "x" it exits at once.
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <string.h>
#include <unistd.h>

static void *noop(void *a) { return 0; }

static void *churn(void *a) {
	for (;;) {
		pthread_t t;
		if (pthread_create(&t, 0, noop, 0) == 0)
			pthread_join(t, 0);
		sched_yield();
	}
}

int main(int argc, char **argv) {
	if (argc > 1 && !strcmp(argv[1], "x"))
		return 0;
	for (int i = 0; i < 6; i++) {
		pthread_t t;
		pthread_create(&t, 0, churn, 0);
	}
	usleep(1500 + (getpid() % 4) * 700);
	execl(argv[0], argv[0], "x", (char *)0);
	_exit(127);
}
