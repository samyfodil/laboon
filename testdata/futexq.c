// futexq: futex waiters are queued as Linux queues them. A wake returns how
// many it woke and takes no more than asked; a bitset wake passes over
// waiters it shares no bit with; requeue moves waiters to another word and
// counts them; FUTEX_WAKE_OP wakes on both words as its compare says; a wait
// on a changed word fails EAGAIN and a timed one ETIMEDOUT; a signal with a
// handler ends a wait with EINTR. Prints the first failed check and
// "done fails=N". With argument "shared" the words are in MAP_SHARED memory
// and the calls are not FUTEX_PRIVATE_FLAG, as for futexes between processes.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static int fails;

#define CHECK(c, ...)                                   \
	do {                                            \
		if (!(c)) {                             \
			fails++;                        \
			printf("FAIL %d: ", __LINE__);  \
			printf(__VA_ARGS__);            \
			printf(" (errno %d)\n", errno); \
		}                                       \
	} while (0)

static int private = FUTEX_PRIVATE_FLAG;

static long fx(atomic_int *u, int op, int val, void *t, atomic_int *u2, int val3) {
	return syscall(SYS_futex, u, op | private, val, t, u2, val3);
}

static atomic_int *word, *word2, queued, woken;
static atomic_int words[2];

struct waiter {
	atomic_int *w;
	unsigned mask;
	long ret;
	int err;
};

static void *waitOn(void *arg) {
	struct waiter *x = arg;
	atomic_fetch_add(&queued, 1);
	x->ret = fx(x->w, FUTEX_WAIT_BITSET, 0, 0, 0, x->mask);
	x->err = errno;
	atomic_fetch_add(&woken, 1);
	return 0;
}

// settle waits until n threads have woken, or a second passes.
static int settle(int n) {
	for (int i = 0; i < 1000 && atomic_load(&woken) < n; i++)
		usleep(1000);
	return atomic_load(&woken);
}

// park starts n waiters on w with mask and gives them time to queue.
static void park(pthread_t *t, struct waiter *x, int n, atomic_int *w, unsigned mask) {
	atomic_store(&queued, 0);
	atomic_store(&woken, 0);
	for (int i = 0; i < n; i++) {
		x[i] = (struct waiter){.w = w, .mask = mask};
		pthread_create(&t[i], 0, waitOn, &x[i]);
	}
	while (atomic_load(&queued) < n)
		usleep(1000);
	usleep(50000);
}

static void join(pthread_t *t, int n) {
	for (int i = 0; i < n; i++)
		pthread_join(t[i], 0);
}

static void counts(void) {
	pthread_t t[4];
	struct waiter x[4];
	park(t, x, 4, word, FUTEX_BITSET_MATCH_ANY);
	long r = fx(word, FUTEX_WAKE, 1, 0, 0, 0);
	CHECK(r == 1, "wake 1 of 4 returned %ld", r);
	CHECK(settle(1) == 1, "wake 1 woke %d", atomic_load(&woken));
	r = fx(word, FUTEX_WAKE, 2, 0, 0, 0);
	CHECK(r == 2, "wake 2 of 3 returned %ld", r);
	CHECK(settle(3) == 3, "wake 2 more woke %d in all", atomic_load(&woken));
	r = fx(word, FUTEX_WAKE, 10, 0, 0, 0);
	CHECK(r == 1, "wake 10 of 1 returned %ld", r);
	join(t, 4);
	r = fx(word, FUTEX_WAKE, 10, 0, 0, 0);
	CHECK(r == 0, "wake with nobody waiting returned %ld", r);
}

static void bitset(void) {
	pthread_t t[2];
	struct waiter x[2];
	atomic_store(&queued, 0);
	atomic_store(&woken, 0);
	x[0] = (struct waiter){.w = word, .mask = 1};
	x[1] = (struct waiter){.w = word, .mask = 2};
	pthread_create(&t[0], 0, waitOn, &x[0]);
	pthread_create(&t[1], 0, waitOn, &x[1]);
	while (atomic_load(&queued) < 2)
		usleep(1000);
	usleep(50000);
	long r = fx(word, FUTEX_WAKE_BITSET, 10, 0, 0, 2);
	CHECK(r == 1, "bitset wake returned %ld", r);
	settle(1);
	CHECK(atomic_load(&woken) == 1 && x[1].ret == 0, "bitset wake woke the wrong waiter");
	r = fx(word, FUTEX_WAKE_BITSET, 10, 0, 0, 1);
	CHECK(r == 1, "second bitset wake returned %ld", r);
	join(t, 2);
}

static void requeue(void) {
	pthread_t t[4];
	struct waiter x[4];
	park(t, x, 4, word, FUTEX_BITSET_MATCH_ANY);
	long r = fx(word, FUTEX_CMP_REQUEUE, 1, (void *)2L, word2, 1);
	CHECK(r < 0 && errno == EAGAIN, "cmp requeue on a changed word returned %ld", r);
	r = fx(word, FUTEX_CMP_REQUEUE, 1, (void *)2L, word2, 0);
	CHECK(r == 3, "cmp requeue woke and moved %ld, want 3", r);
	CHECK(settle(1) == 1, "cmp requeue woke %d", atomic_load(&woken));
	r = fx(word2, FUTEX_WAKE, 10, 0, 0, 0);
	CHECK(r == 2, "wake of the moved ones returned %ld", r);
	r = fx(word, FUTEX_WAKE, 10, 0, 0, 0);
	CHECK(r == 1, "wake of the one left returned %ld", r);
	join(t, 4);
}

static void wakeop(void) {
	pthread_t t[2];
	struct waiter x[2];
	atomic_store(&queued, 0);
	atomic_store(&woken, 0);
	x[0] = (struct waiter){.w = word, .mask = FUTEX_BITSET_MATCH_ANY};
	x[1] = (struct waiter){.w = word2, .mask = FUTEX_BITSET_MATCH_ANY};
	pthread_create(&t[0], 0, waitOn, &x[0]);
	pthread_create(&t[1], 0, waitOn, &x[1]);
	while (atomic_load(&queued) < 2)
		usleep(1000);
	usleep(50000);
	// word2 = 1, wake one on word, and one on word2 if word2 was 0.
	long r = fx(word, FUTEX_WAKE_OP, 1, (void *)1L, word2, FUTEX_OP(FUTEX_OP_SET, 1, FUTEX_OP_CMP_EQ, 0));
	CHECK(r == 2, "wake op returned %ld", r);
	CHECK(atomic_load(word2) == 1, "wake op set word2 to %d", atomic_load(word2));
	join(t, 2);
	atomic_store(word2, 0);
}

static void errors(void) {
	long r = fx(word, FUTEX_WAIT, 1, 0, 0, 0);
	CHECK(r < 0 && errno == EAGAIN, "wait on a changed word returned %ld", r);
	struct timespec to = {0, 20000000};
	r = fx(word, FUTEX_WAIT, 0, &to, 0, 0);
	CHECK(r < 0 && errno == ETIMEDOUT, "timed wait returned %ld", r);
	struct timespec now;
	clock_gettime(CLOCK_MONOTONIC, &now);
	now.tv_nsec += 20000000;
	if (now.tv_nsec >= 1000000000) {
		now.tv_sec++;
		now.tv_nsec -= 1000000000;
	}
	r = fx(word, FUTEX_WAIT_BITSET, 0, &now, 0, FUTEX_BITSET_MATCH_ANY);
	CHECK(r < 0 && errno == ETIMEDOUT, "absolute timed wait returned %ld", r);
	r = fx(word, FUTEX_WAKE_BITSET, 1, 0, 0, 0);
	CHECK(r < 0 && errno == EINVAL, "wake with an empty bitset returned %ld", r);
}

static atomic_int handled;
static void onUsr1(int s) { atomic_store(&handled, 1); }

static void interrupted(void) {
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = onUsr1;
	sigaction(SIGUSR1, &sa, 0);
	pthread_t t[1];
	struct waiter x[1];
	park(t, x, 1, word, FUTEX_BITSET_MATCH_ANY);
	pthread_kill(t[0], SIGUSR1);
	CHECK(settle(1) == 1, "a signal did not end the wait");
	if (atomic_load(&woken) == 0)
		fx(word, FUTEX_WAKE, 1, 0, 0, 0);
	join(t, 1);
	CHECK(atomic_load(&handled) && x[0].ret < 0 && x[0].err == EINTR, "interrupted wait returned %ld errno %d", x[0].ret, x[0].err);
}

int main(int argc, char **argv) {
	setvbuf(stdout, 0, _IONBF, 0);
	word = &words[0];
	word2 = &words[1];
	if (argc > 1 && strcmp(argv[1], "shared") == 0) {
		atomic_int *m = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
		if (m == MAP_FAILED) {
			printf("FAIL mmap\n");
			return 1;
		}
		word = &m[0];
		word2 = &m[16];
		private = 0;
	}
	counts();
	bitset();
	requeue();
	wakeop();
	errors();
	interrupted();
	printf("done fails=%d\n", fails);
	return fails != 0;
}
