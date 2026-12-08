// Every timer expires no sooner than programmed, by the clock that times it,
// as Linux guarantees: timerfd (relative and absolute, one-shot and periodic,
// on CLOCK_MONOTONIC, CLOCK_REALTIME and CLOCK_BOOTTIME), POSIX timers
// (SIGEV_SIGNAL and SIGEV_THREAD_ID, on those clocks and the CPU-time ones),
// setitimer and alarm. A relative CLOCK_REALTIME timer is timed by
// CLOCK_MONOTONIC, as on Linux. The time left that gettime reports runs out
// no sooner either; expiration and overrun counts never include an expiry not
// yet due, and a timerfd read misses none that is. Each violation prints a
// FAIL line; the last line is "done fails=N".
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

#ifndef sigev_notify_thread_id
#define sigev_notify_thread_id _sigev_un._tid
#endif

#define MS 1000000LL

static int fails;
static const long long vals[] = {300000, 700000, 1300000, 2100000, 3900000, 16300000};
#define NVALS (int)(sizeof vals / sizeof vals[0])

#define FAIL(...) (printf("FAIL " __VA_ARGS__), putchar('\n'), fails++)

static long long now(clockid_t c) {
	struct timespec ts;
	clock_gettime(c, &ts);
	return ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static struct timespec tsOf(long long ns) { return (struct timespec){ns / 1000000000LL, ns % 1000000000LL}; }
static long long nsOf(struct timespec ts) { return ts.tv_sec * 1000000000LL + ts.tv_nsec; }

static void nap(long long ns) {
	struct timespec ts = tsOf(ns);
	while (nanosleep(&ts, &ts) != 0) {
	}
}

static const char *cname(clockid_t c) {
	switch (c) {
	case CLOCK_REALTIME: return "REALTIME";
	case CLOCK_MONOTONIC: return "MONOTONIC";
	case CLOCK_BOOTTIME: return "BOOTTIME";
	case CLOCK_PROCESS_CPUTIME_ID: return "PROCESS_CPUTIME";
	case CLOCK_THREAD_CPUTIME_ID: return "THREAD_CPUTIME";
	}
	return "?";
}

// leftOK checks the time left that a gettime ending at t1 reported for a
// one-shot expiry due no sooner than due, at most v ahead: none only once it
// is due.
static int leftOK(long long left, long long v, long long due, long long t1) {
	return left == 0 ? t1 >= due : left > 0 && left <= v;
}

// by is the clock a timer on c is timed by.
static clockid_t by(clockid_t c, int abs) { return c == CLOCK_REALTIME && !abs ? CLOCK_MONOTONIC : c; }

static void tfdOnce(clockid_t c, int abs, long long v) {
	clockid_t b = by(c, abs);
	int fd = timerfd_create(c, 0);
	if (fd < 0) {
		FAIL("timerfd_create %s", cname(c));
		return;
	}
	long long due = now(b) + v;
	struct itimerspec it = {.it_value = tsOf(abs ? due : v)};
	int fl = abs ? TFD_TIMER_ABSTIME | (c == CLOCK_REALTIME ? TFD_TIMER_CANCEL_ON_SET : 0) : 0;
	if (timerfd_settime(fd, fl, &it, NULL) != 0) {
		FAIL("timerfd_settime %s", cname(c));
		close(fd);
		return;
	}
	long long tg = now(b);
	struct itimerspec cur;
	timerfd_gettime(fd, &cur);
	long long tg1 = now(b), left = nsOf(cur.it_value);
	uint64_t n = 0;
	int r = read(fd, &n, 8);
	long long t1 = now(b);
	if (r != 8 || n != 1)
		FAIL("timerfd %s abs=%d %lld: read %d count %llu", cname(c), abs, v, r, (unsigned long long)n);
	if (t1 < due)
		FAIL("timerfd %s abs=%d %lld: expired %lld ns early", cname(c), abs, v, due - t1);
	if (!leftOK(left, v, due, tg1) || t1 < tg + left)
		FAIL("timerfd %s abs=%d %lld: gettime left %lld, expired %lld after it", cname(c), abs, v, left, t1 - tg);
	close(fd);
}

// tfdPeriodic reads a periodic timerfd several times, once after letting
// expiries pile up: the count never takes in one not yet due by the end of
// the read, nor leaves out one due by its start.
static void tfdPeriodic(clockid_t c, int abs, long long v, long long iv) {
	clockid_t b = by(c, abs);
	int fd = timerfd_create(c, 0);
	long long lo = now(b) + v;
	struct itimerspec it = {.it_interval = tsOf(iv), .it_value = tsOf(abs ? lo : v)};
	if (fd < 0 || timerfd_settime(fd, abs ? TFD_TIMER_ABSTIME : 0, &it, NULL) != 0) {
		FAIL("timerfd periodic %s", cname(c));
		return;
	}
	long long hi = abs ? lo : now(b) + v;
	unsigned long long total = 0;
	for (int k = 0; k < 4; k++) {
		if (k == 2)
			nap(5 * iv + iv / 3);
		long long tb = now(b);
		uint64_t n = 0;
		int r = read(fd, &n, 8);
		long long ta = now(b);
		total += n;
		if (r != 8 || n == 0)
			FAIL("timerfd periodic %s read %d count %llu", cname(c), r, (unsigned long long)n);
		if (ta < lo + (long long)(total - 1) * iv)
			FAIL("timerfd periodic %s abs=%d %lld/%lld: %llu expiries by %lld ns, the last due at %lld", cname(c), abs, v, iv, total, ta - lo, (long long)(total - 1) * iv);
		if (tb >= hi && total < (unsigned long long)((tb - hi) / iv + 1))
			FAIL("timerfd periodic %s abs=%d %lld/%lld: %llu expiries, %lld due", cname(c), abs, v, iv, total, (tb - hi) / iv + 1);
	}
	struct itimerspec cur;
	timerfd_gettime(fd, &cur);
	if (nsOf(cur.it_interval) != iv || nsOf(cur.it_value) <= 0 || nsOf(cur.it_value) > iv)
		FAIL("timerfd periodic %s gettime %lld/%lld", cname(c), nsOf(cur.it_value), nsOf(cur.it_interval));
	close(fd);
}

#define MAXHITS 16
static clockid_t hitClock;
static volatile int hits;
static volatile long long hitAt[MAXHITS];
static volatile int hitOverrun[MAXHITS];

static void onSig(int sig, siginfo_t *si, void *uc) {
	(void)sig, (void)uc;
	if (hits < MAXHITS) {
		hitAt[hits] = now(hitClock);
		hitOverrun[hits] = si->si_overrun;
	}
	hits++;
}

static sigset_t none;

static void waitHits(int n) {
	while (hits < n)
		sigsuspend(&none);
}

// drain discards a signal a timer left pending when it was stopped.
static void drain(int sig) {
	sigset_t set;
	sigemptyset(&set);
	sigaddset(&set, sig);
	struct timespec zero = {0};
	while (sigtimedwait(&set, NULL, &zero) == sig) {
	}
}

static int mkTimer(clockid_t c, int notify, int sig, timer_t *t) {
	struct sigevent ev = {.sigev_notify = notify, .sigev_signo = sig};
	if (notify == SIGEV_THREAD_ID)
		ev.sigev_notify_thread_id = syscall(SYS_gettid);
	return timer_create(c, &ev, t);
}

static void ptOnce(clockid_t c, int notify, int abs, long long v) {
	clockid_t b = by(c, abs);
	timer_t t;
	if (mkTimer(c, notify, SIGRTMIN, &t) != 0) {
		FAIL("timer_create %s notify %d", cname(c), notify);
		return;
	}
	hitClock = b, hits = 0;
	long long due = now(b) + v;
	struct itimerspec it = {.it_value = tsOf(abs ? due : v)};
	timer_settime(t, abs ? TIMER_ABSTIME : 0, &it, NULL);
	long long tg = now(b);
	struct itimerspec cur;
	timer_gettime(t, &cur);
	long long tg1 = now(b), left = nsOf(cur.it_value);
	waitHits(1);
	if (hitAt[0] < due)
		FAIL("timer %s notify %d abs=%d %lld: expired %lld ns early", cname(c), notify, abs, v, due - hitAt[0]);
	if (!leftOK(left, v, due, tg1) || hitAt[0] < tg + left)
		FAIL("timer %s notify %d abs=%d %lld: gettime left %lld, expired %lld after it", cname(c), notify, abs, v, left, hitAt[0] - tg);
	timer_delete(t);
}

// ptPeriodic takes a periodic timer's signals with sigwaitinfo, once after
// letting expiries pile up as overruns: no signal and overrun counts an expiry
// not yet due when it is taken, and timer_getoverrun agrees with si_overrun.
static void ptPeriodic(clockid_t c, int notify, long long v, long long iv) {
	clockid_t b = by(c, 0);
	timer_t t;
	int sig = SIGRTMIN + 1;
	if (mkTimer(c, notify, sig, &t) != 0) {
		FAIL("timer_create %s notify %d", cname(c), notify);
		return;
	}
	sigset_t set;
	sigemptyset(&set);
	sigaddset(&set, sig);
	long long lo = now(b) + v;
	struct itimerspec it = {.it_interval = tsOf(iv), .it_value = tsOf(v)};
	timer_settime(t, 0, &it, NULL);
	long long total = 0;
	for (int k = 0; k < 4; k++) {
		if (k == 2)
			nap(5 * iv + iv / 3);
		siginfo_t si;
		int r = sigwaitinfo(&set, &si);
		long long ta = now(b);
		int ov = timer_getoverrun(t);
		if (r != sig || si.si_code != SI_TIMER || ov != si.si_overrun)
			FAIL("timer periodic %s: sigwaitinfo %d code %d overrun %d getoverrun %d", cname(c), r, si.si_code, si.si_overrun, ov);
		total += 1 + si.si_overrun;
		if (ta < lo + (total - 1) * iv)
			FAIL("timer periodic %s notify %d %lld/%lld: %lld expiries by %lld ns, the last due at %lld", cname(c), notify, v, iv, total, ta - lo, (total - 1) * iv);
	}
	timer_delete(t);
	drain(sig);
}

// cpuTimer arms a timer on a CPU-time clock, idles twice its time (which
// spends next to none), then spins until it expires.
static void cpuTimer(clockid_t c, int notify, long long v) {
	timer_t t;
	if (mkTimer(c, notify, SIGRTMIN, &t) != 0) {
		FAIL("timer_create %s notify %d", cname(c), notify);
		return;
	}
	hitClock = c, hits = 0;
	long long due = now(c) + v;
	struct itimerspec it = {.it_value = tsOf(v)};
	timer_settime(t, 0, &it, NULL);
	sigprocmask(SIG_SETMASK, &none, NULL);
	nap(2 * v);
	while (!hits) {
	}
	sigset_t all;
	sigfillset(&all);
	sigprocmask(SIG_SETMASK, &all, NULL);
	if (hitAt[0] < due)
		FAIL("timer %s notify %d %lld: expired %lld ns early", cname(c), notify, v, due - hitAt[0]);
	timer_delete(t);
}

static void itimerReal(long long v, long long iv) {
	hitClock = CLOCK_MONOTONIC, hits = 0;
	long long due = now(CLOCK_MONOTONIC) + v;
	struct itimerval it = {.it_interval = {iv / 1000000000LL, iv % 1000000000LL / 1000}, .it_value = {v / 1000000000LL, v % 1000000000LL / 1000}};
	setitimer(ITIMER_REAL, &it, NULL);
	long long tg = now(CLOCK_MONOTONIC);
	struct itimerval cur;
	getitimer(ITIMER_REAL, &cur);
	long long tg1 = now(CLOCK_MONOTONIC), left = cur.it_value.tv_sec * 1000000000LL + cur.it_value.tv_usec * 1000LL;
	int n = iv ? 4 : 1;
	waitHits(n);
	struct itimerval off = {0};
	setitimer(ITIMER_REAL, &off, NULL);
	drain(SIGALRM);
	if (iv ? left <= 0 || left > v : !leftOK(left, v, due, tg1) || hitAt[0] < tg + left)
		FAIL("setitimer %lld/%lld: getitimer left %lld, expired %lld after it", v, iv, left, hitAt[0] - tg);
	for (int k = 0; k < n; k++)
		if (hitAt[k] < due + k * iv)
			FAIL("setitimer %lld/%lld: expiry %d %lld ns early", v, iv, k, due + k * iv - hitAt[k]);
}

// cpuItimer arms ITIMER_VIRTUAL or ITIMER_PROF, idles twice its time, which
// must not expire it, then spins until it does.
static void cpuItimer(int which, long long v) {
	hits = 0;
	struct itimerval it = {.it_value = {v / 1000000000LL, v % 1000000000LL / 1000}};
	setitimer(which, &it, NULL);
	nap(2 * v);
	sigset_t pend;
	sigpending(&pend);
	if (sigismember(&pend, which == ITIMER_PROF ? SIGPROF : SIGVTALRM))
		FAIL("itimer %d %lld: expired while idle", which, v);
	sigprocmask(SIG_SETMASK, &none, NULL);
	while (!hits) {
	}
	sigset_t all;
	sigfillset(&all);
	sigprocmask(SIG_SETMASK, &all, NULL);
}

int main(void) {
	setvbuf(stdout, NULL, _IOLBF, 0);
	sigemptyset(&none);
	sigset_t all;
	sigfillset(&all);
	sigprocmask(SIG_SETMASK, &all, NULL);
	struct sigaction sa = {.sa_sigaction = onSig, .sa_flags = SA_SIGINFO};
	sigfillset(&sa.sa_mask);
	int sigs[] = {SIGALRM, SIGPROF, SIGVTALRM, SIGRTMIN};
	for (int i = 0; i < 4; i++)
		sigaction(sigs[i], &sa, NULL);
	static const clockid_t clocks[] = {CLOCK_MONOTONIC, CLOCK_REALTIME, CLOCK_BOOTTIME};
	for (int round = 0; round < 2; round++)
		for (int i = 0; i < NVALS; i++)
			for (int c = 0; c < 3; c++)
				for (int abs = 0; abs < 2; abs++) {
					tfdOnce(clocks[c], abs, vals[i]);
					ptOnce(clocks[c], SIGEV_SIGNAL, abs, vals[i]);
					ptOnce(clocks[c], SIGEV_THREAD_ID, abs, vals[(i + 3) % NVALS]);
				}
	for (int i = 0; i < 4; i++) {
		long long iv = vals[i];
		for (int c = 0; c < 3; c++)
			for (int abs = 0; abs < 2; abs++)
				tfdPeriodic(clocks[c], abs, vals[(i + 1) % NVALS], iv);
		ptPeriodic(CLOCK_MONOTONIC, SIGEV_SIGNAL, vals[i + 1], iv);
		ptPeriodic(CLOCK_REALTIME, SIGEV_THREAD_ID, vals[i], iv);
	}
	for (int i = 0; i < NVALS; i++) {
		itimerReal(vals[i], 0);
		if (i < 4)
			itimerReal(vals[i + 1], vals[i]);
	}
	cpuTimer(CLOCK_PROCESS_CPUTIME_ID, SIGEV_SIGNAL, 20 * MS);
	cpuTimer(CLOCK_THREAD_CPUTIME_ID, SIGEV_THREAD_ID, 20 * MS);
	cpuTimer(CLOCK_PROCESS_CPUTIME_ID, SIGEV_SIGNAL, 700000);
	cpuItimer(ITIMER_PROF, 20 * MS);
	cpuItimer(ITIMER_VIRTUAL, 20 * MS);

	hitClock = CLOCK_MONOTONIC, hits = 0;
	long long due = now(CLOCK_MONOTONIC) + 1000 * MS;
	alarm(1);
	if (alarm(1) != 1)
		FAIL("alarm: not 1 s left");
	waitHits(1);
	if (hitAt[0] < due)
		FAIL("alarm: expired %lld ns early", due - hitAt[0]);
	printf("done fails=%d\n", fails);
	return 0;
}
