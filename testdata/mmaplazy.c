// mmaplazy: mappings of a non-host file /data/f are filled on demand. Page k
// of the file holds the byte 'A'+k%26 throughout (the test makes it so).
//   sparse:  a shared mapping touched at a few pages, one stored to, msync
//   private: a private mapping sees write() until its page is copied
//   sigbus:  a page wholly past the end faults SIGBUS, also after a truncate
//            and once the last page before it opened
//   growhole: a page past the end opens once a write grows the file over
//            it, through shared and private mappings, a private copy made
//            before the growth too; mprotect leaves one past the end faulting,
//            also through PROT_NONE and a cut made while it had no access
//   busheld: stores and a read() past the end through a writable shared
//            mapping fault (SIGBUS, EFAULT) and leave no page held: once
//            the mapping is gone a later msync writes each back once, not
//            again on the next (the test counts)
//   bighole: sigbus and growhole on mappings over 1 GiB, and on one placed
//            with MAP_FIXED inside a reservation that large
//   copy:    write() from a mapped page never touched yet
//   threads: threads touching the same untouched pages at once
//   regrow:  a store after a truncate shrinks and grows the file stays
//   fork:    a fork child's shared stores reach the parent, private ones not
//   exec:    code written to the file runs from a mapping made executable,
//            rewritten before it can run
//   sharedexec: a shared executable mapping runs code written to the file
//            after it was made, by this process and a fork child
//   budget:  a file larger than the page cache, read twice through shared
//            and private mappings and by a fork child, reads right
//   msyncfork: a page a fork child stores to is written back once by the
//            parent's msync, not again by a second one
//   trunccross: a page past the end after another process's truncate
//            faults SIGBUS, though this one had it open
//   stubmem: calls whose memory argument lies in a page not touched yet
//            (futex, clock_gettime, sigaltstack, rt_sigprocmask) act on it
//   fixed:   mappings placed over parts of a shared one (MAP_FIXED) take
//            their pages, and the file and the pages beside them keep theirs
//   fixedfill: private MAP_FIXED mappings whose offset is not 16 KiB in step
//            with the address, or whose 16 KiB pages they share, see a write
//            made before their first touch, in this process, a fork child
//            and a read() into them; one past the end reads the file's part
//   remap:   mremap moves shared and private mappings, by the kernel's choice
//            and to a fixed address, the latter also out of step with 16 KiB:
//            stores, private copies and file offsets go with them, a growth
//            maps more of the file, and pages not copied still see write()
//   execheld: a shared mapping made executable and writable, stored to and
//            then let go of piece by piece (MAP_FIXED over, mremap shrink,
//            munmap) while another mapping keeps the file mapped, leaves no
//            page held: a later msync writes each back once, not again on
//            the next (the test counts)
//   forksync [n]: n fork children store through a shared mapping the parent
//            stored to, while another process msyncs the file over and over
//   stopsync: a fork child that stores through a shared mapping stops
//            itself; the parent's msync of the file returns while it is
//            stopped, and the store the child makes once continued reaches
//            the file (the test checks it)
//   faultcost: prints the mean time of a touch that opens a page, cold (the
//            file read first) and warm (the file's pages cached), one per
//            256 KiB, a fault-around window of 16 KiB pages; and of a store
//            every 16 KiB through a shared mapping and a private one
// build: -static-pie -pthread
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <sys/wait.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <linux/futex.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>

#define PG 4096

static int bad(const char *m) {
	printf("FAIL %s\n", m);
	return 1;
}

static int pageOK(const char *p, int k) {
	for (int i = 0; i < PG; i++)
		if (p[i] != 'A' + k % 26)
			return 0;
	return 1;
}

static int sparse(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0)
		return bad("open");
	off_t size = lseek(fd, 0, SEEK_END);
	char *p = mmap(0, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED)
		return bad("mmap");
	int pages[] = {0, 1000, 5000, 9999};
	for (int i = 0; i < 4; i++)
		if (!pageOK(p + (long)pages[i] * PG, pages[i]))
			return bad("content");
	memcpy(p + 3000L * PG, "STORED", 6);
	if (msync(p, size, MS_SYNC) != 0)
		return bad("msync");
	char b[6];
	if (pread(fd, b, 6, 3000L * PG) != 6 || memcmp(b, "STORED", 6) != 0)
		return bad("pread");
	if (msync(p, size, MS_SYNC) != 0)
		return bad("msync2");
	printf("LAZY-OK\n");
	return 0;
}

static int private(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0)
		return bad("open");
	char *p = mmap(0, 4 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	char *s = mmap(0, 4 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED || s == MAP_FAILED)
		return bad("mmap");
	if (pwrite(fd, "WRITE", 5, 2 * PG) != 5 || memcmp(p + 2 * PG, "WRITE", 5) != 0)
		return bad("write not seen by a private page");
	memcpy(s + PG, "SHARE", 5);
	if (memcmp(p + PG, "SHARE", 5) != 0)
		return bad("shared store not seen by a private page");
	p[3 * PG] = 'x';
	memcpy(s + 3 * PG, "AFTER", 5);
	if (p[3 * PG] != 'x' || p[3 * PG + 1] != 'A' + 3)
		return bad("private copy changed");
	if (s[3 * PG] != 'A' || pageOK(s, 0) == 0)
		return bad("private store reached the file");
	printf("LAZY-OK\n");
	return 0;
}

static sigjmp_buf jb;
static void onbus(int sig) { siglongjmp(jb, sig); }

static int touch(volatile char *p) {
	if (sigsetjmp(jb, 1) == 0) {
		(void)*p;
		return 0;
	}
	return 1;
}

static int sigbus(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0)
		return bad("open");
	signal(SIGBUS, onbus);
	long ps = sysconf(_SC_PAGESIZE);
	if (ftruncate(fd, ps + 100) != 0)
		return bad("ftruncate");
	char *p = mmap(0, 3 * ps, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	char *q = mmap(0, 3 * ps, PROT_READ, MAP_PRIVATE, fd, 0);
	if (p == MAP_FAILED || q == MAP_FAILED)
		return bad("mmap");
	if (touch(p + ps) || p[ps + 99] != 'A' + (ps + 99) / PG % 26 || p[ps + 100] != 0)
		return bad("last page");
	if (!touch(p + 2 * ps) || !touch(q + 2 * ps))
		return bad("no SIGBUS past the end");
	if (q[ps] != 'A' + ps / PG % 26)
		return bad("private last page");
	if (ftruncate(fd, 100) != 0)
		return bad("shrink");
	if (!touch(p + ps) || !touch(q + ps))
		return bad("no SIGBUS after truncate");
	if (touch(p) || p[99] != 'A' || p[100] != 0)
		return bad("first page");
	if (!touch(p + ps) || !touch(p + 2 * ps))
		return bad("no SIGBUS past the end once the page before it opened");
	printf("LAZY-OK\n");
	return 0;
}

static int poke(volatile char *p) {
	if (sigsetjmp(jb, 1) == 0) {
		*p = 'z';
		return 0;
	}
	return 1;
}

static int busheld(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0)
		return bad("open");
	signal(SIGBUS, onbus);
	long ps = sysconf(_SC_PAGESIZE);
	if (ftruncate(fd, 100) != 0)
		return bad("ftruncate");
	char *q = mmap(0, 4 * ps, PROT_READ, MAP_SHARED, fd, 0);
	char *p = mmap(0, 4 * ps, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED || q == MAP_FAILED)
		return bad("mmap");
	p[0] = 'h';
	for (int i = 0; i < 8; i++)
		if (!poke(p + ps) || !poke(p + 3 * ps))
			return bad("no SIGBUS storing past the end");
	for (int i = 0; i < 8; i++)
		if (pread(fd, p + ps, 10, 0) != -1 || errno != EFAULT)
			return bad("read() past the end");
	if (munmap(p, 4 * ps) != 0)
		return bad("munmap");
	if (q[0] != 'h' || msync(q, 4 * ps, MS_SYNC) != 0 || msync(q, 4 * ps, MS_SYNC) != 0)
		return bad("msync");
	printf("LAZY-OK\n");
	return 0;
}

// holes checks the pages past the end of a 100-byte file through shared s
// and private p, then grows the file over the third.
static int holes(int fd, long ps, char *s, char *p) {
	p[0] = 'p';
	if (s[0] != 'A' || p[1] != 'A' || !touch(s + ps) || !touch(p + ps) || !touch(s + 3 * ps))
		return bad("no SIGBUS past the end");
	for (int i = 0; i < 4; i++)
		if (!poke(s + ps) || !poke(p + 2 * ps))
			return bad("no SIGBUS storing past the end");
	if (pwrite(fd, "GROWN", 5, 2 * ps) != 5)
		return bad("pwrite");
	if (touch(s + 2 * ps) || memcmp(s + 2 * ps, "GROWN", 5) != 0)
		return bad("shared page the file grew over");
	if (touch(p + 2 * ps) || memcmp(p + 2 * ps, "GROWN", 5) != 0)
		return bad("private page the file grew over");
	if (touch(p + ps) || p[ps] != 0 || p[0] != 'p')
		return bad("private pages before");
	if (!touch(s + 3 * ps) || !touch(p + 3 * ps))
		return bad("no SIGBUS past the new end");
	if (ftruncate(fd, 100) != 0)
		return bad("shrink");
	return 0;
}

static int bighole(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0)
		return bad("open");
	signal(SIGBUS, onbus);
	long ps = sysconf(_SC_PAGESIZE);
	if (ftruncate(fd, 100) != 0)
		return bad("ftruncate");
	size_t big = (size_t)3 << 29;
	char *s = mmap(0, big, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	char *p = mmap(0, big, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	if (s == MAP_FAILED || p == MAP_FAILED)
		return bad("mmap");
	if (holes(fd, ps, s, p))
		return 1;
	if (munmap(s, big) != 0 || munmap(p, big) != 0)
		return bad("munmap");
	char *r = mmap(0, big, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (r == MAP_FAILED)
		return bad("reserve");
	char *at = (char *)(((unsigned long)r + (big >> 1) + 0xffff) & ~0xfffful);
	s = mmap(at, 4 * ps, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, 0);
	p = mmap(at + 0x40000, 4 * ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fd, 0);
	if (s != at || p != at + 0x40000)
		return bad("mmap fixed");
	if (holes(fd, ps, s, p))
		return 1;
	printf("LAZY-OK\n");
	return 0;
}

static int growhole(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0)
		return bad("open");
	signal(SIGBUS, onbus);
	long ps = sysconf(_SC_PAGESIZE);
	if (ftruncate(fd, 100) != 0)
		return bad("ftruncate");
	char *s = mmap(0, 4 * ps, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	char *p = mmap(0, 4 * ps, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	if (s == MAP_FAILED || p == MAP_FAILED)
		return bad("mmap");
	p[0] = 'p';
	if (s[0] != 'A' || !touch(s + ps) || !touch(p + ps))
		return bad("no SIGBUS past the end");
	if (mprotect(s, 4 * ps, PROT_READ) != 0 || !touch(s + 2 * ps))
		return bad("no SIGBUS past the end after mprotect");
	if (mprotect(s, 4 * ps, PROT_NONE) != 0 || mprotect(s, 4 * ps, PROT_READ) != 0 || !touch(s + 2 * ps))
		return bad("no SIGBUS past the end after PROT_NONE");
	if (pwrite(fd, "GROWN", 5, 2 * ps) != 5)
		return bad("pwrite");
	if (touch(s + 2 * ps) || memcmp(s + 2 * ps, "GROWN", 5) != 0)
		return bad("shared page the file grew over");
	if (touch(p + 2 * ps) || memcmp(p + 2 * ps, "GROWN", 5) != 0)
		return bad("private page the file grew over");
	if (touch(p + ps) || p[ps] != 0 || p[0] != 'p')
		return bad("private pages before");
	if (!touch(s + 3 * ps) || !touch(p + 3 * ps))
		return bad("no SIGBUS past the new end");
	if (ftruncate(fd, 4 * ps) != 0 || touch(s + 3 * ps) || mprotect(s, 4 * ps, PROT_NONE) != 0 || ftruncate(fd, 100) != 0 ||
	    mprotect(s, 4 * ps, PROT_READ) != 0 || !touch(s + ps) || touch(s))
		return bad("no SIGBUS past an end cut while the page had no access");
	printf("LAZY-OK\n");
	return 0;
}

static int copy(void) {
	int fd = open("/data/f", O_RDONLY);
	if (fd < 0)
		return bad("open");
	char *p = mmap(0, 64 * PG, PROT_READ, MAP_PRIVATE, fd, 0);
	if (p == MAP_FAILED)
		return bad("mmap");
	if (write(1, p + 40 * PG, 8) != 8)
		return bad("write");
	if (write(1, "\n", 1) != 1)
		return bad("nl");
	if (p[47 * PG] != 'A' + 47 % 26 || write(1, p + 48 * PG - 4, 8) != 8)
		return bad("write across into a page not touched yet");
	if (write(1, "\n", 1) != 1)
		return bad("nl");
	int pp[2];
	char b[8];
	if (pipe(pp) != 0 || write(pp[1], "PIPEDATA", 8) != 8)
		return bad("pipe");
	char *s = mmap(0, 64 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, open("/data/f", O_RDWR), 0);
	if (s == MAP_FAILED || read(pp[0], s + 50 * PG, 8) != 8 || memcmp(s + 50 * PG, "PIPEDATA", 8) != 0)
		return bad("read into a mapped page");
	(void)b;
	printf("LAZY-OK\n");
	return 0;
}

#define NT 8
static pthread_barrier_t bar;
static char *tp;
static long tpages;
static int tbad;

static void *toucher(void *arg) {
	long me = (long)arg;
	pthread_barrier_wait(&bar);
	for (long k = 0; k < tpages; k++)
		if (tp[k * PG + me] != 'A' + k % 26)
			tbad = 1;
	return 0;
}

static int threads(void) {
	int fd = open("/data/f", O_RDONLY);
	if (fd < 0)
		return bad("open");
	tpages = lseek(fd, 0, SEEK_END) / PG;
	for (int round = 0; round < 20; round++) {
		int flags = round % 2 ? MAP_SHARED : MAP_PRIVATE;
		tp = mmap(0, tpages * PG, PROT_READ, flags, fd, 0);
		if (tp == MAP_FAILED)
			return bad("mmap");
		pthread_t t[NT];
		pthread_barrier_init(&bar, 0, NT);
		for (long i = 0; i < NT; i++)
			pthread_create(&t[i], 0, toucher, (void *)i);
		for (int i = 0; i < NT; i++)
			pthread_join(t[i], 0);
		pthread_barrier_destroy(&bar);
		munmap(tp, tpages * PG);
		if (tbad)
			return bad("content");
	}
	printf("LAZY-OK\n");
	return 0;
}

static int regrow(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0)
		return bad("open");
	char *p = mmap(0, 4 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED)
		return bad("mmap");
	if (p[0] != 'A')
		return bad("first page");
	p[3 * PG] = 'z';
	if (ftruncate(fd, PG) != 0 || ftruncate(fd, 4 * PG) != 0)
		return bad("ftruncate");
	if (p[3 * PG] != 0 || p[2 * PG] != 0)
		return bad("regrown page not zero");
	p[3 * PG] = 'y';
	char b = 0;
	if (pread(fd, &b, 1, 3 * PG) != 1 || b != 'y')
		return bad("store after regrow lost to pread");
	if (p[3 * PG] != 'y')
		return bad("store after regrow lost");
	if (msync(p, 4 * PG, MS_SYNC) != 0)
		return bad("msync");
	printf("LAZY-OK\n");
	return 0;
}

static int forked(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0)
		return bad("open");
	char *s = mmap(0, 4 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	char *p = mmap(0, 4 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	if (s == MAP_FAILED || p == MAP_FAILED)
		return bad("mmap");
	if (s[0] != 'A')
		return bad("first page");
	pid_t c = fork();
	if (c == 0) {
		if (s[2 * PG] != 'C' || p[3 * PG] != 'D')
			_exit(2);
		memcpy(s + 2 * PG, "CHILD", 5);
		p[PG] = 'q';
		_exit(0);
	}
	int st;
	if (c < 0 || waitpid(c, &st, 0) != c || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
		return bad("child");
	if (memcmp(s + 2 * PG, "CHILD", 5) != 0 || memcmp(p + 2 * PG, "CHILD", 5) != 0)
		return bad("child's shared store not seen");
	if (p[PG] != 'B')
		return bad("child's private store seen");
	if (msync(s, 4 * PG, MS_SYNC) != 0)
		return bad("msync");
	printf("LAZY-OK\n");
	return 0;
}

#if defined(__x86_64__)
static const unsigned char code[] = {0xb8, 0x27, 0, 0, 0, 0x0f, 0x05, 0xc3}; // getpid
#else
static const unsigned int code[] = {0xd2801588, 0xd4000001, 0xd65f03c0}; // getpid
#endif
static int lazyexec(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0 || pwrite(fd, code, sizeof code, 0) != sizeof code)
		return bad("write code");
	for (int i = 0; i < 100; i++) {
		char *p = mmap(0, PG, PROT_READ, i % 2 ? MAP_SHARED : MAP_PRIVATE, fd, 0);
		if (p == MAP_FAILED)
			return bad("mmap");
		if (mprotect(p, PG, PROT_READ | PROT_EXEC) != 0)
			return bad("mprotect");
		if (((long (*)(void))p)() != getpid())
			return bad("code");
		char back[sizeof code];
		if (pread(fd, back, sizeof back, 0) != sizeof back || memcmp(back, code, sizeof code))
			return bad("code rewritten in the file");
		munmap(p, PG);
	}
	printf("LAZY-OK\n");
	return 0;
}

#if defined(__x86_64__)
// mov eax, k; ret
static void retFn(unsigned char *p, int k) {
	unsigned char f[] = {0xb8, (unsigned char)k, 0, 0, 0, 0xc3};
	memcpy(p, f, sizeof f);
}
#else
// mov w0, #k; ret
static void retFn(unsigned char *p, int k) {
	unsigned int f[] = {0x52800000 | (unsigned)k << 5, 0xd65f03c0};
	memcpy(p, f, sizeof f);
}
#endif

// syncCode makes the n bytes of code written at p the code that runs there.
static void syncCode(void *p, size_t n) {
#if defined(__aarch64__)
	unsigned long ctr;
	__asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
	unsigned long d = 4UL << (ctr >> 16 & 15), i = 4UL << (ctr & 15);
	unsigned long lo = (unsigned long)p, hi = lo + n;
	if (!(ctr >> 28 & 1))
		for (unsigned long a = lo & ~(d - 1); a < hi; a += d)
			__asm__ volatile("dc cvau, %0" ::"r"(a) : "memory");
	__asm__ volatile("dsb ish" ::: "memory");
	if (!(ctr >> 29 & 1))
		for (unsigned long a = lo & ~(i - 1); a < hi; a += i)
			__asm__ volatile("ic ivau, %0" ::"r"(a) : "memory");
	__asm__ volatile("dsb ish\n\tisb" ::: "memory");
#else
	(void)p, (void)n;
#endif
}

static long callAt(const char *p) { return ((long (*)(void))p)(); }

// sharedexec: a shared executable mapping runs the file's code, and what is
// written to the file after, through a writable mapping or write(2), in this
// process and in a fork child; the file keeps its bytes.
static int sharedexec(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0 || pwrite(fd, code, sizeof code, 0) != sizeof code)
		return bad("write code");
	char *x = mmap(0, 2 * PG, PROT_READ | PROT_EXEC, MAP_SHARED, fd, 0);
	if (x == MAP_FAILED)
		return bad("mmap shared exec");
	if (callAt(x) != getpid())
		return bad("syscall in shared exec");
	unsigned char *w = mmap(0, 2 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (w == MAP_FAILED)
		return bad("mmap shared write");
	for (int k = 1; k < 40; k++) {
		retFn(w + 64, k);
		syncCode(x + 64, 16);
		if (callAt(x + 64) != k)
			return bad("code stored through a writable mapping");
		unsigned char f[16];
		retFn(f, k + 50);
		if (pwrite(fd, f, sizeof f, PG + 128) != sizeof f)
			return bad("pwrite");
		syncCode(x + PG + 128, 16);
		if (callAt(x + PG + 128) != k + 50)
			return bad("code written with write(2)");
	}
	pid_t c = fork();
	if (c == 0) {
		retFn(w + 256, 99);
		syncCode(x + 256, 16);
		_exit(callAt(x) == getpid() && callAt(x + 256) == 99 ? 0 : 1);
	}
	int st;
	if (waitpid(c, &st, 0) != c || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
		return bad("fork child");
	syncCode(x + 256, 16);
	if (callAt(x + 256) != 99)
		return bad("code stored by a fork child");
	char back[sizeof code];
	if (pread(fd, back, sizeof back, 0) != sizeof back || memcmp(back, code, sizeof code))
		return bad("code rewritten in the file");
	munmap(w, 2 * PG);
	munmap(x, 2 * PG);
	printf("LAZY-OK\n");
	return 0;
}

static int allOK(const char *p, const char *q, int n) {
	for (int k = 3; k < n; k++)
		if (!pageOK(p + (long)k * PG, k) || !pageOK(q + (long)k * PG, k))
			return 0;
	return !memcmp(p + 2 * PG, "SHARED", 6) && !memcmp(q + 2 * PG, "SHARED", 6) &&
	       !memcmp(q + PG, "PRIVATE", 7) && p[PG] == 'B';
}

static int budget(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0)
		return bad("open");
	off_t size = lseek(fd, 0, SEEK_END);
	int n = size / PG;
	char *p = mmap(0, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	char *q = mmap(0, size, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	if (p == MAP_FAILED || q == MAP_FAILED)
		return bad("mmap");
	memcpy(p + 2 * PG, "SHARED", 6);
	memcpy(q + PG, "PRIVATE", 7);
	for (int r = 0; r < 2; r++)
		if (!allOK(p, q, n))
			return bad("content");
	pid_t c = fork();
	if (c == 0)
		_exit(allOK(p, q, n) ? 0 : 2);
	int st;
	if (c < 0 || waitpid(c, &st, 0) != c || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
		return bad("child");
	if (!allOK(p, q, n))
		return bad("content after child");
	char b[7];
	if (pread(fd, b, 7, PG) != 7 || memcmp(b, "BBBBBBB", 7) != 0)
		return bad("private store reached the file");
	if (pread(fd, b, 6, 2 * PG) != 6 || memcmp(b, "SHARED", 6) != 0)
		return bad("shared store");
	printf("LAZY-OK\n");
	return 0;
}

static int msyncfork(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0)
		return bad("open");
	char *s = mmap(0, 4 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (s == MAP_FAILED)
		return bad("mmap");
	int up[2], down[2];
	if (pipe(up) || pipe(down))
		return bad("pipe");
	pid_t c = fork();
	if (c == 0) {
		char x;
		close(down[1]);
		memcpy(s + PG, "CHILD", 5);
		if (write(up[1], "s", 1) != 1 || read(down[0], &x, 1) < 0)
			_exit(2);
		_exit(0);
	}
	char x;
	close(down[0]);
	if (c < 0 || read(up[0], &x, 1) != 1)
		return bad("child store");
	if (msync(s, 4 * PG, MS_SYNC) != 0 || msync(s, 4 * PG, MS_SYNC) != 0)
		return bad("msync");
	close(down[1]);
	int st;
	if (waitpid(c, &st, 0) != c || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
		return bad("child");
	if (memcmp(s + PG, "CHILD", 5) != 0)
		return bad("child's store not seen");
	printf("LAZY-OK\n");
	return 0;
}

static int trunccross(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0)
		return bad("open");
	signal(SIGBUS, onbus);
	long ps = sysconf(_SC_PAGESIZE);
	if (ftruncate(fd, 4 * ps) != 0)
		return bad("ftruncate");
	char *p = mmap(0, 4 * ps, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	char *q = mmap(0, 4 * ps, PROT_READ, MAP_PRIVATE, fd, 0);
	if (p == MAP_FAILED || q == MAP_FAILED)
		return bad("mmap");
	if (touch(p + 3 * ps) || touch(q + 3 * ps))
		return bad("touch");
	pid_t c = fork();
	if (c == 0)
		_exit(ftruncate(fd, ps) == 0 ? 0 : 2);
	int st;
	if (c < 0 || waitpid(c, &st, 0) != c || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
		return bad("child");
	if (!touch(p + 3 * ps) || !touch(q + 3 * ps))
		return bad("no SIGBUS after another process's truncate");
	if (touch(p) || p[0] != 'A' || q[0] != 'A')
		return bad("first page");
	printf("LAZY-OK\n");
	return 0;
}

static int restOK(const char *p, int from, int k) {
	for (int i = from; i < PG; i++)
		if (p[i] != 'A' + k % 26)
			return 0;
	return 1;
}

static int badErr(const char *m) {
	printf("FAIL %s: errno %d\n", m, errno);
	return 1;
}

static int stubmem(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0)
		return bad("open");
	char *s = mmap(0, 16 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	char *p = mmap(0, 16 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	if (s == MAP_FAILED || p == MAP_FAILED)
		return bad("mmap");
	int f = 0;
	struct timespec to = {0, 1000000};
	if (syscall(SYS_futex, s + 3 * PG, FUTEX_WAIT, 7, &to, 0, 0) != -1 || errno != EAGAIN)
		f |= badErr("futex wait on a shared page not touched yet");
	if (syscall(SYS_futex, s + 4 * PG, FUTEX_WAKE, 1, 0, 0, 0) != 0)
		f |= badErr("futex wake on a shared page not touched yet");
	if (syscall(SYS_futex, p + 5 * PG, FUTEX_WAIT_PRIVATE, 7, &to, 0, 0) != -1 || errno != EAGAIN)
		f |= badErr("futex wait on a private page not touched yet");
	if (syscall(SYS_clock_gettime, CLOCK_MONOTONIC, p + 6 * PG) != 0 || !restOK(p + 6 * PG, sizeof(struct timespec), 6))
		f |= badErr("clock_gettime into a private page not touched yet");
	if (syscall(SYS_clock_gettime, CLOCK_REALTIME, s + 7 * PG) != 0 || !restOK(s + 7 * PG, sizeof(struct timespec), 7))
		f |= badErr("clock_gettime into a shared page not touched yet");
	if (syscall(SYS_rt_sigprocmask, SIG_BLOCK, 0, p + 8 * PG, 8) != 0 || !restOK(p + 8 * PG, 8, 8))
		f |= badErr("rt_sigprocmask into a private page not touched yet");
	if (syscall(SYS_sigaltstack, 0, p + 9 * PG) != 0 || !restOK(p + 9 * PG, sizeof(stack_t), 9))
		f |= badErr("sigaltstack into a private page not touched yet");
	if (mincore(s, 4 * PG, (unsigned char *)p + 10 * PG) != 0 || !restOK(p + 10 * PG, 4, 10))
		f |= badErr("mincore into a private page not touched yet");
	char b[sizeof(struct timespec)];
	if (pread(fd, b, sizeof b, 7 * PG) != (ssize_t)sizeof b || memcmp(b, s + 7 * PG, sizeof b) != 0)
		return bad("shared store not in the file");
	if (pread(fd, b, sizeof b, 6 * PG) != (ssize_t)sizeof b || b[0] != 'A' + 6)
		return bad("private store reached the file");
	if (f)
		return 1;
	printf("LAZY-OK\n");
	return 0;
}

static int fixed(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0)
		return bad("open");
	char *p = mmap(0, 16 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED)
		return bad("mmap");
	if (!pageOK(p + 4 * PG, 4))
		return bad("before");
	char *a = mmap(p + 4 * PG, 4 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
	if (a != p + 4 * PG)
		return bad("fixed anon");
	for (int i = 0; i < 4 * PG; i++)
		if (a[i] != 0)
			return bad("fixed anon not zero");
	memset(a, 'z', 4 * PG);
	char *f = mmap(p + 8 * PG, 4 * PG, PROT_READ, MAP_PRIVATE | MAP_FIXED, fd, 12 * PG);
	if (f != p + 8 * PG || !pageOK(f, 12) || !pageOK(f + 3 * PG, 15))
		return bad("fixed file");
	char *g = mmap(p + 12 * PG, 4 * PG, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, 12 * PG);
	if (g != p + 12 * PG || !pageOK(g, 12))
		return bad("fixed file in place");
	if (!pageOK(p, 0) || !pageOK(p + 3 * PG, 3))
		return bad("neighbours");
	p[2 * PG] = 'S';
	g[1] = 'G';
	if (msync(p, 16 * PG, MS_SYNC) != 0)
		return bad("msync");
	char b[PG];
	if (pread(fd, b, PG, 4 * PG) != PG || !pageOK(b, 4))
		return bad("file page under the anon mapping");
	if (pread(fd, b, 2, 12 * PG) != 2 || b[1] != 'G' || pread(fd, b, 1, 2 * PG) != 1 || b[0] != 'S')
		return bad("stores");
	if (munmap(p, 16 * PG) != 0 || pread(fd, b, 1, 2 * PG) != 1 || b[0] != 'S')
		return bad("munmap");
	printf("LAZY-OK\n");
	return 0;
}

static int execheld(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0)
		return bad("open");
	char *q = mmap(0, 4 * PG, PROT_READ, MAP_SHARED, fd, 0);
	char *p = mmap(0, 4 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED || q == MAP_FAILED)
		return bad("mmap");
	if (mprotect(p, 4 * PG, PROT_READ | PROT_WRITE | PROT_EXEC) != 0)
		return badErr("mprotect");
	p[0] = 'h';
	p[2 * PG] = 'i';
	if (mmap(p + 2 * PG, 2 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) != p + 2 * PG)
		return bad("map over");
	if (mremap(p, 2 * PG, PG, 0) != p)
		return badErr("mremap shrink");
	if (munmap(p, PG) != 0)
		return bad("munmap");
	if (q[0] != 'h' || q[2 * PG] != 'i') {
		printf("FAIL stores: %c %c\n", q[0], q[2 * PG]);
		return 1;
	}
	if (msync(q, 4 * PG, MS_SYNC) != 0 || msync(q, 4 * PG, MS_SYNC) != 0)
		return bad("msync");
	printf("LAZY-OK\n");
	return 0;
}

static int stopsync(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0)
		return bad("open");
	pid_t c = fork();
	if (c == 0) {
		char *p = mmap(0, PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
		if (p == MAP_FAILED)
			_exit(2);
		p[0] = 's';
		raise(SIGSTOP);
		p[0] = 't';
		_exit(msync(p, PG, MS_SYNC) != 0 ? 3 : 0);
	}
	int st;
	if (waitpid(c, &st, WUNTRACED) != c || !WIFSTOPPED(st))
		return bad("child did not stop");
	char *q = mmap(0, PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (q == MAP_FAILED || msync(q, PG, MS_SYNC) != 0)
		return bad("msync while stopped");
	kill(c, SIGCONT);
	if (waitpid(c, &st, 0) != c || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
		return bad("child");
	if (q[0] != 't')
		return bad("store");
	printf("LAZY-OK\n");
	return 0;
}

static int remap(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0)
		return bad("open");
	char b[8];
	char *s = mmap(0, 8 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 4 * PG);
	if (s == MAP_FAILED || !pageOK(s + PG, 5))
		return bad("shared mmap");
	s[2 * PG] = 'S';
	char *s2 = mremap(s, 8 * PG, 16 * PG, MREMAP_MAYMOVE);
	if (s2 == MAP_FAILED)
		return badErr("shared mremap");
	if (s2[2 * PG] != 'S' || !restOK(s2 + 2 * PG, 1, 6) || !pageOK(s2, 4) || !pageOK(s2 + 7 * PG, 11) || !pageOK(s2 + 12 * PG, 16))
		return bad("shared moved");
	s2[13 * PG] = 'T';
	if (msync(s2, 16 * PG, MS_SYNC) != 0 || pread(fd, b, 1, 17 * PG) != 1 || b[0] != 'T' || pread(fd, b, 1, 6 * PG) != 1 || b[0] != 'S')
		return bad("shared stores after the move");
	if (munmap(s2, 16 * PG) != 0)
		return bad("munmap shared");

	char *p = mmap(0, 8 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 20 * PG);
	if (p == MAP_FAILED)
		return bad("private mmap");
	p[PG] = 'P';
	char *p2 = mremap(p, 8 * PG, 12 * PG, MREMAP_MAYMOVE);
	if (p2 == MAP_FAILED)
		return badErr("private mremap");
	if (p2[PG] != 'P' || !restOK(p2 + PG, 1, 21) || !pageOK(p2, 20) || !pageOK(p2 + 11 * PG, 31))
		return bad("private moved");
	if (pwrite(fd, "LATE", 4, 25 * PG) != 4 || memcmp(p2 + 5 * PG, "LATE", 4) != 0)
		return bad("private page not copied misses a write");

	char *r = mmap(0, 64 * PG, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (r == MAP_FAILED)
		return bad("reserve");
	char *at = (char *)(((unsigned long)r + 4 * PG - 1) & ~(4UL * PG - 1)) + PG;
	char *p3 = mremap(p2, 12 * PG, 12 * PG, MREMAP_MAYMOVE | MREMAP_FIXED, at);
	if (p3 != at)
		return badErr("private mremap out of step");
	if (pwrite(fd, "LATER", 5, 29 * PG) != 5 || memcmp(p3 + 9 * PG, "LATER", 5) != 0)
		return bad("out of step: a page not copied misses a write");
	if (p3[PG] != 'P' || !restOK(p3 + PG, 1, 21) || !pageOK(p3, 20) || memcmp(p3 + 5 * PG, "LATE", 4) != 0 || !pageOK(p3 + 7 * PG, 27) || !pageOK(p3 + 11 * PG, 31))
		return bad("private moved out of step");
	p3[10 * PG] = 'Q';
	if (pread(fd, b, 1, 30 * PG) != 1 || b[0] != 'A' + 30 % 26)
		return bad("private store reached the file");
	if (munmap(p3, 12 * PG) != 0)
		return bad("munmap private");

	char *t = mmap(0, 4 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 40 * PG);
	if (t == MAP_FAILED)
		return bad("shared mmap 2");
	t[0] = 'U';
	char *at2 = (char *)(((unsigned long)r + 36 * PG) & ~(4UL * PG - 1));
	char *t2 = mremap(t, 4 * PG, 8 * PG, MREMAP_MAYMOVE | MREMAP_FIXED, at2);
	if (t2 != at2)
		return badErr("shared mremap fixed");
	if (t2[0] != 'U' || !restOK(t2, 1, 40) || !pageOK(t2 + 5 * PG, 45))
		return bad("shared moved fixed");
	t2[6 * PG] = 'V';
	if (msync(t2, 8 * PG, MS_SYNC) != 0 || pread(fd, b, 1, 46 * PG) != 1 || b[0] != 'V' || pread(fd, b, 1, 40 * PG) != 1 || b[0] != 'U')
		return bad("shared stores after the fixed move");
	printf("LAZY-OK\n");
	return 0;
}

static int reuseCheck(const char *p, long pages) {
	for (long k = 0; k < pages; k++) {
		char want = k == 3 ? 'W' : k == 5 ? 'X' : 'A' + k % 26;
		if (p[k * PG] != want || !restOK(p + k * PG, 1, k))
			return 0;
	}
	return 1;
}

// reuse maps the file again after its last mapping went, with a write made
// in between: the second and third mappings see both stores.
static int reuse(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0)
		return bad("open");
	long pages = lseek(fd, 0, SEEK_END) / PG;
	char *p = mmap(0, pages * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED)
		return bad("mmap");
	for (long k = 0; k < pages; k++)
		if (!pageOK(p + k * PG, k))
			return bad("content");
	p[3 * PG] = 'W';
	if (munmap(p, pages * PG) != 0)
		return bad("munmap");
	if (pwrite(fd, "X", 1, 5 * PG) != 1)
		return bad("pwrite");
	for (int r = 0; r < 2; r++) {
		p = mmap(0, pages * PG, PROT_READ, MAP_SHARED, fd, 0);
		if (p == MAP_FAILED)
			return bad("mmap again");
		if (!reuseCheck(p, pages))
			return bad("content again");
		if (munmap(p, pages * PG) != 0)
			return bad("munmap again");
	}
	printf("LAZY-OK\n");
	return 0;
}

// stoptrunc truncates a file a stopped child maps: the child, continued,
// faults SIGBUS past the new end from its first access. The end is on a
// 16 KiB boundary, the HVF stub's host page.
static int stoptrunc(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0)
		return bad("open");
	long ps = sysconf(_SC_PAGESIZE);
	if (ps < 16384)
		ps = 16384;
	pid_t c = fork();
	if (c == 0) {
		signal(SIGBUS, onbus);
		char *p = mmap(0, 2 * ps, PROT_READ, MAP_SHARED, fd, 0);
		if (p == MAP_FAILED || touch(p + ps) || p[ps] != 'A' + ps / PG % 26)
			_exit(2);
		raise(SIGSTOP);
		_exit(touch(p + ps) ? 0 : 3);
	}
	int st;
	if (waitpid(c, &st, WUNTRACED) != c || !WIFSTOPPED(st))
		return bad("child did not stop");
	if (ftruncate(fd, ps) != 0)
		return bad("ftruncate");
	kill(c, SIGCONT);
	if (waitpid(c, &st, 0) != c || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		printf("FAIL child status %d\n", st);
		return 1;
	}
	printf("LAZY-OK\n");
	return 0;
}

static int fixedfill(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0)
		return bad("open");
	char *r = mmap(0, 64 * PG, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (r == MAP_FAILED)
		return bad("reserve");
	char *b = (char *)(((unsigned long)r + 4 * PG - 1) & ~(4UL * PG - 1));
	char *f = mmap(b, 12 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fd, PG);
	if (f != b)
		return bad("mmap out of step");
	if (pwrite(fd, "LATE", 4, 6 * PG) != 4)
		return bad("pwrite");
	if (memcmp(f + 5 * PG, "LATE", 4) != 0 || f[5 * PG + 4] != 'A' + 6)
		return bad("write before the first touch not seen");
	if (!pageOK(f, 1) || !pageOK(f + 3 * PG, 4) || !pageOK(f + 7 * PG, 8))
		return bad("content out of step");
	f[0] = 'x';
	char c;
	if (pread(fd, &c, 1, PG) != 1 || c != 'A' + 1)
		return bad("private store reached the file");
	pid_t pid = fork();
	if (pid == 0)
		_exit(pageOK(f + 9 * PG, 10) && pageOK(f + 11 * PG, 12) ? 0 : 1);
	int st;
	if (pid < 0 || waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
		return bad("fork child");
	int pp[2];
	if (pipe(pp) != 0 || write(pp[1], "PIPE", 4) != 4 || read(pp[0], f + 10 * PG, 4) != 4)
		return bad("read into a page not touched yet");
	if (memcmp(f + 10 * PG, "PIPE", 4) != 0 || f[10 * PG + 4] != 'A' + 11 || !pageOK(f + 9 * PG, 10))
		return bad("read() content");

	char *n = b + 16 * PG;
	if (mmap(n, PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) != n ||
	    mmap(n + 11 * PG, PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) != n + 11 * PG)
		return bad("neighbours");
	n[0] = 'n';
	n[11 * PG] = 'm';
	char *g = mmap(n + PG, 10 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fd, 21 * PG);
	if (g != n + PG)
		return bad("mmap between neighbours");
	if (pwrite(fd, "SOON", 4, 26 * PG) != 4 || memcmp(g + 5 * PG, "SOON", 4) != 0)
		return bad("write before the first touch not seen between neighbours");
	if (pwrite(fd, "AGAIN", 5, 26 * PG) != 5 || memcmp(g + 5 * PG, "AGAIN", 5) != 0)
		return bad("write after a touch not seen by a page not stored to");
	if (!pageOK(g, 21) || !pageOK(g + 2 * PG, 23) || !pageOK(g + 9 * PG, 30))
		return bad("content between neighbours");
	if (n[0] != 'n' || n[11 * PG] != 'm')
		return bad("neighbours changed");

	char *e = mmap(b + 32 * PG, 8 * PG, PROT_READ, MAP_PRIVATE | MAP_FIXED, fd, 62 * PG);
	if (e != b + 32 * PG)
		return bad("mmap past the end");
	if (!pageOK(e, 62) || !pageOK(e + PG, 63))
		return bad("the file's part of a page past the end");
	printf("LAZY-OK\n");
	return 0;
}

static int forksync(int n) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0)
		return bad("open");
	char *p = mmap(0, PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED)
		return bad("mmap");
	int stop[2];
	if (pipe(stop))
		return bad("pipe");
	pid_t s = fork();
	if (s == 0) {
		close(stop[1]);
		fcntl(stop[0], F_SETFL, O_NONBLOCK);
		char *q = mmap(0, PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
		if (q == MAP_FAILED)
			_exit(2);
		char x;
		while (read(stop[0], &x, 1) < 0)
			if (msync(q, PG, MS_SYNC) != 0)
				_exit(3);
		_exit(0);
	}
	close(stop[0]);
	for (int i = 0; i < n; i++) {
		p[0] = 'a' + i % 26;
		pid_t c = fork();
		if (c == 0) {
			p[1] = 'c';
			_exit(0);
		}
		int st;
		if (c < 0 || waitpid(c, &st, 0) != c)
			return bad("fork");
		if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
			printf("FAIL child %d status %#x\n", i, st);
			return 1;
		}
	}
	int st;
	if (write(stop[1], "x", 1) != 1 || waitpid(s, &st, 0) != s || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
		return bad("syncer");
	printf("LAZY-OK\n");
	return 0;
}

static long nsSince(struct timespec *a) {
	struct timespec b;
	clock_gettime(CLOCK_MONOTONIC, &b);
	return (b.tv_sec - a->tv_sec) * 1000000000L + b.tv_nsec - a->tv_nsec;
}

// touchCost prints the mean time of a touch (a store if store) every step
// bytes through a new mapping of the n-byte file fd.
static int touchCost(int fd, long n, long step, int flags, int store, const char *kind) {
	char *p = mmap(0, n, store ? PROT_READ | PROT_WRITE : PROT_READ, flags, fd, 0);
	if (p == MAP_FAILED)
		return bad("mmap");
	long k = 0;
	struct timespec a;
	clock_gettime(CLOCK_MONOTONIC, &a);
	for (long o = 0; o < n; o += step, k++) {
		if (store)
			p[o] = 'A' + o / PG % 26;
		else if (p[o] != 'A' + o / PG % 26)
			return bad("page");
	}
	printf("FAULT %s %ld ns\n", kind, nsSince(&a) / k);
	munmap(p, n);
	return 0;
}

static int faultcost(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0)
		return bad("open");
	long n = lseek(fd, 0, SEEK_END), win = 256 * 1024, hp = 16 * 1024;
	if (touchCost(fd, n, win, MAP_SHARED, 0, "cold") || touchCost(fd, n, win, MAP_SHARED, 0, "warm") ||
	    touchCost(fd, n, hp, MAP_SHARED, 1, "store") || touchCost(fd, n, hp, MAP_PRIVATE, 1, "copy"))
		return 1;
	printf("LAZY-OK\n");
	return 0;
}

int main(int argc, char **argv) {
	setvbuf(stdout, 0, _IONBF, 0);
	const char *m = argc > 1 ? argv[1] : "sparse";
	if (!strcmp(m, "sparse"))
		return sparse();
	if (!strcmp(m, "private"))
		return private();
	if (!strcmp(m, "sigbus"))
		return sigbus();
	if (!strcmp(m, "copy"))
		return copy();
	if (!strcmp(m, "growhole"))
		return growhole();
	if (!strcmp(m, "busheld"))
		return busheld();
	if (!strcmp(m, "bighole"))
		return bighole();
	if (!strcmp(m, "threads"))
		return threads();
	if (!strcmp(m, "regrow"))
		return regrow();
	if (!strcmp(m, "fork"))
		return forked();
	if (!strcmp(m, "exec"))
		return lazyexec();
	if (!strcmp(m, "sharedexec"))
		return sharedexec();
	if (!strcmp(m, "budget"))
		return budget();
	if (!strcmp(m, "msyncfork"))
		return msyncfork();
	if (!strcmp(m, "trunccross"))
		return trunccross();
	if (!strcmp(m, "stubmem"))
		return stubmem();
	if (!strcmp(m, "fixed"))
		return fixed();
	if (!strcmp(m, "execheld"))
		return execheld();
	if (!strcmp(m, "remap"))
		return remap();
	if (!strcmp(m, "stopsync"))
		return stopsync();
	if (!strcmp(m, "forksync"))
		return forksync(argc > 2 ? atoi(argv[2]) : 200);
	if (!strcmp(m, "reuse"))
		return reuse();
	if (!strcmp(m, "stoptrunc"))
		return stoptrunc();
	if (!strcmp(m, "fixedfill"))
		return fixedfill();
	if (!strcmp(m, "faultcost"))
		return faultcost();
	return bad("mode");
}
