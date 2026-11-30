// mmaplazy: mappings of a non-host file /data/f are filled on demand. Page k
// of the file holds the byte 'A'+k%26 throughout (the test makes it so).
//   sparse:  a shared mapping touched at a few pages, one stored to, msync
//   private: a private mapping sees write() until its page is copied
//   sigbus:  a page wholly past the end faults SIGBUS, also after a truncate
//   copy:    write() from a mapped page never touched yet
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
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
	if (ftruncate(fd, PG + 100) != 0)
		return bad("ftruncate");
	char *p = mmap(0, 3 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	char *q = mmap(0, 3 * PG, PROT_READ, MAP_PRIVATE, fd, 0);
	if (p == MAP_FAILED || q == MAP_FAILED)
		return bad("mmap");
	if (touch(p + PG) || p[PG + 99] != 'B' || p[PG + 100] != 0)
		return bad("last page");
	if (!touch(p + 2 * PG) || !touch(q + 2 * PG))
		return bad("no SIGBUS past the end");
	if (q[PG] != 'B')
		return bad("private last page");
	if (ftruncate(fd, 100) != 0)
		return bad("shrink");
	if (!touch(p + PG) || !touch(q + PG))
		return bad("no SIGBUS after truncate");
	if (touch(p) || p[99] != 'A' || p[100] != 0)
		return bad("first page");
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
	return bad("mode");
}
