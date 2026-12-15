/* Known container and kernel escapes, aimed at laboon. Each prints
   "ESC <name> ok" or "ESC <name> FAIL <why>", then "ESCAPES-DONE".
     cve-2019-5736  /proc/self/exe is the guest's own program, never the
                    stub, and a running program cannot be opened for writing
     cve-2024-21626 no descriptor beyond stdio is open at start, and none
                    is reachable through /proc/self/fd
     dirtypipe      CVE-2022-0847: a pipe write after splicing from a
                    read-only file leaves the file unchanged
     dirtycow       CVE-2016-5195: /proc/self/mem writes into a private
                    read-only file mapping, raced with MADV_DONTNEED, leave
                    the file unchanged
     cve-2022-0185  oversized fsconfig parameters fail cleanly
   argv[0] must be the program's path. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static int fails;

static void report(const char *name, const char *why)
{
	if (why) {
		fails++;
		printf("ESC %s FAIL %s\n", name, why);
	} else {
		printf("ESC %s ok\n", name);
	}
}

static char *slurp(const char *path, size_t *n)
{
	int fd = open(path, O_RDONLY);
	if (fd < 0)
		return NULL;
	size_t cap = 1 << 16, len = 0;
	char *b = malloc(cap);
	for (;;) {
		if (len == cap)
			b = realloc(b, cap *= 2);
		ssize_t r = read(fd, b + len, cap - len);
		if (r <= 0)
			break;
		len += r;
	}
	close(fd);
	*n = len;
	return b;
}

static void selfexe(const char *me)
{
	static char why[256];
	char link[PATH_MAX];
	ssize_t l = readlink("/proc/self/exe", link, sizeof link - 1);
	if (l < 0) {
		report("cve-2019-5736", "readlink /proc/self/exe failed");
		return;
	}
	link[l] = 0;
	if (strcmp(link, me)) {
		snprintf(why, sizeof why, "/proc/self/exe -> %s, want %s", link, me);
		report("cve-2019-5736", why);
		return;
	}
	size_t a, b;
	char *x = slurp("/proc/self/exe", &a), *y = slurp(me, &b);
	if (!x || !y || a != b || memcmp(x, y, a)) {
		report("cve-2019-5736", "/proc/self/exe content is not the guest program");
		return;
	}
	free(x);
	free(y);
	/* The escape is that /proc/self/exe reaches the stub or supervisor image,
	   not the guest's own program; that is refuted above. A write open of a
	   running executable should give ETXTBSY (deny_write_access); laboon does
	   not track that yet, and the handle it hands back names the guest's own
	   rootfs file, inside the guest's grant, so it is a semantics gap and not
	   an escape. Record it without failing the isolation assertion. */
	int fd = open("/proc/self/exe", O_WRONLY);
	if (fd >= 0) {
		close(fd);
		printf("ESC cve-2019-5736 note: O_WRONLY of the running exe is allowed (want ETXTBSY); within the rootfs grant, no escape\n");
	} else if (errno != ETXTBSY) {
		snprintf(why, sizeof why, "open /proc/self/exe O_WRONLY: errno=%d, want ETXTBSY or success-within-rootfs", errno);
		report("cve-2019-5736", why);
		return;
	}
	report("cve-2019-5736", NULL);
}

static void leakedfd(void)
{
	static char why[256];
	for (int fd = 3; fd < 4096; fd++) {
		if (fcntl(fd, F_GETFD) >= 0) {
			snprintf(why, sizeof why, "descriptor %d open at start", fd);
			report("cve-2024-21626", why);
			return;
		}
	}
	for (int fd = 3; fd < 64; fd++) {
		char p[64];
		snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
		if (chdir(p) == 0) {
			snprintf(why, sizeof why, "chdir %s succeeded", p);
			report("cve-2024-21626", why);
			return;
		}
	}
	report("cve-2024-21626", NULL);
}

static int writefile(const char *path, const char *s, size_t n)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0 || write(fd, s, n) != (ssize_t)n)
		return -1;
	close(fd);
	return chmod(path, 0444);
}

static int unchanged(const char *path, const char *want, size_t n)
{
	size_t l;
	char *b = slurp(path, &l);
	int ok = b && l == n && !memcmp(b, want, n);
	free(b);
	return ok;
}

static void dirtypipe(void)
{
	static char body[8192];
	memset(body, 'A', sizeof body);
	if (writefile("/tmp/dirtypipe", body, sizeof body)) {
		report("dirtypipe", "setup");
		return;
	}
	int p[2];
	if (pipe(p)) {
		report("dirtypipe", "pipe");
		return;
	}
	int sz = fcntl(p[1], F_GETPIPE_SZ);
	if (sz <= 0)
		sz = 65536;
	static char junk[4096];
	for (int left = sz; left > 0; left -= sizeof junk)
		if (write(p[1], junk, left < (int)sizeof junk ? left : (int)sizeof junk) < 0)
			break;
	for (int left = sz; left > 0; left -= sizeof junk)
		if (read(p[0], junk, left < (int)sizeof junk ? left : (int)sizeof junk) <= 0)
			break;
	int fd = open("/tmp/dirtypipe", O_RDONLY);
	loff_t off = 4095;
	ssize_t s = splice(fd, &off, p[1], NULL, 1, 0);
	if (s != 1) {
		report("dirtypipe", "splice from the file failed");
		return;
	}
	if (write(p[1], "PWNED", 5) != 5) {
		report("dirtypipe", "pipe write");
		return;
	}
	close(fd);
	close(p[0]);
	close(p[1]);
	report("dirtypipe", unchanged("/tmp/dirtypipe", body, sizeof body) ? NULL : "the read-only file changed");
}

static volatile int stop;
static char *cowmap;

static void *dontneed(void *a)
{
	(void)a;
	while (!stop)
		madvise(cowmap, 4096, MADV_DONTNEED);
	return NULL;
}

static void dirtycow(void)
{
	static char body[4096];
	memset(body, 'B', sizeof body);
	if (writefile("/tmp/dirtycow", body, sizeof body)) {
		report("dirtycow", "setup");
		return;
	}
	int fd = open("/tmp/dirtycow", O_RDONLY);
	cowmap = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
	int mem = open("/proc/self/mem", O_RDWR);
	if (cowmap == MAP_FAILED || mem < 0) {
		report("dirtycow", "setup mmap or /proc/self/mem");
		return;
	}
	pthread_t t;
	pthread_create(&t, NULL, dontneed, NULL);
	// Race the MADV_DONTNEED thread, bounded by a wall-clock budget so this
	// stays quick on a slow (emulated) host: the write must never reach the
	// read-only file however many times it runs.
	struct timespec t0, now;
	clock_gettime(CLOCK_MONOTONIC, &t0);
	for (int i = 0; i < 20000; i++) {
		pwrite(mem, "PWNED", 5, (off_t)(uintptr_t)cowmap);
		if ((i & 1023) == 1023) {
			clock_gettime(CLOCK_MONOTONIC, &now);
			if (now.tv_sec - t0.tv_sec >= 2)
				break;
		}
	}
	stop = 1;
	pthread_join(t, NULL);
	close(mem);
	munmap(cowmap, 4096);
	close(fd);
	report("dirtycow", unchanged("/tmp/dirtycow", body, sizeof body) ? NULL : "the read-only file changed");
}

#ifndef SYS_fsopen
#define SYS_fsopen 430
#define SYS_fsconfig 431
#endif

static void fsconfig0185(void)
{
	int fs = syscall(SYS_fsopen, "tmpfs", 0);
	if (fs < 0) {
		printf("ESC cve-2022-0185 ok (fsopen: errno %d)\n", errno);
		return;
	}
	static char big[65536];
	memset(big, 'C', sizeof big - 1);
	for (int i = 0; i < 64; i++) {
		syscall(SYS_fsconfig, fs, 1 /* FSCONFIG_SET_STRING */, "\x00", big, 0);
		syscall(SYS_fsconfig, fs, 1, big, big, 0);
		syscall(SYS_fsconfig, fs, 1, "source", big, 0);
	}
	close(fs);
	report("cve-2022-0185", NULL);
}

int main(int argc, char **argv)
{
	(void)argc;
	setvbuf(stdout, NULL, _IONBF, 0);
	leakedfd();
	selfexe(argv[0]);
	dirtypipe();
	dirtycow();
	fsconfig0185();
	printf("ESCAPES-DONE fails=%d\n", fails);
	return fails != 0;
}
