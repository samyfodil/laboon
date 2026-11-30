// mmapguest: guest programs for the writable MAP_SHARED tests of a non-host
// file, selected by argv[1] (default "coherence"). Built -static-pie so it needs
// no dynamic loader and runs on the rewriter backend (a non-PIE ET_EXEC forces
// the hypervisor backend on arm64 macOS, which copies file mappings into VM RAM
// instead of sharing them). Output is via write(2) and the program ends with
// _exit(2): a static-PIE glibc binary's normal exit cleanup faults under
// laboon's rewriter (the gate runs musl binaries), which would discard buffered
// stdout and mask the result.
#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void say(const char *s) { write(1, s, strlen(s)); }

// coherence: cross-open coherence, a mapping store visible to read() with no
// msync, a write() visible through the mapping, then an msync write-back.
static int coherence(void) {
	int fd1 = open("/data/f", O_RDWR);
	int fd2 = open("/data/f", O_RDWR); // an independent open
	if (fd1 < 0 || fd2 < 0) {
		say("OPEN-FAIL\n");
		return 1;
	}
	char *p1 = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd1, 0);
	char *p2 = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd2, 0);
	if (p1 == MAP_FAILED || p2 == MAP_FAILED) {
		say("MMAP-FAIL\n");
		return 2;
	}
	memcpy(p1, "SHARED-WRITTEN", 14);
	if (memcmp(p2, "SHARED-WRITTEN", 14) != 0) {
		say("INCOHERENT\n");
		return 3;
	}
	char buf[14];
	if (pread(fd2, buf, 14, 0) != 14 || memcmp(buf, "SHARED-WRITTEN", 14) != 0) {
		say("READ-STALE\n");
		return 4;
	}
	if (pwrite(fd2, "WROTE", 5, 100) != 5 || memcmp(p1 + 100, "WROTE", 5) != 0) {
		say("MMAP-STALE\n");
		return 5;
	}
	if (msync(p1, 4096, MS_SYNC) != 0) {
		say("MSYNC-FAIL\n");
		return 6;
	}
	say("MMAP-OK\n");
	return 0;
}

// mapWriteUnmap maps the file shared, writes s at 0, and unmaps it (the last
// unmap writes the backing back and releases it).
static int mapWriteUnmap(const char *s) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0) {
		return -1;
	}
	char *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		close(fd);
		return -1;
	}
	memcpy(p, s, strlen(s));
	int r = munmap(p, 4096);
	close(fd);
	return r;
}

// reevict maps, writes and unmaps twice: each unmap writes the backing back and
// evicts it, so the second mapping builds a fresh backing. The supervisor sees
// two write-backs and the file ends with the second store.
static int reevict(void) {
	if (mapWriteUnmap("FIRST-STORE") != 0 || mapWriteUnmap("SECOND-STORE") != 0) {
		say("REEVICT-FAIL\n");
		return 1;
	}
	say("MMAP-OK\n");
	return 0;
}

// forkshare: a MAP_SHARED mapping stays coherent across fork and its backing
// survives while a child maps it. The parent writes and forks; the child sees it
// and writes back; the parent sees the child's store, then both unmap.
static int forkshare(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0) {
		say("OPEN-FAIL\n");
		return 1;
	}
	char *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		say("MMAP-FAIL\n");
		return 2;
	}
	memcpy(p, "PARENT", 6);
	pid_t pid = fork();
	if (pid < 0) {
		say("FORK-FAIL\n");
		return 3;
	}
	if (pid == 0) {
		if (memcmp(p, "PARENT", 6) != 0) {
			_exit(10);
		}
		memcpy(p + 100, "CHILD", 5);
		_exit(0);
	}
	int st;
	waitpid(pid, &st, 0);
	if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		say("CHILD-FAIL\n");
		return 4;
	}
	if (memcmp(p + 100, "CHILD", 5) != 0) {
		say("PARENT-STALE\n");
		return 5;
	}
	munmap(p, 4096);
	say("MMAP-OK\n");
	return 0;
}

// closefd closes the descriptor right after mapping: the mapping keeps the
// file, and its stores still reach it when it is unmapped.
static int closefd(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0) {
		return 1;
	}
	char *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		return 2;
	}
	close(fd);
	memcpy(p, "CLOSED-FD", 9);
	if (munmap(p, 4096) != 0) {
		return 3;
	}
	say("MMAP-OK\n");
	return 0;
}

// fsyncmap: fsync writes the file's shared-mapping stores back before it
// syncs the file.
static int fsyncmap(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0) {
		return 1;
	}
	char *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		return 2;
	}
	memcpy(p, "FSYNC-DATA", 10);
	if (fsync(fd) != 0) {
		say("FSYNC-FAIL\n");
		return 3;
	}
	if (fdatasync(fd) != 0) {
		say("FDATASYNC-FAIL\n");
		return 4;
	}
	say("MMAP-OK\n");
	return 0;
}

// msyncrange: msync covers only the range it names, MS_ASYNC writes nothing
// back, bad flags are EINVAL and an unmapped page in the range ENOMEM.
static int msyncrange(void) {
	long pg = sysconf(_SC_PAGESIZE);
	int fd = open("/data/f", O_RDWR);
	if (fd < 0) {
		return 1;
	}
	char *p = mmap(0, 3 * pg, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		return 2;
	}
	p[0] = 'A';
	p[pg] = 'B';
	if (msync(p + pg, pg, MS_ASYNC) != 0) {
		say("ASYNC-FAIL\n");
		return 3;
	}
	if (msync(p + pg, pg, MS_SYNC) != 0) {
		say("SYNC-FAIL\n");
		return 4;
	}
	if (msync(p, pg, MS_SYNC | MS_ASYNC) != -1 || errno != EINVAL) {
		say("FLAGS-NOT-EINVAL\n");
		return 5;
	}
	if (munmap(p + 2 * pg, pg) != 0) {
		return 6;
	}
	if (msync(p, 3 * pg, MS_ASYNC) != -1 || errno != ENOMEM) {
		say("HOLE-NOT-ENOMEM\n");
		return 7;
	}
	say("MMAP-OK\n");
	return 0;
}

// msyncerr: a write-back the file refuses is EIO from msync(MS_SYNC) and fsync.
static int msyncerr(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0) {
		return 1;
	}
	char *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		return 2;
	}
	memcpy(p, "LOST", 4);
	if (msync(p, 4096, MS_SYNC) != -1 || errno != EIO) {
		say("MSYNC-NOT-EIO\n");
		return 3;
	}
	if (fsync(fd) != -1 || errno != EIO) {
		say("FSYNC-NOT-EIO\n");
		return 4;
	}
	say("MMAP-OK\n");
	return 0;
}

static sigjmp_buf jb;
static void onbus(int sig) { siglongjmp(jb, sig); }

// faults reports whether reading (or writing, when w) p raises SIGBUS.
static int faults(volatile char *p, int w) {
	if (sigsetjmp(jb, 1) != 0) {
		return 1;
	}
	if (w) {
		*p = 'W';
	} else {
		(void)*p;
	}
	return 0;
}

// sigbus: a shared mapping past the end of a 100-byte file. The partial page is
// accessible, a page wholly past the end raises SIGBUS, and ftruncate moves
// which pages are valid: a page the file grows over reads zeros, and one it is
// cut from faults again. Only the file's 100 bytes are written back.
static int sigbus(void) {
	long pg = sysconf(_SC_PAGESIZE);
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = onbus;
	sigaction(SIGBUS, &sa, 0);
	int fd = open("/data/f", O_RDWR);
	if (fd < 0) {
		return 1;
	}
	char *p = mmap(0, 3 * pg, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		return 2;
	}
	memcpy(p, "IN", 2);
	if (faults(p + 200, 1)) {
		say("TAIL-FAULTS\n");
		return 3;
	}
	if (!faults(p + pg, 0) || !faults(p + 2 * pg + 8, 1)) {
		say("PAST-EOF-NO-SIGBUS\n");
		return 4;
	}
	if (ftruncate(fd, 2 * pg) != 0) {
		return 5;
	}
	if (faults(p + pg, 0) || p[pg] != 0 || p[pg + 7] != 0) {
		say("GROWN-PAGE-BAD\n");
		return 6;
	}
	p[pg] = 'G';
	if (!faults(p + 2 * pg, 0)) {
		say("PAST-GROWN-NO-SIGBUS\n");
		return 7;
	}
	if (ftruncate(fd, 100) != 0) {
		return 8;
	}
	if (!faults(p + pg, 0)) {
		say("CUT-PAGE-NO-SIGBUS\n");
		return 9;
	}
	if (ftruncate(fd, pg + 10) != 0) {
		return 10;
	}
	if (faults(p + pg, 0) || p[pg] != 0) {
		say("REGROWN-NOT-ZERO\n");
		return 11;
	}
	if (ftruncate(fd, 100) != 0) {
		return 12;
	}
	munmap(p, 3 * pg);
	close(fd);
	say("MMAP-OK\n");
	return 0;
}

// otrunc: open(O_TRUNC) of a mapped file truncates it as ftruncate(0) does:
// every descriptor sees it empty, the mapping's pages fault, and the old
// content is not written back over the truncation when it is unmapped.
static int otrunc(void) {
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = onbus;
	sigaction(SIGBUS, &sa, 0);
	int fd = open("/data/f", O_RDWR);
	if (fd < 0) {
		return 1;
	}
	char *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		return 2;
	}
	memcpy(p, "OLD", 3);
	int t = open("/data/f", O_RDWR | O_TRUNC);
	if (t < 0) {
		return 3;
	}
	if (lseek(fd, 0, SEEK_END) != 0) {
		say("SIZE-NOT-ZERO\n");
		return 4;
	}
	char b[4];
	if (pread(fd, b, sizeof b, 0) != 0) {
		say("READ-OLD\n");
		return 5;
	}
	if (!faults(p, 0)) {
		say("TRUNCATED-NO-SIGBUS\n");
		return 6;
	}
	munmap(p, 4096);
	close(fd);
	close(t);
	say("MMAP-OK\n");
	return 0;
}

// remapfd maps, writes and unmaps twice through one descriptor: the second
// mapping maps the file's new backing, so it sees the first store and its own
// store reaches read() and the file. A private mapping through the descriptor
// then sees that content, and a shared one made after it is the file's again.
static int remapfd(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0) {
		return 1;
	}
	char *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		return 2;
	}
	memcpy(p, "FIRST-STORE", 11);
	if (munmap(p, 4096) != 0) {
		return 3;
	}
	p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		return 4;
	}
	if (memcmp(p, "FIRST-STORE", 11) != 0) {
		say("REMAP-STALE\n");
		return 5;
	}
	memcpy(p, "SECOND-STOR", 11);
	char b[11];
	if (pread(fd, b, sizeof b, 0) != sizeof b || memcmp(b, "SECOND-STOR", 11) != 0) {
		say("REMAP-INCOHERENT\n");
		return 6;
	}
	if (munmap(p, 4096) != 0) {
		return 7;
	}
	p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	if (p == MAP_FAILED) {
		say("PRIVATE-MMAP-FAIL\n");
		return 8;
	}
	if (memcmp(p, "SECOND-STOR", 11) != 0) {
		say("PRIVATE-STALE\n");
		return 9;
	}
	p[0] = 'P';
	char *q = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (q == MAP_FAILED) {
		return 10;
	}
	memcpy(q, "THIRD", 5);
	if (pread(fd, b, 5, 0) != 5 || memcmp(b, "THIRD", 5) != 0) {
		say("SHARED-AFTER-PRIVATE-INCOHERENT\n");
		return 11;
	}
	munmap(q, 4096);
	munmap(p, 4096);
	close(fd);
	say("MMAP-OK\n");
	return 0;
}

// pathstat: a write that lands in a shared mapping's backing past the end
// grows the file at once, for stat by path as for fstat.
static int pathstat(void) {
	int fd = open("/data/f", O_RDWR);
	if (fd < 0) {
		return 1;
	}
	char *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		return 2;
	}
	if (pwrite(fd, "X", 1, 8000) != 1) {
		return 3;
	}
	struct stat fs, ps;
	if (fstat(fd, &fs) != 0 || stat("/data/f", &ps) != 0) {
		return 4;
	}
	if (fs.st_size != 8001 || ps.st_size != 8001) {
		say("STAT-STALE\n");
		return 5;
	}
	say("MMAP-OK\n");
	return 0;
}

// readonly: a read-only shared mapping maps the file itself, not a snapshot:
// a later pwrite through another descriptor shows through it, a page wholly
// past the end raises SIGBUS, mprotect to writable fails for an O_RDONLY
// descriptor (EACCES) and works for an O_RDWR one, whose stores then reach
// read().
static int readonly(void) {
	long pg = sysconf(_SC_PAGESIZE);
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = onbus;
	sigaction(SIGBUS, &sa, 0);
	int ro = open("/data/f", O_RDONLY);
	int rw = open("/data/f", O_RDWR);
	if (ro < 0 || rw < 0) {
		return 1;
	}
	if (mmap(0, pg, PROT_READ | PROT_WRITE, MAP_SHARED, ro, 0) != MAP_FAILED || errno != EACCES) {
		say("RO-WRITABLE-MMAP\n");
		return 9;
	}
	char *p = mmap(0, 2 * pg, PROT_READ, MAP_SHARED, ro, 0);
	if (p == MAP_FAILED) {
		say("RO-MMAP-FAIL\n");
		return 2;
	}
	if (pwrite(rw, "LATER", 5, 10) != 5 || memcmp(p + 10, "LATER", 5) != 0) {
		say("RO-SNAPSHOT\n");
		return 3;
	}
	if (!faults(p + pg, 0)) {
		say("RO-PAST-EOF-NO-SIGBUS\n");
		return 4;
	}
	if (mprotect(p, pg, PROT_READ | PROT_WRITE) == 0 || errno != EACCES) {
		say("RO-MPROTECT-ALLOWED\n");
		return 5;
	}
	char *q = mmap(0, pg, PROT_READ, MAP_SHARED, rw, 0);
	if (q == MAP_FAILED) {
		return 6;
	}
	if (mprotect(q, pg, PROT_READ | PROT_WRITE) != 0) {
		say("RW-MPROTECT-FAIL\n");
		return 7;
	}
	memcpy(q + 20, "STORED", 6);
	char b[6];
	if (pread(ro, b, 6, 20) != 6 || memcmp(b, "STORED", 6) != 0 || memcmp(p + 20, "STORED", 6) != 0) {
		say("RW-STORE-LOST\n");
		return 8;
	}
	char *r = mmap(0, pg, PROT_READ, MAP_SHARED, ro, 0);
	if (r == MAP_FAILED || memcmp(r + 20, "STORED", 6) != 0) {
		say("RO-AFTER-RW-FAIL\n");
		return 10;
	}
	if (mprotect(r, pg, PROT_READ | PROT_WRITE) == 0 || errno != EACCES) {
		say("RO-AFTER-RW-MPROTECT-ALLOWED\n");
		return 11;
	}
	if (mmap(0, pg, PROT_READ | PROT_WRITE, MAP_SHARED, ro, 0) != MAP_FAILED || errno != EACCES) {
		say("RO-AFTER-RW-WRITABLE-MMAP\n");
		return 12;
	}
	char *w = mmap(0, 2 * pg, PROT_READ | PROT_WRITE, MAP_SHARED, rw, 0);
	if (w == MAP_FAILED || ftruncate(rw, 2 * pg) != 0) {
		return 13;
	}
	if (faults(w + pg, 1) || faults(p + pg, 0)) {
		say("RW-GROWN-NOT-MAPPED\n");
		return 14;
	}
	w[pg] = 'G';
	if (p[pg] != 'G') {
		say("RW-GROWN-NOT-SHARED\n");
		return 15;
	}
	munmap(w, 2 * pg);
	munmap(r, pg);
	munmap(q, pg);
	munmap(p, 2 * pg);
	say("MMAP-OK\n");
	return 0;
}

int main(int argc, char **argv) {
	const char *mode = argc > 1 ? argv[1] : "coherence";
	if (strcmp(mode, "closefd") == 0) {
		_exit(closefd());
	}
	if (strcmp(mode, "fsync") == 0) {
		_exit(fsyncmap());
	}
	if (strcmp(mode, "msyncrange") == 0) {
		_exit(msyncrange());
	}
	if (strcmp(mode, "msyncerr") == 0) {
		_exit(msyncerr());
	}
	if (strcmp(mode, "remapfd") == 0) {
		_exit(remapfd());
	}
	if (strcmp(mode, "otrunc") == 0) {
		_exit(otrunc());
	}
	if (strcmp(mode, "sigbus") == 0) {
		_exit(sigbus());
	}
	if (strcmp(mode, "reevict") == 0) {
		_exit(reevict());
	}
	if (strcmp(mode, "pathstat") == 0) {
		_exit(pathstat());
	}
	if (strcmp(mode, "readonly") == 0) {
		_exit(readonly());
	}
	if (strcmp(mode, "fork") == 0) {
		_exit(forkshare());
	}
	_exit(coherence());
}
