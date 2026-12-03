// Under an 8 MiB disk cap, in its writable /tmp: fills a file until a write
// fails, frees it and fills again, holds an unlinked file open, creates empty
// files until that fails, and grows a sparse file; statfs of / reports the
// cap, and a tmpfs, bounded by its own size, draws on the same disk, as does
// a memfd. Prints what each step got.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/statfs.h>
#include <sys/wait.h>
#include <unistd.h>

static char buf[1 << 16];

static long fill(const char *p) {
	int fd = open(p, O_CREAT | O_WRONLY | O_TRUNC, 0644);
	long n = 0;
	ssize_t w = 0;
	while (n < (16 << 20) && (w = write(fd, buf, sizeof buf)) > 0) // bounded: never fill the host
		n += w;
	printf("%s: %ld KiB, then %s\n", p, n >> 10, w < 0 ? strerror(errno) : "stopped at 16 MiB");
	close(fd);
	return n;
}

enum { PLAIN, FORKED, PRIVATE, MOVED, OVER };
static const char *modes[] = {"", " forked", " private", " moved", " over"};

// mapped maps 4 MiB of a file (a memfd for NULL), then unlinks and closes it:
// its blocks stay charged while the mapping lasts, shared or private, moved
// by mremap, or (forked) in a child after this one unmaps it, and come back
// once the last mapping goes: unmapped, mapped over, or the child's as it
// exits.
static void mapped(const char *p, long a, int mode) {
	int fd = p ? open(p, O_CREAT | O_RDWR, 0644) : memfd_create("m", 0);
	for (int i = 0; i < 64; i++)
		write(fd, buf, sizeof buf);
	char *m = mmap(NULL, 4 << 20, PROT_READ | PROT_WRITE, mode == PRIVATE ? MAP_PRIVATE : MAP_SHARED, fd, 0);
	if (m == MAP_FAILED) {
		printf("mmap %s: %s\n", p ? p : "memfd", strerror(errno));
		return;
	}
	if (p)
		unlink(p);
	close(fd);
	if (mode == MOVED) {
		char *to = mmap(NULL, 4 << 20, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		m = mremap(m, 4 << 20, 4 << 20, MREMAP_MAYMOVE | MREMAP_FIXED, to);
		if (m == MAP_FAILED) {
			printf("mremap: %s\n", strerror(errno));
			return;
		}
	}
	int forked = mode == FORKED;
	int go[2] = {-1, -1};
	pid_t pid = -1;
	if (forked) {
		pipe(go);
		pid = fork();
		if (pid == 0) {
			char c;
			read(go[0], &c, 1);
			m[0] = 'y';
			_exit(0);
		}
		munmap(m, 4 << 20);
	}
	long c = fill("/tmp/c");
	unlink("/tmp/c");
	if (forked) {
		write(go[1], "x", 1);
		waitpid(pid, NULL, 0);
	} else if (mode == OVER) {
		mmap(m, 4 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
	} else
		munmap(m, 4 << 20);
	long d = fill("/tmp/d");
	unlink("/tmp/d");
	if (mode == OVER)
		munmap(m, 4 << 20);
	printf("%s%s mapped unlinked: %s, unmapped: %s\n", p ? p : "memfd", modes[mode],
	       c < a - (3 << 20) ? "less" : "not less", d == a ? "same" : "differs");
}

int main(void) {
	memset(buf, 'x', sizeof buf);
	long a = fill("/tmp/a");
	unlink("/tmp/a");
	long b = fill("/tmp/b");
	printf("refill %s\n", b == a ? "same" : "differs");
	unlink("/tmp/b");

	int held = open("/tmp/h", O_CREAT | O_WRONLY, 0644);
	for (int i = 0; i < 64; i++)
		write(held, buf, sizeof buf);
	unlink("/tmp/h");
	long c = fill("/tmp/c");
	printf("with 4 MiB held unlinked: %s\n", c < a - (3 << 20) ? "less" : "not less");
	unlink("/tmp/c");
	close(held);
	long d = fill("/tmp/d");
	printf("after closing it: %s\n", d == a ? "same" : "differs");
	unlink("/tmp/d");

	int files = 0;
	char p[64];
	for (; files < 5000; files++) {
		snprintf(p, sizeof p, "/tmp/e%d", files);
		int fd = open(p, O_CREAT | O_WRONLY, 0644);
		if (fd < 0)
			break;
		close(fd);
	}
	printf("empty files: %d, then %s\n", files, strerror(errno));
	for (int i = 0; i < files; i++) {
		snprintf(p, sizeof p, "/tmp/e%d", i);
		unlink(p);
	}

	int fd = open("/tmp/s", O_CREAT | O_RDWR, 0644);
	printf("ftruncate 1 TiB: %s\n", ftruncate(fd, 1LL << 40) ? strerror(errno) : "ok");
	close(fd);
	unlink("/tmp/s");

	struct statfs st;
	statfs("/", &st);
	printf("statfs /: bsize %ld blocks %llu\n", (long)st.f_bsize, (unsigned long long)st.f_blocks);

	if (mount("tmpfs", "/mnt", "tmpfs", 0, "size=16m") == 0) {
		int t = open("/tmp/t", O_CREAT | O_WRONLY, 0644);
		for (int i = 0; i < 64; i++)
			write(t, buf, sizeof buf);
		close(t);
		long m = fill("/mnt/m");
		printf("tmpfs shares the disk: %s\n", m < a - (3 << 20) ? "yes" : "no");
		unlink("/mnt/m");
		unlink("/tmp/t");
	} else
		printf("mount: %s\n", strerror(errno));

	int mfd = memfd_create("big", 0);
	long n = 0;
	ssize_t w = 0;
	while (n < (16 << 20) && (w = write(mfd, buf, sizeof buf)) > 0)
		n += w;
	printf("memfd: %s, then %s\n", n < (16 << 20) ? "bounded" : "unbounded", w < 0 ? strerror(errno) : "stopped");
	close(mfd);
	long r = fill("/tmp/r");
	printf("after closing them: %s\n", r == a ? "same" : "differs");
	unlink("/tmp/r");

	mapped("/tmp/m", a, PLAIN);
	mapped("/tmp/m", a, FORKED);
	mapped("/tmp/m", a, PRIVATE);
	mapped("/tmp/m", a, MOVED);
	mapped("/tmp/m", a, OVER);
	mapped("/mnt/m", a, PLAIN);
	mapped(NULL, a, PLAIN);
	return 0;
}
