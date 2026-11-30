// cwdswap: a name made relative to the working directory, or to a directory
// descriptor, is made in that directory, while another thread keeps
// exchanging it with a sibling (renameat2 RENAME_EXCHANGE). Runs below the
// directory given as argv[1] (default /tmp). Prints the first failed checks
// and "done fails=N".
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define N 1000
#define EXCHANGE 2

static int fails;
static atomic_int stop;
static atomic_long swaps;
static char pa[256], pb[256];

#define CHECK(c, ...)                                   \
	do {                                            \
		if (!(c)) {                             \
			if (fails++ < 5) {              \
				printf("FAIL %d: ", __LINE__); \
				printf(__VA_ARGS__);    \
				printf(" (errno %d)\n", errno); \
			}                               \
		}                                       \
	} while (0)

static void *swapper(void *arg) {
	(void)arg;
	while (!atomic_load(&stop)) {
		if (syscall(SYS_renameat2, AT_FDCWD, pa, AT_FDCWD, pb, EXCHANGE) == 0)
			atomic_fetch_add(&swaps, 1);
	}
	return 0;
}

int main(int argc, char **argv) {
	const char *base = argc > 1 ? argv[1] : "/tmp";
	char top[200];
	snprintf(top, sizeof top, "%s/cwdswap.%d", base, getpid());
	snprintf(pa, sizeof pa, "%s/a", top);
	snprintf(pb, sizeof pb, "%s/b", top);
	CHECK(mkdir(top, 0755) == 0, "mkdir %s", top);
	CHECK(mkdir(pa, 0755) == 0, "mkdir a");
	CHECK(mkdir(pb, 0755) == 0, "mkdir b");
	CHECK(chdir(pa) == 0, "chdir a");
	int dfd = open(".", O_RDONLY | O_DIRECTORY);
	CHECK(dfd >= 0, "open .");
	struct stat self;
	CHECK(fstat(dfd, &self) == 0, "fstat .");

	pthread_t th;
	CHECK(pthread_create(&th, 0, swapper, 0) == 0, "pthread_create");
	for (int i = 0; i < N; i++) {
		char n[32];
		snprintf(n, sizeof n, "./c%d", i);
		int fd = open(n, O_CREAT | O_EXCL | O_WRONLY, 0644);
		CHECK(fd >= 0, "create %s", n);
		if (fd >= 0)
			close(fd);
		snprintf(n, sizeof n, "d%d", i);
		fd = openat(dfd, n, O_CREAT | O_EXCL | O_WRONLY, 0644);
		CHECK(fd >= 0, "create at %s", n);
		if (fd >= 0)
			close(fd);
	}
	atomic_store(&stop, 1);
	pthread_join(th, 0);
	CHECK(atomic_load(&swaps) > 0, "no exchange happened");

	struct stat st;
	const char *other = stat(pa, &st) == 0 && st.st_ino == self.st_ino ? pb : pa;
	for (int i = 0; i < N; i++) {
		char n[32], o[300];
		snprintf(n, sizeof n, "c%d", i);
		CHECK(fstatat(AT_FDCWD, n, &st, 0) == 0, "%s not in the working directory", n);
		snprintf(o, sizeof o, "%s/%s", other, n);
		CHECK(stat(o, &st) != 0, "%s in the other directory", n);
		snprintf(n, sizeof n, "d%d", i);
		CHECK(fstatat(dfd, n, &st, 0) == 0, "%s not in the descriptor's directory", n);
		snprintf(o, sizeof o, "%s/%s", other, n);
		CHECK(stat(o, &st) != 0, "%s in the other directory", n);
	}
	printf("swaps>0 %d\ndone fails=%d\n", atomic_load(&swaps) > 0, fails);
	return fails != 0;
}
