#define _GNU_SOURCE
#include <stdio.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

// A container runtime fchowns the std streams it points at /dev/null and pipes.
// Those must succeed (as root on Linux), not fail resolving a path.
int main(void) {
	if (fchown(1, 0, 0) != 0) { perror("fchown pipe stdout"); /* stdout may be a pipe */ }
	int nul = open("/dev/null", O_RDWR);
	if (nul < 0) { perror("open /dev/null"); return 1; }
	if (fchown(nul, 0, 0) != 0) { perror("fchown /dev/null"); return 2; }
	int p[2];
	if (pipe(p) != 0) { perror("pipe"); return 3; }
	if (fchown(p[1], 0, 0) != 0) { perror("fchown pipe"); return 4; }
	int m = memfd_create("m", 0);
	if (m < 0) { perror("memfd_create"); return 5; }
	// A pipe or memfd has an owner too: another user may not chown it.
	if (setgid(1000) != 0 || setuid(1000) != 0) { perror("setuid"); return 6; }
	if (fchown(p[1], 1000, -1) == 0) { printf("fchown root's pipe as 1000 succeeded\n"); return 7; }
	if (fchown(m, -1, 1000) == 0) { printf("fchown root's memfd as 1000 succeeded\n"); return 8; }
	int q[2];
	if (pipe(q) != 0) { perror("pipe as 1000"); return 9; }
	if (fchown(q[0], 1000, 1000) != 0) { perror("fchown own pipe"); return 10; }
	printf("FCHOWN-OK\n");
	return 0;
}
