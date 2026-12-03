// mapsname: /proc/self/maps names what Linux names. The program's own
// segments show its path, with its code executable; a file mapped from an
// offset shows the file and that offset; the heap brk grows shows as [heap];
// anonymous memory shows no name.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static int fails;
#define CHECK(c)                                                    \
	do {                                                        \
		if (!(c)) {                                         \
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
			fails++;                                            \
		}                                                   \
	} while (0)

static char maps[1 << 16];

static void readMaps(void) {
	int fd = open("/proc/self/maps", O_RDONLY);
	size_t n = 0;
	ssize_t r;
	while (fd >= 0 && n < sizeof maps - 1 && (r = read(fd, maps + n, sizeof maps - 1 - n)) > 0)
		n += r;
	maps[n] = 0;
	if (fd >= 0)
		close(fd);
}

// line is the maps line of the mapping holding p, or NULL.
static char *line(const void *p, char *out, size_t cap) {
	unsigned long a = (unsigned long)p;
	for (char *l = maps; *l;) {
		char *e = strchr(l, '\n');
		size_t len = e ? (size_t)(e - l) : strlen(l);
		unsigned long lo, hi;
		if (sscanf(l, "%lx-%lx", &lo, &hi) == 2 && lo <= a && a < hi) {
			snprintf(out, cap, "%.*s", (int)len, l);
			return out;
		}
		l += len + (e != NULL);
	}
	return NULL;
}

// named reports whether l ends with name.
static int named(const char *l, const char *name) {
	size_t a = strlen(l), b = strlen(name);
	return a >= b && strcmp(l + a - b, name) == 0 && (a == b || l[a - b - 1] == ' ');
}

int main(void) {
	long pg = sysconf(_SC_PAGESIZE);
	char exe[256], l[512], want[64];
	ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
	CHECK(n > 0);
	exe[n > 0 ? n : 0] = 0;

	const char *path = "/tmp/mapsname.dat";
	int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
	CHECK(fd >= 0 && ftruncate(fd, 4 * pg) == 0);
	char *fm = mmap(0, 2 * pg, PROT_READ, MAP_PRIVATE, fd, 2 * pg);
	CHECK(fm != MAP_FAILED);
	char *am = mmap(0, 3 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(am != MAP_FAILED);
	am[0] = 1;
	char *brk0 = sbrk(0);
	CHECK(sbrk(16 * pg) == brk0);
	brk0[0] = 1;
	readMaps();

	CHECK(line((void *)main, l, sizeof l) && named(l, exe) && strstr(l, " r-x") != NULL);
	if (!line((void *)main, l, sizeof l) || !named(l, exe))
		printf("main: %s (want %s)\n", line((void *)main, l, sizeof l) ? l : "none", exe);

	snprintf(want, sizeof want, " %08lx ", 2 * pg);
	CHECK(line(fm, l, sizeof l) && named(l, path) && strstr(l, want) != NULL);
	if (!line(fm, l, sizeof l) || !named(l, path))
		printf("file: %s\n", line(fm, l, sizeof l) ? l : "none");

	CHECK(line(brk0, l, sizeof l) && named(l, "[heap]"));
	if (!line(brk0, l, sizeof l) || !named(l, "[heap]"))
		printf("heap: %s\n", line(brk0, l, sizeof l) ? l : "none");

	CHECK(line(am, l, sizeof l) && l[strlen(l) - 1] == ' ');
	if (!line(am, l, sizeof l) || l[strlen(l) - 1] != ' ')
		printf("anon: %s\n", line(am, l, sizeof l) ? l : "none");

	munmap(fm, 2 * pg);
	munmap(am, 3 * pg);
	close(fd);
	unlink(path);
	printf("mapsname fails=%d\n", fails);
	return fails != 0;
}
