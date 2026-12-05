// mmapareas: a free hint is honoured however many mappings already sit at
// hints of their own (V8 puts each heap page at a random one), a mapping no
// earlier placement has room for still goes wherever the address space has
// room, as V8's 10 GiB WebAssembly memory reservation does, and mapping and
// unmapping at hint after hint keeps working.
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

#define GB (1UL << 30)
#define HINTS 200
#define CHURN 10000

static void *none(uintptr_t hint, size_t n) {
	return mmap((void *)hint, n, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
}

int main(void) {
	const uintptr_t base = 1UL << 44;
	int at = 0;
	for (int i = 0; i < HINTS; i++) {
		void *p = none(base + i * GB, 1 << 16);
		CHECK(p != MAP_FAILED, "hinted mapping %d failed", i);
		at += p == (void *)(base + i * GB);
	}
	CHECK(at == HINTS, "%d of %d free hints honoured", at, HINTS);

	size_t big = 2048 * GB;
	void *p = none(0, big);
	CHECK(p != MAP_FAILED, "a %zu GiB reservation failed", big / GB);
	if (p != MAP_FAILED)
		CHECK(munmap(p, big) == 0, "munmap of the reservation");

	const uintptr_t churn = base + 512 * GB;
	int moved = 0;
	for (int i = 0; i < CHURN; i++) {
		uintptr_t h = churn + (uintptr_t)i * (1 << 20);
		char *q = mmap((void *)h, 1 << 16, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (q == MAP_FAILED) {
			CHECK(0, "churn mapping %d failed", i);
			break;
		}
		moved += q != (char *)h;
		q[0] = 1;
		CHECK(munmap(q, 1 << 16) == 0, "churn munmap %d", i);
	}
	CHECK(moved == 0, "%d of %d churn hints not honoured", moved, CHURN);

	for (int i = 0; i < HINTS; i++)
		munmap((void *)(base + i * GB), 1 << 16);
	printf("mmapareas fails=%d\n", fails);
	return fails != 0;
}
