// mmaphint maps with address hints spread over the low 1 TiB and beyond, at
// the sizes V8 asks for, as V8 hints its reservations at random: a hint is
// only advice, so every mapping succeeds wherever it lands, as on Linux.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

int main(void) {
    static const size_t sizes[] = {256 << 10, 1 << 20, 64 << 20, (size_t)8 << 30};
    int fails = 0, n = 0;
    for (uint64_t hint = 1 << 16; hint < ((uint64_t)1 << 42); hint = hint * 5 / 4 + (1 << 20)) {
        for (int s = 0; s < 4; s++) {
            uint64_t h = hint & ~(uint64_t)0xffff;
            void *p = mmap((void *)h, sizes[s], PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
            n++;
            if (p == MAP_FAILED) {
                if (fails++ < 8) printf("FAIL hint %#llx size %#zx: %s\n", (unsigned long long)h, sizes[s], strerror(errno));
                continue;
            }
            munmap(p, sizes[s]);
        }
    }
    printf("mmaphint %d maps, %d failed\n", n, fails);
    return fails != 0;
}
