// redzone: a first touch of a page of a non-host file's mapping (shared or
// private, a load or a store) keeps what the code holds below its stack
// pointer, the x86-64 red zone, as Linux does (issue #163).
// Usage: redzone: maps /data/f and prints REDZONE-OK.
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>

#if defined(__x86_64__)
// rz_probe fills the 128 bytes below its sp, touches *p (a store if store),
// and returns what of them changed.
uint64_t rz_probe(volatile char *p, int store);
__asm__(".text\n"
        ".globl rz_probe\n"
        "rz_probe:\n"
        "  mov %rdi, %r9\n"
        "  lea -128(%rsp), %rdi\n"
        "  mov $16, %ecx\n"
        "  movabs $0x5a5a5a5a5a5a5a00, %rax\n"
        "1:\n"
        "  mov %rax, (%rdi)\n"
        "  add $8, %rdi\n"
        "  inc %rax\n"
        "  dec %ecx\n"
        "  jnz 1b\n"
        "  test %esi, %esi\n"
        "  jz 2f\n"
        "  movb $0x77, (%r9)\n"
        "  jmp 3f\n"
        "2:\n"
        "  movb (%r9), %r10b\n"
        "3:\n"
        "  lea -128(%rsp), %rdi\n"
        "  mov $16, %ecx\n"
        "  movabs $0x5a5a5a5a5a5a5a00, %rax\n"
        "  xor %edx, %edx\n"
        "4:\n"
        "  mov (%rdi), %r8\n"
        "  xor %rax, %r8\n"
        "  or %r8, %rdx\n"
        "  add $8, %rdi\n"
        "  inc %rax\n"
        "  dec %ecx\n"
        "  jnz 4b\n"
        "  mov %rdx, %rax\n"
        "  ret\n");
#else
static uint64_t rz_probe(volatile char *p, int store) {
    if (store)
        *p = 0x77;
    else
        (void)*p;
    return 0;
}
#endif

int main(void) {
    int fd = open("/data/f", O_RDWR);
    if (fd < 0) {
        perror("open");
        return 1;
    }
    long pg = sysconf(_SC_PAGESIZE);
    int bad = 0;
    for (int shared = 0; shared < 2; shared++) {
        char *m = mmap(0, 16 * pg, PROT_READ | PROT_WRITE, shared ? MAP_SHARED : MAP_PRIVATE, fd, 0);
        if (m == MAP_FAILED) {
            perror("mmap");
            return 1;
        }
        for (int i = 0; i < 16; i++) {
            uint64_t d = rz_probe(m + i * pg + 100, i & 1);
            if (d) {
                printf("%s page %d (%s): red zone changed %#llx\n", shared ? "shared" : "private", i,
                       i & 1 ? "store" : "load", (unsigned long long)d);
                bad = 1;
            }
        }
        munmap(m, 16 * pg);
    }
    if (bad)
        return 1;
    puts("REDZONE-OK");
    return 0;
}
