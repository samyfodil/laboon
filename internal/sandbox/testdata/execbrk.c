// execbrk: an image exec'd in place does not carry the old image's break in
// what it has mapped (issue #168). The first image grows its break and execs
// itself; the new one, before any brk of its own, maps a page under the
// run's memory cap and prints "execbrk ok", or the error.
// libc: musl
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc > 1) {
        long p = syscall(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p < 0) {
            printf("execbrk mmap: %s\n", strerror(errno));
            return 1;
        }
        puts("execbrk ok");
        return 0;
    }
    long cur = syscall(SYS_brk, 0);
    long end = syscall(SYS_brk, cur + (1 << 20));
    if (end != cur + (1 << 20)) {
        puts("execbrk: brk did not grow");
        return 1;
    }
    memset((void *)cur, 1, 1 << 20);
    char *args[] = {argv[0], "child", 0};
    execv(argv[0], args);
    perror("execv");
    return 1;
}
