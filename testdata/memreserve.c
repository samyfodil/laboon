// memreserve reserves address space without access, as V8 does around each
// WebAssembly memory, and opens parts of it for writing, under a 1 GiB memory
// cap (WithMaxMemory), which counts what the guest can write: the
// reservations take none of it, opening more than the cap fails with ENOMEM,
// and what was opened counts until it is unmapped, as Linux's commit
// accounting does.
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define GiB (1UL << 30)
#define MiB (1UL << 20)

static int fails;

static void check(const char *what, int ok) {
    if (!ok) {
        printf("FAIL %s (errno %d %s)\n", what, errno, strerror(errno));
        fails++;
    }
}

int main(void) {
    char *r[4];
    for (int i = 0; i < 4; i++) {
        r[i] = mmap(NULL, 16 * GiB, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        check("reserve 16 GiB", r[i] != MAP_FAILED);
    }
    if (fails) return 1;
    pid_t pid = fork();
    if (pid == 0) {
        char *s = mmap(NULL, 16 * GiB, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        _exit(s == MAP_FAILED ? 1 : 0);
    }
    int st = 0;
    check("fork", pid > 0 && waitpid(pid, &st, 0) == pid);
    check("child reserves 16 GiB", WIFEXITED(st) && WEXITSTATUS(st) == 0);
    errno = 0;
    check("open 2 GiB fails with ENOMEM", mprotect(r[0], 2 * GiB, PROT_READ | PROT_WRITE) != 0 && errno == ENOMEM);
    check("open 512 MiB", mprotect(r[0], 512 * MiB, PROT_READ | PROT_WRITE) == 0);
    memset(r[0], 1, 512 * MiB);
    errno = 0;
    check("open 768 MiB more fails with ENOMEM", mprotect(r[1], 768 * MiB, PROT_READ | PROT_WRITE) != 0 && errno == ENOMEM);
    errno = 0;
    check("map 768 MiB writable fails with ENOMEM",
          mmap(NULL, 768 * MiB, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED && errno == ENOMEM);
    // Closed, its pages kept, the 512 MiB still count, and count once open again.
    check("close 512 MiB", mprotect(r[0], 512 * MiB, PROT_NONE) == 0);
    errno = 0;
    check("open 768 MiB with 512 closed fails with ENOMEM", mprotect(r[1], 768 * MiB, PROT_READ | PROT_WRITE) != 0 && errno == ENOMEM);
    check("open the 512 MiB again", mprotect(r[0], 512 * MiB, PROT_READ | PROT_WRITE) == 0);
    check("its bytes kept", r[0][0] == 1 && r[0][512 * MiB - 1] == 1);
    check("unmap it", munmap(r[0], 512 * MiB) == 0);
    check("open 768 MiB", mprotect(r[1], 768 * MiB, PROT_READ | PROT_WRITE) == 0);
    memset(r[1], 2, 768 * MiB);
    if (fails == 0) printf("ALL OK\n");
    return fails != 0;
}
