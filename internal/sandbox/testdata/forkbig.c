// forkbig.c -- a fork carries a large process whole: thousands of mappings
// (each an entry of the tables the child takes over), SysV attachments, and
// aliases of shared memory made by mremap with no old size, which the child
// reads and writes through as its parent does, fork after fork.
#include "t.h"
#include <sys/mman.h>
#include <sys/shm.h>

#define NMAP 2000
#define NSHM 128
#define NALIAS 16
#define ROUNDS 4

static char *maps[NMAP], *shm[NSHM], *alias[NALIAS];

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    long page = sysconf(_SC_PAGESIZE);
    int fd = memfd_create("forkbig", 0);
    CHECK(fd >= 0 && ftruncate(fd, page) == 0, "memfd");
    for (int i = 0; i < NMAP; i++) {
        maps[i] = mmap(0, page, i & 1 ? PROT_READ : PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        CHECK(maps[i] != MAP_FAILED, "mmap %d", i);
        if (maps[i] == MAP_FAILED) DONE();
    }
    maps[0][0] = 'm';
    int id = shmget(IPC_PRIVATE, page, 0600);
    for (int i = 0; i < NSHM; i++) {
        shm[i] = shmat(id, 0, 0);
        CHECK(shm[i] != (void *)-1, "shmat %d", i);
        if (shm[i] == (void *)-1) DONE();
    }
    shm[0][1] = 's';
    char *s = mmap(0, page, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    for (int i = 0; i < NALIAS; i++) {
        alias[i] = mremap(s, 0, page, MREMAP_MAYMOVE);
        CHECK(alias[i] != MAP_FAILED, "alias %d", i);
        if (alias[i] == MAP_FAILED) DONE();
    }

    for (int r = 0; r < ROUNDS; r++) {
        s[0] = 0;
        pid_t c = fork();
        if (c == 0) {
            int ok = maps[NMAP - 1][0] == 'm' && shm[NSHM - 1][1] == 's';
            for (int i = 0; i < NALIAS; i++)
                ok = ok && alias[i][0] == 0;
            alias[r % NALIAS][0] = 'a' + r;
            _exit(ok ? 0 : 1);
        }
        CHECK(c > 0, "fork %d", r);
        int st = -1;
        CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0, "round %d: the child: %#x", r, st);
        CHECK(s[0] == 'a' + r, "round %d: the child's store through an alias: %d", r, s[0]);
    }
    shmctl(id, IPC_RMID, 0);
    DONE();
}
