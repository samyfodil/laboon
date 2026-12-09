// shmvma.c -- shm_nattch counts each mapping of an attachment, as Linux
// counts its VMAs (shm_open, shm_close): a partial munmap, a mapping over a
// part or an mprotect of a part splits one, which never merges back; mremap
// moves one or, with MREMAP_DONTUNMAP or no old size, copies it; a fork child
// has its parent's; and shmdt takes only those of the attachment that lie
// where the segment mapped from its address would have them.
// scripts/guests.sh links it for 4 KiB pages too, working in 16 KiB units
// (shmvma4k), which an arm64 macOS host runs in the VM: there a shared
// mapping keeps its place only on the host's 16 KiB pages.
#include "t.h"
#include <sys/mman.h>
#include <sys/shm.h>

static long page;
static int id;

static long nattch(void) {
    struct shmid_ds d = {0};
    shmctl(id, IPC_STAT, &d);
    return d.shm_nattch;
}

#ifndef UNIT
#define UNIT sysconf(_SC_PAGESIZE)
#endif

static char *hole(long n) {
    char *p = mmap(0, n + page, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char *a = (char *)(((unsigned long)p + page - 1) & -(unsigned long)page);
    if (a > p) munmap(p, a - p);
    munmap(a + n, p + n + page - (a + n));
    return a;
}

#define AT(n, what) CHECK(nattch() == (n), "%s: %ld", what, nattch())

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    page = UNIT;
    id = shmget(IPC_PRIVATE, 4 * page, 0600);

    char *a = shmat(id, 0, 0);
    AT(1, "attach");
    munmap(a + page, page);
    AT(2, "unmap a middle page");
    mprotect(a + 2 * page, page, PROT_READ);
    AT(3, "mprotect a page");
    pid_t c = fork();
    if (c == 0) _exit(nattch() == 6 ? 0 : 1);
    int st;
    waitpid(c, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "a fork child has its parent's");
    AT(3, "after the child");
    char *b = mremap(a + 3 * page, page, page, MREMAP_MAYMOVE | MREMAP_FIXED, hole(page));
    AT(3, "move the top page");
    mmap(a, page, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    AT(2, "map over the first page");
    CHECK(shmdt(a) == 0, "shmdt");
    AT(1, "shmdt leaves the moved page");
    CHECK(shmdt(b) == -1 && errno == EINVAL, "shmdt where the page moved");
    munmap(b, page);
    AT(0, "unmap the moved page");
    munmap(a, page);

    a = shmat(id, 0, 0);
    mprotect(a + page, page, PROT_READ);
    mprotect(a + page, page, PROT_READ | PROT_WRITE);
    AT(3, "mprotect back");
    mprotect(a, 4 * page, PROT_READ | PROT_WRITE);
    AT(3, "mprotect all to what it is");
    mprotect(a, 4 * page, PROT_READ);
    AT(3, "mprotect all");
    CHECK(shmdt(a) == 0, "shmdt");
    AT(0, "shmdt takes every part");

    a = shmat(id, 0, 0);
    munmap(a, page);
    AT(1, "unmap the first page");
    CHECK(shmdt(a) == 0, "shmdt from the attach address");
    AT(0, "shmdt");

    a = shmat(id, 0, 0);
    CHECK(mremap(a, 4 * page, 2 * page, 0) == a, "shrink");
    AT(1, "shrink in place");
    b = mremap(a, page, page, MREMAP_MAYMOVE | MREMAP_FIXED, hole(page));
    AT(2, "move the first page");
    CHECK(shmdt(a) == 0, "shmdt");
    AT(1, "shmdt leaves the moved first page");
    CHECK(shmdt(b) == 0, "shmdt where the first page moved");
    AT(0, "shmdt");

    a = shmat(id, 0, 0);
    b = mremap(a, 4 * page, 4 * page, MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP, hole(4 * page));
    CHECK(b != MAP_FAILED, "MREMAP_DONTUNMAP");
    AT(2, "MREMAP_DONTUNMAP copies it");
    char *x = mremap(a, 0, 2 * page, MREMAP_MAYMOVE);
    CHECK(x != MAP_FAILED, "mremap with no old size");
    AT(3, "mremap with no old size copies it");
    CHECK(shmdt(a) == 0 && shmdt(b) == 0 && shmdt(x) == 0, "shmdt each");
    AT(0, "shmdt each");

    a = shmat(id, hole(5 * page), SHM_REMAP);
    CHECK(shmat(id, a + page, SHM_REMAP) == a + page, "SHM_REMAP over a part");
    AT(2, "SHM_REMAP over the top of an attachment");
    CHECK(shmdt(a) == 0, "shmdt");
    AT(1, "shmdt leaves the other attachment");
    CHECK(shmdt(a + page) == 0, "shmdt the other");
    AT(0, "shmdt the other");
    shmctl(id, IPC_RMID, 0);
    DONE();
}
