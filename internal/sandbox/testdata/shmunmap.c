// shmunmap.c -- a SysV attachment lasts while any part of it is mapped, as
// Linux keeps it: unmapping all its parts, or mapping over all of it,
// detaches it; a part unmapped, mapped over or moved by mremap leaves the
// rest attached, which shmdt finds from the attach address and unmaps alone;
// and a removed segment goes with its last part.
#include "t.h"
#include <sys/mman.h>
#include <sys/shm.h>

static long page;

static long nattch(int id) {
    struct shmid_ds d = {0};
    shmctl(id, IPC_STAT, &d);
    return d.shm_nattch;
}

static char *hole(long n) { return mmap(0, n, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); }

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    page = sysconf(_SC_PAGESIZE);
    int id = shmget(IPC_PRIVATE, 4 * page, 0600);
    CHECK(id >= 0, "shmget");

    char *a = shmat(id, 0, 0);
    CHECK(a != (void *)-1 && nattch(id) == 1, "attach");
    CHECK(munmap(a + 2 * page, 2 * page) == 0 && nattch(id) == 1, "unmap the top half: %ld", nattch(id));
    CHECK(munmap(a, 2 * page) == 0 && nattch(id) == 0, "unmap the rest: %ld", nattch(id));
    CHECK(shmdt(a) == -1 && errno == EINVAL, "shmdt of nothing");

    a = shmat(id, 0, 0);
    a[page] = 's';
    char *f = mmap(a, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    CHECK(f == a && nattch(id) == 1, "map over the first page: %ld", nattch(id));
    f[0] = 'f';
    CHECK(a[page] == 's', "the rest still maps the segment");
    CHECK(shmdt(a) == 0 && nattch(id) == 0, "shmdt the rest: %ld", nattch(id));
    CHECK(f[0] == 'f' && munmap(f, page) == 0, "the mapping over it stays");

    a = shmat(id, 0, 0);
    CHECK(mmap(a, 4 * page, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == a && nattch(id) == 0,
          "map over all of it: %ld", nattch(id));
    munmap(a, 4 * page);

    a = shmat(id, 0, 0);
    a[0] = 'r';
    char *b = shmat(id, a, SHM_REMAP);
    CHECK(b == a && nattch(id) == 1 && b[0] == 'r', "SHM_REMAP over it: %ld", nattch(id));
    CHECK(shmdt(b) == 0 && nattch(id) == 0, "shmdt the remap: %ld", nattch(id));

    a = shmat(id, 0, 0);
    a[0] = 'm';
    char *h = hole(4 * page);
    char *m = mremap(a, 4 * page, 4 * page, MREMAP_MAYMOVE | MREMAP_FIXED, h);
    CHECK(m == h && m[0] == 'm' && nattch(id) == 1, "moved: %ld", nattch(id));
    CHECK(shmdt(m) == 0 && nattch(id) == 0, "shmdt where it moved: %ld", nattch(id));

    a = shmat(id, 0, 0);
    h = hole(page);
    m = mremap(a + 3 * page, page, page, MREMAP_MAYMOVE | MREMAP_FIXED, h);
    CHECK(m == h && nattch(id) > 0, "moved a part: %ld", nattch(id));
    CHECK(munmap(a, 3 * page) == 0 && nattch(id) == 1, "the moved part holds it: %ld", nattch(id));
    CHECK(munmap(m, page) == 0 && nattch(id) == 0, "unmap the moved part: %ld", nattch(id));
    shmctl(id, IPC_RMID, 0);

    id = shmget(IPC_PRIVATE, 2 * page, 0600);
    a = shmat(id, 0, 0);
    CHECK(shmctl(id, IPC_RMID, 0) == 0 && munmap(a, page) == 0 && nattch(id) == 1, "removed, half unmapped");
    struct shmid_ds d;
    CHECK(munmap(a + page, page) == 0 && shmctl(id, IPC_STAT, &d) == -1 && errno == EINVAL, "destroyed");
    DONE();
}
