// noexecprot.c -- a mapping of a file on a noexec mount may not be made
// executable: mprotect adding PROT_EXEC is EACCES, as Linux clears the
// mapping's VM_MAYEXEC at mmap. That stays with the mapping (a remount
// without noexec, mremap and fork keep it); a mapping made after the remount,
// or of a file elsewhere, and anonymous memory may be made executable.
#include "t.h"
#include <sched.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>

#define PG 65536

static int mk(const char *p) { return mkdir(p, 0755) == 0 || errno == EEXIST; }

// prot is 0 when mprotect gives [p, p+n) prot, else the errno.
static int prot(void *p, size_t n, int prot) { return mprotect(p, n, prot) == 0 ? 0 : errno; }

static void *map(int fd, int flags) { return mmap(0, PG, PROT_READ, flags, fd, 0); }

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(mk("/nx") && mount("none", "/nx", "tmpfs", MS_NOEXEC, 0) == 0, "noexec tmpfs");
    char page[PG];
    memset(page, 0xc3, sizeof page);
    writefile("/nx/f", "", 0644);
    int fd = open("/nx/f", O_RDWR);
    CHECK(fd >= 0 && write(fd, page, sizeof page) == sizeof page, "a file on it");

    void *priv = map(fd, MAP_PRIVATE), *shared = map(fd, MAP_SHARED);
    CHECK(priv != MAP_FAILED && shared != MAP_FAILED, "read-only mappings of it");
    CHECK(prot(priv, PG, PROT_READ | PROT_EXEC) == EACCES, "a private mapping refuses PROT_EXEC: %d", prot(priv, PG, PROT_READ | PROT_EXEC));
    CHECK(prot(shared, PG, PROT_READ | PROT_EXEC) == EACCES, "a shared one too");
    CHECK(prot((char *)priv + 16384, 16384, PROT_EXEC) == EACCES, "and a part of it");
    CHECK(prot(priv, PG, PROT_READ | PROT_WRITE) == 0 && prot(priv, PG, PROT_READ) == 0, "other protections are allowed");

    void *anon = mmap(0, PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(anon != MAP_FAILED && prot(anon, PG, PROT_READ | PROT_EXEC) == 0, "anonymous memory may be made executable");

    pid_t pid = fork();
    if (pid == 0) _exit(prot(priv, PG, PROT_READ | PROT_EXEC) == EACCES ? 0 : 1);
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0, "a fork child's copy refuses too");

    void *dst = mmap(0, PG, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    void *moved = mremap(priv, PG, PG, MREMAP_MAYMOVE | MREMAP_FIXED, dst);
    CHECK(moved == dst && prot(moved, PG, PROT_READ | PROT_EXEC) == EACCES, "a moved one too");

    CHECK(mount("none", "/nx", 0, MS_REMOUNT, 0) == 0, "remount without noexec");
    CHECK(prot(shared, PG, PROT_READ | PROT_EXEC) == EACCES, "a mapping keeps what its mount was");
    void *after = map(fd, MAP_PRIVATE);
    CHECK(after != MAP_FAILED && prot(after, PG, PROT_READ | PROT_EXEC) == 0, "a new mapping may: %d", prot(after, PG, PROT_READ | PROT_EXEC));
    DONE();
}
