// vmasplit.c -- mlock, munlock, mlock2, mlockall and the madvise advice that
// change a mapping's flags split a mapping where they cover part of it and
// merge it back once its parts agree again, as Linux's VMAs do (mlock_fixup,
// madvise_update_vma): /proc/self/maps and smaps show the parts, smaps their
// VmFlags (lo lf dc dd wf hg nh mg sr rr) and Locked, /proc/self/status
// VmLck. A fork child has no MADV_DONTFORK range and reads MADV_WIPEONFORK
// memory as zero, and no lock; mlock counts against RLIMIT_MEMLOCK as
// can_do_mlock and do_mlock do; mlockall(MCL_FUTURE) locks later mappings.
#include "t.h"
#include <linux/capability.h>
#include <sys/mman.h>
#include <sys/resource.h>

#ifndef MADV_WIPEONFORK
#define MADV_WIPEONFORK 18
#define MADV_KEEPONFORK 19
#endif
#ifndef MLOCK_ONFAULT
#define MLOCK_ONFAULT 1
#endif
#ifndef MCL_ONFAULT
#define MCL_ONFAULT 4
#endif

static long page;

struct vma {
    unsigned long lo, hi;
    long locked;
    char flags[256];
};

// slurp reads path whole into a static buffer, mapping nothing (a stdio
// buffer would be a new, locked mapping under mlockall(MCL_FUTURE)).
static char *slurp(const char *path) {
    static char buf[1 << 20];
    int fd = open(path, O_RDONLY);
    size_t n = 0;
    ssize_t r;
    while (fd >= 0 && n < sizeof buf - 1 && (r = read(fd, buf + n, sizeof buf - 1 - n)) > 0) n += r;
    if (fd >= 0) close(fd);
    buf[n] = 0;
    return buf;
}

// vmaAt finds the smaps entry holding p.
static int vmaAt(void *p, struct vma *v) {
    char *save, *line;
    int in = 0, found = 0;
    unsigned long a = (unsigned long)p;
    for (line = strtok_r(slurp("/proc/self/smaps"), "\n", &save); line; line = strtok_r(0, "\n", &save)) {
        unsigned long lo, hi;
        char perm[8];
        if (sscanf(line, "%lx-%lx %7s", &lo, &hi, perm) == 3 && strlen(perm) == 4) {
            if (in) break;
            in = lo <= a && a < hi;
            if (in) {
                v->lo = lo, v->hi = hi, v->locked = -1, v->flags[0] = 0;
                found = 1;
            }
            continue;
        }
        if (!in) continue;
        sscanf(line, "Locked: %ld kB", &v->locked);
        if (!strncmp(line, "VmFlags:", 8)) snprintf(v->flags, sizeof v->flags, " %s ", line + 8);
    }
    return found;
}

static int has(struct vma *v, const char *flag) {
    char w[8];
    snprintf(w, sizeof w, " %s ", flag);
    return strstr(v->flags, w) != NULL;
}

static long vmlck(void) {
    char *save, *line;
    long kb = -1;
    for (line = strtok_r(slurp("/proc/self/status"), "\n", &save); line; line = strtok_r(0, "\n", &save))
        sscanf(line, "VmLck: %ld kB", &kb);
    return kb;
}

// region maps n read-write pages, touched, between inaccessible guards so
// that it merges with nothing around it.
static char *region(long n) {
    char *g = mmap(0, (n + 2) * page, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g == MAP_FAILED) return 0;
    char *a = g + page;
    mprotect(a, n * page, PROT_READ | PROT_WRITE);
    memset(a, 1, n * page);
    return a;
}

// span checks that p lies in a mapping [lo, hi) which has flag or not.
#define SPAN(p, l, h, flag, on, what)                                                                      \
    do {                                                                                                   \
        struct vma v_;                                                                                     \
        int ok_ = vmaAt(p, &v_);                                                                           \
        CHECK(ok_ && v_.lo == (unsigned long)(l) && v_.hi == (unsigned long)(h) && has(&v_, flag) == (on), \
              "%s: [%lx,%lx) want [%lx,%lx) %s%s, flags%s", what, ok_ ? v_.lo : 0, ok_ ? v_.hi : 0,       \
              (unsigned long)(l), (unsigned long)(h), (on) ? "" : "no ", flag, ok_ ? v_.flags : " -");     \
    } while (0)

static void advice(int on, int off, const char *flag) {
    char *a = region(4);
    char what[64];
    snprintf(what, sizeof what, "madvise %s", flag);
    CHECK(madvise(a + page, page, on) == 0, "%s", what);
    SPAN(a, a, a + page, flag, 0, what);
    SPAN(a + page, a + page, a + 2 * page, flag, 1, what);
    SPAN(a + 2 * page, a + 2 * page, a + 4 * page, flag, 0, what);
    CHECK(madvise(a + page, page, on) == 0, "%s again", what);
    SPAN(a + page, a + page, a + 2 * page, flag, 1, what);
    if (off >= 0) {
        CHECK(madvise(a + page, page, off) == 0, "%s off", what);
        SPAN(a + 2 * page, a, a + 4 * page, flag, 0, "merged back");
    }
    munmap(a - page, 6 * page);
}

static void advices(void) {
    advice(MADV_DONTFORK, MADV_DOFORK, "dc");
    advice(MADV_DONTDUMP, MADV_DODUMP, "dd");
    advice(MADV_WIPEONFORK, MADV_KEEPONFORK, "wf");
    advice(MADV_HUGEPAGE, -1, "hg");
    advice(MADV_NOHUGEPAGE, -1, "nh");
    advice(MADV_MERGEABLE, MADV_UNMERGEABLE, "mg");
    advice(MADV_SEQUENTIAL, MADV_NORMAL, "sr");
    advice(MADV_RANDOM, MADV_NORMAL, "rr");

    char *a = region(4);
    CHECK(madvise(a + page, page, MADV_HUGEPAGE) == 0, "hugepage");
    CHECK(madvise(a + page, page, MADV_NOHUGEPAGE) == 0, "nohugepage");
    SPAN(a + page, a + page, a + 2 * page, "nh", 1, "nohugepage after hugepage");
    SPAN(a + page, a + page, a + 2 * page, "hg", 0, "nohugepage clears hugepage");
    CHECK(madvise(a + page, page, MADV_SEQUENTIAL) == 0, "sequential");
    CHECK(madvise(a + page, page, MADV_RANDOM) == 0, "random");
    SPAN(a + page, a + page, a + 2 * page, "sr", 0, "random clears sequential");

    // A range with a hole: the mapped parts on both sides take the advice,
    // and the call fails ENOMEM.
    munmap(a + page, page);
    errno = 0;
    CHECK(madvise(a, 3 * page, MADV_DONTDUMP) == -1 && errno == ENOMEM, "advice over a hole");
    SPAN(a, a, a + page, "dd", 1, "advice before a hole");
    SPAN(a + 2 * page, a + 2 * page, a + 3 * page, "dd", 1, "advice after a hole");
    SPAN(a + 3 * page, a + 3 * page, a + 4 * page, "dd", 0, "past the advice");
    errno = 0;
    CHECK(madvise(a + 1, page, MADV_DONTDUMP) == -1 && errno == EINVAL, "unaligned advice");
    munmap(a - page, 6 * page);

    // WIPEONFORK takes private anonymous memory only.
    char *s = mmap(0, page, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    errno = 0;
    CHECK(madvise(s, page, MADV_WIPEONFORK) == -1 && errno == EINVAL, "wipeonfork of shared memory");
    munmap(s, page);
    int fd = open("/proc/self/exe", O_RDONLY);
    char *f = mmap(0, page, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    errno = 0;
    CHECK(f != MAP_FAILED && madvise(f, page, MADV_WIPEONFORK) == -1 && errno == EINVAL, "wipeonfork of a file");
    munmap(f, page);
}

static void forks(void) {
    char *d = region(2), *w = region(2), *l = region(2);
    d[0] = 'x', d[page] = 'x', w[0] = 'y', w[page] = 'y';
    CHECK(madvise(d + page, page, MADV_DONTFORK) == 0, "dontfork");
    CHECK(madvise(w, page, MADV_WIPEONFORK) == 0, "wipeonfork");
    CHECK(mlock(l, page) == 0, "mlock");
    pid_t c = fork();
    if (c == 0) {
        unsigned char vec;
        int bad = 0;
        struct vma v;
        if (d[0] != 'x') bad |= 1;
        if (mincore(d + page, page, &vec) != -1 || errno != ENOMEM) bad |= 2;
        if (vmaAt(d + page, &v) && v.lo <= (unsigned long)d + page && (unsigned long)d + page < v.hi) bad |= 4;
        if (w[0] != 0 || w[page] != 'y') bad |= 8;
        if (!vmaAt(w, &v) || !has(&v, "wf")) bad |= 16;
        if (vmlck() != 0 || !vmaAt(l, &v) || has(&v, "lo")) bad |= 32;
        if (mmap(d + page, page, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0) != d + page) bad |= 64;
        _exit(bad);
    }
    int st;
    waitpid(c, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "fork child: %d", WEXITSTATUS(st));
    CHECK(d[page] == 'x' && w[0] == 'y', "the parent keeps its memory");
    munlock(l, page);
    munmap(d - page, 4 * page);
    munmap(w - page, 4 * page);
    munmap(l - page, 4 * page);
}

static void setlimit(long pages) {
    struct rlimit r;
    prlimit(0, RLIMIT_MEMLOCK, 0, &r);
    r.rlim_cur = pages < 0 ? r.rlim_max : pages * page;
    CHECK(prlimit(0, RLIMIT_MEMLOCK, &r, 0) == 0, "prlimit");
}

static void locks(void) {
    setlimit(16);
    char *l = region(8);
    long kb = page / 1024;
    CHECK(mlock(l + 2 * page, 2 * page) == 0, "mlock");
    SPAN(l, l, l + 2 * page, "lo", 0, "below the lock");
    SPAN(l + 2 * page, l + 2 * page, l + 4 * page, "lo", 1, "locked");
    SPAN(l + 4 * page, l + 4 * page, l + 8 * page, "lo", 0, "above the lock");
    struct vma v;
    vmaAt(l + 2 * page, &v);
    CHECK(v.locked == 2 * kb, "Locked: %ld", v.locked);
    vmaAt(l, &v);
    CHECK(v.locked == 0, "Locked below: %ld", v.locked);
    CHECK(vmlck() == 2 * kb, "VmLck %ld", vmlck());
    CHECK(mlock2(l + 4 * page, page, MLOCK_ONFAULT) == 0, "mlock2 onfault");
    SPAN(l + 4 * page, l + 4 * page, l + 5 * page, "lf", 1, "lock on fault");
    SPAN(l + 4 * page, l + 4 * page, l + 5 * page, "lo", 1, "lock on fault locks");
    SPAN(l + 2 * page, l + 2 * page, l + 4 * page, "lf", 0, "locked now");
    CHECK(vmlck() == 3 * kb, "VmLck %ld", vmlck());
    CHECK(mlock(l + 2 * page, page) == 0, "mlock again");
    CHECK(vmlck() == 3 * kb, "VmLck relocked %ld", vmlck());
    errno = 0;
    CHECK(mlock2(l, page, 2) == -1 && errno == EINVAL, "mlock2 bad flags");
    CHECK(munlock(l + 2 * page, 3 * page) == 0, "munlock");
    SPAN(l, l, l + 8 * page, "lo", 0, "merged back");
    CHECK(vmlck() == 0, "VmLck %ld", vmlck());

    // An unaligned start locks the page it falls in.
    CHECK(mlock(l + page + 1, 1) == 0, "unaligned mlock");
    SPAN(l + page, l + page, l + 2 * page, "lo", 1, "unaligned");
    CHECK(munlock(l + page + 1, 1) == 0, "unaligned munlock");
    CHECK(vmlck() == 0, "VmLck %ld", vmlck());

    // Holes: none locked from a start in one, the part before a later one.
    munmap(l + 4 * page, page);
    errno = 0;
    CHECK(mlock(l + 4 * page, 2 * page) == -1 && errno == ENOMEM, "mlock from a hole");
    CHECK(vmlck() == 0, "VmLck %ld", vmlck());
    errno = 0;
    CHECK(mlock(l + 2 * page, 4 * page) == -1 && errno == ENOMEM, "mlock over a hole");
    SPAN(l + 2 * page, l + 2 * page, l + 4 * page, "lo", 1, "before the hole");
    SPAN(l + 5 * page, l + 5 * page, l + 8 * page, "lo", 0, "after the hole");
    CHECK(vmlck() == 2 * kb, "VmLck %ld", vmlck());
    errno = 0;
    CHECK(munlock(l, 8 * page) == -1 && errno == ENOMEM, "munlock over a hole");
    CHECK(vmlck() == 0, "VmLck %ld", vmlck());
    munmap(l - page, 10 * page);

    // RLIMIT_MEMLOCK: what is locked already, in the range or not, counts.
    char *b = region(32);
    errno = 0;
    CHECK(mlock(b, 32 * page) == -1 && errno == ENOMEM, "mlock past the limit");
    CHECK(vmlck() == 0, "VmLck %ld", vmlck());
    CHECK(mlock(b, 10 * page) == 0, "mlock 10");
    errno = 0;
    CHECK(mlock(b + 10 * page, 10 * page) == -1 && errno == ENOMEM, "mlock 10 more");
    CHECK(mlock(b + 5 * page, 10 * page) == 0, "mlock 10 overlapping");
    CHECK(vmlck() == 15 * kb, "VmLck %ld", vmlck());
    errno = 0;
    CHECK(mmap(0, 2 * page, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_LOCKED, -1, 0) == MAP_FAILED && errno == EAGAIN,
          "MAP_LOCKED past the limit");
    char *m = mmap(0, page, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_LOCKED, -1, 0);
    CHECK(m != MAP_FAILED, "MAP_LOCKED");
    if (m != MAP_FAILED) {
        CHECK(vmaAt(m, &v) && has(&v, "lo"), "MAP_LOCKED locks:%s", v.flags);
        CHECK(vmlck() == 16 * kb, "VmLck %ld", vmlck());
        munmap(m, page);
        CHECK(vmlck() == 15 * kb, "VmLck after munmap %ld", vmlck());
    }
    munmap(b + 14 * page, page);
    CHECK(vmlck() == 14 * kb, "VmLck after a partial munmap %ld", vmlck());
    CHECK(munlock(b, 14 * page) == 0, "munlock");
    CHECK(vmlck() == 0, "VmLck %ld", vmlck());

    // No limit: only CAP_IPC_LOCK may lock (can_do_mlock); munlock may.
    setlimit(0);
    errno = 0;
    CHECK(mlock(b, page) == -1 && errno == EPERM, "mlock with no limit");
    errno = 0;
    CHECK(mlockall(MCL_FUTURE) == -1 && errno == EPERM, "mlockall with no limit");
    CHECK(munlock(b, page) == 0, "munlock with no limit");
    munmap(b - page, 34 * page);
}

static void lockall(void) {
    setlimit(16);
    char *old = region(2);
    CHECK(mlockall(MCL_FUTURE | MCL_ONFAULT) == 0, "mlockall future");
    char *n = mmap(0, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    struct vma v;
    CHECK(vmaAt(n, &v) && has(&v, "lo") && has(&v, "lf"), "a later mapping is locked:%s", v.flags);
    CHECK(vmaAt(old, &v) && !has(&v, "lo"), "an earlier one is not:%s", v.flags);
    CHECK(vmlck() == 2 * page / 1024, "VmLck %ld", vmlck());
    pid_t c = fork();
    if (c == 0) {
        char *k = mmap(0, page, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        _exit(vmlck() == 0 && vmaAt(k, &v) && !has(&v, "lo") ? 0 : 1);
    }
    int st;
    waitpid(c, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "a fork child locks nothing");
    errno = 0;
    CHECK(mmap(0, 16 * page, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED && errno == EAGAIN,
          "a later mapping past the limit");
    CHECK(munlockall() == 0, "munlockall");
    CHECK(vmaAt(n, &v) && !has(&v, "lo"), "munlockall unlocks:%s", v.flags);
    CHECK(vmlck() == 0, "VmLck %ld", vmlck());
    char *k = mmap(0, page, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(vmaAt(k, &v) && !has(&v, "lo"), "nor locks later:%s", v.flags);
    munmap(k, page);

    munmap(n, 2 * page);
    munmap(old - page, 4 * page);
}

// current locks every mapping there is but the vDSO. MCL_CURRENT asks all
// a process has mapped to fit RLIMIT_MEMLOCK: raised where it may be (a
// process of laboon's maps its stack whole), else at its hard limit.
static void current(void) {
    char *old = region(2);
    struct vma v;
    struct rlimit r = {256 << 20, 256 << 20};
    if (prlimit(0, RLIMIT_MEMLOCK, &r, 0) != 0) setlimit(-1);
    CHECK(mlockall(MCL_CURRENT) == 0, "mlockall current");
    CHECK(vmaAt(old, &v) && has(&v, "lo") && !has(&v, "lf"), "locks what is mapped:%s", v.flags);
    CHECK(vmlck() > 0, "VmLck %ld", vmlck());
    FILE *f = fopen("/proc/self/maps", "r");
    char line[512];
    while (f && fgets(line, sizeof line, f)) {
        unsigned long lo;
        if (strstr(line, "[vdso]") && sscanf(line, "%lx", &lo) == 1)
            CHECK(vmaAt((void *)lo, &v) && !has(&v, "lo"), "the vdso is not locked:%s", v.flags);
    }
    if (f) fclose(f);
    CHECK(munlockall() == 0, "munlockall");
    CHECK(vmaAt(old, &v) && !has(&v, "lo"), "unlocked:%s", v.flags);
    CHECK(vmlck() == 0, "VmLck %ld", vmlck());
    munmap(old - page, 4 * page);
}

// dropLock gives up CAP_IPC_LOCK, which lifts RLIMIT_MEMLOCK.
static void dropLock(void) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2];
    if (syscall(SYS_capget, &h, d) != 0) return;
    d[0].effective &= ~(1u << CAP_IPC_LOCK);
    d[0].permitted &= ~(1u << CAP_IPC_LOCK);
    d[0].inheritable &= ~(1u << CAP_IPC_LOCK);
    CHECK(syscall(SYS_capset, &h, d) == 0, "capset");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    page = sysconf(_SC_PAGESIZE);
    dropLock();
    advices();
    forks();
    locks();
    lockall();
    current();
    DONE();
}
