// pivotroot.c -- pivot_root(2) as Linux has it: the new root's mount becomes
// the root and the old root's mount is moved to put_old, a real mount that a
// propagation change, a detaching umount and the removal of its directory act
// on, as containers/storage and runc use it; and its EINVAL, EBUSY and ENOTDIR
// cases.
#include "t.h"
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>

#define R "/pr"

static int mk(const char *p) { return mkdir(p, 0755) == 0 || errno == EEXIST; }

static int touch(const char *p) {
    int fd = open(p, O_CREAT | O_WRONLY, 0644);
    if (fd < 0) return 0;
    close(fd);
    return 1;
}

static int exists(const char *p) {
    struct stat st;
    return stat(p, &st) == 0;
}

static int pivot(const char *n, const char *o) { return syscall(SYS_pivot_root, n, o); }

static int fails_with(int r, int e) { return r == -1 && errno == e; }

// mounted counts the mountinfo lines whose mount point is mp, or, prefix set,
// starts with mp.
static int mounted(const char *mp, int prefix) {
    FILE *f = fopen("/proc/self/mountinfo", "r");
    if (!f) return -1;
    char line[1024];
    int n = 0;
    while (fgets(line, sizeof line, f)) {
        char p[512];
        if (sscanf(line, "%*d %*d %*s %*s %511s", p) != 1) continue;
        if (prefix ? strncmp(p, mp, strlen(mp)) == 0 : strcmp(p, mp) == 0) n++;
    }
    fclose(f);
    return n;
}

static void dump(void) {
    FILE *f = fopen("/proc/self/mountinfo", "r");
    char line[1024];
    while (f && fgets(line, sizeof line, f)) printf("  %s", line);
    if (f) fclose(f);
}

static int private_ns(void) {
    return unshare(CLONE_NEWNS) == 0 && mount("", "/", 0, MS_REC | MS_PRIVATE, 0) == 0;
}

static int bind_self(const char *p) { return mk(p) && mount(p, p, 0, MS_BIND | MS_REC, 0) == 0; }

static void errors(void) {
    CHECK(private_ns(), "private namespace");
    CHECK(mk(R "/e") && mk(R "/e/new") && mk(R "/e/new/old") && touch(R "/e/file"), "dirs");
    CHECK(fails_with(pivot(R "/e/new", R "/e/new/old"), EBUSY), "a new root on the root mount is EBUSY");
    CHECK(fails_with(pivot("/", R "/e"), EBUSY), "the root itself is EBUSY");
    CHECK(fails_with(pivot(R "/e/file", R "/e/new/old"), ENOTDIR), "a file new root is ENOTDIR");
    CHECK(mk(R "/e/t") && mount("none", R "/e/t", "tmpfs", 0, 0) == 0 && mk(R "/e/t/sub") && mk(R "/e/t/sub/old"), "tmpfs");
    CHECK(fails_with(pivot(R "/e/t/sub", R "/e/t/sub/old"), EINVAL), "a new root that is not a mount point is EINVAL");
    CHECK(bind_self(R "/e/new"), "bind the new root on itself");
    CHECK(fails_with(pivot(R "/e/new", R "/e/t/sub"), EINVAL), "put_old not under the new root is EINVAL");
    CHECK(fails_with(pivot(R "/e/new", R "/e/elsewhere"), ENOENT), "a missing put_old is ENOENT");
    CHECK(fails_with(pivot(R "/e/new", R "/e/new/old/x"), ENOENT), "a missing put_old under it is ENOENT");
    CHECK(fails_with(pivot(R "/e/new", R "/e/file"), ENOTDIR), "a file put_old is ENOTDIR");
    CHECK(mount("", R "/e/new", 0, MS_SHARED, 0) == 0, "new root shared");
    CHECK(fails_with(pivot(R "/e/new", R "/e/new/old"), EINVAL), "put_old on a shared mount is EINVAL");
    CHECK(mount("", R "/e/new", 0, MS_PRIVATE, 0) == 0 && mount("", "/", 0, MS_SHARED, 0) == 0, "root shared");
    CHECK(fails_with(pivot(R "/e/new", R "/e/new/old"), EINVAL), "a new root whose parent is shared is EINVAL");
    CHECK(mount("", "/", 0, MS_PRIVATE, 0) == 0, "root private");
    CHECK(mounted("/", 0) == 1 && mounted(R "/e/new", 0) == 1, "nothing moved");
}

// The sequence containers/storage's chroot runs for a layer extraction.
static void storage(void) {
    CHECK(private_ns(), "private namespace");
    CHECK(mk(R "/s") && mk(R "/s/new") && touch(R "/s/new/marker") && mk(R "/s/new/proc"), "new root");
    CHECK(bind_self(R "/s/new"), "bind the new root on itself");
    CHECK(mount("proc", R "/s/new/proc", "proc", 0, 0) == 0, "proc in the new root");
    char old[] = R "/s/new/.pivot_rootXXXXXX";
    CHECK(mkdtemp(old) != 0, "put_old");
    CHECK(pivot(R "/s/new", old) == 0, "pivot_root");
    char put[64];
    snprintf(put, sizeof put, "/%s", strrchr(old, '/') + 1);
    CHECK(chdir("/") == 0, "chdir /");
    CHECK(exists("/marker") && exists("/proc/self/mountinfo"), "/ is the new root");
    char p[128];
    snprintf(p, sizeof p, "%s" R "/s/new/marker", put);
    CHECK(exists(p), "the old root is at put_old: %s", p);
    CHECK(mounted("/", 0) == 1, "one mount at /");
    CHECK(mounted(put, 0) == 1, "the old root is a mount at %s", put);
    snprintf(p, sizeof p, "%s/proc", put);
    CHECK(mounted(p, 0) == 1, "its mounts moved with it: %s", p);
    CHECK(mounted(R "/", 1) == 0, "nothing is left at the old paths");
    CHECK(mount("", put, "", MS_REC | MS_PRIVATE, 0) == 0, "making old root private after pivot");
    CHECK(umount2(put, MNT_DETACH) == 0, "detach the old root");
    CHECK(rmdir(put) == 0, "remove put_old");
    CHECK(mounted(put, 1) == 0, "no mount is left under %s", put);
    CHECK(mounted("/", 0) == 1 && mounted("/proc", 0) == 1, "the new root and its proc stay");
    char cwd[64];
    CHECK(getcwd(cwd, sizeof cwd) && strcmp(cwd, "/") == 0, "cwd %s", cwd);
    CHECK(umount2(put, MNT_DETACH) == -1, "a second detach fails");
    if (fails) dump();
}

// runc's: pivot_root(".", ".") stacks the old root on the new one, and an
// umount through a descriptor of the old root takes it off.
static void dotdot(void) {
    CHECK(private_ns(), "private namespace");
    CHECK(mk(R "/r") && mk(R "/r/new") && touch(R "/r/new/marker") && mk(R "/r/new/proc"), "new root");
    CHECK(bind_self(R "/r/new") && mount("proc", R "/r/new/proc", "proc", 0, 0) == 0, "new root and its proc");
    int oldroot = open("/", O_DIRECTORY | O_RDONLY);
    int newroot = open(R "/r/new", O_DIRECTORY | O_RDONLY);
    CHECK(oldroot >= 0 && newroot >= 0 && fchdir(newroot) == 0, "open roots");
    CHECK(pivot(".", ".") == 0, "pivot_root . .");
    CHECK(fchdir(oldroot) == 0, "fchdir old root");
    CHECK(mount("", ".", "", MS_SLAVE | MS_REC, 0) == 0, "old root slave");
    CHECK(umount2(".", MNT_DETACH) == 0, "detach the old root");
    CHECK(fails_with(umount2(".", MNT_DETACH), EINVAL), "then nothing is left to detach");
    CHECK(chdir("/") == 0 && exists("/marker") && exists("/proc/self/mountinfo"), "/ is the new root");
    CHECK(mounted("/", 0) == 1 && mounted("/proc", 0) == 1, "the new root and its proc stay");
    CHECK(mounted(R "/", 1) == 0, "nothing is left at the old paths");
    if (fails) dump();
}

static void inchild(void (*f)(void)) {
    fflush(stdout);
    pid_t c = fork();
    if (c == 0) {
        fails = 0;
        f();
        fflush(stdout);
        _exit(fails != 0);
    }
    int st;
    CHECK(c > 0 && waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0, "child");
}

int main(void) {
    CHECK(mk(R), "base");
    inchild(errors);
    inchild(storage);
    inchild(dotdot);
    DONE();
}
