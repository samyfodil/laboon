// nsreopen.c -- an O_PATH descriptor of a namespace file (/proc/self/ns/<x>)
// reopens through its /proc/self/fd link as the nsfs file it names, read-only
// or O_PATH again, by its own name or through a bind of it: the reopened file
// is the same namespace, and setns through it joins it.
#include "t.h"
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>

static int reopen(int fd, int flags) {
    char p[64];
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    return open(p, flags);
}

static void same(const char *what, int fd, const char *ns) {
    struct stat a, b;
    CHECK(fd >= 0, "%s: reopen", what);
    CHECK(fstat(fd, &a) == 0 && stat(ns, &b) == 0 && a.st_ino == b.st_ino && a.st_dev == b.st_dev, "%s: not %s", what, ns);
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    const char *base = argc > 1 ? argv[1] : "/nsr";
    const char *kinds[] = {"/proc/self/ns/net", "/proc/self/ns/mnt", "/proc/self/ns/uts", "/proc/self/ns/ipc"};
    for (int i = 0; i < 4; i++) {
        int o = open(kinds[i], O_PATH);
        CHECK(o >= 0, "O_PATH %s", kinds[i]);
        same(kinds[i], reopen(o, O_RDONLY), kinds[i]);
        same(kinds[i], reopen(o, O_PATH), kinds[i]);
    }
    int o = open("/proc/self/ns/uts", O_PATH), r = reopen(o, O_RDONLY);
    CHECK(r >= 0 && setns(r, CLONE_NEWUTS) == 0, "setns through the reopened file");

    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    char f[512];
    snprintf(f, sizeof f, "%s/net", base);
    CHECK((mkdir(base, 0755) == 0 || errno == EEXIST) && mount("none", base, "tmpfs", 0, 0) == 0, "tmpfs");
    writefile(f, "", 0644);
    CHECK(mount("/proc/self/ns/net", f, 0, MS_BIND, 0) == 0, "bind the namespace file");
    int b = open(f, O_PATH);
    CHECK(b >= 0, "O_PATH of the bind");
    same("bound", reopen(b, O_RDONLY), "/proc/self/ns/net");
    DONE();
}
