// moveroot.c -- a root moved onto / as Linux has it (crun's no-pivot: mount
// --move . /, chroot .). A task's root is a mount and a place in it: a task
// that has not chrooted, the mover included, still resolves / in the old
// root mount and never enters the mount stacked on it, though its mountinfo
// lists both and a relative walk from a directory in the moved root stays
// there. chroot(".") from the moved root's top enters it: / and .. at / are
// the new root, mountinfo shows only its mounts, and a task forked before
// keeps the old root.
#include "t.h"
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>

static int mk(const char *p) { return mkdir(p, 0755) == 0 || errno == EEXIST; }

static int touch(const char *p) {
    int fd = open(p, O_CREAT | O_WRONLY, 0644);
    if (fd < 0) return 0;
    close(fd);
    return 1;
}

static int exists(const char *p) { return faccessat(AT_FDCWD, p, F_OK, 0) == 0; }

static int tmpfs(const char *p) { return mk(p) && mount("none", p, "tmpfs", 0, 0) == 0; }

// listed is how many mountinfo lines have mount point mp, "" for every line.
static int listed(const char *mp) {
    FILE *f = fopen("/proc/self/mountinfo", "r");
    if (!f) return -1;
    char line[1024], p[512];
    int n = 0;
    while (fgets(line, sizeof line, f))
        if (sscanf(line, "%*d %*d %*s %*s %511s", p) == 1 && (!*mp || strcmp(p, mp) == 0)) n++;
    fclose(f);
    return n;
}

static int linkis(const char *p, const char *want) {
    char b[256];
    ssize_t n = readlink(p, b, sizeof b - 1);
    if (n < 0) return 0;
    b[n] = 0;
    return strcmp(b, want) == 0;
}

static int cwdis(const char *want) {
    char b[256];
    return getcwd(b, sizeof b) && strcmp(b, want) == 0;
}

static int reap(pid_t pid) {
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 100;
}

// oldview is what a task that has not chrooted sees once the root moved.
static void oldview(const char *who) {
    CHECK(exists("/oldmarker") && !exists("/etc/newmarker") && !exists("/sub/inner"), "%s: / is the old root", who);
    CHECK(exists("/nr") && !exists("/nr/etc"), "%s: /nr is the old root's empty directory", who);
    CHECK(listed("/") == 2 && listed("/sub") == 1, "%s: mountinfo lists both roots: %d %d", who, listed("/"), listed("/sub"));
    CHECK(linkis("/proc/self/root", "/"), "%s: /proc/self/root", who);
}

static void forked(int go, int done) {
    char c;
    CHECK(chdir("/") == 0 && read(go, &c, 1) == 1, "moved");
    oldview("forked before the move");
    CHECK(cwdis("/"), "its cwd is the old root");
    write(done, &c, 1);
    CHECK(read(go, &c, 1) == 1, "chrooted");
    oldview("forked, after the mover's chroot");
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(touch("/oldmarker"), "old root marker");
    CHECK(tmpfs("/nr") && mk("/nr/etc") && touch("/nr/etc/newmarker") && mk("/nr/proc"), "new root");
    CHECK(tmpfs("/nr/sub") && touch("/nr/sub/inner"), "a mount in it");
    CHECK(mount("proc", "/nr/proc", "proc", 0, 0) == 0, "its proc");

    int go[2], done[2];
    CHECK(pipe(go) == 0 && pipe(done) == 0, "pipes");
    pid_t early = fork();
    if (early == 0) {
        close(go[1]);
        close(done[0]);
        forked(go[0], done[1]);
        _exit(fails);
    }
    close(go[0]);
    close(done[1]);

    int oldroot = open("/", O_DIRECTORY | O_RDONLY), newroot = open("/nr", O_DIRECTORY | O_RDONLY);
    CHECK(oldroot >= 0 && newroot >= 0, "open both roots");
    CHECK(chdir("/nr") == 0 && mount("/nr", "/", 0, MS_MOVE, 0) == 0, "move it onto /");

    oldview("the mover");
    CHECK(cwdis("/"), "the mover's cwd reads /");
    CHECK(exists("etc/newmarker") && exists("../etc/newmarker") && !exists("../oldmarker"),
          "a relative walk from the moved root stays in it");
    CHECK(faccessat(newroot, "etc/newmarker", F_OK, 0) == 0 && faccessat(newroot, "/etc/newmarker", F_OK, 0) != 0,
          "openat from it: relative in the new root, absolute in the old");
    CHECK(tmpfs("/after") && touch("/after/f") && exists("/after/f"), "a mount made on the old root");
    CHECK(listed("/after") == 1, "is listed");

    char c = 'x';
    write(go[1], &c, 1);
    CHECK(read(done[0], &c, 1) == 1, "the early child looked");

    CHECK(chroot(".") == 0 && chdir("/") == 0, "chroot into it");
    CHECK(exists("/etc/newmarker") && exists("/sub/inner") && !exists("/oldmarker") && !exists("/after"), "/ is the new root");
    CHECK(exists("/../etc/newmarker") && !exists("/../oldmarker"), ".. at / stays");
    CHECK(exists("/proc/self/status") && linkis("/proc/self/root", "/") && cwdis("/"), "its proc, root and cwd");
    CHECK(exists("/proc/self/root/etc/newmarker"), "through /proc/self/root");
    CHECK(listed("/") == 1 && listed("/proc") == 1 && listed("/sub") == 1 && listed("") == 3,
          "mountinfo shows only the new root's mounts: %d lines", listed(""));
    CHECK(faccessat(oldroot, "oldmarker", F_OK, 0) == 0, "a descriptor of the old root still reaches it");

    pid_t late = fork();
    if (late == 0) {
        CHECK(exists("/etc/newmarker") && !exists("/oldmarker"), "a child forked after the chroot is in the new root");
        _exit(fails);
    }
    CHECK(reap(late) == 0, "late child");
    write(go[1], &c, 1);
    CHECK(reap(early) == 0, "early child");
    DONE();
}
