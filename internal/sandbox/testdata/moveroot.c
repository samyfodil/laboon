// moveroot.c -- a root moved onto / as Linux has it (crun's no-pivot: mount
// --move . /, chroot .). A task's root is a mount and a place in it: a task
// that has not chrooted, the mover included, still resolves / in the old
// root mount, as a walk does not enter what is mounted where it starts,
// though its mountinfo lists both. ".." at its root, or up to it, enters the
// mount stacked there, as follow_dotdot steps into the mounts on the place it
// reaches. A relative walk from a directory in the moved root stays in it
// and crosses its mounts, and an absolute symlink met there restarts at the
// task's root. chroot(".") from the moved root's top enters it: / and .. at
// / are the new root, mountinfo shows only its mounts, and a task forked
// before keeps the old root.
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

static char got[256];

static int linkis(const char *p, const char *want) {
    ssize_t n = readlink(p, got, sizeof got - 1);
    got[n < 0 ? 0 : n] = 0;
    return n >= 0 && strcmp(got, want) == 0;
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
    CHECK(exists("/./oldmarker") && !exists("/./etc/newmarker"), "%s: /. is the old root", who);
    CHECK(exists("/../etc/newmarker") && exists("/../sub/inner") && !exists("/../oldmarker"),
          "%s: .. at / enters the root stacked on it", who);
    CHECK(exists("/nr/../etc/newmarker") && exists("/../proc/self/status"), "%s: so does .. up to /", who);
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

// chrooted: a task chrooted into /nr reads its root and cwd, and is read by
// its parent, relative to each reader's own root.
static void chrooted(void) {
    int ready[2], quit[2];
    char c = 'x', p[64];
    CHECK(mk("/od") && pipe(ready) == 0 && pipe(quit) == 0, "chrooted: setup");
    pid_t pid = fork();
    if (pid == 0) {
        char b[256];
        CHECK(chdir("/od") == 0 && chroot("/nr") == 0, "chrooted: chroot");
        long n = syscall(SYS_getcwd, b, sizeof b);
        CHECK(n > 0 && strcmp(b, "(unreachable)/od") == 0, "chrooted: getcwd outside its root: %s", n > 0 ? b : "");
        CHECK(linkis("/proc/self/cwd", "/od"), "chrooted: its cwd link outside its root: %s", got);
        CHECK(chdir("/etc") == 0 && linkis("/proc/self/cwd", "/etc"), "chrooted: its cwd link: %s", got);
        CHECK(linkis("/proc/self/root", "/"), "chrooted: its root link: %s", got);
        write(ready[1], &c, 1);
        read(quit[0], &c, 1);
        _exit(fails);
    }
    CHECK(read(ready[0], &c, 1) == 1, "chrooted: ready");
    snprintf(p, sizeof p, "/proc/%d/root", pid);
    CHECK(linkis(p, "/nr"), "chrooted: its root as its parent reads it: %s", got);
    snprintf(p, sizeof p, "/proc/%d/cwd", pid);
    CHECK(linkis(p, "/nr/etc"), "chrooted: its cwd as its parent reads it: %s", got);
    write(quit[1], &c, 1);
    CHECK(reap(pid) == 0, "chrooted child");
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(touch("/oldmarker"), "old root marker");
    CHECK(tmpfs("/nr") && mk("/nr/etc") && touch("/nr/etc/newmarker") && mk("/nr/proc"), "new root");
    CHECK(tmpfs("/nr/sub") && touch("/nr/sub/inner"), "a mount in it");
    CHECK(symlink("/oldmarker", "/nr/abs") == 0 && symlink("/etc/newmarker", "/nr/abs2") == 0, "absolute links in it");
    CHECK(mount("proc", "/nr/proc", "proc", 0, 0) == 0, "its proc");
    chrooted();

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
    CHECK(exists("sub/inner") && exists("proc/self/status") && exists("./sub/../sub/inner"),
          "and crosses its mounts");
    CHECK(exists("abs") && !exists("abs2"), "an absolute link there restarts at the old root");
    CHECK(faccessat(newroot, "etc/newmarker", F_OK, 0) == 0 && faccessat(newroot, "/etc/newmarker", F_OK, 0) != 0,
          "openat from it: relative in the new root, absolute in the old");
    CHECK(faccessat(newroot, "sub/inner", F_OK, 0) == 0 && faccessat(newroot, "../oldmarker", F_OK, 0) != 0,
          "a descriptor opened before the move walks in the moved root");
    CHECK(tmpfs("/after") && touch("/after/f") && exists("/after/f"), "a mount made on the old root");
    CHECK(listed("/after") == 1, "is listed");

    char c = 'x';
    write(go[1], &c, 1);
    CHECK(read(done[0], &c, 1) == 1, "the early child looked");

    CHECK(chroot(".") == 0 && chdir("/") == 0, "chroot into it");
    CHECK(exists("/etc/newmarker") && exists("/sub/inner") && !exists("/oldmarker") && !exists("/after"), "/ is the new root");
    CHECK(exists("/../etc/newmarker") && !exists("/../oldmarker"), ".. at / stays");
    CHECK(!exists("/abs") && exists("/abs2"), "an absolute link restarts at the new root");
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
