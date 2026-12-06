// overmount.c -- a mount covers the mounts below its mount point as Linux's
// path walk has it: a tmpfs mounted on /om hides /om/x, a mount made there
// meanwhile goes on the tmpfs, and an umount uncovers /om/x again. A root
// moved onto / (crun's no-pivot: mount --move . /, chroot .) hides the old
// root's /sys and /dev, its mountinfo shows only the new root's mounts, and
// setns into that mount namespace lands on the new root.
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

static int exists(const char *p) {
    struct stat st;
    return stat(p, &st) == 0;
}

// listed is how many mountinfo lines have mount point mp; id gets the last
// one's mount id and parent its parent's.
static int listed(const char *mp, int *id, int *parent) {
    FILE *f = fopen("/proc/self/mountinfo", "r");
    if (!f) return -1;
    char line[1024], p[512];
    int n = 0, i, pa;
    while (fgets(line, sizeof line, f)) {
        if (sscanf(line, "%d %d %*s %*s %511s", &i, &pa, p) == 3 && strcmp(p, mp) == 0) {
            n++;
            if (id) *id = i;
            if (parent) *parent = pa;
        }
    }
    fclose(f);
    return n;
}

static int lines(void) {
    FILE *f = fopen("/proc/self/mountinfo", "r");
    if (!f) return -1;
    char line[1024];
    int n = 0;
    while (fgets(line, sizeof line, f)) n++;
    fclose(f);
    return n;
}

static int reap(pid_t pid) {
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 100;
}

static void overmount(void) {
    CHECK(mk("/om") && mount("none", "/om", "tmpfs", 0, 0) == 0, "tmpfs on /om");
    CHECK(mk("/om/x") && mount("none", "/om/x", "tmpfs", 0, 0) == 0 && touch("/om/x/inner"), "tmpfs on /om/x");
    CHECK(mount("none", "/om", "tmpfs", 0, 0) == 0, "another tmpfs on /om");
    CHECK(!exists("/om/x") && !exists("/om/x/inner"), "/om/x is covered");
    CHECK(listed("/om/x", 0, 0) == 1 && listed("/om", 0, 0) == 2, "mountinfo still lists the covered mount: %d %d", listed("/om/x", 0, 0), listed("/om", 0, 0));
    int top = 0, y = 0, parent = 0;
    listed("/om", &top, 0);
    CHECK(mk("/om/y") && mount("none", "/om/y", "tmpfs", 0, 0) == 0, "a mount under the cover");
    listed("/om/y", &y, &parent);
    CHECK(parent == top, "it is on the covering tmpfs: parent %d, top %d", parent, top);
    CHECK(umount("/om/y") == 0 && umount("/om") == 0, "umount the cover");
    CHECK(exists("/om/x/inner"), "/om/x is reached again");
}

// moved is crun's no-pivot: a new root moved onto / and chrooted into, in a
// mount namespace of its own.
static int moved(int rdy, int go) {
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "own namespace");
    CHECK(mk("/nr") && mount("none", "/nr", "tmpfs", 0, 0) == 0, "tmpfs for the new root");
    CHECK(mk("/nr/proc") && mk("/nr/etc") && touch("/nr/etc/marker"), "fill it");
    CHECK(mount("proc", "/nr/proc", "proc", 0, 0) == 0, "its proc");
    CHECK(chdir("/nr") == 0 && mount("/nr", "/", 0, MS_MOVE, 0) == 0, "move it onto /");
    CHECK(chroot(".") == 0 && chdir("/") == 0, "chroot into it");
    CHECK(exists("/etc/marker") && exists("/proc/self/status"), "the new root and its proc");
    CHECK(!exists("/sys") && !exists("/dev/null") && !exists("/nr"), "the old root's mounts are gone: sys %d dev %d", exists("/sys"), exists("/dev/null"));
    CHECK(listed("/", 0, 0) == 1 && listed("/proc", 0, 0) == 1 && lines() == 2, "mountinfo shows the new root's mounts: %d lines", lines());
    char c = 'x';
    write(rdy, &c, 1);
    read(go, &c, 1);
    return fails;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    overmount();
    int rdy[2], go[2];
    pipe(rdy);
    pipe(go);
    pid_t c = fork();
    if (c == 0) {
        close(rdy[0]);
        close(go[1]);
        _exit(moved(rdy[1], go[0]));
    }
    close(rdy[1]);
    close(go[0]);
    char b;
    CHECK(read(rdy[0], &b, 1) == 1, "the moved root is up");
    pid_t j = fork();
    if (j == 0) {
        char p[64];
        snprintf(p, sizeof p, "/proc/%d/ns/mnt", c);
        int fd = open(p, O_RDONLY | O_CLOEXEC);
        CHECK(fd >= 0 && setns(fd, CLONE_NEWNS) == 0, "setns into it");
        CHECK(exists("/etc/marker") && !exists("/sys"), "setns lands on the moved root: sys %d", exists("/sys"));
        _exit(fails);
    }
    CHECK(reap(j) == 0, "joiner");
    close(go[1]);
    CHECK(reap(c) == 0, "moved root");
    DONE();
}
