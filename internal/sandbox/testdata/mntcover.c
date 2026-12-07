// mntcover.c -- a directory held in a mount that another covers walks as
// Linux's path walk has it: a relative walk from it stays in its mount and
// crosses that mount's own mounts, ".." out of its mount's root goes to the
// directory above the mount point, where a name enters the covering mount,
// and ".." up to the covered mount's root enters the mount stacked on it.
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

static int at(int dfd, const char *p) { return faccessat(dfd, p, F_OK, 0) == 0; }

static int exists(const char *p) { return at(AT_FDCWD, p); }

static int same(int dfd, const char *p, const char *q) {
    struct stat a, b;
    return fstatat(dfd, p, &a, 0) == 0 && stat(q, &b) == 0 && a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    char b[256];
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(mk("/mc") && mount("none", "/mc", "tmpfs", 0, 0) == 0, "the covered mount");
    CHECK(touch("/mc/amark") && mk("/mc/d") && mk("/mc/sub") && mount("none", "/mc/sub", "tmpfs", 0, 0) == 0 &&
              touch("/mc/sub/inner"),
          "its contents and a mount in it");
    int top = open("/mc", O_DIRECTORY | O_RDONLY), dir = open("/mc/d", O_DIRECTORY | O_RDONLY),
        sub = open("/mc/sub", O_DIRECTORY | O_RDONLY);
    CHECK(top >= 0 && dir >= 0 && sub >= 0 && chdir("/mc") == 0, "hold its directories");
    CHECK(mount("none", "/mc", "tmpfs", 0, 0) == 0 && touch("/mc/cmark"), "a mount covering it");

    CHECK(exists("/mc/cmark") && !exists("/mc/amark") && !exists("/mc/sub/inner"), "/mc is the covering mount");
    CHECK(exists("amark") && !exists("cmark") && exists("d"), "the working directory stays in the covered mount");
    CHECK(exists("sub/inner") && at(top, "sub/inner"), "and crosses its own mount");
    CHECK(getcwd(b, sizeof b) && strcmp(b, "/mc") == 0, "getcwd: %s", b);
    CHECK(same(AT_FDCWD, "..", "/") && exists("../mc/cmark") && !exists("../mc/amark") && at(top, "../mc/cmark"),
          ".. from its root goes above the mount point, and mc there is the covering mount");
    CHECK(at(dir, "../cmark") && !at(dir, "../amark") && at(sub, "../cmark") && !at(sub, "../amark") &&
              !at(top, "d/../sub/inner") && at(top, "d/../cmark") && at(dir, "../../mc/cmark"),
          ".. up to the covered root enters the mount stacked on it");
    CHECK(at(sub, "inner") && at(sub, "./../sub/inner") == 0, "a held mount root stays itself");

    CHECK(umount("/mc") == 0, "umount the covering mount");
    CHECK(exists("/mc/amark") && exists("/mc/sub/inner") && !exists("/mc/cmark"), "uncovered");
    CHECK(at(dir, "../amark") && exists("../mc/amark"), ".. reaches the covered mount again");
    DONE();
}
