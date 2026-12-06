// mntmove.c -- MS_MOVE as Linux's do_move_mount: a mount moves with the
// mounts below it, and a working directory in it with it; mountinfo shows it
// at its new place. Moving below itself is ELOOP; a place that is not a
// mount's root, a shared parent, an unbindable mount into a shared one and a
// directory onto a file are EINVAL. A move into a shared mount propagates to
// its peers, and the kernel filesystems move like any other mount.
#include "t.h"
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>

static int mk(const char *p) { return mkdir(p, 0755) == 0 || errno == EEXIST; }

static int exists(const char *p) {
    struct stat st;
    return stat(p, &st) == 0;
}

static int touch(const char *p) {
    int fd = open(p, O_CREAT | O_WRONLY, 0644);
    if (fd < 0) return 0;
    close(fd);
    return 1;
}

static int tmpfs(const char *p) { return mk(p) && mount("none", p, "tmpfs", 0, 0) == 0; }

static int move(const char *from, const char *to) { return mount(from, to, 0, MS_MOVE, 0); }

static int fails_with(int r, int e) { return r == -1 && errno == e; }

static const char *mountinfo = "/proc/self/mountinfo";

// field is the number after key in the mountinfo line of the topmost mount at
// mp, 0 when the line lacks it, -1 when no mount is at mp.
static int field(const char *mp, const char *key) {
    FILE *f = fopen(mountinfo, "r");
    if (!f) return -1;
    char line[1024];
    int r = -1;
    while (fgets(line, sizeof line, f)) {
        char p[512];
        if (sscanf(line, "%*d %*d %*s %*s %511s", p) != 1 || strcmp(p, mp) != 0) continue;
        r = 0;
        char *s = strstr(line, key);
        if (s && s < strstr(line, " - ")) r = atoi(s + strlen(key));
    }
    fclose(f);
    return r;
}

static int is_mount(const char *mp) { return field(mp, "shared:") >= 0; }

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    char cwd[256];
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(mk("/mv") && tmpfs("/mv/a") && touch("/mv/a/f") && tmpfs("/mv/a/s") && touch("/mv/a/s/g") && mk("/mv/b"), "setup");
    CHECK(move("/mv/a", "/mv/b") == 0, "move a to b");
    CHECK(exists("/mv/b/f") && exists("/mv/b/s/g") && !exists("/mv/a/f"), "the mount and the one below it moved");
    CHECK(is_mount("/mv/b") && is_mount("/mv/b/s") && !is_mount("/mv/a") && !is_mount("/mv/a/s"), "mountinfo shows them at b");

    CHECK(chdir("/mv/b/s") == 0 && mk("/mv/c") && move("/mv/b", "/mv/c") == 0, "move b to c from inside it");
    CHECK(getcwd(cwd, sizeof cwd) && strcmp(cwd, "/mv/c/s") == 0, "the working directory moved with it: %s", cwd);
    CHECK(exists("g") && chdir("/") == 0, "and still names the directory");

    CHECK(mk("/mv/c/s/x") && fails_with(move("/mv/c", "/mv/c/s/x"), ELOOP), "below itself is ELOOP");
    CHECK(fails_with(move("/mv/c", "/mv/c"), ELOOP), "onto itself is ELOOP");
    CHECK(mk("/mv/d") && fails_with(move("/mv/c/s/x", "/mv/d"), EINVAL), "not a mount's root is EINVAL");
    CHECK(touch("/mv/file") && fails_with(move("/mv/c", "/mv/file"), EINVAL), "a directory onto a file is EINVAL");

    CHECK(tmpfs("/mv/sh") && mount("none", "/mv/sh", 0, MS_SHARED, 0) == 0 && tmpfs("/mv/sh/m"), "shared parent");
    CHECK(fails_with(move("/mv/sh/m", "/mv/d"), EINVAL), "a mount in a shared parent is EINVAL");
    CHECK(tmpfs("/mv/u") && mount("none", "/mv/u", 0, MS_UNBINDABLE, 0) == 0 && mk("/mv/sh/u"), "unbindable");
    CHECK(fails_with(move("/mv/u", "/mv/sh/u"), EINVAL), "an unbindable mount into a shared one is EINVAL");

    CHECK(mk("/mv/peer") && mount("/mv/sh", "/mv/peer", 0, MS_BIND, 0) == 0, "a peer of sh");
    CHECK(mk("/mv/sh/x") && move("/mv/c", "/mv/sh/x") == 0, "move c into shared sh");
    CHECK(exists("/mv/peer/x/s/g"), "the moved tree propagates to the peer");
    int gx = field("/mv/sh/x", "shared:"), gs = field("/mv/sh/x/s", "shared:");
    CHECK(gx > 0 && gs > 0 && field("/mv/peer/x", "shared:") == gx && field("/mv/peer/x/s", "shared:") == gs,
          "the moved mounts are shared, their copies peers: %d %d", gx, gs);

    CHECK(mk("/mv/proc") && move("/proc", "/mv/proc") == 0, "move /proc");
    mountinfo = "/mv/proc/self/mountinfo";
    CHECK(exists("/mv/proc/self/status") && !exists("/proc/self/status"), "/proc moved");
    CHECK(is_mount("/mv/proc") && !is_mount("/proc"), "mountinfo shows it moved");
    CHECK(mk("/proc") && move("/mv/proc", "/proc") == 0 && exists("/proc/self/status"), "and back");
    DONE();
}
