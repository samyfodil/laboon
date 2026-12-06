// mntsb.c -- a remount without MS_BIND reconfigures the superblock: read-only,
// it refuses writes through every mount of the filesystem (a bind of it, the
// copy in another mount namespace, the root, proc), whatever their own flags,
// until a remount makes it writable again; a mount's own read-only flag stays
// its own.
#include "t.h"
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>

#define ST_RDONLY 1

static int mk(const char *p) { return mkdir(p, 0755) == 0 || errno == EEXIST; }

// field is the per-mount options (which 0) or the superblock options (which
// 1) mountinfo shows for the mount point mp.
static const char *field(const char *mp, int which) {
    static char bufs[2][512];
    char *out = bufs[which];
    out[0] = 0;
    FILE *f = fopen("/proc/self/mountinfo", "r");
    if (!f) return out;
    char line[1024];
    while (fgets(line, sizeof line, f)) {
        char p[512], opts[512], super[512];
        if (sscanf(line, "%*d %*d %*s %*s %511s %511s", p, opts) != 2 || strcmp(p, mp) != 0) continue;
        char *dash = strstr(line, " - ");
        if (!dash || sscanf(dash, " - %*s %*s %511s", super) != 1) continue;
        snprintf(out, sizeof bufs[0], "%s", which ? super : opts);
    }
    fclose(f);
    return out;
}

static int ro(const char *mp, int which) {
    const char *f = field(mp, which);
    return strncmp(f, "ro", 2) == 0 && (f[2] == ',' || f[2] == 0);
}

// writes is 0 when a file can be made in dir, else the errno.
static int writes(const char *dir) {
    char p[256];
    snprintf(p, sizeof p, "%s/f", dir);
    int fd = open(p, O_CREAT | O_WRONLY, 0644);
    if (fd < 0) return errno;
    close(fd);
    unlink(p);
    return 0;
}

static int rdonly(const char *p) {
    struct statfs s;
    return statfs(p, &s) == 0 && (s.f_flags & ST_RDONLY);
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(mk("/sb") && mk("/sb/a") && mk("/sb/b") && mk("/sb/c"), "dirs");
    CHECK(mount("none", "/sb/a", "tmpfs", 0, 0) == 0 && mount("/sb/a", "/sb/b", 0, MS_BIND, 0) == 0, "tmpfs and a bind of it");

    CHECK(mount("none", "/sb/a", 0, MS_REMOUNT | MS_RDONLY, 0) == 0, "remount the superblock read-only");
    CHECK(writes("/sb/a") == EROFS && writes("/sb/b") == EROFS, "both mounts refuse a create: %d %d", writes("/sb/a"), writes("/sb/b"));
    CHECK(rdonly("/sb/a") && rdonly("/sb/b"), "statfs ST_RDONLY on both");
    CHECK(ro("/sb/a", 0) && ro("/sb/a", 1), "the remounted mount: %s - %s", field("/sb/a", 0), field("/sb/a", 1));
    CHECK(!ro("/sb/b", 0) && ro("/sb/b", 1), "the bind keeps its own flag, its superblock is ro: %s - %s", field("/sb/b", 0), field("/sb/b", 1));

    CHECK(mount("none", "/sb/b", 0, MS_REMOUNT | MS_BIND, 0) == 0, "remount the bind read-write");
    CHECK(writes("/sb/b") == EROFS, "the superblock still refuses: %d", writes("/sb/b"));
    CHECK(mount("/sb/b", "/sb/c", 0, MS_BIND, 0) == 0 && writes("/sb/c") == EROFS && ro("/sb/c", 1), "a new bind of it is read-only too: %d", writes("/sb/c"));

    pid_t pid = fork();
    if (pid == 0) {
        // A copy of the namespace is the same superblock.
        if (unshare(CLONE_NEWNS) != 0 || writes("/sb/b") != EROFS) _exit(1);
        if (mount("none", "/sb/b", 0, MS_REMOUNT, 0) != 0) _exit(2);
        _exit(writes("/sb/b") == 0 ? 0 : 3);
    }
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0, "a remount in another namespace: %#x", st);
    CHECK(writes("/sb/a") == EROFS, "the mount's own flag stays: %d", writes("/sb/a"));
    CHECK(writes("/sb/b") == 0 && writes("/sb/c") == 0 && !ro("/sb/b", 1) && !rdonly("/sb/b"), "the superblock is writable: %d %d %s", writes("/sb/b"), writes("/sb/c"), field("/sb/b", 1));

    CHECK(mount("none", "/sb/c", 0, MS_REMOUNT | MS_BIND | MS_RDONLY, 0) == 0 && writes("/sb/c") == EROFS, "a bind read-only of its own");
    CHECK(mount("none", "/sb/a", 0, MS_REMOUNT, 0) == 0 && writes("/sb/a") == 0, "remount the superblock read-write");
    CHECK(writes("/sb/c") == EROFS && ro("/sb/c", 0) && !ro("/sb/c", 1), "the bind's own flag stays: %d %s - %s", writes("/sb/c"), field("/sb/c", 0), field("/sb/c", 1));

    CHECK(mount("none", "/", 0, MS_REMOUNT | MS_RDONLY, 0) == 0, "remount the root read-only");
    CHECK(mkdir("/x", 0755) != 0 && errno == EROFS && rdonly("/") && ro("/", 1), "the root refuses: %s", field("/", 1));
    CHECK(writes("/sb/a") == 0, "a mount on it is its own: %d", writes("/sb/a"));
    CHECK(mount("none", "/", 0, MS_REMOUNT, 0) == 0 && mkdir("/x", 0755) == 0 && rmdir("/x") == 0, "the root writable again");

    CHECK(mount("none", "/proc", 0, MS_REMOUNT | MS_RDONLY, 0) == 0, "remount proc read-only");
    int fd = open("/proc/self/comm", O_WRONLY);
    CHECK(fd < 0 && errno == EROFS && ro("/proc", 1), "proc refuses a write open: %s", field("/proc", 1));
    if (fd >= 0) close(fd);
    CHECK(mount("none", "/proc", 0, MS_REMOUNT, 0) == 0 && (fd = open("/proc/self/comm", O_WRONLY)) >= 0, "proc writable again");
    if (fd >= 0) close(fd);
    DONE();
}
