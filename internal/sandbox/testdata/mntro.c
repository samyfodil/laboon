// mntro.c -- MS_RDONLY as Linux has it: a new mount made read-only refuses
// writes (EROFS), statfs reports ST_RDONLY with the other per-mount flags,
// and mountinfo shows "ro" for the mount and its superblock; a bind ignores
// MS_RDONLY (the bind itself takes its source's flags) until a remount sets
// it, and a bind of a read-only mount is read-only.
#include "t.h"
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>

#define ST_RDONLY 1
#define ST_NOSUID 2
#define ST_NODEV 4
#define ST_NOEXEC 8

static int mk(const char *p) { return mkdir(p, 0755) == 0 || errno == EEXIST; }

// field is the per-mount options (which 0) or the superblock options (which
// 1) mountinfo shows for the mount point mp, "" if it lists none.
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

static int ro_opt(const char *mp, int which) { return strncmp(field(mp, which), "ro", 2) == 0 && (field(mp, which)[2] == ',' || field(mp, which)[2] == 0); }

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

static long stflags(const char *p) {
    struct statfs s;
    if (statfs(p, &s) != 0) return -1;
    return s.f_flags;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(mk("/ro") && mk("/ro/a") && mount("none", "/ro/a", "tmpfs", MS_RDONLY | MS_NOEXEC | MS_NOSUID, 0) == 0, "read-only tmpfs");
    CHECK(writes("/ro/a") == EROFS, "a read-only tmpfs refuses a create: %d", writes("/ro/a"));
    CHECK(mkdir("/ro/a/d", 0755) != 0 && errno == EROFS, "and a mkdir");
    CHECK(ro_opt("/ro/a", 0) && ro_opt("/ro/a", 1), "mountinfo shows ro: %s - %s", field("/ro/a", 0), field("/ro/a", 1));
    long fl = stflags("/ro/a");
    CHECK(fl >= 0 && (fl & (ST_RDONLY | ST_NOEXEC | ST_NOSUID)) == (ST_RDONLY | ST_NOEXEC | ST_NOSUID) && !(fl & ST_NODEV), "statfs flags %#lx", fl);
    int dfd = open("/ro/a", O_RDONLY | O_DIRECTORY);
    struct statfs sf;
    CHECK(dfd >= 0 && fstatfs(dfd, &sf) == 0 && (sf.f_flags & (ST_RDONLY | ST_NOEXEC)) == (ST_RDONLY | ST_NOEXEC), "fstatfs flags %#lx", (long)sf.f_flags);
    close(dfd);
    CHECK(mount("none", "/ro/a", 0, MS_REMOUNT, 0) == 0, "remount read-write");
    CHECK(writes("/ro/a") == 0 && !ro_opt("/ro/a", 0) && !ro_opt("/ro/a", 1), "writable again: %d %s - %s", writes("/ro/a"), field("/ro/a", 0), field("/ro/a", 1));
    fl = stflags("/ro/a");
    CHECK(fl >= 0 && !(fl & (ST_RDONLY | ST_NOEXEC | ST_NOSUID)), "statfs flags after the remount %#lx", fl);

    CHECK(mk("/ro/b") && mount("/ro/a", "/ro/b", 0, MS_BIND | MS_RDONLY, 0) == 0, "bind with MS_RDONLY");
    CHECK(writes("/ro/b") == 0 && !ro_opt("/ro/b", 0), "the bind ignores MS_RDONLY: %d %s", writes("/ro/b"), field("/ro/b", 0));
    CHECK(mount("none", "/ro/b", 0, MS_REMOUNT | MS_BIND | MS_RDONLY, 0) == 0, "remount the bind read-only");
    CHECK(writes("/ro/b") == EROFS && ro_opt("/ro/b", 0) && !ro_opt("/ro/b", 1), "the bind is read-only: %d %s - %s", writes("/ro/b"), field("/ro/b", 0), field("/ro/b", 1));
    CHECK((stflags("/ro/b") & ST_RDONLY) && !(stflags("/ro/a") & ST_RDONLY), "statfs: %#lx %#lx", stflags("/ro/b"), stflags("/ro/a"));
    CHECK(writes("/ro/a") == 0, "its source is writable: %d", writes("/ro/a"));
    CHECK(mk("/ro/c") && mount("/ro/b", "/ro/c", 0, MS_BIND, 0) == 0, "bind the read-only bind");
    CHECK(writes("/ro/c") == EROFS && ro_opt("/ro/c", 0), "a bind of a read-only mount is read-only: %d %s", writes("/ro/c"), field("/ro/c", 0));
    CHECK(mount("none", "/ro/b", 0, MS_REMOUNT | MS_BIND, 0) == 0 && writes("/ro/b") == 0 && !ro_opt("/ro/b", 0), "remount the bind writable");

    CHECK(mk("/ro/p") && mount("proc", "/ro/p", "proc", MS_RDONLY, 0) == 0, "read-only proc");
    CHECK(ro_opt("/ro/p", 0) && (stflags("/ro/p") & ST_RDONLY), "proc shows ro: %s %#lx", field("/ro/p", 0), stflags("/ro/p"));
    int cfd = open("/ro/p/self/comm", O_WRONLY);
    CHECK(cfd < 0 && errno == EROFS, "a write open on read-only proc");
    DONE();
}
