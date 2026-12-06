// usermap.c -- a user namespace shows ids through its maps as Linux does: an
// id it does not map is the overflow id (65534) to getuid, stat and
// /proc/<pid>/status, and an id a process names there must be mapped
// (EINVAL). Its maps are written as map_write allows: by the namespace's owner
// for its own euid alone (its own egid only after setgroups "deny"), else
// with CAP_SETUID/CAP_SETGID over the parent, each lower id mapped in the
// parent; setgroups "deny" is final and refuses setgroups(2), and a process
// whose ids its namespace does not map makes no namespace below it.
#include "t.h"
#include <grp.h>
#include <sched.h>
#include <sys/stat.h>

static int put(const char *file, const char *s) {
    int fd = open(file, O_WRONLY);
    if (fd < 0) return errno;
    int r = write(fd, s, strlen(s)) == (ssize_t)strlen(s) ? 0 : errno;
    close(fd);
    return r;
}

static int putp(pid_t pid, const char *file, const char *s) {
    char p[64];
    snprintf(p, sizeof p, "/proc/%d/%s", pid, file);
    return put(p, s);
}

static void get(const char *file, char *out, size_t n) {
    int fd = open(file, O_RDONLY);
    ssize_t r = fd < 0 ? -1 : read(fd, out, n - 1);
    out[r < 0 ? 0 : r] = 0;
    close(fd);
}

static long owner(const char *p) {
    struct stat st;
    return stat(p, &st) == 0 ? (long)st.st_uid : -1;
}

static long group(const char *p) {
    struct stat st;
    return stat(p, &st) == 0 ? (long)st.st_gid : -1;
}

// statusUid is the real uid /proc/self/status shows.
static long statusUid(void) {
    char b[4096];
    get("/proc/self/status", b, sizeof b);
    char *u = strstr(b, "\nUid:");
    return u ? strtol(u + 5, 0, 10) : -1;
}

static int reap(pid_t pid) {
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 100;
}

// unmapped is a process in a user namespace whose maps the parent writes.
static int unmapped(int rdy, int go) {
    char c;
    CHECK(unshare(CLONE_NEWUSER) == 0, "unshare");
    CHECK(getuid() == 65534 && geteuid() == 65534 && getgid() == 65534, "unmapped ids are the overflow id: %d %d", getuid(), getgid());
    CHECK(owner("/tmp/u0") == 65534 && group("/tmp/u0") == 65534, "and a file's owner: %ld", owner("/tmp/u0"));
    CHECK(statusUid() == 65534, "and status: %ld", statusUid());
    CHECK(unshare(CLONE_NEWUSER) < 0 && errno == EPERM, "no namespace below one that does not map the caller");
    write(rdy, "x", 1);
    read(go, &c, 1);
    CHECK(getuid() == 0 && getgid() == 0 && statusUid() == 0, "mapped now: %d %d", getuid(), getgid());
    CHECK(owner("/tmp/u0") == 0 && owner("/tmp/u1234") == 65534, "file owners: %ld %ld", owner("/tmp/u0"), owner("/tmp/u1234"));
    CHECK(chown("/tmp/u0", 1234, -1) < 0 && errno == EINVAL, "chown to an unmapped id");
    CHECK(setuid(1234) < 0 && errno == EINVAL && setgid(1234) < 0 && errno == EINVAL, "setuid to an unmapped id");
    CHECK(chown("/tmp/u0", 0, 0) == 0, "chown to a mapped one");
    return fails;
}

// owned is a program run as uid 1000 that makes a user namespace and maps
// it.
static int owned(void) {
    CHECK(getuid() == 1000 && getgid() == 1000, "run as 1000");
    CHECK(unshare(CLONE_NEWUSER) == 0, "unshare unprivileged");
    CHECK(put("/proc/self/uid_map", "0 0 1\n") == EPERM, "another uid needs CAP_SETUID in the parent");
    CHECK(put("/proc/self/uid_map", "0 1000 2\n") == EPERM, "so does a range");
    CHECK(put("/proc/self/uid_map", "0 1000 1\n") == 0, "its own euid");
    CHECK(put("/proc/self/uid_map", "0 1000 1\n") == EPERM, "once");
    CHECK(put("/proc/self/gid_map", "0 1000 1\n") == EPERM, "its own egid only once setgroups is denied");
    CHECK(put("/proc/self/setgroups", "deny") == 0, "deny setgroups");
    CHECK(put("/proc/self/gid_map", "0 1000 1\n") == 0, "then its own egid");
    char m[64];
    get("/proc/self/setgroups", m, sizeof m);
    CHECK(strcmp(m, "deny\n") == 0 && put("/proc/self/setgroups", "allow") == EPERM, "deny is final: %s", m);
    CHECK(setgroups(0, 0) < 0 && errno == EPERM, "setgroups(2) is refused");
    CHECK(getuid() == 0 && getgid() == 0, "root inside: %d %d", getuid(), getgid());
    CHECK(owner("/tmp/u1000") == 0 && group("/tmp/u1000") == 0 && owner("/tmp/u0") == 65534, "owners: %ld %ld", owner("/tmp/u1000"), owner("/tmp/u0"));
    get("/proc/self/uid_map", m, sizeof m);
    CHECK(strcmp(m, "         0       1000          1\n") == 0, "its map: %s", m);
    pid_t c = fork();
    if (c == 0) {
        CHECK(unshare(CLONE_NEWUSER) == 0, "a namespace below");
        CHECK(put("/proc/self/uid_map", "0 5 1\n") == EPERM, "a lower id its parent does not map");
        CHECK(put("/proc/self/uid_map", "0 0 1\n") == 0, "its parent's id of its euid");
        CHECK(getuid() == 0 && owner("/tmp/u1000") == 0 && owner("/tmp/u1234") == 65534, "through both maps: %d %ld", getuid(), owner("/tmp/u1000"));
        _exit(fails);
    }
    CHECK(reap(c) == 0, "nested");
    return fails;
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    if (argc > 1) return owned();
    const char *files[] = {"/tmp/u0", "/tmp/u1000", "/tmp/u1234"};
    int ids[] = {0, 1000, 1234};
    for (int i = 0; i < 3; i++) {
        writefile(files[i], "", 0644);
        CHECK(chown(files[i], ids[i], ids[i]) == 0, "chown %s", files[i]);
    }
    int rdy[2], go[2];
    pipe(rdy);
    pipe(go);
    pid_t a = fork();
    if (a == 0) _exit(unmapped(rdy[1], go[0]));
    char c;
    read(rdy[0], &c, 1);
    CHECK(putp(a, "uid_map", "0 0 1\n") == 0 && putp(a, "gid_map", "0 0 1\n") == 0, "map it from the parent");
    write(go[1], "x", 1);
    CHECK(reap(a) == 0, "unmapped");
    pid_t b = fork();
    if (b == 0) {
        // Dropped to 1000 and run anew, so it is dumpable and its /proc
        // files are its own.
        if (setgid(1000) != 0 || setuid(1000) != 0) _exit(98);
        execl(argv[0], argv[0], "owned", (char *)0);
        _exit(99);
    }
    CHECK(reap(b) == 0, "owned");
    DONE();
}
