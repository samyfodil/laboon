// mntflags.c -- per-mount flags as Linux has them: a program on a noexec
// mount (or a bind of one, which keeps its source's flags) does not execve
// (EACCES), a device node on a nodev mount does not open (EACCES), a remount
// sets the flags to those it names, and mountinfo shows them.
#include "t.h"
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>

static int mk(const char *p) { return mkdir(p, 0755) == 0 || errno == EEXIST; }

static int has_opt(const char *mp, const char *opt) {
    FILE *f = fopen("/proc/self/mountinfo", "r");
    if (!f) return -1;
    char line[1024];
    int r = -1;
    while (fgets(line, sizeof line, f)) {
        char p[512], opts[512];
        if (sscanf(line, "%*d %*d %*s %*s %511s %511s", p, opts) != 2 || strcmp(p, mp) != 0) continue;
        char want[64];
        snprintf(want, sizeof want, ",%s,", opt);
        char all[520];
        snprintf(all, sizeof all, ",%s,", opts);
        r = strstr(all, want) != 0;
    }
    fclose(f);
    return r;
}

static int copy(const char *from, const char *to) {
    int in = open(from, O_RDONLY), out = open(to, O_CREAT | O_WRONLY | O_TRUNC, 0755);
    char buf[65536];
    int n, ok = in >= 0 && out >= 0;
    while (ok && (n = read(in, buf, sizeof buf)) > 0) ok = write(out, buf, n) == n;
    close(in);
    close(out);
    return ok;
}

// runs is 0 when prog execs (and exits 42), else the execve errno.
static int runs(const char *prog) {
    int p[2];
    pipe(p);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        close(p[0]);
        execl(prog, prog, "child", (char *)0);
        int e = errno;
        write(p[1], &e, sizeof e);
        _exit(1);
    }
    close(p[1]);
    int e = 0;
    read(p[0], &e, sizeof e);
    close(p[0]);
    int st = 0;
    waitpid(pid, &st, 0);
    return e ? e : WIFEXITED(st) && WEXITSTATUS(st) == 42 ? 0 : -1;
}

static int opens(const char *p) {
    int fd = open(p, O_RDONLY);
    if (fd < 0) return errno;
    close(fd);
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "child") == 0) return 42;
    setvbuf(stdout, 0, _IONBF, 0);
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(mk("/mf") && mk("/mf/x") && mount("none", "/mf/x", "tmpfs", MS_NOEXEC, 0) == 0, "noexec tmpfs");
    CHECK(copy(argv[0], "/mf/x/prog"), "copy the program");
    CHECK(has_opt("/mf/x", "noexec") == 1, "mountinfo shows noexec");
    CHECK(runs("/mf/x/prog") == EACCES, "a program on a noexec mount: %d", runs("/mf/x/prog"));
    CHECK(mk("/mf/y") && mount("/mf/x", "/mf/y", 0, MS_BIND, 0) == 0, "bind it");
    CHECK(has_opt("/mf/y", "noexec") == 1 && runs("/mf/y/prog") == EACCES, "a bind keeps its source's noexec");
    CHECK(mount("none", "/mf/y", 0, MS_REMOUNT | MS_BIND, 0) == 0, "remount the bind without noexec");
    CHECK(has_opt("/mf/y", "noexec") == 0 && runs("/mf/y/prog") == 0, "the bind execs: %d", runs("/mf/y/prog"));
    CHECK(runs("/mf/x/prog") == EACCES, "its source is still noexec");
    CHECK(mount("none", "/mf/x", 0, MS_REMOUNT, 0) == 0 && runs("/mf/x/prog") == 0, "a remount clears noexec");
    CHECK(mount("none", "/mf/x", 0, MS_REMOUNT | MS_BIND | MS_NOEXEC | MS_NOSUID, 0) == 0, "remount noexec,nosuid");
    CHECK(has_opt("/mf/x", "noexec") == 1 && has_opt("/mf/x", "nosuid") == 1 && runs("/mf/x/prog") == EACCES, "noexec again");

    CHECK(mk("/mf/d") && mount("none", "/mf/d", "tmpfs", MS_NODEV, 0) == 0, "nodev tmpfs");
    if (mknod("/mf/d/null", S_IFCHR | 0666, makedev(1, 3)) == 0) {
        CHECK(opens("/mf/d/null") == EACCES, "a device on a nodev mount: %d", opens("/mf/d/null"));
        CHECK(mount("none", "/mf/d", 0, MS_REMOUNT, 0) == 0 && opens("/mf/d/null") == 0, "opens once nodev is cleared");
        printf("nodev checked\n");
    } else {
        CHECK(errno == EPERM, "mknod");
    }
    DONE();
}
