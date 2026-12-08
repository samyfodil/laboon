// pidfdinfo.c -- a pidfd's fdinfo names its process in the pid namespace of
// the proc mount it is read through, as Linux's pidfd_show_fdinfo: Pid is its
// pid there (0 when it is not there, still its pid while a zombie, -1 once
// reaped), and NSpid its pids from there down to its own namespace.
#include "t.h"
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>

static int mk(const char *p) { return mkdir(p, 0755) == 0 || errno == EEXIST; }

static int pidfd(pid_t p) { return syscall(SYS_pidfd_open, p, 0); }

// shows is whether the pidfd fd's fdinfo, read through the proc mount at
// proc, has the lines Pid and NSpid.
static int shows(const char *proc, int fd, const char *pid, const char *nspid) {
    char p[64], b[1024], want[128];
    snprintf(p, sizeof p, "%s/self/fdinfo/%d", proc, fd);
    int f = open(p, O_RDONLY);
    if (f < 0) return 0;
    readall(f, b, sizeof b);
    close(f);
    snprintf(want, sizeof want, "\nPid:\t%s\nNSpid:\t%s\n", pid, nspid);
    if (!strstr(b, want)) printf("%s: %s", p, strstr(b, "Pid:") ? strstr(b, "Pid:") : b);
    return strstr(b, want) != 0;
}

// inner runs as pid 1 of the new namespace, with its parent's pidfd up.
static int inner(int up, pid_t outer) {
    char o[16], s[32];
    CHECK(mount("proc", "/mnt/p1", "proc", 0, 0) == 0, "mount the new namespace's proc");
    snprintf(o, sizeof o, "%d", outer);
    CHECK(shows("/mnt/p0", up, o, o), "the parent in the outer proc");
    CHECK(shows("/mnt/p1", up, "0", "0"), "the parent is not in the inner proc");

    int p[2], q[2];
    CHECK(pipe(p) == 0 && pipe(q) == 0, "pipes");
    fflush(stdout);
    pid_t g = fork();
    if (g == 0) {
        char me[16] = {0}, c;
        close(q[1]);
        int n = readlink("/mnt/p0/self", me, sizeof me - 1);
        write(p[1], me, n > 0 ? n + 1 : 1);
        read(q[0], &c, 1);
        _exit(0);
    }
    close(q[0]);
    char gout[16] = {0};
    CHECK(read(p[0], gout, sizeof gout) > 0 && atoi(gout) > 0, "the grandchild's outer pid");
    int gf = pidfd(g);
    CHECK(gf >= 0 && g == 2, "pidfd of pid 2");
    snprintf(s, sizeof s, "%s\t2", gout);
    CHECK(shows("/mnt/p0", gf, gout, s), "the grandchild in the outer proc");
    CHECK(shows("/mnt/p1", gf, "2", "2"), "the grandchild in the inner proc");
    close(q[1]);
    siginfo_t si;
    CHECK(waitid(P_PID, g, &si, WEXITED | WNOWAIT) == 0, "the grandchild exits");
    CHECK(shows("/mnt/p0", gf, gout, s) && shows("/mnt/p1", gf, "2", "2"), "a zombie keeps its pid");
    CHECK(waitpid(g, 0, 0) == g, "reap");
    CHECK(shows("/mnt/p0", gf, "-1", "-1") && shows("/mnt/p1", gf, "-1", "-1"), "a reaped process is -1");
    return fails;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    char s[32], k[16];
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(mount("none", "/mnt", "tmpfs", 0, 0) == 0 && mk("/mnt/p0") && mk("/mnt/p1"), "mount points");
    CHECK(mount("proc", "/mnt/p0", "proc", 0, 0) == 0, "mount the outer proc");
    pid_t me = getpid();
    int up = pidfd(me);
    snprintf(s, sizeof s, "%d", me);
    CHECK(up >= 0 && shows("/mnt/p0", up, s, s), "its own pidfd");
    CHECK(unshare(CLONE_NEWPID) == 0, "a new pid namespace for children");
    fflush(stdout);
    pid_t kid = fork();
    if (kid == 0) _exit(inner(up, me));
    int kf = pidfd(kid);
    snprintf(k, sizeof k, "%d", kid);
    snprintf(s, sizeof s, "%d\t1", kid);
    CHECK(kf >= 0 && shows("/mnt/p0", kf, k, s), "the child in the outer proc");
    int st = 0;
    CHECK(waitpid(kid, &st, 0) == kid && WIFEXITED(st) && WEXITSTATUS(st) == 0, "the child passed");
    CHECK(shows("/mnt/p0", kf, "-1", "-1"), "the reaped child");
    umount2("/mnt/p1", MNT_DETACH);
    CHECK(umount("/mnt/p0") == 0 && umount("/mnt") == 0, "unmount");
    DONE();
}
