// nscaps.c -- capabilities are checked in the user namespace Linux checks
// them in: root of a new user namespace may not mount, unmount or pivot_root
// in the mount namespace, nor set the names of the UTS namespace, its parent
// owns, until it makes its own; may not make a device node, lower its nice
// value, take a real-time policy or I/O class, all of which need the initial
// namespace's capability; may not signal, renice or read the memory of a
// process of another uid outside it; has no DAC override or CAP_FOWNER over
// a file whose owner it does not map; and may not setns into a UTS, network
// or pid namespace its parent owns. Root without CAP_SYS_NICE may not renice
// another uid's process. chroot needs CAP_SYS_CHROOT, which root of the new
// namespace holds.
#include "t.h"
#include <linux/capability.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>

static int wr(const char *p, const char *s) {
    int fd = open(p, O_WRONLY);
    if (fd < 0) return errno;
    int r = write(fd, s, strlen(s)), e = errno;
    close(fd);
    return r < 0 ? e : 0;
}

// enter makes the caller root of a new user namespace that maps its uid and
// gid alone, as 0.
static int enter(void) {
    char b[64];
    uid_t u = geteuid();
    gid_t g = getegid();
    if (unshare(CLONE_NEWUSER) != 0) return 1;
    snprintf(b, sizeof b, "0 %d 1", u);
    if (wr("/proc/self/uid_map", b) || wr("/proc/self/setgroups", "deny")) return 2;
    snprintf(b, sizeof b, "0 %d 1", g);
    return wr("/proc/self/gid_map", b) ? 3 : 0;
}

static int dropcap(int cap) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2];
    if (syscall(SYS_capget, &h, d)) return -1;
    d[cap / 32].effective &= ~(1u << (cap % 32));
    return syscall(SYS_capset, &h, d);
}

static int e(long r) { return r < 0 ? errno : 0; }

// in runs fn in a child and returns its exit status, -1 if it did not exit.
static int in(int (*fn)(void)) {
    pid_t p = fork();
    if (p == 0) _exit(fn());
    int st = 0;
    waitpid(p, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

#define TRY(n, cond) \
    if (!(cond)) return n

static int parentOwned(void) {
    TRY(10, enter() == 0);
    TRY(11, e(mount("none", "/mnt", "tmpfs", 0, 0)) == EPERM);
    TRY(12, e(umount2("/proc", MNT_DETACH)) == EPERM);
    TRY(13, e(mount("none", "/", 0, MS_REC | MS_PRIVATE, 0)) == EPERM);
    TRY(14, e(syscall(SYS_pivot_root, "/tmp", "/tmp")) == EPERM);
    TRY(15, e(sethostname("x", 1)) == EPERM && e(setdomainname("x", 1)) == EPERM);
    TRY(16, e(mknod("/tmp/null2", S_IFCHR | 0600, makedev(1, 3))) == EPERM);
    TRY(17, e(setpriority(PRIO_PROCESS, 0, -1)) == EACCES);
    struct sched_param sp = {1};
    TRY(18, e(syscall(SYS_sched_setscheduler, 0, SCHED_RR, &sp)) == EPERM); // musl's wrapper is ENOSYS
    TRY(19, e(syscall(SYS_ioprio_set, 1, 0, 1 << 13)) == EPERM);
    TRY(20, unshare(CLONE_NEWNS | CLONE_NEWUTS) == 0);
    TRY(21, e(mount("none", "/mnt", "tmpfs", 0, 0)) == 0 && e(umount2("/mnt", 0)) == 0);
    TRY(22, e(sethostname("x", 1)) == 0);
    TRY(23, e(chroot("/tmp")) == 0);
    return 0;
}

static pid_t other;

static int otherUid(void) {
    TRY(30, enter() == 0);
    TRY(31, e(kill(other, 0)) == EPERM);
    TRY(32, e(setpriority(PRIO_PROCESS, other, 5)) == EPERM);
    char buf[8];
    struct iovec l = {buf, sizeof buf}, r = {(void *)&other, sizeof buf};
    TRY(33, e(process_vm_readv(other, &l, 1, &r, 1, 0)) == EPERM);
    return 0;
}

static int noNice(void) {
    TRY(40, dropcap(CAP_SYS_NICE) == 0);
    TRY(41, e(setpriority(PRIO_PROCESS, other, 5)) == EPERM);
    return 0;
}

static int unmapped(void) {
    TRY(50, enter() == 0);
    int fd = open("/tmp/secret", O_RDONLY);
    TRY(51, fd < 0 && errno == EACCES);
    TRY(52, e(unlink("/tmp/sticky/f")) == EPERM);
    TRY(53, (fd = open("/tmp/mine", O_RDONLY)) >= 0);
    close(fd);
    return 0;
}

static int nsfd[3];

static int joinParents(void) {
    TRY(60, enter() == 0);
    TRY(61, e(setns(nsfd[0], CLONE_NEWUTS)) == EPERM);
    TRY(62, e(setns(nsfd[1], CLONE_NEWNET)) == EPERM);
    TRY(63, e(setns(nsfd[2], CLONE_NEWPID)) == EPERM);
    return 0;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    int st = in(parentOwned);
    CHECK(st == 0, "the namespaces the parent user namespace owns: step %d", st);

    int p[2], ready[2];
    CHECK(pipe(p) == 0 && pipe(ready) == 0, "pipes");
    other = fork();
    if (other == 0) {
        char c;
        if (setresuid(1234, 1234, 1234) != 0) _exit(1);
        write(ready[1], "r", 1);
        read(p[0], &c, 1);
        _exit(0);
    }
    close(p[0]);
    close(ready[1]);
    char r;
    CHECK(read(ready[0], &r, 1) == 1, "the other uid's process is ready");
    CHECK((st = in(otherUid)) == 0, "a process of another uid outside it: step %d", st);
    CHECK((st = in(noNice)) == 0, "root without CAP_SYS_NICE may not renice it: step %d", st);
    CHECK(kill(other, 0) == 0 && setpriority(PRIO_PROCESS, other, 5) == 0, "root of the parent may");
    write(p[1], "x", 1);
    waitpid(other, 0, 0);

    writefile("/tmp/secret", "s", 0600);
    writefile("/tmp/mine", "s", 0600);
    CHECK(chown("/tmp/secret", 1234, 1234) == 0, "a file of another uid");
    CHECK(mkdir("/tmp/sticky", 01777) == 0 && chmod("/tmp/sticky", 01777) == 0 && chown("/tmp/sticky", 1234, 1234) == 0, "a sticky directory of it");
    writefile("/tmp/sticky/f", "s", 0644);
    CHECK(chown("/tmp/sticky/f", 1234, 1234) == 0, "with a file of it");
    CHECK((st = in(unmapped)) == 0, "no capability over an unmapped owner's file: step %d", st);

    int up[2], down[2];
    CHECK(pipe(up) == 0 && pipe(down) == 0, "pipes");
    pid_t a = fork();
    if (a == 0) {
        char c;
        if (unshare(CLONE_NEWUTS | CLONE_NEWNET | CLONE_NEWPID) != 0) _exit(1);
        // pid_for_children names the pid namespace once a process is in it.
        pid_t init = fork();
        if (init == 0) {
            write(up[1], "x", 1);
            read(down[0], &c, 1);
            _exit(0);
        }
        waitpid(init, 0, 0);
        _exit(0);
    }
    char c;
    CHECK(read(up[0], &c, 1) == 1, "a process in new namespaces");
    char path[64];
    const char *kinds[] = {"uts", "net", "pid_for_children"};
    for (int i = 0; i < 3; i++) {
        snprintf(path, sizeof path, "/proc/%d/ns/%s", a, kinds[i]);
        nsfd[i] = open(path, O_RDONLY);
    }
    CHECK(nsfd[0] >= 0 && nsfd[1] >= 0 && nsfd[2] >= 0, "namespace files of the parent's namespaces");
    CHECK((st = in(joinParents)) == 0, "setns into them from a new user namespace: step %d", st);
    write(down[1], "x", 1);
    waitpid(a, 0, 0);
    DONE();
}
