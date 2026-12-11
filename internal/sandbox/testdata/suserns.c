// suserns.c -- a superblock belongs to a user namespace (s_user_ns) and a
// less privileged mount namespace gets its mounts locked. Root of a new user
// namespace and mount namespace (C, ids 0 and 1 mapped to the initial
// namespace's 1000 and 0):
//   - may not mount proc, sysfs or cgroup2 for namespaces the initial user
//     namespace owns, nor reconfigure the root's superblock (EPERM);
//   - may not unmount or move a mount it inherited (EINVAL), bind a tree
//     with such a mount below it without MS_REC (EINVAL), nor clear a
//     read-only, nosuid, nodev or noexec flag or change the atime flags that
//     mount had (EPERM), though it may set them;
//   - owns the tmpfs it mounts: its root is the mounter's fsuid and fsgid,
//     or the ids uid= and gid= name, which must be mapped (EINVAL).
// Root of the initial user namespace, joining C's mount namespace (H):
//   - may not create a name there, nor chown to an id, that C's user
//     namespace does not map (EOVERFLOW);
//   - may not open a device node on it (EACCES), nor gain ids by running a
//     set-user-ID program from it, which it can from a superblock of its own;
//   - records file capabilities there with their root id as C's user
//     namespace names it: a revision 2 value is C's root, which it reads back
//     as revision 3 for 1000, and a root id C does not map is EINVAL.
#include "t.h"
#include <sched.h>
#include <sys/fsuid.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/xattr.h>

#define D "/tmp/sut"

static char self[1 << 22];
static int selfLen;

static int e(long r) { return r < 0 ? errno : 0; }

static int wr(const char *p, const char *s) {
    int fd = open(p, O_WRONLY);
    if (fd < 0) return errno;
    int r = write(fd, s, strlen(s)), err = errno;
    close(fd);
    return r < 0 ? err : 0;
}

static void place(const char *path, int mode) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0700);
    CHECK(fd >= 0 && write(fd, self, selfLen) == selfLen, "write %s", path);
    close(fd);
    CHECK(chmod(path, mode) == 0, "chmod %s", path);
}

static uid_t owner(const char *p) {
    struct stat st;
    return stat(p, &st) == 0 ? st.st_uid : (uid_t)-2;
}

// euidAfter runs prog as uid 2 and returns the effective uid it gets.
static int euidAfter(const char *prog) {
    pid_t p = fork();
    if (p == 0) {
        if (setresuid(2, 2, 2) != 0) _exit(100);
        execl(prog, prog, "euid", (char *)0);
        _exit(101);
    }
    int st = 0;
    waitpid(p, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static void inside(void) {
    const unsigned long pseudo = MS_NOSUID | MS_NODEV | MS_NOEXEC;
    CHECK(e(mount("proc", "/tmp", "proc", 0, 0)) == EPERM, "proc for the initial pid namespace");
    CHECK(e(mount("sysfs", "/tmp", "sysfs", 0, 0)) == EPERM, "sysfs for the initial network namespace");
    CHECK(e(mount("cgroup2", "/tmp", "cgroup2", 0, 0)) == EPERM, "cgroup2 for the initial cgroup namespace");
    CHECK(e(mount(0, "/", 0, MS_REMOUNT | MS_RDONLY, 0)) == EPERM, "reconfigure the root superblock");

    CHECK(e(umount2(D "/sul", 0)) == EINVAL, "umount an inherited mount");
    CHECK(e(umount2(D "/sul", MNT_DETACH)) == EINVAL, "detach an inherited mount");
    CHECK(e(mount(D "/sul", D "/mv", 0, MS_MOVE, 0)) == EINVAL, "move an inherited mount");
    CHECK(e(mount(D, D "/mv", 0, MS_BIND, 0)) == EINVAL, "bind over a locked mount");
    CHECK(e(mount(D, D "/mv", 0, MS_BIND | MS_REC, 0)) == 0, "rbind over a locked mount");
    CHECK(e(umount2(D "/mv", MNT_DETACH)) == 0, "detach the rbind");
    CHECK(e(mount(D "/sul", D "/mv", 0, MS_BIND, 0)) == 0, "bind a locked mount itself");
    CHECK(e(umount2(D "/mv", 0)) == 0, "umount that bind");

    const unsigned long rb = MS_REMOUNT | MS_BIND;
    CHECK(e(mount(0, D "/sul2", 0, rb | MS_NOATIME, 0)) == EPERM, "clear a locked nosuid");
    CHECK(e(mount(0, D "/sul2", 0, rb | MS_NOSUID | MS_RELATIME, 0)) == EPERM, "change locked atime");
    CHECK(e(mount(0, D "/sul2", 0, rb | MS_NOSUID | MS_NOATIME | MS_NODEV, 0)) == 0, "set nodev");
    CHECK(e(mount(0, D "/sul2", 0, rb | MS_NOSUID | MS_NOATIME | MS_RDONLY, 0)) == 0, "set read-only");
    CHECK(e(mount(0, D "/sul2", 0, rb | MS_NOSUID | MS_NOATIME, 0)) == 0, "clear an unlocked read-only");
    CHECK(e(mount(0, D "/sul2", 0, rb | MS_NOSUID, 0)) == 0, "keep atime by naming none");
    CHECK(e(mount(0, "/sys", 0, rb | pseudo, 0)) == EPERM, "clear /sys's locked read-only");
    CHECK(e(mount(0, "/sys", 0, rb | pseudo | MS_RDONLY, 0)) == 0, "keep /sys's flags");

    CHECK(e(mount("t", D "/sun", "tmpfs", 0, "mode=0777")) == 0, "tmpfs of its own");
    CHECK(owner(D "/sun") == 0, "its root is the mounter's: %d", owner(D "/sun"));
    CHECK(e(mount("t", D "/mv", "tmpfs", 0, "uid=1,gid=1")) == 0 && owner(D "/mv") == 1, "uid=1: %d", owner(D "/mv"));
    umount2(D "/mv", 0);
    CHECK(e(mount("t", D "/mv", "tmpfs", 0, "uid=7")) == EINVAL, "uid= of an unmapped id");
}

struct caps3 {
    unsigned magic, perm0, inh0, perm1, inh1, rootid;
};

static void fcaps(void) {
    struct caps3 c = {0x02000000, 1u << 10, 0, 0, 0, 0};
    CHECK(setxattr(D "/sun/f0", "security.capability", &c, 20, 0) == 0, "set revision 2 caps");
    struct caps3 r = {0};
    long n = getxattr(D "/sun/f0", "security.capability", &r, sizeof r);
    CHECK(n == 24 && r.magic == 0x03000000 && r.rootid == 1000, "read as revision 3 for C's root: %ld %x %u", n, r.magic, r.rootid);
    c.magic = 0x03000000;
    c.rootid = 5;
    CHECK(e(setxattr(D "/sun/f0", "security.capability", &c, 24, 0)) == EINVAL, "a root id C does not map");
    c.rootid = 0;
    CHECK(setxattr(D "/sun/f0", "security.capability", &c, 24, 0) == 0, "C's 1 is the initial 0");
    n = getxattr(D "/sun/f0", "security.capability", &r, sizeof r);
    CHECK(n == 20 && r.magic == 0x02000000, "read as revision 2: %ld %x", n, r.magic);
    CHECK(removexattr(D "/sun/f0", "security.capability") == 0, "remove caps");
}

// helper joins C's mount namespace from the initial user namespace.
static void helper(pid_t c) {
    char p[64];
    snprintf(p, sizeof p, "/proc/%d/ns/mnt", c);
    int ns = open(p, O_RDONLY);
    CHECK(ns >= 0 && setns(ns, CLONE_NEWNS) == 0 && chdir("/") == 0, "join");
    CHECK(owner(D "/sun") == 1000, "C's tmpfs root is its 1000: %d", owner(D "/sun"));

    int fd = open(D "/sun/f0", O_CREAT | O_WRONLY, 0644);
    CHECK(fd >= 0, "create as an id C maps");
    close(fd);
    setfsuid(5);
    CHECK(e(open(D "/sun/f5", O_CREAT | O_WRONLY, 0644)) == EOVERFLOW, "create as an id C does not map");
    CHECK(e(mkdir(D "/sun/d5", 0755)) == EOVERFLOW, "mkdir as an id C does not map");
    setfsuid(0);
    setfsgid(5);
    CHECK(e(mkdir(D "/sun/g5", 0755)) == EOVERFLOW, "mkdir as a group C does not map");
    setfsgid(0);
    CHECK(e(chown(D "/sun/f0", 5, -1)) == EOVERFLOW, "chown to a uid C does not map");
    CHECK(e(chown(D "/sun/f0", -1, 5)) == EOVERFLOW, "chown to a gid C does not map");
    CHECK(e(chown(D "/sun/f0", 1000, 1000)) == 0, "chown to C's root");
    fcaps();

    CHECK(e(mknod(D "/sun/nul", S_IFCHR | 0666, makedev(1, 3))) == 0, "mknod on C's tmpfs");
    CHECK(e(open(D "/sun/nul", O_RDONLY)) == EACCES, "open a device on C's superblock");
    CHECK(e(mknod(D "/sul/nul", S_IFCHR | 0666, makedev(1, 3))) == 0, "mknod on its own tmpfs");
    fd = open(D "/sul/nul", O_RDONLY);
    CHECK(fd >= 0, "open a device on its own superblock");
    close(fd);

    place(D "/sun/idprog", 04755);
    CHECK(euidAfter(D "/sun/idprog") == 2, "set-user-ID from C's superblock: %d", euidAfter(D "/sun/idprog"));
    CHECK(euidAfter(D "/sul/idprog") == 0, "set-user-ID from its own: %d", euidAfter(D "/sul/idprog"));
}

static int reap(pid_t p) {
    int st = 0;
    waitpid(p, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 100;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "euid") == 0) return geteuid();
    int fd = open("/proc/self/exe", O_RDONLY);
    selfLen = readall(fd, self, sizeof self);
    close(fd);
    mkdir("/tmp", 01777);
    mkdir(D, 0755);
    mkdir(D "/sun", 0777);
    mkdir(D "/sul", 0755);
    mkdir(D "/sul2", 0755);
    mkdir(D "/mv", 0755);
    CHECK(mount("t", D "/sul", "tmpfs", 0, "mode=0755") == 0, "tmpfs");
    CHECK(mount("t", D "/sul2", "tmpfs", MS_NOSUID | MS_NOATIME, 0) == 0, "nosuid noatime tmpfs");
    place(D "/sul/idprog", 04755);

    int ready[2], go[2], done[2];
    CHECK(pipe(ready) == 0 && pipe(go) == 0 && pipe(done) == 0, "pipes");
    char b;
    pid_t c = fork();
    if (c == 0) {
        if (unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0) _exit(90);
        write(ready[1], "u", 1);
        if (read(go[0], &b, 1) != 1) _exit(91);
        if (setresuid(0, 0, 0) || setresgid(0, 0, 0)) _exit(92);
        inside();
        write(ready[1], "m", 1);
        read(done[0], &b, 1);
        _exit(fails);
    }
    CHECK(read(ready[0], &b, 1) == 1 && b == 'u', "child in its namespaces");
    char p[64];
    const char *m = "0 1000 1\n1 0 1\n";
    snprintf(p, sizeof p, "/proc/%d/uid_map", c);
    CHECK(wr(p, m) == 0, "uid_map");
    snprintf(p, sizeof p, "/proc/%d/setgroups", c);
    CHECK(wr(p, "deny") == 0, "setgroups");
    snprintf(p, sizeof p, "/proc/%d/gid_map", c);
    CHECK(wr(p, m) == 0, "gid_map");
    write(go[1], "g", 1);
    CHECK(read(ready[0], &b, 1) == 1 && b == 'm', "child mounted");

    pid_t h = fork();
    if (h == 0) {
        helper(c);
        _exit(fails);
    }
    CHECK(reap(h) == 0, "helper");
    write(done[1], "d", 1);
    CHECK(reap(c) == 0, "child");
    umount2(D "/sul", MNT_DETACH);
    umount2(D "/sul2", MNT_DETACH);
    DONE();
}
