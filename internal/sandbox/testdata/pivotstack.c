// pivotstack.c -- runc's pivot_root(".", "."): the old root is stacked on the
// new one and detached from it, so the new root becomes the namespace's root
// mount. The new root here lies inside a bind of the data directory on itself
// (as dockerd binds /var/lib/docker), a child of the old root that goes with
// it; the new root's own mounts (its /dev) must stay reachable.
#include "t.h"
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>

static int can_open(const char *p) {
    int fd = open(p, O_RDONLY);
    if (fd < 0) return 0;
    close(fd);
    return 1;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    CHECK(unshare(CLONE_NEWNS) == 0, "unshare");
    CHECK(mount("", "/", 0, MS_REC | MS_SLAVE, 0) == 0, "rslave");
    CHECK(mkdir("/data", 0755) == 0 && mount("/data", "/data", 0, MS_BIND, 0) == 0, "data bind");
    CHECK(mount("", "/data", 0, MS_PRIVATE, 0) == 0, "data private");
    CHECK(mkdir("/data/r", 0755) == 0 && mkdir("/data/r/dev", 0755) == 0, "mkdir");
    CHECK(mount("/data/r", "/data/r", 0, MS_BIND | MS_REC, 0) == 0, "root bind");
    CHECK(mount("tmpfs", "/data/r/dev", "tmpfs", 0, 0) == 0, "dev tmpfs");
    writefile("/data/r/dev/x", "x\n", 0644);
    writefile("/data/r/top", "t\n", 0644);
    int oldroot = open("/", O_DIRECTORY | O_RDONLY), newroot = open("/data/r", O_DIRECTORY | O_RDONLY);
    CHECK(fchdir(newroot) == 0, "fchdir new");
    CHECK(syscall(SYS_pivot_root, ".", ".") == 0, "pivot_root");
    CHECK(fchdir(oldroot) == 0, "fchdir old");
    CHECK(mount("", ".", 0, MS_SLAVE | MS_REC, 0) == 0, "rslave old");
    CHECK(umount2(".", MNT_DETACH) == 0, "detach old");
    CHECK(chdir("/") == 0, "chdir /");
    CHECK(can_open("/top"), "/top");
    CHECK(can_open("/dev/x"), "/dev/x");
    DONE();
}
