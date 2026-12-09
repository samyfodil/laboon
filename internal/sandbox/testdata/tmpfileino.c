// tmpfileino.c -- linkat of an O_TMPFILE file names the open object itself,
// as Linux links its inode: the name has the descriptor's inode, a write
// through either is read through the other, st_nlink goes 0 -> 1 -> 2 and a
// second linkat works; once its names are gone it cannot be linked again, an
// O_TMPFILE|O_EXCL file is never linked (ENOENT), a link across mounts fails
// EXDEV, before O_EXCL's ENOENT, and AT_EMPTY_PATH needs CAP_DAC_READ_SEARCH
// (ENOENT without). A memfd lives on shmem's internal mount, so a link of it
// anywhere fails EXDEV.
#include "t.h"
#include <linux/capability.h>
#include <sys/mman.h>
#include <sys/stat.h>

static int dac_read_search(void) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2];
    if (syscall(SYS_capget, &h, d) != 0)
        return 0;
    return (d[0].effective >> CAP_DAC_READ_SEARCH) & 1;
}

static int lnk(int fd, const char *name) {
    char p[64];
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    return linkat(AT_FDCWD, p, AT_FDCWD, name, AT_SYMLINK_FOLLOW) == 0 ? 0 : errno;
}

static nlink_t nlinks(int fd) {
    struct stat st;
    return fstat(fd, &st) == 0 ? st.st_nlink : (nlink_t)-1;
}

static void in(const char *dir, const char *other) {
    char a[256], b[256], x[256], buf[16];
    snprintf(a, sizeof a, "%s/tmpfileino-a", dir);
    snprintf(b, sizeof b, "%s/tmpfileino-b", dir);
    snprintf(x, sizeof x, "%s/tmpfileino-x", other);
    unlink(a);
    unlink(b);
    unlink(x);

    int fd = open(dir, O_TMPFILE | O_RDWR, 0640);
    CHECK(fd >= 0, "%s: O_TMPFILE", dir);
    CHECK(nlinks(fd) == 0, "%s: unnamed nlink %lu", dir, (unsigned long)nlinks(fd));
    CHECK(pwrite(fd, "hello", 5, 0) == 5, "%s: write", dir);
    CHECK(lnk(fd, a) == 0, "%s: linkat", dir);
    struct stat fs, ns;
    CHECK(fstat(fd, &fs) == 0 && stat(a, &ns) == 0, "%s: stat", dir);
    CHECK(fs.st_ino == ns.st_ino && fs.st_dev == ns.st_dev, "%s: name ino %lu fd ino %lu", dir,
          (unsigned long)ns.st_ino, (unsigned long)fs.st_ino);
    CHECK(fs.st_nlink == 1 && ns.st_nlink == 1, "%s: linked nlink %lu %lu", dir, (unsigned long)fs.st_nlink,
          (unsigned long)ns.st_nlink);
    CHECK((ns.st_mode & 07777) == 0640, "%s: mode %o", dir, ns.st_mode & 07777);

    int nf = open(a, O_RDWR);
    CHECK(nf >= 0, "%s: open name", dir);
    memset(buf, 0, sizeof buf);
    CHECK(pread(nf, buf, sizeof buf, 0) == 5 && !memcmp(buf, "hello", 5), "%s: name reads %s", dir, buf);
    CHECK(pwrite(fd, "J", 1, 0) == 1, "%s: write fd", dir);
    CHECK(pread(nf, buf, 1, 0) == 1 && buf[0] == 'J', "%s: name sees fd write %c", dir, buf[0]);
    CHECK(pwrite(nf, "world!", 6, 5) == 6, "%s: write name", dir);
    memset(buf, 0, sizeof buf);
    CHECK(pread(fd, buf, sizeof buf, 0) == 11 && !memcmp(buf, "Jelloworld!", 11), "%s: fd sees name write %s", dir,
          buf);
    close(nf);

    CHECK(lnk(fd, b) == 0, "%s: linkat again", dir);
    CHECK(nlinks(fd) == 2, "%s: twice-linked nlink %lu", dir, (unsigned long)nlinks(fd));
    CHECK(stat(b, &ns) == 0 && ns.st_ino == fs.st_ino && ns.st_nlink == 2, "%s: second name", dir);
    CHECK(lnk(fd, x) == EXDEV, "%s: across mounts: %d", dir, lnk(fd, x));

    CHECK(unlink(a) == 0 && unlink(b) == 0, "%s: unlink", dir);
    CHECK(nlinks(fd) == 0, "%s: unlinked nlink %lu", dir, (unsigned long)nlinks(fd));
    CHECK(lnk(fd, a) == ENOENT && access(a, F_OK) != 0, "%s: relink after its names went", dir);
    close(fd);

    fd = open(dir, O_TMPFILE | O_EXCL | O_RDWR, 0600);
    CHECK(fd >= 0, "%s: O_TMPFILE|O_EXCL", dir);
    CHECK(lnk(fd, a) == ENOENT && access(a, F_OK) != 0, "%s: O_EXCL linkat", dir);
    CHECK(lnk(fd, x) == EXDEV, "%s: O_EXCL across mounts: %d", dir, lnk(fd, x));
    errno = 0;
    CHECK(linkat(fd, "", AT_FDCWD, a, AT_EMPTY_PATH) != 0 && errno == ENOENT, "%s: O_EXCL AT_EMPTY_PATH", dir);
    close(fd);

    fd = open(dir, O_TMPFILE | O_RDWR, 0600);
    CHECK(fd >= 0, "%s: O_TMPFILE again", dir);
    int r = linkat(fd, "", AT_FDCWD, a, AT_EMPTY_PATH) == 0 ? 0 : errno;
    if (dac_read_search()) {
        CHECK(r == 0 && fstat(fd, &fs) == 0 && stat(a, &ns) == 0 && fs.st_ino == ns.st_ino && fs.st_nlink == 1,
              "%s: AT_EMPTY_PATH: %d", dir, r);
    } else {
        CHECK(r == ENOENT && access(a, F_OK) != 0, "%s: AT_EMPTY_PATH without CAP_DAC_READ_SEARCH: %d", dir, r);
    }
    close(fd);
    unlink(a);

    fd = memfd_create("tmpfileino", 0);
    CHECK(fd >= 0 && write(fd, "m", 1) == 1, "memfd_create");
    CHECK(lnk(fd, a) == EXDEV && access(a, F_OK) != 0, "%s: memfd linkat: %d", dir, lnk(fd, a));
    r = linkat(fd, "", AT_FDCWD, a, AT_EMPTY_PATH) == 0 ? 0 : errno;
    CHECK(r == (dac_read_search() ? EXDEV : ENOENT) && access(a, F_OK) != 0, "%s: memfd AT_EMPTY_PATH: %d", dir, r);
    close(fd);
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    in("/tmp", "/dev/shm");
    in("/dev/shm", "/tmp");
    DONE();
}
