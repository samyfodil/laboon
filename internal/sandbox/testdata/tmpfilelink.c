// tmpfilelink.c -- /proc/self/fd/<n> of an O_TMPFILE file reads as Linux's
// d_path of it: "#<ino> (deleted)" in the directory it was made in, <ino>
// its inode number, also once linkat gave it names, and for an O_PATH
// descriptor opened through the link.
#include "t.h"
#include <sys/stat.h>

static const char *lnk(int fd) {
    static char bufs[4][512];
    static int n;
    char *b = bufs[n++ % 4], p[64];
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    int r = readlink(p, b, sizeof bufs[0] - 1);
    b[r < 0 ? 0 : r] = 0;
    return b;
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    const char *dir = argc > 1 ? argv[1] : "/tmp";
    int fd = open(dir, O_TMPFILE | O_RDWR, 0600);
    CHECK(fd >= 0, "O_TMPFILE");
    struct stat st;
    CHECK(fstat(fd, &st) == 0, "fstat");
    char want[512], p[64], name[512];
    snprintf(want, sizeof want, "%s/#%lu (deleted)", dir, (unsigned long)st.st_ino);
    CHECK(!strcmp(lnk(fd), want), "link %s want %s", lnk(fd), want);
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    int op = open(p, O_PATH);
    CHECK(op >= 0 && !strcmp(lnk(op), want), "O_PATH through the link: %s want %s", lnk(op), want);
    snprintf(name, sizeof name, "%s/tmpfilelink-named", dir);
    unlink(name);
    CHECK(write(fd, "x", 1) == 1 && linkat(AT_FDCWD, p, AT_FDCWD, name, AT_SYMLINK_FOLLOW) == 0, "linkat");
    CHECK(!strcmp(lnk(fd), want), "linked: %s want %s", lnk(fd), want);
    char again[520];
    snprintf(again, sizeof again, "%s-2", name);
    unlink(again);
    CHECK(linkat(AT_FDCWD, p, AT_FDCWD, again, AT_SYMLINK_FOLLOW) == 0, "linkat again");
    CHECK(!strcmp(lnk(fd), want), "linked twice: %s want %s", lnk(fd), want);
    unlink(name);
    unlink(again);
    DONE();
}
