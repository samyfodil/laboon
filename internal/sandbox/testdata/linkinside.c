// linkinside.c -- symlinks made in the directory argv[1] behave as Linux's:
// lstat, readlink, d_type, resolution through them, a hard link to one and a
// rename of one, and open with O_NOFOLLOW fails ELOOP. With argv[2], the
// host's link hm/s/l -> ../../x keeps its target in a directory moved up.
#include "t.h"
#include <dirent.h>
#include <sys/stat.h>

static char *at(const char *d, const char *n) {
    static char b[4][512];
    static int i;
    char *p = b[i++ & 3];
    snprintf(p, 512, "%s/%s", d, n);
    return p;
}

static void islink(const char *p, const char *want) {
    struct stat st;
    char b[256];
    CHECK(lstat(p, &st) == 0 && S_ISLNK(st.st_mode) && st.st_size == (off_t)strlen(want), "lstat %s", p);
    ssize_t n = readlink(p, b, sizeof b);
    CHECK(n == (ssize_t)strlen(want) && memcmp(b, want, n) == 0, "readlink %s", p);
}

int main(int argc, char **argv) {
    const char *d = argc > 1 ? argv[1] : "/tmp";
    CHECK(mkdir(at(d, "sub"), 0755) == 0, "mkdir");
    int fd = open(at(d, "sub/f"), O_CREAT | O_WRONLY, 0644);
    CHECK(fd >= 0 && write(fd, "hi", 2) == 2, "write f");
    close(fd);
    CHECK(symlink("/etc", at(d, "evil")) == 0, "symlink evil");
    CHECK(symlink("sub/f", at(d, "l")) == 0, "symlink l");
    CHECK(symlink("../sub", at(d, "sub/up")) == 0, "symlink up");
    islink(at(d, "evil"), "/etc");
    islink(at(d, "l"), "sub/f");

    char b[8] = {0};
    fd = open(at(d, "l"), O_RDONLY);
    CHECK(fd >= 0 && read(fd, b, sizeof b) == 2 && memcmp(b, "hi", 2) == 0, "read through l");
    close(fd);
    fd = open(at(d, "sub/up/f"), O_RDONLY);
    CHECK(fd >= 0, "open through up");
    close(fd);
    errno = 0;
    CHECK(open(at(d, "l"), O_RDONLY | O_NOFOLLOW) < 0 && errno == ELOOP, "O_NOFOLLOW");

    CHECK(link(at(d, "l"), at(d, "l2")) == 0, "link to a symlink");
    islink(at(d, "l2"), "sub/f");
    CHECK(rename(at(d, "l"), at(d, "l3")) == 0, "rename");
    islink(at(d, "l3"), "sub/f");
    if (argc > 2) {
        CHECK(rename(at(d, "hm/s"), at(d, "hs")) == 0, "move the host's directory up");
        islink(at(d, "hs/l"), "../../x");
    }

    DIR *dir = opendir(d);
    CHECK(dir != NULL, "opendir");
    int links = 0;
    for (struct dirent *e; dir && (e = readdir(dir));) {
        if (e->d_type == DT_LNK)
            links++;
        if (!strcmp(e->d_name, "sub"))
            CHECK(e->d_type == DT_DIR, "sub d_type %d", e->d_type);
    }
    if (dir)
        closedir(dir);
    CHECK(links == 3, "%d DT_LNK entries, want 3", links);
    DONE();
}
