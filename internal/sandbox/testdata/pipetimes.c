// pipetimes.c -- a pipe's inode times move as Linux's pipe_read and
// pipe_write move them: a write of data sets mtime and ctime, a read of data
// sets atime (pipefs has no relatime: every read), an empty one sets nothing,
// and both ends report the one inode's times, also after futimens set them.
#include "t.h"
#include <sys/stat.h>
#include <sys/uio.h>

static int p[2];
static time_t pastAt;

static struct stat st(int end) {
    struct stat s;
    CHECK(fstat(p[end], &s) == 0, "fstat");
    return s;
}

static int before(struct timespec a, struct timespec b) {
    return a.tv_sec < b.tv_sec || (a.tv_sec == b.tv_sec && a.tv_nsec < b.tv_nsec);
}

static int same(struct timespec a, struct timespec b) {
    return a.tv_sec == b.tv_sec && a.tv_nsec == b.tv_nsec;
}

// past sets atime and mtime well back, atime after mtime as a read after a
// write leaves them, where relatime would not update atime.
static void past(void) {
    pastAt = time(0);
    struct timespec ts[2] = {{pastAt - 100, 0}, {pastAt - 200, 0}};
    CHECK(futimens(p[0], ts) == 0, "futimens");
}

int main(void) {
    char c[2];
    CHECK(pipe(p) == 0, "pipe");

    past();
    struct stat a = st(0), b = st(1);
    CHECK(same(a.st_atim, b.st_atim) && same(a.st_mtim, b.st_mtim) && same(a.st_ctim, b.st_ctim), "ends differ");
    CHECK(a.st_mtim.tv_sec == pastAt - 200, "futimens mtime %ld", (long)a.st_mtim.tv_sec);

    CHECK(write(p[1], "", 0) == 0, "empty write");
    b = st(1);
    CHECK(same(b.st_mtim, a.st_mtim) && same(b.st_ctim, a.st_ctim), "an empty write set mtime or ctime");

    CHECK(write(p[1], "xy", 2) == 2, "write");
    b = st(0);
    CHECK(before(a.st_mtim, b.st_mtim) && b.st_mtim.tv_sec >= time(0) - 1, "write left mtime %ld", (long)b.st_mtim.tv_sec);
    CHECK(!before(b.st_ctim, a.st_ctim) && same(b.st_mtim, b.st_ctim), "write: ctime %ld.%09ld mtime %ld.%09ld", (long)b.st_ctim.tv_sec, b.st_ctim.tv_nsec, (long)b.st_mtim.tv_sec, b.st_mtim.tv_nsec);
    CHECK(same(b.st_atim, a.st_atim), "write set atime");
    a = b;

    CHECK(read(p[0], c, 0) == 0, "empty read");
    b = st(0);
    CHECK(same(b.st_atim, a.st_atim), "an empty read set atime");

    CHECK(read(p[0], c, 1) == 1, "read");
    b = st(1);
    CHECK(before(a.st_atim, b.st_atim) && b.st_atim.tv_sec >= time(0) - 1, "read left atime %ld", (long)b.st_atim.tv_sec);
    CHECK(same(b.st_mtim, a.st_mtim) && same(b.st_ctim, a.st_ctim), "read set mtime or ctime");

    past();
    a = st(0);
    CHECK(read(p[0], c, 1) == 1, "read again");
    b = st(0);
    CHECK(before(a.st_atim, b.st_atim), "a read after one with no write since left atime");
    CHECK(same(b.st_mtim, a.st_mtim), "read again set mtime");

    struct iovec v = {"z", 1};
    past();
    a = st(0);
    CHECK(writev(p[1], &v, 1) == 1, "writev");
    b = st(0);
    CHECK(before(a.st_mtim, b.st_mtim), "writev left mtime");
    DONE();
}
