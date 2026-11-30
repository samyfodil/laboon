// stdiofile: standard fds the caller redirected to regular files. Each check
// that fails exits with its own code; nothing is printed, since the fds under
// test are the output.
//   stdiofile out: fd 1 is "pre\n", open for writing at offset 4.
//   stdiofile append: fd 1 is "pre\n", open to append.
//   stdiofile shared: fds 1 and 2 are one open file (2>&1), empty.
//   stdiofile apart: fds 1 and 2 are two opens of one empty file (>f 2>f).
//   stdiofile in: fd 0 is "0123456789", open for reading at offset 2.
//   stdiofile reopen: fd 1 is "hello world\n", open for writing at offset 3.
//   stdiofile unappend: fd 1 is "pre\n", open to append.
//   stdiofile reopenappend: fd 1 is "pre\n", open to append.
#define _GNU_SOURCE
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define EXPECT(n, cond)  \
    do {                 \
        if (!(cond))     \
            _exit(n);    \
    } while (0)

static off_t pos(int fd) { return lseek(fd, 0, SEEK_CUR); }

static off_t size(int fd) {
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
        return -1;
    return st.st_size;
}

static void out(void) {
    EXPECT(10, size(1) == 4);
    EXPECT(11, pos(1) == 4);
    EXPECT(12, (fcntl(1, F_GETFL) & O_ACCMODE) == O_WRONLY);
    EXPECT(13, write(1, "abcdef", 6) == 6);
    EXPECT(14, size(1) == 10 && pos(1) == 10);
    EXPECT(15, ftruncate(1, 8) == 0);
    EXPECT(16, size(1) == 8 && pos(1) == 10);
    EXPECT(17, pwrite(1, "Z", 1, 0) == 1 && pos(1) == 10);
    EXPECT(18, write(1, "!", 1) == 1);
    EXPECT(19, size(1) == 11 && pos(1) == 11);
    char c;
    EXPECT(20, read(1, &c, 1) < 0);
}

static void append(void) {
    EXPECT(30, fcntl(1, F_GETFL) & O_APPEND);
    EXPECT(31, lseek(1, 0, SEEK_SET) == 0);
    EXPECT(32, write(1, "x", 1) == 1);
    EXPECT(33, pos(1) == 5 && size(1) == 5);
}

static void shared(void) {
    EXPECT(40, write(1, "a", 1) == 1);
    EXPECT(41, write(2, "b", 1) == 1);
    EXPECT(42, write(1, "c", 1) == 1);
    EXPECT(43, pos(2) == 3);
    pid_t p = fork();
    if (p == 0) {
        EXPECT(44, write(1, "d", 1) == 1);
        _exit(0);
    }
    int st;
    EXPECT(45, waitpid(p, &st, 0) == p && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    EXPECT(46, pos(1) == 4 && pos(2) == 4);
    int fd = dup(2);
    EXPECT(47, fd >= 0 && write(fd, "e", 1) == 1 && pos(1) == 5);
}

static void apart(void) {
    EXPECT(50, write(1, "aaaa", 4) == 4);
    EXPECT(51, pos(2) == 0);
    EXPECT(52, write(2, "b", 1) == 1);
    EXPECT(53, pos(1) == 4 && pos(2) == 1 && size(1) == 4);
}

static void in(void) {
    char b[8] = {0};
    EXPECT(60, size(0) == 10);
    EXPECT(61, pos(0) == 2);
    EXPECT(62, read(0, b, 3) == 3 && memcmp(b, "234", 3) == 0);
    EXPECT(63, lseek(0, 1, SEEK_CUR) == 6);
    EXPECT(64, read(0, b, 8) == 4 && memcmp(b, "6789", 4) == 0);
    EXPECT(65, read(0, b, 8) == 0);
    EXPECT(66, pread(0, b, 2, 0) == 2 && memcmp(b, "01", 2) == 0 && pos(0) == 10);
    EXPECT(67, write(0, "x", 1) < 0);
    pid_t p = fork();
    if (p == 0) {
        EXPECT(68, lseek(0, -2, SEEK_END) == 8);
        _exit(0);
    }
    int st;
    EXPECT(69, waitpid(p, &st, 0) == p && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    EXPECT(70, pos(0) == 8);
}

static void reopen(void) {
    struct stat a, b;
    EXPECT(80, fstat(1, &a) == 0 && stat("/dev/stdout", &b) == 0);
    EXPECT(81, a.st_dev == b.st_dev && a.st_ino == b.st_ino && S_ISREG(b.st_mode));
    int fd = open("/dev/stdout", O_WRONLY | O_TRUNC);
    EXPECT(82, fd >= 0 && fstat(fd, &b) == 0);
    EXPECT(83, a.st_dev == b.st_dev && a.st_ino == b.st_ino && b.st_size == 0);
    EXPECT(84, write(fd, "XY", 2) == 2);
    EXPECT(85, pos(fd) == 2 && pos(1) == 3 && size(1) == 2);
}

static void unappend(void) {
    EXPECT(90, fcntl(1, F_SETFL, O_WRONLY) == 0 && !(fcntl(1, F_GETFL) & O_APPEND));
    EXPECT(91, pwrite(1, "Z", 1, 1) == 1 && pos(1) == 0);
    EXPECT(92, write(1, "q", 1) == 1 && pos(1) == 1 && size(1) == 4);
}

static void reopenappend(void) {
    int fd = open("/dev/stdout", O_WRONLY);
    EXPECT(100, fd >= 0 && !(fcntl(fd, F_GETFL) & O_APPEND));
    EXPECT(101, pwrite(fd, "Z", 1, 1) == 1 && pos(fd) == 0);
    EXPECT(102, write(fd, "q", 1) == 1 && pos(fd) == 1 && size(fd) == 4);
    EXPECT(103, write(1, "!", 1) == 1 && size(1) == 5);
}

int main(int argc, char **argv) {
    if (argc < 2)
        return 2;
    if (!strcmp(argv[1], "out"))
        out();
    else if (!strcmp(argv[1], "append"))
        append();
    else if (!strcmp(argv[1], "shared"))
        shared();
    else if (!strcmp(argv[1], "apart"))
        apart();
    else if (!strcmp(argv[1], "in"))
        in();
    else if (!strcmp(argv[1], "reopen"))
        reopen();
    else if (!strcmp(argv[1], "unappend"))
        unappend();
    else if (!strcmp(argv[1], "reopenappend"))
        reopenappend();
    else
        return 2;
    return 0;
}
