// remountro.c -- a remount read-only of a mount holding files open for
// writing, as Linux has it: MS_REMOUNT|MS_BIND|MS_RDONLY fails EBUSY while a
// file is open for writing through that mount (mnt_make_readonly), and
// MS_REMOUNT|MS_RDONLY while one is open for writing through any mount of the
// superblock, or a file unlinked from it is still open
// (sb_prepare_remount_readonly). A writer is a description of a regular file
// opened for writing, wherever it is now: a dup, a fork child's copy, one in
// flight over SCM_RIGHTS, a mapping made from it, an O_TMPFILE; a read-only or
// O_PATH description is none. A refused remount changes nothing.
#include "t.h"
#include <sched.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>

static char A[256], B[256], C[256];

static int mk(const char *p) { return mkdir(p, 0755) == 0 || errno == EEXIST; }

static const char *at(const char *mp, const char *name) {
    static char bufs[4][512];
    static int n;
    char *b = bufs[n++ % 4];
    snprintf(b, sizeof bufs[0], "%s/%s", mp, name);
    return b;
}

// ro is 0 when mp can be remounted read-only (bind: its own flag, else its
// superblock), which it then undoes, else the errno.
static int ro(const char *mp, unsigned long bind) {
    if (mount("none", mp, 0, MS_REMOUNT | bind | MS_RDONLY, 0) != 0) return errno;
    if (mount("none", mp, 0, MS_REMOUNT | bind, 0) != 0) return -1;
    return 0;
}

// creates is 0 when a file can be made in dir, else the errno.
static int creates(const char *dir) {
    int fd = open(at(dir, "new"), O_CREAT | O_WRONLY, 0644);
    if (fd < 0) return errno;
    close(fd);
    unlink(at(dir, "new"));
    return 0;
}

static int sendfd(int s, int fd) {
    char c = 0, buf[CMSG_SPACE(sizeof(int))];
    struct iovec iov = {&c, 1};
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = buf, .msg_controllen = sizeof buf};
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    h->cmsg_level = SOL_SOCKET;
    h->cmsg_type = SCM_RIGHTS;
    h->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(h), &fd, sizeof fd);
    return sendmsg(s, &m, 0) == 1;
}

static int recvfd(int s) {
    char c, buf[CMSG_SPACE(sizeof(int))];
    struct iovec iov = {&c, 1};
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = buf, .msg_controllen = sizeof buf};
    if (recvmsg(s, &m, 0) != 1) return -1;
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    int fd = -1;
    if (h && h->cmsg_type == SCM_RIGHTS) memcpy(&fd, CMSG_DATA(h), sizeof fd);
    return fd;
}

static int reap(pid_t pid) {
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 100;
}

// idle is whether nothing holds A's superblock or either mount.
static int idle(void) { return ro(A, MS_BIND) == 0 && ro(B, MS_BIND) == 0 && ro(A, 0) == 0 && ro(C, 0) == 0; }

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    const char *base = argc > 1 ? argv[1] : "/rro";
    snprintf(A, sizeof A, "%s/a", base);
    snprintf(B, sizeof B, "%s/b", base);
    snprintf(C, sizeof C, "%s/c", base);
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(mk(base) && mk(A) && mk(B) && mk(C), "dirs");
    CHECK(mount("none", A, "tmpfs", 0, 0) == 0 && mount(A, B, 0, MS_BIND, 0) == 0, "a tmpfs and a bind of it");
    CHECK(mount("none", C, "tmpfs", 0, 0) == 0, "another tmpfs");
    CHECK(idle(), "nothing open: %d %d %d", ro(A, MS_BIND), ro(B, MS_BIND), ro(A, 0));

    int fd = open(at(A, "f"), O_CREAT | O_WRONLY, 0644);
    CHECK(fd >= 0, "open a writer through a");
    CHECK(ro(A, MS_BIND) == EBUSY, "the writer's mount: %d", ro(A, MS_BIND));
    CHECK(ro(A, 0) == EBUSY && ro(B, 0) == EBUSY, "its superblock, through either mount: %d %d", ro(A, 0), ro(B, 0));
    CHECK(ro(B, MS_BIND) == 0, "another mount of the superblock: %d", ro(B, MS_BIND));
    CHECK(mount("none", B, 0, MS_REMOUNT | MS_BIND | MS_RDONLY, 0) == 0 && ro(B, 0) == EBUSY, "its superblock, through a read-only mount of it: %d", ro(B, 0));
    CHECK(mount("none", B, 0, MS_REMOUNT | MS_BIND, 0) == 0, "b writable again");
    CHECK(ro(C, MS_BIND) == 0 && ro(C, 0) == 0, "another superblock");
    CHECK(write(fd, "x", 1) == 1 && creates(A) == 0 && creates(B) == 0, "a refused remount changes nothing: %d %d", creates(A), creates(B));
    int fd2 = dup(fd);
    close(fd);
    CHECK(ro(A, MS_BIND) == EBUSY, "a dup of it: %d", ro(A, MS_BIND));
    close(fd2);
    CHECK(idle(), "closed");

    fd = open(at(B, "f"), O_RDWR);
    CHECK(fd >= 0 && ro(B, MS_BIND) == EBUSY && ro(A, MS_BIND) == 0 && ro(A, 0) == EBUSY, "an O_RDWR writer through b: %d %d %d", ro(B, MS_BIND), ro(A, MS_BIND), ro(A, 0));
    close(fd);

    fd = open(at(A, "f"), O_RDONLY);
    fd2 = open(at(A, "f"), O_PATH);
    CHECK(fd >= 0 && fd2 >= 0 && idle(), "read-only and O_PATH descriptions hold nothing: %d %d", ro(A, MS_BIND), ro(A, 0));
    close(fd);
    close(fd2);

    // A fork child's copy holds it after the parent's closes.
    int go[2], ready[2];
    CHECK(pipe(go) == 0 && pipe(ready) == 0, "pipes");
    fd = open(at(A, "f"), O_WRONLY);
    pid_t pid = fork();
    if (pid == 0) {
        char c;
        close(go[1]);
        write(ready[1], "r", 1);
        read(go[0], &c, 1);
        _exit(write(fd, "y", 1) == 1 ? 0 : 1);
    }
    close(fd);
    char c;
    CHECK(read(ready[0], &c, 1) == 1 && ro(A, MS_BIND) == EBUSY && ro(A, 0) == EBUSY, "a child's copy: %d %d", ro(A, MS_BIND), ro(A, 0));
    write(go[1], "g", 1);
    CHECK(reap(pid) == 0, "the child writes");
    CHECK(idle(), "the child gone");

    // A writer through the copy of a in another mount namespace is that
    // mount's, of the same superblock.
    pid = fork();
    if (pid == 0) {
        if (unshare(CLONE_NEWNS) != 0) _exit(2);
        int w = open(at(A, "f"), O_WRONLY);
        if (w < 0) _exit(3);
        write(ready[1], "r", 1);
        read(go[0], &c, 1);
        _exit(write(w, "z", 1) == 1 ? 0 : 1);
    }
    CHECK(read(ready[0], &c, 1) == 1, "child ready");
    CHECK(ro(A, MS_BIND) == 0 && ro(A, 0) == EBUSY, "another namespace's writer: %d %d", ro(A, MS_BIND), ro(A, 0));
    write(go[1], "g", 1);
    CHECK(reap(pid) == 0 && idle(), "the other namespace's writer gone");

    // In flight over SCM_RIGHTS.
    int sp[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0, "socketpair");
    fd = open(at(A, "f"), O_WRONLY);
    CHECK(sendfd(sp[0], fd), "send");
    close(fd);
    CHECK(ro(A, MS_BIND) == EBUSY && ro(A, 0) == EBUSY, "in flight: %d %d", ro(A, MS_BIND), ro(A, 0));
    fd = recvfd(sp[1]);
    CHECK(fd >= 0 && write(fd, "w", 1) == 1 && ro(A, MS_BIND) == EBUSY, "received: %d", ro(A, MS_BIND));
    close(fd);
    close(sp[0]);
    close(sp[1]);
    CHECK(idle(), "received and closed");

    // A mapping holds the description it was made from.
    fd = open(at(A, "m"), O_CREAT | O_RDWR, 0644);
    CHECK(fd >= 0 && ftruncate(fd, 4096) == 0, "a file to map");
    char *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(p != MAP_FAILED, "a writable shared mapping");
    close(fd);
    CHECK(ro(A, MS_BIND) == EBUSY && ro(A, 0) == EBUSY, "the mapping: %d %d", ro(A, MS_BIND), ro(A, 0));
    if (p != MAP_FAILED) p[0] = 'm';
    munmap(p, 4096);
    CHECK(idle(), "unmapped");
    fd = open(at(A, "m"), O_RDONLY);
    p = mmap(0, 4096, PROT_READ, MAP_SHARED, fd, 0);
    close(fd);
    CHECK(p != MAP_FAILED && p[0] == 'm' && idle(), "a read-only mapping holds nothing");
    munmap(p, 4096);

    // An unlinked file open for writing; one open only for reading holds the
    // superblock (its s_remove_count), not the mount.
    fd = open(at(A, "d"), O_CREAT | O_RDWR, 0644);
    CHECK(fd >= 0 && unlink(at(A, "d")) == 0, "unlinked writer");
    CHECK(ro(A, MS_BIND) == EBUSY && ro(A, 0) == EBUSY, "an unlinked writer: %d %d", ro(A, MS_BIND), ro(A, 0));
    close(fd);
    CHECK(idle(), "closed");
    close(open(at(A, "d"), O_CREAT | O_WRONLY, 0644));
    fd = open(at(A, "d"), O_RDONLY);
    CHECK(fd >= 0 && unlink(at(A, "d")) == 0, "unlinked reader");
    CHECK(ro(A, MS_BIND) == 0 && ro(B, MS_BIND) == 0 && ro(A, 0) == EBUSY && ro(B, 0) == EBUSY, "an unlinked reader: %d %d", ro(A, MS_BIND), ro(A, 0));
    close(fd);
    CHECK(idle(), "closed");

    fd = open(A, O_TMPFILE | O_RDWR, 0600);
    CHECK(fd >= 0 && ro(A, MS_BIND) == EBUSY && ro(B, MS_BIND) == 0 && ro(A, 0) == EBUSY, "an O_TMPFILE: %d %d", ro(A, MS_BIND), ro(A, 0));
    close(fd);
    CHECK(idle(), "closed");

    // Once read-only, a write open is refused and the remount back succeeds.
    CHECK(mount("none", A, 0, MS_REMOUNT | MS_RDONLY, 0) == 0, "read-only");
    CHECK(open(at(A, "f"), O_WRONLY) < 0 && errno == EROFS && open(at(B, "f"), O_WRONLY) < 0 && errno == EROFS, "a write open");
    fd = open(at(B, "f"), O_RDONLY);
    CHECK(fd >= 0 && mount("none", A, 0, MS_REMOUNT, 0) == 0, "writable again");
    close(fd);
    DONE();
}
