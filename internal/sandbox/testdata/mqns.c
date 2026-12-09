// mqns.c -- POSIX message queues as Linux's ipc/mqueue.c: each IPC namespace
// has one mqueue instance, on an anonymous device of its own, which every
// mount -t mqueue there and mq_open/mq_unlink show; queues keep priority
// order, block, time out and hand off; the status line, poll, notification
// (dropped by any close of a description of the queue by its process: close,
// dup2, dup3, close_range) and the per-namespace limits in
// /proc/sys/fs/mqueue; an mqueue directory makes no O_TMPFILE file; a bind
// of a mount holds the instance as the mount does, past its namespace.
#include "t.h"
#include <mqueue.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>

static char Q[64];

static dev_t mountdev(const char *mp) {
    FILE *f = fopen("/proc/self/mountinfo", "r");
    char l[2048], p[1024];
    unsigned ma, mi;
    dev_t d = 0;
    while (f && fgets(l, sizeof l, f))
        if (sscanf(l, "%*d %*d %u:%u %*s %1023s", &ma, &mi, p) == 3 && strcmp(p, mp) == 0) d = makedev(ma, mi);
    if (f) fclose(f);
    return d;
}

static long rawopen(const char *name, int oflag, struct mq_attr *a) {
    return syscall(SYS_mq_open, name, oflag, 0600, a);
}

static int status(int fd, char *b, int cap) {
    lseek(fd, 0, SEEK_SET);
    return readall(fd, b, cap);
}

static void ops(void) {
    struct mq_attr a = {.mq_maxmsg = 4, .mq_msgsize = 64}, g;
    mqd_t q = mq_open(Q, O_RDWR | O_CREAT | O_EXCL, 0666, &a);
    CHECK(q >= 0, "mq_open create");
    CHECK(fcntl(q, F_GETFD) == FD_CLOEXEC, "mq_open fds are close-on-exec");
    struct stat st;
    CHECK(fstat(q, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 07777) == 0644 && st.st_size == 80, "fstat %o %ld",
          st.st_mode, (long)st.st_size);
    CHECK(mq_open(Q, O_RDWR | O_CREAT | O_EXCL, 0600, &a) == (mqd_t)-1 && errno == EEXIST, "O_EXCL");
    CHECK(mq_getattr(q, &g) == 0 && g.mq_maxmsg == 4 && g.mq_msgsize == 64 && g.mq_curmsgs == 0 && g.mq_flags == 0,
          "getattr %ld %ld %ld", g.mq_maxmsg, g.mq_msgsize, g.mq_curmsgs);

    CHECK(mq_send(q, "a", 1, 1) == 0 && mq_send(q, "bb", 2, 5) == 0 && mq_send(q, "c", 1, 1) == 0, "send");
    char b[256];
    CHECK(status(q, b, sizeof b) == 60 && strcmp(b, "QSIZE:4          NOTIFY:0     SIGNO:0     NOTIFY_PID:0     \n") == 0,
          "status [%s]", b);
    unsigned prio;
    CHECK(mq_receive(q, b, 64, &prio) == 2 && prio == 5 && !memcmp(b, "bb", 2), "highest first");
    CHECK(mq_receive(q, b, 64, &prio) == 1 && prio == 1 && b[0] == 'a', "fifo within a priority");
    CHECK(mq_receive(q, b, 64, &prio) == 1 && prio == 1 && b[0] == 'c', "fifo within a priority 2");

    CHECK(write(q, "x", 1) == -1 && errno == EINVAL, "write");
    CHECK(mmap(0, 4096, PROT_READ, MAP_SHARED, q, 0) == MAP_FAILED && errno == ENODEV, "mmap");
    CHECK(fsync(q) == -1 && errno == EINVAL, "fsync");
    CHECK(mq_send(q, "x", 1, 32768) == -1 && errno == EINVAL, "priority");
    CHECK(mq_send(q, b, 65, 0) == -1 && errno == EMSGSIZE, "too long");
    CHECK(mq_receive(q, b, 63, 0) == -1 && errno == EMSGSIZE, "buffer short");
    struct timespec bad = {0, 1000000000};
    CHECK(syscall(SYS_mq_timedsend, -1, "x", 1, 0, &bad) == -1 && errno == EINVAL, "timeout before fd");
    CHECK(syscall(SYS_mq_timedsend, 0, "x", 1, 0, 0) == -1 && errno == EBADF, "not a queue");
    struct mq_attr nb = {.mq_flags = O_NONBLOCK}, old;
    CHECK(mq_setattr(q, &(struct mq_attr){.mq_flags = O_APPEND}, 0) == -1 && errno == EINVAL, "setattr flags");
    CHECK(mq_setattr(q, &nb, &old) == 0 && old.mq_flags == 0 && (fcntl(q, F_GETFL) & O_NONBLOCK), "setattr");
    CHECK(mq_receive(q, b, 64, 0) == -1 && errno == EAGAIN, "empty nonblocking");

    struct pollfd p = {q, POLLIN | POLLOUT, 0};
    CHECK(poll(&p, 1, 0) == 1 && p.revents == POLLOUT, "poll empty %x", p.revents);
    for (int i = 0; i < 4; i++) mq_send(q, "m", 1, 0);
    CHECK(poll(&p, 1, 0) == 1 && p.revents == POLLIN, "poll full %x", p.revents);
    CHECK(mq_send(q, "x", 1, 0) == -1 && errno == EAGAIN, "full nonblocking");
    nb.mq_flags = 0;
    mq_setattr(q, &nb, 0);
    struct timespec past = {1, 0};
    CHECK(mq_timedsend(q, "x", 1, 0, &past) == -1 && errno == ETIMEDOUT, "full times out");
    struct timespec soon;
    clock_gettime(CLOCK_REALTIME, &soon);
    soon.tv_nsec += 50000000;
    if (soon.tv_nsec >= 1000000000) soon.tv_sec++, soon.tv_nsec -= 1000000000;
    double t0 = now();
    CHECK(mq_timedsend(q, "x", 1, 0, &soon) == -1 && errno == ETIMEDOUT && now() - t0 >= 0.04, "waits out the timeout");

    // A blocked sender's message goes in as a receive makes room.
    pid_t c = fork();
    if (c == 0) _exit(mq_send(q, "late", 4, 7) == 0 ? 0 : 1);
    msleep(50);
    CHECK(mq_receive(q, b, 64, 0) == 1, "receive from full");
    int ws;
    waitpid(c, &ws, 0);
    CHECK(WIFEXITED(ws) && WEXITSTATUS(ws) == 0, "blocked sender done");
    CHECK(mq_receive(q, b, 64, &prio) == 4 && prio == 7, "the blocked sender's message, by priority");
    while (mq_timedreceive(q, b, 64, 0, &past) >= 0) {
    }
    CHECK(errno == ETIMEDOUT, "empty times out");

    // A blocked receiver is handed the message.
    c = fork();
    if (c == 0) _exit(mq_receive(q, b, 64, &prio) == 3 && prio == 2 ? 0 : 1);
    msleep(50);
    CHECK(mq_send(q, "hey", 3, 2) == 0, "send to a waiter");
    waitpid(c, &ws, 0);
    CHECK(WIFEXITED(ws) && WEXITSTATUS(ws) == 0, "waiting receiver got it");
    CHECK(mq_getattr(q, &g) == 0 && g.mq_curmsgs == 0, "handed off, not queued");

    // Notification.
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGUSR1);
    sigprocmask(SIG_BLOCK, &s, 0);
    struct sigevent ev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR1, .sigev_value.sival_int = 42};
    CHECK(mq_notify(q, &ev) == 0, "notify");
    CHECK(mq_notify(q, &ev) == -1 && errno == EBUSY, "notify busy");
    char want[128];
    snprintf(want, sizeof want, "QSIZE:0          NOTIFY:0     SIGNO:%-5d NOTIFY_PID:%-6d\n", SIGUSR1, getpid());
    CHECK(status(q, b, sizeof b) == (int)strlen(want) && strcmp(b, want) == 0, "status [%s]", b);
    CHECK(mq_send(q, "n", 1, 0) == 0, "send notifies");
    siginfo_t si;
    struct timespec sec = {2, 0};
    CHECK(sigtimedwait(&s, &si, &sec) == SIGUSR1 && si.si_code == SI_MESGQ && si.si_value.sival_int == 42 &&
              si.si_pid == getpid() && si.si_uid == getuid(),
          "notification code %d pid %d", si.si_code, si.si_pid);
    CHECK(mq_notify(q, &ev) == 0, "a notification is one-shot");
    CHECK(mq_send(q, "n", 1, 0) == 0 && sigtimedwait(&s, &si, &sec) == -1 && errno == EAGAIN, "only on empty to one");
    mqd_t q2 = mq_open(Q, O_RDONLY);
    CHECK(q2 >= 0, "second open");
    close(q2);
    CHECK(status(q, b, sizeof b) == 60 && strstr(b, "SIGNO:0     NOTIFY_PID:0 "), "a close by the owner drops it [%s]", b);
    int nul = open("/dev/null", O_RDONLY);
    for (int how = 0; how < 3; how++) {
        CHECK(mq_notify(q, &ev) == 0, "notify again %d", how);
        q2 = mq_open(Q, O_RDONLY);
        CHECK(q2 >= 0, "another open %d", how);
        int r = how == 0 ? dup2(nul, q2) : how == 1 ? dup3(nul, q2, O_CLOEXEC) : syscall(SYS_close_range, q2, q2, 0);
        CHECK(r >= 0, "replace %d", how);
        CHECK(status(q, b, sizeof b) == 60 && strstr(b, "SIGNO:0     NOTIFY_PID:0 "), "%s drops it [%s]",
              how == 0 ? "dup2" : how == 1 ? "dup3" : "close_range", b);
        close(q2);
    }
    close(nul);
    ev.sigev_notify = 77;
    CHECK(mq_notify(q, &ev) == -1 && errno == EINVAL, "bad sigev_notify");

    // Names.
    CHECK(rawopen("", O_RDONLY, 0) == -1 && errno == ENOENT, "empty name");
    CHECK(rawopen(".", O_RDONLY, 0) == -1 && errno == EACCES, "dot");
    CHECK(rawopen("a/b", O_RDONLY | O_CREAT, 0) == -1 && errno == EACCES, "slash");
    CHECK(rawopen(Q + 1, 3, 0) == -1 && errno == EINVAL, "access mode 3");
    char longname[300];
    memset(longname, 'x', 299), longname[299] = 0;
    CHECK(rawopen(longname, O_RDONLY | O_CREAT, 0) == -1 && errno == ENAMETOOLONG, "long name");
    CHECK(rawopen("lcmq-none", O_RDONLY, 0) == -1 && errno == ENOENT, "missing");
    CHECK(rawopen("lcmq-bad", O_RDWR | O_CREAT, (struct mq_attr *)8) == -1 && errno == EFAULT, "attr fault");
    a.mq_maxmsg = 0;
    CHECK(rawopen("lcmq-bad", O_RDWR | O_CREAT, &a) == -1 && errno == EINVAL, "maxmsg 0");

    // Unlinked, it lives while open.
    CHECK(mq_unlink(Q) == 0, "unlink");
    CHECK(mq_unlink(Q) == -1 && errno == ENOENT, "unlinked");
    CHECK(mq_send(q, "z", 1, 0) == 0 && fstat(q, &st) == 0 && st.st_nlink == 0, "open after unlink");
    close(q);
    sigprocmask(SIG_UNBLOCK, &s, 0);
}

static uid_t outer;
static gid_t outerg;

static void mapids(void) {
    char b[64];
    int u = outer, gid = outerg;
    writefile("/proc/self/setgroups", "deny", 0);
    snprintf(b, sizeof b, "0 %d 1", u);
    int fd = open("/proc/self/uid_map", O_WRONLY);
    write(fd, b, strlen(b)), close(fd);
    snprintf(b, sizeof b, "0 %d 1", gid);
    fd = open("/proc/self/gid_map", O_WRONLY);
    write(fd, b, strlen(b)), close(fd);
}

static long sysctl(const char *name) {
    char p[128], b[64] = "";
    snprintf(p, sizeof p, "/proc/sys/fs/mqueue/%s", name);
    int fd = open(p, O_RDONLY);
    if (fd < 0) return -1;
    readall(fd, b, sizeof b), close(fd);
    return atol(b);
}

static int setsysctl(const char *name, const char *v) {
    char p[128];
    snprintf(p, sizeof p, "/proc/sys/fs/mqueue/%s", name);
    int fd = open(p, O_WRONLY);
    if (fd < 0) return -errno;
    int r = write(fd, v, strlen(v)) < 0 ? -errno : 0;
    close(fd);
    return r;
}

static char M1[64], M2[64];

static const char *in(const char *m, const char *name) {
    static char bufs[4][128];
    static int i;
    char *b = bufs[i++ % 4];
    snprintf(b, 128, "%s/%s", m, name);
    return b;
}

// child runs in a user namespace of its own, so without CAP_SYS_RESOURCE in
// the initial one, and two IPC namespaces it makes there.
static int child(void) {
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWIPC) != 0) return printf("FAIL unshare %d\n", errno), 1;
    mapids();
    mount(0, "/", 0, MS_REC | MS_PRIVATE, 0);
    CHECK(mount("mqueue", M1, "mqueue", 0, 0) == 0, "mount A");
    struct stat st, st2;
    CHECK(stat(M1, &st) == 0 && (st.st_mode & 07777) == 01777 && st.st_uid == 0 && st.st_nlink == 2 && st.st_size == 40,
          "root %o uid %d size %ld", st.st_mode, st.st_uid, (long)st.st_size);
    CHECK(mountdev(M1) == st.st_dev && major(st.st_dev) == 0, "mountinfo shows its anonymous device");
    struct statfs sf;
    CHECK(statfs(M1, &sf) == 0 && sf.f_type == 0x19800202, "statfs");
    CHECK(sysctl("queues_max") == 256 && sysctl("msg_max") == 10 && sysctl("msgsize_max") == 8192, "fresh namespace limits");
    struct stat sx;
    CHECK(stat("/proc/sys/fs/mqueue/msg_max", &sx) == 0 && sx.st_uid == 0 && sx.st_gid == 0, "its root's");
    CHECK(setsysctl("msg_max", "5") == 0 && sysctl("msg_max") == 5, "its root sets them");
    CHECK(setsysctl("msg_max", "0") == -EINVAL && setsysctl("msgsize_max", "127") == -EINVAL, "ranges");
    struct mq_attr six = {.mq_maxmsg = 6, .mq_msgsize = 64};
    CHECK(mq_open("/six", O_RDWR | O_CREAT, 0600, &six) == (mqd_t)-1 && errno == EINVAL, "the namespace's msg_max");
    six.mq_maxmsg = 5;
    mqd_t five = mq_open("/six", O_RDWR | O_CREAT, 0600, &six);
    CHECK(five >= 0, "within msg_max");
    close(five), mq_unlink("/six");
    setsysctl("msg_max", "10");

    mqd_t a = mq_open("/qa", O_RDWR | O_CREAT, 0600, 0);
    CHECK(a >= 0, "create in A");
    CHECK(stat(in(M1, "qa"), &st2) == 0 && st2.st_dev == st.st_dev && st2.st_size == 80, "mq_open's queue is the mount's");
    CHECK(stat(M1, &st) == 0 && st.st_size == 60, "the directory grows %ld", (long)st.st_size);

    CHECK(unshare(CLONE_NEWIPC) == 0, "unshare B");
    CHECK(mount("mqueue", M2, "mqueue", 0, 0) == 0, "mount B");
    struct stat sb;
    CHECK(stat(M2, &sb) == 0 && sb.st_dev != st.st_dev && sb.st_size == 40, "B is its own instance");
    CHECK(mountdev(M2) == sb.st_dev, "mountinfo of B");
    CHECK(mq_open("/qa", O_RDWR) == (mqd_t)-1 && errno == ENOENT, "A's queue is not B's");
    CHECK(stat(in(M1, "qa"), &st2) == 0, "A's mount still shows A");
    int fd = open(in(M2, "qb"), O_CREAT | O_RDWR, 0600);
    CHECK(fd >= 0, "create through the mount");
    mqd_t b = mq_open("/qb", O_RDWR);
    struct mq_attr at;
    CHECK(b >= 0 && mq_getattr(b, &at) == 0 && at.mq_maxmsg == 10 && at.mq_msgsize == 8192, "the namespace's defaults");
    CHECK(mq_send(fd, "via", 3, 3) == 0, "a path open is a queue");
    char buf[8192];
    unsigned pr;
    CHECK(mq_receive(b, buf, sizeof buf, &pr) == 3 && pr == 3, "same queue");
    CHECK(mkdir(in(M2, "d"), 0755) == -1 && errno == EPERM, "mkdir");
    CHECK(mknod(in(M2, "f"), S_IFIFO | 0600, 0) == -1 && errno == EPERM, "mkfifo");
    CHECK(symlink("qb", in(M2, "l")) == -1 && errno == EPERM, "symlink");
    CHECK(link(in(M2, "qb"), in(M2, "h")) == -1 && errno == EPERM, "link");
    CHECK(rename(in(M2, "qb"), in(M2, "r")) == -1 && errno == EPERM, "rename");
    CHECK(open(M2, O_TMPFILE | O_RDWR, 0600) == -1 && errno == EOPNOTSUPP, "O_TMPFILE");
    CHECK(unlink(in(M2, "qb")) == 0 && mq_open("/qb", O_RDWR) == (mqd_t)-1 && errno == ENOENT, "unlink through the mount");
    close(fd), close(b);

    close(a);
    CHECK(unlink(in(M1, "qa")) == 0, "unlink A's through its mount");

    // Limits without CAP_SYS_RESOURCE.
    struct mq_attr big = {.mq_maxmsg = 11, .mq_msgsize = 64};
    CHECK(mq_open("/x", O_RDWR | O_CREAT, 0600, &big) == (mqd_t)-1 && errno == EINVAL, "maxmsg over msg_max");
    big.mq_maxmsg = 1, big.mq_msgsize = 8193;
    CHECK(mq_open("/x", O_RDWR | O_CREAT, 0600, &big) == (mqd_t)-1 && errno == EINVAL, "msgsize over msgsize_max");
    struct mq_attr tiny = {.mq_maxmsg = 1, .mq_msgsize = 128};
    int made = 0;
    char nm[32];
    for (int i = 0; i < 256; i++) {
        snprintf(nm, sizeof nm, "/t%d", i);
        mqd_t t = mq_open(nm, O_RDWR | O_CREAT, 0600, &tiny);
        if (t < 0) break;
        close(t), made++;
    }
    CHECK(made == 256, "queues_max queues %d", made);
    CHECK(mq_open("/t256", O_RDWR | O_CREAT, 0600, &tiny) == (mqd_t)-1 && errno == ENOSPC, "past queues_max");
    for (int i = 0; i < made; i++) snprintf(nm, sizeof nm, "/t%d", i), mq_unlink(nm);
    struct rlimit rl = {1000, 1000};
    setrlimit(RLIMIT_MSGQUEUE, &rl);
    big.mq_maxmsg = 1, big.mq_msgsize = 1000;
    CHECK(mq_open("/x", O_RDWR | O_CREAT, 0600, &big) == (mqd_t)-1 && errno == EMFILE, "RLIMIT_MSGQUEUE");
    big.mq_msgsize = 900;
    mqd_t x = mq_open("/x", O_RDWR | O_CREAT, 0600, &big);
    CHECK(x >= 0, "within RLIMIT_MSGQUEUE");
    CHECK(mq_open("/y", O_RDWR | O_CREAT, 0600, &tiny) == (mqd_t)-1 && errno == EMFILE, "charged to the user");
    close(x), mq_unlink("/x");
    CHECK((x = mq_open("/y", O_RDWR | O_CREAT, 0600, &tiny)) >= 0, "freed with the queue");
    close(x), mq_unlink("/y");
    return fails != 0;
}

// bindHold: a child mounts its new IPC namespace's instance, binds that
// mount, unmounts it and exits, so the namespace is gone; the bind holds the
// instance, and its queue, as the mount did.
static int bindHold(void) {
    fails = 0;
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0) return printf("FAIL unshare %d\n", errno), 1;
    mapids();
    mount(0, "/", 0, MS_REC | MS_PRIVATE, 0);
    pid_t c = fork();
    if (c == 0) {
        if (unshare(CLONE_NEWIPC) != 0) _exit(2);
        if (mount("mqueue", M1, "mqueue", 0, 0) != 0) _exit(3);
        mqd_t q = mq_open("/held", O_RDWR | O_CREAT, 0600, 0);
        if (q < 0 || mq_send(q, "kept", 4, 1) != 0) _exit(4);
        if (mount(M1, M2, 0, MS_BIND, 0) != 0) _exit(5);
        if (umount(M1) != 0) _exit(6);
        _exit(0);
    }
    int ws;
    waitpid(c, &ws, 0);
    CHECK(WIFEXITED(ws) && WEXITSTATUS(ws) == 0, "child %#x", ws);
    struct stat st;
    CHECK(stat(in(M2, "held"), &st) == 0 && st.st_size == 80, "the bind shows the queue");
    int fd = open(in(M2, "held"), O_RDWR);
    char b[8192];
    unsigned pr;
    CHECK(fd >= 0 && mq_receive(fd, b, sizeof b, &pr) == 4 && pr == 1 && !memcmp(b, "kept", 4), "its message");
    CHECK(mq_open("/held", O_RDWR) == (mqd_t)-1 && errno == ENOENT, "not this namespace's");
    close(fd);
    CHECK(umount(M2) == 0, "umount the bind");
    return fails != 0;
}

// limits checks, as root, that each namespace has its own limits.
static void limits(void) {
    if (geteuid() != 0 || sysctl("msg_max") < 0) {
        CHECK(sysctl("msg_max") > 0, "fs.mqueue.msg_max");
        CHECK(setsysctl("msg_max", "5") == -EACCES, "only root writes them");
        return;
    }
    pid_t u = fork();
    if (u == 0) _exit(setresuid(1000, 1000, 1000) == 0 && setsysctl("msg_max", "5") == -EACCES ? 0 : 1);
    int us;
    waitpid(u, &us, 0);
    CHECK(WIFEXITED(us) && WEXITSTATUS(us) == 0, "only root writes them");
    long was = sysctl("msg_max");
    CHECK(setsysctl("msg_max", "5") == 0 && sysctl("msg_max") == 5, "set msg_max");
    CHECK(setsysctl("msg_max", "0") == -EINVAL && setsysctl("msgsize_max", "127") == -EINVAL, "ranges");
    pid_t c = fork();
    if (c == 0) _exit(unshare(CLONE_NEWIPC) == 0 && sysctl("msg_max") == 10 ? 0 : 1);
    int ws;
    waitpid(c, &ws, 0);
    CHECK(WIFEXITED(ws) && WEXITSTATUS(ws) == 0, "a new namespace has its own");
    char v[32];
    snprintf(v, sizeof v, "%ld", was);
    setsysctl("msg_max", v);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    umask(022);
    outer = getuid(), outerg = getgid();
    snprintf(Q, sizeof Q, "/lcmq-%d", getpid());
    ops();
    limits();
    strcpy(M1, "/tmp/mqnsAXXXXXX"), strcpy(M2, "/tmp/mqnsBXXXXXX");
    CHECK(mkdtemp(M1) && mkdtemp(M2), "mkdtemp");
    pid_t c = fork();
    if (c == 0) _exit(child());
    int ws;
    waitpid(c, &ws, 0);
    CHECK(WIFEXITED(ws) && WEXITSTATUS(ws) == 0, "namespace child");
    c = fork();
    if (c == 0) _exit(bindHold());
    waitpid(c, &ws, 0);
    CHECK(WIFEXITED(ws) && WEXITSTATUS(ws) == 0, "bind child");
    rmdir(M1), rmdir(M2);
    DONE();
}
