// sysvproc.c -- what System V IPC shows of its users, as Linux does: an
// object keeps the pids that made and last used it as a struct pid, shown in
// the reader's pid namespace (0 where it is not visible, the number kept
// after the task is gone); /proc/sysvipc/{shm,sem,msg} list the opener's IPC
// namespace in the kernel's columns, pids in the opener's pid namespace and
// ids in its user namespace; and SHM_LOCK needs CAP_IPC_LOCK or ownership
// and a nonzero RLIMIT_MEMLOCK, charging the segment's pages to the locking
// user and to each user namespace's creator above it. Run natively under
// `unshare --map-auto -r -i -p --fork`, as laboon runs it as root.
#include "t.h"
#include <linux/capability.h>
#include <sched.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/resource.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/stat.h>

static long page;

struct msgbuf_ {
    long type;
    char text[8];
};

static int reap(pid_t pid) {
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 100 + WTERMSIG(st);
}

static void put(int fd) {
    char c = 0;
    write(fd, &c, 1);
}

static void get(int fd) {
    char c;
    read(fd, &c, 1);
}

static void writemap(const char *file, const char *s) {
    char path[64];
    snprintf(path, sizeof path, "/proc/self/%s", file);
    int fd = open(path, O_WRONLY);
    write(fd, s, strlen(s));
    close(fd);
}

// usermap moves the caller into a new user namespace (and IPC namespace if
// ipc) where uid u and gid g are the parent's root.
static int usermap(int ipc, int u, int g) {
    if (unshare(CLONE_NEWUSER | (ipc ? CLONE_NEWIPC : 0)) != 0) return -1;
    char m[32];
    writemap("setgroups", "deny");
    snprintf(m, sizeof m, "%d 0 1", u);
    writemap("uid_map", m);
    snprintf(m, sizeof m, "%d 0 1", g);
    writemap("gid_map", m);
    return 0;
}

static struct shmid_ds shmds(int id) {
    struct shmid_ds d = {0};
    shmctl(id, IPC_STAT, &d);
    return d;
}

static struct msqid_ds msgds(int id) {
    struct msqid_ds d = {0};
    msgctl(id, IPC_STAT, &d);
    return d;
}

static int sendmsg_(int q, const char *s) {
    struct msgbuf_ m = {1, ""};
    strcpy(m.text, s);
    return msgsnd(q, &m, strlen(s), 0);
}

static int recvmsg_(int q) {
    struct msgbuf_ m;
    return msgrcv(q, &m, sizeof m.text, 0, 0);
}

// slurp reads fd from offset 0, or path if fd is negative.
static int slurp(int fd, const char *path, char *buf, int cap) {
    if (fd < 0) {
        int f = open(path, O_RDONLY);
        int n = f < 0 ? -1 : readall(f, buf, cap);
        close(f);
        return n;
    }
    int n = pread(fd, buf, cap - 1, 0);
    buf[n > 0 ? n : 0] = 0;
    return n;
}

// row finds the line of id in a /proc/sysvipc listing, its second column.
static char *row(char *buf, int id, char *line, int cap) {
    for (char *l = strchr(buf, '\n'); l && l[1]; l = strchr(l + 1, '\n')) {
        int k, i;
        if (sscanf(l + 1, "%d %d", &k, &i) == 2 && i == id) {
            int n = strchr(l + 1, '\n') - (l + 1) + 1;
            snprintf(line, cap, "%.*s", n < cap ? n : cap - 1, l + 1);
            return line;
        }
    }
    line[0] = 0;
    return 0;
}

// shmpids is a segment's cpid and lpid as path (or fd) shows them.
static int shmpids(int fd, int id, int *cpid, int *lpid) {
    char buf[8192], line[512];
    slurp(fd, "/proc/sysvipc/shm", buf, sizeof buf);
    if (!row(buf, id, line, sizeof line)) return -1;
    unsigned long size;
    int key, sid, mode;
    return sscanf(line, "%d %d %o %lu %d %d", &key, &sid, &mode, &size, cpid, lpid) == 6 ? 0 : -1;
}

#define NEED(cond)                                                              \
    do {                                                                        \
        if (!(cond)) {                                                          \
            printf("child check failed line %d (errno %d)\n", __LINE__, errno); \
            _exit(1);                                                           \
        }                                                                       \
    } while (0)

// A child in a new pid namespace is pid 1 to itself and the pid fork
// returned to its parent; what it made and last did shows as each sees it,
// and the parent, invisible to it, as 0. The pids stay once it is gone. A
// /proc/sysvipc file shows them in its opener's pid namespace.
static void pids(void) {
    int go[2], back[2];
    pipe(go);
    pipe(back);
    int held = open("/proc/sysvipc/shm", O_RDONLY);
    CHECK(unshare(CLONE_NEWPID) == 0, "unshare pid");
    pid_t c = fork();
    if (c == 0) {
        NEED(getpid() == 1);
        int shm = shmget(0x5150, page, IPC_CREAT | 0600), sem = semget(0x5151, 1, IPC_CREAT | 0600),
            q = msgget(0x5152, IPC_CREAT | 0600);
        NEED(shm >= 0 && sem >= 0 && q >= 0);
        char *a = shmat(shm, 0, 0);
        NEED(a != (void *)-1);
        a[0] = 1;
        NEED(semctl(sem, 0, SETVAL, 2) == 0 && sendmsg_(q, "hi") == 0);
        struct shmid_ds s = shmds(shm);
        struct msqid_ds m = msgds(q);
        NEED(s.shm_cpid == 1 && s.shm_lpid == 1 && semctl(sem, 0, GETPID) == 1 && m.msg_lspid == 1 && m.msg_lrpid == 0);
        int cp, lp;
        NEED(shmpids(-1, shm, &cp, &lp) == 0 && cp == 1 && lp == 1);
        put(back[1]);
        int me;
        NEED(read(go[0], &me, sizeof me) == sizeof me);
        m = msgds(q);
        NEED(semctl(sem, 0, GETPID) == 0 && m.msg_lspid == 1 && m.msg_lrpid == 0);
        NEED(shmpids(held, shm, &cp, &lp) == 0 && cp == me && lp == me);
        _exit(0);
    }
    close(back[1]);
    close(go[0]);
    get(back[0]);
    int shm = shmget(0x5150, 0, 0), sem = semget(0x5151, 0, 0), q = msgget(0x5152, 0);
    struct shmid_ds s = shmds(shm);
    struct msqid_ds m = msgds(q);
    CHECK(s.shm_cpid == c && s.shm_lpid == c && s.shm_nattch == 1, "cpid %d lpid %d nattch %ld, child %d", s.shm_cpid,
          s.shm_lpid, (long)s.shm_nattch, c);
    CHECK(semctl(sem, 0, GETPID) == c, "sempid %d", semctl(sem, 0, GETPID));
    CHECK(m.msg_lspid == c && m.msg_lrpid == 0, "lspid %d lrpid %d", m.msg_lspid, m.msg_lrpid);
    struct sembuf op = {0, 1, 0};
    CHECK(semop(sem, &op, 1) == 0 && recvmsg_(q) == 2, "semop, msgrcv");
    m = msgds(q);
    CHECK(semctl(sem, 0, GETPID) == getpid() && m.msg_lrpid == getpid(), "sempid %d lrpid %d", semctl(sem, 0, GETPID),
          m.msg_lrpid);
    write(go[1], &c, sizeof c);
    CHECK(reap(c) == 0, "child");
    s = shmds(shm);
    CHECK(s.shm_cpid == c && s.shm_lpid == c && s.shm_nattch == 0, "after its exit: cpid %d lpid %d nattch %ld", s.shm_cpid,
          s.shm_lpid, (long)s.shm_nattch);
    int cp, lp;
    CHECK(shmpids(-1, shm, &cp, &lp) == 0 && cp == c && lp == c, "/proc/sysvipc/shm: cpid %d lpid %d", cp, lp);
    shmctl(shm, IPC_RMID, 0);
    semctl(sem, 0, IPC_RMID);
    msgctl(q, IPC_RMID, 0);
    close(held);
}

// pids runs in a child of its own: the pid namespace its unshare makes for
// its children ends with the first.
static void t_pids(void) {
    pid_t p = fork();
    if (p == 0) {
        fails = 0;
        pids();
        _exit(fails);
    }
    CHECK(reap(p) == 0, "pid namespace");
}

// A fork's copy of an attachment is a use of the segment by the forking
// process, which shm_lpid names.
static void t_fork(void) {
    int shm = shmget(IPC_PRIVATE, page, 0600);
    char *a = shmat(shm, 0, 0);
    CHECK(a != (void *)-1 && shmds(shm).shm_lpid == getpid(), "attached");
    pid_t c = fork();
    if (c == 0) {
        pid_t g = fork();
        if (g == 0) {
            struct shmid_ds s = shmds(shm);
            NEED(s.shm_lpid == getppid() && s.shm_nattch == 3);
            _exit(0);
        }
        _exit(reap(g));
    }
    CHECK(reap(c) == 0, "grandchild");
    struct shmid_ds s = shmds(shm);
    CHECK(s.shm_lpid == c && s.shm_nattch == 1, "lpid %d (child %d) nattch %ld", s.shm_lpid, c, (long)s.shm_nattch);
    shmdt(a);
    shmctl(shm, IPC_RMID, 0);
}

static const char *heads[] = {
    "       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime "
    "                  rss                  swap\n",
    "       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime\n",
    "       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid      stime      rtime      ctime\n",
};

// The /proc/sysvipc files list every object of the namespace, readable or
// not, in the kernel's columns; an open file keeps its opener's IPC and user
// namespaces.
static void t_proc(void) {
    static char buf[16384], line[512], want[512];
    const char *files[] = {"/proc/sysvipc/shm", "/proc/sysvipc/sem", "/proc/sysvipc/msg"};
    struct stat st;
    CHECK(stat("/proc/sysvipc", &st) == 0 && S_ISDIR(st.st_mode) && (st.st_mode & 07777) == 0555, "directory");
    for (int i = 0; i < 3; i++) {
        CHECK(stat(files[i], &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 07777) == 0444, "%s mode %o", files[i],
              st.st_mode);
        CHECK(slurp(-1, files[i], buf, sizeof buf) > 0 && strncmp(buf, heads[i], strlen(heads[i])) == 0, "%s head: %s",
              files[i], buf);
    }

    int shm = shmget(0x7fffffff, 100, IPC_CREAT | 0600), gone = shmget(-5, 3 * page, IPC_CREAT | 0640);
    char *a = shmat(gone, 0, 0);
    a[0] = 1;
    CHECK(shmctl(gone, IPC_RMID, 0) == 0 && shmctl(shm, SHM_LOCK, 0) == 0, "rmid, lock");
    struct shmid_ds sd;
    for (int id = shm; id >= 0; id = id == shm ? gone : -1) {
        shmctl(id, IPC_STAT, &sd);
        slurp(-1, files[0], buf, sizeof buf);
        CHECK(row(buf, id, line, sizeof line) != 0, "shm %d listed: %s", id, buf);
        unsigned long rss = 0;
        sscanf(line, "%*d %*d %*o %*u %*d %*d %*u %*d %*d %*d %*d %*u %*u %*u %lu", &rss);
        snprintf(want, sizeof want, "%10d %10d  %4o %21lu %5u %5u  %5lu %5u %5u %5u %5u %10llu %10llu %10llu %21lu %21lu\n",
                 sd.shm_perm.__key, id, sd.shm_perm.mode, (unsigned long)sd.shm_segsz, sd.shm_cpid, sd.shm_lpid,
                 (unsigned long)sd.shm_nattch, sd.shm_perm.uid, sd.shm_perm.gid, sd.shm_perm.cuid, sd.shm_perm.cgid,
                 (unsigned long long)sd.shm_atime, (unsigned long long)sd.shm_dtime, (unsigned long long)sd.shm_ctime, rss,
                 0ul);
        CHECK(strcmp(line, want) == 0, "shm row\n%s want\n%s", line, want);
        CHECK(rss <= (sd.shm_segsz + page - 1) / page * page, "rss %lu", rss);
    }
    row(buf, shm, line, sizeof line);
    CHECK(strncmp(line + 23, "2600", 4) == 0, "locked mode: %s", line);
    row(buf, gone, line, sizeof line);
    CHECK(strncmp(line, "         0", 10) == 0 && strncmp(line + 23, "1640", 4) == 0, "removed, attached: %s", line);

    int sem = semget(IPC_PRIVATE, 3, 0600), q = msgget(0x5153, IPC_CREAT | 0620);
    struct sembuf op = {1, 1, 0};
    CHECK(semop(sem, &op, 1) == 0 && sendmsg_(q, "hello") == 0, "semop, msgsnd");
    struct semid_ds ss;
    semctl(sem, 0, IPC_STAT, &ss);
    slurp(-1, files[1], buf, sizeof buf);
    row(buf, sem, line, sizeof line);
    snprintf(want, sizeof want, "%10d %10d  %4o %10u %5u %5u %5u %5u %10llu %10llu\n", 0, sem, ss.sem_perm.mode,
             (unsigned)ss.sem_nsems, ss.sem_perm.uid, ss.sem_perm.gid, ss.sem_perm.cuid, ss.sem_perm.cgid,
             (unsigned long long)ss.sem_otime, (unsigned long long)ss.sem_ctime);
    CHECK(strcmp(line, want) == 0 && ss.sem_otime != 0, "sem row\n%s want\n%s", line, want);
    struct msqid_ds m = msgds(q);
    slurp(-1, files[2], buf, sizeof buf);
    row(buf, q, line, sizeof line);
    snprintf(want, sizeof want, "%10d %10d  %4o  %10lu %10lu %5u %5u %5u %5u %5u %5u %10llu %10llu %10llu\n", 0x5153, q,
             m.msg_perm.mode, (unsigned long)m.__msg_cbytes, (unsigned long)m.msg_qnum, getpid(), 0, m.msg_perm.uid,
             m.msg_perm.gid, m.msg_perm.cuid, m.msg_perm.cgid, (unsigned long long)m.msg_stime,
             (unsigned long long)m.msg_rtime, (unsigned long long)m.msg_ctime);
    CHECK(strcmp(line, want) == 0 && m.__msg_cbytes == 5 && m.msg_qnum == 1, "msg row\n%s want\n%s", line, want);

    // Readable or not, every object is listed; ids show in the reader's user
    // namespace, the overflow id where it maps none.
    struct shmid_ds set = {0};
    shmctl(gone, IPC_STAT, &set);
    set.shm_perm.uid = 1;
    CHECK(shmctl(gone, IPC_SET, &set) == 0, "IPC_SET uid 1");
    int held = open(files[0], O_RDONLY);
    pid_t c = fork();
    if (c == 0) {
        NEED(setgid(2) == 0 && setuid(1) == 0);
        NEED(slurp(-1, files[0], buf, sizeof buf) > 0 && row(buf, shm, line, sizeof line));
        _exit(0);
    }
    CHECK(reap(c) == 0, "read by uid 1");
    c = fork();
    if (c == 0) {
        NEED(usermap(0, 5, 6) == 0);
        int u, g, cu, cg;
        unsigned long size;
        int k, i, mode, cp, lp, n;
        slurp(-1, files[0], buf, sizeof buf);
        NEED(row(buf, shm, line, sizeof line));
        NEED(sscanf(line, "%d %d %o %lu %d %d %d %d %d %d %d", &k, &i, &mode, &size, &cp, &lp, &n, &u, &g, &cu, &cg) == 11);
        NEED(u == 5 && g == 6 && cu == 5 && cg == 6);
        NEED(row(buf, gone, line, sizeof line));
        NEED(sscanf(line, "%d %d %o %lu %d %d %d %d %d %d %d", &k, &i, &mode, &size, &cp, &lp, &n, &u, &g, &cu, &cg) == 11);
        NEED(u == 65534 && g == 6 && cu == 5);
        slurp(held, 0, buf, sizeof buf);
        NEED(row(buf, gone, line, sizeof line));
        NEED(sscanf(line, "%d %d %o %lu %d %d %d %d %d %d %d", &k, &i, &mode, &size, &cp, &lp, &n, &u, &g, &cu, &cg) == 11);
        NEED(u == 1 && g == 0 && cu == 0);
        _exit(0);
    }
    CHECK(reap(c) == 0, "read in a user namespace");
    c = fork();
    if (c == 0) {
        NEED(unshare(CLONE_NEWIPC) == 0);
        slurp(-1, files[0], buf, sizeof buf);
        NEED(strcmp(buf, heads[0]) == 0);
        slurp(held, 0, buf, sizeof buf);
        NEED(row(buf, shm, line, sizeof line) && row(buf, gone, line, sizeof line));
        _exit(0);
    }
    CHECK(reap(c) == 0, "read in an IPC namespace");
    close(held);
    shmdt(a);
    shmctl(shm, IPC_RMID, 0);
    semctl(sem, 0, IPC_RMID);
    msgctl(q, IPC_RMID, 0);
    slurp(-1, files[0], buf, sizeof buf);
    CHECK(strcmp(buf, heads[0]) == 0, "all gone: %s", buf);
}

static void memlock(long soft, long hard) {
    struct rlimit r = {soft, hard};
    setrlimit(RLIMIT_MEMLOCK, &r);
}

static int lk(int id, int cmd) { return shmctl(id, cmd, 0) == 0 ? 0 : -errno; }

static int locked(int id) { return (shmds(id).shm_perm.mode & SHM_LOCKED) != 0; }

static void nocaps(void) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2] = {{0}};
    syscall(SYS_capset, &h, d);
}

// SHM_LOCK without CAP_IPC_LOCK is its owner's, with a nonzero
// RLIMIT_MEMLOCK, and charges the segment's pages to the user, once, up to
// that limit; SHM_UNLOCK and destroying the segment give them back. With
// CAP_IPC_LOCK over the namespace's owner, though not the initial one, the
// limit still applies. A user namespace's creator is charged too, up to the
// limit it had when it made it, which Linux compares the pages with.
static void t_lock(void) {
    long p = page;
    int a = shmget(IPC_PRIVATE, 8 * p, 0600), b = shmget(IPC_PRIVATE, 8 * p, 0600), c = shmget(IPC_PRIVATE, p, 0666),
        big = shmget(IPC_PRIVATE, 32 * p, 0600);
    pid_t k = fork();
    if (k == 0) {
        nocaps();
        memlock(0, 16 * p);
        NEED(lk(a, SHM_LOCK) == -EPERM && lk(a, SHM_UNLOCK) == 0);
        memlock(16 * p, 16 * p);
        NEED(lk(big, SHM_LOCK) == -ENOMEM && !locked(big));
        NEED(lk(a, SHM_LOCK) == 0 && locked(a));
        NEED(lk(a, SHM_LOCK) == 0);
        NEED(lk(b, SHM_LOCK) == 0);
        NEED(lk(c, SHM_LOCK) == -ENOMEM);
        NEED(lk(a, SHM_UNLOCK) == 0 && !locked(a));
        NEED(lk(c, SHM_LOCK) == 0 && locked(c));
        memlock(0, 16 * p);
        NEED(lk(c, SHM_LOCK) == -EPERM && locked(c));
        NEED(lk(c, SHM_UNLOCK) == 0 && lk(b, SHM_UNLOCK) == 0);
        memlock(16 * p, 16 * p);
        int d = shmget(IPC_PRIVATE, 16 * p, 0600);
        NEED(lk(d, SHM_LOCK) == 0 && shmctl(d, IPC_RMID, 0) == 0);
        int e = shmget(IPC_PRIVATE, 16 * p, 0600);
        NEED(lk(e, SHM_LOCK) == 0 && shmctl(e, IPC_RMID, 0) == 0);
        _exit(0);
    }
    CHECK(reap(k) == 0, "without CAP_IPC_LOCK");
    k = fork();
    if (k == 0) {
        memlock(16 * p, 16 * p);
        NEED(setuid(1) == 0);
        NEED(lk(c, SHM_LOCK) == -EPERM && lk(c, SHM_UNLOCK) == -EPERM);
        _exit(0);
    }
    CHECK(reap(k) == 0, "not the owner");
    k = fork();
    if (k == 0) {
        memlock(16 * p, 16 * p);
        NEED(lk(c, SHM_LOCK) == 0);
        memlock(16, 16 * p);
        NEED(usermap(1, 0, 0) == 0);
        memlock(16 * p, 16 * p);
        int x = shmget(IPC_PRIVATE, 16 * p, 0600), y = shmget(IPC_PRIVATE, 15 * p, 0600);
        NEED(lk(x, SHM_LOCK) == -ENOMEM && !locked(x));
        NEED(lk(y, SHM_LOCK) == 0 && locked(y));
        memlock(0, 16 * p);
        NEED(lk(y, SHM_LOCK) == 0 && lk(x, SHM_LOCK) == -ENOMEM);
        NEED(lk(y, SHM_UNLOCK) == 0);
        _exit(0);
    }
    CHECK(reap(k) == 0, "in a user namespace");
    CHECK(locked(c) && lk(c, SHM_UNLOCK) == 0, "left locked");
    shmctl(a, IPC_RMID, 0);
    shmctl(b, IPC_RMID, 0);
    shmctl(c, IPC_RMID, 0);
    shmctl(big, IPC_RMID, 0);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    page = sysconf(_SC_PAGESIZE);
    t_pids();
    t_fork();
    t_proc();
    t_lock();
    DONE();
}
