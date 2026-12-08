// ipcsysctl.c -- System V IPC limits per IPC namespace (Linux's
// ipc/ipc_sysctl.c): a new namespace starts from the defaults, not its
// parent's values; /proc/sys/kernel's IPC files read and set the namespace
// the file was looked up in, IPC_INFO reports it, and the limits and usage
// of one namespace are not another's; only root of the user namespace owning
// the namespace may write them, by its euid and not by capability, EACCES at
// open and EPERM at write; shm_rmid_forced destroys segments attached
// nowhere. Run natively under `unshare --map-auto -r -i`, as laboon runs it
// as root.
#include "t.h"
#include <sched.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <linux/capability.h>

#define K1 0x5c0de
#define K2 0x6c0de

union semun_ {
    int val;
    struct semid_ds *buf;
    unsigned short *array;
    struct seminfo *__buf;
};

static long page;

static unsigned long rd(const char *name) {
    char path[64], buf[128] = {0};
    snprintf(path, sizeof path, "/proc/sys/kernel/%s", name);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    int n = read(fd, buf, sizeof buf - 1);
    close(fd);
    return n > 0 ? strtoul(buf, NULL, 10) : -1;
}

static int rdsem(int v[4]) {
    FILE *f = fopen("/proc/sys/kernel/sem", "r");
    if (!f) return -1;
    int n = fscanf(f, "%d %d %d %d", &v[0], &v[1], &v[2], &v[3]);
    fclose(f);
    return n == 4 ? 0 : -1;
}

// wr writes v to sysctl name: 0, or the errno of the open or the write.
static int wr(const char *name, const char *v) {
    char path[64];
    snprintf(path, sizeof path, "/proc/sys/kernel/%s", name);
    int fd = open(path, O_WRONLY);
    if (fd < 0) return errno;
    int r = write(fd, v, strlen(v)) == (ssize_t)strlen(v) ? 0 : errno;
    close(fd);
    return r;
}

static int reap(pid_t pid) {
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 100 + WTERMSIG(st);
}

static int shmused(void) {
    struct shm_info si;
    return shmctl(0, SHM_INFO, (struct shmid_ds *)&si) >= 0 ? si.used_ids : -1;
}

static void put(int fd) { write(fd, "x", 1); }
static void get(int fd) {
    char c;
    read(fd, &c, 1);
}

static void writemap(pid_t pid, const char *file, const char *map) {
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/%s", pid, file);
    int fd = open(path, O_WRONLY);
    CHECK(fd >= 0 && write(fd, map, strlen(map)) == (ssize_t)strlen(map), "write %s", path);
    if (fd >= 0) close(fd);
}

// The run's namespace reports one set of limits everywhere, and root may
// set them.
static void t_defaults(void) {
    struct shminfo si;
    CHECK(shmctl(0, IPC_INFO, (struct shmid_ds *)&si) >= 0, "shm IPC_INFO");
    CHECK(si.shmmni == 4096 && rd("shmmni") == 4096, "shmmni %lu", si.shmmni);
    CHECK(si.shmmax == rd("shmmax") && si.shmall == rd("shmall"), "shmmax %lu shmall %lu", si.shmmax, si.shmall);
    CHECK(rd("shm_rmid_forced") == 0, "shm_rmid_forced");
    struct msginfo mi;
    CHECK(msgctl(0, IPC_INFO, (struct msqid_ds *)&mi) >= 0, "msg IPC_INFO");
    CHECK(mi.msgmax == 8192 && mi.msgmnb == 16384 && mi.msgmni == 32000 && rd("msgmax") == 8192 && rd("msgmnb") == 16384 &&
              rd("msgmni") == 32000,
          "msgmax %d msgmnb %d msgmni %d", mi.msgmax, mi.msgmnb, mi.msgmni);
    struct seminfo sm;
    union semun_ a = {.__buf = &sm};
    int s[4] = {0};
    CHECK(semctl(0, 0, IPC_INFO, a) >= 0 && rdsem(s) == 0, "sem IPC_INFO");
    CHECK(s[0] == 32000 && s[2] == 500 && s[3] == 32000 && sm.semmsl == s[0] && sm.semmns == s[1] && sm.semopm == s[2] &&
              sm.semmni == s[3],
          "sem %d %d %d %d", s[0], s[1], s[2], s[3]);
    struct stat st;
    CHECK(stat("/proc/sys/kernel/shmmni", &st) == 0 && st.st_uid == 0 && st.st_gid == 0 && (st.st_mode & 07777) == 0644,
          "shmmni owner %d mode %o", st.st_uid, st.st_mode);

    int orig[4] = {s[0], s[1], s[2], s[3]};
    CHECK(wr("shmmni", "abc") == EINVAL && wr("shmmni", "40000") == EINVAL && wr("shmmni", "-1") == EINVAL, "bad shmmni");
    CHECK(wr("shmmax", "-5") == EINVAL && wr("shm_rmid_forced", "2") == EINVAL, "bad shmmax, shm_rmid_forced");
    CHECK(wr("sem", "250 64000 100 40000") == ERANGE && rdsem(s) == 0 && s[0] == 250 && s[1] == 64000 && s[2] == 100 &&
              s[3] == 32000,
          "SEMMNI past IPCMNI: ERANGE, the rest kept: %d %d %d %d", s[0], s[1], s[2], s[3]);
    CHECK(wr("sem", "32000") == 0 && rdsem(s) == 0 && s[0] == 32000 && s[1] == 64000, "a partial sem write");
    char v[64];
    snprintf(v, sizeof v, "%d %d %d %d", orig[0], orig[1], orig[2], orig[3]);
    CHECK(wr("sem", v) == 0, "restore sem");
    CHECK(wr("shmmni", "5\n") == 0 && rd("shmmni") == 5, "root sets shmmni");
}

// A new namespace starts from the defaults; its limits and usage are its
// own, and a file opened before unshare still names the namespace left.
static void t_perns(void) {
    int ids[6], n = 0;
    while (n < 6 && (ids[n] = shmget(IPC_PRIVATE, 1, IPC_CREAT | 0600)) >= 0) n++;
    CHECK(n == 5 && errno == ENOSPC, "shmmni 5: %d segments then ENOSPC", n);
    shmctl(ids[4], IPC_RMID, NULL);

    int go[2], back[2];
    pipe(go);
    pipe(back);
    pid_t pid = fork();
    if (pid == 0) {
        fails = 0;
        int old = open("/proc/sys/kernel/shmmni", O_RDWR);
        if (unshare(CLONE_NEWIPC) != 0) _exit(90);
        CHECK(rd("shmmni") == 4096 && shmused() == 0, "a new namespace has the defaults: shmmni %lu", rd("shmmni"));
        CHECK(wr("shmmni", "2") == 0 && wr("msgmni", "1") == 0 && wr("msgmax", "100") == 0 && wr("msgmnb", "200") == 0 &&
                  wr("sem", "10 15 5 3") == 0,
              "child writes");
        char v[32];
        snprintf(v, sizeof v, "%ld", 3 * page);
        CHECK(wr("shmmax", v) == 0 && wr("shmall", "4") == 0, "shmmax, shmall");

        struct shminfo si;
        shmctl(0, IPC_INFO, (struct shmid_ds *)&si);
        CHECK(si.shmmax == (unsigned long)(3 * page) && si.shmall == 4 && si.shmmni == 2, "shm IPC_INFO %lu %lu %lu", si.shmmax,
              si.shmall, si.shmmni);
        struct msginfo mi;
        msgctl(0, IPC_INFO, (struct msqid_ds *)&mi);
        CHECK(mi.msgmax == 100 && mi.msgmnb == 200 && mi.msgmni == 1, "msg IPC_INFO %d %d %d", mi.msgmax, mi.msgmnb, mi.msgmni);
        struct seminfo sm;
        union semun_ a = {.__buf = &sm};
        semctl(0, 0, IPC_INFO, a);
        CHECK(sm.semmsl == 10 && sm.semmns == 15 && sm.semopm == 5 && sm.semmni == 3, "sem IPC_INFO %d %d %d %d", sm.semmsl,
              sm.semmns, sm.semopm, sm.semmni);

        put(back[1]); // the parent looks at its own namespace now
        get(go[0]);

        CHECK(shmget(IPC_PRIVATE, 3 * page + 1, IPC_CREAT | 0600) < 0 && errno == EINVAL, "over shmmax: EINVAL");
        int s1 = shmget(IPC_PRIVATE, 3 * page, IPC_CREAT | 0600);
        CHECK(s1 >= 0, "shmmax fits");
        CHECK(shmget(IPC_PRIVATE, 2 * page, IPC_CREAT | 0600) < 0 && errno == ENOSPC, "over shmall: ENOSPC");
        shmctl(s1, IPC_RMID, NULL);
        int s2 = shmget(IPC_PRIVATE, page, IPC_CREAT | 0600), s3 = shmget(IPC_PRIVATE, page, IPC_CREAT | 0600);
        CHECK(s2 >= 0 && s3 >= 0 && shmget(IPC_PRIVATE, 1, IPC_CREAT | 0600) < 0 && errno == ENOSPC, "over shmmni: ENOSPC");
        CHECK(shmused() == 2, "SHM_INFO used_ids %d", shmused());
        shmctl(s2, IPC_RMID, NULL);
        shmctl(s3, IPC_RMID, NULL);

        int q = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
        CHECK(q >= 0 && msgget(IPC_PRIVATE, IPC_CREAT | 0600) < 0 && errno == ENOSPC, "over msgmni: ENOSPC");
        struct {
            long type;
            char text[128];
        } m = {1, {0}};
        CHECK(msgsnd(q, &m, 101, IPC_NOWAIT) < 0 && errno == EINVAL && msgsnd(q, &m, 100, IPC_NOWAIT) == 0, "msgmax 100");
        struct msqid_ds qd;
        CHECK(msgctl(q, IPC_STAT, &qd) == 0 && qd.msg_qbytes == 200, "a new queue's qbytes is msgmnb: %lu", qd.msg_qbytes);
        msgctl(q, IPC_RMID, NULL);

        CHECK(semget(IPC_PRIVATE, 11, IPC_CREAT | 0600) < 0 && errno == EINVAL, "over semmsl: EINVAL");
        int a1 = semget(IPC_PRIVATE, 10, IPC_CREAT | 0600);
        CHECK(a1 >= 0 && semget(IPC_PRIVATE, 10, IPC_CREAT | 0600) < 0 && errno == ENOSPC, "over semmns: ENOSPC");
        struct sembuf ops[6] = {{0, 1, 0}, {1, 1, 0}, {2, 1, 0}, {3, 1, 0}, {4, 1, 0}, {5, 1, 0}};
        CHECK(semop(a1, ops, 6) < 0 && errno == E2BIG && semop(a1, ops, 5) == 0, "over semopm: E2BIG");
        int a2 = semget(IPC_PRIVATE, 1, IPC_CREAT | 0600), a3 = semget(IPC_PRIVATE, 1, IPC_CREAT | 0600);
        CHECK(a2 >= 0 && a3 >= 0 && semget(IPC_PRIVATE, 1, IPC_CREAT | 0600) < 0 && errno == ENOSPC, "over semmni: ENOSPC");

        char buf[16] = {0};
        CHECK(pread(old, buf, sizeof buf - 1, 0) > 0 && atoi(buf) == 5, "a file opened before unshare reads the old namespace: %s", buf);
        CHECK(write(old, "6", 1) == 1 && rd("shmmni") == 2, "and writes it");
        _exit(fails);
    }
    get(back[0]);
    CHECK(rd("shmmni") == 5 && rd("msgmni") == 32000 && rd("msgmax") == 8192 && shmused() == 4,
          "the parent's namespace keeps its limits and usage: shmmni %lu used %d", rd("shmmni"), shmused());
    put(go[1]);
    CHECK(reap(pid) == 0, "child");
    CHECK(rd("shmmni") == 6, "the child wrote through the old file: %lu", rd("shmmni"));
    for (int i = 0; i < 4; i++) shmctl(ids[i], IPC_RMID, NULL);
    CHECK(wr("shmmni", "4096") == 0, "restore shmmni");
}

static void t_rmid_forced(void) {
    pid_t pid = fork();
    if (pid == 0) {
        fails = 0;
        if (unshare(CLONE_NEWIPC) != 0) _exit(90);
        int keep = shmget(IPC_PRIVATE, 1, IPC_CREAT | 0600);
        pid_t c = fork();
        if (c == 0) _exit(shmget(K1, 1, IPC_CREAT | 0600) < 0);
        CHECK(reap(c) == 0 && shmget(K1, 0, 0) >= 0, "an orphan stays without shm_rmid_forced");
        CHECK(wr("shm_rmid_forced", "1") == 0 && shmget(K1, 0, 0) < 0 && errno == ENOENT, "setting it destroys orphans");
        struct shmid_ds ds;
        CHECK(shmctl(keep, IPC_STAT, &ds) == 0, "a segment whose creator lives stays");
        c = fork();
        if (c == 0) _exit(shmget(K2, 1, IPC_CREAT | 0600) < 0);
        CHECK(reap(c) == 0 && shmget(K2, 0, 0) < 0 && errno == ENOENT, "a creator's exit destroys its unattached segment");
        void *p = shmat(keep, NULL, 0);
        CHECK(p != (void *)-1 && shmdt(p) == 0 && shmctl(keep, IPC_STAT, &ds) < 0 && errno == EINVAL,
              "the last detach destroys a segment");
        _exit(fails);
    }
    CHECK(reap(pid) == 0, "child");
}

static void t_perm(void) {
    pid_t pid = fork();
    if (pid == 0) {
        fails = 0;
        if (unshare(CLONE_NEWIPC) != 0) _exit(90);
        pid_t c = fork();
        if (c == 0) {
        fails = 0;
            if (setresuid(1, 1, 1) != 0) _exit(91);
            CHECK(open("/proc/sys/kernel/shmmni", O_WRONLY) < 0 && errno == EACCES, "a non-root writer: EACCES");
            CHECK(rd("shmmni") == 4096, "a non-root reader");
            _exit(fails);
        }
        CHECK(reap(c) == 0, "non-root");
        c = fork();
        if (c == 0) {
        fails = 0;
            int fd = open("/proc/sys/kernel/shmmni", O_WRONLY);
            if (fd < 0 || setresuid(1, 1, 1) != 0) _exit(91);
            CHECK(write(fd, "9", 1) < 0 && errno == EPERM, "a write after giving up root: EPERM");
            _exit(fails);
        }
        CHECK(reap(c) == 0, "opened as root");
        c = fork();
        if (c == 0) {
        fails = 0;
            struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
            struct __user_cap_data_struct d[2] = {{0}};
            if (syscall(SYS_capset, &h, d) != 0) _exit(91);
            CHECK(wr("shmmni", "11") == 0 && rd("shmmni") == 11, "root without capabilities writes");
            _exit(fails);
        }
        CHECK(reap(c) == 0, "no capabilities");
        c = fork();
        if (c == 0) {
        fails = 0;
            if (unshare(CLONE_NEWUSER) != 0) _exit(91);
            writemap(getpid(), "setgroups", "deny");
            writemap(getpid(), "uid_map", "0 0 1");
            writemap(getpid(), "gid_map", "0 0 1");
            CHECK(wr("shmmni", "12") == 0 && rd("shmmni") == 12, "root of a user namespace below the owner, the same uid, writes");
            _exit(fails);
        }
        CHECK(reap(c) == 0, "nested user namespace");

        // A namespace owned by a user namespace whose root is uid 1: its root
        // may write its limits, root of the parent, entering it with every
        // capability over its owner, may not.
        int go[2], back[2];
        pipe(go);
        pipe(back);
        c = fork();
        if (c == 0) {
        fails = 0;
            if (unshare(CLONE_NEWUSER | CLONE_NEWIPC) != 0) _exit(91);
            put(back[1]);
            get(go[0]);
            if (setresgid(0, 0, 0) != 0 || setresuid(0, 0, 0) != 0) _exit(92);
            struct stat st;
            CHECK(wr("shmmni", "7") == 0 && rd("shmmni") == 7, "the owner's root writes");
            CHECK(stat("/proc/sys/kernel/shmmni", &st) == 0 && st.st_uid == 0, "owned by its root: %d", st.st_uid);
            put(back[1]);
            get(go[0]);
            _exit(fails);
        }
        get(back[0]);
        writemap(c, "uid_map", "0 1 1");
        writemap(c, "gid_map", "0 1 1");
        put(go[1]);
        get(back[0]);
        char path[64];
        snprintf(path, sizeof path, "/proc/%d/ns/ipc", c);
        int nfd = open(path, O_RDONLY);
        CHECK(nfd >= 0 && setns(nfd, CLONE_NEWIPC) == 0, "setns");
        struct stat st;
        CHECK(rd("shmmni") == 7 && stat("/proc/sys/kernel/shmmni", &st) == 0 && st.st_uid == 1, "its limits, owned by uid %d",
              st.st_uid);
        CHECK(open("/proc/sys/kernel/shmmni", O_WRONLY) < 0 && errno == EACCES, "root of the parent: EACCES");
        put(go[1]);
        CHECK(reap(c) == 0, "owned by another root");
        _exit(fails);
    }
    CHECK(reap(pid) == 0, "child");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    page = sysconf(_SC_PAGESIZE);
    t_defaults();
    t_perns();
    t_rmid_forced();
    t_perm();
    DONE();
}
