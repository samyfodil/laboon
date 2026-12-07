// usernsids.c -- ids cross a user namespace as Linux translates them: an
// exec'd program's AT_UID, AT_EUID, AT_GID and AT_EGID are its ids as its own
// namespace shows them, and a System V IPC object's owner and creator ids show
// in the caller's namespace (65534 for one it does not map), IPC_SET taking
// ids in it (EINVAL for one it does not map). Access and ownership are
// checked against the kernel ids, which root can show by leaving them.
#include "t.h"
#include <sched.h>
#include <sys/auxv.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>

static char *self;

static int put(const char *file, const char *s) {
    int fd = open(file, O_WRONLY);
    if (fd < 0) return errno;
    int r = write(fd, s, strlen(s)) == (ssize_t)strlen(s) ? 0 : errno;
    close(fd);
    return r;
}

// enter makes a user namespace mapping uid u and gid g in it to the
// caller's euid and egid (u < 0: no maps).
static void enter(int u, int g) {
    unsigned e = geteuid(), eg = getegid();
    CHECK(unshare(CLONE_NEWUSER) == 0, "unshare");
    if (u < 0) return;
    char m[64];
    snprintf(m, sizeof m, "%d %u 1\n", u, e);
    CHECK(put("/proc/self/uid_map", m) == 0, "uid_map %s", m);
    CHECK(put("/proc/self/setgroups", "deny") == 0, "setgroups");
    snprintf(m, sizeof m, "%d %u 1\n", g, eg);
    CHECK(put("/proc/self/gid_map", m) == 0, "gid_map %s", m);
}

static int reap(pid_t pid) {
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 100;
}

static int aux(unsigned u, unsigned g) {
    CHECK(getuid() == u && getgid() == g, "ids %d %d want %u %u", getuid(), getgid(), u, g);
    CHECK(getauxval(AT_UID) == getuid() && getauxval(AT_EUID) == geteuid(), "AT_UID %lu AT_EUID %lu uid %d", getauxval(AT_UID), getauxval(AT_EUID), getuid());
    CHECK(getauxval(AT_GID) == getgid() && getauxval(AT_EGID) == getegid(), "AT_GID %lu AT_EGID %lu gid %d", getauxval(AT_GID), getauxval(AT_EGID), getgid());
    return fails;
}

// execAux runs this program in a child that entered a namespace mapping u
// and g (no namespace when u is -2), which checks its auxv shows ids wu, wg.
static void execAux(int u, int g, unsigned wu, unsigned wg) {
    pid_t c = fork();
    if (c == 0) {
        if (u != -2) enter(u, g);
        char a[16], b[16];
        snprintf(a, sizeof a, "%u", wu);
        snprintf(b, sizeof b, "%u", wg);
        char *argv[] = {self, "aux", a, b, 0};
        if (!fails) execv(self, argv);
        _exit(99);
    }
    CHECK(reap(c) == 0, "exec'd in a namespace mapping %d %d", u, g);
}

static void testAuxv(void) {
    execAux(-2, 0, getuid(), getgid());
    execAux(0, 0, 0, 0);
    execAux(7, 9, 7, 9);
    execAux(-1, 0, 65534, 65534);
}

struct perm { unsigned uid, gid, cuid, cgid; };

static int shmStat(int id, int cmd, struct perm *p) {
    struct shmid_ds ds;
    int r = shmctl(id, cmd, &ds);
    *p = (struct perm){ds.shm_perm.uid, ds.shm_perm.gid, ds.shm_perm.cuid, ds.shm_perm.cgid};
    return r;
}

static int semStat(int id, int cmd, struct perm *p) {
    struct semid_ds ds;
    int r = semctl(id, 0, cmd, &ds);
    *p = (struct perm){ds.sem_perm.uid, ds.sem_perm.gid, ds.sem_perm.cuid, ds.sem_perm.cgid};
    return r;
}

static int msgStat(int id, int cmd, struct perm *p) {
    struct msqid_ds ds;
    int r = msgctl(id, cmd, &ds);
    *p = (struct perm){ds.msg_perm.uid, ds.msg_perm.gid, ds.msg_perm.cuid, ds.msg_perm.cgid};
    return r;
}

// set is IPC_SET of an object's owner to u, g, keeping its mode.
static int set(int kind, int id, unsigned u, unsigned g) {
    if (kind == 0) {
        struct shmid_ds ds;
        if (shmctl(id, IPC_STAT, &ds) < 0) return -1;
        ds.shm_perm.uid = u, ds.shm_perm.gid = g;
        return shmctl(id, IPC_SET, &ds);
    }
    if (kind == 1) {
        struct semid_ds ds;
        if (semctl(id, 0, IPC_STAT, &ds) < 0) return -1;
        ds.sem_perm.uid = u, ds.sem_perm.gid = g;
        return semctl(id, 0, IPC_SET, &ds);
    }
    struct msqid_ds ds;
    if (msgctl(id, IPC_STAT, &ds) < 0) return -1;
    ds.msg_perm.uid = u, ds.msg_perm.gid = g;
    return msgctl(id, IPC_SET, &ds);
}

// setRaw is IPC_SET of owner u, g u and mode 0666, without reading the
// object first.
static int setRaw(int kind, int id, unsigned u) {
    if (kind == 0) {
        struct shmid_ds ds = {.shm_perm = {.uid = u, .gid = u, .mode = 0666}};
        return shmctl(id, IPC_SET, &ds);
    }
    if (kind == 1) {
        struct semid_ds ds = {.sem_perm = {.uid = u, .gid = u, .mode = 0666}};
        return semctl(id, 0, IPC_SET, &ds);
    }
    struct msqid_ds ds = {.msg_perm = {.uid = u, .gid = u, .mode = 0666}, .msg_qbytes = 16384};
    return msgctl(id, IPC_SET, &ds);
}

static const char *names[] = {"shm", "sem", "msg"};

static int istat(int kind, int id, int any, struct perm *p) {
    if (kind == 0) return shmStat(any ? id % 32768 : id, any ? SHM_STAT_ANY : IPC_STAT, p);
    if (kind == 1) return semStat(any ? id % 32768 : id, any ? SEM_STAT_ANY : IPC_STAT, p);
    return msgStat(any ? id % 32768 : id, any ? MSG_STAT_ANY : IPC_STAT, p);
}

static void want(int kind, int id, unsigned u, unsigned g, unsigned cu, unsigned cg) {
    for (int any = 0; any < 2; any++) {
        struct perm p;
        int r = istat(kind, id, any, &p);
        CHECK(r == (any ? id : 0), "%s stat (any %d): %d", names[kind], any, r);
        CHECK(p.uid == u && p.gid == g && p.cuid == cu && p.cgid == cg, "%s (any %d) ids %u %u %u %u want %u %u %u %u",
              names[kind], any, p.uid, p.gid, p.cuid, p.cgid, u, g, cu, cg);
    }
}

static void testIPC(void) {
    unsigned e = geteuid(), g = getegid();
    int key = 0x5e000000 | (getpid() & 0xffff);
    int ids[3] = {
        shmget(key, 4096, IPC_CREAT | IPC_EXCL | 0600),
        semget(key, 1, IPC_CREAT | IPC_EXCL | 0600),
        msgget(key, IPC_CREAT | IPC_EXCL | 0600),
    };
    for (int k = 0; k < 3; k++) {
        CHECK(ids[k] >= 0, "%sget", names[k]);
        want(k, ids[k], e, g, e, g);
        CHECK(set(k, ids[k], e + 1, g + 1) == 0, "%s IPC_SET to another owner", names[k]);
        want(k, ids[k], e + 1, g + 1, e, g);
    }
    pid_t c = fork();
    if (c == 0) {
        enter(0, 0);
        for (int k = 0; k < 3; k++) {
            want(k, ids[k], 65534, 65534, 0, 0);
            CHECK(set(k, ids[k], 65534, 65534) < 0 && errno == EINVAL, "%s IPC_SET of the ids shown for unmapped ones", names[k]);
            CHECK(set(k, ids[k], 5, 0) < 0 && errno == EINVAL, "%s IPC_SET of an unmapped uid", names[k]);
            CHECK(set(k, ids[k], 0, 5) < 0 && errno == EINVAL, "%s IPC_SET of an unmapped gid", names[k]);
            want(k, ids[k], 65534, 65534, 0, 0);
            CHECK(set(k, ids[k], 0, 0) == 0, "%s IPC_SET of mapped ids", names[k]);
            want(k, ids[k], 0, 0, 0, 0);
        }
        _exit(fails);
    }
    CHECK(reap(c) == 0, "the objects seen from a user namespace");
    for (int k = 0; k < 3; k++) want(k, ids[k], e, g, e, g);
    if (e == 0) {
        c = fork();
        if (c == 0) {
            CHECK(setgid(1234) == 0 && setuid(1234) == 0, "setuid");
            struct perm p;
            CHECK(shmget(key, 0, 0400) < 0 && errno == EACCES, "shmget of another's");
            CHECK(semget(key, 0, 0400) < 0 && errno == EACCES, "semget of another's");
            CHECK(msgget(key, 0400) < 0 && errno == EACCES, "msgget of another's");
            for (int k = 0; k < 3; k++) {
                CHECK(istat(k, ids[k], 0, &p) < 0 && errno == EACCES, "%s IPC_STAT of another's", names[k]);
                CHECK(istat(k, ids[k], 1, &p) == ids[k] && p.uid == 0, "%s STAT_ANY of another's", names[k]);
                CHECK(setRaw(k, ids[k], 1234) < 0 && errno == EPERM, "%s IPC_SET of another's", names[k]);
            }
            CHECK(shmat(ids[0], 0, SHM_RDONLY) == (void *)-1 && errno == EACCES, "shmat of another's");
            struct sembuf op = {0, 1, IPC_NOWAIT};
            CHECK(semop(ids[1], &op, 1) < 0 && errno == EACCES, "semop on another's");
            CHECK(semctl(ids[1], 0, GETVAL) < 0 && errno == EACCES, "GETVAL of another's");
            struct { long t; char c; } m = {1, 'x'};
            CHECK(msgsnd(ids[2], &m, 1, IPC_NOWAIT) < 0 && errno == EACCES, "msgsnd to another's");
            CHECK(shmctl(ids[0], IPC_RMID, 0) < 0 && errno == EPERM, "shm IPC_RMID of another's");
            CHECK(semctl(ids[1], 0, IPC_RMID) < 0 && errno == EPERM, "sem IPC_RMID of another's");
            CHECK(msgctl(ids[2], IPC_RMID, 0) < 0 && errno == EPERM, "msg IPC_RMID of another's");
            _exit(fails);
        }
        CHECK(reap(c) == 0, "another user's access");
        // An object handed to another user is still its creator's to
        // control, and the new owner's to use.
        for (int k = 0; k < 3; k++) CHECK(set(k, ids[k], 1234, 1234) == 0, "%s handed over", names[k]);
        c = fork();
        if (c == 0) {
            CHECK(setgid(1234) == 0 && setuid(1234) == 0, "setuid");
            for (int k = 0; k < 3; k++) want(k, ids[k], 1234, 1234, 0, 0);
            struct sembuf op = {0, 1, IPC_NOWAIT};
            CHECK(semop(ids[1], &op, 1) == 0, "semop as its owner");
            CHECK(shmctl(ids[0], IPC_RMID, 0) == 0, "shm IPC_RMID as its owner");
            _exit(fails);
        }
        CHECK(reap(c) == 0, "the new owner's access");
        CHECK(shmctl(ids[0], IPC_STAT, &(struct shmid_ds){0}) < 0, "shm removed");
    } else {
        shmctl(ids[0], IPC_RMID, 0);
    }
    CHECK(semctl(ids[1], 0, IPC_RMID) == 0, "sem IPC_RMID as its creator");
    CHECK(msgctl(ids[2], IPC_RMID, 0) == 0, "msg IPC_RMID as its creator");
}

int main(int argc, char **argv) {
    self = argv[0];
    if (argc == 4 && strcmp(argv[1], "aux") == 0) return aux(atoi(argv[2]), atoi(argv[3]));
    testAuxv();
    testIPC();
    DONE();
}
