// ipcns.c -- System V IPC namespaces (Linux's ipc/namespace.c): keys and ids
// are per namespace; unshare and clone with CLONE_NEWIPC make a fresh one
// owned by the creator's user namespace, setns through a namespace file
// joins one; a segment attached before stays attached; leaving a namespace
// applies the SEM_UNDO adjustments made there; a namespace lives while a
// task, an open or bound namespace file or an attachment holds it; and the
// capability checks are against the namespace's owning user namespace. Run
// natively under `unshare --map-auto -r -i`, as laboon runs it as root.
#include "t.h"
#include <sched.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/mount.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/stat.h>

#define K1 0x1c0de
#define K2 0x2c0de
#define K3 0x3c0de
#define K4 0x4c0de

struct msgbuf_ {
    long type;
    char text[16];
};

static int reap(pid_t pid) {
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 100 + WTERMSIG(st);
}

static ino_t nsino(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 ? st.st_ino : 0;
}

static int semval(int id) { return semctl(id, 0, GETVAL); }

static size_t shmsize(int id) {
    struct shmid_ds ds;
    return shmctl(id, IPC_STAT, &ds) == 0 ? ds.shm_segsz : 0;
}

static int nsems(int id) {
    struct semid_ds ds;
    return semctl(id, 0, IPC_STAT, &ds) == 0 ? (int)ds.sem_nsems : -1;
}

static int shmused(void) {
    struct shm_info si;
    return shmctl(0, SHM_INFO, (struct shmid_ds *)&si) >= 0 ? si.used_ids : -1;
}

static int semadd(int id, int by, int flg) {
    struct sembuf op = {0, by, flg};
    return semop(id, &op, 1);
}

// probe opens path, which the Go test watches to look at the namespaces
// the supervisor still holds at that point; it makes the file if missing.
static void probe(const char *path) {
    int fd = open(path, O_RDONLY | O_CREAT, 0644);
    if (fd >= 0) close(fd);
}

// fail exits the child with the line of the first check that failed.
#define NEED(cond)                                                          \
    do {                                                                    \
        if (!(cond)) {                                                      \
            printf("child check failed line %d (errno %d)\n", __LINE__, errno); \
            _exit(1);                                                       \
        }                                                                   \
    } while (0)

// Keys, ids and the namespace file are a namespace's own; a segment attached
// before unshare stays attached, and unshare applies the SEM_UNDO
// adjustments made in the namespace left; setns through a namespace file
// opened before joins the old one again.
static void isolation(void) {
    int shm = shmget(K1, 8192, IPC_CREAT | IPC_EXCL | 0600);
    int sem = semget(K1, 1, IPC_CREAT | IPC_EXCL | 0600);
    int msg = msgget(K1, IPC_CREAT | IPC_EXCL | 0600);
    CHECK(shm >= 0 && sem >= 0 && msg >= 0, "objects %d %d %d", shm, sem, msg);
    char *p = shmat(shm, 0, 0);
    CHECK(p != (void *)-1, "shmat");
    strcpy(p, "parent");
    ino_t ino = nsino("/proc/self/ns/ipc");
    CHECK(ino != 0, "ns ino");

    pid_t c = fork();
    if (c == 0) {
        char buf[64] = "";
        NEED(nsino("/proc/self/ns/ipc") == ino);
        NEED(nsino("/proc/self/ns/ipc") == nsino("/proc/self/ns/../ns/ipc"));
        int held = open("/proc/self/ns/ipc", O_RDONLY);
        NEED(held >= 0);
        NEED(semadd(sem, 3, SEM_UNDO) == 0 && semval(sem) == 3);
        NEED(unshare(CLONE_NEWIPC) == 0);
        ino_t mine = nsino("/proc/self/ns/ipc");
        NEED(mine != 0 && mine != ino);
        NEED(readlink("/proc/self/ns/ipc", buf, sizeof buf - 1) > 0 && strncmp(buf, "ipc:[", 5) == 0);
        NEED(shmget(K1, 0, 0) < 0 && errno == ENOENT);
        NEED(semget(K1, 0, 0) < 0 && errno == ENOENT);
        NEED(msgget(K1, 0) < 0 && errno == ENOENT);
        NEED(shmused() == 0);
        NEED(strcmp(p, "parent") == 0);
        strcpy(p, "child");
        int cs = shmget(K1, 4096, IPC_CREAT | IPC_EXCL | 0600);
        NEED(cs >= 0 && shmsize(cs) == 4096);
        int cm = semget(K1, 2, IPC_CREAT | IPC_EXCL | 0600);
        NEED(cm >= 0 && nsems(cm) == 2);
        NEED(msgget(K1, IPC_CREAT | IPC_EXCL | 0600) >= 0);
        NEED(shmused() == 1);
        NEED(setns(held, CLONE_NEWUTS) < 0 && errno == EINVAL);
        NEED(setns(held, CLONE_NEWIPC) == 0);
        NEED(nsino("/proc/self/ns/ipc") == ino);
        NEED(shmget(K1, 0, 0) == shm && shmsize(shm) == 8192);
        NEED(semget(K1, 0, 0) == sem && nsems(sem) == 1);
        NEED(semval(sem) == 0);
        _exit(0);
    }
    CHECK(reap(c) == 0, "isolation child");
    CHECK(strcmp(p, "child") == 0, "the child's store through its old attachment: %s", p);
    CHECK(shmget(K1, 0, 0) == shm && shmsize(shm) == 8192, "the parent's segment");
    CHECK(semget(K1, 0, 0) == sem && nsems(sem) == 1, "the parent's set");
    CHECK(msgget(K1, 0) == msg, "the parent's queue");
    CHECK(shmused() == 1, "one segment here: %d", shmused());
    CHECK(semval(sem) == 0, "the undo was applied: %d", semval(sem));

    // clone(CLONE_NEWIPC) starts the child in a fresh namespace, and may not
    // share the caller's undo list.
    c = syscall(SYS_clone, CLONE_NEWIPC | SIGCHLD, 0, 0, 0, 0);
    if (c == 0) {
        NEED(nsino("/proc/self/ns/ipc") != ino);
        NEED(shmget(K1, 0, 0) < 0 && errno == ENOENT);
        _exit(0);
    }
    CHECK(c > 0 && reap(c) == 0, "clone child");
    errno = 0;
    CHECK(syscall(SYS_clone, CLONE_NEWIPC | CLONE_SYSVSEM | SIGCHLD, 0, 0, 0, 0) < 0 && errno == EINVAL,
          "CLONE_NEWIPC with CLONE_SYSVSEM");

    c = fork();
    if (c == 0) {
        NEED(setuid(1000) == 0);
        NEED(unshare(CLONE_NEWIPC) < 0 && errno == EPERM);
        _exit(0);
    }
    CHECK(reap(c) == 0, "unshare without CAP_SYS_ADMIN");

    shmdt(p);
    shmctl(shm, IPC_RMID, 0);
    semctl(sem, 0, IPC_RMID);
    msgctl(msg, IPC_RMID, 0);
}

// A bind of a namespace file, and an open one, keep its namespace and
// objects after its last task leaves; the SEM_UNDO adjustments made there
// are applied there as that task exits.
static void kept(void) {
    int rdy[2];
    pipe(rdy);
    probe("/tmp/ipcns.bind");
    pid_t c = fork();
    if (c == 0) {
        struct msgbuf_ m = {5, "hello"};
        NEED(unshare(CLONE_NEWIPC) == 0);
        int s = shmget(K2, 4096, IPC_CREAT | 0600);
        char *p = shmat(s, 0, 0);
        NEED(p != (void *)-1);
        strcpy(p, "kept");
        shmdt(p);
        int sem = semget(K2, 1, IPC_CREAT | 0600);
        NEED(semctl(sem, 0, SETVAL, 7) == 0 && semadd(sem, 2, SEM_UNDO) == 0 && semval(sem) == 9);
        int q = msgget(K2, IPC_CREAT | 0600);
        NEED(msgsnd(q, &m, sizeof m.text, 0) == 0);
        NEED(mount("/proc/self/ns/ipc", "/tmp/ipcns.bind", 0, MS_BIND, 0) == 0);
        ino_t ino = nsino("/proc/self/ns/ipc");
        write(rdy[1], &ino, sizeof ino);
        _exit(0);
    }
    ino_t ino = 0;
    CHECK(read(rdy[0], &ino, sizeof ino) == sizeof ino, "child ready");
    CHECK(reap(c) == 0, "binding child");
    probe("/tmp/probe.held");
    CHECK(nsino("/tmp/ipcns.bind") == ino, "the bound file names the namespace");
    for (int round = 0; round < 2; round++) {
        c = fork();
        if (c == 0) {
            struct msgbuf_ m = {0, ""};
            int fd = open("/tmp/ipcns.bind", O_RDONLY);
            NEED(fd >= 0 && setns(fd, CLONE_NEWIPC) == 0);
            NEED(nsino("/proc/self/ns/ipc") == ino);
            int s = shmget(K2, 0, 0);
            char *p = shmat(s, 0, SHM_RDONLY);
            NEED(s >= 0 && p != (void *)-1 && strcmp(p, "kept") == 0);
            int sem = semget(K2, 0, 0);
            NEED(sem >= 0 && semval(sem) == 7);
            int q = msgget(K2, 0);
            if (round == 0)
                NEED(msgrcv(q, &m, sizeof m.text, 0, IPC_NOWAIT) == sizeof m.text && m.type == 5);
            shmdt(p);
            close(fd);
            _exit(0);
        }
        CHECK(reap(c) == 0, "joining child %d", round);
    }
    int fd = open("/tmp/ipcns.bind", O_RDONLY);
    CHECK(fd >= 0, "open the bound file");
    CHECK(umount2("/tmp/ipcns.bind", MNT_DETACH) == 0, "umount");
    probe("/tmp/probe.fd");
    c = fork();
    if (c == 0) {
        NEED(setns(fd, CLONE_NEWIPC) == 0 && shmget(K2, 0, 0) >= 0);
        close(fd);
        _exit(0);
    }
    CHECK(reap(c) == 0, "an open namespace file still joins");
    close(fd);
    probe("/tmp/probe.gone");
    fd = open("/tmp/ipcns.bind", O_RDONLY);
    CHECK(fd >= 0 && setns(fd, CLONE_NEWIPC) < 0 && errno == EINVAL, "the plain file is no namespace file");
    close(fd);
}

// A segment attached in a namespace holds it after its task leaves, and its
// mapping stays readable and writable; detaching it lets it go.
static void attached(void) {
    int held = open("/proc/self/ns/ipc", O_RDONLY);
    int rdy[2], go[2];
    pipe(rdy);
    pipe(go);
    pid_t c = fork();
    if (c == 0) {
        char x;
        NEED(unshare(CLONE_NEWIPC) == 0);
        int s = shmget(K3, 4096, IPC_CREAT | 0600);
        char *p = shmat(s, 0, 0);
        NEED(p != (void *)-1);
        NEED(setns(held, CLONE_NEWIPC) == 0);
        NEED(shmget(K3, 0, 0) < 0 && errno == ENOENT);
        strcpy(p, "attached");
        NEED(strcmp(p, "attached") == 0);
        write(rdy[1], "x", 1);
        read(go[0], &x, 1);
        NEED(shmdt(p) == 0);
        write(rdy[1], "x", 1);
        read(go[0], &x, 1);
        _exit(0);
    }
    char x;
    CHECK(read(rdy[0], &x, 1) == 1, "attached child ready");
    probe("/tmp/probe.attached");
    write(go[1], "x", 1);
    CHECK(read(rdy[0], &x, 1) == 1, "detached");
    probe("/tmp/probe.detached");
    write(go[1], "x", 1);
    CHECK(reap(c) == 0, "attaching child");
    close(held);
}

// Root of a user namespace that made an IPC namespace holds every IPC
// capability there, and none in the namespace of its parent's: it may not
// read, remove or join one owned by another there.
static void owner(void) {
    int held = open("/proc/self/ns/ipc", O_RDONLY);
    pid_t c = fork();
    if (c == 0) {
        NEED(setgid(1000) == 0 && setuid(1000) == 0);
        NEED(shmget(K4, 4096, IPC_CREAT | 0600) >= 0);
        NEED(semget(K4, 1, IPC_CREAT | 0600) >= 0);
        NEED(msgget(K4, IPC_CREAT | 0600) >= 0);
        _exit(0);
    }
    CHECK(reap(c) == 0, "uid 1000's objects");
    int shm = shmget(K4, 0, 0400), sem = semget(K4, 0, 0400), msg = msgget(K4, 0400);
    CHECK(shm >= 0 && sem >= 0 && msg >= 0, "root reads them");

    int rdy[2], go[2];
    pipe(rdy);
    pipe(go);
    c = fork();
    if (c == 0) {
        char x;
        NEED(unshare(CLONE_NEWUSER) == 0);
        write(rdy[1], "x", 1);
        NEED(read(go[0], &x, 1) == 1);
        NEED(shmget(K4, 0, 0400) < 0 && errno == EACCES);
        NEED(shmctl(shm, IPC_RMID, 0) < 0 && errno == EPERM);
        NEED(semctl(sem, 0, IPC_RMID) < 0 && errno == EPERM);
        NEED(msgctl(msg, IPC_RMID, 0) < 0 && errno == EPERM);
        NEED(unshare(CLONE_NEWIPC) == 0);
        NEED(setns(held, CLONE_NEWIPC) < 0 && errno == EPERM);
        pid_t g = fork();
        if (g == 0) {
            NEED(setgid(1000) == 0 && setuid(1000) == 0);
            NEED(shmget(K4, 4096, IPC_CREAT | 0600) >= 0);
            NEED(semget(K4, 1, IPC_CREAT | 0600) >= 0);
            NEED(msgget(K4, IPC_CREAT | 0600) >= 0);
            _exit(0);
        }
        NEED(reap(g) == 0);
        int s = shmget(K4, 0, 0400), m = semget(K4, 0, 0400), q = msgget(K4, 0400);
        NEED(s >= 0 && m >= 0 && q >= 0);
        NEED(shmctl(s, IPC_RMID, 0) == 0 && semctl(m, 0, IPC_RMID) == 0 && msgctl(q, IPC_RMID, 0) == 0);
        // A queue's size above MSGMNB needs CAP_SYS_RESOURCE in the initial
        // user namespace.
        q = msgget(IPC_PRIVATE, 0600);
        struct msqid_ds ds;
        NEED(q >= 0 && msgctl(q, IPC_STAT, &ds) == 0);
        ds.msg_qbytes += 1;
        NEED(msgctl(q, IPC_SET, &ds) < 0 && errno == EPERM);
        _exit(0);
    }
    char x;
    CHECK(read(rdy[0], &x, 1) == 1, "user namespace child ready");
    char path[64];
    for (int i = 0; i < 2; i++) {
        snprintf(path, sizeof path, "/proc/%d/%s", c, i ? "gid_map" : "uid_map");
        int fd = open(path, O_WRONLY);
        const char *map = "0 0 1\n1 1 65535\n";
        CHECK(fd >= 0 && write(fd, map, strlen(map)) == (ssize_t)strlen(map), "write %s", path);
        close(fd);
    }
    write(go[1], "x", 1);
    CHECK(reap(c) == 0, "user namespace child");
    CHECK(shmctl(shm, IPC_RMID, 0) == 0 && semctl(sem, 0, IPC_RMID) == 0 && msgctl(msg, IPC_RMID, 0) == 0,
          "root of the owning user namespace removes them");
    close(held);
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    CHECK(unshare(CLONE_NEWNS) == 0, "unshare mnt");
    CHECK(mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private /");
    isolation();
    kept();
    attached();
    owner();
    DONE();
}
