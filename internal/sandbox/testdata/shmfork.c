// build: -static-pie -Wl,-z,max-page-size=4096
// libc: musl
// shmfork.c -- a SysV attachment across fork, exit and exec, as Linux keeps
// it: a fork child shares the parent's attachment (stores show both ways)
// and counts in shm_nattch, which names the forking process in shm_lpid; the
// count drops when the child detaches, unmaps the last of it, exits or execs;
// and a removed segment lives while a child still holds it. Linked for 4 KiB
// pages, so an arm64 macOS host runs it in the VM.
#include "t.h"
#include <sys/mman.h>
#include <sys/shm.h>

static long page;

static int reap(pid_t pid) {
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 100 + WTERMSIG(st);
}

static struct shmid_ds ds(int id) {
    struct shmid_ds d = {0};
    shmctl(id, IPC_STAT, &d);
    return d;
}

#define NEED(n, cond)          \
    do {                       \
        if (!(cond)) _exit(n); \
    } while (0)

static void put(int fd) {
    char c = 0;
    write(fd, &c, 1);
}

static void get(int fd) {
    char c;
    read(fd, &c, 1);
}

// The child sees the parent's bytes and stores the parent sees, and the
// parent's later stores; a grandchild counts too and its exit detaches it;
// the child unmapping the attachment in two parts detaches it at the second.
static void t_share(void) {
    int id = shmget(IPC_PRIVATE, 3 * page, 0600);
    char *a = shmat(id, 0, 0);
    CHECK(a != (void *)-1, "shmat");
    if (a == (void *)-1) return;
    a[0] = 'p';
    a[3 * page - 1] = 'P';
    CHECK(ds(id).shm_nattch == 1 && ds(id).shm_lpid == getpid(), "attached");
    int up[2], down[2];
    pipe(up);
    pipe(down);
    pid_t me = getpid();
    pid_t c = fork();
    if (c == 0) {
        NEED(2, a[0] == 'p' && a[3 * page - 1] == 'P');
        struct shmid_ds d = ds(id);
        NEED(3, d.shm_nattch == 2 && d.shm_lpid == me);
        a[1] = 'c';
        a[2 * page] = 'C';
        put(up[1]);
        get(down[0]);
        NEED(4, a[2] == 'q' && a[page] == 'Q');
        pid_t g = fork();
        if (g == 0) {
            d = ds(id);
            NEED(5, d.shm_nattch == 3 && d.shm_lpid == getppid());
            NEED(6, a[1] == 'c' && a[2] == 'q');
            a[3] = 'g';
            _exit(0);
        }
        NEED(7, reap(g) == 0);
        d = ds(id);
        NEED(8, d.shm_nattch == 2 && d.shm_lpid == g && a[3] == 'g');
        NEED(9, munmap(a, page) == 0);
        NEED(10, ds(id).shm_nattch == 2);
        NEED(11, munmap(a + page, 2 * page) == 0);
        d = ds(id);
        NEED(12, d.shm_nattch == 1 && d.shm_lpid == getpid());
        _exit(0);
    }
    get(up[0]);
    CHECK(a[1] == 'c' && a[2 * page] == 'C', "child's stores: %c %c", a[1], a[2 * page]);
    a[2] = 'q';
    a[page] = 'Q';
    put(down[1]);
    int r = reap(c);
    CHECK(r == 0, "child failed at %d", r);
    struct shmid_ds d = ds(id);
    CHECK(d.shm_nattch == 1 && d.shm_lpid == c && a[3] == 'g', "after the child: nattch %ld lpid %d (child %d)",
          (long)d.shm_nattch, d.shm_lpid, c);
    CHECK(shmdt(a) == 0 && ds(id).shm_nattch == 0 && ds(id).shm_lpid == getpid(), "shmdt");
    shmctl(id, IPC_RMID, 0);
    close(up[0]);
    close(up[1]);
    close(down[0]);
    close(down[1]);
}

// A removed segment lives while attached anywhere: a child's attachment
// outlasts the parent's shmdt, and its exit destroys the segment.
static void t_removed(void) {
    int id = shmget(IPC_PRIVATE, page, 0600);
    char *a = shmat(id, 0, 0);
    CHECK(a != (void *)-1 && shmctl(id, IPC_RMID, 0) == 0, "attach, remove");
    if (a == (void *)-1) return;
    a[0] = 'r';
    int go[2];
    pipe(go);
    pid_t c = fork();
    if (c == 0) {
        get(go[0]);
        NEED(2, a[0] == 'r' && a[1] == 's');
        NEED(3, ds(id).shm_nattch == 1);
        _exit(0);
    }
    a[1] = 's';
    CHECK(shmdt(a) == 0 && ds(id).shm_nattch == 1, "parent detached");
    put(go[1]);
    CHECK(reap(c) == 0, "child");
    struct shmid_ds d;
    CHECK(shmctl(id, IPC_STAT, &d) == -1 && errno == EINVAL, "destroyed");
    close(go[0]);
    close(go[1]);
}

// exec drops the attachments a fork child inherited.
static void t_exec(void) {
    int id = shmget(IPC_PRIVATE, page, 0600);
    char *a = shmat(id, 0, 0);
    CHECK(a != (void *)-1, "shmat");
    if (a == (void *)-1) return;
    char arg[16];
    snprintf(arg, sizeof arg, "%d", id);
    pid_t c = fork();
    if (c == 0) {
        execl("/proc/self/exe", "shmfork", "nattch", arg, (char *)0);
        _exit(9);
    }
    CHECK(reap(c) == 0, "exec'd child saw another count");
    CHECK(ds(id).shm_nattch == 1, "after exec: %ld", (long)ds(id).shm_nattch);
    shmdt(a);
    shmctl(id, IPC_RMID, 0);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    page = sysconf(_SC_PAGESIZE);
    if (argc == 3 && strcmp(argv[1], "nattch") == 0) return ds(atoi(argv[2])).shm_nattch == 1 ? 0 : 1;
    printf("pagesize=%ld\n", page);
    t_share();
    t_removed();
    t_exec();
    DONE();
}
