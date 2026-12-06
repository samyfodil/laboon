// taskns.c -- namespaces are a task's, not its process's, as on Linux: one
// thread's unshare (mount, network, UTS) moves that thread alone, and a
// thread made afterwards shares its creator's. The mount case is dockerd's
// chrootarchive: a thread unshares CLONE_NEWNS|CLONE_FS, makes / a slave,
// binds a directory on itself, pivots into it and detaches the old root,
// while the other threads keep the daemon's root.
#include "t.h"
#include <pthread.h>
#include <sched.h>
#include <stddef.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/utsname.h>

static int go[2], back[2];

static void signal_fd(int fd) { char c = 1; write(fd, &c, 1); }
static void await_fd(int fd) { char c; read(fd, &c, 1); }

static void link_of(const char *path, char *buf, int cap) {
    int n = readlink(path, buf, cap - 1);
    buf[n < 0 ? 0 : n] = 0;
}

static int can_open(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    close(fd);
    return 1;
}

static int has_mount(const char *mp) {
    FILE *f = fopen("/proc/self/mountinfo", "r");
    if (!f) return -1;
    char line[1024];
    int n = 0;
    while (fgets(line, sizeof line, f)) {
        char p[512];
        if (sscanf(line, "%*d %*d %*s %*s %511s", p) == 1 && strcmp(p, mp) == 0) n++;
    }
    fclose(f);
    return n;
}

static void *show_link(void *arg) {
    link_of("/proc/thread-self/ns/mnt", arg, 128);
    return 0;
}

// A thread made by t shares t's namespaces.
static void link_in_new_thread(char *buf) {
    pthread_t t;
    pthread_create(&t, 0, show_link, buf);
    pthread_join(t, 0);
}

static char a_mnt[128], b_mnt[128], b_self[128], b_kid[128];
static int b_inner, b_orig, b_tid;

static void *mnt_thread(void *arg) {
    (void)arg;
    b_tid = gettid();
    CHECK(unshare(CLONE_NEWNS | CLONE_FS) == 0, "unshare mnt");
    CHECK(mount("", "/", 0, MS_REC | MS_SLAVE, 0) == 0, "rslave");
    link_of("/proc/thread-self/ns/mnt", b_mnt, sizeof b_mnt);
    link_of("/proc/self/ns/mnt", b_self, sizeof b_self);
    link_in_new_thread(b_kid);
    CHECK(mount("/tn/new", "/tn/new", 0, MS_BIND | MS_REC, 0) == 0, "bind");
    CHECK(mkdir("/tn/new/.pivot_root1", 0700) == 0, "mkdir put_old");
    CHECK(syscall(SYS_pivot_root, "/tn/new", "/tn/new/.pivot_root1") == 0, "pivot_root");
    CHECK(chdir("/") == 0, "chdir");
    CHECK(mount("", "/.pivot_root1", 0, MS_REC | MS_PRIVATE, 0) == 0, "rprivate old");
    CHECK(umount2("/.pivot_root1", MNT_DETACH) == 0, "detach old");
    CHECK(rmdir("/.pivot_root1") == 0, "rmdir put_old");
    b_inner = can_open("/inner");
    b_orig = can_open("/orig.txt");
    signal_fd(back[1]);
    await_fd(go[0]);
    return 0;
}

static void mount_ns(void) {
    CHECK(mkdir("/tn", 0755) == 0 && mkdir("/tn/new", 0755) == 0, "mkdir");
    writefile("/tn/new/inner", "new\n", 0644);
    writefile("/orig.txt", "orig\n", 0644);
    link_of("/proc/thread-self/ns/mnt", a_mnt, sizeof a_mnt);
    pthread_t b;
    pthread_create(&b, 0, mnt_thread, 0);
    await_fd(back[0]);

    CHECK(strcmp(b_mnt, a_mnt) != 0, "B's mnt %s is still A's", b_mnt);
    CHECK(strcmp(b_self, a_mnt) == 0, "B's /proc/self/ns/mnt %s, the leader's is %s", b_self, a_mnt);
    CHECK(strcmp(b_kid, b_mnt) == 0, "B's new thread is in %s, B in %s", b_kid, b_mnt);
    CHECK(b_inner && !b_orig, "B's root: inner %d orig %d", b_inner, b_orig);

    char now[128], kid[128], bview[128], path[64];
    link_of("/proc/thread-self/ns/mnt", now, sizeof now);
    CHECK(strcmp(now, a_mnt) == 0, "A moved from %s to %s", a_mnt, now);
    link_in_new_thread(kid);
    CHECK(strcmp(kid, a_mnt) == 0, "A's new thread is in %s, A in %s", kid, a_mnt);
    snprintf(path, sizeof path, "/proc/self/task/%d/ns/mnt", b_tid);
    link_of(path, bview, sizeof bview);
    CHECK(strcmp(bview, b_mnt) == 0, "%s is %s, B saw %s", path, bview, b_mnt);
    CHECK(can_open("/proc/self/status"), "A: /proc/self/status");
    char buf[16] = {0};
    int fd = open("/orig.txt", O_RDONLY);
    CHECK(fd >= 0 && read(fd, buf, sizeof buf - 1) == 5 && strcmp(buf, "orig\n") == 0, "A: /orig.txt %s", buf);
    if (fd >= 0) close(fd);
    CHECK(can_open("/tn/new/inner"), "A: /tn/new/inner");
    char cwd[256];
    CHECK(getcwd(cwd, sizeof cwd) && strcmp(cwd, "/") == 0, "A: cwd %s", cwd);
    CHECK(has_mount("/tn/new") == 0, "A sees B's bind");
    CHECK(has_mount("/") >= 0, "A: mountinfo");

    signal_fd(go[1]);
    pthread_join(b, 0);
}

#define SOCK "taskns-abstract"

static int abstract_connect(void) {
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    memcpy(a.sun_path + 1, SOCK, sizeof SOCK - 1);
    int r = connect(s, (struct sockaddr *)&a, offsetof(struct sockaddr_un, sun_path) + 1 + sizeof SOCK - 1);
    close(s);
    return r == 0;
}

static char a_net[128], b_net[128];
static int b_reach;

static void *net_thread(void *arg) {
    (void)arg;
    CHECK(unshare(CLONE_NEWNET) == 0, "unshare net");
    link_of("/proc/thread-self/ns/net", b_net, sizeof b_net);
    b_reach = abstract_connect();
    signal_fd(back[1]);
    await_fd(go[0]);
    return 0;
}

static void net_ns(void) {
    int l = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    memcpy(a.sun_path + 1, SOCK, sizeof SOCK - 1);
    CHECK(bind(l, (struct sockaddr *)&a, offsetof(struct sockaddr_un, sun_path) + 1 + sizeof SOCK - 1) == 0 && listen(l, 8) == 0, "listen");
    link_of("/proc/thread-self/ns/net", a_net, sizeof a_net);
    pthread_t b;
    pthread_create(&b, 0, net_thread, 0);
    await_fd(back[0]);
    char now[128];
    link_of("/proc/thread-self/ns/net", now, sizeof now);
    CHECK(strcmp(b_net, a_net) != 0, "B's net %s is still A's", b_net);
    CHECK(strcmp(now, a_net) == 0, "A moved from %s to %s", a_net, now);
    CHECK(!b_reach, "B reached A's abstract socket from its own netns");
    CHECK(abstract_connect(), "A: its abstract socket");
    signal_fd(go[1]);
    pthread_join(b, 0);
    close(l);
}

static char a_uts[128], b_uts[128], b_node[65];

static void *uts_thread(void *arg) {
    (void)arg;
    CHECK(unshare(CLONE_NEWUTS) == 0, "unshare uts");
    CHECK(sethostname("taskb", 5) == 0, "sethostname");
    link_of("/proc/thread-self/ns/uts", b_uts, sizeof b_uts);
    struct utsname u;
    uname(&u);
    strcpy(b_node, u.nodename);
    signal_fd(back[1]);
    await_fd(go[0]);
    return 0;
}

static void uts_ns(void) {
    struct utsname before, after;
    uname(&before);
    link_of("/proc/thread-self/ns/uts", a_uts, sizeof a_uts);
    pthread_t b;
    pthread_create(&b, 0, uts_thread, 0);
    await_fd(back[0]);
    uname(&after);
    char now[128];
    link_of("/proc/thread-self/ns/uts", now, sizeof now);
    CHECK(strcmp(b_node, "taskb") == 0, "B's nodename %s", b_node);
    CHECK(strcmp(after.nodename, before.nodename) == 0, "A's nodename %s, was %s", after.nodename, before.nodename);
    CHECK(strcmp(b_uts, a_uts) != 0, "B's uts %s is still A's", b_uts);
    CHECK(strcmp(now, a_uts) == 0, "A moved from %s to %s", a_uts, now);
    signal_fd(go[1]);
    pthread_join(b, 0);
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    if (pipe(go) || pipe(back)) return 1;
    mount_ns();
    net_ns();
    uts_ns();
    DONE();
}
