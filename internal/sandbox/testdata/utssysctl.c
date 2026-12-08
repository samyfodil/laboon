// utssysctl.c -- /proc/sys/kernel/hostname and domainname are sysctls of
// the initial namespace's table, as Linux's kernel/utsname_sysctl.c: owned by
// the global root, uid 0, whatever UTS namespace they show, and writable by
// its euid alone, no capability needed or enough: EACCES at open and EPERM at
// write for anyone else, root of the user namespace owning the UTS namespace
// included, which sethostname serves. A write sets the writer's UTS
// namespace. Run natively under `unshare --map-auto -r`, where the caller is
// not the global root; laboon runs it as the global root.
#include "t.h"
#include <linux/capability.h>
#include <sched.h>
#include <sys/stat.h>
#include <sys/utsname.h>

static int wr(const char *name, const char *v) {
    char path[64];
    snprintf(path, sizeof path, "/proc/sys/kernel/%s", name);
    int fd = open(path, O_WRONLY);
    if (fd < 0) return errno;
    int r = write(fd, v, strlen(v)) == (ssize_t)strlen(v) ? 0 : errno;
    close(fd);
    return r;
}

static void rd(const char *name, char *buf, int cap) {
    char path[64];
    snprintf(path, sizeof path, "/proc/sys/kernel/%s", name);
    int fd = open(path, O_RDONLY);
    buf[0] = 0;
    if (fd < 0) return;
    int n = read(fd, buf, cap - 1);
    close(fd);
    buf[n > 0 ? n : 0] = 0;
    buf[strcspn(buf, "\n")] = 0;
}

static uid_t owner(const char *name) {
    char path[64];
    struct stat st;
    snprintf(path, sizeof path, "/proc/sys/kernel/%s", name);
    return stat(path, &st) == 0 && (st.st_mode & 07777) == 0644 ? st.st_uid : (uid_t)-2;
}

static int reap(pid_t pid) {
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 100 + WTERMSIG(st);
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

// globalRoot is whether the caller is uid 0 of the initial user namespace.
static int globalRoot(void) {
    char m[128] = {0};
    int fd = open("/proc/self/uid_map", O_RDONLY);
    if (fd < 0) return 0;
    read(fd, m, sizeof m - 1);
    close(fd);
    unsigned a, b, c;
    return geteuid() == 0 && sscanf(m, "%u %u %u", &a, &b, &c) == 3 && a == 0 && b == 0 && c == 4294967295u;
}

static int root;

static void t_own(void) {
    uid_t want = root ? 0 : 65534;
    CHECK(owner("hostname") == want && owner("domainname") == want, "owner %d %d, want %d", owner("hostname"), owner("domainname"),
          want);
    pid_t c = fork();
    if (c == 0) {
        fails = 0;
        if (unshare(CLONE_NEWUTS) != 0) _exit(90);
        char buf[80];
        struct utsname u;
        if (root) {
            CHECK(wr("hostname", "via-proc\n") == 0 && wr("domainname", "dom-proc") == 0, "the global root writes");
            rd("hostname", buf, sizeof buf);
            CHECK(uname(&u) == 0 && strcmp(u.nodename, "via-proc") == 0 && strcmp(u.domainname, "dom-proc") == 0 &&
                      strcmp(buf, "via-proc") == 0,
                  "names %s %s, file %s", u.nodename, u.domainname, buf);
        } else {
            CHECK(wr("hostname", "via-proc") == EACCES && wr("domainname", "dom-proc") == EACCES,
                  "root of the owning user namespace, not the global root: EACCES");
            CHECK(sethostname("via-call", 8) == 0 && uname(&u) == 0 && strcmp(u.nodename, "via-call") == 0, "sethostname");
            rd("hostname", buf, sizeof buf);
            CHECK(strcmp(buf, "via-call") == 0, "the file reads %s", buf);
        }
        _exit(fails);
    }
    CHECK(reap(c) == 0, "a new UTS namespace");
}

// The global root without CAP_SYS_ADMIN still writes the file, but may not
// call sethostname; a file it opened is refused once it is no longer root.
static void t_nocap(void) {
    if (!root) return;
    pid_t c = fork();
    if (c == 0) {
        fails = 0;
        if (unshare(CLONE_NEWUTS) != 0) _exit(90);
        struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
        struct __user_cap_data_struct d[2];
        if (syscall(SYS_capget, &h, d) != 0) _exit(91);
        d[0].effective &= ~(1u << CAP_SYS_ADMIN);
        if (syscall(SYS_capset, &h, d) != 0) _exit(92);
        struct utsname u;
        CHECK(sethostname("nocap", 5) < 0 && errno == EPERM, "sethostname without CAP_SYS_ADMIN");
        CHECK(wr("hostname", "nocap") == 0 && uname(&u) == 0 && strcmp(u.nodename, "nocap") == 0, "the file: %s", u.nodename);
        int fd = open("/proc/sys/kernel/hostname", O_WRONLY);
        CHECK(fd >= 0, "open");
        CHECK(setresuid(1234, 1234, 1234) == 0, "setresuid");
        CHECK(write(fd, "later", 5) < 0 && errno == EPERM, "a write after the opener left root: EPERM");
        CHECK(uname(&u) == 0 && strcmp(u.nodename, "nocap") == 0, "unchanged: %s", u.nodename);
        _exit(fails);
    }
    CHECK(reap(c) == 0, "no CAP_SYS_ADMIN");
}

// Root of a user namespace whose root is not the global root owns the UTS
// namespace it makes: sethostname works there, the file does not, and it
// sees the file's owner unmapped.
static void t_userns(void) {
    int go[2], back[2];
    pipe(go);
    pipe(back);
    pid_t c = fork();
    if (c == 0) {
        fails = 0;
        if (unshare(CLONE_NEWUSER) != 0) _exit(91);
        put(back[1]);
        get(go[0]);
        if (setresgid(0, 0, 0) != 0 || setresuid(0, 0, 0) != 0) _exit(92);
        if (unshare(CLONE_NEWUTS) != 0) _exit(93);
        struct utsname u;
        CHECK(sethostname("inner", 5) == 0 && uname(&u) == 0 && strcmp(u.nodename, "inner") == 0, "sethostname");
        CHECK(wr("hostname", "x") == EACCES && wr("domainname", "x") == EACCES, "the file: EACCES");
        CHECK(owner("hostname") == 65534, "owner %d", owner("hostname"));
        _exit(fails);
    }
    get(back[0]);
    writemap(c, "uid_map", "0 1 1");
    writemap(c, "gid_map", "0 1 1");
    put(go[1]);
    CHECK(reap(c) == 0, "a user namespace of uid 1");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    root = globalRoot();
    t_own();
    t_nocap();
    t_userns();
    DONE();
}
