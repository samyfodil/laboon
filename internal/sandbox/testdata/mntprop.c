// mntprop.c -- mount propagation across bind mounts and mount namespaces:
// shared peers send and receive, a slave receives only, a private mount
// isolates, an unbindable one refuses a bind, and mountinfo shows each.
#include "t.h"
#include <sched.h>
#include <signal.h>
#include <sys/mount.h>
#include <sys/stat.h>

#define B "/mp"

static int mk(const char *p) { return mkdir(p, 0755) == 0 || errno == EEXIST; }

static int tmpfs(const char *p) { return mk(p) && mount("none", p, "tmpfs", 0, 0) == 0; }

static int bindm(const char *src, const char *dst) { return mk(dst) && mount(src, dst, 0, MS_BIND, 0) == 0; }

static int prop(const char *p, unsigned long f) { return mount("none", p, 0, f, 0) == 0; }

static int exists(const char *p) {
    struct stat st;
    return stat(p, &st) == 0;
}

static int touch(const char *p) {
    int fd = open(p, O_CREAT | O_WRONLY, 0644);
    if (fd < 0) return 0;
    close(fd);
    return 1;
}

// field finds the mount at mp in this process's mountinfo (the topmost one)
// and returns the number after key ("shared:", "master:", "propagate_from:"),
// 0 when the line lacks it, 1 for a bare key ("unbindable") it has, -1 when
// no mount is at mp.
static int field(const char *mp, const char *key) {
    FILE *f = fopen("/proc/self/mountinfo", "r");
    if (!f) return -1;
    char line[1024];
    int r = -1;
    while (fgets(line, sizeof line, f)) {
        char p[512];
        if (sscanf(line, "%*d %*d %*s %*s %511s", p) != 1 || strcmp(p, mp) != 0) continue;
        r = 0;
        char *end = strstr(line, " - ");
        for (char *s = strstr(line, key); s && s < end; s = strstr(s + 1, key)) {
            if (s[-1] != ' ') continue;
            r = key[strlen(key) - 1] == ':' ? atoi(s + strlen(key)) : 1;
            break;
        }
    }
    fclose(f);
    return r;
}

static void shared_peers(void) {
    CHECK(tmpfs(B "/A") && prop(B "/A", MS_SHARED), "shared A");
    CHECK(bindm(B "/A", B "/B"), "bind A on B");
    int g = field(B "/A", "shared:");
    CHECK(g > 0 && field(B "/B", "shared:") == g, "A and B peers: A shared:%d B shared:%d", g, field(B "/B", "shared:"));
    CHECK(tmpfs(B "/A/x") && touch(B "/A/x/f"), "mount in A");
    CHECK(exists(B "/B/x/f"), "a mount in A reaches its peer B");
    CHECK(tmpfs(B "/B/y") && touch(B "/B/y/f"), "mount in B");
    CHECK(exists(B "/A/y/f"), "a mount in B reaches its peer A");
    int gx = field(B "/A/x", "shared:");
    CHECK(gx > 0 && gx != g && field(B "/B/x", "shared:") == gx, "the copies are a new peer group: %d %d", gx, field(B "/B/x", "shared:"));
    CHECK(umount(B "/B/x") == 0, "umount in B");
    CHECK(!exists(B "/A/x/f") && field(B "/A/x", "shared:") == -1, "an umount in B reaches A");
    CHECK(umount(B "/A/y") == 0 && field(B "/B/y", "shared:") == -1, "an umount in A reaches B");
}

static void slave(void) {
    int g = field(B "/A", "shared:");
    CHECK(bindm(B "/A", B "/C") && prop(B "/C", MS_SLAVE), "slave C of A");
    CHECK(field(B "/C", "master:") == g && field(B "/C", "shared:") == 0, "C master:%d shared:%d, want master:%d", field(B "/C", "master:"), field(B "/C", "shared:"), g);
    CHECK(tmpfs(B "/A/z") && touch(B "/A/z/f"), "mount in A");
    CHECK(exists(B "/C/z/f"), "a mount in A reaches its slave C");
    int gz = field(B "/A/z", "shared:");
    CHECK(field(B "/C/z", "master:") == gz && field(B "/C/z", "shared:") == 0, "C's copy is a slave of A's new mount");
    CHECK(mk(B "/A/w") && tmpfs(B "/C/w") && touch(B "/C/w/f"), "mount in C");
    CHECK(!exists(B "/A/w/f") && !exists(B "/B/w/f"), "a mount in slave C does not reach A or B");
    CHECK(umount(B "/A/z") == 0 && !exists(B "/C/z/f"), "an umount in A reaches C");
    CHECK(umount(B "/C/w") == 0, "umount in C");
}

static void private_(void) {
    CHECK(bindm(B "/A", B "/D") && prop(B "/D", MS_PRIVATE), "private D");
    CHECK(field(B "/D", "shared:") == 0 && field(B "/D", "master:") == 0, "D is private");
    CHECK(tmpfs(B "/A/p") && touch(B "/A/p/f"), "mount in A");
    CHECK(exists(B "/B/p/f") && !exists(B "/D/p/f"), "a mount in A does not reach private D");
    CHECK(mk(B "/A/q") && tmpfs(B "/D/q") && touch(B "/D/q/f"), "mount in D");
    CHECK(!exists(B "/A/q/f"), "a mount in private D does not reach A");
}

static void unbindable(void) {
    CHECK(tmpfs(B "/E") && mk(B "/E/sub") && prop(B "/E", MS_UNBINDABLE), "unbindable E");
    CHECK(field(B "/E", "unbindable") == 1 && field(B "/E", "shared:") == 0, "E shows unbindable");
    errno = 0;
    CHECK(!bindm(B "/E", B "/F") && errno == EINVAL, "a bind of E is EINVAL");
    errno = 0;
    CHECK(!bindm(B "/E/sub", B "/F") && errno == EINVAL, "a bind of a directory in E is EINVAL");
    errno = 0;
    CHECK(mount(B "/E", B "/F", 0, MS_BIND | MS_REC, 0) != 0 && errno == EINVAL, "an rbind of E is EINVAL");
    CHECK(prop(B "/E", MS_SHARED) && field(B "/E", "unbindable") == 0 && field(B "/E", "shared:") > 0, "make-shared clears unbindable");
    CHECK(bindm(B "/E", B "/F"), "then E binds");
}

static void flags(void) {
    errno = 0;
    CHECK(!prop(B "/A/q", MS_SHARED) && errno == EINVAL, "a directory that is not a mount root is EINVAL");
    errno = 0;
    CHECK(!prop(B "/A", MS_SHARED | MS_PRIVATE) && errno == EINVAL, "two propagation types are EINVAL");
    errno = 0;
    CHECK(!prop(B "/A", MS_SHARED | MS_RDONLY) && errno == EINVAL, "a propagation type with another flag is EINVAL");
    CHECK(prop(B "/A", MS_SHARED | MS_NOSUID), "a per-mount flag is ignored");
    CHECK(tmpfs(B "/A/r") && field(B "/A/r", "shared:") > 0, "mount in A");
    CHECK(prop(B "/A", MS_PRIVATE | MS_REC), "make-rprivate A");
    CHECK(field(B "/A", "shared:") == 0 && field(B "/A/r", "shared:") == 0 && field(B "/A/p", "shared:") == 0, "rprivate reaches the mounts below A");
    CHECK(field(B "/B", "shared:") > 0, "B keeps its group");
    CHECK(tmpfs(B "/A/s") && touch(B "/A/s/f") && !exists(B "/B/s/f") && field(B "/A/s", "shared:") == 0, "a mount in private A is private and stays there");
}

static ino_t mntns(void) {
    struct stat st;
    return stat("/proc/self/ns/mnt", &st) == 0 ? st.st_ino : 0;
}

static void say(int fd) {
    char c = 'x';
    if (write(fd, &c, 1) != 1) _exit(9);
}

static void hear(int fd) {
    char c;
    if (read(fd, &c, 1) != 1) _exit(9);
}

// A new mount namespace's copy of a shared mount is a peer of it.
static void namespaces(void) {
    CHECK(tmpfs(B "/N") && prop(B "/N", MS_SHARED), "shared N");
    int g = field(B "/N", "shared:");
    ino_t ns = mntns();
    int to[2], from[2];
    CHECK(pipe(to) == 0 && pipe(from) == 0, "pipes");
    fflush(stdout);
    pid_t c = syscall(SYS_clone, CLONE_NEWNS | SIGCHLD, 0, 0, 0, 0);
    if (c == 0) {
        fails = 0;
        CHECK(mntns() != ns, "the child's mount namespace is another");
        CHECK(field(B "/N", "shared:") == g, "the copy of N is its peer: shared:%d", field(B "/N", "shared:"));
        say(from[1]);
        hear(to[0]); // the parent mounted k
        CHECK(exists(B "/N/k/f"), "a mount in the parent's N reaches the child's");
        CHECK(tmpfs(B "/N/c") && touch(B "/N/c/f"), "mount in the child");
        CHECK(prop(B "/N", MS_SLAVE) && field(B "/N", "master:") == g, "child's N slave");
        CHECK(mk(B "/N/c2") && tmpfs(B "/N/c2") && touch(B "/N/c2/f"), "mount in the slave");
        say(from[1]);
        hear(to[0]); // the parent mounted k2
        CHECK(exists(B "/N/k2/f"), "a mount in the parent reaches the slave");
        CHECK(prop(B "/N", MS_PRIVATE), "child's N private");
        say(from[1]);
        hear(to[0]); // the parent mounted k3
        CHECK(!exists(B "/N/k3/f"), "a mount in the parent does not reach the private copy");
        fflush(stdout);
        _exit(fails != 0);
    }
    CHECK(c > 0, "clone CLONE_NEWNS");
    hear(from[0]);
    CHECK(tmpfs(B "/N/k") && touch(B "/N/k/f"), "mount in the parent");
    say(to[1]);
    hear(from[0]);
    CHECK(exists(B "/N/c/f"), "a mount in the child's N reaches the parent's");
    CHECK(!exists(B "/N/c2/f"), "a mount in the child's slave does not");
    CHECK(tmpfs(B "/N/k2") && touch(B "/N/k2/f"), "mount in the parent");
    say(to[1]);
    hear(from[0]);
    CHECK(tmpfs(B "/N/k3") && touch(B "/N/k3/f"), "mount in the parent");
    say(to[1]);
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0, "child checks");
}

// A slave whose master group has no member in its namespace shows the
// nearest group up the chain that has one as propagate_from.
static void propagate_from(void) {
    CHECK(tmpfs(B "/G") && prop(B "/G", MS_SHARED), "shared G");
    CHECK(bindm(B "/G", B "/H") && prop(B "/H", MS_SLAVE) && prop(B "/H", MS_SHARED), "H slave and shared");
    int g1 = field(B "/G", "shared:"), g2 = field(B "/H", "shared:");
    CHECK(field(B "/H", "master:") == g1 && g2 > 0, "H shared:%d master:%d", g2, field(B "/H", "master:"));
    fflush(stdout);
    pid_t c = fork();
    if (c == 0) {
        fails = 0;
        CHECK(unshare(CLONE_NEWNS) == 0, "unshare");
        CHECK(bindm(B "/H", B "/I") && prop(B "/I", MS_SLAVE), "I slave of H's group");
        CHECK(prop(B "/H", MS_PRIVATE), "H private");
        CHECK(field(B "/I", "master:") == g2 && field(B "/I", "propagate_from:") == g1,
              "I master:%d propagate_from:%d, want %d %d", field(B "/I", "master:"), field(B "/I", "propagate_from:"), g2, g1);
        fflush(stdout);
        _exit(fails != 0);
    }
    int st;
    CHECK(c > 0 && waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0, "child checks");
}

int main(void) {
    CHECK(tmpfs(B) && prop(B, MS_PRIVATE), "private base");
    shared_peers();
    slave();
    private_();
    unbindable();
    flags();
    namespaces();
    propagate_from();
    DONE();
}
