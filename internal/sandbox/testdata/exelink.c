// exelink.c -- /proc/self/exe of a program whose mount has since moved or
// gone, as Linux has it: the link holds the exec'd file's mount and dentry,
// and reads as d_path from the reader's root. A mount detached by
// umount2(MNT_DETACH), its own or a parent's, leaves the path within that
// mount ("/prog"); a mount moved with MS_MOVE shows where it is now; an
// unlinked file adds " (deleted)". Following the link still opens the same
// file when no path reaches it.
#include "t.h"
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>

static char S[256], B[256], M[256], T[256], P[256];

static int mk(const char *p) { return mkdir(p, 0755) == 0 || errno == EEXIST; }

static const char *at(const char *dir, const char *name) {
    static char bufs[4][512];
    static int n;
    char *b = bufs[n++ % 4];
    snprintf(b, sizeof bufs[0], "%s/%s", dir, name);
    return b;
}

static void paths(const char *base) {
    snprintf(S, sizeof S, "%s/src", base);
    snprintf(B, sizeof B, "%s/b", base);
    snprintf(M, sizeof M, "%s/m", base);
    snprintf(T, sizeof T, "%s/t", base);
    snprintf(P, sizeof P, "%s/p", base);
}

int main(int argc, char **argv);

static int copy(const char *from, const char *to) {
    int in = open(from, O_RDONLY), out = open(to, O_CREAT | O_WRONLY | O_TRUNC, 0755);
    if (in < 0 || out < 0) return 0;
    char buf[65536];
    int n, ok = 1;
    while ((n = read(in, buf, sizeof buf)) > 0)
        if (write(out, buf, n) != n) ok = 0;
    close(in);
    close(out);
    return ok && n == 0;
}

static const char *exe(void) {
    static char l[512];
    int n = readlink("/proc/self/exe", l, sizeof l - 1);
    l[n < 0 ? 0 : n] = 0;
    return l;
}

// same is whether following /proc/self/exe opens the ELF file want (by its
// identity, when want is a path still naming it).
static int same(const char *want) {
    int fd = open("/proc/self/exe", O_RDONLY);
    if (fd < 0) return 0;
    char h[4] = {0};
    struct stat a, b;
    int ok = read(fd, h, 4) == 4 && memcmp(h, "\177ELF", 4) == 0 && fstat(fd, &a) == 0;
    close(fd);
    if (ok && want) ok = stat(want, &b) == 0 && a.st_dev == b.st_dev && a.st_ino == b.st_ino;
    struct stat c;
    return ok && stat("/proc/self/exe", &c) == 0 && c.st_ino == a.st_ino && c.st_dev == a.st_dev;
}

// mapped is whether /proc/self/maps names the mapping of main's code as name,
// with the inode /proc/self/exe opens.
static int mapped(const char *name) {
    struct stat st;
    if (stat("/proc/self/exe", &st) != 0) return 0;
    char buf[65536];
    int fd = open("/proc/self/maps", O_RDONLY);
    if (fd < 0) return 0;
    readall(fd, buf, sizeof buf);
    close(fd);
    unsigned long pc = (unsigned long)main;
    for (char *l = strtok(buf, "\n"); l; l = strtok(0, "\n")) {
        unsigned long lo, hi, ino;
        if (sscanf(l, "%lx-%lx %*s %*s %*s %lu", &lo, &hi, &ino) != 3 || pc < lo || pc >= hi) continue;
        size_t n = strlen(l), w = strlen(name);
        return n > w && !strcmp(l + n - w, name) && l[n - w - 1] == ' ' && ino == st.st_ino;
    }
    return 0;
}

static int child(const char *mode) {
    char want[512];
    if (!strcmp(mode, "detach")) {
        CHECK(!strcmp(exe(), at(B, "prog")), "before: %s", exe());
        CHECK(umount2(B, MNT_DETACH) == 0, "detach b");
        CHECK(!strcmp(exe(), "/prog"), "detached bind: %s", exe());
        CHECK(same(at(S, "prog")), "opens the file");
        CHECK(mapped("/prog"), "maps names it");
    } else if (!strcmp(mode, "parent")) {
        CHECK(umount2(P, MNT_DETACH) == 0, "detach p");
        CHECK(!strcmp(exe(), "/prog"), "bind on a detached mount: %s", exe());
        CHECK(same(at(S, "prog")), "opens the file");
    } else if (!strcmp(mode, "tmpfs")) {
        CHECK(umount2(T, MNT_DETACH) == 0, "detach t");
        CHECK(!strcmp(exe(), "/d/prog"), "detached tmpfs: %s", exe());
        CHECK(same(0), "opens the file");
    } else if (!strcmp(mode, "move")) {
        CHECK(mount(B, M, 0, MS_MOVE, 0) == 0, "move b to m");
        CHECK(!strcmp(exe(), at(M, "prog")), "moved: %s", exe());
        CHECK(same(at(M, "prog")), "opens the file");
        CHECK(mapped(at(M, "prog")), "maps names it");
    } else if (!strcmp(mode, "unlink")) {
        CHECK(unlink(at(B, "prog")) == 0, "unlink");
        snprintf(want, sizeof want, "%s (deleted)", at(B, "prog"));
        CHECK(!strcmp(exe(), want), "unlinked: %s", exe());
        CHECK(same(0), "opens the file");
    } else if (!strcmp(mode, "gone")) {
        CHECK(unlink(at(S, "prog")) == 0 && umount2(B, MNT_DETACH) == 0, "unlink, detach");
        CHECK(!strcmp(exe(), "/prog (deleted)"), "unlinked and detached: %s", exe());
        CHECK(same(0), "opens the file");
        CHECK(mapped("/prog (deleted)"), "maps names it");
    } else {
        CHECK(0, "mode %s", mode);
    }
    return fails != 0;
}

static int runAs(const char *prog, const char *mode, const char *base) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        char *av[] = {(char *)prog, "child", (char *)mode, (char *)base, 0};
        execv(prog, av);
        _exit(127);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 100;
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    if (argc > 3 && !strcmp(argv[1], "child")) {
        paths(argv[3]);
        return child(argv[2]);
    }
    const char *base = argc > 1 ? argv[1] : "/exl";
    paths(base);
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(mk(base) && mk(S) && mk(B) && mk(M) && mk(T) && mk(P), "dirs");
    CHECK(copy("/proc/self/exe", at(S, "prog")), "copy");

    CHECK(mount(S, B, 0, MS_BIND, 0) == 0, "bind");
    CHECK(runAs(at(B, "prog"), "detach", base) == 0, "detach");

    CHECK(mount("none", P, "tmpfs", 0, 0) == 0 && mk(at(P, "b")) && mount(S, at(P, "b"), 0, MS_BIND, 0) == 0, "bind under a tmpfs");
    CHECK(runAs(at(at(P, "b"), "prog"), "parent", base) == 0, "parent");

    CHECK(mount("none", T, "tmpfs", 0, 0) == 0 && mk(at(T, "d")) && copy(at(S, "prog"), at(at(T, "d"), "prog")), "tmpfs");
    CHECK(runAs(at(at(T, "d"), "prog"), "tmpfs", base) == 0, "tmpfs");

    CHECK(mount(S, B, 0, MS_BIND, 0) == 0, "bind");
    CHECK(runAs(at(B, "prog"), "move", base) == 0, "move");
    CHECK(umount2(M, 0) == 0, "unmount m");

    CHECK(mount(S, B, 0, MS_BIND, 0) == 0, "bind");
    CHECK(runAs(at(B, "prog"), "unlink", base) == 0, "unlink");

    CHECK(copy("/proc/self/exe", at(S, "prog")), "copy again");
    CHECK(runAs(at(B, "prog"), "gone", base) == 0, "gone");
    DONE();
}
