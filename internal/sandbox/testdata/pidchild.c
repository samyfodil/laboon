// pidchild.c -- /proc/<pid>/ns/pid_for_children names the pid namespace an
// unshare(CLONE_NEWPID) made only once its first process (its init) exists,
// and still after that init is gone; before it the link is listed but names
// nothing, as Linux's pidns_for_children_get.
#include "t.h"
#include <dirent.h>
#include <sched.h>
#include <sys/stat.h>

static int listed(const char *dir, const char *name) {
    DIR *d = opendir(dir);
    if (!d) return 0;
    struct dirent *de;
    int found = 0;
    while ((de = readdir(d)))
        if (strcmp(de->d_name, name) == 0) found = 1;
    closedir(d);
    return found;
}

#define TRY(n, cond) \
    if (!(cond)) return n

static int names(const char *p) {
    char b[64];
    struct stat st;
    int fd = open(p, O_RDONLY);
    if (fd < 0) return 0;
    close(fd);
    return readlink(p, b, sizeof b) > 0 && stat(p, &st) == 0;
}

static int namesNothing(const char *p) {
    char b[64];
    struct stat st;
    return open(p, O_RDONLY) < 0 && errno == ENOENT && readlink(p, b, sizeof b) < 0 && errno == ENOENT &&
           stat(p, &st) < 0 && errno == ENOENT && lstat(p, &st) == 0 && S_ISLNK(st.st_mode);
}

static int child(int up, int down) {
    char c, b[64], own[64];
    const char *p = "/proc/self/ns/pid_for_children";
    TRY(1, names(p));
    TRY(2, unshare(CLONE_NEWPID) == 0);
    TRY(3, namesNothing(p) && listed("/proc/self/ns", "pid_for_children"));
    TRY(4, write(up, "x", 1) == 1 && read(down, &c, 1) == 1);
    pid_t init = fork();
    if (init == 0) {
        write(up, "y", 1);
        read(down, &c, 1);
        _exit(getpid() == 1 ? 0 : 1);
    }
    TRY(5, read(down, &c, 1) == 1);
    TRY(6, names(p));
    int n = readlink(p, b, sizeof b - 1), m = readlink("/proc/self/ns/pid", own, sizeof own - 1);
    TRY(7, n > 0 && m > 0);
    b[n] = own[m] = 0;
    TRY(8, strncmp(b, "pid:[", 5) == 0 && strcmp(b, own) != 0);
    int st;
    TRY(9, waitpid(init, &st, 0) == init && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    TRY(10, names(p));
    return 0;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    int up[2], down[2];
    CHECK(pipe(up) == 0 && pipe(down) == 0, "pipes");
    pid_t a = fork();
    if (a == 0) _exit(child(up[1], down[0]));
    close(up[1]);
    close(down[0]);
    char c, p[64];
    snprintf(p, sizeof p, "/proc/%d/ns/pid_for_children", a);
    CHECK(read(up[0], &c, 1) == 1, "the child unshared");
    CHECK(namesNothing(p), "another process's link before its init");
    CHECK(write(down[1], "x", 1) == 1 && read(up[0], &c, 1) == 1, "its init");
    CHECK(names(p), "another process's link once its init exists");
    CHECK(write(down[1], "yz", 2) == 2, "go");
    int st;
    CHECK(waitpid(a, &st, 0) == a && WIFEXITED(st), "wait");
    CHECK(WEXITSTATUS(st) == 0, "the unsharing process: step %d", WEXITSTATUS(st));
    DONE();
}
