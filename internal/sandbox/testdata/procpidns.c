// procpidns.c -- a proc mount shows the pid namespace it was mounted in, as
// Linux's proc_fill_super binds it to the mounter's: /proc/<n> names pid n
// there, a readdir lists that namespace's processes, self and thread-self
// name the reader as that namespace sees it (and nothing when it is not
// there), and the ids in a status are that namespace's.
#include "t.h"
#include <dirent.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>

static int mk(const char *p) { return mkdir(p, 0755) == 0 || errno == EEXIST; }

static int exists(const char *p) { return access(p, F_OK) == 0; }

static int link_is(const char *p, const char *want) {
    char b[64];
    int n = readlink(p, b, sizeof b - 1);
    if (n < 0) return 0;
    b[n] = 0;
    return strcmp(b, want) == 0;
}

static int link_gone(const char *p) {
    char b[64];
    struct stat st;
    return readlink(p, b, sizeof b) < 0 && errno == ENOENT && stat(p, &st) < 0 && errno == ENOENT &&
           lstat(p, &st) == 0 && S_ISLNK(st.st_mode);
}

// field is the text after "<key>:\t" in the file p, up to its line's end.
static int field(const char *p, const char *key, char *out, int cap) {
    char b[4096], k[32];
    int fd = open(p, O_RDONLY);
    if (fd < 0) return 0;
    readall(fd, b, sizeof b);
    close(fd);
    snprintf(k, sizeof k, "\n%s:\t", key);
    char *s = strstr(b, k);
    if (!s) return 0;
    s += strlen(k);
    int n = strcspn(s, "\n");
    if (n >= cap) n = cap - 1;
    memcpy(out, s, n);
    out[n] = 0;
    return 1;
}

static int field_is(const char *p, const char *key, const char *want) {
    char b[64];
    return field(p, key, b, sizeof b) && strcmp(b, want) == 0;
}

static int stat_pid(const char *p) {
    char b[256];
    int fd = open(p, O_RDONLY);
    if (fd < 0) return -1;
    readall(fd, b, sizeof b);
    close(fd);
    return atoi(b);
}

// pids is the numeric entries of the proc mount at dir, written to out.
static int pids(const char *dir, int *out, int cap) {
    DIR *d = opendir(dir);
    if (!d) return -1;
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d))) {
        int v = atoi(e->d_name);
        if (v > 0 && n < cap) out[n++] = v;
    }
    closedir(d);
    return n;
}

static int has(const int *v, int n, int x) {
    for (int i = 0; i < n; i++)
        if (v[i] == x) return 1;
    return 0;
}

static int ready[2], go[2];

// inner runs as pid 1 of the new namespace: it mounts that namespace's proc
// at /mnt/p1 and reads the outer one at /mnt/p0.
static int inner(pid_t outer) {
    char p[64], s[32];
    CHECK(getpid() == 1, "pid 1 in the new namespace, got %d", getpid());
    CHECK(mount("proc", "/mnt/p1", "proc", 0, 0) == 0, "mount the new namespace's proc");
    CHECK(link_is("/mnt/p1/self", "1") && link_is("/mnt/p1/thread-self", "1/task/1"), "self in its own proc is 1");
    CHECK(field_is("/mnt/p1/self/status", "Pid", "1") && field_is("/mnt/p1/self/status", "NSpid", "1") &&
              field_is("/mnt/p1/self/status", "PPid", "0"),
          "its own status in its proc");
    char me[16];
    int n = readlink("/mnt/p0/self", me, sizeof me - 1);
    CHECK(n > 0, "self in the outer proc names it");
    me[n < 0 ? 0 : n] = 0;
    snprintf(s, sizeof s, "%s\t1", me);
    CHECK(atoi(me) != 1 && field_is("/mnt/p0/self/status", "Pid", me) && field_is("/mnt/p0/self/status", "NSpid", s),
          "the outer proc shows its outer pid: %s", me);
    snprintf(s, sizeof s, "%d", outer);
    CHECK(field_is("/mnt/p0/self/status", "PPid", s), "its parent in the outer proc is %d", outer);
    snprintf(p, sizeof p, "/mnt/p0/%d", outer);
    CHECK(exists(p), "the outer proc lists its parent");
    write(ready[1], me, strlen(me) + 1);
    char c;
    read(go[0], &c, 1);
    return fails;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    char p[64], s[32];
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(mount("none", "/mnt", "tmpfs", 0, 0) == 0 && mk("/mnt/p0") && mk("/mnt/p1"), "mount points");
    CHECK(mount("proc", "/mnt/p0", "proc", 0, 0) == 0, "mount the outer proc");
    pid_t me = getpid();
    snprintf(s, sizeof s, "%d", me);
    CHECK(link_is("/mnt/p0/self", s), "self in the outer proc");
    CHECK(pipe(ready) == 0 && pipe(go) == 0 && unshare(CLONE_NEWPID) == 0, "a new pid namespace for children");
    CHECK(getpid() == me, "the caller stays put");
    pid_t kid = fork();
    if (kid == 0) _exit(inner(me));
    char kme[16] = {0};
    CHECK(read(ready[0], kme, sizeof kme) > 0, "the child is ready");
    snprintf(s, sizeof s, "%d", kid);
    CHECK(strcmp(kme, s) == 0, "the child's outer self %s is its pid %d", kme, kid);

    int v[64];
    int n = pids("/mnt/p1", v, 64);
    CHECK(n == 1 && v[0] == 1, "the inner proc lists only its namespace's pid 1, got %d entries", n);
    n = pids("/mnt/p0", v, 64);
    CHECK(n > 0 && has(v, n, me) && has(v, n, kid) && !has(v, n, 0), "the outer proc lists both");
    CHECK(exists("/mnt/p1/1") && !exists("/mnt/p1/2") && stat_pid("/mnt/p1/1/stat") == 1, "/mnt/p1/1 is the child");
    snprintf(p, sizeof p, "/mnt/p1/%d", kid);
    CHECK(kid == 1 || !exists(p), "the child's outer pid names nothing in its proc");
    snprintf(p, sizeof p, "/mnt/p1/%d", me);
    CHECK(me == 1 || !exists(p), "the parent is not in the inner proc");
    CHECK(field_is("/mnt/p1/1/status", "Pid", "1") && field_is("/mnt/p1/1/status", "Tgid", "1") &&
              field_is("/mnt/p1/1/status", "NSpid", "1") && field_is("/mnt/p1/1/status", "PPid", "0"),
          "the child's status in its proc");
    CHECK(exists("/mnt/p1/1/task/1") && pids("/mnt/p1/1/task", v, 64) == 1, "its tasks by their inner tids");
    CHECK(link_gone("/mnt/p1/self") && link_gone("/mnt/p1/thread-self"), "self names nothing for a reader not in it");
    snprintf(p, sizeof p, "/mnt/p0/%d/status", kid);
    snprintf(s, sizeof s, "%d\t1", kid);
    CHECK(field_is(p, "NSpid", s), "the outer proc's NSpid runs down to the child's namespace");
    snprintf(p, sizeof p, "/mnt/p0/%d/stat", kid);
    CHECK(stat_pid(p) == kid, "the outer stat shows the outer pid");
    snprintf(s, sizeof s, "%d", me);
    CHECK(link_is("/mnt/p0/self", s), "self in the outer proc after the unshare");

    write(go[1], "x", 1);
    int st = 0;
    CHECK(waitpid(kid, &st, 0) == kid && WIFEXITED(st) && WEXITSTATUS(st) == 0, "the child passed");
    CHECK(umount("/mnt/p1") == 0 && umount("/mnt/p0") == 0 && umount("/mnt") == 0, "unmount");
    DONE();
}
