// rbind.c -- a recursive bind (MS_BIND|MS_REC) takes the mounts below its
// source along, skipping an unbindable one and what is below it, as Linux's
// copy_tree; a plain bind takes none; the new tree propagates whole to the
// peers of where it is mounted, and a detaching umount of it takes the
// copies too.
#include "t.h"
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>

static int mk(const char *p) { return mkdir(p, 0755) == 0 || errno == EEXIST; }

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

static int tmpfs(const char *p) { return mk(p) && mount("none", p, "tmpfs", 0, 0) == 0; }

// field is the number after key in the mountinfo line of the topmost mount at
// mp, 0 when the line lacks it, -1 when no mount is at mp.
static int field(const char *mp, const char *key) {
    FILE *f = fopen("/proc/self/mountinfo", "r");
    if (!f) return -1;
    char line[1024];
    int r = -1;
    while (fgets(line, sizeof line, f)) {
        char p[512];
        if (sscanf(line, "%*d %*d %*s %*s %511s", p) != 1 || strcmp(p, mp) != 0) continue;
        r = 0;
        char *s = strstr(line, key);
        if (s && s < strstr(line, " - ")) r = atoi(s + strlen(key));
    }
    fclose(f);
    return r;
}

static int is_mount(const char *mp) { return field(mp, "shared:") >= 0; }

static int under(const char *mp) {
    FILE *f = fopen("/proc/self/mountinfo", "r");
    if (!f) return -1;
    char line[1024];
    int n = 0;
    while (fgets(line, sizeof line, f)) {
        char p[512];
        if (sscanf(line, "%*d %*d %*s %*s %511s", p) == 1 && strncmp(p, mp, strlen(mp)) == 0) n++;
    }
    fclose(f);
    return n;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    CHECK(unshare(CLONE_NEWNS) == 0 && mount("none", "/", 0, MS_REC | MS_PRIVATE, 0) == 0, "private namespace");
    CHECK(mk("/rb") && mk("/rb/src"), "dirs");
    CHECK(tmpfs("/rb/src/a") && touch("/rb/src/a/f"), "a");
    CHECK(tmpfs("/rb/src/a/b") && touch("/rb/src/a/b/g"), "a/b");
    CHECK(tmpfs("/rb/src/u") && touch("/rb/src/u/h") && tmpfs("/rb/src/u/v"), "u");
    CHECK(mount("none", "/rb/src/u", 0, MS_UNBINDABLE, 0) == 0, "u unbindable");
    CHECK(tmpfs("/rb/other"), "a mount outside the source");

    CHECK(mk("/rb/dst") && mount("/rb/src", "/rb/dst", 0, MS_BIND | MS_REC, 0) == 0, "rbind");
    CHECK(exists("/rb/dst/a/f") && exists("/rb/dst/a/b/g"), "the submounts come along");
    CHECK(is_mount("/rb/dst/a") && is_mount("/rb/dst/a/b"), "and mountinfo shows them");
    CHECK(!is_mount("/rb/dst/u") && !exists("/rb/dst/u/h") && !exists("/rb/dst/u/v"), "an unbindable mount stays behind, with what is below it");
    CHECK(under("/rb/dst") == 3, "the tree is the bind and two copies: %d", under("/rb/dst"));
    CHECK(touch("/rb/dst/a/b/new") && exists("/rb/src/a/b/new"), "a copy shows its original's filesystem");

    CHECK(mk("/rb/nb") && mount("/rb/src", "/rb/nb", 0, MS_BIND, 0) == 0, "plain bind");
    CHECK(!exists("/rb/nb/a/f") && !is_mount("/rb/nb/a"), "a plain bind takes no submounts");

    CHECK(mk("/rb/d2") && mount("/rb/src/a", "/rb/d2", 0, MS_BIND | MS_REC, 0) == 0, "rbind of a submount");
    CHECK(exists("/rb/d2/b/g") && is_mount("/rb/d2/b"), "takes the mounts below it");

    CHECK(tmpfs("/rb/p") && mount("none", "/rb/p", 0, MS_SHARED, 0) == 0, "shared p");
    CHECK(mk("/rb/q") && mount("/rb/p", "/rb/q", 0, MS_BIND, 0) == 0, "q a peer of p");
    CHECK(mk("/rb/p/x") && mount("/rb/src", "/rb/p/x", 0, MS_BIND | MS_REC, 0) == 0, "rbind into shared p");
    CHECK(exists("/rb/q/x/a/b/g"), "the tree propagates whole to the peer");
    int ga = field("/rb/p/x/a", "shared:"), gb = field("/rb/p/x/a/b", "shared:");
    CHECK(ga > 0 && gb > 0 && ga != gb, "the tree's mounts are made shared: %d %d", ga, gb);
    CHECK(field("/rb/q/x/a", "shared:") == ga && field("/rb/q/x/a/b", "shared:") == gb, "each copy a peer of its original: %d %d",
          field("/rb/q/x/a", "shared:"), field("/rb/q/x/a/b", "shared:"));
    CHECK(umount2("/rb/p/x", MNT_DETACH) == 0, "detach the tree");
    CHECK(under("/rb/p/x") == 0 && under("/rb/q/x") == 0, "the copies go too: %d %d", under("/rb/p/x"), under("/rb/q/x"));

    CHECK(mk("/rb/root") && mount("/", "/rb/root", 0, MS_BIND | MS_REC, 0) == 0, "rbind of /");
    CHECK(exists("/rb/root/proc/self/status") && is_mount("/rb/root/proc"), "takes /proc");
    CHECK(exists("/rb/root/rb/src/a/b/g") && is_mount("/rb/root/rb/src/a/b"), "and the mounts below it");
    DONE();
}
