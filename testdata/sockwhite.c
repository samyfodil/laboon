// sockwhite DIR: binds AF_UNIX sockets at names in DIR that the image's lower
// layer holds (DIR/old a file, DIR/olddir a directory) after deleting them, as
// overlayfs makes a new upper entry over a whiteout: the name is the socket,
// listed once, reachable; unlinking it deletes the name again and a second
// bind makes it once more. DIR/old is left bound. Prints the first failed
// check and "done fails=N".
#include <dirent.h>
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf(" (errno %d)\n", errno); } } while (0)

static socklen_t addr(struct sockaddr_un *a, const char *p) {
    memset(a, 0, sizeof *a);
    a->sun_family = AF_UNIX;
    strncpy(a->sun_path, p, sizeof a->sun_path - 1);
    return offsetof(struct sockaddr_un, sun_path) + strlen(p) + 1;
}

static int listed(const char *dir, const char *name) {
    DIR *d = opendir(dir);
    int n = 0;
    struct dirent *e;
    if (!d) return -1;
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, name)) n++;
        if (!strncmp(e->d_name, ".wh.", 4)) n += 100;
    }
    closedir(d);
    return n;
}

static int bindAt(const char *dir, const char *name) {
    char p[108];
    struct sockaddr_un a;
    struct stat st;
    snprintf(p, sizeof p, "%s/%s", dir, name);
    int l = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(bind(l, (struct sockaddr *)&a, addr(&a, p)) == 0 && listen(l, 4) == 0, "%s: bind over the deletion", p);
    CHECK(lstat(p, &st) == 0 && S_ISSOCK(st.st_mode), "%s: lstat as socket, mode %o", p, st.st_mode);
    CHECK(listed(dir, name) == 1, "%s: listed %d times", p, listed(dir, name));
    int c = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(connect(c, (struct sockaddr *)&a, addr(&a, p)) == 0, "%s: connect", p);
    int x = accept(l, 0, 0);
    char b[4] = {0};
    CHECK(x >= 0 && write(c, "hi", 2) == 2 && read(x, b, sizeof b) == 2 && !strcmp(b, "hi"), "%s: data", p);
    close(x);
    close(c);
    return l;
}

int main(int argc, char **argv) {
    const char *dir = argc > 1 ? argv[1] : "/w";
    char p[108];
    struct stat st;
    for (int i = 0; i < 2; i++) {
        const char *name = i ? "olddir" : "old";
        snprintf(p, sizeof p, "%s/%s", dir, name);
        CHECK(lstat(p, &st) == 0, "%s: the lower entry", p);
        CHECK((i ? rmdir(p) : unlink(p)) == 0, "%s: delete", p);
        CHECK(lstat(p, &st) < 0 && errno == ENOENT, "%s: gone after the delete", p);
        CHECK(listed(dir, name) == 0, "%s: listed after the delete", p);
        close(bindAt(dir, name));
        CHECK(unlink(p) == 0, "%s: unlink the socket", p);
        CHECK(lstat(p, &st) < 0 && errno == ENOENT, "%s: gone after unlinking the socket", p);
        CHECK(listed(dir, name) == 0, "%s: listed after unlinking the socket", p);
        int l = bindAt(dir, name);
        if (i) {
            close(l);
            unlink(p);
        }
    }
    printf("done fails=%d\n", fails);
    return fails != 0;
}
