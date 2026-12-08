// auxids.c -- the auxv reports the image's ids and whether its exec was
// privileged (create_elf_tables): AT_UID, AT_EUID, AT_GID and AT_EGID match
// the ids the process reads, and AT_SECURE is set only by a set-id exec.
// Execs of a plain and a set-user-ID and set-group-ID copy of itself, as root
// and as another user. Linked for 4 KiB pages, which an arm64 macOS host runs
// in the VM.
// build: -static-pie -Wl,-z,max-page-size=4096
// libc: musl
#include "t.h"
#include <grp.h>
#include <sys/auxv.h>
#include <sys/stat.h>

static char self[4 << 20];
static int selfLen;

static int report(unsigned long secure) {
    unsigned long got[5] = {getauxval(AT_UID), getauxval(AT_EUID), getauxval(AT_GID), getauxval(AT_EGID), getauxval(AT_SECURE)};
    unsigned long want[5] = {getuid(), geteuid(), getgid(), getegid(), secure};
    for (int i = 0; i < 5; i++)
        CHECK(got[i] == want[i], "aux %d: %lu, want %lu", i, got[i], want[i]);
    printf("ids %lu %lu %lu %lu secure %lu\n", got[0], got[1], got[2], got[3], got[4]);
    return fails != 0;
}

static void place(const char *path, uid_t u, gid_t g, int mode) {
    unlink(path);
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0700);
    CHECK(fd >= 0 && write(fd, self, selfLen) == selfLen, "place %s", path);
    close(fd);
    CHECK(chown(path, u, g) == 0 && chmod(path, mode) == 0, "chmod %s", path);
}

static void execAs(const char *path, uid_t u, const char *secure, const char *want) {
    char *argv[] = {(char *)path, "report", (char *)secure, 0};
    char out[256];
    fflush(stdout);
    int p[2];
    pipe(p);
    pid_t pid = fork();
    if (pid == 0) {
        dup2(p[1], 1);
        close(p[0]);
        close(p[1]);
        if (u && (setgroups(0, 0) || setresgid(u, u, u) || setresuid(u, u, u))) _exit(126);
        execv(path, argv);
        _exit(127);
    }
    close(p[1]);
    readall(p[0], out, sizeof out);
    close(p[0]);
    int st = 0;
    waitpid(pid, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0 && strstr(out, want), "%s as %u: status %#x: %s", path, u, st, out);
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "report") == 0) return report(strtoul(argv[2], 0, 10));
    report(0);
    int fd = open("/proc/self/exe", O_RDONLY);
    selfLen = readall(fd, self, sizeof self);
    close(fd);
    place("/tmp/auxplain", 0, 0, 0755);
    place("/tmp/auxsetid", 1000, 1001, 06755);
    execAs("/tmp/auxplain", 0, "0", "ids 0 0 0 0 secure 0\n");
    execAs("/tmp/auxsetid", 0, "1", "ids 0 1000 0 1001 secure 1\n");
    execAs("/tmp/auxplain", 2000, "0", "ids 2000 2000 2000 2000 secure 0\n");
    execAs("/tmp/auxsetid", 2000, "1", "ids 2000 1000 2000 1001 secure 1\n");
    DONE();
}
