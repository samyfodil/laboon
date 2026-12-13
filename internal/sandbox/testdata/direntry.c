// direntry: in each directory named, readdir lists what was made there with
// a d_ino that is its lstat's st_ino (glibc's readdir skips an entry whose
// d_ino is 0), a file's stat and fstat agree (ldconfig keys its cache on
// both), and a symlink is mode 0777 with its target's length as its size, as
// Linux makes every symlink (issue #170). Prints DIRENTRY-OK.
// libc: musl
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int check(const char *dir) {
    char p[256];
    int bad = 0;
    snprintf(p, sizeof p, "%s/f", dir);
    int fd = open(p, O_CREAT | O_RDWR, 0644);
    if (fd < 0 || write(fd, "data", 4) != 4) {
        printf("%s: create f\n", dir);
        return 1;
    }
    struct stat st, fst;
    if (stat(p, &st) || fstat(fd, &fst)) {
        printf("%s: stat f\n", dir);
        return 1;
    }
    if (st.st_dev != fst.st_dev || st.st_ino != fst.st_ino || st.st_size != fst.st_size ||
        st.st_ctim.tv_sec != fst.st_ctim.tv_sec || st.st_ctim.tv_nsec != fst.st_ctim.tv_nsec ||
        st.st_mtim.tv_sec != fst.st_mtim.tv_sec || st.st_mtim.tv_nsec != fst.st_mtim.tv_nsec) {
        printf("%s: stat ino %lu ctime %ld.%ld, fstat ino %lu ctime %ld.%ld\n", dir, (unsigned long)st.st_ino,
               (long)st.st_ctim.tv_sec, st.st_ctim.tv_nsec, (unsigned long)fst.st_ino, (long)fst.st_ctim.tv_sec,
               fst.st_ctim.tv_nsec);
        bad = 1;
    }
    close(fd);
    snprintf(p, sizeof p, "%s/d", dir);
    mkdir(p, 0755);
    snprintf(p, sizeof p, "%s/s", dir);
    symlink("target-xyz", p);
    struct stat ls;
    if (lstat(p, &ls) || !S_ISLNK(ls.st_mode) || (ls.st_mode & 07777) != 0777 || ls.st_size != 10) {
        printf("%s: symlink mode %o size %ld\n", dir, ls.st_mode & 07777, (long)ls.st_size);
        bad = 1;
    }
    DIR *d = opendir(dir);
    if (!d) {
        printf("%s: opendir\n", dir);
        return 1;
    }
    int seen = 0;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
            continue;
        snprintf(p, sizeof p, "%s/%s", dir, e->d_name);
        if (lstat(p, &ls) || e->d_ino != ls.st_ino) {
            printf("%s: %s d_ino %lu, st_ino %lu\n", dir, e->d_name, (unsigned long)e->d_ino,
                   (unsigned long)ls.st_ino);
            bad = 1;
        }
        if (!strcmp(e->d_name, "f") || !strcmp(e->d_name, "d") || !strcmp(e->d_name, "s"))
            seen++;
    }
    closedir(d);
    if (seen != 3) {
        printf("%s: readdir saw %d of f, d, s\n", dir, seen);
        bad = 1;
    }
    return bad;
}

int main(int argc, char **argv) {
    int bad = 0;
    for (int i = 1; i < argc; i++)
        bad |= check(argv[i]);
    if (bad)
        return 1;
    puts("DIRENTRY-OK");
    return 0;
}
