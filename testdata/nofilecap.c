// nofilecap.c -- prints the RLIMIT_NOFILE a process starts with, then tries to
// raise both limits to argv[1] and prints the result.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/resource.h>

int main(int argc, char **argv) {
    struct rlimit r;
    getrlimit(RLIMIT_NOFILE, &r);
    printf("start cur=%llu max=%llu\n", (unsigned long long)r.rlim_cur, (unsigned long long)r.rlim_max);
    r.rlim_cur = r.rlim_max = strtoull(argv[1], 0, 10);
    int rc = setrlimit(RLIMIT_NOFILE, &r);
    printf("raise rc=%d errno=%s\n", rc, rc ? strerror(errno) : "0");
    return 0;
}
