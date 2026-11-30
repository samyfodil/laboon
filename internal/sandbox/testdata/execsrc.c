// execsrc: runs the program argv[2] by the means argv[1] names, with argv
// {argv[2], "via-<mode>"}: its path (path), an execveat(AT_EMPTY_PATH) of a
// descriptor on it (fd), that descriptor's /proc/self/fd link (procfd), or a
// memfd copy of it run through its /proc/self/fd link (memfd), or a memfd
// copy written through a shared mapping that is still mapped when it runs
// (memfdmap), or a copy at /livemap-prog written with pwrite while a shared
// read-only mapping of it is in place, run by its path (livemap).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

extern char **environ;

int main(int argc, char **argv) {
	if (argc < 3)
		return 98;
	const char *mode = argv[1], *p = argv[2];
	char tag[64], link[64];
	snprintf(tag, sizeof tag, "via-%s", mode);
	char *av[] = {(char *)p, tag, 0};
	if (!strcmp(mode, "path")) {
		execve(p, av, environ);
	} else {
		int fd = open(p, O_RDONLY);
		if (fd < 0) {
			printf("EXEC-FAILED open %s errno=%d\n", p, errno);
			return 99;
		}
		if (!strcmp(mode, "livemap")) {
			off_t size = lseek(fd, 0, SEEK_END);
			const char *q = "/livemap-prog";
			int w = open(q, O_RDWR | O_CREAT | O_TRUNC, 0755);
			if (w < 0 || ftruncate(w, size))
				return 95;
			close(w);
			int r = open(q, O_RDONLY);
			if (r < 0 || mmap(0, size, PROT_READ, MAP_SHARED, r, 0) == MAP_FAILED)
				return 94;
			char buf[65536];
			w = open(q, O_WRONLY);
			for (off_t o = 0; o < size;) {
				ssize_t n = pread(fd, buf, sizeof buf, o);
				if (n <= 0 || pwrite(w, buf, n, o) != n)
					return 93;
				o += n;
			}
			close(w);
			close(fd);
			execve(q, av, environ);
			printf("EXEC-FAILED %s %s errno=%d\n", mode, p, errno);
			return 99;
		}
		if (!strcmp(mode, "memfdmap")) {
			off_t size = lseek(fd, 0, SEEK_END);
			int m = memfd_create("prog", 0);
			if (m < 0 || ftruncate(m, size))
				return 97;
			char *dst = mmap(0, size, PROT_READ | PROT_WRITE, MAP_SHARED, m, 0);
			if (dst == MAP_FAILED || pread(fd, dst, size, 0) != size)
				return 96;
			close(fd);
			fd = m;
		} else if (!strcmp(mode, "memfd")) {
			int m = memfd_create("prog", 0);
			char buf[65536];
			ssize_t n;
			while ((n = read(fd, buf, sizeof buf)) > 0)
				if (write(m, buf, n) != n)
					return 97;
			close(fd);
			fd = m;
		}
		if (!strcmp(mode, "fd") || !strcmp(mode, "memfdmap")) {
			syscall(SYS_execveat, fd, "", av, environ, AT_EMPTY_PATH);
		} else {
			snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
			execve(link, av, environ);
		}
	}
	printf("EXEC-FAILED %s %s errno=%d\n", mode, p, errno);
	return 99;
}
