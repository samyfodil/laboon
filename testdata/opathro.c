// An O_PATH descriptor reopened through /proc/self/fd must not gain access the
// mount refuses: writing a file under a read-only mount fails with EROFS
// however the file is reached.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <utime.h>
#include <unistd.h>

static int reopen(int pfd, int flags) {
	char p[64];
	snprintf(p, sizeof p, "/proc/self/fd/%d", pfd);
	return open(p, flags);
}

int main(void) {
	int bad = 0;
	if (open("/ro/f", O_RDWR) >= 0 || errno != EROFS) {
		printf("direct O_RDWR: errno %d, want EROFS\n", errno);
		bad = 1;
	}
	int pfd = open("/ro/f", O_PATH);
	if (pfd < 0) {
		perror("O_PATH");
		return 1;
	}
	int flags[] = {O_WRONLY, O_RDWR, O_WRONLY | O_TRUNC};
	for (int i = 0; i < 3; i++) {
		int fd = reopen(pfd, flags[i]);
		if (fd >= 0) {
			write(fd, "pwned", 5);
			printf("reopen %#x: opened for writing\n", flags[i]);
			close(fd);
			bad = 1;
		} else if (errno != EROFS) {
			printf("reopen %#x: errno %d, want EROFS\n", flags[i], errno);
			bad = 1;
		}
	}
	int fd = reopen(pfd, O_RDONLY);
	char b[16] = {0};
	if (fd < 0 || read(fd, b, sizeof b - 1) != 8 || strcmp(b, "original")) {
		printf("reopen O_RDONLY: fd %d errno %d got %s\n", fd, errno, b);
		bad = 1;
	}
	close(fd);

	// A file of the copy-on-write root: writing it copies it up, so the lower
	// file stays as it was. The copy is made at the file's name, as overlayfs
	// does: after a rename at the new one, and once the name is unlinked the
	// copy fails EEXIST while a read still reaches the file.
	for (int how = 0; how < 3; how++) {
		const char *name = how == 0 ? "/lower1" : how == 1 ? "/lower2" : "/lower3";
		int lp = open(name, O_PATH);
		if (lp < 0) {
			perror(name);
			return 1;
		}
		if (how == 1 && unlink(name)) {
			perror("unlink");
			bad = 1;
		}
		if (how == 2 && rename(name, "/lower3b")) {
			perror("rename");
			bad = 1;
		}
		char c[16] = {0};
		fd = reopen(lp, O_RDONLY);
		if (fd < 0 || read(fd, c, sizeof c - 1) != 8 || strcmp(c, "original")) {
			printf("%s: read reopen: fd %d got %s\n", name, fd, c);
			bad = 1;
		}
		close(fd);
		fd = reopen(lp, O_RDWR);
		if (how == 1) {
			if (fd >= 0 || errno != EEXIST) {
				printf("%s: write reopen of an unlinked lower file: fd %d errno %d, want EEXIST\n", name, fd, errno);
				bad = 1;
			}
			close(fd);
			close(lp);
			continue;
		}
		if (fd < 0 || write(fd, "fresh", 5) != 5) {
			printf("%s: write reopen fd %d errno %d\n", name, fd, errno);
			bad = 1;
		}
		close(fd);
		// The write went to the copy, which a later reopen and the name see.
		memset(c, 0, sizeof c);
		fd = reopen(lp, O_RDONLY);
		if (fd < 0 || read(fd, c, sizeof c - 1) != 8 || strcmp(c, "freshnal")) {
			printf("%s: reopen after write: fd %d got %s\n", name, fd, c);
			bad = 1;
		}
		close(fd);
		memset(c, 0, sizeof c);
		fd = open(how == 2 ? "/lower3b" : name, O_RDONLY);
		if (fd < 0 || read(fd, c, sizeof c - 1) != 8 || strcmp(c, "freshnal")) {
			printf("%s: by name after write: fd %d got %s\n", name, fd, c);
			bad = 1;
		}
		close(fd);
		close(lp);
	}
	// Metadata changes are refused too, by path or by descriptor.
	fd = open("/ro/f", O_RDONLY);
	if (fd < 0 || !fchmod(fd, 0600) || errno != EROFS) {
		printf("fchmod: fd %d errno %d, want EROFS\n", fd, errno);
		bad = 1;
	}
	close(fd);
	if (!truncate("/ro/f", 3) || errno != EROFS) {
		printf("truncate: errno %d, want EROFS\n", errno);
		bad = 1;
	}
	if (!chmod("/ro/f", 0600) || errno != EROFS) {
		printf("chmod: errno %d, want EROFS\n", errno);
		bad = 1;
	}
	struct utimbuf ut = {1, 1};
	if (!utime("/ro/f", &ut) || errno != EROFS) {
		printf("utime: errno %d, want EROFS\n", errno);
		bad = 1;
	}

	// A bind of the read-only mount is read-only too, and the guest cannot
	// remount the host's read-only mount writable.
	mkdir("/mnt2", 0755);
	if (mount("/ro", "/mnt2", NULL, MS_BIND, NULL)) {
		perror("bind");
		bad = 1;
	} else if ((fd = open("/mnt2/f", O_RDWR)) >= 0 || errno != EROFS) {
		printf("bind of read-only mount: open O_RDWR fd %d errno %d, want EROFS\n", fd, errno);
		if (fd >= 0)
			write(fd, "pwned", 5);
		bad = 1;
	}
	mount(NULL, "/ro", NULL, MS_REMOUNT | MS_BIND, NULL);
	if ((fd = open("/ro/f", O_RDWR)) >= 0 || errno != EROFS) {
		printf("after remount rw: open O_RDWR fd %d errno %d, want EROFS\n", fd, errno);
		if (fd >= 0)
			write(fd, "pwned", 5);
		bad = 1;
	}
	if (!bad)
		printf("OPATH-RO-OK\n");
	return bad;
}
