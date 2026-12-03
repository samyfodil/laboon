// A tmpfs bounded by size= and nr_inodes=: what statfs reports, a write that
// partly fits, ENOSPC past the size and the inodes, room freed only once the
// last name and the last open file are gone, and a remount that resizes it.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>

static char buf[100000];

static void show(const char *what) {
	struct statfs s;
	if (statfs("/mnt", &s) != 0) {
		printf("%s: statfs %s\n", what, strerror(errno));
		return;
	}
	printf("%s: bsize %ld blocks %llu bfree %llu bavail %llu files %llu ffree %llu tmpfs %d\n", what,
	       (long)s.f_bsize, (unsigned long long)s.f_blocks, (unsigned long long)s.f_bfree,
	       (unsigned long long)s.f_bavail, (unsigned long long)s.f_files, (unsigned long long)s.f_ffree,
	       s.f_type == 0x01021994);
}

static const char *res(int r) { return r == 0 ? "ok" : strerror(errno); }

int main(void) {
	if (mount("tmpfs", "/mnt", "tmpfs", 0, "size=64k,nr_inodes=8,mode=755") != 0) {
		printf("mount: %s\n", strerror(errno));
		return 1;
	}
	show("fresh");

	int fd = open("/mnt/a", O_CREAT | O_RDWR, 0644);
	ssize_t w = write(fd, buf, sizeof buf);
	printf("write 100000: %zd\n", w);
	w = write(fd, buf, 1);
	printf("write past: %s\n", w < 0 ? strerror(errno) : "wrote");
	show("full");
	int t = open("/mnt/t", O_CREAT | O_RDWR, 0644);
	printf("ftruncate 1M: %s\n", res(ftruncate(t, 1 << 20)));
	printf("fallocate 1M: %s\n", res(fallocate(t, 0, 0, 1 << 20)));
	close(t);
	unlink("/mnt/t");

	unlink("/mnt/a");
	show("unlinked, open");
	close(fd);
	show("closed");

	int n = 0;
	char p[32];
	for (; n < 64; n++) {
		snprintf(p, sizeof p, "/mnt/f%d", n);
		int f = open(p, O_CREAT | O_WRONLY, 0644);
		if (f < 0)
			break;
		close(f);
	}
	printf("files: %d, then %s\n", n, strerror(errno));
	printf("mkdir: %s\n", res(mkdir("/mnt/d", 0755)));
	printf("remount nr_inodes=4: %s\n", res(mount("tmpfs", "/mnt", "tmpfs", MS_REMOUNT, "nr_inodes=4")));
	for (int i = 0; i < n; i++) {
		snprintf(p, sizeof p, "/mnt/f%d", i);
		unlink(p);
	}

	printf("remount size=128k: %s\n", res(mount("tmpfs", "/mnt", "tmpfs", MS_REMOUNT, "size=128k")));
	show("remounted");
	fd = open("/mnt/b", O_CREAT | O_RDWR, 0644);
	w = write(fd, buf, sizeof buf);
	printf("write 100000: %zd\n", w);
	close(fd);
	printf("remount size=16k: %s\n", res(mount("tmpfs", "/mnt", "tmpfs", MS_REMOUNT, "size=16k")));
	printf("remount size=0: %s\n", res(mount("tmpfs", "/mnt", "tmpfs", MS_REMOUNT, "size=0")));
	printf("remount size=1m: %s\n", res(mount("tmpfs", "/mnt", "tmpfs", MS_REMOUNT, "size=1m")));
	show("unlimited");

	printf("mount size=12q: %s\n", res(mount("tmpfs", "/tmp", "tmpfs", 0, "size=12q")));
	printf("mount size=50%%: %s\n", res(mount("tmpfs", "/tmp", "tmpfs", 0, "size=50%")));
	struct statfs s;
	statfs("/tmp", &s);
	printf("half of RAM: %s\n", s.f_blocks > 0 && s.f_files > 0 ? "yes" : "no");
	return 0;
}
