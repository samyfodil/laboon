// mountmove checks a mount point against renames and removals, as Linux
// keeps a mount on its directory: the mount point itself cannot be renamed,
// renamed over or removed (EBUSY), and a rename of a directory above it
// carries the mount along.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

static int fails;

static void want(const char *what, int got, int err) {
	if (got != err) {
		printf("FAIL %s: errno %d, want %d\n", what, got, err);
		fails++;
	}
}

static int try(int r) { return r ? errno : 0; }

int main(int argc, char **argv) {
	const char *base = argc > 1 ? argv[1] : "/tmp";
	char d[128], a[160], m[192], n[192], b[160], f[256], e[192];
	snprintf(d, sizeof d, "%s/mm", base);
	snprintf(a, sizeof a, "%s/a", d);
	snprintf(m, sizeof m, "%s/a/m", d);
	snprintf(n, sizeof n, "%s/a/n", d);
	snprintf(b, sizeof b, "%s/b", d);
	snprintf(e, sizeof e, "%s/a/e", d);
	mkdir(d, 0755);
	mkdir(a, 0755);
	mkdir(m, 0755);
	mkdir(e, 0755);
	if (mount("none", m, "tmpfs", 0, NULL)) {
		printf("FAIL mount: %s\n", strerror(errno));
		return 1;
	}
	snprintf(f, sizeof f, "%s/f", m);
	close(open(f, O_CREAT | O_WRONLY, 0644));
	want("rename a mount point", try(rename(m, n)), EBUSY);
	want("rename over a mount point", try(rename(e, m)), EBUSY);
	want("rmdir a mount point", try(rmdir(m)), EBUSY);
	struct stat st;
	want("the mount stays", try(stat(f, &st)), 0);
	want("rename above a mount point", try(rename(a, b)), 0);
	snprintf(f, sizeof f, "%s/m/f", b);
	want("the mount moved along", try(stat(f, &st)), 0);
	snprintf(f, sizeof f, "%s/m/f", a);
	want("nothing left at the old path", try(stat(f, &st)), ENOENT);
	snprintf(m, sizeof m, "%s/m", b);
	want("umount at the new path", try(umount(m)), 0);
	snprintf(f, sizeof f, "%s/m/f", b);
	want("the directory under the mount", try(stat(f, &st)), ENOENT);
	printf("done fails=%d\n", fails);
	return fails != 0;
}
