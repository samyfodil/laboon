// openswap: one process replaces DIR/f by renaming a fresh file over it,
// again and again, while another opens DIR/f: as on Linux, every open
// succeeds and reads one of the files, never a missing or stale name.
// DIR is argv[1] (default /tmp).
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define ROUNDS 3000

static void put(const char *p, const char *s) {
	int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0 || write(fd, s, strlen(s)) != (ssize_t)strlen(s) || close(fd) != 0) {
		printf("put %s: %s\n", p, strerror(errno));
		exit(1);
	}
}

int main(int argc, char **argv) {
	char dir[256], f[300], tmp[300];
	snprintf(dir, sizeof dir, "%s/openswap", argc > 1 ? argv[1] : "/tmp");
	snprintf(f, sizeof f, "%s/f", dir);
	snprintf(tmp, sizeof tmp, "%s/t", dir);
	mkdir(dir, 0755);
	put(f, "f");
	setvbuf(stdout, NULL, _IONBF, 0);
	pid_t pid = fork();
	if (pid < 0) {
		printf("fork: %s\n", strerror(errno));
		return 1;
	}
	if (pid == 0) {
		for (int i = 0; i < ROUNDS; i++) {
			put(tmp, "t");
			if (rename(tmp, f) != 0) {
				printf("rename: %s\n", strerror(errno));
				_exit(1);
			}
		}
		_exit(0);
	}
	int fails = 0;
	for (int i = 0; i < ROUNDS; i++) {
		int fd = open(f, O_RDONLY);
		if (fd < 0) {
			if (fails++ < 5)
				printf("open %d: %s\n", i, strerror(errno));
			continue;
		}
		char b[4];
		ssize_t n = read(fd, b, sizeof b);
		if (n != 1 || (b[0] != 'f' && b[0] != 't')) {
			if (fails++ < 5)
				printf("read %d: %zd\n", i, n);
		}
		close(fd);
	}
	int st;
	if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		printf("child failed\n");
		fails++;
	}
	printf("done fails=%d\n", fails);
	return 0;
}
