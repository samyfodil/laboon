// rootident: the process root is the directory chroot entered, not its path.
// Below argv[1] it makes r and chroots there, prints "ready" and waits for a
// line on stdin, while which the caller renames r to r2 and makes a new r
// holding a file "impostor". Absolute names then still resolve in the
// directory entered, now r2. With argv[2] "removed" the caller removes r
// instead before making the new one, and absolute names reach nothing but the
// removed root itself. Prints the first failed check and "done fails=N".
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int fails;

#define CHECK(c, ...)                                   \
	do {                                            \
		if (!(c)) {                             \
			fails++;                        \
			printf("FAIL %d: ", __LINE__);  \
			printf(__VA_ARGS__);            \
			printf(" (errno %d)\n", errno); \
		}                                       \
	} while (0)

int main(int argc, char **argv) {
	char r[PATH_MAX], c;
	struct stat st;
	snprintf(r, sizeof r, "%s/r", argc > 1 ? argv[1] : "/tmp");
	if (mkdir(r, 0755) != 0 || chdir(r) != 0 || chroot(r) != 0) {
		perror("enter r");
		return 1;
	}
	struct stat r0;
	CHECK(stat("/", &r0) == 0, "stat /");
	int fd = open("/mine", O_CREAT | O_WRONLY, 0644);
	CHECK(fd >= 0, "create /mine");
	close(fd);
	printf("ready\n");
	fflush(stdout);
	CHECK(read(0, &c, 1) == 1, "read the go-ahead");
	if (argc > 2 && strcmp(argv[2], "removed") == 0) {
		CHECK(stat("/", &st) == 0 && st.st_ino == r0.st_ino, "stat / of a removed root");
		CHECK(stat("/..", &st) == 0 && st.st_ino == r0.st_ino, "stat /.. of a removed root");
		CHECK(stat("/impostor", &st) < 0 && errno == ENOENT, "/impostor reached after the root was removed");
		CHECK(open("/made", O_CREAT | O_WRONLY, 0644) < 0 && errno == ENOENT, "create in a removed root");
		printf("done fails=%d\n", fails);
		return fails != 0;
	}
	CHECK(stat("/mine", &st) == 0, "/mine after the root moved outside");
	CHECK(stat("/impostor", &st) < 0 && errno == ENOENT, "/impostor reached after the root moved outside");
	fd = open("/made", O_CREAT | O_WRONLY, 0644);
	CHECK(fd >= 0, "create /made after the root moved outside");
	close(fd);
	CHECK(chdir("/") == 0 && stat("mine", &st) == 0, "chdir / after the root moved outside");
	CHECK(symlink("/mine", "lnk") == 0 && stat("lnk", &st) == 0, "an absolute link met by a relative walk after the root moved outside");
	CHECK(symlink("/impostor", "imp") == 0 && stat("imp", &st) < 0 && errno == ENOENT, "/impostor reached through a link after the root moved outside");
	printf("done fails=%d\n", fails);
	return fails != 0;
}
