// A guest the run is reconfigured under (runtime_test.go): it takes one
// command per line on stdin and answers each with one line on stdout, so the
// test sees what a running guest sees as its mounts, published ports and
// egress change.
//   read PATH          the file's first line, or the errno name
//   open PATH          keep PATH open; "opened" or the errno name
//   readfd             the kept file's first line, read from its start
//   close              close the kept file
//   cd PATH            chdir; "ok" or the errno name
//   share PATH         make the mount at PATH shared; "ok" or the errno name
//   unshare            move to a new mount namespace; "ok" or the errno name
//   connect IP PORT    a TCP connect; "connected" or the errno name
//   serve PORT         a child echoes each connection to 0.0.0.0:PORT in turn
// libc: musl
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <sched.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <unistd.h>

static const char *errname(int e) {
	switch (e) {
	case ENOENT: return "ENOENT";
	case EPERM: return "EPERM";
	case EACCES: return "EACCES";
	case ECONNREFUSED: return "ECONNREFUSED";
	case ENETUNREACH: return "ENETUNREACH";
	case EHOSTUNREACH: return "EHOSTUNREACH";
	case EBADF: return "EBADF";
	case ENOTDIR: return "ENOTDIR";
	}
	return strerror(e);
}

// firstline reads fd's first line into b, or its errno's name. It prints
// nothing: an answer is printed once the command is done.
static void firstline(int fd, char *b, size_t size) {
	ssize_t n = pread(fd, b, size - 1, 0);
	if (n < 0) {
		snprintf(b, size, "%s", errname(errno));
		return;
	}
	b[n] = 0;
	b[strcspn(b, "\n")] = 0;
}

static void serve(int port) {
	struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
	int l = socket(AF_INET, SOCK_STREAM, 0);
	int on = 1;
	setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
	if (l < 0 || bind(l, (void *)&a, sizeof a) < 0 || listen(l, 16) < 0) {
		printf("listen: %s\n", errname(errno));
		return;
	}
	if (fork() == 0) {
		for (;;) {
			int c = accept(l, NULL, NULL);
			if (c < 0)
				_exit(1);
			char b[4096];
			ssize_t n;
			while ((n = read(c, b, sizeof b)) > 0)
				write(c, b, n);
			close(c);
		}
	}
	close(l);
	printf("serving\n");
}

int main(void) {
	signal(SIGPIPE, SIG_IGN);
	char line[512];
	int kept = -1;
	while (fgets(line, sizeof line, stdin)) {
		line[strcspn(line, "\n")] = 0;
		char *cmd = strtok(line, " ");
		char *a1 = strtok(NULL, " ");
		char *a2 = strtok(NULL, " ");
		if (!cmd) {
			continue;
		} else if (!strcmp(cmd, "read") && a1) {
			char b[256];
			int fd = open(a1, O_RDONLY);
			if (fd < 0) {
				snprintf(b, sizeof b, "%s", errname(errno));
			} else {
				firstline(fd, b, sizeof b);
				close(fd);
			}
			printf("%s\n", b);
		} else if (!strcmp(cmd, "open") && a1) {
			kept = open(a1, O_RDONLY);
			printf("%s\n", kept < 0 ? errname(errno) : "opened");
		} else if (!strcmp(cmd, "readfd")) {
			char b[256];
			firstline(kept, b, sizeof b);
			printf("%s\n", b);
		} else if (!strcmp(cmd, "close")) {
			close(kept);
			kept = -1;
			printf("closed\n");
		} else if (!strcmp(cmd, "share") && a1) {
			printf("%s\n", mount(NULL, a1, NULL, MS_SHARED, NULL) == 0 ? "ok" : errname(errno));
		} else if (!strcmp(cmd, "unshare")) {
			printf("%s\n", unshare(CLONE_NEWNS) == 0 ? "ok" : errname(errno));
		} else if (!strcmp(cmd, "cd") && a1) {
			printf("%s\n", chdir(a1) == 0 ? "ok" : errname(errno));
		} else if (!strcmp(cmd, "connect") && a1 && a2) {
			struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(atoi(a2))};
			inet_pton(AF_INET, a1, &a.sin_addr);
			int s = socket(AF_INET, SOCK_STREAM, 0);
			int r = connect(s, (void *)&a, sizeof a);
			printf("%s\n", r == 0 ? "connected" : errname(errno));
			close(s);
		} else if (!strcmp(cmd, "serve") && a1) {
			serve(atoi(a1));
		} else {
			printf("bad command\n");
		}
		fflush(stdout);
	}
	return 0;
}
