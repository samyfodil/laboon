#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/sendfile.h>
// fd 1 is a host file opened O_APPEND that the run was handed. As on Linux,
// copy_file_range to it fails with EBADF and sendfile with EINVAL (so a
// program such as coreutils cat falls back to read and write), and pwrite
// appends. Diagnostics go to stderr; stdout ends as "A" "P" "W".
int main(void) {
	int in = open("/tmp/in", O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (in < 0 || write(in, "DATA", 4) != 4) { perror("in"); return 10; }
	errno = 0;
	ssize_t r = copy_file_range(in, &(loff_t){0}, 1, 0, 4, 0);
	if (r != -1 || errno != EBADF) { dprintf(2, "copy_file_range=%zd %s\n", r, strerror(errno)); return 1; }
	errno = 0;
	r = sendfile(1, in, &(off_t){0}, 4);
	if (r != -1 || errno != EINVAL) { dprintf(2, "sendfile=%zd %s\n", r, strerror(errno)); return 2; }
	if (write(1, "A", 1) != 1) { perror("write"); return 3; }
	if (pwrite(1, "P", 1, 0) != 1) { dprintf(2, "pwrite: %s\n", strerror(errno)); return 4; }
	if (write(1, "W", 1) != 1) { perror("write"); return 5; }
	return 0;
}
