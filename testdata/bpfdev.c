#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/epoll.h>
#include <sys/stat.h>
#include <sys/syscall.h>

// The cgroup v2 device controller relies on eBPF. laboon fakes it: attach is a
// no-op success, an unsupported command is ENOSYS.
int main(void) {
	char attr[128];
	memset(attr, 0, sizeof attr);
	if (syscall(SYS_bpf, 8 /*BPF_PROG_ATTACH*/, attr, sizeof attr) != 0) { perror("bpf attach"); return 1; }
	if (syscall(SYS_bpf, 0 /*BPF_MAP_CREATE*/, attr, sizeof attr) == 0) { printf("map_create unexpectedly ok\n"); return 2; }
	if (errno != ENOSYS) { printf("map_create errno=%d want ENOSYS\n", errno); return 3; }
	// A loaded program is an anon_inode:bpf-prog file: read and write fail
	// with EINVAL, it has no poll of its own, and it closes on exec.
	memset(attr, 0, sizeof attr);
	*(unsigned *)attr = 15; /* BPF_PROG_TYPE_CGROUP_DEVICE */
	int fd = syscall(SYS_bpf, 5 /*BPF_PROG_LOAD*/, attr, sizeof attr);
	if (fd < 0) { perror("bpf prog load"); return 4; }
	char b[8];
	if (read(fd, b, sizeof b) != -1 || errno != EINVAL) { printf("prog read errno=%d want EINVAL\n", errno); return 5; }
	if (write(fd, b, 1) != -1 || errno != EINVAL) { printf("prog write errno=%d want EINVAL\n", errno); return 6; }
	struct stat st;
	if (fstat(fd, &st) != 0) { perror("prog fstat"); return 7; }
	int ep = epoll_create1(0);
	struct epoll_event ev = {.events = EPOLLIN};
	if (epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) != -1 || errno != EPERM) { printf("prog epoll errno=%d want EPERM\n", errno); return 8; }
	if (!(fcntl(fd, F_GETFD) & FD_CLOEXEC)) { printf("prog fd not cloexec\n"); return 9; }
	close(fd);
	printf("BPFDEV-OK\n");
	return 0;
}
