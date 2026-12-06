#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/epoll.h>
#include <sys/stat.h>
#include <sys/syscall.h>

static int attach(int target, int prog, unsigned type) {
	unsigned attr[32] = {target, prog, type, 2 /*BPF_F_ALLOW_MULTI*/};
	return syscall(SYS_bpf, 8 /*BPF_PROG_ATTACH*/, attr, sizeof attr);
}

static int load(unsigned type) {
	unsigned attr[32] = {type};
	return syscall(SYS_bpf, 5 /*BPF_PROG_LOAD*/, attr, sizeof attr);
}

// The cgroup v2 device controller relies on eBPF. laboon fakes it: a device
// program's attach is a no-op success. A CGROUP_SKB program loads, as a probe
// for BPF_PROG_ATTACH loads one, but does not attach. An unsupported command
// is ENOSYS.
int main(void) {
	char attr[128];
	memset(attr, 0, sizeof attr);
	if (syscall(SYS_bpf, 0 /*BPF_MAP_CREATE*/, attr, sizeof attr) == 0) { printf("map_create unexpectedly ok\n"); return 2; }
	if (errno != ENOSYS) { printf("map_create errno=%d want ENOSYS\n", errno); return 3; }
	int cg = open("/", O_RDONLY | O_DIRECTORY);
	// A loaded program is an anon_inode:bpf-prog file: read and write fail
	// with EINVAL, it has no poll of its own, and it closes on exec.
	int fd = load(15 /*BPF_PROG_TYPE_CGROUP_DEVICE*/);
	if (fd < 0) { perror("bpf prog load"); return 4; }
	if (attach(cg, fd, 6 /*BPF_CGROUP_DEVICE*/) != 0) { perror("bpf attach"); return 1; }
	if (attach(-1, fd, 6) != -1 || errno != EBADF) { printf("attach to fd -1 errno=%d want EBADF\n", errno); return 10; }
	if (attach(cg, 0, 6) != -1 || errno != EINVAL) { printf("attach of a non-program errno=%d want EINVAL\n", errno); return 11; }
	int skb = load(8 /*BPF_PROG_TYPE_CGROUP_SKB*/);
	if (skb < 0) { perror("bpf skb load"); return 12; }
	if (attach(cg, skb, 0 /*BPF_CGROUP_INET_INGRESS*/) != -1 || errno != EINVAL) { printf("skb attach errno=%d want EINVAL\n", errno); return 13; }
	if (load(1 /*BPF_PROG_TYPE_SOCKET_FILTER*/) != -1 || errno != EINVAL) { printf("socket filter load errno=%d want EINVAL\n", errno); return 14; }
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
