#define _GNU_SOURCE
#include <fcntl.h>
#include <link.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <unistd.h>

#ifndef PROT_BTI
#define PROT_BTI 0x10
#endif
#ifndef HWCAP2_BTI
#define HWCAP2_BTI (1 << 17)
#endif

int bti_add(int, int);

// remap maps libbti's code a second time from its file, the way glibc adds
// PROT_BTI on a host that has BTI.
static int remap(struct dl_phdr_info *info, size_t size, void *data) {
	if (!strstr(info->dlpi_name, "libbti"))
		return 0;
	long page = sysconf(_SC_PAGESIZE);
	int prot = PROT_READ | PROT_EXEC | (getauxval(AT_HWCAP2) & HWCAP2_BTI ? PROT_BTI : 0);
	for (int i = 0; i < info->dlpi_phnum; i++) {
		const ElfW(Phdr) *p = &info->dlpi_phdr[i];
		if (p->p_type != PT_LOAD || !(p->p_flags & PF_X))
			continue;
		ElfW(Addr) lo = (info->dlpi_addr + p->p_vaddr) & -page;
		ElfW(Addr) hi = info->dlpi_addr + p->p_vaddr + p->p_filesz;
		int fd = open(info->dlpi_name, O_RDONLY);
		if (fd < 0 || mmap((void *)lo, hi - lo, prot, MAP_PRIVATE | MAP_FIXED, fd, p->p_offset & -page) == MAP_FAILED)
			return -1;
		close(fd);
		*(int *)data = 1;
	}
	return 0;
}

int main(int argc, char **argv) {
	if (argc > 1) {
		int done = 0;
		if (dl_iterate_phdr(remap, &done) < 0 || !done) {
			printf("remap failed\n");
			return 1;
		}
	}
	printf("bti_add=%d\n", bti_add(2, 3));
	return 0;
}
