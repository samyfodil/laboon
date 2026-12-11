// A syscall carrying prefixes is a site like any other: on x86-64 a write
// made with rex.B (41 0f 05) and one with 66 41 0f 05 each print a piece,
// from the program's file and from code it writes at run time, made
// executable with mprotect and mapped writable and executable at once, which
// a site left raw would not live to do. Prints "prefixsys ok".
// cross: x64
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static long wr(int form, const char *s) {
#if defined(__x86_64__)
	long r, n = (long)strlen(s);
	if (form == 0)
		__asm__ volatile(".byte 0x41,0x0f,0x05" : "=a"(r) : "a"(1L), "D"(1L), "S"(s), "d"(n) : "rcx", "r11", "memory");
	else
		__asm__ volatile(".byte 0x66,0x41,0x0f,0x05" : "=a"(r) : "a"(1L), "D"(1L), "S"(s), "d"(n) : "rcx", "r11", "memory");
	return r;
#else
	(void)form;
	return write(1, s, strlen(s));
#endif
}

// jit is wr from code written at run time: form 0 made executable by
// mprotect, form 1 written into memory mapped writable and executable.
static long jit(int form, const char *s) {
#if defined(__x86_64__)
	// mov eax, 1 (write); [66] 41 0f 05; ret
	static const unsigned char rex[] = {0xb8, 1, 0, 0, 0, 0x41, 0x0f, 0x05, 0xc3};
	static const unsigned char opsz[] = {0xb8, 1, 0, 0, 0, 0x66, 0x41, 0x0f, 0x05, 0xc3};
	int prot = PROT_READ | PROT_WRITE | (form ? PROT_EXEC : 0);
	unsigned char *p = mmap(0, 4096, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (p == MAP_FAILED)
		return -1;
	if (form)
		memcpy(p, opsz, sizeof opsz);
	else
		memcpy(p, rex, sizeof rex);
	if (!form && mprotect(p, 4096, PROT_READ | PROT_EXEC) != 0)
		return -1;
	long r = ((long (*)(long, const char *, long))p)(1, s, (long)strlen(s));
	munmap(p, 4096);
	return r;
#else
	(void)form;
	return write(1, s, strlen(s));
#endif
}

int main(void) {
	if (wr(0, "pre") != 3 || wr(1, "fix") != 3 || jit(0, "sys ") != 4 || jit(1, "ok\n") != 3)
		return 1;
	return 0;
}
