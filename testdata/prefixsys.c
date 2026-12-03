// A syscall carrying prefixes is a site like any other: on x86-64 a write
// made with rex.B (41 0f 05) and one with 66 41 0f 05 each print a line, which
// a site left raw would not live to do. Prints "prefixsys ok".
// cross: x64
#include <string.h>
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

int main(void) {
	if (wr(0, "prefixsys ") != 10 || wr(1, "ok\n") != 3)
		return 1;
	return 0;
}
