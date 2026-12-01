// A program that asks for an executable stack (PT_GNU_STACK RWE) calls a
// nested function through a pointer, which runs from a trampoline GCC writes
// on the stack: in main, on the initial stack, and in a thread, on a stack
// glibc maps executable for such a program.
// build: -static-pie -Wl,-z,execstack
#include <pthread.h>
#include <stdio.h>

__attribute__((noinline)) static int apply(int (*volatile f)(int), int x) { return f(x); }

__attribute__((noinline)) static int run(int base) {
	int add(int x) { return x + base; }
	return apply(add, 1);
}

static void *thread(void *arg) {
	*(int *)arg = run(41);
	return NULL;
}

int main(void) {
	int r = 0;
	pthread_t t;
	if (run(1) != 2) {
		puts("nested call on the initial stack went wrong");
		return 1;
	}
	if (pthread_create(&t, NULL, thread, &r) != 0 || pthread_join(t, NULL) != 0 || r != 42) {
		puts("nested call on a thread's stack went wrong");
		return 1;
	}
	puts("execstack ok");
	return 0;
}
