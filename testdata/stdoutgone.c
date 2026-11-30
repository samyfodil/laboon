// stdoutgone [ignore]: write to stdout until it fails. Its reader is gone, so
// a write raises SIGPIPE; with "ignore", SIGPIPE is ignored and the write
// fails with EPIPE, and the guest exits 3.
#include <errno.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
	static char b[65536];
	memset(b, 'y', sizeof b);
	if (argc > 1 && strcmp(argv[1], "ignore") == 0)
		signal(SIGPIPE, SIG_IGN);
	for (;;)
		if (write(1, b, sizeof b) < 0)
			return errno == EPIPE ? 3 : 4;
}
