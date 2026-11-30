// ttyraw: the run's terminal as the guest sees it.
//   ttyraw kill ROWS COLS: stdio is a terminal of ROWS x COLS controlled by
//     the guest; put it in raw mode, resize it, and die by SIGKILL.
//   ttyraw input: read a line, then wait for SIGWINCH and ^C (SIGINT).
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

static void fail(const char *what) {
	dprintf(2, "ttyraw: %s failed\n", what);
	exit(1);
}

static volatile sig_atomic_t got_int, got_winch;
static void on_int(int s) { (void)s; got_int = 1; }
static void on_winch(int s) { (void)s; got_winch = 1; }

static int killmode(int rows, int cols) {
	for (int fd = 0; fd < 3; fd++)
		if (!isatty(fd))
			fail("isatty");
	const char *name = ttyname(0);
	if (!name || strncmp(name, "/dev/pts/", 9) != 0)
		fail("ttyname");
	struct termios t;
	if (tcgetattr(0, &t) != 0 || !(t.c_lflag & ICANON) || !(t.c_lflag & ECHO))
		fail("tcgetattr");
	struct winsize ws;
	if (ioctl(1, TIOCGWINSZ, &ws) != 0 || ws.ws_row != rows || ws.ws_col != cols)
		fail("TIOCGWINSZ");
	if (tcgetpgrp(0) != getpgrp() || tcgetsid(0) != getsid(0))
		fail("tcgetpgrp");
	int tty = open("/dev/tty", O_RDWR);
	if (tty < 0)
		fail("open /dev/tty");
	cfmakeraw(&t);
	if (tcsetattr(tty, TCSANOW, &t) != 0)
		fail("tcsetattr");
	struct termios r;
	if (tcgetattr(0, &r) != 0 || (r.c_lflag & (ICANON | ECHO | ISIG)) || (r.c_oflag & OPOST))
		fail("raw readback");
	struct winsize small = {.ws_row = 7, .ws_col = 9};
	if (ioctl(0, TIOCSWINSZ, &small) != 0 || ioctl(2, TIOCGWINSZ, &ws) != 0 || ws.ws_row != 7 || ws.ws_col != 9)
		fail("TIOCSWINSZ");
	if (ioctl(0, TIOCNXCL) != 0 || ioctl(0, TIOCEXCL) != 0)
		fail("TIOCEXCL");
	char c = 'x';
	if (ioctl(0, TIOCSTI, &c) == 0)
		fail("TIOCSTI refused");
	dprintf(1, "ttyraw OK\n");
	kill(getpid(), SIGKILL);
	return 1;
}

static int inputmode(void) {
	dprintf(1, "ready\n");
	char buf[64];
	ssize_t n = read(0, buf, sizeof buf - 1);
	if (n <= 0)
		fail("read");
	buf[n] = 0;
	dprintf(1, "line:%s", buf);
	sigset_t block, old;
	sigemptyset(&block);
	sigaddset(&block, SIGINT);
	sigaddset(&block, SIGWINCH);
	sigprocmask(SIG_BLOCK, &block, &old);
	signal(SIGINT, on_int);
	signal(SIGWINCH, on_winch);
	dprintf(1, "wait\n");
	while (!got_int || !got_winch)
		sigsuspend(&old);
	struct winsize ws;
	if (ioctl(0, TIOCGWINSZ, &ws) != 0)
		fail("TIOCGWINSZ");
	dprintf(1, "input OK %dx%d\n", ws.ws_row, ws.ws_col);
	return 0;
}

int main(int argc, char **argv) {
	if (argc == 4 && strcmp(argv[1], "kill") == 0)
		return killmode(atoi(argv[2]), atoi(argv[3]));
	if (argc == 2 && strcmp(argv[1], "input") == 0)
		return inputmode();
	fail("usage");
}
