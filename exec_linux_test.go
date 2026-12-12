package laboon

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// TestIdleExec starts an idle run with no root, whose program is all there
// is in it, and runs that program in it: each exec takes the run's user,
// environment and working directory unless its own options change them, Kill
// ends it, and what it leaves to the init is reaped.
func TestIdleExec(t *testing.T) {
	src := filepath.Join(t.TempDir(), "probe.c")
	if err := os.WriteFile(src, []byte(`#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
int main(int argc, char **argv) {
	const char *m = argc > 1 ? argv[1] : "0";
	if (!strcmp(m, "pause")) { puts("paused"); fflush(stdout); pause(); }
	if (!strcmp(m, "zombie")) { /* exit with a child that has exited and is not reaped */
		pid_t p = fork();
		if (p == 0) _exit(0);
		siginfo_t si;
		return waitid(P_PID, p, &si, WEXITED | WNOWAIT);
	}
	if (!strcmp(m, "pids")) { /* the run's tasks, unreaped processes among them */
		char buf[32] = "";
		FILE *f = fopen("/sys/fs/cgroup/pids.current", "r");
		if (!f || !fgets(buf, sizeof buf, f)) return 1;
		fputs(buf, stdout);
		return 0;
	}
	char d[256];
	printf("%d %s %s %d\n", (int)getuid(), getcwd(d, sizeof d), getenv("A") ? getenv("A") : "-", (int)getppid());
	return atoi(m);
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	prog := buildGuest(t, "probe", src)
	ctx := context.Background()
	p, err := Start(ctx, prog, WithIdle(), WithUser("1000:1000"), WithEnvVar("A", "run"))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	run := func(args []string, want int, opts ...Option) string {
		t.Helper()
		var out bytes.Buffer
		x, err := p.Exec(ctx, args, append(opts, WithStdout(&out))...)
		if err != nil {
			t.Fatal(err)
		}
		if code, err := x.Wait(); code != want || err != nil {
			t.Fatalf("%q: exit %d, %v; want %d", args, code, err, want)
		}
		return out.String()
	}
	if out := run([]string{prog, "3"}, 3); out != "1000 / run 0\n" {
		t.Fatalf("with the run's settings: %q", out)
	}
	if out := run([]string{prog}, 0, WithUser("0"), WithEnvVar("A", "exec")); out != "0 / exec 0\n" {
		t.Fatalf("with its own: %q", out)
	}
	if _, err := p.Exec(ctx, []string{prog}, WithDir("/no/such")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a missing directory: %v", err)
	}
	// The init reaps a zombie an exec leaves it: the run's tasks are the init
	// and the exec counting them.
	run([]string{prog, "zombie"}, 0)
	if out := run([]string{prog, "pids"}, 0); out != "2\n" {
		t.Fatalf("tasks after an exec left a zombie: %q, want the init and this one", out)
	}

	pr, pw := io.Pipe()
	x, err := p.Exec(ctx, []string{prog, "pause"}, WithStdout(pw))
	if err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(pr)
	if l, err := r.ReadString('\n'); l != "paused\n" {
		t.Fatalf("%q, %v", l, err)
	}
	go io.Copy(io.Discard, r)
	x.Kill()
	if code, err := x.Wait(); code != 137 || !errors.Is(err, context.Canceled) {
		t.Fatalf("a killed exec: %d, %v; want 137 and context.Canceled", code, err)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := p.Exec(ctx, []string{prog}); err == nil {
		t.Fatal("an exec into a closed run started")
	}

	if _, err := Run(ctx, prog, WithIdle()); err == nil {
		t.Fatal("Run took WithIdle")
	}
	q, err := Start(ctx, prog)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	if _, err := q.Exec(ctx, []string{prog}); !errors.Is(err, ErrNotIdle) {
		t.Fatalf("an exec into a run with a program: %v", err)
	}
}
