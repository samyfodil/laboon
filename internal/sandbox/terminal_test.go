package sandbox

import (
	"bytes"
	"context"
	"io"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// testTerm is a Terminal over pipes that records what the guest writes.
type testTerm struct {
	inR     *io.PipeReader
	inW     *io.PipeWriter
	resizes chan WinSize
	mu      sync.Mutex
	cond    *sync.Cond
	out     bytes.Buffer
}

func newTestTerm() *testTerm {
	tt := &testTerm{resizes: make(chan WinSize, 1)}
	tt.inR, tt.inW = io.Pipe()
	tt.cond = sync.NewCond(&tt.mu)
	return tt
}

func (tt *testTerm) Read(b []byte) (int, error) { return tt.inR.Read(b) }
func (tt *testTerm) Close() error               { return tt.inR.Close() }
func (tt *testTerm) Resizes() <-chan WinSize    { return tt.resizes }
func (tt *testTerm) Write(b []byte) (int, error) {
	tt.mu.Lock()
	defer tt.mu.Unlock()
	tt.out.Write(b)
	tt.cond.Broadcast()
	return len(b), nil
}

// await waits until the guest has written s.
func (tt *testTerm) await(s string) {
	tt.mu.Lock()
	defer tt.mu.Unlock()
	for !strings.Contains(tt.out.String(), s) {
		tt.cond.Wait()
	}
}

// typeLine types line and waits for want, which the line's echo must not
// hold: a command computes it.
func (tt *testTerm) typeLine(line, want string) {
	tt.inW.Write([]byte(line + "\n"))
	tt.await(want)
}

func (tt *testTerm) output() string {
	tt.mu.Lock()
	defer tt.mu.Unlock()
	return tt.out.String()
}

// Keystrokes reach the guest through laboon's line discipline: a line is
// echoed and read, a resize raises SIGWINCH with the new size, and ^C raises
// SIGINT in the foreground group.
func TestTerminalInput(t *testing.T) {
	prog := guestPath(t, "ttyraw")
	tt := newTestTerm()
	done := make(chan struct{})
	var code int
	var err error
	go func() {
		code, err = Run(context.Background(), prog, Config{Args: []string{"ttyraw", "input"}, Terminal: tt})
		close(done)
	}()
	tt.await("ready\r\n")
	tt.inW.Write([]byte("hello\n"))
	tt.await("wait\r\n")
	tt.resizes <- WinSize{Rows: 30, Cols: 50}
	tt.inW.Write([]byte{3})
	<-done
	got := tt.output()
	if err != nil || code != 0 || !strings.Contains(got, "hello\r\nline:hello\r\n") || !strings.Contains(got, "^C") || !strings.Contains(got, "input OK 30x50") {
		t.Fatalf("code %d err %v, output %q", code, err, got)
	}
}

// Input typed faster than the guest reads it waits for room in the line
// discipline, as a pty master's writer does; none of it is lost.
func TestTerminalInputFull(t *testing.T) {
	prog := guestPath(t, "ttyraw")
	tt := newTestTerm()
	done := make(chan struct{})
	var code int
	var err error
	go func() {
		code, err = Run(context.Background(), prog, Config{Args: []string{"ttyraw", "fill", "16384"}, Terminal: tt})
		close(done)
	}()
	tt.await("ready\n")
	tt.inW.Write(bytes.Repeat([]byte{'a'}, 16384))
	tt.inW.Write([]byte{'Z'})
	<-done
	if err != nil || code != 0 {
		t.Fatalf("code %d err %v, output %q", code, err, tt.output())
	}
}

// execShell starts an interactive sh in s on a terminal of its own.
func execShell(t *testing.T, s *idleSandbox, tt *testTerm) *Exec {
	t.Helper()
	e, err := s.Exec(testCtx(t), ExecConfig{Args: []string{"sh"}, Env: execEnv, Terminal: tt})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

var ptsRe = regexp.MustCompile(`/dev/pts/[0-9]+`)

// An exec with a Terminal runs on a terminal of its own: an interactive shell
// keeps its state between lines, ^C stops its foreground job but not the
// shell, a resize reaches the foreground job, and the Terminal ending its input
// ends the shell and its jobs.
func TestExecTerminal(t *testing.T) {
	s := startIdle(t, nil)
	tt := newTestTerm()
	e := execShell(t, s, tt)

	tt.typeLine("tty; echo A$((1+1))", "A2")
	if !ptsRe.MatchString(tt.output()) {
		t.Fatalf("tty printed no /dev/pts name: %q", tt.output())
	}
	tt.typeLine("cd /tmp", "\n")
	tt.typeLine("pwd; echo B$((2+2))", "/tmp\r\nB4")
	tt.typeLine(`sh -c 'trap "echo I$((1+2)); exit 3" INT; echo R$((5+5)); while :; do sleep 1; done'`, "R10")
	tt.inW.Write([]byte{3})
	tt.await("I3")
	tt.typeLine("echo C$((3+3))", "C6")
	tt.typeLine(`sh -c 'trap "stty size; exit" WINCH; echo W$((4+4)); while :; do sleep 1; done'`, "W8")
	tt.resizes <- WinSize{Rows: 40, Cols: 100}
	tt.await("40 100")
	tt.typeLine("sleep 300 & echo D$((4+5))", "D9")

	tt.inW.Close()
	code, err := e.Wait()
	if err != nil || code != 128+1 && code != 128+9 {
		t.Fatalf("Wait = %d, %v; output %q", code, err, tt.output())
	}
	code, out, errs := s.sh(t, "while ps -o args | grep -q '^sleep 300'; do sleep 0.1; done; echo gone", nil)
	if code != 0 || out != "gone\n" {
		t.Fatalf("the shell's job outlived it: %d %q %q", code, out, errs)
	}
}

// Two execs' terminals at once are each their own: a terminal of its own name,
// and what is typed into one never reaches the other.
func TestExecTerminals(t *testing.T) {
	s := startIdle(t, nil)
	t1, t2 := newTestTerm(), newTestTerm()
	e1, e2 := execShell(t, s, t1), execShell(t, s, t2)
	t1.typeLine("tty; echo A$((1+1))", "A2")
	t2.typeLine("tty; echo B$((1+1))", "B2")
	p1, p2 := ptsRe.FindString(t1.output()), ptsRe.FindString(t2.output())
	if p1 == "" || p1 == p2 {
		t.Fatalf("terminals %q and %q", p1, p2)
	}
	t2.typeLine("echo SECRET$((2+2))", "SECRET4")
	t1.typeLine("echo E$((1+1))", "E2")
	if strings.Contains(t1.output(), "SECRET") {
		t.Fatalf("one exec's terminal saw the other's input: %q", t1.output())
	}
	t1.typeLine("exit 4", "\n")
	if code, err := e1.Wait(); code != 4 || err != nil {
		t.Fatalf("Wait = %d, %v", code, err)
	}
	t2.inW.Close()
	if _, err := e2.Wait(); err != nil {
		t.Fatal(err)
	}
}
