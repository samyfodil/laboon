//go:build linux || darwin

package sandbox

import (
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

// A guest whose stdio is the caller's terminal runs on laboon's own terminal:
// it is a terminal of the caller's size to the guest, but the raw mode, size
// and exclusive mode the guest sets, and its death by SIGKILL, leave the
// caller's terminal as it was. Without HostTerminal the run does not read it:
// what the caller typed ahead is still there.
func TestStdioTerminalUntouched(t *testing.T) {
	m, s := hostPty(t)
	if err := unix.IoctlSetWinsize(hostFd(s), unix.TIOCSWINSZ, &unix.Winsize{Row: 40, Col: 100}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Write([]byte("typed\n")); err != nil {
		t.Fatal(err)
	}
	before, err := unix.IoctlGetTermios(hostFd(s), ioctlGetTermios)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	copied := make(chan struct{})
	go func() {
		io.Copy(&out, m)
		close(copied)
	}()
	code, err := Run(context.Background(), guestPath(t, "ttyraw"), Config{
		Args: []string{"ttyraw", "kill", "40", "100"}, Stdin: s, Stdout: s, Stderr: s,
	})
	after, terr := unix.IoctlGetTermios(hostFd(s), ioctlGetTermios)
	ws, werr := unix.IoctlGetWinsize(hostFd(s), unix.TIOCGWINSZ)
	if _, err := m.Write([]byte("after\n")); err != nil {
		t.Fatal(err)
	}
	line := make([]byte, 64)
	n, rerr := s.Read(line)
	s.Close()
	<-copied
	if err != nil || code != 128+9 || !strings.Contains(out.String(), "ttyraw OK") {
		t.Fatalf("code %d err %v, output %q", code, err, out.String())
	}
	if terr != nil || *after != *before {
		t.Fatalf("caller's termios changed: %+v, was %+v (%v)", after, before, terr)
	}
	if werr != nil || ws.Row != 40 || ws.Col != 100 {
		t.Fatalf("caller's window size changed: %+v (%v)", ws, werr)
	}
	if rerr != nil || string(line[:n]) != "typed\n" {
		t.Fatalf("caller's typeahead: read %q (%v)", line[:n], rerr)
	}
	fd, err := unix.Open(ptsName(t, m), unix.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("caller's terminal left exclusive: %v", err)
	}
	unix.Close(fd)
}

// A guest's newline reaches the caller's terminal as one CR LF whether or not
// the run takes the terminal over: output processing happens once, in the
// caller's terminal when it is left as it is, in laboon's when it is raw.
func TestStdioTerminalOutput(t *testing.T) {
	prog := guestPath(t, "hello")
	for _, take := range []bool{false, true} {
		m, s := hostPty(t)
		read := make(chan []byte, 1)
		go func() {
			var out []byte
			buf := make([]byte, 256)
			for {
				n, err := m.Read(buf)
				out = append(out, buf[:n]...)
				if err != nil {
					read <- out
					return
				}
			}
		}()
		code, err := Run(context.Background(), prog, Config{
			Args: []string{"hello"}, Stdout: s, Stderr: s, HostTerminal: take,
		})
		s.Close() // the last slave descriptor: the master reads what is left, then fails
		out := <-read
		if err != nil || code != 7 {
			t.Fatalf("HostTerminal %v: code %d err %v, output %q", take, code, err, out)
		}
		if !bytes.HasSuffix(out, []byte("(none)\r\n")) {
			t.Fatalf("HostTerminal %v: output %q, want one CR LF", take, out)
		}
	}
}

// With HostTerminal the run takes the caller's terminal over: it is raw while
// the guest runs, its keys reach the guest, and the guest's death by SIGKILL
// gives it back its settings.
func TestStdioHostTerminal(t *testing.T) {
	m, s := hostPty(t)
	before, err := unix.IoctlGetTermios(hostFd(s), ioctlGetTermios)
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		code int
		err  error
	}
	prog := guestPath(t, "ttyraw")
	done := make(chan result, 1)
	go func() {
		code, err := Run(context.Background(), prog, Config{
			Args: []string{"ttyraw", "hold"}, Stdin: s, Stdout: s, Stderr: s, HostTerminal: true,
		})
		done <- result{code, err}
	}()
	var out bytes.Buffer
	buf := make([]byte, 256)
	for !strings.Contains(out.String(), "held") {
		n, err := m.Read(buf)
		if err != nil {
			t.Fatalf("output %q: %v", out.String(), err)
		}
		out.Write(buf[:n])
	}
	during, err := unix.IoctlGetTermios(hostFd(s), ioctlGetTermios)
	if err != nil || during.Lflag&(unix.ICANON|unix.ECHO|unix.ISIG) != 0 || during.Oflag&unix.OPOST != 0 {
		t.Fatalf("caller's terminal not raw during the run: %+v (%v)", during, err)
	}
	if _, err := m.Write([]byte("q")); err != nil {
		t.Fatal(err)
	}
	r := <-done
	after, terr := unix.IoctlGetTermios(hostFd(s), ioctlGetTermios)
	s.Close()
	if r.err != nil || r.code != 128+9 {
		t.Fatalf("code %d err %v, output %q", r.code, r.err, out.String())
	}
	if terr != nil || *after != *before {
		t.Fatalf("caller's termios not restored: %+v, was %+v (%v)", after, before, terr)
	}
}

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
	tt.mu.Lock()
	got := tt.out.String()
	tt.mu.Unlock()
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
	tt.mu.Lock()
	got := tt.out.String()
	tt.mu.Unlock()
	if err != nil || code != 0 {
		t.Fatalf("code %d err %v, output %q", code, err, got)
	}
}

func ptsName(t *testing.T, m *os.File) string {
	t.Helper()
	n, err := hostPtsName(m)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// hostPty opens a host pty pair: the caller's terminal, as a shell's.
func hostPty(t *testing.T) (master, slave *os.File) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if err := hostUnlockpt(m); err != nil {
		t.Fatal(err)
	}
	s, err := os.OpenFile(ptsName(t, m), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	return m, s
}
