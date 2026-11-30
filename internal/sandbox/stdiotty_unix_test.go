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
// caller's terminal as it was.
func TestStdioTerminalUntouched(t *testing.T) {
	m, s := hostPty(t)
	if err := unix.IoctlSetWinsize(hostFd(s), unix.TIOCSWINSZ, &unix.Winsize{Row: 40, Col: 100}); err != nil {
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
	fd, err := unix.Open(ptsName(t, m), unix.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("caller's terminal left exclusive: %v", err)
	}
	unix.Close(fd)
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
	tt := newTestTerm()
	done := make(chan struct{})
	var code int
	var err error
	go func() {
		code, err = Run(context.Background(), guestPath(t, "ttyraw"), Config{Args: []string{"ttyraw", "input"}, Terminal: tt})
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
	tt := newTestTerm()
	done := make(chan struct{})
	var code int
	var err error
	go func() {
		code, err = Run(context.Background(), guestPath(t, "ttyraw"), Config{Args: []string{"ttyraw", "fill", "16384"}, Terminal: tt})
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
