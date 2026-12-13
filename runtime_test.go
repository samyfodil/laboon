package laboon

import (
	"bufio"
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

// rtGuest is the guest testdata runtimecfg: staged in LC_GUEST_DIR, else
// built here, which only a Linux host can do.
func rtGuest(t *testing.T) string {
	if dir := os.Getenv("LC_GUEST_DIR"); dir != "" {
		return filepath.Join(dir, "runtimecfg+musl")
	}
	if runtime.GOOS != "linux" {
		t.Skip("set LC_GUEST_DIR to the staged guests (scripts/guests.sh)")
	}
	out := filepath.Join(t.TempDir(), "runtimecfg")
	if b, err := exec.Command("gcc", "-O2", "-static", "-o", out, "internal/sandbox/testdata/runtimecfg.c").CombinedOutput(); err != nil {
		t.Skipf("static gcc unavailable: %v\n%s", err, b)
	}
	return out
}

// startRT starts the guest runtimecfg and returns a function that sends it a
// command and returns its answer.
func startRT(t *testing.T) (*Process, io.Closer, func(string) string) {
	prog := rtGuest(t)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	p, err := Start(context.Background(), prog, WithStdin(inR), WithStdout(outW))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		inW.Close()
		p.Kill()
		p.Wait()
	})
	go func() {
		p.Wait()
		outW.Close()
	}()
	r := bufio.NewReader(outR)
	return p, inW, func(cmd string) string {
		t.Helper()
		if _, err := io.WriteString(inW, cmd+"\n"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
		return strings.TrimSuffix(line, "\n")
	}
}

// TestProcessPublish: a port published once the guest runs reaches its
// listener, Published reports it until Unpublish, and the unpublished port
// refuses connections.
func TestProcessPublish(t *testing.T) {
	p, _, do := startRT(t)
	if got := do("serve 8080"); got != "serving" {
		t.Fatalf("serve: %q", got)
	}
	if _, err := p.Publish("localhost:0", 8080); err == nil || !strings.HasPrefix(err.Error(), "publish localhost:0: ") {
		t.Fatalf("Publish of a name: %v", err)
	}
	at, err := p.Publish("127.0.0.1:0", 8080)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Published(8080); len(got) != 1 || got[0] != at {
		t.Fatalf("Published(8080) = %v, want [%v]", got, at)
	}
	c, err := net.Dial("tcp", at.String())
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("ping"))
	c.(*net.TCPConn).CloseWrite()
	got, err := io.ReadAll(c)
	c.Close()
	if err != nil || string(got) != "ping" {
		t.Fatalf("echo %q, %v", got, err)
	}
	if err := p.Unpublish(at); err != nil {
		t.Fatal(err)
	}
	if got := p.Published(8080); got != nil {
		t.Fatalf("Published(8080) after Unpublish = %v", got)
	}
	if c, err := net.Dial("tcp", at.String()); err == nil {
		c.Close()
		t.Fatal("the unpublished port still takes connections")
	}
	if err := p.Unpublish(at); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("Unpublish again: %v", err)
	}
}

// TestProcessRuntimeErrors: a change the run cannot take fails as the call
// it mirrors does, and after the run every change reports ESRCH.
func TestProcessRuntimeErrors(t *testing.T) {
	p, in, do := startRT(t)
	if got := do("read /nowhere/f"); got != "ENOENT" {
		t.Fatalf("read: %q", got)
	}
	if err := p.SetEgress(WithAllowCIDRs("10.0.0.0/8")); !errors.Is(err, ErrNoNet) {
		t.Fatalf("SetEgress without WithNet: %v", err)
	}
	if err := p.SetEgress(WithAllowPorts(443), WithDir("/")); err == nil || errors.Is(err, ErrNoNet) {
		t.Fatalf("SetEgress with an option that is not egress: %v", err)
	}
	var pe *fs.PathError
	if err := p.Mount("/nowhere", NewMemFS()); !errors.As(err, &pe) || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Mount on a missing path: %v", err)
	}
	if err := p.Unmount("/", 0); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("Unmount of the root: %v", err)
	}
	in.Close()
	if code, err := p.Wait(); code != 0 || err != nil {
		t.Fatalf("exit %d, %v", code, err)
	}
	if err := p.Mount("/", NewMemFS()); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("Mount after the run: %v", err)
	}
	if _, err := p.Publish("127.0.0.1:0", 80); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("Publish after the run: %v", err)
	}
	if err := p.SetEgress(); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("SetEgress after the run: %v", err)
	}
}
