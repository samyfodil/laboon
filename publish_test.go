package laboon

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// TestPublishErrors: a port laboon cannot publish fails the run before it
// starts.
func TestPublishErrors(t *testing.T) {
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	for _, tc := range []struct {
		addr string
		port int
	}{
		{"localhost:8080", 80}, // a name, not an address
		{":8080", 80},
		{"127.0.0.1:0", 0},
		{"127.0.0.1:0", 65536},
		{held.Addr().String(), 80}, // in use
	} {
		_, err := Run(context.Background(), "/bin/true", WithPublish(tc.addr, tc.port))
		if err == nil || !strings.HasPrefix(err.Error(), "publish "+tc.addr+": ") {
			t.Errorf("WithPublish(%q, %d): %v", tc.addr, tc.port, err)
		}
	}
}

// pubGuest is the guest testdata pubnet: staged in LC_GUEST_DIR, else built
// here, which only a Linux host can do.
func pubGuest(t *testing.T) string {
	if dir := os.Getenv("LC_GUEST_DIR"); dir != "" {
		return filepath.Join(dir, "pubnet+musl")
	}
	if runtime.GOOS != "linux" {
		t.Skip("set LC_GUEST_DIR to the staged guests (scripts/guests.sh)")
	}
	out := filepath.Join(t.TempDir(), "pubnet")
	if b, err := exec.Command("gcc", "-O2", "-static", "-o", out, "internal/sandbox/testdata/pubnet.c").CombinedOutput(); err != nil {
		t.Skipf("static gcc unavailable: %v\n%s", err, b)
	}
	return out
}

type readyOut struct {
	mu    sync.Mutex
	b     bytes.Buffer
	ready chan struct{}
}

func (w *readyOut) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.b.Write(p)
	if bytes.Contains(w.b.Bytes(), []byte("READY\n")) && w.ready != nil {
		close(w.ready)
		w.ready = nil
	}
	return len(p), nil
}

// TestPublishPortZero: a guest port published on port 0 gets a free host
// port, which Process.Published reports from Start on; the host reaches the
// guest there, and the port closes with the run.
func TestPublishPortZero(t *testing.T) {
	prog := pubGuest(t)
	ready := make(chan struct{})
	out := &readyOut{ready: ready}
	p, err := Start(context.Background(), prog, WithArgs("serve", "0.0.0.0", "8080"), WithPublish("127.0.0.1:0", 8080), WithStdout(out))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Kill()
	addrs := p.Published(8080)
	if len(addrs) != 1 || addrs[0].Addr() != netip.MustParseAddr("127.0.0.1") || addrs[0].Port() == 0 {
		t.Fatalf("Published(8080) = %v", addrs)
	}
	if got := p.Published(80); got != nil {
		t.Fatalf("Published(80) = %v, want nil", got)
	}
	select {
	case <-ready:
	case <-p.done:
		t.Fatalf("the guest exited before listening: %q", out.b.String())
	}
	c, err := net.Dial("tcp", addrs[0].String())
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
	if code, err := p.Wait(); code != 0 || err != nil {
		t.Fatalf("exit %d, %v", code, err)
	}
	if c, err := net.Dial("tcp", addrs[0].String()); err == nil {
		c.Close()
		t.Fatal("the published port still takes connections after the run")
	}
}
