package sandbox

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/samyfodil/laboon/filesystems/hostfs"
	"github.com/samyfodil/laboon/filesystems/memfs"
	"github.com/samyfodil/laboon/filesystems/readonly"
	"github.com/samyfodil/laboon/internal/namespace"
)

// A host-backed file is mapped from the backend's own object: a shared mapping
// is coherent with reads and writes and reaches the host file, a private one
// never does. Its holes, fallocate, fsync and fcntl O_APPEND act on the host
// file, and a read-only mount refuses a shared writable mapping.
func TestHostMap(t *testing.T) {
	root, exe := guestRoot(t, "hostmap")
	w, ro := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(w, "f"), bytes.Repeat([]byte("A"), 8192), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ro, "f"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w, "h"), bytes.Repeat([]byte("h"), 4096), 0o644); err != nil {
		t.Fatal(err)
	}
	inR, inW := io.Pipe()
	defer inW.Close()
	hostErr := make(chan string, 1)
	out := &onLine{line: "MAPPED\n", fn: func() {
		go func() {
			msg := ""
			f, err := os.OpenFile(filepath.Join(w, "h"), os.O_RDWR, 0)
			if err != nil {
				msg = err.Error()
			} else {
				b := []byte{0}
				if _, err := f.ReadAt(b, 200); err != nil || b[0] != 'G' {
					msg = "the mapping's store is not in the host file: " + string(b)
				}
				if _, err := f.WriteAt([]byte("H"), 100); err != nil {
					msg = err.Error()
				}
				f.Close()
			}
			hostErr <- msg
			inW.Write([]byte("w"))
		}()
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	code, err := Run(ctx, exe, Config{
		Args:   []string{exe},
		RootFS: HostRoot(root),
		Mounts: []Mount{
			{Guest: "/w", FS: hostfs.Dir(w)},
			{Guest: "/ro", FS: readonly.ReadOnly(hostfs.Dir(ro))},
			{Guest: "/m", FS: memfs.NewMemFS()},
		},
		Stdin:  inR,
		Stdout: out, Stderr: out,
	})
	if err != nil || code != 0 || !strings.Contains(out.String(), "HOSTMAP-OK") {
		t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
	}
	select {
	case msg := <-hostErr:
		if msg != "" {
			t.Error(msg)
		}
	default:
		t.Error("the guest never reported its mapping")
	}
	b, err := os.ReadFile(filepath.Join(w, "f"))
	if err != nil || len(b) != 8192 || b[1] != 'M' || b[2] != 'A' || b[4096] != 'W' {
		t.Errorf("host file after the guest: err=%v %q", err, b[:4])
	}
	if b, err := os.ReadFile(filepath.Join(ro, "f")); err != nil || string(b) != "x" {
		t.Errorf("read-only file changed: %q %v", b, err)
	}
}

// onLine is a guest's output, calling fn once when line appears in it.
type onLine struct {
	mu   sync.Mutex
	b    bytes.Buffer
	line string
	fn   func()
	done bool
}

func (o *onLine) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.b.Write(p)
	if !o.done && strings.Contains(o.b.String(), o.line) {
		o.done = true
		o.fn()
	}
	return len(p), nil
}

func (o *onLine) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.String()
}

// TestHostMapReadOnlyMount: a file reached through a read-only mount lends its
// host object for a read mapping and refuses the one a shared writable
// mapping would be made from, and will not open for writing.
func TestHostMapReadOnlyMount(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	ns := namespace.NewNamespace(readonly.ReadOnly(hostfs.Dir(dir)))
	loc, err := ns.Resolve("/f", true)
	if err != nil {
		t.Fatal(err)
	}
	if f, err := loc.Node.Open(os.O_RDWR); err == nil || osErrno(err) != lxEROFS {
		if f != nil {
			f.Close()
		}
		t.Errorf("O_RDWR open through a read-only mount: %v, want EROFS", err)
	}
	f, err := loc.Node.Open(os.O_RDONLY)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	called := false
	ok, err := withMapObject(f, true, func(int) error { called = true; return nil })
	if !ok || osErrno(err) != lxEACCES || called {
		t.Errorf("write mapping through a read-only mount: ok=%v err=%v lent=%v, want EACCES", ok, err, called)
	}
	ok, err = withMapObject(f, false, func(fd int) error { called = fd >= 0; return nil })
	if !ok || err != nil || !called {
		t.Errorf("read mapping through a read-only mount: ok=%v err=%v lent=%v", ok, err, called)
	}
}
