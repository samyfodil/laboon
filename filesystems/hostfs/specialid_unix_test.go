//go:build darwin || linux

package hostfs

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/samyfodil/laboon/core"
	"golang.org/x/sys/unix"
)

// TestSpecialActsOnCheckedNode looks a fifo and a unix socket up, then moves
// each away and puts an impostor of the same kind at its name: a chmod, a
// utimes and an open of the fifo's node, and a connect through the socket's,
// reach the objects the lookups found, never the impostors. Darwin reaches a
// fifo or socket only by its checked name, which no longer reaches it: there
// each fails, the impostors untouched.
func TestSpecialActsOnCheckedNode(t *testing.T) {
	if runtime.GOOS == "darwin" {
		specialActsByName(t)
		return
	}
	root, f := handleTree(t)
	at := func(n string) string { return filepath.Join(root, n) }
	if err := unix.Mkfifo(at("ff"), 0o644); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", at("ss"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ff, err := f.Lookup(f.Root(), "ff")
	if err != nil {
		t.Fatal(err)
	}
	ss, err := f.Lookup(f.Root(), "ss")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"ff", "ss"} {
		if err := os.Rename(at(n), at(n+".moved")); err != nil {
			t.Fatal(err)
		}
	}
	if err := unix.Mkfifo(at("ff"), 0o644); err != nil {
		t.Fatal(err)
	}
	imp, err := net.Listen("unix", at("ss"))
	if err != nil {
		t.Fatal(err)
	}
	defer imp.Close()

	mode, mtime := uint32(0o600), int64(1_000_000_000)*12345
	if err := ff.SetAttr(core.AttrUpdate{Mode: &mode}); err != nil {
		t.Fatal(err)
	}
	if err := ff.SetAttr(core.AttrUpdate{Mtime: &mtime}); err != nil {
		t.Fatal(err)
	}
	moved, err := os.Lstat(at("ff.moved"))
	if err != nil {
		t.Fatal(err)
	}
	impFi, err := os.Lstat(at("ff"))
	if err != nil {
		t.Fatal(err)
	}
	if moved.Mode().Perm() != 0o600 || moved.ModTime().Unix() != 12345 {
		t.Errorf("checked fifo: mode %v mtime %v", moved.Mode().Perm(), moved.ModTime().Unix())
	}
	if impFi.Mode().Perm() != 0o644 || impFi.ModTime().Unix() == 12345 {
		t.Errorf("impostor fifo changed: mode %v mtime %v", impFi.Mode().Perm(), impFi.ModTime().Unix())
	}

	h, err := ff.Open(os.O_RDONLY | HostONonblock)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := h.Stat()
	h.Close()
	if err != nil {
		t.Fatal(err)
	}
	if fi.ID() != ff.ID() {
		t.Errorf("open reached %v, want the checked fifo %v", fi.ID(), ff.ID())
	}

	r, ok := f.(core.SocketFS)
	if !ok {
		t.Fatalf("%T reaches no sockets", f)
	}
	got := make(chan string, 2)
	for name, l := range map[string]net.Listener{"checked": ln, "impostor": imp} {
		go func() {
			if c, err := l.Accept(); err == nil {
				got <- name
				c.Close()
			}
		}()
	}
	err = r.ReachSocket(ss, func(addr string) error {
		c, err := net.Dial("unix", addr)
		if err == nil {
			c.Close()
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if w := <-got; w != "checked" {
		t.Errorf("connect reached the %s socket", w)
	}
}

func specialActsByName(t *testing.T) {
	root, f := handleTree(t)
	at := func(n string) string { return filepath.Join(root, n) }
	if err := unix.Mkfifo(at("ff"), 0o644); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", at("ss"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ff, err := f.Lookup(f.Root(), "ff")
	if err != nil {
		t.Fatal(err)
	}
	ss, err := f.Lookup(f.Root(), "ss")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"ff", "ss"} {
		if err := os.Rename(at(n), at(n+".moved")); err != nil {
			t.Fatal(err)
		}
	}
	if err := unix.Mkfifo(at("ff"), 0o644); err != nil {
		t.Fatal(err)
	}
	imp, err := net.Listen("unix", at("ss"))
	if err != nil {
		t.Fatal(err)
	}
	defer imp.Close()

	mode, mtime := uint32(0o600), int64(1_000_000_000)*12345
	if err := ff.SetAttr(core.AttrUpdate{Mode: &mode}); err == nil {
		t.Error("chmod of a fifo no name reaches succeeded")
	}
	if err := ff.SetAttr(core.AttrUpdate{Mtime: &mtime}); err == nil {
		t.Error("utimes of a fifo no name reaches succeeded")
	}
	impFi, err := os.Lstat(at("ff"))
	if err != nil {
		t.Fatal(err)
	}
	if impFi.Mode().Perm() != 0o644 || impFi.ModTime().Unix() == 12345 {
		t.Errorf("impostor fifo changed: mode %v mtime %v", impFi.Mode().Perm(), impFi.ModTime().Unix())
	}
	if h, err := ff.Open(os.O_RDONLY | HostONonblock); err == nil {
		h.Close()
		t.Error("open of a fifo no name reaches succeeded")
	}

	r, ok := f.(core.SocketFS)
	if !ok {
		t.Fatalf("%T reaches no sockets", f)
	}
	dialed := false
	err = r.ReachSocket(ss, func(string) error {
		dialed = true
		return nil
	})
	if err == nil || dialed {
		t.Errorf("connect to a socket no name reaches: %v, dialed %v", err, dialed)
	}
}
