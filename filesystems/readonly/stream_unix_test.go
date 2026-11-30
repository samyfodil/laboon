//go:build darwin || linux

package readonly_test

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/hostfs"
	"github.com/samyfodil/laboon/filesystems/readonly"
)

// A host FIFO opened through a read-only mount hands out its stream, a
// descriptor of the same open end; a regular file has none.
func TestReadOnlyFifoStream(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "p"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	fsys := readonly.ReadOnly(hostfs.Dir(dir))
	open := func(name string, flags int) core.File {
		n, err := fsys.Lookup(fsys.Root(), name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := n.Open(flags)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	p := open("p", os.O_RDWR|syscall.O_NONBLOCK)
	s, ok := p.(core.FifoStreamer)
	if !ok {
		t.Fatalf("%T is not a core.FifoStreamer", p)
	}
	w, err := s.Stream()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err := w.Write([]byte("ab")); err != nil {
		t.Fatal(err)
	}
	r, err := s.Stream()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	b := make([]byte, 4)
	if n, err := r.Read(b); err != nil || string(b[:n]) != "ab" {
		t.Errorf("read %q, %v; want ab", b[:n], err)
	}
	f := open("f", os.O_RDONLY)
	if s, ok := f.(core.FifoStreamer); ok {
		if g, err := s.Stream(); !errors.Is(err, errors.ErrUnsupported) {
			if g != nil {
				g.Close()
			}
			t.Errorf("regular file Stream: %v, want ErrUnsupported", err)
		}
	}
}
