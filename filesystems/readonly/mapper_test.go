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

// A file opened through a read-only mount lends its host object for a read
// mapping only, and refuses a writable one with EACCES as Linux does.
func TestReadOnlyMapper(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	fsys := readonly.ReadOnly(hostfs.Dir(dir))
	n, err := fsys.Lookup(fsys.Root(), "f")
	if err != nil {
		t.Fatal(err)
	}
	f, err := n.Open(os.O_RDONLY)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m, ok := f.(core.Mapper)
	if !ok {
		t.Fatalf("%T is not a core.Mapper", f)
	}
	called := false
	if err := m.WithMapping(true, func(core.MapObject) error { called = true; return nil }); !errors.Is(err, syscall.EACCES) || called {
		t.Errorf("writable mapping: err=%v called=%v, want EACCES", err, called)
	}
	if err := m.WithMapping(false, func(core.MapObject) error { called = true; return nil }); err != nil || !called {
		t.Errorf("read mapping: err=%v called=%v", err, called)
	}
	if _, ok := f.(core.Allocator); ok {
		t.Errorf("%T offers Allocator through a read-only mount", f)
	}
	if _, ok := f.(core.AppendSetter); ok {
		t.Errorf("%T offers AppendSetter through a read-only mount", f)
	}
}
