package bind

import (
	"testing"

	. "github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/memfs"
)

// TestBindLocate finds a held directory below a bind's root after it moved,
// relative to the bind's root, and not once it moved out from under it.
func TestBindLocate(t *testing.T) {
	m := memfs.NewMemFS()
	mk := func(dir Node, name string) Node {
		n, err := m.Create(dir, name, CreateSpec{Kind: Dir, Mode: 0o755})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	sub := mk(m.Root(), "sub")
	a := mk(sub, "a")
	d := mk(a, "d")
	b := Bind(m, sub)
	defer Hold(d)()
	if err := m.Rename(sub, "a", sub, "c"); err != nil {
		t.Fatal(err)
	}
	l := b.(Locator)
	if p, ok := l.Locate(d); !ok || p != "c/d" {
		t.Errorf("Locate after the rename: %q %v, want c/d", p, ok)
	}
	if p, ok := l.Locate(sub); !ok || p != "" {
		t.Errorf("Locate of the bind's root: %q %v", p, ok)
	}
	if err := m.Rename(sub, "c", m.Root(), "out"); err != nil {
		t.Fatal(err)
	}
	if p, ok := l.Locate(d); ok {
		t.Errorf("Locate outside the bind: %q", p)
	}
}
