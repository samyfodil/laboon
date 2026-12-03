package hostfs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/samyfodil/laboon/core"
)

// TestOpenActsOnCheckedNode opens nodes after another object took their
// names: the open opens the node's own object, or, where the backend reaches
// it only by its name, finds the name reaches another object and fails
// ErrStale for the caller to look it up again; a truncating open leaves that
// object whole.
func TestOpenActsOnCheckedNode(t *testing.T) {
	dir := realDir(t)
	f := NewHostDirFS(dir, NewRawHostFS(dir))
	for _, name := range []string{"dev", "reg"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("old"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dev, err := f.Lookup(f.Root(), "dev")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := f.Lookup(f.Root(), "reg")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"dev", "reg"} {
		imp := filepath.Join(dir, name+".new")
		if err := os.WriteFile(imp, []byte("impostor"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(imp, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		n     core.Node
		flags int
	}{{dev, os.O_RDONLY}, {reg, os.O_WRONLY | os.O_TRUNC}} {
		h, err := c.n.Open(c.flags)
		if err == nil {
			// A backend that reaches the object by its identity opens the
			// object the lookup found, as Linux does.
			if !sameNode(t, h, c.n) {
				t.Error("opened the object that took the name of the node checked")
			}
			h.Close()
		} else if !errors.Is(err, core.ErrStale) {
			t.Errorf("open after the name was taken: %v, want the node's object or ErrStale", err)
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, "reg")); err != nil || string(b) != "impostor" {
		t.Errorf("the object that took the name: %q %v", b, err)
	}
	// Looked up again, the name opens the object that has it now.
	n, err := f.Lookup(f.Root(), "reg")
	if err != nil {
		t.Fatal(err)
	}
	h, err := n.Open(os.O_RDONLY)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	b := make([]byte, 16)
	if m, _ := h.ReadAt(b, 0); string(b[:m]) != "impostor" {
		t.Errorf("reopened name reads %q", b[:m])
	}
}

func sameNode(t *testing.T, h core.File, n core.Node) bool {
	t.Helper()
	fi, err := h.Stat()
	if err != nil {
		t.Fatal(err)
	}
	return fi.ID() == n.ID()
}
