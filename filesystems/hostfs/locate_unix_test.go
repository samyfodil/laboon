//go:build darwin || linux

package hostfs

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/samyfodil/laboon/core"
)

// TestLocateFollowsOutsideRename: a held directory is found where a rename
// made outside laboon moved it, and is lost once it is removed.
func TestLocateFollowsOutsideRename(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "o", "p"), 0o755); err != nil {
		t.Fatal(err)
	}
	f := Dir(root).(*HostDirFS)
	o, err := f.Lookup(f.Root(), "o")
	if err != nil {
		t.Fatal(err)
	}
	p, err := f.Lookup(o, "p")
	if err != nil {
		t.Fatal(err)
	}
	defer core.Hold(p)()
	if rel, ok := f.Locate(p); !ok || rel != "o/p" {
		t.Fatalf("Locate before = %q %v", rel, ok)
	}
	if err := os.Rename(filepath.Join(root, "o"), filepath.Join(root, "q")); err != nil {
		t.Fatal(err)
	}
	if rel, ok := f.Locate(p); !ok || rel != "q/p" {
		t.Fatalf("Locate after an outside rename = %q %v", rel, ok)
	}
	if rel, ok := f.Locate(f.Root()); !ok || rel != "" {
		t.Fatalf("Locate of the root = %q %v", rel, ok)
	}
	if err := os.Remove(filepath.Join(root, "q", "p")); err != nil {
		t.Fatal(err)
	}
	if rel, ok := f.Locate(p); ok {
		t.Fatalf("Locate of a removed directory = %q", rel)
	}
}
