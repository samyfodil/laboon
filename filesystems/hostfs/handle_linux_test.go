package hostfs

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/samyfodil/laboon/core"
)

// TestFileNodeOpensLookedUpObject checks that a regular file's node opens,
// links and changes the file its lookup found after another is renamed onto
// its name.
func TestFileNodeOpensLookedUpObject(t *testing.T) {
	root, f := handleTree(t)
	mustWrite(t, filepath.Join(root, "f"), "first")
	n, err := f.Lookup(f.Root(), "f")
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(root, "g"), "second")
	if err := os.Rename(filepath.Join(root, "g"), filepath.Join(root, "f")); err != nil {
		t.Fatal(err)
	}
	h, err := n.Open(os.O_RDONLY)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(h.(io.Reader))
	h.Close()
	if err != nil || string(b) != "first" {
		t.Fatalf("open read %q, %v", b, err)
	}
	// The looked-up file lost its last name to the rename, and Linux refuses a
	// new name for an unlinked file.
	if _, err := f.Link(f.Root(), "kept", n); err == nil || exists(filepath.Join(root, "kept")) {
		t.Fatalf("link of the unlinked file: %v", err)
	}
	mode := uint32(0o600)
	if err := n.SetAttr(core.AttrUpdate{Mode: &mode}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(root, "f")); fi.Mode().Perm() == 0o600 {
		t.Fatal("chmod reached the file renamed onto the name")
	}
}

// TestRemoveUnpinsObject checks that removing a name closes the idle handles
// of the object it named, so a removed file's storage is freed as on Linux
// once nothing uses it.
func TestRemoveUnpinsObject(t *testing.T) {
	root, f := handleTree(t)
	mustWrite(t, filepath.Join(root, "gone"), "x")
	mustWrite(t, filepath.Join(root, "over"), "y")
	mustWrite(t, filepath.Join(root, "src"), "z")
	for _, name := range []string{"gone", "over"} {
		if _, err := f.Lookup(f.Root(), name); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Remove(f.Root(), "gone", false); err != nil {
		t.Fatal(err)
	}
	if err := f.Rename(f.Root(), "src", f.Root(), "over"); err != nil {
		t.Fatal(err)
	}
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		l, _ := os.Readlink(filepath.Join("/proc/self/fd", e.Name()))
		if l == filepath.Join(root, "gone")+" (deleted)" || l == filepath.Join(root, "over")+" (deleted)" {
			t.Fatalf("a descriptor still pins the removed %s", l)
		}
	}
}
