//go:build linux || darwin

package hostfs

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/samyfodil/laboon/core"
)

func ownedFiles(t *testing.T, n int) (OwnedDir, core.Node, string) {
	t.Helper()
	up, err := filepath.EvalSymlinks(t.TempDir()) // the host walk refuses symlinks, as macOS's /var
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(up, "d")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := range n {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprint("f", i)), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	o := NewOwnedDir(up)
	d, err := o.Lookup(o.Root(), "d")
	if err != nil {
		t.Fatal(err)
	}
	return o, d, dir
}

// TestOwnedDirStatPinsNothing checks the names of a tree only laboon changes
// that are looked up and stated keep no descriptor, and stay what they were.
func TestOwnedDirStatPinsNothing(t *testing.T) {
	const n = 64
	o, d, _ := ownedFiles(t, n)
	var before int
	nodes := make([]core.Node, n)
	for i := range n {
		if i == 1 {
			before = handles.open() // the directory is pinned once a name in it is looked up
		}
		c, err := o.Lookup(d, fmt.Sprint("f", i))
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			a, err := c.Stat()
			if err != nil || a.Kind != core.Reg || a.Size != 1 {
				t.Fatalf("f%d: %+v %v", i, a, err)
			}
		}
		nodes[i] = c
	}
	if got := handles.open() - before; got != 0 {
		t.Fatalf("%d names looked up and stated pinned %d descriptors", n-1, got)
	}
	f, err := nodes[0].Open(os.O_RDONLY)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if a, err := nodes[0].Stat(); err != nil || a.Size != 1 {
		t.Fatalf("stat after an open: %+v %v", a, err)
	}
}

// TestOwnedDirUnpinnedGone checks an unpinned name laboon removed, or that
// reaches another object once the tree was touched, never reaches that
// object through the node that looked it up, while a fresh lookup does.
func TestOwnedDirUnpinnedGone(t *testing.T) {
	o, d, dir := ownedFiles(t, 2)
	n0, err := o.Lookup(d, "f0")
	if err != nil {
		t.Fatal(err)
	}
	n1, err := o.Lookup(d, "f1")
	if err != nil {
		t.Fatal(err)
	}
	if err := o.Remove(d, "f0", false); err != nil {
		t.Fatal(err)
	}
	if _, err := n0.Stat(); err == nil {
		t.Fatal("a removed name's node still stats")
	}
	if _, err := n0.Open(os.O_RDONLY); err == nil {
		t.Fatal("a removed name's node still opens")
	}

	tmp := filepath.Join(dir, "tmp")
	if err := os.WriteFile(tmp, []byte("yy"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, "f1")); err != nil {
		t.Fatal(err)
	}
	o.Touch()
	if a, err := n1.Stat(); err == nil && a.Size != 1 {
		t.Fatalf("the node of a replaced name stats the new object: %+v", a)
	}
	if f, err := n1.Open(os.O_RDONLY); err == nil {
		f.Close()
		t.Fatal("the node of a replaced name opens the new object")
	}
	c, err := o.Lookup(d, "f1")
	if err != nil {
		t.Fatal(err)
	}
	if a, err := c.Stat(); err != nil || a.Size != 2 {
		t.Fatalf("a fresh lookup of the replaced name: %+v %v", a, err)
	}
}
