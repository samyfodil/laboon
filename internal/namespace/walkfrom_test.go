package namespace

import (
	"errors"
	"io/fs"
	"testing"

	. "github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/memfs"
)

// TestWalkFromHeld walks relative paths from a held directory: the walk
// begins at the object, wherever it moved, and a removed one resolves only
// itself and its parent.
func TestWalkFromHeld(t *testing.T) {
	m := memfs.NewMemFS()
	ns := NewNamespace(m)
	for _, d := range []string{"/a", "/b", "/a/in"} {
		loc, err := ns.Resolve(parent(d), true)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.Create(loc.Node, d[len(parent(d))+1:], CreateSpec{Kind: Dir, Mode: 0o755}); err != nil {
			t.Fatal(err)
		}
	}
	held, err := ns.Resolve("/a", true)
	if err != nil {
		t.Fatal(err)
	}
	held.Path = "/a"
	root := m.Root()
	for _, r := range [][2]string{{"a", "c"}, {"b", "a"}, {"c", "b"}} {
		if err := m.Rename(root, r[0], root, r[1]); err != nil {
			t.Fatal(err)
		}
	}
	w := Walk{Start: held}
	loc, err := w.Loc(ns, "in")
	if err != nil || loc.Node == nil {
		t.Fatalf("in from held after exchange: %v %v", loc, err)
	}
	loc, err = w.Loc(ns, "new")
	if err != nil || loc.Node != nil || loc.Dir == nil || loc.Dir.ID() != held.Node.ID() {
		t.Fatalf("missing name's directory: %+v %v", loc, err)
	}
	if loc, err = w.Loc(ns, "."); err != nil || loc.Node.ID() != held.Node.ID() {
		t.Fatalf(". = %+v %v", loc, err)
	}

	bloc, err := ns.Resolve("/b", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Remove(bloc.Node, "in", true); err != nil {
		t.Fatal(err)
	}
	if err := m.Remove(root, "b", true); err != nil {
		t.Fatal(err)
	}
	held.Path = "/b"
	w = Walk{Start: held}
	if loc, err = w.Loc(ns, "./."); err != nil || loc.Node.ID() != held.Node.ID() {
		t.Fatalf("./. of removed = %+v %v", loc, err)
	}
	if _, err = w.Loc(ns, "x"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("x below removed: %v", err)
	}
	if loc, err = w.Loc(ns, "../a"); err != nil || loc.Node == nil || loc.Path != "/a" {
		t.Fatalf("../a from removed = %+v %v", loc, err)
	}
}
