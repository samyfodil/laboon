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

// TestWalkUpFromRemoved walks ".." from a held directory that was removed:
// it goes to the directory the removed one was last in, wherever that moved
// since, as Linux follows a removed dentry's d_parent, and from one whose
// parent was removed too, ".." is that parent and "../.." its own parent.
func TestWalkUpFromRemoved(t *testing.T) {
	m := memfs.NewMemFS()
	ns := NewNamespace(m)
	mk := func(d string) Node {
		loc, err := ns.Resolve(parent(d), true)
		if err != nil {
			t.Fatal(err)
		}
		n, err := m.Create(loc.Node, d[len(parent(d))+1:], CreateSpec{Kind: Dir, Mode: 0o755})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	rm := func(d string) {
		loc, err := ns.Resolve(parent(d), true)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Remove(loc.Node, d[len(parent(d))+1:], true); err != nil {
			t.Fatal(err)
		}
	}
	p := mk("/p")
	c := mk("/p/c")
	rm("/p/c")
	root := m.Root()
	if err := m.Rename(root, "p", root, "q"); err != nil {
		t.Fatal(err)
	}
	mk("/p")
	w := Walk{Start: Loc{FS: m, Node: c, Path: "/p/c"}}
	if loc, err := w.Loc(ns, ".."); err != nil || loc.Node.ID() != p.ID() || loc.Path != "/q" {
		t.Fatalf(".. of a removed dir whose parent moved = %+v %v", loc, err)
	}
	if loc, err := w.Loc(ns, "../c"); err != nil || loc.Node != nil || loc.Path != "/q/c" {
		t.Fatalf("../c of a removed dir whose parent moved = %+v %v", loc, err)
	}

	mk("/q/m")
	n := mk("/q/m/n")
	mn := mk("/q/m/n/x")
	rm("/q/m/n/x")
	rm("/q/m/n")
	mm := mk("/q/m/n")
	w = Walk{Start: Loc{FS: m, Node: mn, Path: "/q/m/n/x"}}
	if loc, err := w.Loc(ns, ".."); err != nil || loc.Node.ID() != n.ID() || loc.Node.ID() == mm.ID() {
		t.Fatalf(".. into a removed parent = %+v %v", loc, err)
	}
	if _, err := w.Loc(ns, "../y"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a name below a removed parent: %v", err)
	}
	if loc, err := w.Loc(ns, "../.."); err != nil || loc.Path != "/q/m" {
		t.Fatalf("../.. past a removed parent = %+v %v", loc, err)
	}
}
