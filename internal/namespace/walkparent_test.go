package namespace

import (
	"errors"
	"testing"

	. "github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/memfs"
)

// TestWalkParent checks that a Parent walk reports the directory it looked the
// final name up in, for a name that exists, one that is missing, and one below
// a held directory renamed since.
func TestWalkParent(t *testing.T) {
	m := memfs.NewMemFS()
	ns := NewNamespace(m)
	root := m.Root()
	a, err := m.Create(root, "a", CreateSpec{Kind: Dir, Mode: 0o755})
	if err != nil {
		t.Fatal(err)
	}
	f, err := m.Create(a, "f", CreateSpec{Kind: Reg, Mode: 0o644})
	if err != nil {
		t.Fatal(err)
	}
	held := Loc{FS: m, Node: a, Path: "/a"}
	for _, w := range []Walk{{Parent: true}, {Parent: true, From: held}} {
		p := "/a/"
		if w.From.Node != nil {
			p = ""
		}
		loc, err := w.Loc(ns, p+"f")
		if err != nil || loc.Node == nil || loc.Node.ID() != f.ID() || loc.Dir == nil || loc.Dir.ID() != a.ID() {
			t.Fatalf("%q: %+v %v", p+"f", loc, err)
		}
		loc, err = w.Loc(ns, p+"g")
		if err != nil || loc.Node != nil || loc.Dir == nil || loc.Dir.ID() != a.ID() || loc.Path != "/a/g" {
			t.Fatalf("%q: %+v %v", p+"g", loc, err)
		}
		if _, err := w.Loc(ns, p+"f/x"); !errors.Is(err, ErrNotDir) {
			t.Fatalf("%q: %v, want ErrNotDir", p+"f/x", err)
		}
	}
	if err := m.Rename(root, "a", root, "b"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Create(root, "a", CreateSpec{Kind: Dir, Mode: 0o755}); err != nil {
		t.Fatal(err)
	}
	loc, err := Walk{Parent: true, From: held}.Loc(ns, "f")
	if err != nil || loc.Node == nil || loc.Node.ID() != f.ID() || loc.Dir.ID() != a.ID() {
		t.Fatalf("f from the renamed directory: %+v %v", loc, err)
	}
}
