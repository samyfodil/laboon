package namespace

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	. "github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/hostfs"
	"github.com/samyfodil/laboon/filesystems/memfs"
)

// TestWalkHeldCached walks from a held directory of a versioned filesystem
// whose answers are cached, before and after the directory trades places
// with a sibling and is renamed: the walk answers from the held directory each time.
func TestWalkHeldCached(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"a", "b"} {
		if err := os.MkdirAll(filepath.Join(dir, "top", d), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "top", d, "f"), []byte(d), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ofs := hostfs.NewOwnedDir(dir)
	ns := NewNamespace(ofs)
	held, err := ns.Resolve("/top/a", true)
	if err != nil {
		t.Fatal(err)
	}
	defer Hold(held.Node)()
	want, err := ns.Resolve("/top/a/f", false)
	if err != nil {
		t.Fatal(err)
	}
	rename := func(from, to string) {
		t.Helper()
		top, err := ns.Resolve("/top", true)
		if err != nil {
			t.Fatal(err)
		}
		if err := ofs.Rename(top.Node, from, top.Node, to); err != nil {
			t.Fatal(err)
		}
	}
	check := func(when string) {
		t.Helper()
		for range 2 {
			loc, err := Walk{Start: held}.Loc(ns, "f")
			if err != nil || loc.Node == nil || loc.Node.ID() != want.Node.ID() {
				t.Fatalf("%s: f = %+v %v, want the held directory's", when, loc, err)
			}
		}
	}
	check("in place")
	for _, r := range [][2]string{{"a", "x"}, {"b", "a"}, {"x", "b"}} {
		rename(r[0], r[1])
	}
	check("after exchange")
	rename("b", "c")
	check("after rename")
}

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
	for _, w := range []Walk{{Parent: true}, {Parent: true, Start: held}} {
		p := "/a/"
		if w.Start.Node != nil {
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
	loc, err := Walk{Parent: true, Start: held}.Loc(ns, "f")
	if err != nil || loc.Node == nil || loc.Node.ID() != f.ID() || loc.Dir.ID() != a.ID() {
		t.Fatalf("f from the renamed directory: %+v %v", loc, err)
	}
}
