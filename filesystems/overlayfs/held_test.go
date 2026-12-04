package overlayfs

import (
	"testing"

	. "github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/hostfs"
	"github.com/samyfodil/laboon/filesystems/memfs"
)

// TestOverlayHeldDirFollowsRename makes a name in a held directory after
// renames through the overlay moved it: the name lands in that directory,
// not in whatever took its old path.
func TestOverlayHeldDirFollowsRename(t *testing.T) {
	f := OverlayFS(memfs.NewMemFS(), memfs.NewMemFS())
	root := f.Root()
	for _, d := range []string{"a", "b"} {
		if _, err := f.Create(root, d, CreateSpec{Kind: Dir, Mode: 0o755}); err != nil {
			t.Fatal(err)
		}
	}
	a, err := f.Lookup(root, "a")
	if err != nil {
		t.Fatal(err)
	}
	defer Hold(a)()
	for _, r := range [][2]string{{"a", "c"}, {"b", "a"}, {"c", "b"}} {
		if err := f.Rename(root, r[0], root, r[1]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.Create(a, "x", CreateSpec{Kind: Reg, Mode: 0o644}); err != nil {
		t.Fatal(err)
	}
	for d, want := range map[string]bool{"a": false, "b": true} {
		dn, err := f.Lookup(f.Root(), d)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Lookup(dn, "x"); (err == nil) != want {
			t.Errorf("%s/x present=%v, want %v", d, err == nil, want)
		}
	}
	if p := a.(*overlayNode).path(); p != "b" {
		t.Errorf("held path %q, want b", p)
	}
}

// pathHost hides a host filesystem's handles, so its nodes go by their paths
// as a Windows host's do.
type pathHost struct{ hostfs.HostFS }

// TestOverlayHeldFollowsRenamePathBound stats a held FIFO (which a host layer
// keeps no descriptor of) after a copy-up and a rename through the overlay, on
// a top layer whose nodes go by their paths: the held node reaches it at its
// new name.
func TestOverlayHeldFollowsRenamePathBound(t *testing.T) {
	dir := t.TempDir()
	lower := memfs.NewMemFS()
	if _, err := lower.Create(lower.Root(), "f", CreateSpec{Kind: Fifo, Mode: 0o640}); err != nil {
		t.Fatal(err)
	}
	f := OverlayFS(lower, hostfs.NewHostDirFS(dir, pathHost{hostfs.NewRawHostFS(dir)}))
	root := f.Root()
	n, err := f.Lookup(root, "f")
	if err != nil {
		t.Fatal(err)
	}
	defer Hold(n)()
	mode := uint32(0o604)
	if err := n.SetAttr(AttrUpdate{Mode: &mode}); err != nil {
		t.Fatal(err)
	}
	if !IsPathBound(n) {
		t.Fatal("the copied-up node does not go by its path")
	}
	if err := f.Rename(root, "f", root, "g"); err != nil {
		t.Fatal(err)
	}
	a, err := n.Stat()
	if err != nil || a.Mode&0o7777 != 0o604 {
		t.Fatalf("held node after rename: mode %o, %v", a.Mode&0o7777, err)
	}
}

// TestOverlayHeldDirSurvivesFailedRename renames a directory onto a held,
// non-empty one: the rename fails, and the held directory still reaches its
// names.
func TestOverlayHeldDirSurvivesFailedRename(t *testing.T) {
	f := OverlayFS(memfs.NewMemFS(), memfs.NewMemFS())
	root := f.Root()
	for _, d := range []string{"a", "b"} {
		if _, err := f.Create(root, d, CreateSpec{Kind: Dir, Mode: 0o755}); err != nil {
			t.Fatal(err)
		}
	}
	b, err := f.Lookup(root, "b")
	if err != nil {
		t.Fatal(err)
	}
	defer Hold(b)()
	if _, err := f.Create(b, "y", CreateSpec{Kind: Reg, Mode: 0o644}); err != nil {
		t.Fatal(err)
	}
	if err := f.Rename(root, "a", root, "b"); err == nil {
		t.Fatal("rename onto a non-empty directory succeeded")
	}
	if _, err := f.Lookup(b, "y"); err != nil {
		t.Fatalf("held b/y after the failed rename: %v", err)
	}
}

// TestOverlayHeldDirCopyUpRace lists and stats a held lower directory while
// another goroutine creates in it through a fresh lookup, which copies it up
// and hands the copy to the held node.
func TestOverlayHeldDirCopyUpRace(t *testing.T) {
	for range 50 {
		lower := memfs.NewMemFS()
		if _, err := lower.Create(lower.Root(), "d", CreateSpec{Kind: Dir, Mode: 0o755}); err != nil {
			t.Fatal(err)
		}
		f := OverlayFS(lower, memfs.NewMemFS())
		d, err := f.Lookup(f.Root(), "d")
		if err != nil {
			t.Fatal(err)
		}
		rel := Hold(d)
		done := make(chan error)
		go func() {
			d2, err := f.Lookup(f.Root(), "d")
			if err == nil {
				_, err = f.Create(d2, "x", CreateSpec{Kind: Reg, Mode: 0o644})
			}
			done <- err
		}()
		for i := 0; i < 100; i++ {
			if _, err := f.ReadDir(d); err != nil {
				t.Fatal(err)
			}
			if _, err := d.Stat(); err != nil {
				t.Fatal(err)
			}
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		ents, err := f.ReadDir(d)
		if err != nil || len(ents) != 1 || ents[0].Name != "x" {
			t.Fatalf("held dir lists %v, %v", ents, err)
		}
		rel()
	}
}

// xmem is an in-memory filesystem that exchanges two names by three renames.
type xmem struct{ FileSystem }

func (x xmem) RenameExchange(fromDir Node, from string, toDir Node, to string) error {
	if err := x.Rename(fromDir, from, fromDir, ".x"); err != nil {
		return err
	}
	if err := x.Rename(toDir, to, fromDir, from); err != nil {
		return err
	}
	return x.Rename(fromDir, ".x", toDir, to)
}

// TestOverlayHeldIndexedByPath renames and exchanges directories with held
// nodes below them and elsewhere: each held node follows its object, a
// rename finds only the held nodes at or below the names it moves, and the
// index is empty once every hold is released.
func TestOverlayHeldIndexedByPath(t *testing.T) {
	f := OverlayFS(memfs.NewMemFS(), xmem{memfs.NewMemFS()}).(*overlay)
	root := f.Root()
	mk := func(dir Node, name string, k Kind) Node {
		t.Helper()
		n, err := f.Create(dir, name, CreateSpec{Kind: k, Mode: 0o755})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	var rels []func()
	held := map[string]Node{}
	for _, d := range []string{"a", "b", "other"} {
		dn := mk(root, d, Dir)
		sub := mk(dn, "s", Dir)
		file := mk(sub, "f", Reg)
		held[d], held[d+"/s/f"] = dn, file
		rels = append(rels, Hold(dn), Follow(file), Follow(file))
	}
	if got := len(f.heldAt.under("a", nil)); got != 3 {
		t.Errorf("held at or below a: %d, want 3", got)
	}
	if err := f.Rename(root, "a", held["other"], "a2"); err != nil {
		t.Fatal(err)
	}
	if err := f.RenameExchange(root, "b", held["other"], "a2"); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"a": "b", "a/s/f": "b/s/f",
		"b": "other/a2", "b/s/f": "other/a2/s/f",
		"other": "other", "other/s/f": "other/s/f",
	}
	for k, n := range held {
		if p := n.(*overlayNode).path(); p != want[k] {
			t.Errorf("%s: held path %q, want %q", k, p, want[k])
		}
	}
	for p, n := range map[string]int{"b": 3, "other": 6, "other/a2": 3, "other/s/f": 2} {
		hs := f.heldAt.under(p, nil)
		if len(hs) != n {
			t.Errorf("held at or below %s: %d, want %d", p, len(hs), n)
		}
		for _, h := range hs {
			if _, ok := under(h.n.path(), p, p); !ok {
				t.Errorf("held at or below %s: %s", p, h.n.path())
			}
		}
	}
	for _, r := range rels {
		r()
	}
	if len(f.heldAt.kids) != 0 || len(f.heldAt.hs) != 0 || len(f.held) != 0 {
		t.Errorf("held left after every release: %d %d %d", len(f.heldAt.kids), len(f.heldAt.hs), len(f.held))
	}
}
