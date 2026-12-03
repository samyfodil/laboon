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
