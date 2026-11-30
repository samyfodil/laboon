package overlayfs

import (
	"testing"

	. "github.com/samyfodil/laboon/core"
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
