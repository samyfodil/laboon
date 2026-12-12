//go:build linux || darwin

package hostfs

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/samyfodil/laboon/core"
)

// pathOnly hides a host backend's handles, so a HostDirFS over it goes by
// paths.
type pathOnly struct{ HostFS }

// A backend whose root is named through a symlinked directory, as macOS's
// /var and /tmp are, reaches the root: the root's own path resolves as a
// bind's source does. A symlink put at the root's path after the backend was
// made is not followed, though the root was never opened before.
func TestRootThroughSymlinkedPath(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.MkdirAll(filepath.Join(real, "root"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(real, "root", "f"), []byte("in"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "link", "root")
	f := NewHostDirFS(root, pathOnly{NewRawHostFS(root)})
	r := f.Root()
	if r == nil {
		t.Fatal("no root through a symlinked path")
	}
	if _, err := f.Lookup(r, "f"); err != nil {
		t.Fatalf("lookup under a root through a symlinked path: %v", err)
	}

	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("host"), 0o644); err != nil {
		t.Fatal(err)
	}
	swapped := filepath.Join(real, "swapped")
	if err := os.Mkdir(swapped, 0o755); err != nil {
		t.Fatal(err)
	}
	g := NewHostDirFS(swapped, pathOnly{NewRawHostFS(swapped)})
	if err := os.Remove(swapped); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, swapped); err != nil {
		t.Fatal(err)
	}
	if gr := g.Root(); gr != nil {
		if n, err := g.Lookup(gr, "secret"); err == nil {
			a, _ := n.Stat()
			t.Fatalf("a symlink swapped in at the root was followed: %+v", core.Attr{Kind: a.Kind, Size: a.Size})
		}
	}
}
