//go:build linux || darwin

package namespace

import (
	"os"
	"path/filepath"
	"testing"

	. "github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/hostfs"
	"github.com/samyfodil/laboon/filesystems/overlayfs"
)

// TestResolveCacheOverHostCache checks the resolve cache over an overlay of
// host layers: after each create, rename and remove of a file or a
// directory, every path names what is there now, through both caches. The
// layers share one cached host backend, or the upper is laboon's own tree
// as a run composes it.
func TestResolveCacheOverHostCache(t *testing.T) {
	t.Run("shared", func(t *testing.T) { resolveOverHost(t, false) })
	t.Run("owned", func(t *testing.T) { resolveOverHost(t, true) })
}

func resolveOverHost(t *testing.T, owned bool) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	lower, upper := filepath.Join(dir, "lower"), filepath.Join(dir, "upper")
	for _, d := range []string{filepath.Join(lower, "d", "sub"), upper} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(lower, "d", "a"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	h := hostfs.NewHostFS(lower, upper, "")
	up := hostfs.NewHostDirFS(upper, h)
	if owned {
		up = hostfs.NewOwnedDir(upper).HostDirFS
	}
	ofs := overlayfs.OverlayFS(hostfs.NewHostDirFS(lower, h), up)
	ns := NewNamespace(ofs)
	reg := CreateSpec{Kind: Reg, Mode: 0o644}
	dirSpec := CreateSpec{Kind: Dir, Mode: 0o755}

	mustLoc(t, ns, "/d/a", true)
	mustLoc(t, ns, "/d/sub", true)
	wantGone(t, ns, "/d/b")
	wantGone(t, ns, "/d/c")
	d := mustLoc(t, ns, "/d", true).Node
	if _, err := ofs.Create(d, "b", reg); err != nil {
		t.Fatal(err)
	}
	mustLoc(t, ns, "/d/b", true)
	wantGone(t, ns, "/d/c")

	d = mustLoc(t, ns, "/d", true).Node
	if err := ofs.Rename(d, "b", d, "c"); err != nil {
		t.Fatal(err)
	}
	wantGone(t, ns, "/d/b")
	mustLoc(t, ns, "/d/c", true)
	if err := ofs.Remove(mustLoc(t, ns, "/d", true).Node, "c", false); err != nil {
		t.Fatal(err)
	}
	wantGone(t, ns, "/d/c")
	if err := ofs.Remove(mustLoc(t, ns, "/d", true).Node, "a", false); err != nil {
		t.Fatal(err)
	}
	wantGone(t, ns, "/d/a")

	d = mustLoc(t, ns, "/d", true).Node
	m, err := ofs.Create(d, "m", dirSpec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ofs.Create(m, "y", reg); err != nil {
		t.Fatal(err)
	}
	mustLoc(t, ns, "/d/m/y", true)
	wantGone(t, ns, "/d/n/y")
	if err := ofs.Rename(mustLoc(t, ns, "/d", true).Node, "m", mustLoc(t, ns, "/d", true).Node, "n"); err != nil {
		t.Fatal(err)
	}
	wantGone(t, ns, "/d/m/y")
	mustLoc(t, ns, "/d/n/y", true)
	m, err = ofs.Create(mustLoc(t, ns, "/d", true).Node, "m", dirSpec)
	if err != nil {
		t.Fatal(err)
	}
	wantGone(t, ns, "/d/m/y")
	if _, err := ofs.Create(m, "z", reg); err != nil {
		t.Fatal(err)
	}
	mustLoc(t, ns, "/d/m/z", true)
	wantGone(t, ns, "/d/n/z")
	if _, err := os.Lstat(filepath.Join(upper, "d", "m", "z")); err != nil {
		t.Fatalf("a create in the new directory landed elsewhere: %v", err)
	}
}
