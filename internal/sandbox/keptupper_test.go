package sandbox

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/samyfodil/laboon/core"
)

// A kept upper carries the guest owners and modes of its files from one run
// to the next, as an overlayfs upper's own inodes do: a second run over it
// reads them back, and its close keeps them for the files it did not touch.
func TestKeptUpperMetaAcrossRuns(t *testing.T) {
	root, upper := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "f"), []byte("lower"), 0o644); err != nil {
		t.Fatal(err)
	}
	setOwner := func(p string, uid uint32) {
		fs, err := newDfs(HostRoot(root), upper, nil, nil, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		loc, err := fs.ns.Resolve(p, false)
		if err != nil {
			t.Fatal(err)
		}
		gid := uid
		if err := loc.Node.SetAttr(core.AttrUpdate{Uid: &uid, Gid: &gid}); err != nil {
			t.Fatal(err)
		}
		fs.close()
	}
	owner := func(p string) uint32 {
		fs, err := newDfs(HostRoot(root), upper, nil, nil, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer fs.close()
		loc, err := fs.ns.Resolve(p, false)
		if err != nil {
			t.Fatal(err)
		}
		a, err := loc.Node.Stat()
		if err != nil {
			t.Fatal(err)
		}
		return a.Uid
	}
	setOwner("/f", 1000)
	if got := owner("/f"); got != 1000 {
		t.Fatalf("the second run reads /f owned by %d, want 1000", got)
	}
	if err := os.WriteFile(filepath.Join(root, "g"), []byte("lower"), 0o644); err != nil {
		t.Fatal(err)
	}
	setOwner("/g", 2000)
	if got := owner("/f"); got != 1000 {
		t.Errorf("a run that changed only /g lost /f's owner: %d, want 1000", got)
	}
	if got := owner("/g"); got != 2000 {
		t.Errorf("/g owned by %d, want 2000", got)
	}
}
