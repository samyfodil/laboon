package sandbox

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/harden"
	"github.com/samyfodil/laboon/filesystems/hostfs"
	"github.com/samyfodil/laboon/filesystems/memfs"
	"github.com/samyfodil/laboon/filesystems/overlayfs"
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
		fs, err := newDfs(HostRoot(root), upper, 0, nil, nil, t.TempDir())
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
		fs, err := newDfs(HostRoot(root), upper, 0, nil, nil, t.TempDir())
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

// A run whose root is a union the embedder composed over a DiskFS top leaves
// that top's sidecar holding what the guest changed, so a DiskFS over the same
// directory reads the guest owners back.
func TestEmbedderUnionPersistsTop(t *testing.T) {
	lower := memfs.NewMemFS()
	if _, err := lower.Create(lower.Root(), "f", core.CreateSpec{Kind: core.Reg, Mode: 0o644}); err != nil {
		t.Fatal(err)
	}
	upper := t.TempDir()
	fs, err := newDfs(overlayfs.OverlayFS(lower, hostfs.NewDiskFS(upper)), "", 0, nil, nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	loc, err := fs.ns.Resolve("/f", false)
	if err != nil {
		t.Fatal(err)
	}
	uid, gid := uint32(1000), uint32(1001)
	if err := loc.Node.SetAttr(core.AttrUpdate{Uid: &uid, Gid: &gid}); err != nil {
		t.Fatal(err)
	}
	fs.close()
	d := hostfs.NewDiskFS(upper)
	n, err := d.Lookup(d.Root(), "f")
	if err != nil {
		t.Fatal(err)
	}
	if a, err := n.Stat(); err != nil || a.Uid != 1000 || a.Gid != 1001 {
		t.Errorf("the kept top reads f as %d:%d %v, want 1000:1001", a.Uid, a.Gid, err)
	}
}

// A kept upper's sidecar never outlives the files it describes: a name the
// guest deleted and made again reads as the new file's, not the deleted one's
// owner.
func TestKeptUpperSidecarNotStale(t *testing.T) {
	root, upper := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "f"), []byte("lower"), 0o644); err != nil {
		t.Fatal(err)
	}
	run := func(op func(fs *dfs)) {
		fs, err := newDfs(HostRoot(root), upper, 0, nil, nil, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		op(fs)
		fs.close()
	}
	resolve := func(fs *dfs, p string) core.Node {
		loc, err := fs.ns.Resolve(p, false)
		if err != nil {
			t.Fatal(err)
		}
		return loc.Node
	}
	run(func(fs *dfs) {
		uid := uint32(1000)
		if err := resolve(fs, "/f").SetAttr(core.AttrUpdate{Uid: &uid, Gid: &uid}); err != nil {
			t.Fatal(err)
		}
	})
	run(func(fs *dfs) {
		if err := fs.overlay.Remove(resolve(fs, "/"), "f", false); err != nil {
			t.Fatal(err)
		}
	})
	run(func(fs *dfs) {
		if _, err := fs.overlay.Create(resolve(fs, "/"), "f", core.CreateSpec{Kind: core.Reg, Mode: 0o644}); err != nil {
			t.Fatal(err)
		}
	})
	run(func(fs *dfs) {
		a, err := resolve(fs, "/f").Stat()
		if err != nil {
			t.Fatal(err)
		}
		if a.Uid != 0 || a.Gid != 0 {
			t.Errorf("the remade /f reads owned by %d:%d, the deleted file's owner", a.Uid, a.Gid)
		}
	})
}

// A DiskFS the embedder mounts below the root, hardened, keeps what the guest
// changed in it past the run: the run persists the caller's mounts as it ends.
func TestMountedDiskFSPersists(t *testing.T) {
	root := memfs.NewMemFS()
	if _, err := root.Create(root.Root(), "data", core.CreateSpec{Kind: core.Dir, Mode: 0o755}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	fs, err := newDfs(root, "", 0, nil, nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fs.ensureBinds([]Mount{{Guest: "/data", FS: harden.HardenFS(hostfs.NewDiskFS(dir), harden.WithNoDevice())}})
	loc, err := fs.ns.Resolve("/data/f", false)
	if err != nil {
		t.Fatal(err)
	}
	uid := uint32(1234)
	if err := loc.Node.SetAttr(core.AttrUpdate{Uid: &uid, Gid: &uid}); err != nil {
		t.Fatal(err)
	}
	fs.close()
	d := hostfs.NewDiskFS(dir)
	n, err := d.Lookup(d.Root(), "f")
	if err != nil {
		t.Fatal(err)
	}
	if a, err := n.Stat(); err != nil || a.Uid != 1234 {
		t.Errorf("the mounted DiskFS reads f as uid %d %v, want 1234", a.Uid, err)
	}
}
