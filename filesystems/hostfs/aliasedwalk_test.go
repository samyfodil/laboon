//go:build darwin || linux || windows

package hostfs

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/overlayfs"
	"github.com/samyfodil/laboon/internal/namespace"
)

// foldFS is a host whose names below root match regardless of case, as a
// case-insensitive darwin or Windows directory's do, for a host whose own
// names do not.
type foldFS struct {
	HostFS
	root string
}

func (f foldFS) fold(p string) string {
	if rel, ok := strings.CutPrefix(p, f.root); ok {
		return f.root + strings.ToLower(rel)
	}
	return p
}

func (f foldFS) hOpen(p string, flag int, perm os.FileMode) (*os.File, error) {
	return f.HostFS.hOpen(f.fold(p), flag, perm)
}
func (f foldFS) hLstat(p string) (os.FileInfo, error) { return f.HostFS.hLstat(f.fold(p)) }
func (f foldFS) hLstatBeneath(p string) (os.FileInfo, error) {
	if b, ok := f.HostFS.(beneathStater); ok {
		return b.hLstatBeneath(f.fold(p))
	}
	return nil, syscall.ENOSYS
}
func (f foldFS) hReadlink(p string) (string, error)       { return f.HostFS.hReadlink(f.fold(p)) }
func (f foldFS) hMkdir(p string, perm uint32) error       { return f.HostFS.hMkdir(f.fold(p), perm) }
func (f foldFS) hSymlink(target, p string) error          { return f.HostFS.hSymlink(target, f.fold(p)) }
func (f foldFS) hMkfifo(p string, perm uint32) error      { return f.HostFS.hMkfifo(f.fold(p), perm) }
func (f foldFS) hMksock(p string, perm uint32) error      { return f.HostFS.hMksock(f.fold(p), perm) }
func (f foldFS) hUnlink(p string, dir bool) error         { return f.HostFS.hUnlink(f.fold(p), dir) }
func (f foldFS) hChmod(p string, mode uint32) error       { return f.HostFS.hChmod(f.fold(p), mode) }
func (f foldFS) hTruncate(p string, n int64) error        { return f.HostFS.hTruncate(f.fold(p), n) }
func (f foldFS) hStatfs(dir string) (core.StatFS, error)  { return f.HostFS.hStatfs(f.fold(dir)) }
func (f foldFS) hReadDir(p string) ([]os.FileInfo, error) { return f.HostFS.hReadDir(f.fold(p)) }
func (f foldFS) hLink(from, to string) error              { return f.HostFS.hLink(f.fold(from), f.fold(to)) }
func (f foldFS) hClone(from, to string, perm uint32) error {
	return f.HostFS.hClone(f.fold(from), f.fold(to), perm)
}
func (f foldFS) hUtimes(p string, a, m syscall.Timespec) error {
	return f.HostFS.hUtimes(f.fold(p), a, m)
}
func (f foldFS) hRename(from, to string, exchange bool) error {
	return f.HostFS.hRename(f.fold(from), f.fold(to), exchange)
}

// aliasedDir is a run-private tree, as a tmpfs is, whose host reaches each of
// its directories by every spelling of its name's case: the host's own when it
// does, else one that folds case.
func aliasedDir(t *testing.T) OwnedDir {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir()) // the host walk refuses symlinks, as macOS's /var
	if err != nil {
		t.Fatal(err)
	}
	var h HostFS = NewRawHostFS(root)
	if err := os.Mkdir(filepath.Join(root, "Probe"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(root, "probe")); err != nil {
		h = foldFS{HostFS: h, root: root}
	}
	d := NewHostDirFS(root, h)
	d.SetConfine(true)
	d.SetMeta(core.NewMetaStore())
	d.gens = &dirGens{exact: false}
	return OwnedDir{d}
}

// TestOwnedDirWalkAliasedName checks a cached walk through an owned tree, as a
// tmpfs is, sees a change made through another spelling of a directory's name,
// whether the tree is the namespace's root or mounted over an overlay.
func TestOwnedDirWalkAliasedName(t *testing.T) {
	for _, mounted := range []bool{true, false} {
		d := aliasedDir(t)
		dirN, err := d.Create(d.Root(), "Dir", core.CreateSpec{Kind: core.Dir, Mode: 0o755})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Create(dirN, "F", core.CreateSpec{Kind: core.Reg, Mode: 0o644}); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Lookup(d.Root(), "dir"); err != nil {
			t.Fatalf("the tree does not reach Dir as dir: %v", err)
		}
		ns, at := namespace.NewNamespace(d), "/"
		if mounted {
			lower, upper := t.TempDir(), t.TempDir()
			ns, at = namespace.NewNamespace(overlayfs.OverlayFS(
				NewHostDirFS(lower, NewHostFS(lower, upper, "")),
				NewHostDirFS(upper, NewHostFS(lower, upper, "")))), "/m/"
			ns.MountShadow("/m", d)
		}
		resolve := func(p string) namespace.Loc {
			t.Helper()
			loc, err := ns.Resolve(p, false)
			if err != nil {
				t.Fatalf("resolve %s: %v", p, err)
			}
			return loc
		}
		resolve(at + "Dir/F")
		if _, err := ns.Resolve(at+"Dir/G", false); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("resolve %sDir/G: %v, want not-exist", at, err)
		}
		dir := resolve(at + "dir")
		if err := dir.FS.Remove(dir.Node, "F", false); err != nil {
			t.Fatal(err)
		}
		if _, err := ns.Resolve(at+"Dir/F", false); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("resolve %sDir/F after its removal: %v, want not-exist", at, err)
		}
		if _, err := dir.FS.Create(dir.Node, "G", core.CreateSpec{Kind: core.Reg, Mode: 0o644}); err != nil {
			t.Fatal(err)
		}
		resolve(at + "Dir/G")
	}
}
