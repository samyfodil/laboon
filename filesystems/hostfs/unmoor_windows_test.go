package hostfs

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/internal/namespace"
)

// TestMovedHostLinkStaysInside proves a directory the guest moves closer to
// the root of a shared directory carries no NTFS symlink host code would
// follow out of it: each relative one inside is folded into a symlink the
// guest keeps, with its target, while one the move does not climb stays the
// host's.
func TestMovedHostLinkStaysInside(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, `a\b\c`), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, `d\e`), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(`..\..\..\x`, filepath.Join(dir, `a\b\c\l`)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(`..\x`, filepath.Join(dir, `d\e\l`)); err != nil {
		t.Fatal(err)
	}
	fs := Dir(dir)
	ns := namespace.NewNamespace(fs)
	node := func(p string) core.Node {
		l, err := ns.Resolve(p, false)
		if err != nil {
			t.Fatalf("resolve %s: %v", p, err)
		}
		return l.Node
	}
	if err := fs.Rename(node("/a/b"), "c", node("/"), "c"); err != nil {
		t.Fatal(err)
	}
	if err := fs.Rename(node("/d"), "e", node("/a"), "e"); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(filepath.Join(dir, `c\l`))
	if err != nil || fi.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("host c\\l = %v, %v; want no host symlink", fi, err)
	}
	for _, fs := range []core.FileSystem{fs, Dir(dir)} {
		l, err := namespace.NewNamespace(fs).Resolve("/c/l", false)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := l.Node.Readlink(); err != nil || got != "../../../x" {
			t.Errorf("guest readlink c/l = %q, %v", got, err)
		}
	}
	if fi, err := os.Lstat(filepath.Join(dir, `a\e\l`)); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("host a\\e\\l = %v, %v; want the host's symlink kept", fi, err)
	}
}

// A junction the host made reads as a symlink to its absolute host path,
// which the guest resolves within the namespace and so never reaches.
func TestHostJunctionIsLink(t *testing.T) {
	dir, out := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(out, "secret"), []byte("host"), 0o644); err != nil {
		t.Fatal(err)
	}
	if b, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(dir, "j"), out).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v %s", err, b)
	}
	ns := namespace.NewNamespace(Dir(dir))
	l, err := ns.Resolve("/j", false)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := l.Node.Readlink(); err != nil || got != filepath.ToSlash(out) {
		t.Errorf("readlink j = %q, %v; want %q", got, err, filepath.ToSlash(out))
	}
	if _, err := ns.Resolve("/j/secret", true); err == nil {
		t.Error("the junction's host target was reached")
	}
}
