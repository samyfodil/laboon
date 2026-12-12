package hostfs

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/internal/namespace"
)

// A symlink the host made in a shared directory is one to the guest, as in a
// Linux bind: it is listed and read as a symlink with its target, and the
// guest follows it within the namespace, never on the host.
func TestHostMadeLinks(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "d", "g"), []byte("below"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{"lf": "f", "ld": "d"} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	fs := Dir(dir)
	ents, err := fs.ReadDir(fs.Root())
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]core.Kind{}
	for _, e := range ents {
		kinds[e.Name] = e.Kind
	}
	ns := namespace.NewNamespace(fs)
	for name, target := range map[string]string{"lf": "f", "ld": "d"} {
		if kinds[name] != core.Symlink {
			t.Errorf("%s listed as %v, want a symlink", name, kinds[name])
		}
		l, err := ns.Resolve("/"+name, false)
		if err != nil {
			t.Fatalf("lstat %s: %v", name, err)
		}
		if a, err := l.Node.Stat(); err != nil || a.Kind != core.Symlink || a.Size != int64(len(target)) {
			t.Errorf("%s: %+v %v, want a symlink of size %d", name, a, err, len(target))
		}
		if got, err := l.Node.Readlink(); err != nil || got != target {
			t.Errorf("readlink %s = %q, %v; want %q", name, got, err, target)
		}
	}
	for p, kind := range map[string]core.Kind{"/lf": core.Reg, "/ld": core.Dir, "/ld/g": core.Reg} {
		l, err := ns.Resolve(p, true)
		if err != nil {
			t.Fatalf("resolve %s: %v", p, err)
		}
		if l.Node.Kind() != kind {
			t.Errorf("%s resolves to %v, want %v", p, l.Node.Kind(), kind)
		}
	}
}
