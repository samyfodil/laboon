//go:build linux || darwin

package hostfs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/internal/namespace"
)

// TestMovedHostLinkStaysInside proves the guest cannot lead host code out of
// a shared directory by moving the host's own relative symlinks closer to
// its root, alone, inside a directory, or by a hard link: each such link is
// folded first and keeps its target for the guest. Moves that do not climb,
// and absolute links, leave the host's links as they are.
func TestMovedHostLinkStaysInside(t *testing.T) {
	dir := t.TempDir()
	mk := func(p string) {
		if err := os.MkdirAll(filepath.Join(dir, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ln := func(tgt, p string) {
		if err := os.Symlink(tgt, filepath.Join(dir, p)); err != nil {
			t.Fatal(err)
		}
	}
	mk("a/b/c")
	mk("deep/er")
	ln("../../x", "a/b/l")
	ln("../../x", "a/b/hl")
	ln("../../../x", "a/b/c/l")
	ln("/etc", "a/b/abs")
	ln("x", "l2")

	fs := Dir(dir)
	ns := namespace.NewNamespace(fs)
	node := func(p string) core.Node {
		l, err := ns.Resolve(p, false)
		if err != nil {
			t.Fatalf("resolve %s: %v", p, err)
		}
		return l.Node
	}
	root, ab, deep := node("/"), node("/a/b"), node("/deep/er")
	for _, m := range []struct {
		from core.Node
		name string
		to   core.Node
	}{{ab, "l", root}, {ab, "c", root}, {ab, "abs", root}, {root, "l2", deep}} {
		if err := fs.Rename(m.from, m.name, m.to, m.name); err != nil {
			t.Fatalf("rename %s: %v", m.name, err)
		}
	}
	if _, err := fs.Link(root, "hl", node("/a/b/hl")); err != nil {
		t.Fatalf("link: %v", err)
	}

	for _, c := range []struct {
		p, guest string
		folded   bool
	}{
		{"l", "../../x", true},
		{"c/l", "../../../x", true},
		{"hl", "../../x", true},
		{"a/b/hl", "../../x", true},
		{"abs", "/etc", false},
		{"deep/er/l2", "x", false},
	} {
		h, err := os.Readlink(filepath.Join(dir, c.p))
		if err != nil {
			t.Fatal(err)
		}
		if got := !strings.Contains(h, "/") && h != c.guest; got != c.folded {
			t.Errorf("host %s holds %q; folded=%v, want %v", c.p, h, got, c.folded)
		}
		for _, fs := range []core.FileSystem{fs, Dir(dir)} {
			l, err := namespace.NewNamespace(fs).Resolve("/"+c.p, false)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := l.Node.Readlink(); err != nil || got != c.guest {
				t.Errorf("guest readlink %s = %q, %v; want %q", c.p, got, err, c.guest)
			}
		}
	}
	ents, err := fs.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name, core.TmpfilePrefix) {
			t.Errorf("fold left %s behind", e.Name)
		}
	}
	if es, _ := os.ReadDir(dir); len(es) != 6 {
		t.Errorf("host root holds %d names, want 6 (a deep l c abs hl)", len(es))
	}
}
