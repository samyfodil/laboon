package hostfs

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/samyfodil/laboon/core"
	"golang.org/x/sys/unix"
)

// TestXattrFollowsOutsideRename: attributes of a held file and directory go
// to the objects where a rename made outside laboon moved them.
func TestXattrFollowsOutsideRename(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "o", "p"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "o", "p", "f"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	fs := Dir(root).(*HostDirFS)
	for _, rel := range []string{"o/p", "o/p/f"} {
		n, err := fs.LookupPath(fs.Root(), rel)
		if err != nil {
			t.Fatal(err)
		}
		defer core.Hold(n)()
	}
	p, _ := fs.LookupPath(fs.Root(), "o/p")
	f, _ := fs.LookupPath(fs.Root(), "o/p/f")
	if err := os.Rename(filepath.Join(root, "o"), filepath.Join(root, "q")); err != nil {
		t.Fatal(err)
	}
	for rel, n := range map[string]core.Node{"q/p": p, "q/p/f": f} {
		x := n.(*HostNode)
		if err := x.Setxattr("user.k", []byte(rel), 0); err != nil {
			t.Fatalf("%s: set after an outside rename: %v", rel, err)
		}
		b := make([]byte, 64)
		m, err := unix.Getxattr(filepath.Join(root, rel), "user.k", b)
		if err != nil || string(b[:m]) != rel {
			t.Fatalf("%s: host sees %q, %v", rel, b[:max(m, 0)], err)
		}
		if v, err := x.Getxattr("user.k"); err != nil || string(v) != rel {
			t.Fatalf("%s: get after an outside rename: %q %v", rel, v, err)
		}
		if err := x.Removexattr("user.k"); err != nil {
			t.Fatalf("%s: remove after an outside rename: %v", rel, err)
		}
	}
}
