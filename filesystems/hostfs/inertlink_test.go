//go:build linux || darwin

package hostfs

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/internal/namespace"
)

// TestDirLinkStaysInside proves a symlink the guest makes in a shared host
// directory cannot lead host code anywhere: on the host its target is one
// name in its own directory, while the guest, in this run and the next, sees
// the symlink, readlink, the dirent type and resolution. A symlink the host
// made reads as it is.
func TestDirLinkStaysInside(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink("hosttarget", filepath.Join(dir, "hostlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "file"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	fs := Dir(dir)
	ns := namespace.NewNamespace(fs)
	root, err := ns.Resolve("/", true)
	if err != nil {
		t.Fatal(err)
	}
	for name, tgt := range map[string]string{"evil": "/etc", "up": "../../..", "rel": "file"} {
		if _, err := root.FS.Create(root.Node, name, core.CreateSpec{Kind: core.Symlink, Target: tgt}); err != nil {
			t.Fatalf("symlink %s: %v", name, err)
		}
		h, err := os.Readlink(filepath.Join(dir, name))
		if err != nil || strings.Contains(h, "/") {
			t.Fatalf("host readlink %s = %q, %v; want one name", name, h, err)
		}
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("host follows %s: %v; want no such file", name, err)
		}
	}
	for _, fs := range []core.FileSystem{fs, Dir(dir)} {
		ns := namespace.NewNamespace(fs)
		for name, tgt := range map[string]string{"evil": "/etc", "up": "../../..", "rel": "file", "hostlink": "hosttarget"} {
			l, err := ns.Resolve("/"+name, false)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := l.Node.Readlink(); err != nil || got != tgt {
				t.Errorf("readlink %s = %q, %v; want %q", name, got, err, tgt)
			}
			a, err := l.Node.Stat()
			if err != nil || a.Kind != core.Symlink || a.Target != tgt || a.Mode != 0o777 || a.Size != int64(len(tgt)) {
				t.Errorf("stat %s = %v %q %o %d, %v; want symlink %q", name, a.Kind, a.Target, a.Mode, a.Size, err, tgt)
			}
		}
		if l, err := ns.Resolve("/rel", true); err != nil || l.Node.Kind() != core.Reg {
			t.Errorf("rel resolves to %v, %v; want the file", l, err)
		}
		root, err := ns.Resolve("/", true)
		if err != nil {
			t.Fatal(err)
		}
		ents, err := root.FS.ReadDir(root.Node)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range ents {
			want := core.Symlink
			if e.Name == "file" {
				want = core.Reg
			}
			if e.Kind != want {
				t.Errorf("dirent %s kind %v; want %v", e.Name, e.Kind, want)
			}
		}
		if !slices.ContainsFunc(ents, func(e core.Dirent) bool { return e.Name == "evil" }) {
			t.Errorf("evil not listed: %v", ents)
		}
	}
}

func TestLinkTargetFold(t *testing.T) {
	for _, tgt := range []string{"/etc", "../../..", "a", "", "%2F", "a%b/c%", "lc-link:x", "lc-link:%2F", "/"} {
		h, err := hostTarget(tgt)
		if err != nil || strings.Contains(h, "/") {
			t.Errorf("hostTarget(%q) = %q, %v", tgt, h, err)
		}
		if got := guestTarget(h); got != tgt {
			t.Errorf("guestTarget(hostTarget(%q)) = %q", tgt, got)
		}
	}
	for _, h := range []string{"plain", "../x", "lc-link:a/b", "lc-link:%zz", "/abs"} {
		if got := guestTarget(h); got != h {
			t.Errorf("guestTarget(%q) = %q; want it as it is", h, got)
		}
	}
}
