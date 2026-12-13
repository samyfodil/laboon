//go:build windows

package hostfs

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/internal/namespace"
)

// TestRootfsDirImageMeta proves RootfsDir over an unpacked image reads the
// <root>.lcmeta beside it, as a run's root does: a symlink's placeholder is
// the symlink, and each entry's mode and owner are the file's.
func TestRootfsDirImageMeta(t *testing.T) {
	root := filepath.Join(t.TempDir(), "root")
	for name, b := range map[string]string{"bin/busybox": "\x7fELF", "bin/sh": "/bin/busybox", "etc/shadow": ""} {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	meta := "40755 bin\n104750,0,10 bin/busybox\n120777 bin/sh\n100640,0,42 etc/shadow\n"
	if err := os.WriteFile(root+MetaSuffix, []byte(meta), 0o644); err != nil {
		t.Fatal(err)
	}
	ns := namespace.NewNamespace(RootfsDir(root))
	for _, w := range []struct {
		p      string
		kind   core.Kind
		mode   uint32
		gid    uint32
		target string
		follow bool
	}{
		{p: "/bin/sh", kind: core.Symlink, mode: 0o777, target: "/bin/busybox"},
		{p: "/bin/sh", kind: core.Reg, mode: 0o4750, gid: 10, follow: true},
		{p: "/bin/busybox", kind: core.Reg, mode: 0o4750, gid: 10},
		{p: "/etc/shadow", kind: core.Reg, mode: 0o640, gid: 42},
	} {
		loc, err := ns.Resolve(w.p, w.follow)
		if err != nil {
			t.Errorf("%s: %v", w.p, err)
			continue
		}
		a, err := loc.Node.Stat()
		if err != nil {
			t.Errorf("%s: %v", w.p, err)
			continue
		}
		if a.Kind != w.kind || a.Mode != w.mode || a.Uid != 0 || a.Gid != w.gid || a.Target != w.target {
			t.Errorf("%s (follow %v) = kind %v mode %o owner %d:%d target %q; want kind %v mode %o owner 0:%d target %q",
				w.p, w.follow, a.Kind, a.Mode, a.Uid, a.Gid, a.Target, w.kind, w.mode, w.gid, w.target)
		}
	}
}
