package hostfs

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/internal/namespace"
)

// RootfsDir over an image unpacked for NTFS reads its <root>.lcmeta: a
// placeholder is the symlink it stands for, which the guest walks through,
// and a file has the mode and owner the image gave it.
func TestRootfsDirReadsRootMeta(t *testing.T) {
	root := filepath.Join(t.TempDir(), "rootfs")
	if err := os.MkdirAll(filepath.Join(root, "usr", "lib64"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "usr", "lib64", "ld.so"), []byte("ld"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "lib64"), []byte("usr/lib64"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "f"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	meta := Entry{Mode: 0o120777, Path: "lib64"}.String() + "\n" + Entry{Mode: 0o100600, Uid: 5, Gid: 6, Path: "f"}.String() + "\n"
	if err := os.WriteFile(root+MetaSuffix, []byte(meta), 0o644); err != nil {
		t.Fatal(err)
	}
	ns := namespace.NewNamespace(RootfsDir(root))
	l, err := ns.Resolve("/lib64", false)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := l.Node.Readlink(); l.Node.Kind() != core.Symlink || err != nil || got != "usr/lib64" {
		t.Errorf("/lib64: %v %q %v, want a symlink to usr/lib64", l.Node.Kind(), got, err)
	}
	if l, err := ns.Resolve("/lib64/ld.so", true); err != nil || l.Node.Kind() != core.Reg {
		t.Errorf("/lib64/ld.so through the placeholder: %v", err)
	}
	l, err = ns.Resolve("/f", false)
	if err != nil {
		t.Fatal(err)
	}
	if a, err := l.Node.Stat(); err != nil || a.Mode&0o7777 != 0o600 || a.Uid != 5 || a.Gid != 6 {
		t.Errorf("/f: %o %d:%d %v, want 600 5:6", a.Mode&0o7777, a.Uid, a.Gid, err)
	}
}
