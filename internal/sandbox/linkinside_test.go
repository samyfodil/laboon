package sandbox

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samyfodil/laboon/filesystems/hostfs"
)

// TestLinkStaysInside runs symlinks made in a shared host directory through
// the guest's calls, and a host symlink in a directory the guest moves up,
// and proves that on the host none leads anywhere: each is a file (Windows)
// or a symlink whose target is a single name in its own directory.
func TestLinkStaysInside(t *testing.T) {
	root, exe := guestRoot(t, "linkinside")
	host := t.TempDir()
	if err := os.MkdirAll(filepath.Join(host, "hm", "s"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.FromSlash("../../x"), filepath.Join(host, "hm", "s", "l")); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	code, err := Run(context.Background(), exe, Config{
		Args:   []string{exe, "/bind", "hostlinks"},
		RootFS: HostRoot(root),
		Mounts: []Mount{{Guest: "/bind", FS: hostfs.Dir(host)}},
		Stdout: &out,
		Stderr: &out,
	})
	if err != nil || code != 0 || !strings.Contains(out.String(), "ALL OK") {
		t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
	}
	for _, name := range []string{"evil", "l2", "l3", "sub/up", "hs/l"} {
		p := filepath.Join(host, name)
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().IsRegular() {
			continue // Windows keeps the guest's links as files
		}
		if h, err := os.Readlink(p); err != nil || strings.ContainsAny(h, `/\`) {
			t.Errorf("host readlink %s = %q, %v; want one name", name, h, err)
		}
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("host follows %s: %v; want no such file", name, err)
		}
	}
}
