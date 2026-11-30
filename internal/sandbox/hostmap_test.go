package sandbox

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/samyfodil/laboon/filesystems/hostfs"
	"github.com/samyfodil/laboon/filesystems/readonly"
)

// A host-backed file is mapped from the backend's own object: a shared mapping
// is coherent with reads and writes and reaches the host file, a private one
// never does. Its holes, fallocate, fsync and fcntl O_APPEND act on the host
// file, and a read-only mount refuses a shared writable mapping.
func TestHostMap(t *testing.T) {
	root, exe := guestRoot(t, "hostmap")
	w, ro := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(w, "f"), bytes.Repeat([]byte("A"), 8192), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ro, "f"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	var out bytes.Buffer
	code, err := Run(ctx, exe, Config{
		Args:   []string{exe},
		RootFS: HostRoot(root),
		Mounts: []Mount{
			{Guest: "/w", FS: hostfs.Dir(w)},
			{Guest: "/ro", FS: readonly.ReadOnly(hostfs.Dir(ro))},
		},
		Stdout: &out, Stderr: &out,
	})
	if err != nil || code != 0 || !strings.Contains(out.String(), "HOSTMAP-OK") {
		t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
	}
	b, err := os.ReadFile(filepath.Join(w, "f"))
	if err != nil || len(b) != 8192 || b[1] != 'M' || b[2] != 'A' || b[4096] != 'W' {
		t.Errorf("host file after the guest: err=%v %q", err, b[:4])
	}
	if b, err := os.ReadFile(filepath.Join(ro, "f")); err != nil || string(b) != "x" {
		t.Errorf("read-only file changed: %q %v", b, err)
	}
}
