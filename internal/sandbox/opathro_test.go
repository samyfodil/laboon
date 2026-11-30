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

// A file under a read-only bind stays unwritable when the guest reopens an
// O_PATH descriptor of it through /proc/self/fd.
func TestOPathReadOnly(t *testing.T) {
	root, exe := guestRoot(t, "opathro")
	for _, n := range []string{"lower1", "lower2", "lower3"} {
		if err := os.WriteFile(filepath.Join(root, n), []byte("original"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	host := t.TempDir()
	if err := os.WriteFile(filepath.Join(host, "f"), []byte("original"), 0o644); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(filepath.Join(host, "f"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	var out bytes.Buffer
	code, err := Run(ctx, exe, Config{
		Args:   []string{exe},
		RootFS: HostRoot(root),
		Mounts: []Mount{{Guest: "/ro", FS: readonly.ReadOnly(hostfs.Dir(host))}},
		Stdout: &out, Stderr: &out,
	})
	if b, err := os.ReadFile(filepath.Join(host, "f")); err != nil || string(b) != "original" {
		t.Errorf("host file under the read-only mount = %q err=%v", b, err)
	}
	if fi, err := os.Stat(filepath.Join(host, "f")); err != nil || fi.Mode() != before.Mode() || !fi.ModTime().Equal(before.ModTime()) {
		t.Errorf("host file under the read-only mount: mode %v mtime %v err=%v", fi.Mode(), fi.ModTime(), err)
	}
	for _, n := range []string{"lower1", "lower2", "lower3"} {
		if b, err := os.ReadFile(filepath.Join(root, n)); err != nil || string(b) != "original" {
			t.Errorf("lower-layer %s = %q err=%v", n, b, err)
		}
	}
	if err != nil || code != 0 || !strings.Contains(out.String(), "OPATH-RO-OK") {
		t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
	}
}
