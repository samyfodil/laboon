//go:build darwin || linux

package sandbox

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/samyfodil/laboon/filesystems/hostfs"
	"github.com/samyfodil/laboon/filesystems/readonly"
)

// A host FIFO under a read-only mount is read and written through its stream,
// while a regular file beside it refuses a write open with EROFS.
func TestReadOnlyMountFifo(t *testing.T) {
	root, exe := guestRoot(t, "rofifo")
	host := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(host, "p"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(host, "f"), []byte("x"), 0o666); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	var out bytes.Buffer
	code, err := Run(ctx, exe, Config{
		Args:   []string{exe, "/ro/p", "/ro/f"},
		RootFS: HostRoot(root),
		Mounts: []Mount{{Guest: "/ro", FS: readonly.ReadOnly(hostfs.Dir(host))}},
		Stdout: &out, Stderr: &out,
	})
	if err != nil || code != 0 || !strings.Contains(out.String(), "ROFIFO-OK") {
		t.Errorf("code=%d err=%v out=%q", code, err, out.String())
	}
}
