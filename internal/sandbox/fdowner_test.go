package sandbox

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/samyfodil/laboon/filesystems/hostfs"
	"github.com/samyfodil/laboon/filesystems/memfs"
	"github.com/samyfodil/laboon/filesystems/overlayfs"
	"github.com/samyfodil/laboon/filesystems/readonly"
)

// A user other than root changes the mode and group of its own file and
// directory through their descriptors on a DiskFS: one mounted, one the top of
// a union mounted, and the top of a composed root.
func TestFdOwnerDiskFS(t *testing.T) {
	root, exe := guestRoot(t, "fdowner")
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	var out bytes.Buffer
	code, err := Run(ctx, exe, Config{
		Args:   []string{exe, "/", "/d", "/o"},
		RootFS: overlayfs.OverlayFS(readonly.ReadOnly(hostfs.NewDirFS(root)), hostfs.NewDiskFS(t.TempDir())),
		Mounts: []Mount{
			{Guest: "/d", FS: hostfs.NewDiskFS(t.TempDir())},
			{Guest: "/o", FS: overlayfs.OverlayFS(memfs.NewMemFS(), hostfs.NewDiskFS(t.TempDir()))},
		},
		Stdout: &out, Stderr: &out,
	})
	if err != nil || code != 0 || !strings.Contains(out.String(), "FDOWNER-OK") {
		t.Errorf("code=%d err=%v out=%q", code, err, out.String())
	}
}
