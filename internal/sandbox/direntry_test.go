package sandbox

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/samyfodil/laboon/filesystems/hostfs"
	"github.com/samyfodil/laboon/filesystems/memfs"
	"github.com/samyfodil/laboon/filesystems/overlayfs"
	"github.com/samyfodil/laboon/filesystems/readonly"
)

// Through glibc's readdir and musl's, every backend lists what is made in it
// with the inode lstat reports, a file's stat agrees with its fstat, and a
// symlink is mode 0777 with its target's length as its size
// (testdata/direntry.c, #170).
func TestDirEntry(t *testing.T) {
	for _, name := range []string{"direntry", "direntry+musl"} {
		t.Run(name, func(t *testing.T) {
			root, prog := guestRoot(t, name)
			var out bytes.Buffer
			code, err := Run(context.Background(), prog, Config{
				Args:   []string{prog, "/disk", "/mem", "/host", "/ovl", "/tmp"},
				RootFS: HostRoot(root),
				Mounts: []Mount{
					{Guest: "/disk", FS: hostfs.NewDiskFS(t.TempDir())},
					{Guest: "/mem", FS: memfs.NewMemFS()},
					{Guest: "/host", FS: hostfs.Dir(t.TempDir())},
					{Guest: "/ovl", FS: overlayfs.OverlayFS(readonly.ReadOnly(memfs.NewMemFS()), hostfs.NewDiskFS(t.TempDir()))},
				},
				Stdout: &out, Stderr: &out,
			})
			if err != nil || code != 0 || !strings.Contains(out.String(), "DIRENTRY-OK") {
				t.Fatalf("exit %d err %v:\n%s", code, err, out.String())
			}
		})
	}
}
