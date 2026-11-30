package sandbox

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/hostfs"
	"github.com/samyfodil/laboon/filesystems/memfs"
	"github.com/samyfodil/laboon/filesystems/readonly"
)

// fchmod, futimens, fstatfs and fsetxattr through a descriptor act on the open
// object on a host bind, the overlay root and a tmpfs, for a directory, a file,
// an O_TMPFILE and a memfd, and fail with EROFS through a read-only host bind
// and a read-only in-memory mount.
func TestFdAttr(t *testing.T) {
	root, exe := guestRoot(t, "fdattr")
	w, ro := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(ro, "f"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(filepath.Join(ro, "f"))
	if err != nil {
		t.Fatal(err)
	}
	mem := memfs.NewMemFS()
	if _, err := mem.(core.WriteFileSystem).WriteFile(mem.Root(), "f", core.CreateSpec{Kind: core.Reg, Mode: 0o644}, []byte("x")); err != nil {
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
			{Guest: "/rom", FS: readonly.ReadOnly(mem)},
		},
		Stdout: &out, Stderr: &out,
	})
	if err != nil || code != 0 || !strings.Contains(out.String(), "FDATTR-OK") {
		t.Errorf("code=%d err=%v out=%q", code, err, out.String())
	}
	fi, err := os.Stat(filepath.Join(ro, "f"))
	if err != nil || fi.Mode() != before.Mode() || !fi.ModTime().Equal(before.ModTime()) {
		t.Errorf("read-only file changed: %v %v", fi.Mode(), err)
	}
}

// A directory descriptor follows its directory across a rename, and on the
// overlay root it sees the directory's copy-up whichever handle made it.
func TestFdDirMoved(t *testing.T) {
	root, exe := guestRoot(t, "fddirmove")
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	var out bytes.Buffer
	code, err := Run(ctx, exe, Config{
		Args:   []string{exe},
		RootFS: HostRoot(root),
		Mounts: []Mount{{Guest: "/w", FS: hostfs.Dir(t.TempDir())}, {Guest: "/m", FS: memfs.NewMemFS()}},
		Stdout: &out, Stderr: &out,
	})
	if err != nil || code != 0 || !strings.Contains(out.String(), "FDDIRMOVE-OK") {
		t.Errorf("code=%d err=%v out=%q", code, err, out.String())
	}
}

func TestFileOps(t *testing.T) {
	root, exe := guestRoot(t, "fileops")
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	var out bytes.Buffer
	code, err := Run(ctx, exe, Config{
		Args:   []string{exe},
		RootFS: HostRoot(root),
		Mounts: []Mount{{Guest: "/w", FS: hostfs.Dir(t.TempDir())}},
		Stdout: &out, Stderr: &out,
	})
	if err != nil || code != 0 || !strings.Contains(out.String(), "FILEOPS-OK") {
		t.Errorf("code=%d err=%v out=%q", code, err, out.String())
	}
}
