package sandbox

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/samyfodil/laboon/filesystems/hostfs"
	"github.com/samyfodil/laboon/filesystems/memfs"
)

// TestFdLinkJumps runs testdata/fdjump.c in the image root's writable layer,
// in a host bind and in an in-memory mount: /proc/self/fd/N of a regular file
// reopens the open file itself after it is renamed, replaced or unlinked.
func TestFdLinkJumps(t *testing.T) {
	runInMounts(t, "fdjump")
}

// TestDotDotFromRemoved runs testdata/dotdotheld.c in the same three places:
// ".." from a removed working directory, O_PATH descriptor or opened
// directory goes to the directory it was last in, wherever that is now.
func TestDotDotFromRemoved(t *testing.T) {
	runInMounts(t, "dotdotheld")
}

// runInMounts runs the guest name below /tmp, a host bind at /bind and an
// in-memory mount at /mem, and wants it to report no failed check.
func runInMounts(t *testing.T, name string) {
	for _, dir := range []string{"/tmp", "/bind", "/mem"} {
		root, prog := guestRoot(t, name)
		cfg := Config{
			Args:   []string{name, dir},
			RootFS: HostRoot(root),
			Mounts: []Mount{{Guest: "/bind", FS: hostfs.Dir(t.TempDir())}, {Guest: "/mem", FS: memfs.NewMemFS()}},
		}
		var o bytes.Buffer
		cfg.Stdout, cfg.Stderr = &o, &o
		code, err := Run(context.Background(), prog, cfg)
		if err != nil || code != 0 || !strings.Contains(o.String(), "done fails=0") {
			t.Errorf("%s: code=%d err=%v\n%s", dir, code, err, o.String())
		}
	}
}
