package sandbox

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/samyfodil/laboon/filesystems/hostfs"
	"github.com/samyfodil/laboon/filesystems/memfs"
)

// TestCwdIdentity runs testdata/cwdident.c in the image root's writable
// layer, in a host bind and in an in-memory mount: the working directory
// moves with a rename above it, and once removed it resolves no name, even
// after a new directory takes its path, while ".." still leaves it.
func TestCwdIdentity(t *testing.T) {
	for _, dir := range []string{"/tmp", "/bind", "/mem"} {
		root, prog := guestRoot(t, "cwdident")
		cfg := Config{
			Args:   []string{"cwdident", dir},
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

// TestFifoIdentity runs testdata/fifoident.c in the image root's writable
// layer and in a host bind: a FIFO open meets the FIFO object through any of
// its names, and never the FIFO that later takes one of them.
func TestFifoIdentity(t *testing.T) {
	for _, dir := range []string{"/tmp", "/bind"} {
		root, prog := guestRoot(t, "fifoident")
		cfg := Config{
			Args:   []string{"fifoident", dir},
			RootFS: HostRoot(root),
			Mounts: []Mount{{Guest: "/bind", FS: hostfs.Dir(t.TempDir())}},
		}
		var o bytes.Buffer
		cfg.Stdout, cfg.Stderr = &o, &o
		code, err := Run(context.Background(), prog, cfg)
		if err != nil || code != 0 || !strings.Contains(o.String(), "done fails=0") {
			t.Errorf("%s: code=%d err=%v\n%s", dir, code, err, o.String())
		}
	}
}
