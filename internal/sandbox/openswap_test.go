package sandbox

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/samyfodil/laboon/filesystems/hostfs"
)

// TestOpenWhileReplaced runs testdata/openswap.c in the image root's writable
// layer and in a host bind: opens of a name another process keeps replacing
// by rename all succeed, as on Linux, also where the backend reaches a file
// by its name and its open finds the name given to another file since the
// lookup.
func TestOpenWhileReplaced(t *testing.T) {
	for _, dir := range []string{"/tmp", "/bind"} {
		root, prog := guestRoot(t, "openswap")
		cfg := Config{
			Args:   []string{"openswap", dir},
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
