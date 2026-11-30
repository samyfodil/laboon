package sandbox

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// TestMountMove runs testdata/mountmove.c in the image root's writable tree:
// a mount point cannot be renamed, renamed over or removed, and a rename of a
// directory above it carries the mount along, as Linux keeps a mount on its
// directory.
func TestMountMove(t *testing.T) {
	root, prog := guestRoot(t, "mountmove")
	var o bytes.Buffer
	code, err := Run(context.Background(), prog, Config{Args: []string{"mountmove"}, RootFS: HostRoot(root), Stdout: &o, Stderr: &o})
	if err != nil || code != 0 || !strings.Contains(o.String(), "done fails=0") {
		t.Errorf("code=%d err=%v\n%s", code, err, o.String())
	}
}
