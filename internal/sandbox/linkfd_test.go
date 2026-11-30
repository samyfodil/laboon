package sandbox

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// TestLinkProcFd runs testdata/linkfd.c in the image root's writable tree:
// linkat of /proc/self/fd/N links the open object after a rename, and
// refuses one whose name is gone, also when another file took the name.
func TestLinkProcFd(t *testing.T) {
	root, prog := guestRoot(t, "linkfd")
	var o bytes.Buffer
	code, err := Run(context.Background(), prog, Config{Args: []string{"linkfd", "/tmp"}, RootFS: HostRoot(root), Stdout: &o, Stderr: &o})
	if err != nil || code != 0 || !strings.Contains(o.String(), "done fails=0") {
		t.Errorf("code=%d err=%v\n%s", code, err, o.String())
	}
}
