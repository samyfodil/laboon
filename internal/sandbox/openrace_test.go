package sandbox

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// An open acts on the object its checks saw: swapping a path component for a
// symlink while it runs neither bypasses DAC (an unprivileged user reads a
// root-only file) nor leaves a chroot or an openat2 RESOLVE_BENEATH scope, and
// a walk through a /proc root, cwd or fd link goes on from the object it names.
func TestOpenSwapRace(t *testing.T) {
	for _, mode := range []string{"dac", "dacdir", "chroot", "beneath", "fdlink", "fdpath", "procroot"} {
		t.Run(mode, func(t *testing.T) {
			root, exe := guestRoot(t, "openrace")
			var out bytes.Buffer
			code, err := Run(context.Background(), exe, Config{Args: []string{exe, mode}, RootFS: HostRoot(root), Stdout: &out, Stderr: &out})
			if err != nil || code != 0 || !strings.Contains(out.String(), "OPENRACE-OK") {
				t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
			}
		})
	}
}
