//go:build darwin || linux

package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestNofileCap checks that a guest cannot raise RLIMIT_NOFILE to the
// supervisor's own limit, whose descriptors back every guest descriptor, and
// that it starts with a hard limit below it.
func TestNofileCap(t *testing.T) {
	var host unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &host); err != nil {
		t.Fatal(err)
	}
	root, exe := guestRoot(t, "nofilecap")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var out bytes.Buffer
	code, err := Run(ctx, exe, Config{Args: []string{exe, fmt.Sprint(host.Cur)}, RootFS: HostRoot(root), Stdout: &out, Stderr: &out})
	s := out.String()
	if err != nil || code != 0 {
		t.Fatalf("code=%d err=%v out=%q", code, err, s)
	}
	var cur, max uint64
	if _, err := fmt.Sscanf(s, "start cur=%d max=%d", &cur, &max); err != nil || max > uint64(host.Cur)/2 {
		t.Errorf("guest starts with NOFILE max %d (%v), want at most half the supervisor's %d", max, err, host.Cur)
	}
	if !strings.Contains(s, "raise rc=-1 errno=Operation not permitted") {
		t.Errorf("raising NOFILE to the supervisor's limit %d should be EPERM: %q", host.Cur, s)
	}
}
