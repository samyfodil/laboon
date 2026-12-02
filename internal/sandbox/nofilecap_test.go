package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestNofileCap checks that a guest cannot raise RLIMIT_NOFILE to the
// supervisor's own limit, whose descriptors back every guest descriptor, and
// that it starts with a hard limit at most half of it.
func TestNofileCap(t *testing.T) {
	host := hostNofileLimit()
	if host == 0 {
		t.Fatal("no host descriptor limit")
	}
	root, exe := guestRoot(t, "nofilecap")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var out bytes.Buffer
	code, err := Run(ctx, exe, Config{Args: []string{exe, fmt.Sprint(host)}, RootFS: HostRoot(root), Stdout: &out, Stderr: &out})
	s := out.String()
	if err != nil || code != 0 {
		t.Fatalf("code=%d err=%v out=%q", code, err, s)
	}
	var cur, max uint64
	if _, err := fmt.Sscanf(s, "start cur=%d max=%d", &cur, &max); err != nil || max > host/2 {
		t.Errorf("guest starts with NOFILE max %d (%v), want at most half the supervisor's %d", max, err, host)
	}
	if !strings.Contains(s, "raise rc=-1 errno=Operation not permitted") {
		t.Errorf("raising NOFILE to the supervisor's limit %d should be EPERM: %q", host, s)
	}
}
