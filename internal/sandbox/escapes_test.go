package sandbox

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

// TestKnownEscapes runs known container and kernel escapes (testdata/escapes.c)
// as the guest; each must fail against laboon.
func TestKnownEscapes(t *testing.T) {
	root, exe := guestRoot(t, "escapes")
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	var out bytes.Buffer
	code, err := Run(ctx, exe, Config{Args: []string{exe}, RootFS: HostRoot(root), Stdout: &out, Stderr: &out})
	s := out.String()
	t.Logf("escapes:\n%s", s)
	if err != nil || code != 0 || !strings.Contains(s, "ESCAPES-DONE fails=0") {
		t.Fatalf("code=%d err=%v", code, err)
	}
}
