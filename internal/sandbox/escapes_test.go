package sandbox

import (
	"bytes"
	"context"
	"errors"
	"runtime"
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

// TestKnownEscapesBackstopAlone runs the same escapes with the rewriter off,
// isolating the second isolation layer (the host-OS backstop). On Linux a
// missed syscall is trapped by seccomp and serviced through the supervisor, so
// the guest still runs and every escape is still refused: mediation holds with
// no rewriting. On macOS and Windows a raw syscall reaches the host, which the
// Seatbelt profile / AppContainer kills (ErrKilled) before any escape can run.
// Either way the boundary holds with the rewriter disabled.
func TestKnownEscapesBackstopAlone(t *testing.T) {
	root, exe := guestRoot(t, "escapes")
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	var out bytes.Buffer
	code, err := Run(ctx, exe, Config{Args: []string{exe}, RootFS: HostRoot(root), Stdout: &out, Stderr: &out, NoRewrite: true})
	s := out.String()
	t.Logf("escapes (no rewrite):\n%s", s)
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		if !errors.Is(err, ErrKilled) {
			t.Fatalf("code=%d err=%v, want ErrKilled (the backstop kills a raw syscall)", code, err)
		}
		return
	}
	if err != nil || code != 0 || !strings.Contains(s, "ESCAPES-DONE fails=0") {
		t.Fatalf("code=%d err=%v", code, err)
	}
}
