package sandbox

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

// The Rosetta host (Config.RosettaHost) exists only for an arm64 supervisor on
// macOS, which is why these tests build for darwin/arm64 alone. Elsewhere the
// option does nothing and the non-PIE tests cover the hypervisor.

// TestRosettaHostHello runs a static non-PIE program linked at 0x400000 in
// the Rosetta host: stdio, the break, mmap and exit_group.
func TestRosettaHostHello(t *testing.T) {
	for _, name := range []string{"hello_nopie"} {
		root, exe := guestRoot(t, name)
		var out bytes.Buffer
		code, err := Run(context.Background(), exe, Config{Args: []string{"hello", "world"}, Stdout: &out, Stderr: &out, RootFS: HostRoot(root), RosettaHost: true})
		if err != nil || code != 7 || !strings.Contains(out.String(), "hello from hello on Linux laboon, argv[1]=world") {
			t.Fatalf("%s: code=%d err=%v out=%q", name, code, err, out.String())
		}
	}
}

// TestRosettaHostBackstop runs a non-PIE program unrewritten in the Rosetta
// host: its first svc is an undefined instruction in the translated task, and
// the stub dies of it as the Seatbelt profile kills a raw call elsewhere.
func TestRosettaHostBackstop(t *testing.T) {
	root, exe := guestRoot(t, "hello_nopie")
	var out bytes.Buffer
	code, err := Run(context.Background(), exe, Config{Args: []string{"hello"}, Stdout: &out, Stderr: &out, RootFS: HostRoot(root), RosettaHost: true, NoRewrite: true})
	if !errors.Is(err, ErrKilled) {
		t.Fatalf("code=%d err=%v out=%q, want ErrKilled", code, err, out.String())
	}
}
