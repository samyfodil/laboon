//go:build darwin

package sandbox

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// earlyKickCheck runs program name with every stub kicked the moment it is
// spawned, before it has a handler for the kick: the stub takes it once it
// has one, and the program runs as it would unkicked.
func earlyKickCheck(t *testing.T, name string, rosetta bool) {
	stubSpawnHook = func(pid int) { unix.Kill(pid, kickSignal) }
	defer func() { stubSpawnHook = nil }()
	root, exe := guestRoot(t, name)
	var out bytes.Buffer
	code, err := Run(context.Background(), exe, Config{Args: []string{"hello", "world"}, Stdout: &out, Stderr: &out, RootFS: HostRoot(root), RosettaHost: rosetta})
	if err != nil || code != 7 || !strings.Contains(out.String(), "argv[1]=world") {
		t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
	}
}

func TestStubEarlyKick(t *testing.T) {
	earlyKickCheck(t, "hello", false)
}

func TestHvfStubEarlyKick(t *testing.T) {
	needHvf(t)
	earlyKickCheck(t, "hello_nopie", false)
}
