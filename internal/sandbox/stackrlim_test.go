package sandbox

import (
	"bytes"
	"context"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The initial stack is a small [stack] that grows down on a fault up to
// RLIMIT_STACK as it is then, never into the guard gap of an accessible
// mapping, with SIGSEGV past either; VmStk follows it. RLIMIT_STACK bounds
// execve's strings (E2BIG) and picks the mmap layout, and mlockall
// (MCL_CURRENT) fits the default RLIMIT_MEMLOCK. On macOS an arm64
// supervisor also runs the x86-64 build, and the arm64 one in the Rosetta
// host.
func TestStackRlimit(t *testing.T) { testStackGuest(t, "stackrlim") }

// TestStackLate: RLIMIT_STACK set by another process holds from the
// target's next growth on, raised or lowered, and a stack grows to its
// limit past 128 MiB, or unlimited (testdata/stacklate.c).
func TestStackLate(t *testing.T) { testStackGuest(t, "stacklate") }

func testStackGuest(t *testing.T, guest string) {
	type run struct {
		name, guest string
		rosetta     bool
	}
	runs := []run{{"native", guest, false}}
	if runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" {
		runs = append(runs, run{"x64", guest + "+x64", false}, run{"rosetta", guest, true})
	}
	for _, r := range runs {
		t.Run(r.name, func(t *testing.T) { runStackGuest(t, r.guest, r.rosetta) })
	}
}

func runStackGuest(t *testing.T, guest string, rosetta bool) {
	if !rosetta {
		inHvf(t)
	}
	root, exe := guestRoot(t, guest)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	var out bytes.Buffer
	code, err := Run(ctx, exe, Config{Args: []string{exe}, RootFS: HostRoot(root), Stdout: &out, Stderr: &out})
	if err != nil || code != 0 || !strings.Contains(out.String(), "ALL OK") {
		t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
	}
}
