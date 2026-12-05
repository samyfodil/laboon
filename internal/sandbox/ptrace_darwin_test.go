package sandbox

import (
	"bytes"
	"context"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

// TestPtraceKillExitHeld has a tracer kill a tracee that traces its exit: the
// tracee, dying of SIGKILL, stays in its PTRACE_EVENT_EXIT stop until the
// tracer continues it. The hook lets a dying stub the supervisor has already
// answered end, and the supervisor see it end, before the stop is entered, as
// a loaded machine can.
func TestPtraceKillExitHeld(t *testing.T) {
	root, exe := guestRoot(t, "ptrace")
	sigDieHook = func(g *dguest) {
		for {
			cur := atomic.LoadUint32(&g.ch.page.state)
			if cur == stReq || cur == stDead {
				return
			}
			syncWait(g.ch.stateAddr(), uint64(cur), 4, osSyncShared)
		}
	}
	defer func() { sigDieHook = nil }()
	for _, rosetta := range []bool{false, true} {
		name := "hvf"
		if rosetta {
			name = "rosetta"
		}
		t.Run(name, func(t *testing.T) {
			if !rosetta || runtime.GOARCH != "arm64" {
				needHvf(t)
			}
			var out bytes.Buffer
			code, err := Run(context.Background(), exe, Config{Args: []string{exe, "killexit"}, RootFS: HostRoot(root), Stdout: &out, Stderr: &out, RosettaHost: rosetta})
			if err != nil || code != 0 || !strings.HasSuffix(out.String(), "OK\n") {
				t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
			}
		})
	}
}
