package sandbox

import (
	"context"
	"testing"
)

// TestKillBeforeRegistered kills the main stub as soon as it runs and lets
// the run see it end before the run serves it (on Linux, before it registers
// pid 1): Run returns, as it does for a stub killed any later, instead of
// waiting on the dead stub's channel.
func TestKillBeforeRegistered(t *testing.T) {
	killed := false
	stubStartHook = func(kill func()) {
		stubStartHook = nil
		kill()
		killed = true
	}
	t.Cleanup(func() { stubStartHook = nil })
	code, err := Run(context.Background(), guestPath(t, "hello"), Config{Args: []string{"hello"}})
	if !killed {
		t.Fatalf("the stub was never killed: code=%d err=%v", code, err)
	}
	if err == nil && code == 0 {
		t.Fatalf("a run whose stub was killed exited 0")
	}
	t.Logf("code=%d err=%v", code, err)
}
