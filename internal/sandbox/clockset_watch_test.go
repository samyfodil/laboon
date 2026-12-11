//go:build darwin || linux || windows

package sandbox

import "testing"

// TestHostClockSetWatch: the host's clock sets can be watched, and the watch
// stops. A set itself takes privilege; TestTimerfdCancelOnSet stands in for
// one.
func TestHostClockSetWatch(t *testing.T) {
	stop := watchHostClockSet(func() {})
	if stop == nil {
		t.Fatal("no watch of the host's clock sets")
	}
	stop()
}
