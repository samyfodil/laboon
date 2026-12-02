package sandbox

import (
	"context"
	"runtime/debug"
	"testing"
)

// TestRunsLeaveNoDescriptors: a process that runs one guest after another, as
// laboond and laboon-mcp do, ends each run with the host descriptors it
// started with: the run-private trees (the upper layer, /dev, /dev/shm) keep
// none open once they are gone.
func TestRunsLeaveNoDescriptors(t *testing.T) {
	root, prog := guestRoot(t, "hello")
	run := func() {
		if code, err := Run(context.Background(), prog, Config{Args: []string{prog}, RootFS: HostRoot(root)}); err != nil || code != 7 {
			t.Fatalf("exit %d, %v", code, err)
		}
	}
	run()
	run()
	// With the collector off, a descriptor only a finalizer would close stays
	// open and counts.
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	before := hostDescriptors()
	for range 30 {
		run()
	}
	if after := hostDescriptors(); after > before+8 {
		t.Errorf("host descriptors went from %d to %d over 30 runs", before, after)
	}
}
