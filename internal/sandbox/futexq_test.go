package sandbox

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// TestFutexQueue runs testdata/futexq.c: wakes count the waiters they woke,
// bitsets, requeue and FUTEX_WAKE_OP behave as on Linux, and a signal ends a
// wait with EINTR.
func TestFutexQueue(t *testing.T) {
	runFutexq(t, "futexq")
}

// TestFutexQueueShared runs futexq on MAP_SHARED memory without
// FUTEX_PRIVATE_FLAG, where a futex is keyed by the memory, not the process.
func TestFutexQueueShared(t *testing.T) {
	runFutexq(t, "futexq", "shared")
}

func runFutexq(t *testing.T, name string, args ...string) {
	root, prog := guestRoot(t, name)
	cfg := Config{Args: append([]string{name}, args...), RootFS: HostRoot(root)}
	var o bytes.Buffer
	cfg.Stdout, cfg.Stderr = &o, &o
	code, err := Run(context.Background(), prog, cfg)
	if err != nil || code != 0 || !strings.Contains(o.String(), "done fails=0") {
		t.Fatalf("code=%d err=%v\n%s", code, err, o.String())
	}
}
