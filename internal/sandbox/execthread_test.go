package sandbox

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestExecThreadHang: an execve from a process whose other threads keep
// cloning retires them and returns; it never waits forever on a sibling that
// is gone.
func TestExecThreadHang(t *testing.T) {
	root, prog := guestRoot(t, "execthread")
	var hung, failed atomic.Int32
	var first atomic.Value
	var wg sync.WaitGroup
	for i := range 60 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			done := make(chan struct{})
			go func() {
				if code, err := Run(context.Background(), prog, Config{Args: []string{prog}, RootFS: HostRoot(root)}); code != 0 || err != nil {
					failed.Add(1)
					first.CompareAndSwap(nil, fmt.Sprintf("exit %d, %v", code, err))
				}
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(60 * time.Second):
				hung.Add(1)
			}
		}()
		if i%8 == 7 {
			wg.Wait()
		}
	}
	wg.Wait()
	if n := hung.Load(); n > 0 {
		t.Fatalf("%d of 60 multithreaded execs never returned from Run", n)
	}
	if n := failed.Load(); n > 0 {
		t.Fatalf("%d of 60 multithreaded execs did not exit 0 (first: %v)", n, first.Load())
	}
}
