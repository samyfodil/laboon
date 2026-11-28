package laboon

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/samyfodil/laboon/filesystems/hostfs"
)

// TestExecThreadHang: an execve from a process whose other threads keep
// cloning retires them and returns; it never waits forever on a sibling that
// is gone.
func TestExecThreadHang(t *testing.T) {
	root := t.TempDir()
	if b, err := exec.Command("gcc", "-O2", "-static", "-pthread", "-o", filepath.Join(root, "e"), "testdata/execthread.c").CombinedOutput(); err != nil {
		t.Skipf("static gcc unavailable: %v\n%s", err, b)
	}
	var hung, failed atomic.Int32
	var first atomic.Value
	var wg sync.WaitGroup
	for i := range 60 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			done := make(chan struct{})
			go func() {
				if code, err := Run(context.Background(), "/e", WithMount("/", hostfs.Dir(root)), WithDiscardStdout(), WithDiscardStderr()); code != 0 || err != nil {
					failed.Add(1)
					first.CompareAndSwap(nil, fmt.Sprintf("exit %d, %v", code, err))
				}
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(20 * time.Second):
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
