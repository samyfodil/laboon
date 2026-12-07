package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"strings"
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

// TestExecRetiresCloneInFlight: a clone by a thread an exec retired, which
// reaches registration only once the run is ending, is refused rather than
// registering a thread that nothing ends, which would keep Run from returning.
func TestExecRetiresCloneInFlight(t *testing.T) {
	held := make(chan struct{})
	ended := make(chan struct{})
	var holdOnce sync.Once
	cloneHook = func(g *dguest) {
		if g.isThread {
			holdOnce.Do(func() { close(held) })
			<-ended
		}
	}
	runEndHook = func() { close(ended) }
	prevExec := execHook
	execHook = func(g *dguest) {
		<-held
		prevExec(g)
	}
	t.Cleanup(func() { cloneHook, runEndHook, execHook = nil, nil, prevExec })
	root, prog := guestRoot(t, "execthread")
	done := make(chan struct{})
	var code int
	var err error
	go func() {
		code, err = Run(context.Background(), prog, Config{Args: []string{prog}, RootFS: HostRoot(root)})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("the exec never returned from Run")
	}
	if code != 0 || err != nil {
		t.Fatalf("exit %d, %v", code, err)
	}
}

// TestTeardownRefusesCloneInFlight: a clone that reaches registration after
// the run's teardown sweep (killAll) has taken its snapshot of the threads is
// refused, so no thread registers that the sweep has already passed over.
func TestTeardownRefusesCloneInFlight(t *testing.T) {
	var mu sync.Mutex
	var cloner *dguest
	var refused, seen bool
	leaderClones := 0
	leaderHeld := make(chan struct{})
	threadHeld := make(chan struct{})
	release := make(chan struct{})
	decided := make(chan struct{})
	var swept sync.Once
	// The leader's second clone is held so it cannot exec; the first thread's
	// first clone is the one in flight.
	cloneHook = func(g *dguest) {
		mu.Lock()
		hold := false
		switch {
		case !g.isThread && g.pid == 1:
			leaderClones++
			hold = leaderClones == 2
			if hold {
				close(leaderHeld)
			}
		case g.isThread && cloner == nil:
			cloner, hold = g, true
			close(threadHeld)
		}
		mu.Unlock()
		if hold {
			<-release
		}
	}
	cloneRefusedHook = func(g *dguest, r bool) {
		mu.Lock()
		defer mu.Unlock()
		if g == cloner && !seen {
			refused, seen = r, true
			close(decided)
		}
	}
	killAllHook = func() {
		swept.Do(func() {
			close(release)
			<-decided
		})
	}
	t.Cleanup(func() { cloneHook, cloneRefusedHook, killAllHook = nil, nil, nil })
	root, prog := guestRoot(t, "execthread")
	done := make(chan struct{})
	go func() {
		Run(context.Background(), prog, Config{Args: []string{prog}, RootFS: HostRoot(root)})
		close(done)
	}()
	for _, c := range []chan struct{}{leaderHeld, threadHeld} {
		select {
		case <-c:
		case <-time.After(60 * time.Second):
			t.Fatal("no clone was held")
		}
	}
	mu.Lock()
	fs := cloner.dfs
	mu.Unlock()
	go fs.killAll()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("Run never returned")
	}
	mu.Lock()
	defer mu.Unlock()
	if !refused {
		t.Fatal("a clone registered its thread after the teardown's snapshot")
	}
}

// TestExecClosesAfterThreads: an exec closes its close-on-exec descriptors
// only once its other threads are gone, as Linux's de_thread runs before
// do_close_on_exec, so a thread waiting on one (an epoll instance, a pipe)
// ends inside its wait and never sees the descriptor closed under it.
func TestExecClosesAfterThreads(t *testing.T) {
	var mu sync.Mutex
	var left []int
	closeExecHook = func(g *dguest) {
		g.dfs.mu.Lock()
		n := 0
		for tid, p := range g.dfs.procs {
			if p.ps == g.ps && tid != g.pid && p.ch != nil && !p.ch.dead() {
				n++
			}
		}
		g.dfs.mu.Unlock()
		mu.Lock()
		left = append(left, n)
		mu.Unlock()
	}
	t.Cleanup(func() { closeExecHook = nil })
	root, exe := guestRoot(t, "execwait")
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	var out bytes.Buffer
	code, err := Run(ctx, exe, Config{Args: []string{exe}, RootFS: HostRoot(root), Stdout: &out, Stderr: &out})
	if err != nil || code != 0 || !strings.Contains(out.String(), "ALL OK") || strings.Contains(out.String(), "WOKE") {
		t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
	}
	mu.Lock()
	defer mu.Unlock()
	for _, n := range left {
		if n != 0 {
			t.Fatalf("close-on-exec descriptors closed with %d other threads still live (%v)", n, left)
		}
	}
	if len(left) == 0 {
		t.Fatal("no exec closed its close-on-exec descriptors")
	}
}
