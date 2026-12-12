//go:build darwin

package sandbox

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestExecRespawnAfterTeardown: the fresh stub of an exec that outlasts the run's teardown sweeps is killed too, so the run ends.
func TestExecRespawnAfterTeardown(t *testing.T) {
	root := alpineRoot(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var sweeps atomic.Int32
	swept := make(chan struct{})
	killAllHook = func() {
		if sweeps.Add(1) == 2 {
			close(swept)
		}
	}
	var once sync.Once
	execStubGoneHook = func(g *dguest) {
		if g.ps.tgid != 1 {
			once.Do(func() {
				cancel()
				<-swept
			})
		}
	}
	defer func() { killAllHook, execStubGoneHook = nil, nil }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		Run(ctx, "/bin/sh", Config{Args: []string{"sh", "-c", "setsid sleep 1000 & wait"}, RootFS: HostRoot(root)})
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the run did not end: a stub started after its teardown swept outlived it")
	}
}
