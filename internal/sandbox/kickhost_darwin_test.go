package sandbox

import (
	"bytes"
	"context"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

// TestKickHostRead signals a thread whose read of a pipe the supervisor has
// the stub make on its behalf, as it does for a thread that reads before its
// slot's stdio word is out: a signal that comes on the read's way to the
// host must still end it. The new thread's serve loop holds off until its
// first call, if that is the read, waits with a signal pending.
func TestKickHostRead(t *testing.T) {
	root, out := guestRoot(t, "kickrace+musl") // a musl thread's first call to the supervisor is the read
	var held atomic.Int32
	serveStartHook = func(g *dguest) {
		if !g.isThread {
			return
		}
		sr := g.sigs()
		for {
			st := atomic.LoadUint32(&g.ch.page.state)
			if st == stDead || st == stReq && g.ch.page.nr != lxRead {
				return
			}
			if st == stReq && sr.ld(tOff(g.slot)+stPending) != 0 {
				held.Add(1)
				return
			}
			runtime.Gosched()
		}
	}
	t.Cleanup(func() { serveStartHook = nil })
	for range 50 {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		var o bytes.Buffer
		code, err := Run(context.Background(), out, Config{Args: []string{"kickrace", "50", "firstread"}, Stdin: r, Stdout: &o, Stderr: &o, RootFS: HostRoot(root)})
		r.Close()
		w.Close()
		if err != nil || code != 0 || !strings.Contains(o.String(), "kickrace: 50 signals ok") {
			t.Fatalf("code = %d, err = %v, out:\n%s", code, err, o.String())
		}
	}
	t.Logf("%d of 50 threads read before their stdio word was out", held.Load())
	if held.Load() == 0 {
		t.Fatal("no thread read before its stdio word was out")
	}
}
