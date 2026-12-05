package sandbox

import (
	"sync"
	"testing"
)

// A wait that what it waits for and a signal end together reports what it
// waited for, as Linux's waits look at their condition before a pending
// signal: the FIFO writer's open queues a signal for the reader still
// waiting in its open, and the reader's read, parked on the empty FIFO, gets
// its byte and a signal at once (testdata/sigready.c).
func TestSignalWithReadyWait(t *testing.T) {
	const sigUsr1 = 10
	root, prog := guestRoot(t, "sigready")
	var openOnce, readOnce sync.Once
	opened, parked := false, false
	fifoOpenHook = func(g *dguest, acc int64) {
		if acc != lxOWronly || g.tgid == 1 {
			return
		}
		openOnce.Do(func() {
			sr := g.sigs()
			if r := sr.thread(1); r != nil {
				sr.queue(&r.q, sigUsr1, sigInfo{code: siUser, a: uint64(g.tgid)})
				opened = true
			}
		})
	}
	readParkHook = func(g *dguest) {
		if g.pid != 1 {
			return
		}
		readOnce.Do(func() {
			loc, err := g.vns().Resolve("/tmp/sr", true)
			if err != nil {
				t.Error(err)
				return
			}
			f, e := openFifoHost(loc.Node, "/tmp/sr", lxOWronly)
			if e != 0 {
				t.Error(e)
				return
			}
			defer f.Close()
			if _, err := f.Write([]byte("x")); err != nil {
				t.Error(err)
				return
			}
			g.raiseSelf(sigUsr1)
			parked = true
		})
	}
	t.Cleanup(func() { fifoOpenHook, readParkHook = nil, nil })
	code, out, errs := runGuest(t, root, prog)
	if code != 0 || !opened || !parked || out != "open ok\nread x\nsignals 2\n" {
		t.Fatalf("code %d opened %v parked %v stdout %q stderr %q", code, opened, parked, out, errs)
	}
}
