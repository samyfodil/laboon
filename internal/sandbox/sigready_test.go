package sandbox

import (
	"sync"
	"sync/atomic"
	"testing"
)

// testdata/sigready.c reads its socket pair at sigReadyRecv; sigReadyPeer is
// the other end. Its FIFO writer opens once a byte comes on sigReadyGate.
const (
	sigReadyRecv = 20
	sigReadyPeer = 21
	sigReadyGate = 22
)

// A wait that what it waits for and a signal end together reports what it
// waited for, as Linux's waits look at their condition before a pending
// signal: the FIFO writer's open queues a signal for the reader still
// waiting in its open, and the reader's reads, parked on the empty FIFO and
// then on an empty socket, each get their data and a signal at once
// (testdata/sigready.c). The reader's open lets the writer go, so the writer
// finds it waiting; feedFifo and feedSocket bring the data and the signal as
// the platform's wait allows, once the reader no longer holds the lock its
// condition is under.
func TestSignalWithReadyWait(t *testing.T) {
	const sigUsr1 = 10
	root, prog := guestRoot(t, "sigready")
	var gateOnce, openOnce, fifoOnce, sockOnce sync.Once
	var opened atomic.Bool
	var fed sync.WaitGroup
	fifoOpenHook = func(g *dguest, acc int64) {
		switch {
		case acc == lxORdonly && g.tgid == 1:
			gateOnce.Do(func() {
				fed.Add(1)
				go func() {
					defer fed.Done()
					d, ok := g.ft.lookup(sigReadyGate)
					if !ok {
						t.Error("no gate")
						return
					}
					if _, err := d.kio().kwrite(g, d, []byte("g"), -1, true); err != nil {
						t.Error(err)
					}
				}()
			})
		case acc == lxOWronly && g.tgid != 1:
			openOnce.Do(func() {
				sr := g.sigs()
				if r := sr.thread(1); r != nil {
					sr.queue(&r.q, sigUsr1, sigInfo{code: siUser, a: uint64(g.tgid)})
					opened.Store(true)
				}
			})
		}
	}
	readParkHook = func(g *dguest) {
		if g.pid != 1 {
			return
		}
		if _, sock := g.ft.lookup(sigReadyRecv); sock {
			sockOnce.Do(func() {
				fed.Add(1)
				feedSocket(t, g, sigUsr1, fed.Done)
			})
			return
		}
		fifoOnce.Do(func() {
			fed.Add(1)
			feedFifo(t, g, "/tmp/sr", sigUsr1, fed.Done)
		})
	}
	t.Cleanup(func() { fifoOpenHook, readParkHook = nil, nil })
	code, out, errs := runGuest(t, root, prog)
	fed.Wait()
	if code != 0 || !opened.Load() || out != "open ok\nread x\nrecv y\nsignals 3\n" {
		t.Fatalf("code %d opened %v stdout %q stderr %q", code, opened.Load(), out, errs)
	}
}
