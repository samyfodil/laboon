//go:build darwin || linux

package sandbox

import (
	"errors"
	"os"
	"sync"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/hostfs"
	"github.com/samyfodil/laboon/internal/namespace"
)

// fifo returns the rendezvous of the FIFO object id, creating it once. It
// persists for the run and is reused (counts fall back to zero as ends
// close), so there is no entry teardown to race against. It is the object's,
// as Linux's pipe is the inode's: every name of one FIFO meets in it, and a
// FIFO that later takes a name meets in its own.
func (fs *dfs) fifo(id core.NodeID) *fifoRv {
	fs.fifoMu.Lock()
	defer fs.fifoMu.Unlock()
	if fs.fifos == nil {
		fs.fifos = map[core.NodeID]*fifoRv{}
	}
	rv := fs.fifos[id]
	if rv == nil {
		rv = &fifoRv{}
		rv.cond = sync.NewCond(&rv.mu)
		fs.fifos[id] = rv
	}
	return rv
}

// openFifo opens the FIFO gp names through its rendezvous. The FIFO is
// resolved once, so the wait and the open are of that one object, whatever
// takes its name meanwhile. rv.mu is held throughout: the backend open below
// is non-blocking (the counts gate it so the peer is present), so nothing
// blocks here except the explicit interruptible waits, which release the
// lock. rv.mu is a leaf — taken only here and in drop — so holding it across
// the backend open and the install cannot invert with another lock.
// errRestart (a signal or teardown ended a wait) restarts the open or
// surfaces as EINTR, as a real FIFO open interrupted by a signal does.
func (g *dguest) openFifo(gp string, flags int64) int64 {
	loc, err := g.vns().Resolve(gp, false)
	if err != nil {
		return sErr(osErrno(err))
	}
	d, e := g.fifoDesc(loc, gp, flags)
	if e != 0 {
		return sErr(e)
	}
	return g.installD(d, flags)
}

// fifoDesc opens the FIFO at loc, reached at gp: a new description of it once
// its peer end is open.
func (g *dguest) fifoDesc(loc namespace.Loc, gp string, flags int64) (*dfile, lxErrno) {
	release := core.Hold(loc.Node)
	defer release()
	acc := flags & lxOAccmod
	nonblock := flags&lxONonblock != 0
	rv := g.dfs.fifo(loc.Node.ID())
	rv.mu.Lock()

	if acc == lxOWronly {
		// Write-only needs a reader: block for one, or fail ENXIO if non-blocking.
		for rv.realReads == 0 {
			if nonblock {
				rv.mu.Unlock()
				return nil, lxENXIO
			}
			if !g.condWaitIntr(rv.cond) {
				rv.mu.Unlock()
				return nil, errRestart
			}
		}
	}

	of, e := openFifoHost(loc.Node, gp, flags)
	if e != 0 {
		rv.mu.Unlock()
		return nil, e
	}
	if acc != lxOWronly {
		rv.realReads++
	}
	if acc != lxORdonly {
		rv.realWrites++
		rv.writeGen++
	}
	rv.cond.Broadcast()

	// A blocking read-only open completes only once a writer has opened too, so
	// the first read waits for data instead of seeing the writerless FIFO as
	// end-of-file. writeGen counts a writer that already came and went, so a read
	// that raced one is not stranded.
	if acc == lxORdonly && !nonblock {
		gen := rv.writeGen
		for rv.realWrites == 0 && rv.writeGen == gen {
			if !g.condWaitIntr(rv.cond) {
				rv.realReads--
				rv.cond.Broadcast()
				rv.mu.Unlock()
				of.Close()
				return nil, errRestart
			}
		}
	}
	rv.mu.Unlock()
	return &dfile{f: of, gp: gp, stub: -1, fifo: rv}, 0
}

// openFifoHost opens the FIFO node n non-blocking, so the open never blocks
// while rv.mu is held (the counts ensure the peer is present, so the open
// returns at once). The host fd stays non-blocking; the guest keeps its own
// flag, and its blocking reads and writes block in the interruptible IO path
// (hostInterruptibleRead/Write poll the fd), not on the host open.
func openFifoHost(n core.Node, gp string, flags int64) (*os.File, lxErrno) {
	hf := goOpenFlags(flags)&^(os.O_CREATE|os.O_EXCL|os.O_TRUNC) | hostfs.HostONonblock
	nf, err := n.Open(hf)
	if err != nil {
		return nil, osErrno(err)
	}
	defer nf.Close()
	s, ok := nf.(core.FifoStreamer)
	if !ok {
		return nil, lxEINVAL
	}
	of, err := s.Stream()
	if errors.Is(err, errors.ErrUnsupported) {
		return nil, lxEINVAL
	}
	if err != nil {
		return nil, osErrno(err)
	}
	return of, 0
}
