package sandbox

import (
	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/internal/namespace"
)

// A FIFO on darwin carries its bytes in a supervisor pipe, as an anonymous
// pipe here does (pipe_darwin.go): Darwin's poll and kqueue never report a
// FIFO's end of file, so a reader parked while a writer was open would not
// see that writer go. Every open of the FIFO object joins its one ring, which
// holds the rendezvous counts, the bytes and the end-of-file; each end still
// opens the host node, which is its identity (fstat, reopen).

// fifoPipe is the supervisor pipe of the FIFO object id, made once per run.
func (fs *dfs) fifoPipe(id core.NodeID) *pipeObj {
	fs.fifoMu.Lock()
	defer fs.fifoMu.Unlock()
	if fs.fifoPs == nil {
		fs.fifoPs = map[core.NodeID]*pipeObj{}
	}
	po := fs.fifoPs[id]
	if po == nil {
		po = &pipeObj{io: newRing(0, 0), named: true}
		fs.fifoPs[id] = po
	}
	return po
}

// fifoDesc opens the FIFO at loc, reached at gp: a new description of it once
// its peer end is open, as Linux's fifo_open. A wait a signal or teardown
// ends fails the open with errRestart or EINTR.
func (g *dguest) fifoDesc(loc namespace.Loc, gp string, flags int64) (*dfile, lxErrno) {
	release := core.Hold(loc.Node)
	defer release()
	acc := flags & lxOAccmod
	nonblock := flags&lxONonblock != 0
	po := g.dfs.fifoPipe(loc.Node.ID())
	p := po.io.(*ringPipe)
	p.mu.Lock()
	defer p.mu.Unlock()
	if acc == lxOWronly {
		for p.readers == 0 {
			if nonblock {
				return nil, lxENXIO
			}
			if e := p.wait(g); e != 0 {
				return nil, e
			}
		}
	}
	of, e := openFifoHost(loc.Node, gp, flags)
	if e != 0 {
		return nil, e
	}
	d := &dfile{f: of, gp: gp, stub: -1, pipe: po, spec: loc}
	d.fx.oflags, d.fx.hasFlags = acc, true
	if acc == lxORdonly && nonblock && p.writers == 0 {
		d.fx.pipeSeen.Store(p.wgen + 1)
	}
	if fifoOpenHook != nil {
		fifoOpenHook(g, acc)
	}
	p.openLocked(acc)
	if acc == lxORdonly && !nonblock {
		for gen := p.wgen; p.writers == 0 && p.wgen == gen; {
			if e := p.wait(g); e != 0 {
				p.closeLocked(acc)
				of.Close()
				return nil, e
			}
		}
	}
	return d, 0
}
