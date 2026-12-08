package sandbox

import (
	"os"
	"time"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/internal/namespace"
)

// A FIFO node on Windows holds no pipe of its own, so the run keeps one for it:
// every open of the node joins the same supervisor pipe, which carries the data,
// the end-of-file once the writers are gone, and the blocking open rendezvous,
// as pipe(7) has them. It lives for the run; the bytes left in it are dropped
// when its last end closes, as a FIFO's are.

func (n *dnet) fifo(id core.NodeID) *pipeObj {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.fifos == nil {
		n.fifos = map[core.NodeID]*pipeObj{}
	}
	po := n.fifos[id]
	if po == nil {
		po = &pipeObj{io: &bufferPipe{n: n, buf: make([]byte, lxPipeDefSize)}, named: true}
		n.fifos[id] = po
	}
	return po
}

// fifoDesc opens the FIFO at loc, reached at gp: a new description of it once
// its peer end is open.
func (g *dguest) fifoDesc(loc namespace.Loc, gp string, flags int64) (*dfile, lxErrno) {
	nf, err := loc.Node.Open(os.O_RDONLY)
	if err != nil {
		return nil, osErrno(err)
	}
	n := g.netState()
	po := n.fifo(loc.Node.ID())
	p := po.io.(*bufferPipe)
	acc := flags & lxOAccmod
	nonblock := flags&lxONonblock != 0
	n.mu.Lock()
	if p.readers == 0 && p.writers == 0 {
		p.head, p.used = 0, 0
	}
	if acc == lxOWronly && nonblock && p.readers == 0 {
		n.mu.Unlock()
		nf.Close()
		return nil, lxENXIO
	}
	if fifoOpenHook != nil {
		fifoOpenHook(g, acc)
	}
	if acc != lxOWronly {
		p.readers++
		p.touch(1, ^uint16(0))
	}
	if acc != lxORdonly {
		p.writers++
		p.wgen++
		p.touch(0, ^uint16(0))
	}
	var e lxErrno
	switch {
	case acc == lxOWronly:
		for p.readers == 0 && e == 0 {
			e = g.wait(n, time.Time{})
		}
	case acc == lxORdonly && !nonblock:
		for gen := p.wgen; p.writers == 0 && p.wgen == gen && e == 0; {
			e = g.wait(n, time.Time{})
		}
	}
	n.mu.Unlock()
	if e != 0 {
		p.close(acc)
		nf.Close()
		return nil, e
	}
	return &dfile{hf: nf, sn: loc.Node, nfs: loc.FS, gp: gp, stub: -1, pipe: po, spec: loc}, 0
}
