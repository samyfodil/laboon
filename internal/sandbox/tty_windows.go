//go:build windows

package sandbox

import (
	"os"
	"sync"
)

// A Windows terminal's hub is the run's socket state: its lock and bus, so
// blocked reads and writes on a terminal wait as they do on a socket; its
// pollers wait on q.
type ttyHub struct {
	n *dnet
	q [2]waitQueue // master, slave
}

func (h *ttyHub) mutex() *sync.Mutex { return &h.n.mu }

// touch wakes every waiter on d, its pollers with its new readiness. d.mu is held.
func (d *ttyDev) touch() {
	d.n.notify()
	d.q[0].wakeAll(d.mask(true))
	d.q[1].wakeAll(d.mask(false))
}

func (d *ttyDev) free() {}

// ttyWait parks until the next change on d, a signal, the deadline or
// teardown. It is called and returns with d.mu held. 0 means look again.
func (g *dguest) ttyWait(d *ttyDev, dl deadline) lxErrno {
	return g.wait(d.n, dl)
}

// changed is the channel d's next change closes. d.mu is held.
func (d *ttyDev) changed() <-chan struct{} { return d.n.bus }

// ttyHub is a new terminal's hub.
func (g *dguest) ttyHub() *ttyHub { return &ttyHub{n: g.netState()} }

func (g *dguest) newTTY(in *ptsInst) (*ttyDev, lxErrno) {
	return in.newDev(g.dfs, g.ttyHub(), -1), 0
}

func (g *dguest) ttyLstat(gp string) (os.FileInfo, lxErrno, bool) { return nil, 0, false }

func ttyRdev(fi os.FileInfo) (uint64, bool) { return 0, false }

func (g *dguest) ttyIoctl(df *dfile, req, arg uint64) int64 {
	if df.pty != nil {
		return g.ptyIoctl(df, req, arg)
	}
	q, ok := df.ops.(interface{ fionread(*dfile) (int, error) })
	if uint32(req) != lxFionread || !ok {
		return sErr(lxENOTTY)
	}
	n, err := q.fionread(df)
	if err != nil {
		return sErr(osErrno(err))
	}
	if err := g.writeMem(arg, i32bytes(n)); err != nil {
		return sErr(lxEFAULT)
	}
	return 0
}
