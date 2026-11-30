//go:build windows

package sandbox

import (
	"os"
	"slices"
	"strconv"
	"sync"
	"time"
)

// A Windows terminal's hub is the run's socket state: its lock and bus, so
// blocked reads and writes on a terminal wait as they do on a socket; its
// pollers wait on q.
type ttyHub struct {
	n *dnet
	q [2]waitQueue // master, slave
}

func (h *ttyHub) mutex() *sync.Mutex { return &h.n.mu }

// termState is a run's terminals by index.
type termState struct {
	mu   sync.Mutex
	devs map[int]*ttyDev
}

// touch wakes every waiter on d, its pollers with its new readiness. d.mu is held.
func (d *ttyDev) touch() {
	d.n.notify()
	d.q[0].wakeAll(d.mask(true))
	d.q[1].wakeAll(d.mask(false))
}

func (d *ttyDev) free() {}

// ttyWait parks until the next change on d, a signal, the deadline or
// teardown. It is called and returns with d.mu held. 0 means look again.
func (g *dguest) ttyWait(d *ttyDev, deadline time.Time) lxErrno {
	return g.wait(d.n, deadline)
}

func (g *dguest) newTTY() (*ttyDev, lxErrno) {
	return g.term.newDev(g.dfs, &ttyHub{n: g.netState()}, -1), 0
}

// ptsDir is a devpts instance: ptmx and the run's terminals.
func (g *dguest) ptsDir() *pnode {
	ts := &g.term
	node := func(i int) *pnode {
		return &pnode{kind: pDev, perm: 0o620, rdev: lxMakedev(136, uint64(i))}
	}
	return &pnode{
		kind: pDir, perm: 0o755,
		kids: func() []pchild {
			ts.mu.Lock()
			ns := make([]int, 0, len(ts.devs))
			for i := range ts.devs {
				ns = append(ns, i)
			}
			ts.mu.Unlock()
			slices.Sort(ns)
			out := []pchild{{"ptmx", devNode("ptmx")}}
			for _, i := range ns {
				out = append(out, pchild{strconv.Itoa(i), node(i)})
			}
			return out
		},
		look: func(name string) *pnode {
			if name == "ptmx" {
				return devNode("ptmx")
			}
			if d := g.ptsDev(name); d != nil {
				return node(d.idx)
			}
			return nil
		},
	}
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
