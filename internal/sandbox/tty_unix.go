//go:build darwin || linux

package sandbox

import (
	"os"
	"slices"
	"strconv"
	"sync"
	"time"
)

// A guest pty (/dev/ptmx, /dev/pts/N) and the run's stdio terminal are
// supervisor terminals (tty.go, console_unix.go); no host terminal is ever a
// guest's.

// ttyHub is a terminal's lock, the channel its next change closes, and its
// sides' wait queues, which poll, select and epoll wait on.
type ttyHub struct {
	mu  sync.Mutex
	bus chan struct{}
	q   [2]waitQueue // master, slave
}

func (h *ttyHub) mutex() *sync.Mutex { return &h.mu }

func newTTYHub() (*ttyHub, lxErrno) { return &ttyHub{bus: make(chan struct{})}, 0 }

func (h *ttyHub) free() {}

// termState is a run's terminal state; it lives on the dfs so it dies with
// the run: its terminals by index.
type termState struct {
	mu   sync.Mutex
	devs map[int]*ttyDev
}

// touch wakes every waiter on d, its pollers with its new readiness. d.mu is held.
func (d *ttyDev) touch() {
	d.stamp++
	close(d.bus)
	d.bus = make(chan struct{})
	d.q[0].wakeAll(d.mask(true))
	d.q[1].wakeAll(d.mask(false))
}

// poll is the side's readiness, with w queued for its next change.
func (p *ptmx) poll(w *waiter) (uint16, pollKind) {
	d := p.dev
	d.mu.Lock()
	defer d.mu.Unlock()
	if p.master {
		queue(&d.q[0], w)
	} else {
		queue(&d.q[1], w)
	}
	return d.mask(p.master), pollQueue
}

// ttyWait parks until the next change on d, a signal, the deadline or
// teardown. It is called and returns with d.mu held. 0 means look again.
func (g *dguest) ttyWait(d *ttyDev, deadline time.Time) lxErrno {
	ch := d.bus
	d.mu.Unlock()
	e := g.waitOn(ch, deadline)
	d.mu.Lock()
	return e
}

// waitOn parks until ch closes, a signal is pending (errRestart), deadline
// passes (lxEAGAIN; zero is none) or the guest is torn down (lxEINTR). A
// signal or teardown after the checks below kicks the thread, and the kick
// channel holds it.
func (g *dguest) waitOn(ch <-chan struct{}, deadline time.Time) lxErrno {
	var kick chan struct{}
	if t := g.sigs().thread(g.pid); t != nil {
		kick = t.kick()
	}
	if g.sigIntr() {
		return errRestart
	}
	if g.ch.dead() {
		return lxEINTR
	}
	var expired <-chan time.Time
	if !deadline.IsZero() {
		left := time.Until(deadline)
		if left <= 0 {
			return lxEAGAIN
		}
		tm := time.NewTimer(left)
		defer tm.Stop()
		expired = tm.C
	}
	select {
	case <-ch:
	case <-kick:
	case <-expired:
	case <-g.ch.done:
		return lxEINTR
	case <-g.ch.stop:
		return lxEINTR
	}
	if g.ch.dead() {
		return lxEINTR
	}
	if g.sigIntr() {
		return errRestart
	}
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return lxEAGAIN
	}
	return 0
}

func (g *dguest) newTTY() (*ttyDev, lxErrno) {
	h, e := newTTYHub()
	if e != 0 {
		return nil, e
	}
	d := g.term.newDev(g.dfs, h, -1)
	d.mu.Lock()
	d.touch()
	d.mu.Unlock()
	return d, 0
}

func (g *dguest) ttyLstat(gp string) (os.FileInfo, lxErrno, bool) { return nil, 0, false }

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
