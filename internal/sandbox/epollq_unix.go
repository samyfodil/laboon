//go:build darwin || linux

package sandbox

import (
	"sync"
	"sync/atomic"
)

// epollQueue is the part of a host-built epoll that watches files with
// readiness of their own (pollQueue), as Linux's eventpoll does every file: a
// registration queues a waiter on the file, whose wake-up marks it and makes
// the epoll's host wait readable (signal), so a wait, and an epoll holding
// this one, wakes. A wait then asks the marked files' poll again.
type epollQueue struct {
	km     sync.Mutex
	fd     int // the host object signal makes readable
	closed bool
	dirty  atomic.Bool
	rearm  bool // a level-triggered file reported ready, so the epoll stays ready; guarded by epoll.mu
}

// queueReg is one registration of a pollQueue file.
type queueReg struct {
	w   waiter
	hit atomic.Bool // woken since its last report: an edge-triggered event is due
	off bool        // a oneshot that reported, disabled until EPOLL_CTL_MOD; guarded by epoll.mu
}

// arm queues a registration for events on d, which reports at once if d is
// ready for the thread g adding it, as Linux's ep_insert polls the file. A
// wake-up whose key is none of the events is ignored, as ep_poll_callback
// does.
func (q *epollQueue) arm(g *dguest, d *dfile, events uint32) *queueReg {
	qr := &queueReg{}
	qr.w.exclusive = events&lxEpollExclusive != 0
	want := uint16(events) | lxPollErr | lxPollHup
	qr.w.wake = func(key uint16) bool {
		if key&want == 0 {
			return false
		}
		qr.hit.Store(true)
		q.kick()
		return true
	}
	if m, _ := d.ops.poll(g, d, &qr.w); m&want != 0 {
		qr.hit.Store(true)
		q.kick()
	}
	return qr
}

func (q *epollQueue) kick() {
	q.dirty.Store(true)
	q.km.Lock()
	if !q.closed {
		q.signal()
	}
	q.km.Unlock()
}

// take reports whether a registered file was woken since the last take,
// consuming the host readiness.
func (q *epollQueue) take() bool {
	q.km.Lock()
	if !q.closed {
		q.drain()
	}
	q.km.Unlock()
	return q.dirty.Swap(false)
}

// ready is registration qr's event for a wait in g's thread, if it has one:
// a level-triggered file whenever it is ready, an edge-triggered one once per
// wake-up, a oneshot once until it is modified. epoll.mu held.
func (q *epollQueue) ready(g *dguest, d *dfile, qr *queueReg, events uint32) (uint32, bool) {
	if qr == nil || qr.off {
		return 0, false
	}
	et := events&lxEpollEt != 0
	if et && !qr.hit.Swap(false) {
		return 0, false
	}
	m, _ := d.ops.poll(g, d, nil)
	ev := uint32(m) & (events | lxEpollErr | lxEpollHup)
	if ev == 0 {
		return 0, false
	}
	switch {
	case events&lxEpollOneshot != 0:
		qr.off = true
	case !et:
		q.rearm = true
	}
	return ev, true
}

// settle keeps the epoll readable after a scan that found a level-triggered
// file ready, as Linux puts it back on the ready list. epoll.mu held.
func (q *epollQueue) settle() {
	if q.rearm {
		q.rearm = false
		q.kick()
	}
}

func (q *epollQueue) close() {
	q.km.Lock()
	if !q.closed {
		q.closed = true
		q.release()
	}
	q.km.Unlock()
}

// epollExclusiveCheck is Linux's validation of EPOLLEXCLUSIVE: only on an add,
// with in/out/err/hup/wakeup/et alone, and not on an epoll file.
func epollExclusiveCheck(op int64, events uint32, epollTarget bool) lxErrno {
	if events&lxEpollExclusive == 0 || op == lxEpollCtlDel {
		return 0
	}
	if op == lxEpollCtlMod || epollTarget ||
		events&^(lxEpollIn|lxEpollOut|lxEpollErr|lxEpollHup|lxEpollWakeup|lxEpollEt|lxEpollExclusive) != 0 {
		return lxEINVAL
	}
	return 0
}
