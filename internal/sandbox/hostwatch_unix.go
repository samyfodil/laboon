//go:build darwin || linux

package sandbox

import (
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// hostWatch is the wait queue of a kind whose readiness is a host
// descriptor's (a host pipe, a socket, a host stream). Its descriptors are
// registered, edge-triggered, with the process's host poller, whose events
// wake the queue; the kind's poll then asks the host for the level. A
// registration is known by a generation number, so an event that arrives
// after the description let go of its descriptor, which the host may since
// have given to another file, wakes nothing.
type hostWatch struct {
	q    waitQueue
	hint hostLevelHint
	mu   sync.Mutex
	regs []hostReg
	off  bool
}

// hostSrc is one host descriptor a kind's readiness comes from; stream marks
// a stream socket, whose hangup the host poller also watches.
type hostSrc struct {
	fd     int
	stream bool
}

// hostLevelHint says what a host descriptor is, for hostLevel on a host whose
// poll answers differently from Linux's: a pipe or FIFO end (levelPipe),
// open only for reading (levelRdonly) or only for writing (levelWronly).
type hostLevelHint uint8

const (
	levelPipe hostLevelHint = 1 << iota
	levelRdonly
	levelWronly
)

type hostReg struct {
	fd  int
	gen uint64
}

// hostQueue is d's host watch, its sources registered with the host poller
// on first use. ok is false when the host cannot watch them (a regular file,
// a device without readiness), which then is always ready.
func (d *dfile) hostQueue(srcs func() ([]hostSrc, hostLevelHint)) (*hostWatch, bool) {
	hw := d.hw.Load()
	if hw == nil {
		nw := &hostWatch{}
		nw.mu.Lock()
		if d.hw.CompareAndSwap(nil, nw) {
			s, h := srcs()
			nw.hint = h
			nw.watch(s)
		}
		nw.mu.Unlock()
		hw = d.hw.Load()
	}
	hw.mu.Lock()
	ok := !hw.off && len(hw.regs) > 0
	hw.mu.Unlock()
	return hw, ok
}

// watch registers srcs. hw.mu held.
func (hw *hostWatch) watch(srcs []hostSrc) {
	p := thePoller()
	if p == nil {
		return
	}
	for _, s := range srcs {
		if s.fd < 0 {
			continue
		}
		if gen, ok := p.add(s, &hw.q); ok {
			hw.regs = append(hw.regs, hostReg{s.fd, gen})
		}
	}
}

// unwatch takes every registration out of the poller. hw.mu held.
func (hw *hostWatch) unwatch() {
	p := thePoller()
	if p == nil {
		return
	}
	for _, r := range hw.regs {
		p.del(r.fd, r.gen)
	}
	hw.regs = nil
}

// rewatchHost moves d's registrations to the host descriptors now behind it
// (vlo_unix.go swaps a socket's) before the old ones close, and wakes its
// waiters, whose readiness may have changed with them.
func (d *dfile) rewatchHost(srcs []hostSrc) {
	hw := d.hw.Load()
	if hw == nil {
		return
	}
	hw.mu.Lock()
	if !hw.off {
		hw.unwatch()
		hw.watch(srcs)
	}
	hw.mu.Unlock()
	hw.q.wakeAll(^uint16(0))
}

// unwatchHost ends d's registrations, before its descriptors close.
func (d *dfile) unwatchHost() {
	hw := d.hw.Load()
	if hw == nil {
		return
	}
	hw.mu.Lock()
	hw.off = true
	hw.unwatch()
	hw.mu.Unlock()
}

// hostPoller is the process's one host wait on the descriptors of every
// hostWatch (hostpoller_linux.go, hostpoller_darwin.go).
var (
	pollerOnce sync.Once
	poller     atomic.Pointer[hostPoller]
)

// loop passes the host's events on as they come: it waits for the host's
// waits to be readable and drains them.
func (p *hostPoller) loop() {
	var fds []unix.PollFd
	for _, fd := range p.fds() {
		fds = append(fds, unix.PollFd{Fd: int32(fd), Events: unix.POLLIN})
	}
	for {
		if _, err := unix.Poll(fds, -1); err != nil && err != unix.EINTR {
			return
		}
		p.drain()
	}
}

// drainHost passes on the events the host poller has now, so a wait that does
// not block sees what the supervisor's own writes made ready.
func drainHost() {
	if p := poller.Load(); p != nil {
		p.drain()
	}
}

func thePoller() *hostPoller {
	pollerOnce.Do(func() {
		if p, err := newHostPoller(); err == nil {
			poller.Store(p)
			go p.loop()
		}
	})
	return poller.Load()
}
