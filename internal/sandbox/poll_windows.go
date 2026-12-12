//go:build windows

package sandbox

import "time"

// The x86-64 poll and select calls and the eventfd on Windows; poll, select
// and epoll themselves are the shared ones (fdpoll.go, epoll.go).

const (
	// x86-64 poll(2), select(2), pause(2) arrive under these keys
	// (run_windows_amd64.go).
	winPoll   = 0x4c43f007
	winSelect = 0x4c43f017
)

func init() {
	syscalls[winPoll] = func(g *dguest, a [6]uint64) int64 {
		ms := int64(int32(a[2]))
		timeout := time.Duration(-1)
		if ms >= 0 {
			timeout = time.Duration(ms) * time.Millisecond
		}
		r := g.pollFor(a[0], a[1], timeout, 0)
		if r == sErr(errRestart) {
			r = sErr(errRestartNoHand)
		}
		return r
	}
	syscalls[winSelect] = func(g *dguest, a [6]uint64) int64 {
		timeout := time.Duration(-1)
		if a[4] != 0 {
			b, err := g.readMem(a[4], 16)
			if err != nil {
				return sErr(lxEFAULT)
			}
			sec, usec := int64(le64(b)), int64(le64(b[8:]))
			if sec < 0 || usec < 0 {
				return sErr(lxEINVAL)
			}
			timeout = time.Duration(sec)*time.Second + time.Duration(min(usec, 999999))*time.Microsecond
		}
		start := monoNow()
		r := g.selectFor(int64(int32(a[0])), a[1], a[2], a[3], timeout, 0)
		if a[4] != 0 && r >= 0 {
			left := max(timeout-(monoNow()-start), 0)
			g.writeMem(a[4], timevalBytes(left))
		}
		return r
	}
}

// pollMask is the socket's Linux poll mask. n.mu is held.
func (s *dsock) pollMask() uint16 {
	var m uint16
	if s.soErr != 0 || s.loop && s.rx.err != 0 {
		m |= lxPollErr
	}
	if s.state == skListening {
		if len(s.backlog) > 0 || s.acceptE != 0 {
			m |= pollInSet
		}
		return m
	}
	if s.typ == lxSockDgram {
		if len(s.rx.segs) > 0 {
			m |= pollInSet
		}
		return m | pollOutSet
	}
	if s.syn != nil && s.syn.failed {
		return m | s.syn.closedMask()
	}
	switch s.state {
	case skConnecting:
		return m
	case skNew:
		return m | pollOutSet | lxPollHup
	}
	if len(s.rx.segs) > 0 || s.rx.eof || s.rx.err != 0 || s.shutRd {
		m |= pollInSet
	}
	if s.rx.eof || s.shutRd {
		m |= lxPollRdhup
	}
	switch {
	case s.local():
		if p := s.pair; p == nil || p.closed || p.rx.n < sockRcvBuf {
			m |= pollOutSet
		}
		if s.peerGone || s.shutRd && s.shutWr {
			m |= lxPollHup
		}
	default:
		if s.txErr != 0 || !s.shutWr && len(s.tx) < sockSndBuf {
			m |= pollOutSet
		}
		if s.rx.err != 0 || s.shutWr && s.rx.eof {
			m |= lxPollHup
		}
	}
	return m
}

// ---- eventfd --------------------------------------------------------------------

// eventfd is a guest eventfd: a counter under the run's socket lock, whose
// blocked reads and writes wait on the run's bus; its pollers wait on wq.
type eventfd struct {
	n     *dnet
	count uint64
	sem   bool
	id    int64
	wq    waitQueue
}

const eventfdMax = ^uint64(0) - 1

func (g *dguest) eventfd2(initval uint64, flags int64) int64 {
	if flags&^(lxONonblock|lxOCloexec|lxEfdSemaphore) != 0 {
		return sErr(lxEINVAL)
	}
	ev := &eventfd{n: g.netState(), count: initval, sem: flags&lxEfdSemaphore != 0, id: eventfdIDs.get()}
	d := &dfile{gp: "anon_inode:[eventfd]", stub: -1, ev: ev}
	d.nonblock.Store(flags&lxONonblock != 0)
	fd := g.ft.add(d, 0)
	if fd >= 0 && flags&lxOCloexec != 0 {
		g.ft.setCloexec(fd, true)
	}
	return int64(fd)
}

// touch wakes the eventfd's waiters after a read (key POLLOUT) or a write
// (POLLIN), as Linux's. Called with n.mu held.
func (ev *eventfd) touch(key uint16) {
	ev.n.notify()
	ev.wq.wakeAll(key)
}

func (g *dguest) eventfdRead(d *dfile, vec [][2]uint64) int64 {
	if iovTotal(vec) < 8 {
		return sErr(lxEINVAL)
	}
	ev := d.ev
	n := ev.n
	n.mu.Lock()
	for ev.count == 0 {
		if d.nonblock.Load() {
			n.mu.Unlock()
			return sErr(lxEAGAIN)
		}
		if e := g.wait(n, 0); e != 0 {
			n.mu.Unlock()
			return sErr(e)
		}
	}
	v := ev.count
	if ev.sem {
		v = 1
	}
	ev.count -= v
	ev.touch(lxPollOut)
	n.mu.Unlock()
	var b [8]byte
	put64(b[:], v)
	if e := g.scatter(vec, 0, b[:]); e != 0 {
		return sErr(e)
	}
	return 8
}

func (g *dguest) eventfdWrite(d *dfile, vec [][2]uint64) int64 {
	if iovTotal(vec) < 8 {
		return sErr(lxEINVAL)
	}
	b, e := g.gather(vec, 0, 8)
	if e != 0 {
		return sErr(e)
	}
	v := le64(b)
	if v == ^uint64(0) {
		return sErr(lxEINVAL)
	}
	ev := d.ev
	n := ev.n
	n.mu.Lock()
	defer n.mu.Unlock()
	for ev.count > eventfdMax-v {
		if d.nonblock.Load() {
			return sErr(lxEAGAIN)
		}
		if e := g.wait(n, 0); e != 0 {
			return sErr(e)
		}
	}
	ev.count += v
	ev.touch(lxPollIn)
	return 8
}

// evOps is an eventfd.
type evOps struct{ anonOps }

func (evOps) read(g *dguest, d *dfile, v [][2]uint64, _ int64) int64 { return g.eventfdRead(d, v) }
func (evOps) write(g *dguest, d *dfile, v [][2]uint64) int64 {
	return eachVec(v, func(b [][2]uint64) int64 { return g.eventfdWrite(d, b) })
}

func (evOps) poll(_ *dguest, d *dfile, w *waiter) (uint16, pollKind) {
	n := d.ev.n
	n.mu.Lock()
	defer n.mu.Unlock()
	queue(&d.ev.wq, w)
	var m uint16
	if d.ev.count > 0 {
		m |= lxPollIn
	}
	if d.ev.count < eventfdMax {
		m |= lxPollOut
	}
	return m, pollQueue
}

func (evOps) fdinfo(_ *dguest, _ *pidns, d *dfile) string {
	ev := d.ev
	ev.n.mu.Lock()
	defer ev.n.mu.Unlock()
	return eventfdInfo(ev.count, ev.id, ev.sem)
}
