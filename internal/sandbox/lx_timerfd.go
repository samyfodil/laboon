//go:build darwin || linux || windows

package sandbox

import (
	"sync"
	"time"
)

// timerfd: a counter of expirations by the timer's clock as the guest reads
// it (tclock), driven by a Go timer, readable while the count is non-zero
// (tfdOps).

const (
	lxTimerfdCreate  = 85
	lxTimerfdSettime = 86
	lxTimerfdGettime = 87

	lxTfdTimerAbstime     = 1
	lxTfdTimerCancelOnSet = 2

	itimerspecSize = 32 // {it_interval, it_value}, each a 16-byte timespec
)

func init() {
	syscalls[lxTimerfdCreate] = func(g *dguest, a [6]uint64) int64 {
		return g.timerfdCreate(int64(int32(a[0])), int64(int32(a[1])))
	}
	syscalls[lxTimerfdSettime] = func(g *dguest, a [6]uint64) int64 {
		return g.timerfdSettime(int64(int32(a[0])), int64(int32(a[1])), a[2], a[3])
	}
	syscalls[lxTimerfdGettime] = func(g *dguest, a [6]uint64) int64 {
		return g.timerfdGettime(int64(int32(a[0])), a[1])
	}
}

type timerfd struct {
	pollNote
	mu     sync.Mutex
	clock  int64
	e      expiry
	count  uint64
	flags  int64  // of the last settime
	gen    uint64 // bumped on every settime, so a stale timer callback is ignored
	t      *time.Timer
	cond   *sync.Cond
	closed bool
}

func (g *dguest) timerfdCreate(clock, flags int64) int64 {
	switch clock {
	case 0, 1, 7, 8, 9: // REALTIME, MONOTONIC, BOOTTIME, REALTIME_ALARM, BOOTTIME_ALARM
	default:
		return sErr(lxEINVAL)
	}
	if flags&^(lxONonblock|lxOCloexec) != 0 {
		return sErr(lxEINVAL)
	}
	t := &timerfd{pollNote: g.pollNote(), clock: clock}
	t.cond = sync.NewCond(&t.mu)
	d := &dfile{gp: "anon_inode:[timerfd]", stub: -1, tfd: t}
	d.nonblock.Store(flags&lxONonblock != 0)
	fd := g.ft.add(d, 0)
	if flags&lxOCloexec != 0 {
		g.ft.setCloexec(fd, true)
	}
	return int64(fd)
}

func (g *dguest) timerfdOf(fd int64) (*dfile, int64) {
	d, ok := g.ft.get(int(fd))
	if !ok {
		return nil, sErr(lxEBADF)
	}
	if d.tfd == nil {
		return nil, sErr(lxEINVAL)
	}
	return d, 0
}

func putTimespec(b []byte, d time.Duration) {
	d = max(d, 0)
	put64(b, uint64(d/time.Second))
	put64(b[8:], uint64(d%time.Second))
}

// clk is the clock the timer's setting is timed by.
func (t *timerfd) clk() tclock {
	return tclock{id: t.clock}.timing(t.flags&lxTfdTimerAbstime != 0)
}

// catchUp counts the expiries due by the timer's clock that its Go timer has
// not yet: a read, poll or gettime sees every one that has come, as on Linux.
// The caller holds mu.
func (t *timerfd) catchUp() time.Duration {
	now, _ := t.clk().now()
	if n := t.e.due(now); n > 0 {
		t.setCount(t.count + n)
	}
	return now
}

// current returns the itimerspec gettime reports: the interval and the time
// left until the next expiry. The caller holds mu.
func (t *timerfd) current() []byte {
	now := t.catchUp()
	b := make([]byte, itimerspecSize)
	putTimespec(b, t.e.interval)
	putTimespec(b[16:], t.e.left(now))
	return b
}

func (g *dguest) timerfdGettime(fd int64, cur uint64) int64 {
	d, e := g.timerfdOf(fd)
	if d == nil {
		return e
	}
	d.tfd.mu.Lock()
	b := d.tfd.current()
	d.tfd.mu.Unlock()
	if err := g.writeMem(cur, b); err != nil {
		return sErr(lxEFAULT)
	}
	return 0
}

func (g *dguest) timerfdSettime(fd, flags int64, newAddr, oldAddr uint64) int64 {
	d, e := g.timerfdOf(fd)
	if d == nil {
		return e
	}
	if flags&^(lxTfdTimerAbstime|lxTfdTimerCancelOnSet) != 0 {
		return sErr(lxEINVAL)
	}
	b, err := g.argRead(newAddr, itimerspecSize)
	if err != nil {
		return sErr(lxEFAULT)
	}
	interval, ok1 := readTimespec(b)
	value, ok2 := readTimespec(b[16:])
	if !ok1 || !ok2 {
		return sErr(lxEINVAL)
	}
	t := d.tfd
	t.mu.Lock()
	old := t.current()
	t.gen++
	if t.t != nil {
		t.t.Stop()
		t.t = nil
	}
	t.setCount(0)
	t.e, t.flags = expiry{interval: interval}, flags
	if value != 0 {
		clk := t.clk()
		now, _ := clk.now()
		t.e.set(now, value, flags&lxTfdTimerAbstime != 0)
		gen := t.gen
		t.t = time.AfterFunc(clk.wait(t.e.next-now), func() { t.fire(gen) })
	}
	t.mu.Unlock()
	if oldAddr != 0 {
		if err := g.writeMem(oldAddr, old); err != nil {
			return sErr(lxEFAULT)
		}
	}
	return 0
}

// setCount updates the expiration count, waking its readers and pollers when
// it expires. The caller holds mu.
func (t *timerfd) setCount(n uint64) {
	grew := n > t.count
	t.count = n
	if grew {
		t.cond.Broadcast()
		t.touch()
	}
}

// fire counts the expiries due (more than one if the timer fell behind a
// periodic interval) and waits for the next; a Go timer that fired before
// the timer's clock got to it waits again for the rest.
func (t *timerfd) fire(gen uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if gen != t.gen || t.closed || t.e.next == 0 {
		return
	}
	now := t.catchUp()
	if t.e.next != 0 {
		t.t = time.AfterFunc(t.clk().wait(t.e.next-now), func() { t.fire(gen) })
	}
}

func (t *timerfd) close() {
	t.mu.Lock()
	t.closed = true
	if t.t != nil {
		t.t.Stop()
	}
	t.cond.Broadcast()
	t.mu.Unlock()
}

func (g *dguest) timerfdRead(d *dfile, v [][2]uint64) int64 {
	if iovTotal(v) < 8 {
		return sErr(lxEINVAL)
	}
	t := d.tfd
	t.mu.Lock()
	for t.catchUp(); t.count == 0; t.catchUp() {
		if d.nonblock.Load() {
			t.mu.Unlock()
			return sErr(lxEAGAIN)
		}
		if !g.condWaitIntr(t.cond) {
			t.mu.Unlock()
			return restartSys
		}
	}
	val := t.count
	t.setCount(0)
	t.mu.Unlock()
	var b [8]byte
	put64(b[:], val)
	if e := g.scatter(v, 0, b[:]); e != 0 {
		return sErr(e)
	}
	return 8
}
