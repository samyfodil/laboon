//go:build darwin || linux || windows

package sandbox

import (
	"sync"
	"time"
)

// timerfd: a counter of expirations driven by a Go timer, readable while the
// count is non-zero (tfdOps).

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
	mu       sync.Mutex
	clock    int64
	interval time.Duration
	deadline time.Time // next expiry; zero when disarmed
	count    uint64
	flags    int64  // of the last settime
	gen      uint64 // bumped on every settime, so a stale timer callback is ignored
	t        *time.Timer
	cond     *sync.Cond
	closed   bool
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
	f, e := anonFile("anon_inode:[timerfd]")
	if e != 0 {
		return sErr(e)
	}
	t := &timerfd{pollNote: g.pollNote(), clock: clock}
	t.cond = sync.NewCond(&t.mu)
	d := &dfile{f: f, gp: "anon_inode:[timerfd]", stub: -1, tfd: t}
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

// current returns the itimerspec gettime reports: the interval and the time
// left until the next expiry. The caller holds mu.
func (t *timerfd) current() []byte {
	b := make([]byte, itimerspecSize)
	putTimespec(b, t.interval)
	if !t.deadline.IsZero() {
		putTimespec(b[16:], max(time.Until(t.deadline), time.Nanosecond))
	}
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
	t.interval, t.deadline, t.flags = interval, time.Time{}, flags
	if value != 0 {
		delay := value
		if flags&lxTfdTimerAbstime != 0 {
			delay = value - clockNow(t.clock)
		}
		t.deadline = time.Now().Add(delay)
		gen := t.gen
		t.t = time.AfterFunc(max(delay, 0), func() { t.fire(gen, d) })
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
// periodic interval) and schedules the next.
func (t *timerfd) fire(gen uint64, d *dfile) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if gen != t.gen || t.closed || t.deadline.IsZero() {
		return
	}
	now := time.Now()
	n := uint64(1)
	if t.interval > 0 {
		if late := now.Sub(t.deadline); late > 0 {
			n += uint64(late / t.interval)
		}
		t.deadline = t.deadline.Add(time.Duration(n) * t.interval)
		t.t = time.AfterFunc(max(time.Until(t.deadline), 0), func() { t.fire(gen, d) })
	} else {
		t.deadline = time.Time{}
	}
	t.setCount(t.count + n)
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
	for t.count == 0 {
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
