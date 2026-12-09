//go:build darwin || linux || windows

package sandbox

import (
	"math"
	"time"
)

// deadline is when a guest's timed wait ends, on the guest's CLOCK_MONOTONIC
// (monoNow); zero is none. A wait is over once that clock reaches it, so the
// guest, timing the wait by that clock, never sees it end early. Go's own
// clock will not do: on Windows it is the interrupt time, which moves a timer
// tick at a time while the guest's clock is the performance counter, and a Go
// timer can fire before the guest's clock gets to its end.
type deadline time.Duration

// deadlineIn is the deadline d from now.
func deadlineIn(d time.Duration) deadline {
	now := monoNow()
	if d > math.MaxInt64-now {
		return math.MaxInt64
	}
	return deadline(max(now+d, 1))
}

// deadlineOf is the end of a wait bounded by a socket timeout (0: none).
func deadlineOf(t time.Duration) deadline {
	if t <= 0 {
		return 0
	}
	return deadlineIn(t)
}

// left is the time until dl, on the guest's clock.
func (dl deadline) left() time.Duration { return time.Duration(dl) - monoNow() }

// passed reports whether dl is set and the guest's clock has reached it.
func (dl deadline) passed() bool { return dl != 0 && dl.left() <= 0 }

// timer is a Go timer for the time left until dl, nil (and a nil channel)
// for no deadline. It may fire before dl passes, so a wait checks passed
// when it fires and waits again for the rest.
func (dl deadline) timer() (*time.Timer, <-chan time.Time) {
	if dl == 0 {
		return nil, nil
	}
	t := time.NewTimer(max(dl.left(), 0))
	return t, t.C
}

// wall is dl as a Go time, for APIs that take one (a host descriptor's I/O
// deadline); the zero time for none.
func (dl deadline) wall() time.Time {
	if dl == 0 {
		return time.Time{}
	}
	return time.Now().Add(dl.left())
}

// A tclock is the clock a guest timer expires by, read as the guest reads it:
// clock id (clockNow), or a CPU-time clock (cpu), which runs at most cpus
// times as fast as time does and reads false once its thread is gone.
type tclock struct {
	id   int64
	cpu  func() (time.Duration, bool)
	cpus int
}

func (c tclock) now() (time.Duration, bool) {
	if c.cpu != nil {
		return c.cpu()
	}
	return clockNow(c.id), true
}

// timing is the clock a setting of a timer on c is timed by: c, except that
// a relative CLOCK_REALTIME one runs on CLOCK_MONOTONIC, as on Linux.
func (c tclock) timing(abs bool) tclock {
	if c.cpu == nil && c.id == 0 && !abs {
		c.id = 1
	}
	return c
}

// tnow is a timer's clock read for a relative setting and an absolute one,
// which differ for CLOCK_REALTIME only; ok is false once a CPU-time clock's
// thread is gone.
type tnow struct {
	rel, abs time.Duration
	ok       bool
}

func (n tnow) on(abs bool) time.Duration {
	if abs {
		return n.abs
	}
	return n.rel
}

// read reads c for a setting of either kind. A timer's clock is read without
// sr.mu held: a CPU-time clock takes other locks.
func (c tclock) read() tnow {
	a, ok := c.now()
	r := a
	if c.cpu == nil && c.id == 0 {
		r, _ = c.timing(false).now()
	}
	return tnow{r, a, ok}
}

// wait is how long a Go timer waits for c to advance by left. It may fire
// before c has (Go's clock is not the guest's), so the timer reads c then
// and waits again for the rest. A CPU-time clock is read no more often than
// once a tick, as Linux checks its timers on the scheduler tick.
func (c tclock) wait(left time.Duration) time.Duration {
	if left <= 0 {
		return 0
	}
	if c.cpu == nil {
		return left
	}
	return max(left/time.Duration(c.cpus), time.Second/lxUserHZ)
}

// expiry is a guest timer's schedule on its clock: next (0: disarmed), then
// every interval (0: once).
type expiry struct {
	next, interval time.Duration
}

// set arms e at d on its clock if abs, else d after now.
func (e *expiry) set(now, d time.Duration, abs bool) {
	if !abs {
		d = satAdd(now, d)
	}
	e.next = max(d, 1)
}

// due takes the expiries that have come by now: how many, with e moved past
// them (disarmed after a one-shot one).
func (e *expiry) due(now time.Duration) uint64 {
	if e.next == 0 || now < e.next {
		return 0
	}
	if e.interval == 0 {
		e.next = 0
		return 1
	}
	n := (now - e.next) / e.interval
	e.next = satAdd(e.next+n*e.interval, e.interval)
	return uint64(n) + 1
}

// left is the time until e's next expiry, which gettime reports: at least a
// nanosecond while e is armed.
func (e *expiry) left(now time.Duration) time.Duration {
	if e.next == 0 {
		return 0
	}
	return max(e.next-now, 1)
}

func satAdd(a, b time.Duration) time.Duration {
	if b > math.MaxInt64-a {
		return math.MaxInt64
	}
	return a + b
}
