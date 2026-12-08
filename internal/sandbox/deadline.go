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
