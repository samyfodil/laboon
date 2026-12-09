package sandbox

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
)

// TestTimeoutsNotEarly: no timed wait returns before its timeout has passed
// on the guest's CLOCK_MONOTONIC (testdata/timeouts.c), whatever clock the
// host's own timers keep.
func TestTimeoutsNotEarly(t *testing.T) {
	root, prog := guestRoot(t, "timeouts")
	var o bytes.Buffer
	code, err := Run(context.Background(), prog, Config{Args: []string{"timeouts"}, RootFS: HostRoot(root), Stdout: &o, Stderr: &o})
	if err != nil || code != 0 || !strings.Contains(o.String(), "done fails=0") {
		t.Fatalf("code=%d err=%v\n%s", code, err, o.String())
	}
}

// TestTimersNotEarly: no timer (timerfd, POSIX timers, setitimer, alarm)
// expires before its programmed time on the clock that times it, its gettime
// never overstates the time left, and its expiration and overrun counts take
// in no expiry before it is due (testdata/timers.c).
func TestTimersNotEarly(t *testing.T) {
	root, prog := guestRoot(t, "timers")
	var o bytes.Buffer
	code, err := Run(context.Background(), prog, Config{Args: []string{"timers"}, RootFS: HostRoot(root), Stdout: &o, Stderr: &o})
	if err != nil || code != 0 || !strings.Contains(o.String(), "done fails=0") {
		t.Fatalf("code=%d err=%v\n%s", code, err, o.String())
	}
}

// TestTimerfdCancelOnSet: a set of the realtime clock cancels the timerfds
// armed absolute on it with TFD_TIMER_CANCEL_ON_SET, and no others
// (testdata/tfdcancel.c). The set is the one a host watch reports, made here
// once the guest has armed them.
func TestTimerfdCancelOnSet(t *testing.T) {
	root, prog := guestRoot(t, "tfdcancel")
	o := &setOnArmed{}
	code, err := Run(context.Background(), prog, Config{Args: []string{"tfdcancel", "wait"}, RootFS: HostRoot(root), Stdout: o, Stderr: o})
	if err != nil || code != 0 || !strings.Contains(o.String(), "ALL OK") {
		t.Fatalf("code=%d err=%v\n%s", code, err, o.String())
	}
}

// setOnArmed collects a guest's output and sets the clock, as the host watch
// reports a set, once the guest says it armed its timers.
type setOnArmed struct {
	mu  sync.Mutex
	b   bytes.Buffer
	set bool
}

func (w *setOnArmed) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.b.Write(p)
	if !w.set && strings.Contains(w.b.String(), "armed\n") {
		w.set = true
		clockSets.mu.Lock()
		gen := clockSets.gen
		clockSets.mu.Unlock()
		clockSets.set(gen)
	}
	return len(p), nil
}

func (w *setOnArmed) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}
