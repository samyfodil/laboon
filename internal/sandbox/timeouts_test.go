package sandbox

import (
	"bytes"
	"context"
	"strings"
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
