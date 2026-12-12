//go:build darwin

package sandbox

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// earlyKickCheck runs program name with every stub kicked the moment it is
// spawned, before it has a handler for the kick: the stub takes it once it
// has one, and the program runs as it would unkicked.
func earlyKickCheck(t *testing.T, name string, rosetta bool) {
	stubSpawnHook = func(pid int) { unix.Kill(pid, kickSignal) }
	defer func() { stubSpawnHook = nil }()
	if !rosetta {
		inHvf(t)
	}
	root, exe := guestRoot(t, name)
	var out bytes.Buffer
	code, err := Run(context.Background(), exe, Config{Args: []string{"hello", "world"}, Stdout: &out, Stderr: &out, RootFS: HostRoot(root)})
	if err != nil || code != 7 || !strings.Contains(out.String(), "argv[1]=world") {
		t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
	}
}

func TestStubEarlyKick(t *testing.T) {
	earlyKickCheck(t, "hello", false)
}

func TestHvfStubEarlyKick(t *testing.T) {
	needHvf(t)
	earlyKickCheck(t, "hello_nopie", false)
}

// exitsWithin reports whether process pid exits within d. It may run off the
// test's goroutine.
func exitsWithin(t *testing.T, pid int, d time.Duration) bool {
	kq, err := unix.Kqueue()
	if err != nil {
		t.Error(err)
		return false
	}
	defer unix.Close(kq)
	ev := []unix.Kevent_t{{Ident: uint64(pid), Filter: unix.EVFILT_PROC, Flags: unix.EV_ADD | unix.EV_ONESHOT, Fflags: unix.NOTE_EXIT}}
	if _, err := unix.Kevent(kq, ev, nil, nil); err == unix.ESRCH {
		return true
	} else if err != nil {
		t.Error(err)
		return false
	}
	ts := unix.NsecToTimespec(d.Nanoseconds())
	out := make([]unix.Kevent_t, 1)
	for {
		n, err := unix.Kevent(kq, nil, out, &ts)
		if err == unix.EINTR {
			continue
		}
		return err == nil && n == 1
	}
}
