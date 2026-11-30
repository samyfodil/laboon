//go:build darwin || linux

package sandbox

import (
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

// TestHostWakeKey checks that a host-backed wait queue is woken with the
// direction that changed, as Linux's socket and pipe wake-ups are: bytes
// arriving are an IN wake-up, room made an OUT one, though the host reports
// both levels. An EPOLLEXCLUSIVE registration takes only a one-direction
// wake-up alone (TestEpollExclusiveWake).
func TestHostWakeKey(t *testing.T) {
	sv, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(sv[0])
	defer unix.Close(sv[1])
	for _, fd := range sv {
		if err := unix.SetNonblock(fd, true); err != nil {
			t.Fatal(err)
		}
	}
	p := thePoller()
	if p == nil {
		t.Fatal("no host poller")
	}
	var q waitQueue
	var mu sync.Mutex
	var keys []uint16
	q.add(&waiter{wake: func(k uint16) bool {
		mu.Lock()
		keys = append(keys, k)
		mu.Unlock()
		return true
	}})
	gen, ok := p.add(hostSrc{fd: sv[0], stream: true}, &q)
	if !ok {
		t.Fatal("add")
	}
	defer p.del(sv[0], gen)
	take := func() []uint16 {
		drainHost()
		mu.Lock()
		defer mu.Unlock()
		k := keys
		keys = nil
		return k
	}
	take()
	if _, err := unix.Write(sv[1], []byte("x")); err != nil {
		t.Fatal(err)
	}
	got := take()
	if len(got) == 0 {
		t.Fatal("bytes in woke nothing")
	}
	for _, k := range got {
		if k&lxPollIn == 0 || k&(lxPollOut|lxPollWrnorm) != 0 {
			t.Fatalf("bytes in woke with key %#x", k)
		}
	}
	buf := make([]byte, 1<<16)
	for {
		if _, err := unix.Write(sv[0], buf); err != nil {
			break
		}
	}
	take()
	for {
		if _, err := unix.Read(sv[1], buf); err != nil {
			break
		}
	}
	got = take()
	if len(got) == 0 {
		t.Fatal("room made woke nothing")
	}
	for _, k := range got {
		if k&lxPollOut == 0 || k&(lxPollIn|lxPollRdnorm) != 0 {
			t.Fatalf("room made woke with key %#x", k)
		}
	}
}
