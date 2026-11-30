//go:build darwin || linux || windows

package sandbox

import "testing"

// TestEpollExclusiveWake checks EPOLLEXCLUSIVE's single wake-up, whatever
// kind's wait queue the registrations are on (a host-backed kind's host
// poller wakes the same queue): of several epolls holding one file
// exclusively, a wake-up of the file reaches the first one a thread waits on
// and no further, an epoll no thread waits on passes it along, a wake-up for
// both directions reaches all, and a non-exclusive registration always gets
// it.
func TestEpollExclusiveWake(t *testing.T) {
	var q waitQueue
	d := &dfile{}
	mk := func(events uint32) (*epoll, *epItem) {
		ep := &epoll{interest: map[int]*epItem{}}
		it := &epItem{ep: ep, d: d, events: events}
		it.want.Store(itemWant(events))
		it.w.exclusive = events&lxEpollExclusive != 0
		it.w.wake = it.wake
		q.add(&it.w)
		return ep, it
	}
	idle, _ := mk(lxEpollIn | lxEpollExclusive)
	a, _ := mk(lxEpollIn | lxEpollExclusive)
	b, _ := mk(lxEpollIn | lxEpollExclusive)
	plain, _ := mk(lxEpollIn)
	woke := map[*epoll]int{}
	for _, ep := range []*epoll{a, b} {
		ep.wq.add(&waiter{exclusive: true, wake: func(uint16) bool {
			woke[ep]++
			return true
		}})
	}
	queued := func(ep *epoll) int {
		n := len(ep.rdl)
		ep.rdl = nil
		for _, it := range ep.interest {
			it.ready = false
		}
		return n
	}
	clearAll := func() {
		for _, ep := range []*epoll{idle, a, b, plain} {
			ep.rmu.Lock()
			for _, it := range ep.rdl {
				it.ready = false
			}
			ep.rdl = nil
			ep.rmu.Unlock()
		}
		clear(woke)
	}

	q.wakeAll(lxPollIn)
	if len(idle.rdl) != 1 || len(a.rdl)+len(b.rdl) != 1 || len(plain.rdl) != 1 || woke[a]+woke[b] != 1 {
		t.Fatalf("one IN wake-up: idle %d a %d b %d plain %d, threads woken %v", len(idle.rdl), len(a.rdl), len(b.rdl), len(plain.rdl), woke)
	}
	first := a
	if len(b.rdl) == 1 {
		first = b
	}
	clearAll()
	q.wakeAll(lxPollIn)
	if (first == a) == (len(a.rdl) == 1) || woke[a]+woke[b] != 1 {
		t.Fatalf("the next IN wake-up went to the same epoll: a %d b %d", len(a.rdl), len(b.rdl))
	}
	clearAll()
	q.wakeAll(lxPollIn | lxPollOut)
	if len(a.rdl) != 1 || len(b.rdl) != 1 || len(idle.rdl) != 1 || len(plain.rdl) != 1 {
		t.Fatalf("an IN|OUT wake-up: idle %d a %d b %d plain %d", len(idle.rdl), len(a.rdl), len(b.rdl), len(plain.rdl))
	}
	clearAll()
	q.wakeAll(lxPollOut)
	if n := queued(idle) + queued(a) + queued(b) + queued(plain); n != 0 {
		t.Fatalf("an OUT wake-up of IN registrations queued %d", n)
	}
}
