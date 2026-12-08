//go:build darwin || linux || windows

package sandbox

import (
	"testing"
	"time"
)

func newSendingTimer() (*sigRun, *ptimer) {
	sr := &sigRun{}
	p := &sigProc{timers: map[int]*ptimer{}}
	pt := &ptimer{sr: sr, p: p, sending: 1}
	p.timers[0] = pt
	return sr, pt
}

// waiting runs f under sr.mu on a goroutine and returns once f has released
// sr.mu by waiting on it; the caller then holds sr.mu.
func waiting(sr *sigRun, f func()) chan struct{} {
	started, done := make(chan struct{}, 1), make(chan struct{}, 1)
	go func() {
		sr.mu.Lock()
		started <- struct{}{}
		f()
		done <- struct{}{}
		sr.mu.Unlock()
	}()
	<-started
	sr.mu.Lock()
	return done
}

func TestTimerDisarmWaitsForSend(t *testing.T) {
	sr, pt := newSendingTimer()
	done := waiting(sr, func() { pt.arm(tnow{ok: true}, 0, 0, false, true) })
	select {
	case <-done:
		t.Fatal("disarm returned while an expiry was still sending")
	default:
	}
	pt.sent()
	sr.mu.Unlock()
	<-done
}

func TestTimerDeleteDuringSettime(t *testing.T) {
	sr, pt := newSendingTimer()
	set := waiting(sr, func() { pt.settime(tnow{ok: true}, time.Hour, time.Hour, false, false) })
	sr.mu.Unlock()
	del := waiting(sr, func() { pt.remove() })
	pt.sent()
	sr.mu.Unlock()
	<-set
	<-del
	sr.mu.Lock()
	defer sr.mu.Unlock()
	if pt.p.timers[0] != nil {
		t.Fatal("timer still listed after timer_delete")
	}
	if pt.t != nil || pt.e.next != 0 {
		pt.disarm()
		t.Fatal("deleted timer still armed")
	}
}

func TestTimerRacingSetsKeepOne(t *testing.T) {
	sr, pt := newSendingTimer()
	a := waiting(sr, func() { pt.arm(tnow{ok: true}, time.Hour, 0, false, false) })
	sr.mu.Unlock()
	b := waiting(sr, func() { pt.arm(tnow{ok: true}, 2*time.Hour, 0, false, false) })
	first := pt.gen
	pt.sent()
	sr.mu.Unlock()
	<-a
	<-b
	sr.mu.Lock()
	defer sr.mu.Unlock()
	defer pt.disarm()
	if pt.gen < first+2 {
		t.Fatalf("gen %d: the later setting did not disarm the earlier one (from %d)", pt.gen, first)
	}
}
