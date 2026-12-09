//go:build darwin || linux || windows

package sandbox

import "sync"

// clockSets tells the timerfds whose setting cancels on a set of the realtime
// clock (TFD_TIMER_CANCEL_ON_SET) that it was set, as Linux's
// timerfd_clock_was_set. The guest's realtime clock is the host's, which the
// guest cannot set, so a set is the host's: watched (watchHostClockSet) only
// while such a timerfd exists.
var clockSets clockSetWatch

type clockSetWatch struct {
	mu   sync.Mutex
	subs map[*timerfd]struct{}
	gen  uint64 // of the current host watch, so a stopped one's late set is ignored
	stop func()
}

// sync has t told of clock sets while its setting might cancel, and no
// longer once not.
func (w *clockSetWatch) sync(t *timerfd) {
	w.mu.Lock()
	defer w.mu.Unlock()
	t.mu.Lock()
	want := t.mightCancel()
	t.mu.Unlock()
	_, has := w.subs[t]
	switch {
	case want && !has:
		if len(w.subs) == 0 {
			w.gen++
			gen := w.gen
			w.stop = watchHostClockSet(func() { w.set(gen) })
		}
		if w.subs == nil {
			w.subs = map[*timerfd]struct{}{}
		}
		w.subs[t] = struct{}{}
	case !want && has:
		delete(w.subs, t)
		if len(w.subs) == 0 && w.stop != nil {
			w.stop()
			w.stop = nil
		}
	}
}

// set is a set of the clock, seen by the host watch of generation gen.
func (w *clockSetWatch) set(gen uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if gen != w.gen {
		return
	}
	for t := range w.subs {
		t.clockWasSet()
	}
}
