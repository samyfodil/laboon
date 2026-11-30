//go:build darwin || linux || windows

package sandbox

// pollNote is a file's readiness change hook, called under its owner's lock:
// touch wakes the file's wait queue and, on Windows, the run bus its blocked
// calls wait on.
type pollNote struct {
	notify func()
	wq     waitQueue
}

func (p *pollNote) touch() { p.touchKey(^uint16(0)) }

// touchKey is touch for a change that can make only the events key ready.
func (p *pollNote) touchKey(key uint16) {
	if p.notify != nil {
		p.notify()
	}
	p.wq.wakeAll(key)
}
