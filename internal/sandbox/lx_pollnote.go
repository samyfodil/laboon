//go:build darwin || linux || windows

package sandbox

// pollNote is a file's readiness change record, its stamp protected by its
// owner's lock: touch bumps the stamp, wakes the file's wait queue and, on
// Windows, the run bus.
type pollNote struct {
	stamp  uint64
	notify func()
	wq     waitQueue
}

func (p *pollNote) touch() { p.touchKey(^uint16(0)) }

// touchKey is touch for a change that can make only the events key ready.
func (p *pollNote) touchKey(key uint16) {
	p.stamp++
	if p.notify != nil {
		p.notify()
	}
	p.wq.wakeAll(key)
}
