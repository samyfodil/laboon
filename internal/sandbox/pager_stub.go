//go:build darwin || windows

package sandbox

// The stub serves the guest's memory calls, so a lazy mapping's per-page state
// lives there: a page's host protection is its state, and a touch of a closed
// page asks the supervisor (lcPager) to fill the page's window of the backing
// (pager.go) and to hold a shared page the guest stores to dirty. The
// supervisor keeps what each address space holds writable, by the stub's id
// for the backing, so the pages stay dirty across a write-back and are let go
// when the stub closes them, unmaps the file, or the address space goes.

const lcPager = 0x4c430040

const (
	pgOpRead  = 0 // a touch of the page at off: fill its window
	pgOpWrite = 1 // a store to a shared page: fill it, hold [off, off+n) writable
	pgOpFill  = 2 // fill [off, off+n)
	pgOpLet   = 3 // [off, off+n) is held writable no longer
	pgOpHold  = 4 // hold [off, off+n) writable
	pgOpNone  = 5 // a store to an open private page, which the stub copies alone

	pagerBus = 1 << 62 // the access faults SIGBUS
)

func init() {
	syscalls[lcPager] = func(g *dguest, a [6]uint64) int64 {
		return g.pagerServe(a[0], a[1], a[2], a[3])
	}
}

// pagerServe does op for the stub's lazy mapping of open-file id. A touch
// answers the run of ready pages around off, in bytes: before it in the low
// half, from it on in the high.
func (g *dguest) pagerServe(id, off, op, n uint64) int64 {
	m := g.mp
	m.mu.Lock()
	r := m.backing[id]
	m.mu.Unlock()
	if r == nil || !r.sb.lazy {
		return sErr(lxENXIO)
	}
	sb, o := r.sb, int64(off)
	switch op {
	case pgOpRead, pgOpWrite:
		sb.mu.Lock()
		p := o / bpage
		if err := sb.faultLocked(p); err != nil {
			sb.mu.Unlock()
			return pagerBus
		}
		lo := p &^ (faultAround - 1)
		hi := min(lo+faultAround, int64(len(sb.pg)))
		b, f := p, p
		for b > lo && sb.pg[b-1]&pgReady != 0 {
			b--
		}
		for f < hi && sb.pg[f]&pgReady != 0 {
			f++
		}
		sb.mu.Unlock()
		if op == pgOpWrite {
			m.hold(id, sb, o, o+int64(n), 1)
		}
		return (p-b)*bpage | (f-p)*bpage<<32
	case pgOpFill:
		sb.mu.Lock()
		err := sb.fillLocked(o, o+int64(n))
		sb.mu.Unlock()
		if err != nil {
			return sErr(lxEIO)
		}
	case pgOpLet:
		m.hold(id, sb, o, o+int64(n), -1)
	case pgOpHold:
		m.hold(id, sb, o, o+int64(n), 1)
	}
	return 0
}

// hold counts the pages of [lo, hi) this address space holds writable through
// open-file id up (d 1) or down (d -1), and the backing's count with them.
func (m *memProc) hold(id uint64, sb *shBacking, lo, hi int64, d int32) {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := m.held[id]
	if h == nil {
		if d < 0 {
			return
		}
		h = map[int64]int32{}
		m.held[id] = h
	}
	for p := lo / bpage; p < pagesOf(hi); p++ {
		if d < 0 && h[p] <= 0 {
			continue
		}
		if h[p] += d; h[p] == 0 {
			delete(h, p)
		}
		sb.openWritable(p, d)
	}
}

// letGoLocked drops every page this address space holds writable through id.
// m.mu held.
func (m *memProc) letGoLocked(id uint64, sb *shBacking) {
	for p, c := range m.held[id] {
		sb.openWritable(p, -c)
	}
	delete(m.held, id)
}

// adoptHeld gives a fork child c the pages this address space holds
// writable: its copies of the mappings hold them too. m.mu and c.mu held.
func (m *memProc) adoptHeld(c *memProc) {
	for id, h := range m.held {
		r := m.backing[id]
		if r == nil {
			continue
		}
		ch := map[int64]int32{}
		for p, n := range h {
			ch[p] = n
			r.sb.openWritable(p, n)
		}
		c.held[id] = ch
	}
}

// errLazy is a copy of guest memory stopped at a lazy page the stub needs
// filled first.
type errLazy struct{ page, id, off, op, n uint64 }

func (e *errLazy) Error() string { return "guest range waits on a lazy page" }
