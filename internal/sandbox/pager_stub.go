//go:build darwin || windows

package sandbox

import (
	"encoding/binary"
	"sync"
)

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
// answers the run of ready pages around off, in bytes: before off in the low
// half, from off on in the high, which ends at the file's end rounded up to
// the guest's page when the run reaches it; g holds them (pin) until its next
// call. A guest page may be smaller than the backing's, off inside one: a
// touch past the file's end there faults SIGBUS.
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
		gp := int64(g.guestPageSize())
		end := min(f*bpage, (sb.eof+gp-1)/gp*gp)
		if o >= end {
			sb.mu.Unlock()
			return pagerBus
		}
		for q := b; q < f; q++ {
			sb.opened(q)
		}
		// The stub opens the answered pages after this returns: they are held
		// until the thread's next call, or a reclaim between could drop one
		// the stub then opens over a hole.
		pp := pagePin{sb, b, f}
		sb.pins = append(sb.pins, pp)
		sb.mu.Unlock()
		g.pins = append(g.pins, pp)
		if op == pgOpWrite {
			m.hold(id, sb, o, o+int64(n), 1)
		}
		g.dfs.settle()
		return (o - b*bpage) | (end-o)<<32
	case pgOpFill:
		// The stub maps the filled pages open after this returns: they are
		// opened, and held as a touch's are, or a reclaim before the view is
		// mapped could drop one it then shows as a hole.
		sb.mu.Lock()
		if err := sb.fillLocked(o, o+int64(n)); err != nil {
			sb.mu.Unlock()
			return sErr(lxEIO)
		}
		pp := pagePin{sb, o / bpage, min(pagesOf(o+int64(n)), int64(len(sb.pg)))}
		for q := pp.lo; q < pp.hi; q++ {
			sb.opened(q)
		}
		sb.pins = append(sb.pins, pp)
		sb.mu.Unlock()
		g.pins = append(g.pins, pp)
	case pgOpLet:
		m.hold(id, sb, o, o+int64(n), -1)
		sb.holdBlind(o, o+int64(n), -1)
	case pgOpHold:
		m.hold(id, sb, o, o+int64(n), 1)
		sb.holdBlind(o, o+int64(n), 1)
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

// Reclaim (pagecache.go) and msync reach the pages the stubs hold open through
// each stub's service (codeLazy), which answers with its lock held, so nothing
// waits on a stub while holding what a stub's call made under its lock needs:
// the pager's fill, hold and let take only the backing's and the address
// space's locks, and no caller asks a stub with either held.
const reclaims = true

const (
	lazyClose = 0 // close the pages; answers 1, closing none, if a mapping not served by the pager maps them
	lazyRearm = 1 // make the shared mappings' writable pages read-only
	lazyCut   = 2 // close every page from the start on, a private copy's too
)

// stubUser is an address space mapping a backing and the stub's id for it.
type stubUser struct {
	m   *memProc
	pid int
	id  uint64
}

// stubUsers lists the address spaces, but skip, whose stubs map sb.
func (sb *shBacking) stubUsers(skip *memProc) []stubUser {
	fs := sb.fs
	if fs == nil {
		return nil
	}
	ms := map[*memProc]int{}
	fs.mu.Lock()
	for _, dp := range fs.procs {
		if g := dp.g; g != nil && g.mp != nil && g.mp != skip && g.ps != nil && g.ps.ospid > 0 {
			ms[g.mp] = g.ps.ospid
		}
	}
	fs.mu.Unlock()
	var us []stubUser
	for m, pid := range ms {
		m.mu.Lock()
		for id, r := range m.backing {
			if r.sb == sb {
				us = append(us, stubUser{m, pid, id})
			}
		}
		m.mu.Unlock()
	}
	return us
}

// askStubs has each of us serve how on [lo, hi) of sb, and reports whether
// any kept the pages (or, stopped, could not answer).
func (sb *shBacking) askStubs(us []stubUser, lo, hi int64, how uint64) bool {
	kept := false
	for _, u := range us {
		var body [32]byte
		binary.LittleEndian.PutUint64(body[:], u.id)
		binary.LittleEndian.PutUint64(body[8:], uint64(lo))
		binary.LittleEndian.PutUint64(body[16:], uint64(hi))
		binary.LittleEndian.PutUint64(body[24:], how)
		if v, ok := sb.fs.lazyAsk(u.m, u.pid, body[:]); !ok || v != 0 {
			kept = true
		}
	}
	return kept
}

// closeAcross closes pages ps (sorted) of sb in every stub that maps it; a
// run some stub keeps open (it runs it, or cannot answer) is spared, and so
// is a page a supervisor copy holds (pin). A copy that pins a page while
// its run is being closed waits for the close to end, then opens it again.
func (sb *shBacking) closeAcross(ps []int64) {
	us := sb.stubUsers(nil)
	sb.mu.Lock()
	if sb.cutEnd == nil {
		sb.cutEnd = sync.NewCond(&sb.mu)
	}
	sb.mu.Unlock()
	for i := 0; i < len(ps); {
		j := i + 1
		for j < len(ps) && ps[j] == ps[j-1]+1 {
			j++
		}
		sb.mu.Lock()
		for i < j && sb.pinned(ps[i]) {
			sb.opened(ps[i])
			i++
		}
		k := i
		for k < j && !sb.pinned(ps[k]) {
			k++
		}
		if i == k {
			sb.mu.Unlock()
			continue
		}
		sb.cutLo, sb.cutHi = ps[i], ps[k-1]+1
		sb.mu.Unlock()
		kept := sb.askStubs(us, ps[i]*bpage, (ps[k-1]+1)*bpage, lazyClose)
		sb.mu.Lock()
		sb.cutLo, sb.cutHi = 0, 0
		sb.cutEnd.Broadcast()
		if kept {
			for _, p := range ps[i:k] {
				sb.opened(p)
			}
		}
		sb.mu.Unlock()
		i = k
	}
}

// pinLazy holds the page lz names for g's call before it is filled and
// opened (pin).
func (g *dguest) pinLazy(lz *errLazy) {
	m := g.mp
	m.mu.Lock()
	r := m.backing[lz.id]
	m.mu.Unlock()
	if r != nil && r.sb.lazy && lz.op != pgOpNone {
		p := int64(lz.off) / bpage
		g.pin(r.sb, p, p+1)
	}
}

// rearmAcross makes the pages of [lo, hi) of sb that other address spaces
// hold writable read-only again, as msync's write-back does in the caller's:
// a later store there asks to hold its page again, marking it dirty. Each
// lets its holds go first, so a store that races the re-arm holds its page
// anew; one that cannot re-arm (stopped), or keeps pages writable (a filled
// shared view, stub/windows/mem.zig), takes them back. sb.mu not held.
func (sb *shBacking) rearmAcross(skip *memProc, lo, hi int64) {
	sb.askLetting(skip, lo, hi, lazyRearm, lo/bpage, pagesOf(hi))
}

// cutAcross closes the pages of sb from off on in every address space that
// maps it, after a truncate cut the file there (lazyCut): their holds go
// first, and come back where a stub keeps pages open (one it cannot ask, or
// a filled executable view). sb.mu not held.
func (sb *shBacking) cutAcross(off int64) {
	sb.askLetting(nil, off, 1<<62, lazyCut, pagesOf(off), 1<<62)
}

// askLetting asks each stub that maps sb but skip to do how to [lo, hi),
// letting go of the pages [p, q) it holds writable first, and taking them
// back if it answers that it kept some. sb.mu not held.
func (sb *shBacking) askLetting(skip *memProc, lo, hi int64, how uint64, p, q int64) {
	for _, u := range sb.stubUsers(skip) {
		let := map[int64]int32{}
		u.m.mu.Lock()
		for pg, c := range u.m.held[u.id] {
			if pg >= p && pg < q {
				sb.openWritable(pg, -c)
				delete(u.m.held[u.id], pg)
				let[pg] = c
			}
		}
		u.m.mu.Unlock()
		if !sb.askStubs([]stubUser{u}, lo, hi, how) || len(let) == 0 {
			continue
		}
		u.m.mu.Lock()
		if h := u.m.held[u.id]; h != nil {
			for pg, c := range let {
				h[pg] += c
				sb.openWritable(pg, c)
			}
		}
		u.m.mu.Unlock()
	}
}
