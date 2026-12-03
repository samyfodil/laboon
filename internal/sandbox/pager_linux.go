package sandbox

import (
	"sort"
	"sync"

	"golang.org/x/sys/unix"
)

// A lazy mapping of a non-host file maps its vnode's backing (pager.go) with
// no access at first: the guest's first touch of a page faults into the
// supervisor (lxSigFault), which fills the page's fault-around window from the
// file and opens the pages up. A page of a writable shared mapping opens
// read-only, and its first store faults again to mark it dirty, so only
// stored pages are written back. A private mapping is the host's
// copy-on-write over the backing, as Linux's is over the page cache. The
// fault address is looked up in this table, never taken from guest memory.

const (
	mpClosed uint8 = iota // no access: a touch faults in
	mpRead                // open without write: a store faults to mark it dirty
	mpFull                // open at the guest's protection
)

func (s *shMap) writableShared() bool { return !s.priv && s.prot&unix.PROT_WRITE != 0 }

// hostProt is the host protection of a page of s in state st.
func (s *shMap) hostProt(st uint8) uint64 {
	switch st {
	case mpRead:
		return s.prot &^ unix.PROT_WRITE
	case mpFull:
		return s.prot
	}
	return unix.PROT_NONE
}

// filePage is the backing page mapped at index i of s.
func (s *shMap) filePage(i int) int64 { return s.off/bpage + int64(i) }

// dropWritable gives up the writable pages s holds, as it goes away.
func (s *shMap) dropWritable() {
	if s.st == nil || !s.writableShared() {
		return
	}
	for i, st := range s.st {
		if st == mpFull {
			s.sb.openWritable(s.filePage(i), -1)
		}
	}
}

// holdWritable counts the writable pages of s, a fork child's copy.
func (s *shMap) holdWritable() {
	if !s.writableShared() {
		return
	}
	for i, st := range s.st {
		if st == mpFull {
			s.sb.openWritable(s.filePage(i), 1)
		}
	}
}

// lazyAt is the index of the lazy mapping holding addr, or -1.
func (m *memProc) lazyAt(addr uint64) int {
	for i := range m.shMaps {
		if s := &m.shMaps[i]; s.st != nil && addr >= s.lo && addr < s.hi {
			return i
		}
	}
	return -1
}

// setPages moves pages [i, j) of s to state st and gives them its host
// protection, in runs. g.mp.mu held.
func (g *dguest) setPages(s *shMap, i, j int, st uint8) { g.mp.setPagesVia(g.host, s, i, j, st) }

// hostFn runs a host call in an address space.
type hostFn func(nr uintptr, args ...uint64) int64

// hopHost runs a host call on the address space's host-op thread, for a
// caller that is none of its threads.
func (m *memProc) hopHost(nr uintptr, args ...uint64) int64 {
	h := m.hopP.Load()
	if h == nil {
		return sErr(lxEIO)
	}
	return h.call(nil, nr, args...)
}

func (m *memProc) setPagesVia(host hostFn, s *shMap, i, j int, st uint8) {
	for i < j {
		k := i
		for k < j && s.st[k] == s.st[i] {
			k++
		}
		if s.st[i] != st {
			if st != mpClosed {
				m.lazyOpens++
			}
			host(unix.SYS_MPROTECT, s.lo+uint64(i)*pageSize, uint64(k-i)*pageSize, s.hostProt(st))
			for x := i; x < k; x++ {
				if s.writableShared() {
					if st == mpFull {
						s.sb.openWritable(s.filePage(x), 1)
					} else if s.st[x] == mpFull {
						s.sb.openWritable(s.filePage(x), -1)
					}
				}
				s.st[x] = st
			}
		}
		i = k
	}
}

// openState is the state a ready page of s opens in.
func (s *shMap) openState() uint8 {
	if s.writableShared() {
		return mpRead
	}
	return mpFull
}

// fillOpen makes pages [i, j) of s ready in the backing and opens those that
// are, the demanded page d (when in range) first: its failure is reported,
// a neighbour's only leaves that neighbour closed. A page past the end of the
// file opens too, for the host to fault it SIGBUS. g.mp.mu held.
func (g *dguest) fillOpen(s *shMap, i, j, d int) error {
	sb := s.sb
	sb.mu.Lock()
	if d >= 0 {
		if err := sb.faultLocked(s.filePage(d)); err != nil && err != errPastEOF {
			sb.mu.Unlock()
			return err
		}
	} else {
		sb.fillLocked(s.filePage(i)*bpage, s.filePage(j)*bpage)
	}
	ready := make([]bool, j-i)
	for x := i; x < j; x++ {
		p := s.filePage(x)
		ready[x-i] = s.st[x] == mpClosed && (p >= pagesOf(sb.eof) && x == d || p < int64(len(sb.pg)) && sb.pg[p]&pgReady != 0)
		if ready[x-i] {
			sb.opened(p)
		}
	}
	sb.mu.Unlock()
	for x := i; x < j; {
		if !ready[x-i] {
			x++
			continue
		}
		y := x + 1
		for y < j && ready[y-i] {
			y++
		}
		g.setPages(s, x, y, s.openState())
		x = y
	}
	return nil
}

// pagerFault serves a guest fault at addr on a lazy mapping: it reports
// whether the fault was one (the guest then retries the access), and a signal
// to deliver instead when the page cannot be read (SIGBUS, as Linux's
// filemap fault). A fault on a page already open is stale when some page
// opened after this thread's last fault was served (another thread opened it
// while this one's fault was on its way), and the access is tried again; with
// none opened since, the page was open when the guest touched it, and the
// fault is the guest's own.
func (g *dguest) pagerFault(addr uint64) (bool, int) {
	m := g.mp
	defer g.dfs.settle()
	m.mu.Lock()
	defer m.mu.Unlock()
	g.awaitFork()
	seen := g.lazySeen
	defer func() { g.lazySeen = m.lazyOpens }()
	k := m.lazyAt(addr)
	if k < 0 {
		return false, 0
	}
	s := &m.shMaps[k]
	if s.prot&(unix.PROT_READ|unix.PROT_WRITE|unix.PROT_EXEC) == 0 {
		return false, 0
	}
	d := int((addr - s.lo) / pageSize)
	switch s.st[d] {
	case mpClosed:
		fp := s.filePage(d)
		lo := max(d-int(fp%faultAround), 0)
		hi := min(lo+faultAround, len(s.st))
		if g.fillOpen(s, lo, hi, d) != nil {
			return false, sigBUS
		}
		return true, 0
	case mpRead:
		if s.writableShared() {
			g.setPages(s, d, d+1, mpFull)
			return true, 0
		}
	}
	return seen != m.lazyOpens, 0
}

// pageIn opens every closed lazy page of [lo, hi) the guest's protection
// lets a copy reach (and, for write, every read-only one it may store to),
// so a supervisor copy from or into guest memory sees the file's bytes as
// the guest would. It reports whether it opened anything, for the copy to be
// tried again. g.mp.mu not held.
func (g *dguest) pageIn(lo, hi uint64, write bool) bool {
	m := g.mp
	defer g.dfs.settle()
	m.mu.Lock()
	defer m.mu.Unlock()
	g.awaitFork()
	lo &^= pageSize - 1
	did := false
	for k := range m.shMaps {
		s := &m.shMaps[k]
		if s.st == nil || s.hi <= lo || s.lo >= hi {
			continue
		}
		if write && s.prot&unix.PROT_WRITE == 0 || !write && s.prot&unix.PROT_READ == 0 {
			continue
		}
		i, j := int((max(lo, s.lo)-s.lo)/pageSize), int((alignUp(min(hi, s.hi))-s.lo)/pageSize)
		g.pin(s.sb, s.filePage(i), s.filePage(j))
		for x := i; x < j; x++ {
			if s.st[x] == mpClosed || write && s.st[x] == mpRead && s.writableShared() {
				did = true
				break
			}
		}
		g.fillOpen(s, i, j, -1)
		if write && s.writableShared() {
			for x := i; x < j; x++ {
				if s.st[x] == mpRead {
					g.setPages(s, x, x+1, mpFull)
				}
			}
		}
	}
	return did
}

// hasLazy reports whether a lazy mapping overlaps [lo, hi).
func (m *memProc) hasLazy(lo, hi uint64) bool {
	for _, s := range m.shMaps {
		if s.st != nil && s.lo < hi && s.hi > lo {
			return true
		}
	}
	return false
}

// pageInOut opens the lazy pages a result about to be copied to [addr,
// addr+n) lands on: the stub copies a deferred result itself, and a fault
// there would fail the call.
func (g *dguest) pageInOut(addr, n uint64) {
	if n > 0 && g.mp.hadLazy.Load() {
		g.pageIn(addr, addr+n, true)
	}
}

// reprotLazy is mprotect over [lo, hi), which a lazy mapping overlaps. The
// rest of the range gets prot from the host; the lazy pages close, to reopen
// at prot on their next touch, so none is ever open over bytes not yet read.
// Made executable, a private mapping's pages are filled and opened now
// instead, for the code to be rewritten, and nothing private of the range is
// executable yet: the caller makes it so once rewritten. Shared memory (sh)
// is not rewritten: its pages open executable on their next touch. A shared
// mapping through a descriptor not open for writing refuses write, as the
// host would. g.mp.mu held.
func (g *dguest) reprotLazy(lo, hi, prot uint64, sh runSet) int64 {
	m := g.mp
	for _, s := range m.shMaps {
		if s.st != nil && s.lo < hi && s.hi > lo && !s.priv && s.ro && prot&unix.PROT_WRITE != 0 {
			return sErr(lxEACCES)
		}
	}
	for at := lo; at < hi; {
		k, next := -1, hi
		for i, s := range m.shMaps {
			if s.st == nil || s.hi <= at || s.lo >= hi {
				continue
			}
			if s.lo <= at {
				k = i
				break
			}
			next = min(next, s.lo)
		}
		if k < 0 {
			for x := at; x < next; {
				i := sort.Search(len(sh), func(i int) bool { return sh[i].hi > x })
				y, p := next, prot
				if i < len(sh) && sh[i].lo <= x {
					y = min(sh[i].hi, next)
				} else {
					if prot&unix.PROT_WRITE == 0 {
						p &^= unix.PROT_EXEC
					}
					if i < len(sh) {
						y = min(sh[i].lo, next)
					}
				}
				if r := g.host(unix.SYS_MPROTECT, x, y-x, p); r < 0 {
					return r
				}
				x = y
			}
			at = next
			continue
		}
		s := m.shMaps[k]
		end := min(hi, s.hi)
		if s.lo < at {
			m.shMaps[k] = s.piece(s.lo, at)
			m.shMaps = append(m.shMaps, s.piece(at, s.hi))
			k = len(m.shMaps) - 1
		}
		if end < s.hi {
			m.shMaps = append(m.shMaps, m.shMaps[k].piece(end, s.hi))
			m.shMaps[k] = m.shMaps[k].piece(at, end)
		}
		p := &m.shMaps[k]
		p.st = append([]uint8(nil), p.st...)
		if p.writableShared() {
			for x, st := range p.st {
				if st == mpFull {
					p.sb.openWritable(p.filePage(x), -1)
				}
			}
		}
		clear(p.st)
		if r := g.host(unix.SYS_MPROTECT, at, end-at, unix.PROT_NONE); r < 0 {
			return r
		}
		// Made executable and not writable, the range is filled and opened
		// without execute: the caller rewrites it before any of it runs.
		// Writable code is not rewritten, so its pages open on touch.
		p.prot = prot &^ unix.PROT_EXEC
		if prot&unix.PROT_EXEC != 0 && prot&unix.PROT_WRITE == 0 && p.priv {
			g.fillOpen(p, 0, len(p.st), -1)
			for x := range p.st {
				if p.st[x] == mpRead {
					g.setPages(p, x, x+1, mpFull)
				}
			}
		}
		p.prot = prot
		at = end
	}
	return 0
}

// closeLazy closes every lazy page of [lo, hi) (mremap moves a mapping only
// whole: one host protection across it). g.mp.mu held.
func (g *dguest) closeLazy(lo, hi uint64) {
	for k := range g.mp.shMaps {
		s := &g.mp.shMaps[k]
		if s.st != nil && s.lo < hi && s.hi > lo {
			g.setPages(s, int((max(lo, s.lo)-s.lo)/pageSize), int((min(hi, s.hi)-s.lo)/pageSize), mpClosed)
		}
	}
}

// shSync is a file range of a backing msync writes back.
type shSync struct {
	sb     *shBacking
	lo, hi int64
}

// armShMaps lists the part of each backing that [lo, hi) maps, for
// syncShMaps, and makes this address space's writable lazy pages there
// read-only, so a store from here on faults and marks its page dirty again
// rather than being lost. g.mp.mu held.
func (g *dguest) armShMaps(lo, hi uint64) []shSync {
	var ws []shSync
	for k := range g.mp.shMaps {
		s := &g.mp.shMaps[k]
		if s.hi <= lo || s.lo >= hi || s.priv {
			continue
		}
		ol, oh := max(lo, s.lo), min(hi, s.hi)
		if s.st != nil && s.writableShared() {
			i, j := int((ol-s.lo)/pageSize), int((alignUp(oh)-s.lo)/pageSize)
			for x := i; x < j; x++ {
				if s.st[x] == mpFull {
					g.setPages(s, x, x+1, mpRead)
				}
			}
		}
		foff := s.off + int64(ol-s.lo)
		ws = append(ws, shSync{s.sb, foff, foff + int64(oh-ol)})
	}
	return ws
}

// syncShMaps writes each range back to its file and makes it durable, as
// msync(MS_SYNC) writes a range's dirty pages, after the other address
// spaces' writable pages there are made read-only too. A backing evicted
// meanwhile was written back whole. g.mp.mu not held.
func (g *dguest) syncShMaps(ws []shSync) error {
	var first error
	for _, w := range ws {
		w.sb.rearmAcross(g.mp, w.lo, w.hi)
		if err := w.sb.syncRange(w.lo, w.hi); err != nil && err != errEvicted && first == nil {
			first = err
		}
	}
	return first
}

// addLazyMap records a lazy mapping at [lo, hi) like t (its file offset,
// backing, protection and kind), all closed.
func (m *memProc) addLazyMap(lo, hi uint64, fs *dfs, t shMap) {
	if lo >= hi {
		return
	}
	m.removeShMap(lo, hi, fs)
	t.lo, t.hi, t.st = lo, hi, make([]uint8, (hi-lo)/pageSize)
	m.hadLazy.Store(true)
	t.sb.addUser(m)
	m.shMaps = append(m.shMaps, t)
}

// lazyView shows the guest's own protection over its lazy mappings in the
// host's list of them, where pages not yet touched are closed: a host entry
// is cut at the lazy mappings' bounds, and the pieces of one lazy mapping are
// joined back into one, as the guest's single mapping. g.mp.mu not held.
func (g *dguest) lazyView(es []mapEnt) []mapEnt {
	g.mp.mu.Lock()
	defer g.mp.mu.Unlock()
	if !g.mp.hasLazy(0, ^uint64(0)) {
		return es
	}
	type cut struct {
		e mapEnt
		k int
	}
	var cs []cut
	for _, e := range es {
		for e.lo < e.hi {
			k, end := -1, e.hi
			for i, s := range g.mp.shMaps {
				if s.st == nil || s.hi <= e.lo || s.lo >= e.hi {
					continue
				}
				if s.lo <= e.lo {
					k, end = i, min(e.hi, s.hi)
					break
				}
				end = min(end, s.lo)
			}
			p := e
			p.hi = end
			if k >= 0 {
				p.attr = p.attr&^7 | g.mp.shMaps[k].prot&7
			}
			cs = append(cs, cut{p, k})
			e.off += end - e.lo
			e.lo = end
		}
	}
	var out []mapEnt
	for i, c := range cs {
		if i > 0 && c.k >= 0 && cs[i-1].k == c.k && out[len(out)-1].hi == c.e.lo {
			out[len(out)-1].hi = c.e.hi
			continue
		}
		out = append(out, c.e)
	}
	return out
}

// reclaims: a page is closed in every address space through its host-op
// thread, and its memfd page punched out (pagecache.go).
const reclaims = true

// addUser records that m maps sb lazily, for closeAcross to reach.
func (sb *shBacking) addUser(m *memProc) {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	if sb.users == nil {
		sb.users = map[*memProc]struct{}{}
	}
	sb.users[m] = struct{}{}
}

// dropUser forgets m, whose mappings are gone.
func (sb *shBacking) dropUser(m *memProc) {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	delete(sb.users, m)
}

// eachLazy runs fn on every lazy mapping of sb in every address space that
// maps it, but skip's, under that address space's lock. An address space
// that comes to map sb meanwhile (a fork child, which copies its parent's
// page states under the parent's lock) is visited too. sb.mu not held.
func (sb *shBacking) eachLazy(skip *memProc, fn func(m *memProc, s *shMap)) {
	done := map[*memProc]bool{skip: true}
	for {
		sb.mu.Lock()
		var us []*memProc
		for m := range sb.users {
			if !done[m] {
				us = append(us, m)
				done[m] = true
			}
		}
		sb.mu.Unlock()
		if len(us) == 0 {
			return
		}
		for _, m := range us {
			m.mu.Lock()
			for k := range m.shMaps {
				if s := &m.shMaps[k]; s.sb == sb && s.st != nil {
					fn(m, s)
				}
			}
			m.mu.Unlock()
		}
	}
}

// closeAcross closes pages ps (sorted) of sb in every mapping of it. A page
// an executable mapping holds open stays: its code was rewritten in place; so
// does one a stopped process holds open, its host-op thread stopped too.
func (sb *shBacking) closeAcross(ps []int64) {
	sb.eachLazy(nil, func(m *memProc, s *shMap) {
		lo, hi := s.filePage(0), s.filePage(len(s.st))
		var keep []int64
		sb.mu.Lock()
		pinned := map[int64]bool{}
		for _, p := range ps {
			if sb.pinned(p) {
				pinned[p] = true
			}
		}
		sb.mu.Unlock()
		for _, p := range ps {
			if p < lo || p >= hi {
				continue
			}
			x := int(p - lo)
			if s.st[x] == mpClosed {
				continue
			}
			if s.prot&unix.PROT_EXEC != 0 || pinned[p] || m.forking() || m.stopped {
				keep = append(keep, p)
				continue
			}
			m.setPagesVia(m.hopHost, s, x, x+1, mpClosed)
		}
		if len(keep) > 0 {
			sb.mu.Lock()
			for _, p := range keep {
				sb.opened(p)
			}
			sb.mu.Unlock()
		}
	})
}

// punchLocked gives the memory of [off, off+n) of the object back to the
// host: the pages read zero until filled again. sb.mu held.
func (sb *shBacking) punchLocked(off, n int64) error {
	return unix.Fallocate(sb.fd(), unix.FALLOC_FL_PUNCH_HOLE|unix.FALLOC_FL_KEEP_SIZE, off, n)
}

// rearmAcross makes the pages of [lo, hi) of sb that other address spaces
// hold writable read-only again, as msync's write-back does in the caller's:
// a later store there faults and marks its page dirty. A stopped process's
// pages stay writable, held so, and dirty, as do those of one mid-fork, whose
// child's copy of the page states the host fork is yet to match. sb.mu not
// held.
func (sb *shBacking) rearmAcross(skip *memProc, lo, hi int64) {
	sb.eachLazy(skip, func(m *memProc, s *shMap) {
		if !s.writableShared() || m.stopped || m.forking() {
			return
		}
		for x := range s.st {
			if p := s.filePage(x); s.st[x] == mpFull && p >= lo/bpage && p < pagesOf(hi) {
				m.setPagesVia(m.hopHost, s, x, x+1, mpRead)
			}
		}
	})
}

// awaitFork waits, m.mu held, while another thread forks m: a mapping or
// page changed between the child's copy of m and the host fork would be
// changed in the child unbeknownst to it.
func (g *dguest) awaitFork() {
	m := g.mp
	for m.forker != nil && m.forker != g {
		if m.forkDone == nil {
			m.forkDone = sync.NewCond(&m.mu)
		}
		m.forkDone.Wait()
	}
}

// forking reports whether m is mid-fork or a fork child whose host process
// does not run yet: reclaim leaves its open pages be. m.mu held.
func (m *memProc) forking() bool { return m.forker != nil || m.hopP.Load() == nil }

// readInLocked fills [off, end) of the object from the file. sb.mu held.
func (sb *shBacking) readInLocked(off, end int64) error { return sb.copyInLocked(off, end) }
