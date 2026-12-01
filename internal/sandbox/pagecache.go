package sandbox

import (
	"sync"
	"sync/atomic"
)

// pageCache bounds the pages the lazy backings of a run hold (Config.PageCache).
// Past the budget, reclaim drops clean pages, as Linux's reclaim drops clean
// page-cache pages: a page no mapping holds writable and no store has changed
// since its last write-back is closed in every mapping, its memory given back
// to the host, and it is read from the file again on its next touch. A clock
// passes over each backing's pages: a page opened or filled since the hand
// last passed it is spared once.
type pageCache struct {
	budget int64        // in pages; 0 is no bound
	used   atomic.Int64 // ready pages across the lazy backings
	peak   *atomic.Int64
	mu     sync.Mutex // one reclaim at a time
	forks  int        // fork children whose stub reclaim cannot ask yet (darwin, Windows); on mu
	forked *sync.Cond // signalled on mu when forks drops to zero
}

// forkBegin opens a fork window: until forkEnd, the child holds the parent's
// open lazy pages but reclaim and a truncate's cut cannot reach its stub, so
// none runs. A reclaim under way ends first.
func (pc *pageCache) forkBegin() {
	pc.mu.Lock()
	pc.forks++
	pc.mu.Unlock()
}

// forkEnd closes a window forkBegin opened.
func (pc *pageCache) forkEnd() {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if pc.forks--; pc.forks == 0 && pc.forked != nil {
		pc.forked.Broadcast()
	}
}

// noForks runs fn, which asks every stub that maps a backing, once no fork
// window is open; no fork opens one meanwhile.
func (pc *pageCache) noForks(fn func()) {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	for pc.forks > 0 {
		if pc.forked == nil {
			pc.forked = sync.NewCond(&pc.mu)
		}
		pc.forked.Wait()
	}
	fn()
}

// minPageCache keeps a few fault-around windows, so a fault's own window
// is not dropped before the guest's access retries.
const minPageCache = 4 * faultAround

func (pc *pageCache) init(bytes int64, peak *atomic.Int64) {
	if bytes <= 0 {
		bytes = DefaultPageCache
	}
	pc.budget = max(bytes/bpage, minPageCache)
	pc.peak = peak
}

// readyLocked counts d pages of sb becoming ready (or, negative, no longer).
// sb.mu held.
func (sb *shBacking) readyLocked(d int64) {
	sb.nready += d
	if sb.pc == nil {
		return
	}
	u := sb.pc.used.Add(d)
	if p := sb.pc.peak; p != nil {
		for o := p.Load(); u > o && !p.CompareAndSwap(o, u); o = p.Load() {
		}
	}
}

// goneLocked retires the backing: its pages count no more. sb.mu held.
func (sb *shBacking) goneLocked() {
	sb.gone = true
	sb.readyLocked(-sb.nready)
}

// settle reclaims clean pages while the lazy backings hold more than the
// budget, down to 7/8 of it. The caller holds no lock: reclaim takes each
// address space's that maps a backing.
func (fs *dfs) settle() {
	if fs == nil || !reclaims {
		return
	}
	pc := &fs.pc
	if pc.budget <= 0 || pc.used.Load() <= pc.budget {
		return
	}
	// One reclaim at a time, and none waits on another: a reclaim asks the
	// stubs that map a backing, whose threads may be in a call that ends here.
	if !pc.mu.TryLock() {
		return
	}
	defer pc.mu.Unlock()
	if pc.forks > 0 {
		return
	}
	need := pc.used.Load() - pc.budget + pc.budget/8
	if pc.used.Load() <= pc.budget {
		return
	}
	if need -= fs.dropIdle(need); need <= 0 {
		return
	}
	fs.shMu.Lock()
	sbs := make([]*shBacking, 0, len(fs.shared))
	for _, sb := range fs.shared {
		if sb.lazy && !sb.idle {
			sbs = append(sbs, sb)
		}
	}
	fs.shMu.Unlock()
	for _, sb := range sbs {
		if need <= 0 {
			break
		}
		need -= sb.reclaim(need)
	}
}

// reclaim drops up to need clean pages of sb and reports how many it
// dropped. It marks them first; a page something opens, stores to or holds
// writable before they are closed in every mapping keeps its content.
func (sb *shBacking) reclaim(need int64) int64 {
	sb.mu.Lock()
	n := int64(len(sb.pg))
	var ps []int64
	for seen := int64(0); !sb.gone && seen < 2*n && int64(len(ps)) < need; seen++ {
		p := sb.hand % n
		sb.hand = p + 1
		st := sb.pg[p]
		if st&(pgReady|pgDirty|pgEvict) != pgReady || sb.wopen[p] > 0 || sb.pinned(p) || p >= pagesOf(sb.eof) {
			continue
		}
		if st&pgRef != 0 {
			sb.pg[p] &^= pgRef
			continue
		}
		sb.pg[p] |= pgEvict
		ps = append(ps, p)
	}
	sb.mu.Unlock()
	if len(ps) == 0 {
		return 0
	}
	sb.closeAcross(ps)
	sb.mu.Lock()
	defer sb.mu.Unlock()
	dropped := int64(0)
	for i := 0; i < len(ps); {
		j := i + 1
		for j < len(ps) && ps[j] == ps[j-1]+1 {
			j++
		}
		for x := i; x < j; {
			if !sb.droppable(ps[x]) {
				if ps[x] < int64(len(sb.pg)) {
					sb.pg[ps[x]] &^= pgEvict
				}
				x++
				continue
			}
			y := x + 1
			for y < j && sb.droppable(ps[y]) {
				y++
			}
			if sb.punchLocked(ps[x]*bpage, (ps[y-1]-ps[x]+1)*bpage) == nil {
				for _, p := range ps[x:y] {
					sb.pg[p] = 0
				}
				sb.readyLocked(-int64(y - x))
				dropped += int64(y - x)
			} else {
				for _, p := range ps[x:y] {
					sb.pg[p] &^= pgEvict
				}
			}
			x = y
		}
		i = j
	}
	return dropped
}

// droppable reports whether page p is still as reclaim chose it. sb.mu held.
func (sb *shBacking) droppable(p int64) bool {
	return !sb.gone && p < int64(len(sb.pg)) && sb.pg[p]&(pgReady|pgDirty|pgEvict) == pgReady|pgEvict && sb.wopen[p] == 0 && !sb.pinned(p)
}

// opened notes that a mapping opened page p: reclaim spares it. sb.mu held.
func (sb *shBacking) opened(p int64) {
	if p < int64(len(sb.pg)) {
		sb.pg[p] = sb.pg[p]&^pgEvict | pgRef
	}
}

// A pagePin holds pages [lo, hi) of sb against reclaim: a supervisor copy
// opened them and copies, or the stub copies its result, once they are open.
// Linux pins the pages a kernel copy reaches for as long as it copies.
type pagePin struct {
	sb     *shBacking
	lo, hi int64
}

// pin holds pages [lo, hi) of sb for g's call. A reclaim already closing one
// in the stubs is waited for, so the pages open after it closes them.
func (g *dguest) pin(sb *shBacking, lo, hi int64) {
	if lo >= hi {
		return
	}
	pp := pagePin{sb, lo, hi}
	sb.mu.Lock()
	sb.pins = append(sb.pins, pp)
	for sb.cutEnd != nil && lo < sb.cutHi && hi > sb.cutLo {
		sb.cutEnd.Wait()
	}
	sb.mu.Unlock()
	g.pins = append(g.pins, pp)
}

// unpin lets go of the pages g's last call held.
func (g *dguest) unpin() { g.unpinFrom(0) }

// unpinFrom lets go of the pages g pinned after its first n pins: a copy
// made now holds them only while it copies.
func (g *dguest) unpinFrom(n int) {
	for i := n; i < len(g.pins); i++ {
		pp := g.pins[i]
		sb := pp.sb
		sb.mu.Lock()
		for k, q := range sb.pins {
			if q == pp {
				sb.pins = append(sb.pins[:k], sb.pins[k+1:]...)
				break
			}
		}
		sb.mu.Unlock()
		g.pins[i] = pagePin{}
	}
	g.pins = g.pins[:n]
}

// pinned reports whether a copy holds page p. sb.mu held.
func (sb *shBacking) pinned(p int64) bool {
	for _, q := range sb.pins {
		if p >= q.lo && p < q.hi {
			return true
		}
	}
	return false
}

// endForkWin closes the fork window c's fork opened, if it is open.
func (c *dguest) endForkWin() {
	if c.forkWin != nil {
		c.forkWin()
	}
}
