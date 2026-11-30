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
	need := pc.used.Load() - pc.budget + pc.budget/8
	if pc.used.Load() <= pc.budget {
		return
	}
	fs.shMu.Lock()
	sbs := make([]*shBacking, 0, len(fs.shared))
	for _, sb := range fs.shared {
		if sb.lazy {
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
		if st&(pgReady|pgDirty|pgEvict) != pgReady || sb.wopen[p] > 0 || p >= pagesOf(sb.eof) {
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
	return !sb.gone && p < int64(len(sb.pg)) && sb.pg[p]&(pgReady|pgDirty|pgEvict) == pgReady|pgEvict && sb.wopen[p] == 0
}

// opened notes that a mapping opened page p: reclaim spares it. sb.mu held.
func (sb *shBacking) opened(p int64) {
	if p < int64(len(sb.pg)) {
		sb.pg[p] = sb.pg[p]&^pgEvict | pgRef
	}
}
