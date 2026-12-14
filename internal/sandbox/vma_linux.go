package sandbox

import (
	"cmp"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
)

// The guest's address space as the supervisor maps it, and where a mapping
// the guest leaves unplaced goes. Linux places one with get_unmapped_area:
// at the hint if it is free, else top-down below mmap_base, a base drawn at
// each execve (bottom-up from TASK_UNMAPPED_BASE with the legacy layout), a
// private anonymous mapping a whole number of huge pages long padded so it
// can sit huge-page aligned. The supervisor makes the same choices and has
// the host map there with MAP_FIXED_NOREPLACE, so placement follows the
// guest's layout and personality -- re-randomized at each execve, fixed
// under ADDR_NO_RANDOMIZE -- rather than the stub process's own. The host
// stays the authority on what is free: a range it refuses (one of the stub
// process's own mappings) is remembered and the search goes on.

// vmaRun is a mapped range; anon marks private anonymous memory, which mremap
// places with the huge-page rule too. what is what /proc/<pid>/maps shows it
// as, and off the offset in that file of lo. fl is its VMA flags the
// supervisor keeps (vmfLocked, vmfOnfault, vmfDontcopy; vmlock_linux.go).
type vmaRun struct {
	lo, hi uint64
	anon   bool
	what   mapWhat
	off    uint64
	fl     uint64
}

// mapWhat is a mapping's kind (mapEnt's) and, for a file, its key in
// memProc.names; the zero value is anonymous memory. noExec marks a mapping
// of a file on a noexec mount, which mprotect may not make executable (Linux
// clears its VM_MAYEXEC).
type mapWhat struct {
	kind, id uint64
	noExec   bool
}

// filed reports whether w shows a file, whose offsets run on with addresses.
func (w mapWhat) filed() bool {
	return w.kind == mapFile || w.kind == mapMain || w.kind == mapInterp
}

// joins reports whether b, starting where a ends, is the same mapping run on.
func (a vmaRun) joins(b vmaRun) bool {
	return a.anon == b.anon && a.what == b.what && a.fl == b.fl && (!a.what.filed() || a.off+(a.hi-a.lo) == b.off)
}

// vmaSet is the guest's mappings, sorted and disjoint, adjacent ones of a
// kind merged, and the foreign ranges the host refused.
type vmaSet struct {
	r       []vmaRun
	foreign runSet
}

// runSet is a set of address ranges kept sorted and merged, so that a lookup
// is a binary search and the set is as long as the gaps in it, not as the
// number of ranges added.
type runSet []run

// add puts [lo, hi) in the set, merged with any range it overlaps or touches.
func (s *runSet) add(lo, hi uint64) {
	if lo >= hi {
		return
	}
	r := *s
	i := sort.Search(len(r), func(i int) bool { return r[i].hi >= lo })
	j := i
	for ; j < len(r) && r[j].lo <= hi; j++ {
		lo, hi = min(lo, r[j].lo), max(hi, r[j].hi)
	}
	*s = slices.Replace(r, i, j, run{lo: lo, hi: hi})
}

// overlaps reports whether [lo, hi) meets a range of the set.
func (s runSet) overlaps(lo, hi uint64) bool {
	i := sort.Search(len(s), func(i int) bool { return s[i].hi > lo })
	return i < len(s) && s[i].lo < hi
}

// mmapLayout is where a process's unplaced mappings go, drawn at execve.
type mmapLayout struct {
	base, legacyBase uint64 // mmap_base, and TASK_UNMAPPED_BASE plus the same offset
	legacy, norand   bool
}

// stackGuardGap is the gap Linux keeps below the stack (stack_guard_gap).
func stackGuardGap() uint64 { return 256 * pageSize }

// hugePage is the PMD size transparent huge pages align to.
func hugePage() uint64 { return pageSize * (pageSize / 8) }

// drawMmapLayout draws a process's mmap layout below the stack area whose
// top, unrandomized, is stackBase, as Linux's arch_pick_mmap_layout does.
func drawMmapLayout(stackBase, rlimStack uint64, personality uint32) mmapLayout {
	norand := personality&addrNoRandomize != 0
	l := mmapLayout{norand: norand, legacy: personality&addrCompatLayout != 0 || unlimitedStackLegacy && rlimStack == rlimInf}
	var rnd uint64
	pad := stackGuardGap()
	if !norand {
		rnd = randPages(1 << rndBits())
		pad += 1 << stackRndBits * pageSize
	}
	gap := rlimStack
	if gap+pad > gap {
		gap += pad
	}
	gap = min(max(gap, 128<<20), vmTaskSize/6*5)
	l.base = alignUp(stackBase - gap - rnd)
	l.legacyBase = alignUp(vmTaskSize/unmappedDiv) + rnd
	return l
}

func (s vmaSet) clone() vmaSet {
	return vmaSet{r: append([]vmaRun(nil), s.r...), foreign: slices.Clone(s.foreign)}
}

// add records [lo, hi) as mapped, replacing what was there, and returns how
// many bytes were not mapped before.
func (s *vmaSet) add(lo, hi uint64, anon bool) uint64 {
	return s.addAs(vmaRun{lo: lo, hi: hi, anon: anon})
}

// addAs is add for the run nr, with what it shows.
func (s *vmaSet) addAs(nr vmaRun) uint64 {
	lo, hi := nr.lo, nr.hi
	if lo >= hi {
		return 0
	}
	removed := s.sub(lo, hi)
	i := sort.Search(len(s.r), func(i int) bool { return s.r[i].lo >= lo })
	if i > 0 && s.r[i-1].hi == lo && s.r[i-1].joins(nr) {
		i--
		nr.lo, nr.off = s.r[i].lo, s.r[i].off
		s.r = append(s.r[:i], s.r[i+1:]...)
	}
	if i < len(s.r) && s.r[i].lo == nr.hi && nr.joins(s.r[i]) {
		nr.hi = s.r[i].hi
		s.r = append(s.r[:i], s.r[i+1:]...)
	}
	s.r = append(s.r, vmaRun{})
	copy(s.r[i+1:], s.r[i:])
	s.r[i] = nr
	return hi - lo - removed
}

// sub takes [lo, hi) out and returns how many mapped bytes it held.
func (s *vmaSet) sub(lo, hi uint64) uint64 {
	if lo >= hi {
		return 0
	}
	i := sort.Search(len(s.r), func(i int) bool { return s.r[i].hi > lo })
	var removed uint64
	for i < len(s.r) && s.r[i].lo < hi {
		v := s.r[i]
		removed += min(v.hi, hi) - max(v.lo, lo)
		switch {
		case v.lo < lo && v.hi > hi:
			s.r[i].hi = lo
			s.r = append(s.r, vmaRun{})
			copy(s.r[i+2:], s.r[i+1:])
			s.r[i+1] = v.from(hi)
			return removed
		case v.lo < lo:
			s.r[i].hi = lo
			i++
		case v.hi > hi:
			s.r[i] = v.from(hi)
			return removed
		default:
			s.r = append(s.r[:i], s.r[i+1:]...)
		}
	}
	return removed
}

// from is the part of v from addr on.
func (v vmaRun) from(addr uint64) vmaRun {
	if v.what.filed() {
		v.off += addr - v.lo
	}
	v.lo = addr
	return v
}

// name records [lo, hi), mapped, as showing w from file offset off.
func (s *vmaSet) name(lo, hi uint64, w mapWhat, off uint64) {
	for at := lo; at < hi; {
		i := sort.Search(len(s.r), func(i int) bool { return s.r[i].hi > at })
		if i == len(s.r) || s.r[i].lo >= hi {
			return
		}
		v := s.r[i]
		at = max(at, v.lo)
		end := min(v.hi, hi)
		nr := vmaRun{lo: at, hi: end, anon: v.anon, what: w, fl: v.fl}
		if w.filed() {
			nr.off = off + (at - lo)
		}
		s.addAs(nr)
		at = end
	}
}

// setFl gives the mapped parts of [lo, hi) the flags (fl &^ clear) | set,
// splitting a run across an end and merging runs that come to agree.
func (s *vmaSet) setFl(lo, hi, clear, set uint64) {
	for at := lo; at < hi; {
		i := sort.Search(len(s.r), func(i int) bool { return s.r[i].hi > at })
		if i == len(s.r) || s.r[i].lo >= hi {
			return
		}
		v := s.r[i]
		at = max(at, v.lo)
		end := min(v.hi, hi)
		if fl := v.fl&^clear | set; fl != v.fl {
			nr := v.from(at)
			nr.hi, nr.fl = end, fl
			s.addAs(nr)
		}
		at = end
	}
}

// flagged is the bytes of [lo, hi) mapped with any of flags fl.
func (s *vmaSet) flagged(lo, hi, fl uint64) uint64 {
	var n uint64
	for i := sort.Search(len(s.r), func(i int) bool { return s.r[i].hi > lo }); i < len(s.r) && s.r[i].lo < hi; i++ {
		if s.r[i].fl&fl != 0 {
			n += min(s.r[i].hi, hi) - max(s.r[i].lo, lo)
		}
	}
	return n
}

// at is the run that holds addr, if one does.
func (s *vmaSet) at(addr uint64) (vmaRun, bool) {
	i := sort.Search(len(s.r), func(i int) bool { return s.r[i].hi > addr })
	if i < len(s.r) && s.r[i].lo <= addr {
		return s.r[i], true
	}
	return vmaRun{}, false
}

// total is the bytes mapped.
func (s *vmaSet) total() uint64 {
	var n uint64
	for _, v := range s.r {
		n += v.hi - v.lo
	}
	return n
}

// addForeign remembers [lo, hi) as the host's.
func (s *vmaSet) addForeign(lo, hi uint64) {
	s.foreign.add(lo, hi)
}

// obstacleSet is what a mapping may not overlap besides the guest's own, as
// lists each sorted and disjoint: the few ranges gathered per call, and the
// foreign and reserved sets kept that way.
type obstacleSet [3][]run

// obstacles is the stub's window and reserved ranges, the foreign ones, the
// stacks exiting threads unmapped but still run on, and the stack's guard
// gap. It holds m.obsBuf until the next call. m.mu held.
func (m *memProc) obstacles() obstacleSet {
	o := append(m.obsBuf[:0], run{lo: stubLo, hi: stubHi})
	for _, r := range m.ownStack {
		o = append(o, run{lo: r.lo, hi: alignUp(r.hi)})
	}
	if m.stackLo != 0 {
		o = append(o, run{lo: m.stackLo - min(m.stackLo, stackGuardGap()), hi: m.stackLo})
	}
	slices.SortFunc(o, func(x, y run) int { return cmp.Compare(x.lo, y.lo) })
	k := 0
	for _, r := range o[1:] {
		if r.lo <= o[k].hi {
			o[k].hi = max(o[k].hi, r.hi)
		} else {
			k++
			o[k] = r
		}
	}
	m.obsBuf = o
	return obstacleSet{o[:k+1], m.vm.foreign, m.reserved}
}

// clear reports whether [lo, hi) overlaps neither a guest mapping nor an
// obstacle.
func (m *memProc) clear(obs obstacleSet, lo, hi uint64) bool {
	i := sort.Search(len(m.vm.r), func(i int) bool { return m.vm.r[i].hi > lo })
	if i < len(m.vm.r) && m.vm.r[i].lo < hi {
		return false
	}
	for _, o := range obs {
		if runSet(o).overlaps(lo, hi) {
			return false
		}
	}
	return true
}

// topDown finds the highest aligned a in [low, high-n] with [a, a+n) clear,
// as unmapped_area_topdown does.
func (m *memProc) topDown(obs obstacleSet, n, low, high uint64) (uint64, bool) {
	end := high
	i := sort.Search(len(m.vm.r), func(i int) bool { return m.vm.r[i].lo >= end }) - 1
	var j [len(obs)]int
	for k, o := range obs {
		j[k] = sort.Search(len(o), func(x int) bool { return o[x].lo >= end }) - 1
	}
	for {
		// The next obstacle down: of the lists' next, the one reaching higher.
		var lo, hi uint64
		found, from := i >= 0, -1
		if found {
			lo, hi = m.vm.r[i].lo, m.vm.r[i].hi
		}
		for k, o := range obs {
			if j[k] >= 0 && (!found || o[j[k]].hi > hi) {
				lo, hi, found, from = o[j[k]].lo, o[j[k]].hi, true, k
			}
		}
		if from >= 0 {
			j[from]--
		} else if found {
			i--
		}
		gapLo := low
		if found {
			gapLo = max(hi, low)
		}
		if end >= n && end-n >= gapLo {
			return (end - n) &^ (pageSize - 1), true
		}
		if !found {
			return 0, false
		}
		end = min(end, lo)
		if end <= low {
			return 0, false
		}
	}
}

// bottomUp finds the lowest a in [low, high-n] with [a, a+n) clear, as
// unmapped_area does.
func (m *memProc) bottomUp(obs obstacleSet, n, low, high uint64) (uint64, bool) {
	start := alignUp(low)
	i := sort.Search(len(m.vm.r), func(i int) bool { return m.vm.r[i].hi > start })
	var j [len(obs)]int
	for k, o := range obs {
		j[k] = sort.Search(len(o), func(x int) bool { return o[x].hi > start })
	}
	for {
		// The next obstacle up: of the lists' next, the one starting lower.
		var lo, hi uint64
		found, from := i < len(m.vm.r), -1
		if found {
			lo, hi = m.vm.r[i].lo, m.vm.r[i].hi
		}
		for k, o := range obs {
			if j[k] < len(o) && (!found || o[j[k]].lo < lo) {
				lo, hi, found, from = o[j[k]].lo, o[j[k]].hi, true, k
			}
		}
		if from >= 0 {
			j[from]++
		} else if found {
			i++
		}
		limit := high
		if found {
			limit = min(lo, high)
		}
		if limit >= start && limit-start >= n {
			return start, true
		}
		if !found || hi >= high {
			return 0, false
		}
		start = max(start, alignUp(hi))
	}
}

// place picks where a mapping of n bytes the guest left unplaced goes, as
// get_unmapped_area does; anon marks a private anonymous one. m.mu held.
func (m *memProc) place(hint, n, flags uint64, anon bool) (uint64, bool) {
	if n == 0 || n > vmTaskSize-minAddr {
		return 0, false
	}
	obs := m.obstacles()
	if hint != 0 {
		if h := hint &^ (pageSize - 1); h >= minAddr && h <= vmTaskSize-n && m.clear(obs, h, h+n) {
			return h, true
		}
	}
	if flags&unix.MAP_HUGETLB != 0 {
		// hugetlb_get_unmapped_area: aligned to the huge page size the flags
		// name (MAP_HUGE_SHIFT), the default one when they name none.
		hs := hugePage()
		if sh := flags >> 26 & 0x3f; sh != 0 {
			hs = 1 << sh
		}
		n = (n + hs - 1) &^ (hs - 1)
		if a, ok := m.search(obs, n+hs); ok {
			return (a + hs - 1) &^ (hs - 1), true
		}
		return 0, false
	}
	if map32bit != 0 && flags&map32bit != 0 {
		lo := uint64(0x40000000)
		if !m.lay.norand {
			lo += randPages(0x02000000 / pageSize)
		}
		return m.bottomUp(obs, n, lo, 0x80000000)
	}
	if huge := hugePage(); anon && hint == 0 && n%huge == 0 {
		// thp_get_unmapped_area: room for the mapping and one more huge page,
		// the mapping placed at its first huge page boundary above the start,
		// or a page higher when the start is a boundary and the search went
		// top-down.
		if a, ok := m.search(obs, n+huge); ok {
			off := -a & (huge - 1)
			if off == 0 && !m.lay.legacy {
				return a + huge, true
			}
			return a + off, true
		}
	}
	return m.search(obs, n)
}

// placeFresh is where a fresh address space under layout l, one with nothing
// mapped but what the stub process holds, places n bytes first. m.mu held.
func (m *memProc) placeFresh(l mmapLayout, n uint64) (uint64, bool) {
	f := &memProc{vm: vmaSet{foreign: m.vm.foreign}, lay: l}
	return f.place(0, n, 0, false)
}

// search is the layout's own search, top-down below mmap_base falling back
// to bottom-up from the legacy base, or bottom-up alone with the legacy
// layout.
func (m *memProc) search(obs obstacleSet, n uint64) (uint64, bool) {
	if !m.lay.legacy {
		if a, ok := m.topDown(obs, n, max(minAddr, pageSize), m.lay.base); ok {
			return a, true
		}
	}
	return m.bottomUp(obs, n, m.lay.legacyBase, vmTaskSize)
}

// mapAt has the host map n bytes for a guest mapping and records it, w
// whether the guest can write it: at addr when the guest fixed it (MAP_FIXED
// or MAP_FIXED_NOREPLACE in flags), else where place puts it, the hint addr
// included. do makes the host call at an address with the fixed flag to use;
// it returns the address mapped or a negated errno. g.mp.mu held.
func (g *dguest) mapAt(addr, n, flags uint64, anon, w bool, do func(at, fixed uint64) int64) int64 {
	m := g.mp
	if fixed := flags & (unix.MAP_FIXED | unix.MAP_FIXED_NOREPLACE); fixed != 0 {
		r := do(addr, fixed)
		if r >= 0 {
			g.trackAs(uint64(r), n, anon, w)
		}
		return r
	}
	n = alignUp(n)
	for range 64 {
		at, ok := m.place(addr, n, flags, anon)
		if !ok {
			return sErr(lxENOMEM)
		}
		r := do(at, unix.MAP_FIXED_NOREPLACE)
		if r >= 0 && uint64(r) != at {
			// A host without MAP_FIXED_NOREPLACE took it as a hint.
			g.host(unix.SYS_MUNMAP, uint64(r), n)
			r = -int64(unix.EEXIST)
		}
		if r == -int64(unix.EEXIST) {
			if g.syncStack() { // the stack grew there
				continue
			}
			m.vm.addForeign(at, at+n) // the host's own: place again
			addr = 0
			continue
		}
		if r >= 0 {
			g.trackAs(uint64(r), n, anon, w)
		}
		return r
	}
	return sErr(lxENOMEM)
}

// vmaValidate checks after a memory call that every range the set holds is
// mapped in the stub; a test sets it (validateVMAs).
var vmaValidate bool

func (g *dguest) checkVmas(what string) {
	if !vmaValidate {
		return
	}
	g.mp.mu.Lock()
	defer g.mp.mu.Unlock()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", g.mp.pid.Load()))
	if err != nil {
		return
	}
	var host []run
	for line := range strings.Lines(string(b)) {
		var lo, hi uint64
		if _, err := fmt.Sscanf(line, "%x-%x", &lo, &hi); err == nil {
			host = append(host, run{lo: lo, hi: hi})
		}
	}
	if len(host) == 0 || g.sigs().killedBy(g.tgid) != 0 {
		return // the process is going (killed), its mappings with it, mid-listing perhaps
	}
	for _, v := range g.mp.vm.r {
		for at := v.lo; at < v.hi; {
			i := sort.Search(len(host), func(i int) bool { return host[i].hi > at })
			if i == len(host) || host[i].lo > at {
				panic(fmt.Sprintf("laboon: after %s the guest mapping %#x-%#x is not mapped at %#x (pid %d, host %v)", what, v.lo, v.hi, at, g.mp.pid.Load(), host))
			}
			at = host[i].hi
		}
	}
}
