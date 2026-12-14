package sandbox

import (
	"math"
	"sort"

	"golang.org/x/sys/unix"
)

// Locked memory as Linux keeps it (mm/mlock.c). The host never locks the
// guest's pages: its RLIMIT_MEMLOCK is the stub process's, not the guest's,
// and a lock would pin host memory past the sandbox's own accounting. The
// supervisor keeps VM_LOCKED and VM_LOCKONFAULT on its record of the guest's
// mappings (vmaRun.fl) instead, splitting and merging them as mlock_fixup
// does, counts them against the guest's RLIMIT_MEMLOCK unless it holds
// CAP_IPC_LOCK, and faults the pages in as mlock's populate does. The advice
// that change a mapping's flags the host applies itself (advise); of them,
// only VM_DONTCOPY is kept here too, for the fork child's record.

const vmfLockMask = vmfLocked | vmfOnfault

func init() {
	regSys(lxMlock, func(g *dguest, a [6]uint64) int64 { return g.mlock(a[0], a[1], vmfLocked) })
	regSys(lxMlock2, func(g *dguest, a [6]uint64) int64 {
		if a[2]&^uint64(lxMlockOnfaul) != 0 {
			return sErr(lxEINVAL)
		}
		fl := uint64(vmfLocked)
		if a[2] != 0 {
			fl |= vmfOnfault
		}
		return g.mlock(a[0], a[1], fl)
	})
	regSys(lxMunlock, func(g *dguest, a [6]uint64) int64 { return g.munlock(a[0], a[1]) })
	regSys(lxMlockall, func(g *dguest, a [6]uint64) int64 { return g.mlockall(a[0]) })
	regSys(lxMunlockall, func(g *dguest, a [6]uint64) int64 { return g.munlockall() })
}

// pageRange is [start, start+length) widened to whole pages, as mlock takes
// it; the end may wrap.
func pageRange(start, length uint64) (uint64, uint64) {
	return start &^ (pageSize - 1), alignUp(length + start%pageSize)
}

func (g *dguest) mlock(start, length, fl uint64) int64 {
	limit, may := g.memlock()
	if !may {
		return sErr(lxEPERM)
	}
	start, length = pageRange(start, length)
	m := g.mp
	m.mu.Lock()
	defer m.mu.Unlock()
	g.awaitFork()
	g.syncStackIn(start, start+length)
	if limit != math.MaxUint64 {
		locked := length/pageSize + m.vm.flagged(0, math.MaxUint64, vmfLocked)/pageSize
		if locked > limit/pageSize {
			locked -= m.vm.flagged(start, start+length, vmfLocked) / pageSize
		}
		if locked > limit/pageSize {
			return sErr(lxENOMEM)
		}
	}
	r := g.lockRange(start, length, fl)
	if r == 0 && fl&vmfOnfault == 0 {
		g.populate(start, start+length)
	}
	return r
}

func (g *dguest) munlock(start, length uint64) int64 {
	start, length = pageRange(start, length)
	g.mp.mu.Lock()
	defer g.mp.mu.Unlock()
	g.awaitFork()
	g.syncStackIn(start, start+length)
	return g.lockRange(start, length, 0)
}

// lockRange gives the mappings of [start, start+length) the lock flags fl,
// as apply_vma_lock_flags: ENOMEM from a start that is not mapped, and at
// the first hole, the mappings before it changed. The kernel's special
// mappings take no lock. g.mp.mu held.
func (g *dguest) lockRange(start, length, fl uint64) int64 {
	end := start + length
	if end < start {
		return sErr(lxEINVAL)
	}
	m := g.mp
	m.vmMu.Lock()
	defer m.vmMu.Unlock()
	for at := start; at < end; {
		hi, special, ok := m.mappingEnd(at)
		if !ok {
			return sErr(lxENOMEM)
		}
		hi = min(hi, end)
		if !special {
			m.vm.setFl(at, hi, vmfLockMask, fl)
		}
		at = hi
	}
	if fl != 0 {
		m.locks.Store(true)
	}
	return 0
}

// mappingEnd is where the guest mapping holding addr ends, and whether it is
// one of the kernel's special mappings. m.mu held.
func (m *memProc) mappingEnd(addr uint64) (uint64, bool, bool) {
	if v, ok := m.vm.at(addr); ok {
		return v.hi, false, true
	}
	for _, s := range m.special {
		if !s.parked && s.lo <= addr && addr < s.hi {
			return s.hi, true, true
		}
	}
	return 0, false, false
}

func (g *dguest) mlockall(flags uint64) int64 {
	if flags == 0 || flags&^uint64(lxMclCurrent|lxMclFuture|lxMclOnfault) != 0 || flags == lxMclOnfault {
		return sErr(lxEINVAL)
	}
	limit, may := g.memlock()
	if !may {
		return sErr(lxEPERM)
	}
	m := g.mp
	m.mu.Lock()
	defer m.mu.Unlock()
	g.awaitFork()
	g.syncStack()
	if flags&lxMclCurrent != 0 && limit != math.MaxUint64 && m.vm.total()/pageSize > limit/pageSize {
		return sErr(lxENOMEM)
	}
	fl := uint64(vmfLocked)
	if flags&lxMclOnfault != 0 {
		fl |= vmfOnfault
	}
	m.locks.Store(true)
	if flags&lxMclFuture != 0 {
		m.defLock.Store(fl)
	} else {
		m.defLock.Store(0)
	}
	if flags&lxMclCurrent != 0 {
		m.vmMu.Lock()
		m.vm.setFl(0, math.MaxUint64, vmfLockMask, fl)
		m.vmMu.Unlock()
		if fl&vmfOnfault == 0 {
			g.populate(0, math.MaxUint64)
		}
	}
	return 0
}

func (g *dguest) munlockall() int64 {
	m := g.mp
	m.mu.Lock()
	defer m.mu.Unlock()
	g.awaitFork()
	m.defLock.Store(0)
	m.vmMu.Lock()
	m.vm.setFl(0, math.MaxUint64, vmfLockMask, 0)
	m.vmMu.Unlock()
	return 0
}

// populate faults in the locked pages of [lo, hi), as mlock's populate does:
// a private writable mapping's for writing (breaking copy-on-write), any
// other's for reading. A page that cannot be faulted in is left as it is.
// g.mp.mu held.
func (g *dguest) populate(lo, hi uint64) {
	type part struct{ lo, hi, how uint64 }
	var ps []part
	m := g.mp
	m.vmMu.RLock()
	for i := sort.Search(len(m.vm.r), func(i int) bool { return m.vm.r[i].hi > lo }); i < len(m.vm.r) && m.vm.r[i].lo < hi; i++ {
		v := m.vm.r[i]
		if v.fl&vmfLocked == 0 || v.fl&vmfOnfault != 0 {
			continue
		}
		a, b := max(v.lo, lo), min(v.hi, hi)
		how := uint64(unix.MADV_POPULATE_READ)
		if v.anon && m.writable(a, b) {
			how = unix.MADV_POPULATE_WRITE
		}
		ps = append(ps, part{a, b, how})
	}
	m.vmMu.RUnlock()
	for _, p := range ps {
		g.host(unix.SYS_MADVISE, p.lo, p.hi-p.lo, p.how)
	}
}

// mapLock is the lock flags a new mapping of n bytes takes, MAP_LOCKED
// (explicit) or mlockall(MCL_FUTURE)'s, as do_mmap checks them: EPERM for
// MAP_LOCKED where nothing may be locked, EAGAIN past RLIMIT_MEMLOCK
// (mlock_future_ok).
func (g *dguest) mapLock(explicit bool, n uint64) (uint64, lxErrno) {
	fl := g.mp.defLock.Load()
	if explicit {
		fl |= vmfLocked
	}
	if fl == 0 {
		return 0, 0
	}
	limit, may := g.memlock()
	if explicit && !may {
		return 0, lxEPERM
	}
	if !g.lockFits(n, limit) {
		return 0, lxEAGAIN
	}
	return fl, 0
}

// lockFits is mlock_future_ok: whether n more locked bytes stay within
// limit.
func (g *dguest) lockFits(n, limit uint64) bool {
	if limit == math.MaxUint64 {
		return true
	}
	m := g.mp
	m.vmMu.RLock()
	locked := m.vm.flagged(0, math.MaxUint64, vmfLocked)
	m.vmMu.RUnlock()
	return alignUp(n)/pageSize+locked/pageSize <= limit/pageSize
}

// lockNew gives the new mapping [addr, addr+n) lock flags fl and faults it
// in unless it locks on fault. g.mp.mu held.
func (g *dguest) lockNew(addr, n, fl uint64) {
	if fl == 0 {
		return
	}
	g.mp.locks.Store(true)
	g.mp.vmMu.Lock()
	g.mp.vm.setFl(addr, addr+alignUp(n), 0, fl)
	g.mp.vmMu.Unlock()
	if fl&vmfOnfault == 0 {
		g.populate(addr, addr+alignUp(n))
	}
}

// flagEnts cuts es where the guest's VMA flags change, each part carrying
// its flags in its attr.
func (m *memProc) flagEnts(es []mapEnt) []mapEnt {
	m.vmMu.RLock()
	defer m.vmMu.RUnlock()
	r := m.vm.r
	out := make([]mapEnt, 0, len(es))
	part := func(e mapEnt, lo, hi, fl uint64) {
		p := e
		p.lo, p.hi = lo, hi
		if k := e.kind(); k == mapFile || k == mapMain || k == mapInterp || k == mapShm {
			p.off += lo - e.lo
		}
		p.attr = e.attr&0xffff | fl<<16
		out = append(out, p)
	}
	for _, e := range es {
		at := e.lo
		for i := sort.Search(len(r), func(i int) bool { return r[i].hi > e.lo }); i < len(r) && r[i].lo < e.hi; i++ {
			if r[i].fl == 0 {
				continue
			}
			lo, hi := max(r[i].lo, e.lo), min(r[i].hi, e.hi)
			if at < lo {
				part(e, at, lo, 0)
			}
			part(e, lo, hi, r[i].fl)
			at = hi
		}
		if at < e.hi {
			part(e, at, e.hi, 0)
		}
	}
	return out
}

// forkedVm is a fork child's record of its parent's mappings m: no lock
// (dup_mmap clears VM_LOCKED), and no MADV_DONTFORK range, which the host's
// fork leaves out too. It returns the bytes left out that the memory cap
// counted. m.mu held.
func (m *memProc) forkedVm(c *memProc) uint64 {
	c.vm.setFl(0, math.MaxUint64, vmfLockMask, 0)
	var gone uint64
	for _, v := range m.vm.r {
		if v.fl&vmfDontcopy != 0 {
			gone += c.vm.sub(v.lo, v.hi) - c.uncharged.sub(v.lo, v.hi)
			c.noWrite.sub(v.lo, v.hi)
		}
	}
	return gone
}

// noteFork records the MADV_DONTFORK or MADV_DOFORK the host applied to the
// mapped parts of [lo, hi), for a fork child's record (forkedVm). g.mp.mu
// held.
func (g *dguest) noteFork(lo, hi uint64, dont bool) {
	set, clear := uint64(vmfDontcopy), uint64(0)
	if !dont {
		set, clear = 0, vmfDontcopy
	}
	g.mp.vmMu.Lock()
	g.mp.vm.setFl(lo, hi, clear, set)
	g.mp.vmMu.Unlock()
}

// firstFile is where the first mapping of a file in [lo, hi) starts, or hi.
// g.mp.mu held.
func (m *memProc) firstFile(lo, hi uint64) uint64 {
	for i := sort.Search(len(m.vm.r), func(i int) bool { return m.vm.r[i].hi > lo }); i < len(m.vm.r) && m.vm.r[i].lo < hi; i++ {
		if m.vm.r[i].what.filed() {
			return max(m.vm.r[i].lo, lo)
		}
	}
	return hi
}
