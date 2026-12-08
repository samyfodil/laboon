package sandbox

import (
	"slices"
	"sort"

	"golang.org/x/sys/unix"
)

// SysV shmat and shmdt for the Linux stub, which the macOS stub serves itself:
// the supervisor maps the segment's file shared into the stub, as a
// MAP_SHARED file mapping, and keeps each mapping of an attachment
// (memProc.shmVmas) as Linux keeps its VMAs: a partial munmap, a mapping
// over part of it or an mprotect of part splits one, mremap moves one, and
// each counts in shm_nattch until it is unmapped or mapped over, or goes
// with shmdt, exec or exit (detachAll). A fork child inherits them (forkShm).

const (
	lxShmat = 196
	lxShmdt = 197

	shmRnd   = 0o20000
	shmRemap = 0o40000
)

func init() {
	syscalls[lxShmat] = func(g *dguest, a [6]uint64) int64 { return g.shmat(int(int32(a[0])), a[1], int64(int32(a[2]))) }
	syscalls[lxShmdt] = func(g *dguest, a [6]uint64) int64 { return g.shmdt(a[0]) }
}

// shmVma is a mapping of attachment c (memProc.shm): [lo, hi) of the segment
// from off, with prot.
type shmVma struct {
	lo, hi, off, prot uint64
	c                 uint64
}

// shmEv is a mapping of at made (open) or gone, last its last.
type shmEv struct {
	at         *shmAttach
	open, last bool
}

func (g *dguest) shmat(id int, addr uint64, flg int64) int64 {
	if flg&shmRnd != 0 {
		addr &^= pageSize - 1 // SHMLBA is a page
	} else if addr%pageSize != 0 {
		return sErr(lxEINVAL)
	}
	ns := g.ipc()
	c := g.ipcCaller(ns)
	ns.mu.Lock()
	s := ns.shm[id]
	if s == nil {
		ns.mu.Unlock()
		return sErr(lxEINVAL)
	}
	if !c.may(&s.perm, shmatAccess(flg)) {
		ns.mu.Unlock()
		return sErr(lxEACCES)
	}
	// Attached before it is mapped, as do_shmat counts it, so a concurrent
	// IPC_RMID leaves it; and before g.mp.mu is taken, which IPC_RMID's and
	// SETVAL's undo bookkeeping take under ns.mu.
	at := ns.attach(id, s, c.pid)
	ns.mu.Unlock()
	r := g.shmMap(at, addr, flg)
	if r < 0 {
		at.detach(c.pid)
	}
	return r
}

// shmMap maps the segment at attaches at addr, recording the attachment.
func (g *dguest) shmMap(at *shmAttach, addr uint64, flg int64) int64 {
	s := at.seg
	prot := uint64(unix.PROT_READ | unix.PROT_WRITE)
	if flg&shmRdonly != 0 {
		prot = unix.PROT_READ
	}
	if flg&shmExec != 0 {
		prot |= unix.PROT_EXEC
	}
	flags := uint64(unix.MAP_SHARED)
	switch {
	case addr != 0 && flg&shmRemap != 0:
		flags |= unix.MAP_FIXED
	case addr != 0:
		flags |= unix.MAP_FIXED_NOREPLACE
	}
	size := alignUp(s.size)
	defer g.settleShm()
	m := g.mp
	m.mu.Lock()
	defer m.mu.Unlock()
	g.awaitFork()
	if addr != 0 && g.isReserved(addr, size) {
		return sErr(lxEINVAL)
	}
	r := sErr(lxENODEV)
	s.d.withMapObject(prot&unix.PROT_WRITE != 0, func(fd int) error {
		r = g.mmapShared(fd, [6]uint64{addr, size, prot, flags, 0, 0})
		return nil
	})
	if r == sErr(lxEEXIST) {
		return sErr(lxEINVAL) // the range is taken and SHM_REMAP not given
	}
	if r < 0 {
		return r
	}
	if flags&unix.MAP_FIXED != 0 {
		m.shmCut(uint64(r), uint64(r)+size)
	}
	c := shmCookies.Add(1)
	m.shm[c] = at
	m.shmAdd(shmVma{lo: uint64(r), hi: uint64(r) + size, prot: prot, c: c})
	return r
}

// shmdt unmaps an attachment as Linux's does: the first mapping at or above
// addr that lies where the segment mapped from addr would have it, and the
// same attachment's others that do and end within the segment's size of
// addr.
func (g *dguest) shmdt(addr uint64) int64 {
	defer g.settleShm()
	m := g.mp
	m.mu.Lock()
	defer m.mu.Unlock()
	g.awaitFork()
	i := slices.IndexFunc(m.shmVmas, func(v shmVma) bool { return v.lo >= addr && v.lo-addr == v.off })
	if addr%pageSize != 0 || i < 0 {
		return sErr(lxEINVAL)
	}
	c := m.shmVmas[i].c
	end := addr + alignUp(m.shm[c].seg.size)
	for k, v := range slices.Clone(m.shmVmas[i:]) {
		if k > 0 && v.hi > end {
			break
		}
		if v.c != c || v.lo-addr != v.off {
			continue
		}
		g.untrack(v.lo, v.hi-v.lo)
		g.host(unix.SYS_MUNMAP, v.lo, v.hi-v.lo)
		m.shmCut(v.lo, v.hi)
	}
	return 0
}

// The attachments' mappings change under m.mu with the calls that unmap, map
// over, reprotect and move memory. What that does to their segments' counts
// waits in shmEv for settleShm, a segment's lock coming before m.mu.

// shmAt is the index of the first mapping that ends above a. m.mu held.
func (m *memProc) shmAt(a uint64) int {
	return sort.Search(len(m.shmVmas), func(i int) bool { return m.shmVmas[i].hi > a })
}

// shmAdd records mapping v. m.mu held.
func (m *memProc) shmAdd(v shmVma) {
	i := sort.Search(len(m.shmVmas), func(i int) bool { return m.shmVmas[i].lo >= v.lo })
	m.shmVmas = slices.Insert(m.shmVmas, i, v)
}

// shmSplit splits the mapping across a, if one is, as __split_vma does: the
// new part opens. m.mu held.
func (m *memProc) shmSplit(a uint64) {
	i := m.shmAt(a)
	if i == len(m.shmVmas) || m.shmVmas[i].lo >= a {
		return
	}
	r := m.shmVmas[i]
	r.off += a - r.lo
	r.lo = a
	m.shmVmas[i].hi = a
	m.shmVmas = slices.Insert(m.shmVmas, i+1, r)
	m.shmOpen(r.c)
}

// shmCut forgets the mappings in [lo, hi), unmapped or mapped over. m.mu
// held.
func (m *memProc) shmCut(lo, hi uint64) {
	if len(m.shmVmas) == 0 || lo >= hi {
		return
	}
	m.shmSplit(lo)
	m.shmSplit(hi)
	i := m.shmAt(lo)
	j := i
	for ; j < len(m.shmVmas) && m.shmVmas[j].lo < hi; j++ {
		m.shmClose(m.shmVmas[j].c)
	}
	m.shmVmas = slices.Delete(m.shmVmas, i, j)
}

// shmProt records the mappings in [lo, hi) protected with prot: one whose
// protection changes splits at the range's ends, as in mprotect_fixup. m.mu
// held.
func (m *memProc) shmProt(lo, hi, prot uint64) {
	if len(m.shmVmas) == 0 || lo >= hi {
		return
	}
	prot &= unix.PROT_READ | unix.PROT_WRITE | unix.PROT_EXEC
	for _, a := range [2]uint64{lo, hi} {
		if i := m.shmAt(a); i < len(m.shmVmas) && m.shmVmas[i].lo < a && m.shmVmas[i].prot != prot {
			m.shmSplit(a)
		}
	}
	for i := m.shmAt(lo); i < len(m.shmVmas) && m.shmVmas[i].lo < hi; i++ {
		m.shmVmas[i].prot = prot
	}
}

// shmRemap carries the mappings through an mremap of [old, old+oldLen) that
// made [r, r+newLen), as Linux's does a VMA: shrunk or grown in place, or
// moved, a moved part opening at its new place before it closes at its old
// one, or copied (MREMAP_DONTUNMAP, or no old size), replacing what was at
// the new place. m.mu held.
func (m *memProc) shmRemap(old, oldLen, newLen, flags, r uint64) {
	if len(m.shmVmas) == 0 {
		return
	}
	oldLen, newLen = alignUp(oldLen), alignUp(newLen)
	if r == old && oldLen != 0 {
		if newLen < oldLen {
			m.shmCut(old+newLen, old+oldLen)
		} else if i := m.shmAt(old + oldLen - 1); newLen > oldLen && i < len(m.shmVmas) && m.shmVmas[i].lo <= old && m.shmVmas[i].hi == old+oldLen {
			m.shmVmas[i].hi = old + newLen
		}
		return
	}
	m.shmCut(r, r+newLen)
	if oldLen == 0 {
		if i := m.shmAt(old); i < len(m.shmVmas) && m.shmVmas[i].lo <= old {
			v := m.shmVmas[i]
			m.shmAdd(shmVma{lo: r, hi: r + newLen, off: v.off + (old - v.lo), prot: v.prot, c: v.c})
			m.shmOpen(v.c)
		}
		return
	}
	keep := flags&unix.MREMAP_DONTUNMAP != 0
	if !keep {
		if newLen < oldLen {
			m.shmCut(old+newLen, old+oldLen)
			oldLen = newLen
		}
		m.shmSplit(old)
		m.shmSplit(old + oldLen)
	}
	var moved []shmVma
	i := m.shmAt(old)
	j := i
	for ; j < len(m.shmVmas) && m.shmVmas[j].lo < old+oldLen; j++ {
		v := m.shmVmas[j]
		if v.lo < old {
			v.off += old - v.lo
			v.lo = old
		}
		v.hi = min(v.hi, old+oldLen)
		moved = append(moved, v)
	}
	if !keep {
		m.shmVmas = slices.Delete(m.shmVmas, i, j)
	}
	for k, v := range moved {
		v.lo, v.hi = v.lo-old+r, v.hi-old+r
		if k == len(moved)-1 && v.hi == r+oldLen {
			v.hi = r + max(newLen, oldLen)
		}
		m.shmAdd(v)
		m.shmOpen(v.c)
		if !keep {
			m.shmClose(v.c)
		}
	}
}

func (m *memProc) shmOpen(c uint64) {
	at := m.shm[c]
	at.parts++
	m.queueShm(shmEv{at: at, open: true})
}

func (m *memProc) shmClose(c uint64) {
	at := m.shm[c]
	at.parts--
	if at.parts == 0 {
		delete(m.shm, c)
	}
	m.queueShm(shmEv{at: at, last: at.parts == 0})
}

func (m *memProc) queueShm(e shmEv) {
	m.shmEv = append(m.shmEv, e)
	m.shmQueued.Store(true)
}

// settleShm applies to their segments, in order, what the process's calls
// did to its attachments' mappings. No lock held.
func (g *dguest) settleShm() {
	m := g.mp
	if !m.shmQueued.Load() {
		return
	}
	m.shmSettle.Lock()
	defer m.shmSettle.Unlock()
	m.mu.Lock()
	ev := m.shmEv
	m.shmEv = nil
	m.shmQueued.Store(false)
	m.mu.Unlock()
	applyShm(ev, g.taskPid(g.tgid))
}

func applyShm(ev []shmEv, pid taskPid) {
	for _, e := range ev {
		if e.open {
			e.at.open(pid)
		} else {
			e.at.close(pid, 1, e.last)
		}
	}
}

// takeShm takes the process's attachments, leaving it none, once what was
// done to their mappings is settled.
func (m *memProc) takeShm(g *dguest) map[uint64]*shmAttach {
	m.shmSettle.Lock()
	defer m.shmSettle.Unlock()
	m.mu.Lock()
	ats, ev := m.shm, m.shmEv
	m.shm, m.shmEv, m.shmVmas = map[uint64]*shmAttach{}, nil, nil
	m.shmQueued.Store(false)
	m.mu.Unlock()
	applyShm(ev, g.taskPid(g.tgid))
	return ats
}
