package sandbox

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"os"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// The memory syscalls, served in the supervisor: the macOS and Windows stubs
// serve them themselves, the Linux stub has the supervisor do it.

// The generic (arm64) numbers of the memory syscalls; an x86-64 guest's are
// translated to them (toGeneric).
const (
	lxBrk      = 214
	lxMunmap   = 215
	lxMremap   = 216
	lxMmap     = 222
	lxMprotect = 226
	lxMsync    = 227
	lxMadvise  = 233
)

// protIgnored are the mmap/mprotect bits the guest may pass and the host
// would refuse or misread (PROT_BTI, PROT_MTE).
const protIgnored = 0x30

func init() {
	syscalls[lxBrk] = func(g *dguest, a [6]uint64) int64 {
		r := g.sysBrk(a[0], g.futureLock())
		g.checkVmas("brk")
		return r
	}
	syscalls[lxMmap] = func(g *dguest, a [6]uint64) int64 {
		a[2] &^= protIgnored
		fl, e := g.mapLock(a[3]&unix.MAP_LOCKED != 0, a[1])
		if e != 0 {
			return sErr(e)
		}
		a[3] &^= unix.MAP_LOCKED // the supervisor keeps the lock (vmlock_linux.go)
		r := g.mmap(a)
		if r >= 0 && fl != 0 {
			g.mp.mu.Lock()
			g.lockNew(uint64(r), a[1], fl)
			g.mp.mu.Unlock()
		}
		g.checkVmas("mmap")
		return r
	}
	syscalls[lxMunmap] = func(g *dguest, a [6]uint64) int64 {
		r := g.munmap(a[0], a[1])
		g.checkVmas("munmap")
		return r
	}
	syscalls[lxMprotect] = func(g *dguest, a [6]uint64) int64 { return g.mprotect(a[0], a[1], a[2]&^protIgnored) }
	syscalls[lxMremap] = func(g *dguest, a [6]uint64) int64 {
		limit := uint64(math.MaxUint64)
		if g.mp.locks.Load() {
			limit, _ = g.memlock()
		}
		r := g.mremap(a, limit)
		g.checkVmas("mremap")
		return r
	}
	syscalls[lxMadvise] = func(g *dguest, a [6]uint64) int64 { return g.advise(unix.SYS_MADVISE, a) }
	syscalls[lxMsync] = func(g *dguest, a [6]uint64) int64 { return g.advise(unix.SYS_MSYNC, a) }
	syscalls[lxMincore] = func(g *dguest, a [6]uint64) int64 {
		g.pageInOut(a[2], alignUp(a[1])/pageSize)
		return g.advise(unix.SYS_MINCORE, a)
	}
}

// advise runs madvise, msync or mincore on the guest's memory. The stub's own
// ranges are not part of it: there they fail as on unmapped memory. The host
// applies madvise's flag changes itself, but MADV_WIPEONFORK stops at a
// mapping of a file (EINVAL), which the host may hold as anonymous memory,
// and MADV_DONTFORK and MADV_DOFORK are kept for a fork child's record too.
func (g *dguest) advise(nr uintptr, a [6]uint64) int64 {
	g.mp.mu.Lock()
	g.syncStackIn(a[0], a[0]+alignUp(a[1]))
	if g.isReserved(a[0], a[1]) {
		g.mp.mu.Unlock()
		return sErr(lxENOMEM)
	}
	madv := nr == unix.SYS_MADVISE && a[0]%pageSize == 0
	if end := a[0] + alignUp(a[1]); madv && a[2] == unix.MADV_WIPEONFORK && end > a[0] {
		if f := g.mp.firstFile(a[0], end); f < end {
			if f > a[0] {
				g.host(nr, a[0], f-a[0], a[2])
			}
			g.mp.mu.Unlock()
			return sErr(lxEINVAL)
		}
	}
	r := g.host(nr, a[0], a[1], a[2])
	if madv && (a[2] == unix.MADV_DONTFORK || a[2] == unix.MADV_DOFORK) && (r == 0 || r == -int64(unix.ENOMEM)) {
		g.noteFork(a[0], a[0]+alignUp(a[1]), a[2] == unix.MADV_DONTFORK)
	}
	// The host validated the call. MS_SYNC writes the non-host files' shared
	// mappings in the range back to them; MS_ASYNC and MS_INVALIDATE have nothing
	// to do, the backing being every mapping's and every read's one copy.
	var ws []shSync
	if nr == unix.SYS_MSYNC && r == 0 && a[2]&unix.MS_SYNC != 0 {
		ws = g.armShMaps(a[0], a[0]+alignUp(a[1]))
	}
	g.mp.mu.Unlock()
	if g.syncShMaps(ws) != nil {
		return sErr(lxEIO)
	}
	return r
}

// futureLock is the lock flags mlockall(MCL_FUTURE) gives new memory and the
// RLIMIT_MEMLOCK they count against, if any.
func (g *dguest) futureLock() lockReq {
	r := lockReq{fl: g.mp.defLock.Load(), limit: math.MaxUint64}
	if r.fl != 0 {
		r.limit, _ = g.memlock()
	}
	return r
}

// lockReq is the lock flags memory a call maps takes and the limit they
// count against.
type lockReq struct{ fl, limit uint64 }

func (g *dguest) sysBrk(want uint64, lk lockReq) int64 {
	m := g.mp
	defer g.settleShm()
	m.mu.Lock()
	defer m.mu.Unlock()
	g.awaitFork()
	if want < m.brkLo {
		return int64(m.brk)
	}
	if want <= m.brk {
		// The break moves down: the pages past it go, as Linux's brk unmaps
		// them.
		if end, cur := alignUp(want), alignUp(m.brk); end < cur {
			g.host(unix.SYS_MUNMAP, end, cur-end)
			g.untrack(end, cur-end)
			m.shmCut(end, cur)
		}
		m.brk = want
		return int64(want)
	}
	if g.isReserved(m.brk, want-m.brk) {
		return int64(m.brk)
	}
	end := alignUp(want)
	cur := alignUp(m.brk)
	if end > cur {
		if g.wouldExceed(end-cur) || lk.fl&vmfLocked != 0 && !g.lockFits(end-cur, lk.limit) {
			return int64(m.brk) // brk failure: the heap just does not grow
		}
		r := g.host(unix.SYS_MMAP, cur, end-cur, unix.PROT_READ|unix.PROT_WRITE,
			unix.MAP_PRIVATE|unix.MAP_ANONYMOUS|unix.MAP_FIXED_NOREPLACE, ^uint64(0), 0)
		if uint64(r) != cur {
			return int64(m.brk)
		}
		g.trackAs(cur, end-cur, true, true)
		g.nameMap(cur, end-cur, mapWhat{kind: mapHeap}, 0)
		g.lockNew(cur, end-cur, lk.fl)
	}
	m.brk = want
	return int64(want)
}

func (g *dguest) mmap(a [6]uint64) (r int64) {
	addr, length, prot, flags := a[0], a[1], a[2], a[3]
	if prot&unix.PROT_WRITE != 0 && prot&unix.PROT_EXEC != 0 && g.cfg.RejectRWX {
		return sErr(lxEACCES) // W^X
	}
	defer g.settleShm()
	g.mp.mu.Lock()
	defer g.mp.mu.Unlock()
	g.awaitFork()
	if addr != 0 {
		g.syncStackIn(addr, addr+alignUp(length))
	}
	defer func() {
		if r >= 0 {
			g.notePerm(uint64(r), length, prot)
		}
	}()
	if length == 0 || flags&(unix.MAP_FIXED|unix.MAP_FIXED_NOREPLACE) != 0 && g.isReserved(addr, length) {
		return sErr(lxEINVAL)
	}
	if prot&unix.PROT_WRITE != 0 && g.wouldExceed(length) {
		return sErr(lxENOMEM)
	}
	if flags&unix.MAP_FIXED != 0 {
		g.parkSpecial(addr, addr+alignUp(length))
		defer func() {
			if r >= 0 {
				g.mp.shmCut(addr, addr+alignUp(length))
			}
		}()
		// The file mappings a fixed mapping replaces leave the table first and
		// are released once it took, or come back if it did not.
		if old := g.mp.takeShMaps(addr, addr+alignUp(length)); !old.empty() {
			defer func() {
				if r >= 0 {
					g.mp.releaseShMaps(old, g.dfs)
				} else {
					g.mp.putBack(old)
				}
			}()
		}
	}
	if flags&unix.MAP_ANONYMOUS == 0 {
		d, ok := g.ft.get(int(int32(a[4])))
		if !ok || !d.isZeroDev() {
			return g.mmapFile(a)
		}
		// A mapping of /dev/zero is anonymous memory, shared or private.
		if !d.accessOK(false) || flags&unix.MAP_SHARED != 0 && prot&unix.PROT_WRITE != 0 && !d.writable() {
			return sErr(lxEACCES)
		}
		flags |= unix.MAP_ANONYMOUS
	}
	g.dropFileCode(addr, length)
	// Anonymous memory starts zeroed, so it holds no code to rewrite.
	if flags&unix.MAP_SHARED == 0 {
		flags |= unix.MAP_PRIVATE
	}
	r = g.mapAt(addr, length, flags, flags&unix.MAP_SHARED == 0, prot&unix.PROT_WRITE != 0, func(at, fixed uint64) int64 {
		return g.host(unix.SYS_MMAP, at, length, prot, unplaced(flags)|fixed, ^uint64(0), 0)
	})
	return g.notReserved(r, length)
}

// unplaced is a guest's mmap flags without the placement ones, which the
// supervisor decides.
func unplaced(flags uint64) uint64 {
	return flags &^ (unix.MAP_FIXED | unix.MAP_FIXED_NOREPLACE | map32bit)
}

// notReserved undoes a mapping that landed on a reserved range. g.mp.mu held.
func (g *dguest) notReserved(r int64, length uint64) int64 {
	if r >= 0 && g.isReserved(uint64(r), length) {
		g.host(unix.SYS_MUNMAP, uint64(r), length)
		g.untrack(uint64(r), length)
		return sErr(lxENOMEM)
	}
	return r
}

func (g *dguest) munmap(addr, length uint64) int64 {
	defer g.settleShm()
	g.mp.mu.Lock()
	defer g.mp.mu.Unlock()
	g.awaitFork()
	g.syncStackIn(addr, addr+alignUp(length))
	if g.isReserved(addr, length) {
		return sErr(lxEINVAL)
	}
	// A detached musl thread's last acts are unmapping its own stack and
	// exiting (__unmapself): the stack goes once the thread is gone, and
	// counts against the memory cap until then. The sp it is judged by is the
	// guest's to set, so a thread that unmaps another range this way and
	// lives on gets the earlier one unmapped now.
	own := g.onOwnStack(addr, length)
	if own {
		g.unmapOwnStackLocked(g.hostUnmap)
	}
	gone := g.untrack(addr, length)
	if addr%pageSize == 0 {
		g.mp.shmCut(addr, addr+alignUp(length))
	}
	g.mp.removeShMap(addr, addr+alignUp(length), g.dfs) // release any shared backing this unmaps
	g.dropFileCode(addr, length)
	g.parkSpecial(addr, addr+alignUp(length))
	if own {
		g.addMem(int64(gone))
		g.mp.ownStack[g.pid] = run{lo: addr, hi: addr + length}
		g.mp.ownMem[g.pid] = int64(gone)
		return 0
	}
	return g.host(unix.SYS_MUNMAP, addr, length)
}

func (g *dguest) hostUnmap(a, n uint64) { g.host(unix.SYS_MUNMAP, a, n) }

// unmapOwnStack unmaps the stack a thread unmapped while it ran on it, now
// that the thread is gone, except what the guest has mapped there since.
func (g *dguest) unmapOwnStack() {
	g.unmapOwnStackWith(g.hostUnmap)
}

func (g *dguest) unmapOwnStackWith(unmap func(a, n uint64)) {
	g.mp.mu.Lock()
	defer g.mp.mu.Unlock()
	g.unmapOwnStackLocked(unmap)
}

// unmapOwnStackLocked is unmapOwnStackWith with g.mp.mu held.
func (g *dguest) unmapOwnStackLocked(unmap func(a, n uint64)) {
	r, ok := g.mp.ownStack[g.pid]
	if !ok {
		return
	}
	delete(g.mp.ownStack, g.pid)
	if n, ok := g.mp.ownMem[g.pid]; ok {
		g.addMem(-n)
		delete(g.mp.ownMem, g.pid)
	}
	var taken []run
	for _, v := range g.mp.vm.r {
		if v.lo < r.hi && v.hi > r.lo {
			taken = append(taken, run{lo: v.lo, hi: v.hi})
		}
	}
	slices.SortFunc(taken, func(x, y run) int { return cmp.Compare(x.lo, y.lo) })
	lo := r.lo
	for _, t := range taken {
		if t.lo > lo {
			unmap(lo, t.lo-lo)
		}
		lo = max(lo, t.hi)
	}
	if lo < r.hi {
		unmap(lo, r.hi-lo)
	}
}

// mprotect enforces W^X: memory becomes executable only through
// installCode, which rewrites its current contents first.
func (g *dguest) mprotect(addr, length, prot uint64) (r int64) {
	defer g.settleShm()
	g.mp.mu.Lock()
	defer g.mp.mu.Unlock()
	g.awaitFork()
	g.syncStackIn(addr, addr+alignUp(length))
	defer func() {
		if r == 0 {
			g.notePerm(addr, length, prot)
			if prot&unix.PROT_WRITE != 0 {
				g.charge(addr, length)
			}
			g.mp.shmProt(addr, addr+alignUp(length), prot)
		}
	}()
	if g.isReserved(addr, length) || addr%pageSize != 0 {
		return sErr(lxEINVAL)
	}
	if prot&unix.PROT_EXEC != 0 && prot&unix.PROT_WRITE != 0 && g.cfg.RejectRWX {
		return sErr(lxEACCES)
	}
	end := addr + alignUp(length)
	if prot&unix.PROT_EXEC != 0 && g.mp.noExec(addr, end) {
		return sErr(lxEACCES)
	}
	if prot&unix.PROT_WRITE != 0 && g.wouldExceed(g.mp.opening(addr, end)) {
		return sErr(lxENOMEM) // mprotect_fixup's commit charge
	}
	var sh runSet
	if prot&unix.PROT_EXEC != 0 && prot&unix.PROT_WRITE == 0 {
		sh = g.sharedRuns(addr, end)
	}
	lazy := g.mp.hasLazy(addr, end)
	if lazy {
		if r := g.reprotLazy(addr, end, prot, sh); r < 0 || prot&unix.PROT_EXEC == 0 || prot&unix.PROT_WRITE != 0 {
			return r
		}
	}
	if prot&unix.PROT_EXEC == 0 {
		return g.host(unix.SYS_MPROTECT, addr, length, prot)
	}
	if prot&unix.PROT_WRITE != 0 {
		// Writable and executable: the code is mutable, so it cannot be
		// rewritten; a syscall it makes meets the stub's seccomp filter
		// instead.
		return g.host(unix.SYS_MPROTECT, addr, length, prot)
	}
	// Shared memory's bytes are the file's and every other mapping's: its
	// code is not rewritten in place, and a syscall it makes meets the
	// seccomp filter, as for a shared mapping made executable at mmap.
	for at := addr; at < end; {
		i := sort.Search(len(sh), func(i int) bool { return sh[i].hi > at })
		if i < len(sh) && sh[i].lo <= at {
			next := min(sh[i].hi, end)
			if !lazy {
				if r := g.host(unix.SYS_MPROTECT, at, next-at, prot); r < 0 {
					return r
				}
			}
			at = next
			continue
		}
		next := end
		if i < len(sh) {
			next = min(sh[i].lo, end)
		}
		if r := g.protectCode(at, next-at, prot); r < 0 {
			return r
		}
		at = next
	}
	return 0
}

// protectCode makes the private memory [addr, addr+length) executable with
// prot, its code rewritten first. g.mp.mu held.
func (g *dguest) protectCode(addr, length, prot uint64) int64 {
	if g.execNotWritable(addr, length) {
		// Already rewritten and unchanged since: glibc on arm64 does this
		// to every library segment it maps, to add PROT_BTI.
		return g.host(unix.SYS_MPROTECT, addr, length, prot)
	}
	if r := g.host(unix.SYS_MPROTECT, addr, length, unix.PROT_READ|unix.PROT_WRITE); r < 0 {
		return r
	}
	g.notePerm(addr, length, unix.PROT_READ|unix.PROT_WRITE)
	return g.installRange(addr, length, prot)
}

// codeWindow bounds the guest memory the supervisor holds at once to rewrite
// a range made executable.
const codeWindow = 64 << 20

// installRange rewrites the code in [addr, addr+length) and makes it prot. A
// range past codeWindow is rewritten a window at a time, skipping windows the
// guest never wrote: they hold only zeros, so no syscall.
func (g *dguest) installRange(addr, length, prot uint64) int64 {
	if length <= codeWindow {
		code := make([]byte, length)
		err := g.mp.read(addr, code)
		if err != nil {
			return sErr(lxEFAULT)
		}
		return g.installCode(addr, code, prot, nil, true)
	}
	pm := g.pageMap(addr, length)
	defer pm.close()
	buf := make([]byte, codeWindow+pageSize)
	var roots []uint64
	for lo, end := addr, addr+length; lo < end; {
		n := min(codeWindow, end-lo)
		ext := buf[:min(n+pageSize, end-lo)]
		// Only what the guest wrote is read: reading the rest would map the
		// zero page there, which the pagemap then shows as present.
		runs := pm.written(lo, uint64(len(ext)))
		if len(runs) == 0 {
			lo += n
			continue
		}
		clear(ext)
		var spans [][2]int
		nonzero := false
		for _, r := range runs {
			b := ext[r.lo-lo : r.hi-lo]
			if g.mp.read(r.lo, b) != nil {
				return sErr(lxEFAULT)
			}
			spans = append(spans, [2]int{int(r.lo - lo), int(r.hi - lo)})
			nonzero = nonzero || r.lo < lo+n && !zeros(b)
		}
		if !nonzero {
			lo += n
			continue
		}
		var in []uint64
		for _, r := range roots {
			if r >= lo && r < lo+uint64(len(ext)) {
				in = append(in, r)
			}
		}
		plan, used, next := g.windowSites(ext, int(n), lo, in, spans, lo != addr)
		code := ext[:used]
		if r := g.rewriteInto(lo, code, true, func(w codeRewriter) { applyWindow(w, plan, code, lo) }); r < 0 {
			return r
		}
		g.dropFileCode(lo, uint64(used))
		if r := g.host(unix.SYS_MPROTECT, lo, alignUp(uint64(used)), prot); r < 0 {
			return r
		}
		lo += uint64(used)
		roots = slices.DeleteFunc(append(roots, next...), func(r uint64) bool { return r < lo })
	}
	return g.host(unix.SYS_MPROTECT, addr, length, prot)
}

// stubPages answers which pages of a range of the stub's memory may hold
// something other than zeros.
type stubPages struct {
	pagemap *os.File
	files   []run
	ents    []byte
}

// pageMap reads which parts of [addr, addr+length) are file-backed from the
// stub's maps and opens its pagemap for the rest. Without both, every page
// counts as written.
func (g *dguest) pageMap(addr, length uint64) *stubPages {
	pid := g.mp.pid.Load()
	pm := &stubPages{ents: make([]byte, (codeWindow+pageSize)/pageSize*8)}
	maps, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return pm
	}
	if f, err := os.Open(fmt.Sprintf("/proc/%d/pagemap", pid)); err == nil {
		pm.pagemap = f
	}
	for line := range strings.Lines(string(maps)) {
		var lo, hi, off, ino uint64
		var perms, dev string
		if _, err := fmt.Sscanf(line, "%x-%x %s %x %s %d", &lo, &hi, &perms, &off, &dev, &ino); err != nil {
			pm.close()
			pm.pagemap = nil
			return pm
		}
		if ino != 0 && lo < addr+length && hi > addr {
			pm.files = append(pm.files, run{lo: lo, hi: hi})
		}
	}
	return pm
}

// written returns the runs of the pages of [lo, lo+n) that may hold other
// than zeros: file-backed, or held by the kernel in memory or in swap.
func (pm *stubPages) written(lo, n uint64) []run {
	pages := (n + pageSize - 1) / pageSize
	b := pm.ents[:pages*8]
	if pm.pagemap == nil {
		return []run{{lo: lo, hi: lo + n}}
	}
	if _, err := pm.pagemap.ReadAt(b, int64(lo/pageSize*8)); err != nil {
		return []run{{lo: lo, hi: lo + n}}
	}
	var out []run
	for i := range pages {
		a := lo + i*pageSize
		w := binary.LittleEndian.Uint64(b[i*8:])>>62 != 0 || slices.ContainsFunc(pm.files, func(f run) bool { return f.lo < a+pageSize && f.hi > a })
		switch {
		case !w:
		case len(out) > 0 && out[len(out)-1].hi == a:
			out[len(out)-1].hi = min(a+pageSize, lo+n)
		default:
			out = append(out, run{lo: a, hi: min(a+pageSize, lo+n)})
		}
	}
	return out
}

// zeros reports whether b holds only zero bytes.
func zeros(b []byte) bool {
	var z [4096]byte
	for len(b) > 0 {
		k := min(len(b), len(z))
		if !bytes.Equal(b[:k], z[:k]) {
			return false
		}
		b = b[k:]
	}
	return true
}

func (pm *stubPages) close() {
	if pm.pagemap != nil {
		pm.pagemap.Close()
	}
}

// mremap moves or resizes a mapping, its flags with it; a locked one grows
// only within limit, RLIMIT_MEMLOCK (vma_to_resize), and the old place of
// one MREMAP_DONTUNMAP keeps loses its lock (move_vma).
func (g *dguest) mremap(a [6]uint64, limit uint64) int64 {
	old, oldLen, newLen, flags := a[0], a[1], a[2], a[3]
	defer g.settleShm()
	g.mp.mu.Lock()
	defer g.mp.mu.Unlock()
	g.awaitFork()
	g.syncStackIn(old, old+alignUp(oldLen))
	if g.isReserved(old, oldLen) || flags&unix.MREMAP_FIXED != 0 && g.isReserved(a[4], newLen) {
		return sErr(lxEINVAL)
	}
	charged := g.mp.opening(old, old+alignUp(max(oldLen, 1))) == 0
	more := uint64(0) // what move_vma charges: the growth, or all of a copy
	if flags&unix.MREMAP_DONTUNMAP != 0 {
		more = alignUp(newLen)
	} else if newLen > oldLen {
		more = newLen - oldLen
	}
	if charged && more > 0 && g.wouldExceed(more) {
		return sErr(lxENOMEM)
	}
	if g.growsIntoMapped(old, oldLen, newLen, flags) {
		return sErr(lxENOMEM)
	}
	if flags&unix.MREMAP_FIXED != 0 {
		g.parkSpecial(a[4], a[4]+alignUp(newLen))
	}
	v, _ := g.mp.vm.at(old)
	if v.fl&vmfLocked != 0 && alignUp(newLen) > alignUp(oldLen) && !g.lockFits(alignUp(newLen)-alignUp(oldLen), limit) {
		return sErr(lxEAGAIN)
	}
	ro := !g.mp.writable(old, old+max(oldLen, 1))
	lz := g.mp.lazyAt(old)
	var lzMap shMap
	if lz >= 0 {
		lzMap = g.mp.shMaps[lz]
		g.closeLazy(old, old+alignUp(max(oldLen, 1)))
	}
	var r int64
	if flags&unix.MREMAP_MAYMOVE != 0 && flags&(unix.MREMAP_FIXED|unix.MREMAP_DONTUNMAP) == 0 && alignUp(newLen) > alignUp(oldLen) {
		r = g.mremapMove(old, oldLen, newLen, flags, v.anon)
	} else {
		r = g.host(unix.SYS_MREMAP, old, oldLen, newLen, flags, a[4])
	}
	if r < 0 {
		return r
	}
	sb, soff := g.mp.shMapAt(old) // a shared backing moving with the mapping, if any
	held := g.mp.fileMapAt(old)   // or a host-backed file it holds
	if flags&unix.MREMAP_DONTUNMAP == 0 {
		g.untrack(old, oldLen)
	}
	g.dropFileCode(old, oldLen)
	g.mp.shmRemap(old, oldLen, newLen, flags, uint64(r))
	if g.movedSpecial(old, oldLen, uint64(r)) {
		return r
	}
	g.trackAs(uint64(r), newLen, v.anon, charged)
	if v.what != (mapWhat{}) {
		g.nameMap(uint64(r), newLen, v.what, v.off+(old-v.lo))
	}
	g.mp.vmMu.Lock()
	g.mp.vm.setFl(uint64(r), uint64(r)+alignUp(newLen), 0, v.fl)
	if flags&unix.MREMAP_DONTUNMAP != 0 {
		g.mp.vm.setFl(old, old+alignUp(oldLen), vmfLockMask, 0)
	}
	g.mp.vmMu.Unlock()
	if alignUp(newLen) > alignUp(oldLen) && v.fl&vmfLocked != 0 {
		g.populate(uint64(r)+alignUp(oldLen), uint64(r)+alignUp(newLen))
	}
	if flags&unix.MREMAP_FIXED != 0 {
		g.mp.removeShMap(uint64(r), uint64(r)+alignUp(newLen), g.dfs) // the file mappings the move replaced
	}
	if sb != nil {
		// Carry the shared mapping to its new address: reserve the new pages
		// before releasing the old, so our own mapping keeps the backing live
		// throughout and it is never momentarily unmapped.
		sb.reserve(int64(alignUp(newLen) / pageSize))
		if flags&unix.MREMAP_DONTUNMAP == 0 {
			g.mp.removeShMap(old, old+alignUp(oldLen), g.dfs)
		}
		if lz >= 0 {
			lzMap.off = soff
			g.mp.addLazyMap(uint64(r), uint64(r)+alignUp(newLen), g.dfs, lzMap)
		} else {
			g.mp.addShMap(uint64(r), uint64(r)+alignUp(newLen), soff, sb, g.dfs)
		}
	}
	if held != nil {
		held.add(int64(alignUp(newLen) / pageSize))
		if flags&unix.MREMAP_DONTUNMAP == 0 {
			g.mp.removeShMap(old, old+alignUp(oldLen), g.dfs)
		}
		g.mp.addFileMap(uint64(r), uint64(r)+alignUp(newLen), held)
	}
	if ro {
		g.notePerm(uint64(r), newLen, unix.PROT_NONE) // one mapping moved: its protection with it
	}
	return r
}

// growsIntoMapped reports an mremap Linux refuses with ENOMEM before any
// change: one mapped page grown in place, without MREMAP_MAYMOVE, over a page
// the guest has mapped. A single page lies in one host mapping, so the host
// would refuse it the same way; answering here spares a host call to each
// page of a stack probed this way. g.mp.mu held.
func (g *dguest) growsIntoMapped(old, oldLen, newLen, flags uint64) bool {
	if flags != 0 || old%pageSize != 0 || oldLen == 0 || alignUp(oldLen) != pageSize || alignUp(newLen) <= pageSize {
		return false
	}
	if _, ok := g.mp.vm.at(old); !ok {
		return false
	}
	_, ok := g.mp.vm.at(old + pageSize)
	return ok
}

// mremapMove grows a mapping in place when the pages above are free, as
// vma_expandable, else moves it where get_unmapped_area puts a mapping that
// long: the target is claimed with a placeholder first, so MREMAP_FIXED only
// ever replaces what the supervisor just mapped. g.mp.mu held.
func (g *dguest) mremapMove(old, oldLen, newLen, flags uint64, anon bool) int64 {
	m := g.mp
	if m.clear(m.obstacles(), old+alignUp(oldLen), old+alignUp(newLen)) {
		if r := g.host(unix.SYS_MREMAP, old, oldLen, newLen, flags&^unix.MREMAP_MAYMOVE, 0); r != -int64(unix.ENOMEM) {
			return r
		}
	}
	n := alignUp(newLen)
	for range 64 {
		at, ok := m.place(0, n, 0, anon)
		if !ok {
			return sErr(lxENOMEM)
		}
		p := g.host(unix.SYS_MMAP, at, n, unix.PROT_NONE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS|unix.MAP_FIXED_NOREPLACE, ^uint64(0), 0)
		if p >= 0 && uint64(p) != at {
			g.host(unix.SYS_MUNMAP, uint64(p), n)
			p = -int64(unix.EEXIST)
		}
		if p == -int64(unix.EEXIST) {
			m.vm.addForeign(at, at+n)
			continue
		}
		if p < 0 {
			return p
		}
		r := g.host(unix.SYS_MREMAP, old, oldLen, newLen, flags|unix.MREMAP_FIXED, at)
		if r < 0 {
			g.host(unix.SYS_MUNMAP, at, n)
		}
		return r
	}
	return sErr(lxENOMEM)
}

// mmapFile maps a guest file. Executable mappings are rewritten before they
// become executable. g.mp.mu held.
func (g *dguest) mmapFile(a [6]uint64) (r int64) {
	d, ok := g.ft.get(int(int32(a[4])))
	if !ok {
		return sErr(lxEBADF)
	}
	noExec := g.noexecDesc(d)
	defer func() {
		if r >= 0 {
			w := g.fileWhat(d)
			w.noExec = noExec
			g.nameMap(uint64(r), a[1], w, a[5])
		}
	}()
	if a[2]&unix.PROT_EXEC != 0 && noExec {
		return sErr(lxEPERM)
	}
	if d.mq != nil {
		return sErr(lxENODEV)
	}
	if d.nonHost() {
		r := g.mmapVF(d, a) // a non-host regular file (in-memory, user-defined, network)
		g.holdMapped(d, r, a[1])
		return r
	}
	if d.fx.opath {
		return sErr(lxEBADF)
	}
	// The kind's own host object (core.Mapper), for this mapping only.
	write := a[3]&unix.MAP_SHARED != 0 && a[2]&unix.PROT_WRITE != 0
	ok, err := d.ops.mapObject(d, write, func(fd int, src io.ReaderAt) error {
		r = g.mmapObject(fd, src, a)
		return nil
	})
	switch {
	case !ok:
		return sErr(lxENODEV)
	case err != nil:
		return sErr(osErrno(err))
	}
	g.holdMapped(d, r, a[1])
	return r
}

// holdMapped has the mapping of n bytes of d's file made at r, if made,
// hold the file, shared or private, as a VMA's vm_file does.
func (g *dguest) holdMapped(d *dfile, r int64, n uint64) {
	if r < 0 {
		return
	}
	if h := holdFile(d, int64(alignUp(n)/pageSize)); h != nil {
		g.mp.addFileMap(uint64(r), uint64(r)+alignUp(n), h)
	}
}

// mmapVF maps a non-host regular file (in-memory, user-defined, network-backed)
// into the guest. The guest never touches the real backing: every mapping of
// the file's vnode, shared or private, across processes and fork children,
// maps the one backing the vnode keeps (sharedBacking), filled page by page as
// the guest touches it (pager_linux.go). A shared mapping's stores are written
// back to the file; a private one is the host's copy-on-write over the
// backing, so until a page is written it sees the file's current bytes, as on
// Linux. A private executable mapping is rewritten first (mmapVFExec); a
// shared one is not, as shared memory never is (mprotect): its code runs as
// mapped and its syscalls meet the seccomp filter.
func (g *dguest) mmapVF(d *dfile, a [6]uint64) int64 {
	if a[2]&unix.PROT_EXEC != 0 && (a[3]&unix.MAP_SHARED == 0 || d.vn == nil) {
		return g.mmapVFExec(d, a)
	}
	if d.vn != nil {
		pages := int64(alignUp(a[1]) / pageSize)
		sb, e := g.sharedBacking(d, pages)
		if e != 0 {
			return sErr(e)
		}
		fd := sb.fd()
		if !d.writable() {
			var err error
			if fd, err = sb.readOnlyFd(); err != nil {
				g.dfs.release(sb, pages)
				return sErr(osErrno(err))
			}
		}
		b := a
		b[2] = unix.PROT_NONE
		if a[3]&unix.MAP_SHARED != 0 && a[2]&unix.PROT_WRITE != 0 && !d.writable() {
			b[2] = unix.PROT_WRITE // the host refuses it as Linux does (EACCES)
		}
		r := g.mmapShared(fd, b) // a[5] is the file offset into the backing
		if r < 0 {
			g.dfs.release(sb, pages) // the mapping did not take: undo the reservation
			return r
		}
		g.mp.addLazyMap(uint64(r), uint64(r)+alignUp(a[1]), g.dfs, shMap{off: int64(a[5]), sb: sb, prot: a[2], priv: a[3]&unix.MAP_SHARED == 0, ro: !d.writable()})
		return r
	}
	length := a[1]
	mfd, err := unix.MemfdCreate("lc-mmap", unix.MFD_CLOEXEC)
	if err != nil {
		return sErr(osErrno(err))
	}
	defer unix.Close(mfd)
	if err := unix.Ftruncate(mfd, int64(length)); err != nil {
		return sErr(osErrno(err))
	}
	// Read the file's current bytes — the live shared backing if there is one, so
	// a private mapping sees writes made through a shared mapping — not a stale
	// snapshot of the backend.
	if e := g.fillMemfd(mfd, d.content(), int64(a[5]), int64(length)); e != 0 {
		return sErr(e)
	}
	b := a
	b[5] = 0 // the content starts at offset 0 in the memfd
	return g.mmapShared(mfd, b)
}

// sharedBacking returns the one backing that every MAP_SHARED mapping of d's
// vnode maps (a memfd here), creating it (filled from the file through ReadAt) on
// first use. The memfd is as long as the file, so the host faults an access to a
// page wholly past its end with SIGBUS and the partial last page has a zero tail,
// as Linux's page cache does. It is keyed by vnode on the shared dfs, so two
// independent opens and a fork child all map the same object, and it reserves
// pages for the mapping about to be made so the backing stays live until that
// mapping is released. The coherence, write-back and eviction logic lives in
// sharedback.go. g.mp.mu held.
func (g *dguest) sharedBacking(d *dfile, pages int64) (*shBacking, lxErrno) {
	fs := g.dfs
	id := d.vn.ID()
	fs.shMu.Lock()
	defer fs.shMu.Unlock()
	if sb := fs.mapBackingLocked(d.vn); sb != nil {
		if err := sb.mapFor(d); err != nil {
			return nil, osErrno(err)
		}
		sb.reserve(pages)
		return sb, 0
	}
	at, err := d.vn.Stat()
	if err != nil {
		return nil, osErrno(err)
	}
	fd, err := unix.MemfdCreate("lc-shmem", unix.MFD_CLOEXEC)
	if err != nil {
		return nil, osErrno(err)
	}
	f := os.NewFile(uintptr(fd), "lc-shmem")
	if err := f.Truncate(at.Size); err != nil {
		f.Close()
		return nil, osErrno(err)
	}
	sb, err := newShBacking(d, f, at.Size, at.Size)
	if err != nil {
		f.Close()
		return nil, osErrno(err)
	}
	sb.lazy = true
	sb.reserve(pages)
	fs.putBacking(id, sb)
	return sb, 0
}

// readOnlyFd is a read-only descriptor on the backing's memfd, which a mapping
// through a descriptor not open for writing maps, so the kernel refuses to
// make that mapping writable (mprotect EACCES), as for the file itself.
func (sb *shBacking) readOnlyFd() (int, error) {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	if sb.ro == nil {
		f, err := os.OpenFile("/proc/self/fd/"+strconv.Itoa(sb.fd()), os.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return -1, err
		}
		sb.ro = f
	}
	return int(sb.ro.Fd()), nil
}

// mmapVFExec maps an executable region of a non-host file. Executable code must
// be rewritten before it runs (W^X), and rewriting needs private memory the
// supervisor can edit, so the region is copied into a memfd and mapped from it
// exactly as a private executable mapping of a host file is (mmapPrivate); a
// small one is read into anonymous memory instead. The code source reads the
// ELF back through the file itself so the rewriter can descend it precisely.
// Bytes past the end of the file stay zero. g.mp.mu held.
func (g *dguest) mmapVFExec(d *dfile, a [6]uint64) int64 {
	addr, length, prot, flags, off := a[0], a[1], a[2], a[3], int64(a[5])
	size, err := d.size0()
	if err != nil {
		return sErr(lxEIO)
	}
	n := codeSpan(size, off, length)
	g.dropFileCode(addr, length)
	src := d.content() // the live shared backing if there is one, else the backend
	cs := &codeSource{r: src, fd: -1, off: uint64(off)}
	if length >= directMapMin && n > 0 {
		mfd, err := unix.MemfdCreate("lc-code", unix.MFD_CLOEXEC)
		if err != nil {
			return sErr(osErrno(err))
		}
		defer unix.Close(mfd)
		if err := unix.Ftruncate(mfd, int64(n)); err != nil {
			return sErr(osErrno(err))
		}
		if e := g.fillMemfd(mfd, src, off, int64(n)); e != 0 {
			return sErr(e)
		}
		b := a
		b[5] = 0
		if r, ok := g.mmapPrivate(mfd, cs, b); ok {
			return r
		}
		return sErr(lxENOMEM)
	}
	data := make([]byte, n)
	if _, err := src.ReadAt(data, off); err != nil && err != io.EOF {
		return sErr(lxEIO)
	}
	r := g.notReserved(g.mapAt(addr, length, flags, false, a[2]&unix.PROT_WRITE != 0, func(at, fixed uint64) int64 {
		return g.host(unix.SYS_MMAP, at, length, unix.PROT_READ|unix.PROT_WRITE, fixed|unix.MAP_PRIVATE|unix.MAP_ANONYMOUS, ^uint64(0), 0)
	}), length)
	if r < 0 {
		return r
	}
	if res := g.installCode(uint64(r), data, prot, cs, false); res < 0 {
		return res
	}
	if res := g.protectTail(uint64(r), uint64(len(data)), length, prot); res < 0 {
		return res
	}
	return r
}

// fileView maps n bytes of fd at off, which need not be page-aligned, private
// and writable into the supervisor: the file's own pages, not a copy.
func fileView(fd int, off int64, n int) (view, data []byte, err error) {
	if n == 0 {
		return nil, nil, nil
	}
	lead := off % int64(pageSize)
	view, err = unix.Mmap(fd, off-lead, int(lead)+n, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE)
	if err != nil {
		return nil, nil, err
	}
	return view, view[lead:], nil
}

// protectTail gives the part of a mapping at addr past the n bytes read from
// its file the mapping's protection, which installCode set only up to n.
func (g *dguest) protectTail(addr, n, length, prot uint64) int64 {
	if lo, hi := alignUp(addr+n), alignUp(addr+length); hi > lo {
		return g.host(unix.SYS_MPROTECT, lo, hi-lo, prot)
	}
	return 0
}

// fillMemfd writes length bytes of r starting at off into the memfd mfd; any
// range past the end of the content stays zero, as a file mapping's tail does.
func (g *dguest) fillMemfd(mfd int, r io.ReaderAt, off, length int64) lxErrno {
	buf := g.ioBuf(int(min(length, ioChunk)))
	for pos := int64(0); pos < length; {
		b := buf[:min(length-pos, int64(len(buf)))]
		n, err := r.ReadAt(b, off+pos)
		if n > 0 {
			if _, werr := unix.Pwrite(mfd, b[:n], pos); werr != nil {
				return osErrno(werr)
			}
			pos += int64(n)
		}
		if err != nil || n == 0 {
			break
		}
	}
	return 0
}

// mmapObject maps a host file into the guest: a shared mapping is the host's own
// (its descriptor passed to the stub), a fixed executable re-map reuses the code
// already there, and a private mapping is the file mapped directly (mmapPrivate)
// or read into an anonymous region and rewritten if executable.
func (g *dguest) mmapObject(fd int, f io.ReaderAt, a [6]uint64) (r int64) {
	addr, length, prot, flags, off := a[0], a[1], a[2], a[3], int64(a[5])
	if flags&unix.MAP_SHARED != 0 {
		return g.mmapShared(fd, a)
	}
	if flags&unix.MAP_FIXED != 0 && prot&unix.PROT_EXEC != 0 && prot&unix.PROT_WRITE == 0 &&
		uint64(off) == uint64(off)&^(pageSize-1) && g.sameFileCode(addr, length, fd, uint64(off)) {
		if r := g.host(unix.SYS_MPROTECT, addr, alignUp(length), prot); r < 0 {
			return r
		}
		return int64(addr)
	}
	g.dropFileCode(addr, length)
	if r, ok := g.mmapPrivate(fd, &codeSource{r: f, fd: fd, off: uint64(off)}, a); ok {
		return r
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return sErr(osErrno(err))
	}
	view, data, err := fileView(fd, off, codeSpan(st.Size, off, length))
	if err != nil {
		return sErr(osErrno(err))
	}
	if view != nil {
		defer unix.Munmap(view)
	}
	// A file truncated underfoot faults the view: fail the mapping, not the
	// supervisor.
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	defer func() {
		if recover() != nil {
			r = sErr(lxEIO)
		}
	}()
	r = g.notReserved(g.mapAt(addr, length, flags, false, a[2]&unix.PROT_WRITE != 0, func(at, fixed uint64) int64 {
		return g.host(unix.SYS_MMAP, at, length, unix.PROT_READ|unix.PROT_WRITE, fixed|unix.MAP_PRIVATE|unix.MAP_ANONYMOUS, ^uint64(0), 0)
	}), length)
	if r < 0 {
		return r
	}
	if prot&unix.PROT_EXEC != 0 {
		if res := g.installCode(uint64(r), data, prot, &codeSource{r: f, fd: fd, off: uint64(off)}, false); res < 0 {
			return res
		}
		if res := g.protectTail(uint64(r), uint64(len(data)), length, prot); res < 0 {
			return res
		}
		return r
	}
	if err := g.mp.write(uint64(r), data); err != nil {
		return sErr(lxEFAULT)
	}
	if res := g.host(unix.SYS_MPROTECT, uint64(r), alignUp(length), prot); res < 0 {
		return res
	}
	return r
}

// Shared file mappings are the host's own: the supervisor passes its
// descriptor of the file to the stub over the socket at the stub's fd 5
// (SCM_RIGHTS), and the stub maps it, so writes reach the file and every
// process mapping it. The stub receives with a recvmsg the supervisor asks
// for, its message header built in a scratch area of the thread's slot.
const (
	xferFd  = 5    // XFER in stub.zig
	xferOff = 3840 // XFER_OFF in stub/zig/sig.zig
)

// passFd gives the stub a descriptor of f; it returns the stub's fd number.
func (g *dguest) passFd(fd int) (int, lxErrno) {
	g.run.xferMu.Lock()
	defer g.run.xferMu.Unlock()
	// Every stub shares the socket. A stub killed between the send and its
	// receive leaves that descriptor queued, so each carries its number and
	// an older one is closed and skipped.
	g.run.xferSeq++
	seq := g.run.xferSeq
	var tag [8]byte
	put64(tag[:], seq)
	if err := unix.Sendmsg(hostFd(g.run.xfer), tag[:], unix.UnixRights(fd), nil, 0); err != nil {
		return -1, osErrno(err)
	}
	base := g.slot*slotSize + xferOff
	at := slotsAddr + uint64(base)
	m := g.mem[base : base+128]
	for range 64 {
		clear(m)
		// struct msghdr at 0, its iovec at 64 over the tag at 80, and room
		// for one descriptor's cmsg at 96.
		put64(m[16:], at+64)
		put64(m[24:], 1)
		put64(m[32:], at+96)
		put64(m[40:], uint64(unix.CmsgSpace(4)))
		put64(m[64:], at+80)
		put64(m[72:], 8)
		r := g.host(unix.SYS_RECVMSG, xferFd, at, unix.MSG_CMSG_CLOEXEC)
		if r == -int64(unix.EINTR) {
			continue // a kick
		}
		if r < 0 {
			return -1, lxErrno(-r)
		}
		if le64(m[96:]) < uint64(unix.CmsgLen(4)) || le32(m[104:]) != unix.SOL_SOCKET || le32(m[108:]) != unix.SCM_RIGHTS {
			return -1, lxEIO
		}
		fd := int(le32(m[112:]))
		if le64(m[80:]) == seq {
			return fd, 0
		}
		g.host(unix.SYS_CLOSE, uint64(fd))
	}
	return -1, lxEIO
}

// stubFd gives the stub a descriptor of d's file; the caller has it closed.
func (m *memProc) stubFd(g *dguest, d *dfile) (int, lxErrno) {
	sfd, e := 0, lxENODEV
	d.mapObj(func(fd int) { sfd, e = g.passFd(fd) })
	return sfd, e
}

func (g *dguest) mmapShared(fd int, a [6]uint64) int64 {
	addr, length := a[0], a[1]
	sfd, e := g.passFd(fd)
	if e != 0 {
		return sErr(e)
	}
	g.dropFileCode(addr, length)
	r := g.mapAt(addr, length, a[3], false, a[2]&unix.PROT_WRITE != 0, func(at, fixed uint64) int64 {
		return g.host(unix.SYS_MMAP, at, length, a[2], unplaced(a[3])|fixed, uint64(sfd), a[5])
	})
	g.host(unix.SYS_CLOSE, uint64(sfd))
	return g.notReserved(r, length)
}

// directMapMin is the smallest private file mapping the stub maps from the
// file itself; below it, copying the bytes costs less than passing the fd.
const directMapMin = 64 << 10

// mmapPrivate maps a private copy of a file region in the stub from the file,
// as the kernel does, so pages the guest never touches are never read and
// executable code is rewritten in place. Pages past the end of the file read
// as zero, as the copy made them. ok is false when the region is not suited
// (small, unaligned, or all past the end of the file), for the caller to copy
// it instead.
func (g *dguest) mmapPrivate(fd int, src *codeSource, a [6]uint64) (r int64, ok bool) {
	addr, length, prot, flags, off := a[0], a[1], a[2], a[3], a[5]
	var st unix.Stat_t
	if length < directMapMin || off%pageSize != 0 || unix.Fstat(fd, &st) != nil ||
		st.Mode&unix.S_IFMT != unix.S_IFREG || off >= alignUp(uint64(st.Size)) {
		return 0, false
	}
	inFile := min(length, alignUp(uint64(st.Size))-off)
	exec := prot&unix.PROT_EXEC != 0
	sfd, e := g.passFd(fd)
	if e != 0 {
		return 0, false
	}
	mprot := prot
	if exec {
		mprot = unix.PROT_READ | unix.PROT_WRITE
	}
	r = g.mapAt(addr, length, flags, false, prot&unix.PROT_WRITE != 0, func(at, fixed uint64) int64 {
		return g.host(unix.SYS_MMAP, at, length, mprot, fixed|unix.MAP_PRIVATE, uint64(sfd), off)
	})
	g.host(unix.SYS_CLOSE, uint64(sfd))
	if r = g.notReserved(r, length); r < 0 {
		return r, true
	}
	if inFile < length {
		tail := uint64(r) + inFile
		if t := g.host(unix.SYS_MMAP, tail, length-inFile, mprot, unix.MAP_FIXED|unix.MAP_PRIVATE|unix.MAP_ANONYMOUS, ^uint64(0), 0); uint64(t) != tail {
			return sErr(lxENOMEM), true
		}
	}
	if exec {
		if res := g.installFileCode(uint64(r), fd, src, off, length, inFile, prot); res < 0 {
			return res, true
		}
	}
	return r, true
}

// installFileCode rewrites code the stub mapped from n bytes of fd at off, of
// which the first inFile are in the file; src is where the code came from. The supervisor maps the same region
// copy-on-write to rewrite it, so only the pages with sites are read.
func (g *dguest) installFileCode(addr uint64, fd int, src *codeSource, off, n, inFile uint64, prot uint64) (res int64) {
	view, err := unix.Mmap(fd, int64(off), int(inFile), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE)
	if err != nil {
		return sErr(lxEIO)
	}
	defer unix.Munmap(view)
	// A file truncated underfoot faults the view: fail the mapping, not the
	// supervisor.
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	defer func() {
		if recover() != nil {
			res = sErr(lxEIO)
		}
	}()
	if res := g.installCode(addr, view, prot, src, true); res < 0 {
		return res
	}
	return g.protectTail(addr, inFile, n, prot)
}

// stubFiles tracks host fds lent to stubs, which the Linux stub does not
// cache: a passed fd is closed once mapped.
var stubFiles noStubFiles

type noStubFiles struct{}

func (noStubFiles) closed(*dfile) {}
