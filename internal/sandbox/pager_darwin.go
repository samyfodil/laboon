//go:build darwin

package sandbox

import (
	"encoding/binary"
	"errors"
	"io"

	"golang.org/x/sys/unix"
)

// copyOp runs a stub copy, filling and opening the lazy pages it meets.
func (g *dguest) copyOp(kind, addr, n uint64) error {
	defer g.unpinFrom(len(g.pins))
	for {
		err := g.ch.copyOp(kind, addr, n)
		var lz *errLazy
		if !errors.As(err, &lz) {
			return err
		}
		if !g.lazyOpen(lz) {
			return errGuestFault
		}
	}
}

// lazyOpen fills the lazy page lz stopped at and has the stub open it. The
// stub hears of a fill past the end too: a page it copies from two pages of
// the backing reads zero past the end in its second (stub/macos/vmm.zig
// fillApply).
func (g *dguest) lazyOpen(lz *errLazy) bool {
	g.pinLazy(lz)
	var res int64
	if lz.op != pgOpNone {
		if res = g.pagerServe(lz.id, lz.off, lz.op, lz.n); res < 0 {
			return false
		}
	}
	w := uint64(0)
	if lz.op != pgOpRead {
		w = 1
	}
	r, err := g.ch.ask(repLazyOpen, lz.page, uint64(res), w, lz.off)
	return err == nil && r == 0
}

// pageInOut opens the lazy pages a result about to be copied to [addr,
// addr+n) lands on: the stub copies a deferred result itself, and a fault
// there would fail the call.
func (g *dguest) pageInOut(addr, n uint64) { g.pageInRange(addr, n, true) }

// pageInVec opens the lazy pages the cnt iovecs at iov hold, for the stub's
// own host call on them (write: one that stores to them).
func (g *dguest) pageInVec(iov, cnt uint64, write bool) {
	if !g.mp.hadLazy.Load() || cnt == 0 || cnt > 1024 {
		return
	}
	b, err := g.readMem(iov, int(cnt)*16)
	if err != nil {
		return
	}
	for i := 0; i+16 <= len(b); i += 16 {
		g.pageInRange(binary.LittleEndian.Uint64(b[i:]), binary.LittleEndian.Uint64(b[i+8:]), write)
	}
}

// pageInRange opens the lazy pages of [addr, addr+n), for a copy the stub
// makes itself (write: one that stores to them).
func (g *dguest) pageInRange(addr, n uint64, write bool) {
	if n == 0 || !g.mp.hadLazy.Load() {
		return
	}
	w := uint64(0)
	if write {
		w = 1
	}
	for {
		r, a, err := g.ch.askArgs(repLazyFind, addr, n, w)
		if err != nil || r != 2 {
			return
		}
		if !g.lazyOpen(&errLazy{page: a[2], id: a[3], off: a[4], op: a[5] & 0xff, n: a[5] >> 8}) {
			return
		}
	}
}

// pagerFault reports no lazy mapping: the stub serves its lazy pages' faults
// itself, asking lcPager.
func (g *dguest) pagerFault(addr uint64) (bool, int) { return false, 0 }

// lazyAsk has m's stub, pid, serve a codeLazy request.
func (fs *dfs) lazyAsk(m *memProc, pid int, body []byte) (uint64, bool) {
	if fs.run == nil {
		return 0, true
	}
	return fs.run.broker.code.ask(pid, codeLazy, body)
}

// punchLocked gives the memory of [off, off+n) of the object back to the
// host: the pages read zero until filled again. sb.mu held.
func (sb *shBacking) punchLocked(off, n int64) error {
	// struct fpunchhole is fstore_t's first fields: flags, a reserved word,
	// offset and length.
	return unix.FcntlFstore(sb.f.Fd(), unix.F_PUNCHHOLE, &unix.Fstore_t{Offset: off, Length: n})
}

// readInLocked fills [off, end) of the object from the file through a
// mapping of it, zero past what the file holds: a write into the object's
// hole allocates its blocks then and there, which costs most of a fault,
// where a store through a mapping takes only the pages. sb.mu held.
func (sb *shBacking) readInLocked(off, end int64) error {
	m, err := unix.Mmap(int(sb.f.Fd()), off, int(end-off), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return sb.copyInLocked(off, end)
	}
	defer unix.Munmap(m)
	n, err := sb.vf.ReadAt(m, off)
	if err != nil && err != io.EOF {
		return err
	}
	clear(m[n:])
	return nil
}
