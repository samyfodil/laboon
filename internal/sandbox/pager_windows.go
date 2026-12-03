//go:build windows

package sandbox

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// ask posts kind with args to the stub mid-call and returns its answer and
// the args it left, keeping the call's own slot fields.
func (c *hostChan) ask(kind uint64, args [6]uint64) (uint64, [6]uint64, bool) {
	k, nr, a, ret := c.page.kind, c.page.nr, c.page.args, c.page.ret
	defer func() { c.page.kind, c.page.nr, c.page.args, c.page.ret = k, nr, a, ret }()
	c.page.args = args
	c.reply(kind)
	if err := c.wait(); err != nil || c.page.kind != msgHostRet {
		return 0, [6]uint64{}, false
	}
	return c.page.ret, c.page.args, true
}

// pageIn opens the lazy pages of [addr, addr+n) a copy stopped at (write: one
// that stores to them) and reports whether it opened any, for the caller to
// copy again. The stub names the first page each time (repLazyFind).
func (g *dguest) pageIn(addr, n uint64, write bool) bool {
	if n == 0 || !g.mp.hadLazy.Load() {
		return false
	}
	w := uint64(0)
	if write {
		w = 1
	}
	opened, last := false, ^uint64(0)
	for {
		r, a, ok := g.ch.ask(repLazyFind, [6]uint64{addr, n, w})
		if !ok || r != 2 || a[2] == last {
			return opened
		}
		last = a[2]
		if !g.lazyOpen(&errLazy{page: a[2], id: a[3], off: a[4], op: a[5] & 0xff, n: a[5] >> 8}, w) {
			return opened
		}
		opened = true
		if a[2] > addr {
			n -= a[2] - addr
			addr = a[2]
		}
	}
}

// lazyOpen fills the lazy page lz names and has the stub open it, for a
// store if w is 1.
func (g *dguest) lazyOpen(lz *errLazy, w uint64) bool {
	g.pinLazy(lz)
	var res int64
	if lz.op != pgOpNone {
		if res = g.pagerServe(lz.id, lz.off, lz.op, lz.n); res < 0 || res&pagerBus != 0 {
			return false
		}
	}
	r, _, ok := g.ch.ask(repLazyOpen, [6]uint64{lz.page, uint64(res), w, lz.id, lz.off})
	return ok && r == 0
}

// pageInOut does nothing here: every copy into guest memory opens the lazy
// pages it stops at (pageIn).
func (g *dguest) pageInOut(addr, n uint64) {}

// pagerFault reports no lazy mapping: the stub serves its lazy pages' faults
// itself, asking lcPager.
func (g *dguest) pagerFault(addr uint64) (bool, int) { return false, 0 }

// lazyAsk has m's stub, pid, serve a codeLazy request.
func (fs *dfs) lazyAsk(m *memProc, pid int, body []byte) (uint64, bool) {
	if m.w == nil {
		return 0, true
	}
	return m.w.run.code.ask(pid, codeLazy, body)
}

// punchLocked deallocates [off, off+n) of the sparse object: the pages read
// zero until filled again. sb.mu held.
func (sb *shBacking) punchLocked(off, n int64) error {
	z := struct{ off, end int64 }{off, off + n}
	var got uint32
	return windows.DeviceIoControl(windows.Handle(sb.f.Fd()), windows.FSCTL_SET_ZERO_DATA, (*byte)(unsafe.Pointer(&z)), uint32(unsafe.Sizeof(z)), nil, 0, &got, nil)
}

// readInLocked fills [off, end) of the object from the file. sb.mu held.
func (sb *shBacking) readInLocked(off, end int64) error { return sb.copyInLocked(off, end) }
