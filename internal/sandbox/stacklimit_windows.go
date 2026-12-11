package sandbox

import "encoding/binary"

// setStackLimit is a setrlimit of RLIMIT_STACK on g's process. Its stub
// keeps the guard pages below its stack to the limit: a stub that serves the
// shared-code registry is told before the call returns (or before a stopped
// process goes on); any is told as the next of its guest's calls returns
// (giveStack), the call's own included. Without shared memory, which gives
// a process its registry service, another process can see its prlimit took
// only through a call.
func (g *dguest) setStackLimit(cur uint64) {
	w := g.mp.w
	if w == nil {
		return
	}
	g.mp.stackOwed.Store(true)
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], cur)
	w.run.code.ask(g.ps.ospid, codeStack, b[:])
}

// giveStack tells g's stub RLIMIT_STACK if it changed since it was told.
func (g *dguest) giveStack() {
	if !g.mp.stackOwed.Swap(false) {
		return
	}
	g.dfs.mu.Lock()
	cur := g.ps.rlim[rlimitStack].cur
	g.dfs.mu.Unlock()
	g.ch.ask(repStack, [6]uint64{cur})
}
