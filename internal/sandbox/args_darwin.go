package sandbox

const argOff = chanLen // the areas follow the windows in the shared region

// argsTaken resets the header of an area whose records the supervisor took.
// The macOS stub writes it as each guest call it posts enters and resets it as
// each returns, but a request it posts from its own handling (hostCall) writes
// none, and the stub that wrote it may be gone mid-call (an exec into a fresh
// stub on the slot); a request posted without records must find none.
func argsTaken(a []byte) { clear(a[:8]) }

// writeOuts has the stub copy the results left so far to guest memory, in
// order, and reports whether all of them landed.
func (g *dguest) writeOuts() bool { return g.copyOp(repOuts, 0, 0) == nil }

// argMem is n bytes of guest memory at addr, for argCheck: peeked through the
// window as readMem does, but with the results left in it neither flushed nor
// overwritten.
func (g *dguest) argMem(addr uint64, n int) ([]byte, error) {
	out := make([]byte, n)
	w := g.window()
	saved := make([]byte, min(n, winSize))
	copy(saved, w)
	defer copy(w, saved)
	for off := 0; off < n; {
		chunk := min(n-off, winSize)
		if err := g.copyOp(repPeek, addr+uint64(off), uint64(chunk)); err != nil {
			return nil, err
		}
		copy(out[off:off+chunk], w[:chunk])
		off += chunk
	}
	return out, nil
}
