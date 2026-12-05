package sandbox

import "testing"

// feedFifo writes a byte to the FIFO at path and makes sig pending for thread
// g, which found it empty and has yet to poll it.
func feedFifo(t *testing.T, g *dguest, path string, sig int, done func()) {
	defer done()
	loc, err := g.vns().Resolve(path, true)
	if err != nil {
		t.Error(err)
		return
	}
	f, e := openFifoHost(loc.Node, path, lxOWronly)
	if e != 0 {
		t.Error(e)
		return
	}
	defer f.Close()
	if _, err := f.Write([]byte("x")); err != nil {
		t.Error(err)
		return
	}
	g.raiseSelf(sig)
}
