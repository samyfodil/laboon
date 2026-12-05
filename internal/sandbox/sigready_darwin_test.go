package sandbox

import "testing"

// feedFifo makes sig pending for thread g and puts a byte in the FIFO at
// path, together under the pipe's lock, which g holds until it parks.
func feedFifo(t *testing.T, g *dguest, path string, sig int, done func()) {
	go func() {
		defer done()
		loc, err := g.vns().Resolve(path, true)
		if err != nil {
			t.Error(err)
			return
		}
		p := g.dfs.fifoPipe(loc.Node.ID()).io.(*ringPipe)
		p.mu.Lock()
		defer p.mu.Unlock()
		g.raiseSelf(sig)
		p.buf[(p.head+p.used)%len(p.buf)] = 'x'
		p.used++
		p.touch(true, false)
	}()
}
