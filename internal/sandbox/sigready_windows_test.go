package sandbox

import "testing"

// feedFifo makes sig pending for thread g and puts a byte in the FIFO at
// path, together under the run's socket state lock, which g holds until it
// parks.
func feedFifo(t *testing.T, g *dguest, path string, sig int, done func()) {
	go func() {
		defer done()
		loc, err := g.vns().Resolve(path, true)
		if err != nil {
			t.Error(err)
			return
		}
		n := g.netState()
		p := n.fifo(loc.Node.ID()).io.(*bufferPipe)
		n.mu.Lock()
		defer n.mu.Unlock()
		g.raiseSelf(sig)
		p.buf[(p.head+p.used)%len(p.buf)] = 'x'
		p.used++
		p.touch(0, lxPollIn|lxPollRdnorm)
	}()
}

// feedSocket makes sig pending for thread g and puts a byte in its socket,
// together under the run's socket state lock, which g holds until it parks.
func feedSocket(t *testing.T, g *dguest, sig int, done func()) {
	go func() {
		defer done()
		d, ok := g.ft.lookup(sigReadyRecv)
		if !ok {
			t.Error("no socket")
			return
		}
		s := d.sk
		s.n.mu.Lock()
		defer s.n.mu.Unlock()
		g.raiseSelf(sig)
		s.rx.push(sockSeg{b: []byte("y")})
		s.n.readyIn(s)
	}()
}
