//go:build darwin || linux

package sandbox

import "testing"

// feedSocket writes a byte to the reader's socket pair and sends sig to
// thread g, parked in sockIO, whose wake ends its wait.
func feedSocket(t *testing.T, g *dguest, sig int, done func()) {
	defer done()
	d, ok := g.ft.lookup(sigReadyPeer)
	if !ok {
		t.Error("no socket peer")
		return
	}
	if _, err := (sockOps{}).kwrite(g, d, []byte("y"), -1, true); err != nil {
		t.Error(err)
		return
	}
	sr := g.sigs()
	sr.send(sr.proc(g.tgid), sr.thread(g.pid), sig, sigInfo{code: siUser, a: uint64(g.tgid)}, nil)
}
