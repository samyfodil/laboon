//go:build darwin || linux || windows

package sandbox

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// A run's published ports (Config.Publish). For as long as Run runs, each
// connection a host listener accepts is joined to the guest's listener at its
// port, as a connection from the loopback of the guest's first network
// namespace (publishConn), and the supervisor relays its bytes both ways: the
// guest holds only its own socket, which its accept made. A connection that
// finds no listener, or comes before the guest starts or after it ends, is
// reset, as Docker's proxy ends a connection it has nowhere to forward. A
// reset is carried across in both directions, as TCP's RST.

type publisher struct {
	ls   []*net.TCPListener
	fs   atomic.Pointer[dfs] // the run, once its guest is made
	stop chan struct{}       // closed as the run ends
	wg   sync.WaitGroup      // the accept loops

	mu    sync.Mutex
	ended bool
	conns map[*net.TCPConn]struct{} // the host ends of the relays in flight
}

func startPublish(ps []Publish) *publisher {
	if len(ps) == 0 {
		return nil
	}
	p := &publisher{stop: make(chan struct{}), conns: map[*net.TCPConn]struct{}{}}
	for _, pp := range ps {
		p.ls = append(p.ls, pp.Listener)
		p.wg.Add(1)
		go p.accept(pp.Listener, pp.Port)
	}
	return p
}

// serve points p at the run fs, whose guest is about to start.
func (p *publisher) serve(fs *dfs) {
	if p != nil {
		p.fs.Store(fs)
	}
}

// accept serves one listener until the run ends. A listener the host fails
// to accept on is closed, so its clients are refused rather than left
// waiting.
func (p *publisher) accept(l *net.TCPListener, port uint16) {
	defer p.wg.Done()
	defer l.Close()
	for {
		hc, err := l.AcceptTCP()
		if err != nil {
			return
		}
		if !p.track(hc) {
			resetConn(hc)
			continue
		}
		var n *dnet
		if fs := p.fs.Load(); fs != nil {
			n = fs.netReady.Load() // nil until the guest makes a socket: then none listens
		}
		if n == nil || !n.publishConn(p, hc, port) {
			p.untrack(hc)
			resetConn(hc)
		}
	}
}

func (p *publisher) track(hc *net.TCPConn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ended {
		return false
	}
	p.conns[hc] = struct{}{}
	return true
}

func (p *publisher) untrack(hc *net.TCPConn) {
	p.mu.Lock()
	delete(p.conns, hc)
	p.mu.Unlock()
}

// close ends the run's publishing: its listeners close, and each relay takes
// nothing more from the host and ends once the guest's end has (the guest
// has gone, so at once), its last bytes delivered.
func (p *publisher) close() {
	if p == nil {
		return
	}
	close(p.stop)
	for _, l := range p.ls {
		l.Close()
	}
	p.wg.Wait()
	p.mu.Lock()
	p.ended = true
	for hc := range p.conns {
		hc.SetReadDeadline(time.Unix(1, 0)) // a deadline already past ends the read in progress
	}
	p.mu.Unlock()
}

// resetConn closes hc with a reset (RST), not a FIN.
func resetConn(hc *net.TCPConn) {
	hc.SetLinger(0)
	hc.Close()
}

// hostEnded reports whether err, from a read of a relay's host end, is the end
// of what the host sends: its FIN, or the run's end stopping the relay.
func hostEnded(err error) bool {
	return err == io.EOF || errors.Is(err, os.ErrDeadlineExceeded)
}
