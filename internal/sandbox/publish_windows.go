//go:build windows

package sandbox

import (
	"net"
	"net/netip"
)

// pubConn is a published connection's relay: hc is the host's end, c the
// supervisor's end of the guest's connection on the run's own loopback,
// whose queues stand in for the unix stream another host relays over.
// reset is guarded by n.mu.
type pubConn struct {
	n     *dnet
	hc    *net.TCPConn
	c     *dsock
	reset bool // one direction reset the connection: the other ends without delivering more
}

// publishConn joins hc to the guest's listener at port on the loopback of the
// run's first network namespace: c connects to it from an ephemeral port of
// the loopback address it reaches, as a guest client's connect would, and
// the relay starts. While the listener's queue is full it waits, as a SYN is
// retried until the listener takes the connection or goes away. false:
// nothing listens there.
func (n *dnet) publishConn(p *publisher, hc *net.TCPConn, port uint16) bool {
	fs := p.fs.Load()
	n.mu.Lock()
	defer n.mu.Unlock()
	var ap netip.AddrPort
	found := false
	for _, a := range []netip.Addr{netip.AddrFrom4([4]byte{127, 0, 0, 1}), netip.IPv6Loopback()} {
		ap = netip.AddrPortFrom(a, port)
		if l := n.loopTarget(0, lxSockStream, ap, netip.AddrPort{}); l != nil && l.state == skListening {
			found = true
			break
		}
	}
	if !found {
		return false
	}
	family := lxAFInet
	if ap.Addr().Is6() {
		family = lxAFInet6
	}
	n.ino++
	c := &dsock{family: family, typ: lxSockStream, proto: 6, n: n, ino: n.ino, maxBack: 128, loop: true, relay: true}
	if n.loopBindLocked(c, netip.AddrPortFrom(ap.Addr(), 0)) != 0 {
		return false
	}
	for {
		l := n.loopTarget(0, lxSockStream, ap, c.laddr)
		if l == nil || l.state != skListening {
			n.loopUnbind(c)
			return false
		}
		if len(l.backlog) < l.maxBack {
			n.loopJoin(fs, c, l, ap, ucred{})
			break
		}
		bus := n.bus
		n.mu.Unlock()
		select {
		case <-bus:
		case <-p.stop:
			n.mu.Lock()
			n.loopUnbind(c)
			return false
		}
		n.mu.Lock()
	}
	pc := &pubConn{n: n, hc: hc, c: c}
	go func() {
		pc.relay()
		p.untrack(hc)
	}()
	return true
}

// relay moves the connection's bytes both ways until each direction ends:
// what the host sends goes to the guest's receive queue as c's sends would,
// and what the guest sends to c goes to the host, a FIN carried as a
// shutdown of the far end's writing and a reset as a reset.
func (pc *pubConn) relay() {
	toHost := make(chan struct{})
	go func() {
		pc.toHost()
		close(toHost)
	}()
	abort := pc.toGuest()
	<-toHost
	if abort {
		resetConn(pc.hc)
	}
	pc.hc.Close()
	pc.c.close()
}

// toGuest moves what the host sends into the guest's receive queue, waiting
// while it is full. It reports whether the host's end is to be reset: the
// guest's socket closed and the host still sends, which Linux answers with an
// RST.
func (pc *pubConn) toGuest() (abort bool) {
	n, c := pc.n, pc.c
	buf := make([]byte, 64<<10)
	for {
		m, err := pc.hc.Read(buf)
		n.mu.Lock()
		g := c.pair
		for m > 0 && !pc.reset && !g.closed && !g.shutRd && g.rx.n >= sockRcvBuf {
			n.cond.Wait()
		}
		switch {
		case pc.reset:
			n.mu.Unlock()
			return false
		case m > 0 && g.closed:
			n.mu.Unlock()
			return true
		case m > 0 && !g.shutRd:
			g.rx.push(sockSeg{b: append([]byte(nil), buf[:m]...)})
			n.readyIn(g)
		}
		if err == nil {
			n.mu.Unlock()
			continue
		}
		if hostEnded(err) {
			c.shutWr, g.rx.eof = true, true
			n.changed(g)
			n.mu.Unlock()
			return false
		}
		pc.resetGuest()
		n.mu.Unlock()
		pc.c.close()
		return false
	}
}

// toHost sends the host what the guest sends to c, until the guest's end
// shuts its writing or closes, carrying an abortive close as a reset.
func (pc *pubConn) toHost() {
	n, c := pc.n, pc.c
	n.mu.Lock()
	for {
		for len(c.rx.segs) == 0 && !c.rx.eof && !pc.reset {
			n.cond.Wait()
		}
		if pc.reset {
			n.mu.Unlock()
			return
		}
		if len(c.rx.segs) == 0 {
			if c.rx.err != 0 {
				pc.reset = true
				n.notify()
				n.mu.Unlock()
				resetConn(pc.hc)
				return
			}
			n.mu.Unlock()
			pc.hc.CloseWrite()
			return
		}
		var chunk []byte
		for len(c.rx.segs) > 0 && len(chunk) < 64<<10 {
			seg := &c.rx.segs[0]
			k := min(64<<10-len(chunk), len(seg.b))
			chunk = append(chunk, seg.b[:k]...)
			seg.b = seg.b[k:]
			c.rx.n -= k
			if len(seg.b) == 0 {
				c.rx.segs = c.rx.segs[1:]
			}
		}
		n.notify()
		if g := c.pair; g != nil {
			n.readyOut(g)
		}
		n.mu.Unlock()
		if _, err := pc.hc.Write(chunk); err != nil {
			n.mu.Lock()
			pc.resetGuest()
			n.mu.Unlock()
			c.close()
			return
		}
		n.mu.Lock()
	}
}

// resetGuest resets the guest's end for the host's: its next read at the end
// of what it holds, write or SO_ERROR takes ECONNRESET. n.mu held.
func (pc *pubConn) resetGuest() {
	pc.reset = true
	if g := pc.c.pair; g != nil && g.pair == pc.c && !g.closed {
		g.rx.err = lxECONNRESET
	}
	pc.n.notify()
}
