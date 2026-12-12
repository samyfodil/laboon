//go:build darwin || linux

package sandbox

import (
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

// pubLink is what the two ends of a published connection tell each other that
// the unix stream between them cannot carry: that one of them reset it.
type pubLink struct {
	host     atomic.Int32 // the host's end reset: rstPending, then rstTaken
	guestRst atomic.Bool  // the guest's end closed abortively: the relay resets the host's
}

const (
	rstPending = 1 + iota // the guest's socket has ECONNRESET to take
	rstTaken
)

// reset resets the guest's end for the host's.
func (l *pubLink) reset() {
	l.host.CompareAndSwap(0, rstPending)
}

// takeRst takes the reset the guest's socket has pending, as the first read
// at its end, write or SO_ERROR after an RST takes Linux's sk_err.
func (l *pubLink) takeRst() bool {
	return l != nil && l.host.CompareAndSwap(rstPending, rstTaken)
}

// sendErr is what a send on the guest's socket fails with once the host's end
// reset: ECONNRESET once, then EPIPE. ok is false before.
func (l *pubLink) sendErr() (e lxErrno, ok bool) {
	switch {
	case l == nil || l.host.Load() == 0:
		return 0, false
	case l.takeRst():
		return lxECONNRESET, true
	}
	return lxEPIPE, true
}

// pollMask is what a reset adds to the guest socket's readiness: POLLHUP, and
// POLLERR while the error is pending.
func (l *pubLink) pollMask() uint16 {
	if l == nil {
		return 0
	}
	switch l.host.Load() {
	case rstPending:
		return lxPollErr | lxPollHup
	case rstTaken:
		return lxPollHup
	}
	return 0
}

// closing records, as the guest's socket on host descriptor fd closes for
// good, whether it ends the connection with a reset, as Linux does for a TCP
// socket closed with SO_LINGER set to 0 or with bytes it did not read.
func (l *pubLink) closing(fd int) {
	if l == nil {
		return
	}
	lg, err := unix.GetsockoptLinger(fd, unix.SOL_SOCKET, hostSoLinger)
	inq, _ := sockInq(fd, true)
	if err == nil && lg.Onoff != 0 && lg.Linger == 0 || inq > 0 {
		l.guestRst.Store(true)
	}
}

// publishConn joins hc to the guest's listener at port on the loopback of the
// run's first network namespace, from an ephemeral port of the loopback
// address it reaches, as a guest client's connect would be, and starts its
// relay. false: nothing listens there.
func (n *dnet) publishConn(p *publisher, hc *net.TCPConn, port uint16) bool {
	const lo = 127<<24 | 1
	dst := vkey{ip: lo, port: port}
	n.mu.Lock()
	if _, ok := n.vlistener(0, lo, port, false, vkey{}); !ok {
		dst.v6 = true
		if _, ok := n.vlistener(0, lo, port, true, vkey{}); !ok {
			n.mu.Unlock()
			return false
		}
	}
	k, vp, e := n.vreserve(n.vports, "vnet", vkey{ip: lo, v6: dst.v6}, false, vshare{}, true)
	n.mu.Unlock()
	if e != 0 {
		return false
	}
	release := func() {
		n.mu.Lock()
		vremove(n.vports, k, vp)
		delete(n.vconns, vp.path)
		n.mu.Unlock()
		os.Remove(vp.path)
	}
	link := &pubLink{}
	uc, err := n.pubDial(p, vp.path, vkey{ip: lo, port: k.port, v6: dst.v6}, dst, link)
	if err != nil {
		release()
		return false
	}
	accepted := func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		_, queued := n.vconns[vp.path] // until the accept takes it (vpeer)
		return !queued
	}
	go func() {
		pubRelay(hc, uc, link, accepted)
		release()
		p.untrack(hc)
	}()
	return true
}

var errNoListener = errors.New("no listener")

// pubDial connects a unix stream bound at path, the backing of source address
// src, to the listener at dst. While the listener's queue is full it waits,
// as a SYN is retried until the listener takes the connection or goes away.
func (n *dnet) pubDial(p *publisher, path string, src, dst vkey, link *pubLink) (*net.UnixConn, error) {
	syscall.ForkLock.RLock()
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "")
	defer f.Close()
	unix.SetNonblock(fd, true)
	sockNoSigpipe(fd)
	vnetStreamBufs(fd)
	if err := n.bindUnix(fd, path); err != nil {
		return nil, err
	}
	for {
		n.mu.Lock()
		lp, ok := n.vlistener(0, dst.ip, dst.port, dst.v6, src)
		if ok {
			n.vconns[path] = vconn{src: src, dst: dst, pub: link}
		}
		if n.vroom == nil {
			n.vroom = make(chan struct{})
		}
		room := n.vroom
		n.mu.Unlock()
		if !ok {
			return nil, errNoListener
		}
		err := n.viaShort(lp, func(sa *unix.SockaddrUnix) error { return unix.Connect(fd, sa) })
		if err == nil {
			c, err := net.FileConn(f)
			if err != nil {
				return nil, err
			}
			return c.(*net.UnixConn), nil
		}
		n.mu.Lock()
		delete(n.vconns, path)
		n.mu.Unlock()
		// A full queue: Linux's EAGAIN, Darwin's ECONNREFUSED.
		if err != unix.EAGAIN && err != unix.ECONNREFUSED {
			return nil, err
		}
		select {
		case <-room:
		case <-p.stop:
			return nil, net.ErrClosed
		}
	}
}

// vroomed wakes the published connections waiting for a vnet listener's
// queue (pubDial): one was accepted, or a listener began or ceased
// listening. n.mu held.
func (n *dnet) vroomed() {
	if n.vroom != nil {
		close(n.vroom)
		n.vroom = nil
	}
}

// pubRelay copies a published connection's bytes both ways between its host
// end hc and the guest's, uc, until each direction ends, carrying a FIN as a
// shutdown of the far end's writing and a reset as a reset; one the guest's
// listener closed on before accepting it is reset, as Linux resets the
// connections a closing listener held. The guest's end of uc is closed only
// by the guest: Darwin names no peer of an accepted socket whose peer had
// closed, so the accept would not find the connection.
func pubRelay(hc *net.TCPConn, uc *net.UnixConn, link *pubLink, accepted func() bool) {
	toHost := make(chan struct{})
	go func() {
		defer close(toHost)
		rerr, werr := relayCopy(hc, uc)
		switch {
		case werr != nil:
			// The host's end reset: so is the guest's.
			link.reset()
			uc.CloseWrite()
		case rerr == io.EOF && !link.guestRst.Load() && accepted():
			hc.CloseWrite()
		default:
			// Closed abortively, or with bytes unread (Linux's unix stream
			// reports that as ECONNRESET), or never accepted.
			resetConn(hc)
		}
	}()
	rerr, werr := relayCopy(uc, hc)
	abort := false
	switch {
	case errors.Is(rerr, net.ErrClosed):
		// The other direction reset the host's end.
	case werr != nil:
		// The guest's socket has closed and the host still sends: as Linux
		// answers that with an RST, once the guest's last bytes are delivered.
		abort = true
	case hostEnded(rerr):
		uc.CloseWrite()
	default:
		link.reset()
		uc.CloseWrite()
	}
	<-toHost
	if abort {
		resetConn(hc)
	}
	hc.Close()
	if link.host.Load() != 0 {
		io.Copy(io.Discard, uc) // until the guest closes its socket, which sends no more
	}
	uc.Close()
}

// relayCopy copies src to dst until a read or a write fails: rerr is the read's
// error (io.EOF at src's end), werr the write's.
func relayCopy(dst io.Writer, src io.Reader) (rerr, werr error) {
	buf := make([]byte, 64<<10)
	for {
		m, err := src.Read(buf)
		if m > 0 {
			if _, werr = dst.Write(buf[:m]); werr != nil {
				return nil, werr
			}
		}
		if err != nil {
			return err, nil
		}
	}
}
