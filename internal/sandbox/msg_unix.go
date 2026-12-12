//go:build darwin || linux

package sandbox

import (
	"errors"
	"net"
	"os"
	"sort"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The socket data path: send/recv, msghdr and control messages (SCM_RIGHTS),
// the mmsg batches, plain read/write/readv/writev on a socket, and the
// in-supervisor DNS answers.

func dwSendFlags(lx uint32) int {
	var dw int
	if lx&lxMsgOob != 0 {
		dw |= unix.MSG_OOB
	}
	if lx&lxMsgDontroute != 0 {
		dw |= unix.MSG_DONTROUTE
	}
	if lx&lxMsgEor != 0 {
		dw |= unix.MSG_EOR
	}
	return dw
}

func dwRecvFlags(lx uint32) int {
	var dw int
	if lx&lxMsgOob != 0 {
		dw |= unix.MSG_OOB
	}
	if lx&lxMsgPeek != 0 {
		dw |= unix.MSG_PEEK
	}
	return dw
}

func lxRecvFlagsOut(dw int) uint32 {
	var lx uint32
	if dw&unix.MSG_OOB != 0 {
		lx |= lxMsgOob
	}
	if dw&unix.MSG_EOR != 0 {
		lx |= lxMsgEor
	}
	if dw&unix.MSG_TRUNC != 0 {
		lx |= lxMsgTrunc
	}
	if dw&unix.MSG_CTRUNC != 0 {
		lx |= lxMsgCtrunc
	}
	return lx
}

// ---- guest buffers -------------------------------------------------------------

// ---- send ----------------------------------------------------------------------

// sendIov sends the iovec list on a socket: to dest (a guest sockaddr) when
// given, with the guest's Linux control messages ctl.
func (g *dguest) sendIov(d *dfile, iovs [][2]uint64, dest, ctl []byte, flags uint32) int64 {
	sk := d.sk
	if sk.nl != nil {
		return g.netlinkSend(d, iovs)
	}
	if sk.virt && sk.typ != lxSockStream {
		// A datagram on a virtual socket (DNS); a connected virtual stream writes
		// through the normal path to its paired backing.
		return g.virtSend(d, iovs, dest)
	}
	if e, ok := g.vsynIO(d, true, d.nonblock.Load() || flags&lxMsgDontwait != 0); ok {
		return sErr(e)
	}
	if e, ok := sk.pub.sendErr(); ok {
		return sErr(e)
	}
	if sk.sp != nil && sk.sp.peerClosed(sk.side) {
		return sErr(lxEPIPE)
	}
	total := iovTotal(iovs)
	var to unix.Sockaddr
	var unixDest unixReach
	sk.mu.Lock()
	dnsPeer := sk.dns
	peer := sk.peer
	sk.mu.Unlock()
	switch {
	case dest != nil && sk.typ == lxSockStream:
		if sk.family == lxAFUnix {
			return sErr(lxEISCONN)
		}
	case dest != nil && sk.family == lxAFUnix:
		reach, _, e := g.unixTarget(dest)
		if e != 0 {
			return sErr(e)
		}
		unixDest = reach
	case dest != nil:
		sa, e := inetSockaddr(dest, sk.family, true)
		if e != 0 {
			return sErr(e)
		}
		if saPortOf(sa) == 53 {
			return g.dnsSend(d, iovs, normSockaddr(dest))
		}
		if g.hostNet() && sk.inet() {
			// To the run's own loopback (vlo_unix.go).
			if ip, port, v6, loop, any := vloIP(dest); loop || any {
				if !g.vloSide(d) {
					return sErr(lxEPERM)
				}
				return g.vloSend(d, iovs, ip, port, v6)
			}
		}
		if !g.egressOK(sa) {
			return sErr(lxEPERM)
		}
		to = sa
	case dnsPeer:
		return g.dnsSend(d, iovs, peer)
	}
	if total > dgramMax && sk.typ != lxSockStream {
		return sErr(lxEMSGSIZE)
	}
	// Record the sender's credentials for the connected peer before the data is
	// deliverable, so a peer that wakes on this message never finds none.
	if sk.cl != nil {
		g.sendCreds(d, ctl)
	}
	var oob []byte
	if len(ctl) > 0 {
		var tokens []int
		var e lxErrno
		msgLen := total
		if sk.typ == lxSockStream {
			msgLen = min(total, sendChunk)
		}
		if oob, tokens, e = g.hostControl(ctl, msgLen); e != 0 {
			sweepTokens()
			return sErr(e)
		}
		defer closeAll(tokens)
	}
	nb := d.nonblock.Load() || flags&lxMsgDontwait != 0
	dwFlags := dwSendFlags(flags)
	sent := 0
	for {
		chunk := total - sent
		if sk.typ == lxSockStream && chunk > sendChunk {
			chunk = sendChunk
		}
		buf, e := g.gather(iovs, sent, chunk)
		if e != 0 {
			return sErr(e)
		}
		for off := 0; ; {
			var n int
			err := g.sockIO(d, true, nb, sk.timeout(true), func(h int) error {
				var err error
				if unixDest != nil {
					err = unixDest(func(sa *unix.SockaddrUnix) error {
						n, err = unix.SendmsgN(h, buf[off:], oob, sa, dwFlags)
						return err
					})
					return err
				}
				if sk.sp != nil {
					sk.sp.queue(1-sk.side, len(buf))
				}
				n, err = unix.SendmsgN(h, buf[off:], oob, to, dwFlags)
				if err != nil && sk.sp != nil {
					sk.sp.queue(1-sk.side, -len(buf))
				}
				return err
			})
			if err != nil {
				if sent+off > 0 {
					return int64(sent + off)
				}
				if unixDest != nil && err == unix.ENOTSOCK {
					err = unix.ECONNREFUSED // the name is not a socket
				}
				return sErr(osErrno(err))
			}
			oob = nil
			off += n
			if off >= len(buf) || sk.typ != lxSockStream {
				sent += off
				break
			}
			if nb {
				return int64(sent + off)
			}
		}
		if sent >= total || sk.typ != lxSockStream {
			return int64(sent)
		}
	}
}

// ---- descriptor passing ----------------------------------------------------------

// An fd sent over SCM_RIGHTS travels as a token: the read end of a fresh host
// pipe, whose inode names the sender's open-file description in inFlight
// (which holds a reference to it). The receiver trades the token back for
// that same description, so every kind of fd crosses (stdio served in the
// stub, eventfd, epoll, a directory with its guest path) and the description
// is shared as on Linux, O_NONBLOCK and offset included. A socket's last
// close takes the tokens still queued for it and releases their descriptions
// (dropQueued), as Linux purges a released socket's queue. The supervisor
// keeps each token's write end to notice one that dies elsewhere (sent out of
// the sandbox and closed there): a write then fails with EPIPE.
type lent struct {
	d   *dfile
	w   int
	run *dnet // the run that sent it, the only one that may receive it
	n   int   // the length of the message it was sent with
}

// inFlight holds every run's tokens, so a socket's last close releases what
// it held whichever run sent it.
var inFlight = struct {
	mu   sync.Mutex
	lent map[[2]uint64]lent
}{lent: map[[2]uint64]lent{}}

func fdKey(fd int) ([2]uint64, bool) {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFIFO {
		return [2]uint64{}, false
	}
	return [2]uint64{uint64(st.Dev), st.Ino}, true
}

// lend registers d for sending in a message of size bytes and returns the
// token fd to send; the caller closes it once the message is sent (or not).
func (n *dnet) lend(d *dfile, size int) (int, lxErrno) {
	sweepTokens()
	var p [2]int
	if err := unix.Pipe(p[:]); err != nil {
		return -1, osErrno(err)
	}
	unix.CloseOnExec(p[0])
	unix.CloseOnExec(p[1])
	unix.SetNonblock(p[1], true)
	pipeNoSigpipe(p[1])
	k, _ := fdKey(p[0])
	d.refs.Add(1)
	inFlight.mu.Lock()
	inFlight.lent[k] = lent{d: d, w: p[1], run: n, n: size}
	inFlight.mu.Unlock()
	return p[0], 0
}

// releaseTokens drops the tokens for which drop is true, releasing their
// descriptions outside the registry's lock: a description's release may
// drop tokens of its own.
func releaseTokens(drop func(k [2]uint64, l lent) bool) {
	var gone []*dfile
	inFlight.mu.Lock()
	for k, l := range inFlight.lent {
		if drop(k, l) {
			gone = append(gone, l.d)
			unix.Close(l.w)
			delete(inFlight.lent, k)
		}
	}
	inFlight.mu.Unlock()
	for _, d := range gone {
		d.unref()
	}
}

// sweepTokens releases the descriptions whose tokens no longer exist.
func sweepTokens() {
	releaseTokens(func(_ [2]uint64, l lent) bool {
		_, err := unix.Write(l.w, []byte{0})
		return err == unix.EPIPE
	})
}

// rightsLen is the length of the message whose received host control
// messages oob carry tokens, or -1 if they carry none.
func rightsLen(oob []byte) int {
	msgs, _ := unix.ParseSocketControlMessage(oob)
	for i := range msgs {
		if msgs[i].Header.Level != unix.SOL_SOCKET || msgs[i].Header.Type != unix.SCM_RIGHTS || len(msgs[i].Data) < 4 {
			continue
		}
		k, ok := fdKey(int(int32(le32(msgs[i].Data))))
		if !ok {
			continue
		}
		inFlight.mu.Lock()
		l, ok := inFlight.lent[k]
		inFlight.mu.Unlock()
		if ok {
			return l.n
		}
	}
	return -1
}

// claimToken trades a received token for the description it names, with one
// reference for the caller. A peek leaves the token valid for the real
// receive. nil means fd is not a token run sent (a host fd from outside the
// sandbox); a nil run takes any run's.
func claimToken(fd int, run *dnet, peek bool) *dfile {
	k, ok := fdKey(fd)
	if !ok {
		return nil
	}
	inFlight.mu.Lock()
	defer inFlight.mu.Unlock()
	l, ok := inFlight.lent[k]
	if !ok || (run != nil && l.run != run) {
		return nil
	}
	if peek {
		l.d.refs.Add(1)
		return l.d
	}
	delete(inFlight.lent, k)
	unix.Close(l.w)
	return l.d
}

// dropQueued is the last close of the AF_UNIX socket d: the descriptions in
// flight to it, in the messages it holds and in those of the connections
// waiting in its listen queue, are released, as Linux's unix_release_sock
// purges them. A listener's connections are taken off its queue here and
// released by drop once it is closed (see closing). The guest's end of a
// published connection tells its relay whether it closes with a reset.
func (d *dfile) dropQueued() queuedConns {
	var q queuedConns
	if d.sk == nil {
		return q
	}
	q.held, d.sk.held = d.sk.held, nil
	if d.f != nil {
		d.sk.pub.closing(hostFd(d.f))
	}
	if d.sk.family != lxAFUnix || d.sk.adopted || d.f == nil {
		return q
	}
	h := hostFd(d.f)
	if !d.sk.listening {
		dropRights(h)
		return q
	}
	q.seq = d.sk.typ == lxSockSeqpacket && !hostSeqpacket
	unix.SetNonblock(h, true)
	for {
		c, _, err := unix.Accept(h)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return q
		}
		q.conns = append(q.conns, c)
	}
}

// queuedConns is what a closing socket held: a peeked message and the
// connections waiting in its listen queue.
type queuedConns struct {
	held  *heldMsg
	conns []int
	seq   bool
}

func (q queuedConns) drop() {
	if q.held != nil {
		for _, x := range q.held.rights {
			x.unref()
		}
	}
	for _, c := range q.conns {
		if q.seq {
			seqDrop(c)
		} else {
			dropRights(c)
		}
		syscall.ForkLock.RLock()
		unix.Close(c)
		syscall.ForkLock.RUnlock()
	}
}

// dropRights receives every message queued on the host socket h and
// releases the descriptions its tokens name; only the control data matters.
// A seqpacket socket whose peer is gone reads 0 at its end as for an empty
// record, so a record is told by the timestamp the host then attaches to it.
func dropRights(h int) {
	typ, _ := unix.GetsockoptInt(h, unix.SOL_SOCKET, unix.SO_TYPE)
	if typ == unix.SOCK_SEQPACKET {
		unix.SetsockoptInt(h, unix.SOL_SOCKET, unix.SO_TIMESTAMP, 1)
	}
	var buf [4096]byte
	var oob [4096]byte
	for {
		m, oobn, _, _, err := unix.Recvmsg(h, buf[:], oob[:], unix.MSG_DONTWAIT)
		if err == unix.EINTR {
			continue
		}
		if err != nil || (oobn == 0 && (typ == unix.SOCK_SEQPACKET || m == 0 && typ != unix.SOCK_DGRAM)) {
			return
		}
		msgs, _ := unix.ParseSocketControlMessage(oob[:oobn])
		for i := range msgs {
			fds, err := unix.ParseUnixRights(&msgs[i])
			if err != nil {
				continue
			}
			for _, fd := range fds {
				if d := claimToken(fd, nil, false); d != nil {
					d.unref()
				}
				unix.Close(fd)
			}
		}
	}
}

// received turns a host fd from SCM_RIGHTS into a description with one
// reference for the caller, consuming fd.
func (g *dguest) received(fd int, peek bool) *dfile {
	if d := claimToken(fd, g.netState(), peek); d != nil {
		unix.Close(fd)
		return d
	}
	d := adoptRecvFd(fd)
	d.refs.Add(1)
	return d
}

// hostControl converts the guest's Linux control messages to the host's:
// SCM_RIGHTS, each guest fd as a token from lend for a message of size bytes
// (the caller closes the returned fds after sending), and the IP options of
// cmsgTypes; SCM_CREDENTIALS is dropped, as Darwin has no equivalent to
// attach.
func (g *dguest) hostControl(ctl []byte, size int) ([]byte, []int, lxErrno) {
	var fds []int
	var extra []byte
	for off := 0; off+16 <= len(ctl); {
		clen := int(le64(ctl[off:]))
		level, typ := int32(le32(ctl[off+8:])), int32(le32(ctl[off+12:]))
		if clen < 16 || clen > len(ctl)-off {
			closeAll(fds)
			return nil, nil, lxEINVAL
		}
		if dl, dt, ok := hostCmsgType(level, typ); ok {
			extra = append(extra, hostCmsg(dl, dt, ctl[off+16:off+clen])...)
		}
		if level == 1 && typ == lxScmRights {
			data := ctl[off+16 : off+clen]
			for i := 0; i+4 <= len(data); i += 4 {
				d, ok := g.ft.get(int(int32(le32(data[i:]))))
				if !ok {
					closeAll(fds)
					return nil, nil, lxEBADF
				}
				t, e := g.netState().lend(d, size)
				if e != 0 {
					closeAll(fds)
					return nil, nil, e
				}
				fds = append(fds, t)
			}
		}
		off += (clen + 7) &^ 7
	}
	if len(fds) == 0 {
		return extra, nil, 0
	}
	return append(unix.UnixRights(fds...), extra...), fds, 0
}

// Linux ancillary (level, type) pairs and the host ones they travel as (the
// same on Linux). On
// receive Darwin reports IP_RECVTTL and IP_RECVTOS under the option's own
// name, with a one-byte value.
var cmsgTypes = []struct{ lxLevel, lxType, dwLevel, dwType int32 }{
	{lxSolIP, 8, unix.IPPROTO_IP, unix.IP_PKTINFO},
	{lxSolIP, 2, unix.IPPROTO_IP, unix.IP_RECVTTL},
	{lxSolIP, 1, unix.IPPROTO_IP, unix.IP_RECVTOS},
	{lxSolIPv6, 50, unix.IPPROTO_IPV6, unix.IPV6_PKTINFO},
	{lxSolIPv6, 52, unix.IPPROTO_IPV6, unix.IPV6_HOPLIMIT},
	{lxSolIPv6, 67, unix.IPPROTO_IPV6, unix.IPV6_TCLASS},
}

// hostCmsgType maps a Linux ancillary message the host can send to the host's.
func hostCmsgType(level, typ int32) (int32, int32, bool) {
	if level == lxSolIP && typ != 8 {
		return 0, 0, false
	}
	for _, c := range cmsgTypes {
		if c.lxLevel == level && c.lxType == typ {
			return c.dwLevel, c.dwType, true
		}
	}
	return 0, 0, false
}

// hostCmsg lays out one host control message (a 32-bit length on Darwin, a
// 64-bit one on Linux).
func hostCmsg(level, typ int32, data []byte) []byte {
	b := make([]byte, unix.CmsgSpace(len(data)))
	h := (*unix.Cmsghdr)(unsafe.Pointer(&b[0]))
	h.Level, h.Type = level, typ
	h.SetLen(unix.CmsgLen(len(data)))
	copy(b[unix.CmsgLen(0):], data)
	return b
}

// lxCmsg converts one received Darwin control message to Linux's level, type
// and data, in Linux's order (rank); ok is false for one with no Linux form.
func lxCmsg(m *unix.SocketControlMessage) (level, typ int32, data []byte, rank int, ok bool) {
	for i, c := range cmsgTypes {
		if c.dwLevel != m.Header.Level || c.dwType != m.Header.Type {
			continue
		}
		data = m.Data
		switch {
		case c.lxType == 2 && c.lxLevel == lxSolIP && len(data) >= 1:
			data = i32bytes(int(data[0])) // IP_TTL is an int on Linux
		case c.lxType == 1 && c.lxLevel == lxSolIP && len(data) >= 1:
			data = data[:1]
		}
		return c.lxLevel, c.lxType, data, i, true
	}
	return 0, 0, nil, 0, false
}

// closeAll closes the token fds of a message: sent ones live on in flight,
// unsent ones die, and the next sweep releases their descriptions.
func closeAll(fds []int) {
	for _, fd := range fds {
		unix.Close(fd)
	}
}

// ---- receive -------------------------------------------------------------------

// recvResult is one received message, ready for the guest.
type recvResult struct {
	data   []byte   // at most what the guest asked for
	full   int      // the datagram's real length (== len(data) for a stream)
	from   []byte   // guest sockaddr of the sender, nil if none
	oob    []byte   // host control messages
	rights []*dfile // the descriptions a held message carries
	flags  uint32   // Linux msg_flags
}

// recv receives up to n bytes (n at most sendChunk for a stream). A datagram
// is read whole into a buffer large enough to learn its true length
// (MSG_TRUNC), then cut to n.
func (g *dguest) recv(d *dfile, n, oobCap int, flags uint32) (recvResult, lxErrno) {
	sk := d.sk
	var r recvResult
	if n == 0 && sk.typ == lxSockStream {
		return r, 0
	}
	if sk.nl != nil && sk.nl.overrun.Swap(false) {
		return r, lxENOBUFS
	}
	// Rights the caller takes no control data for are still received, and
	// closed, as Linux's scm_recv drops them.
	unwanted := oobCap == 0 && sk.family == lxAFUnix
	if unwanted {
		oobCap = recvOobCap(sk)
	}
	peek := flags&lxMsgPeek != 0
	holds := !hostPeeksRights && sk.family == lxAFUnix
	size := min(n, sendChunk)
	if sk.typ != lxSockStream {
		floor := 65536
		if sk.family == lxAFUnix {
			floor = 256 << 10
		}
		size = min(max(n, floor), dgramMax)
	}
	buf := g.rbufOf(size) // reused per-thread; the data is scattered to the guest before return
	var oob []byte
	if oobCap > 0 {
		oob = make([]byte, oobCap)
	}
	nb := d.nonblock.Load() || flags&lxMsgDontwait != 0
	waitall := flags&lxMsgWaitall != 0 && flags&lxMsgPeek == 0 && sk.typ == lxSockStream && !nb
	dwFlags := dwRecvFlags(flags)
	got := 0
	var held *recvResult
	for {
		var m, oobn, rflags int
		var from unix.Sockaddr
		op := func(h int) error {
			if holds {
				// A peek may take a message off the host socket (holdPeeked):
				// the held message goes first, and nothing is taken between
				// a peek and its hold.
				sk.rmu.Lock()
				defer sk.rmu.Unlock()
				if got > 0 {
					if _, ok := sk.heldLen(); ok {
						return errHeldNext // a peek held what comes next: this read ends here
					}
				} else if r, ok := sk.takeHeld(n, peek); ok {
					held = &r
					return nil
				}
			}
			var err error
			m, oobn, rflags, from, err = unix.Recvmsg(h, buf[got:], oob, dwFlags)
			if err != nil && m > 0 && from == nil {
				err = nil // an unparseable sender address; keep the data
			}
			if err == nil && holds && !peek && sk.typ == lxSockStream && oobn > 0 {
				// The host stream joins what follows a message with
				// descriptors to it; Linux ends the read at its end.
				if l := rightsLen(oob[:oobn]); l >= 0 && m > l {
					sk.mu.Lock()
					sk.held = &heldMsg{data: append([]byte(nil), buf[got+l:got+m]...)}
					sk.mu.Unlock()
					m = l
				}
			}
			if err == nil && holds && peek && hasRights(oob[:oobn]) {
				r, err := g.holdPeeked(d, h, n, m)
				if err != nil {
					return err
				}
				held = &r
				d.f.SetReadDeadline(time.Unix(1, 0)) // a receiver waiting for the host socket takes the held message instead
			}
			return err
		}
		var err error
		if sk.vlo != nil {
			err = g.dualIO(d, nb, sk.timeout(false), op) // from the network or the run's own loopback
		} else {
			err = g.sockIO(d, false, nb, sk.timeout(false), op)
		}
		if held != nil {
			r := *held
			if unwanted {
				g.guestControl(&r, 0, false, peek)
				r.oob, r.rights = nil, nil
			}
			return r, 0
		}
		if err != nil {
			if got > 0 {
				break
			}
			if sk.sp != nil && err == unix.EAGAIN && sk.sp.peerEnded(sk.side) {
				sk.sp.received(sk.side, false) // the end is owed: send it, and read it next
				return r, 0
			}
			return r, osErrno(err)
		}
		if r.from == nil && (from != nil || sk.nl != nil) {
			r.from = g.guestFrom(sk, from) // a netlink reply has no host sender: it is the kernel's
		}
		r.flags |= lxRecvFlagsOut(rflags)
		got += m
		if oobn > 0 {
			// A stream read stops at a message with control data, as
			// Linux's unix_stream_read_generic stops at one with
			// descriptors: what follows is the next read's.
			r.oob = oob[:oobn]
			break
		}
		if !waitall || m == 0 || got >= size {
			break
		}
	}
	r.full = got
	if sk.sp != nil && !peek {
		sk.sp.queue(sk.side, -got)
		sk.sp.received(sk.side, got == 0)
	}
	if got > n {
		r.flags |= lxMsgTrunc
		got = n
	}
	r.data = buf[:got]
	if unwanted && r.oob != nil {
		g.guestControl(&r, 0, false, peek)
		r.oob = nil
	}
	return r, 0
}

// heldMsg is a message holdPeeked took off its host socket, or the bytes a
// stream receive found joined to a message with descriptors.
type heldMsg struct {
	data   []byte
	from   []byte
	oob    []byte   // its host control messages but SCM_RIGHTS
	rights []*dfile // a reference to each description its SCM_RIGHTS named
	cut    int      // a stream's: the bytes of data that are the message with them; the rest follows it
}

var errHeldNext = errors.New("a held message is next")

func hasRights(oob []byte) bool {
	msgs, _ := unix.ParseSocketControlMessage(oob)
	for i := range msgs {
		if msgs[i].Header.Level == unix.SOL_SOCKET && msgs[i].Header.Type == unix.SCM_RIGHTS {
			return true
		}
	}
	return false
}

// holdPeeked takes the message a peek found carrying descriptors off the
// host socket h, which cannot show them to a peek (hostPeeksRights), and
// holds it, its rights as the descriptions they name, for the receives that
// follow (takeHeld). The peek of up to n bytes, of the full bytes found, is
// answered from it. The caller holds sk.rmu.
func (g *dguest) holdPeeked(d *dfile, h, n, full int) (recvResult, error) {
	sk := d.sk
	buf := make([]byte, max(full, 1))
	oob := make([]byte, recvOobCap(sk))
	m, oobn, _, from, err := unix.Recvmsg(h, buf, oob, unix.MSG_DONTWAIT)
	if err != nil {
		return recvResult{}, err
	}
	hm := &heldMsg{data: buf[:m]}
	if l := rightsLen(oob[:oobn]); sk.typ == lxSockStream && l >= 0 && l < m {
		hm.cut = l
	}
	if from != nil {
		hm.from = g.guestFrom(sk, from)
	}
	msgs, _ := unix.ParseSocketControlMessage(oob[:oobn])
	for i := range msgs {
		fds, err := unix.ParseUnixRights(&msgs[i])
		if err != nil {
			hm.oob = append(hm.oob, hostCmsg(msgs[i].Header.Level, msgs[i].Header.Type, msgs[i].Data)...)
			continue
		}
		for _, fd := range fds {
			hm.rights = append(hm.rights, g.received(fd, false))
		}
	}
	if sk.sp != nil {
		sk.sp.queue(sk.side, -m)
		sk.sp.received(sk.side, false)
	}
	sk.mu.Lock()
	sk.held = hm
	sk.mu.Unlock()
	r, _ := sk.takeHeld(n, true)
	return r, nil
}

// takeHeld answers a receive of up to n bytes from the held message, if
// there is one: a peek leaves it, giving the caller a reference to each of
// its descriptions; a receive takes it, or on a stream the bytes it reads,
// the descriptions going with the first.
func (sk *dsock) takeHeld(n int, peek bool) (recvResult, bool) {
	sk.mu.Lock()
	defer sk.mu.Unlock()
	h := sk.held
	if h == nil {
		return recvResult{}, false
	}
	k := min(n, len(h.data))
	if h.cut > 0 {
		k = min(k, h.cut)
	}
	r := recvResult{data: append([]byte(nil), h.data[:k]...), full: len(h.data), from: h.from, oob: h.oob, rights: h.rights}
	switch {
	case sk.typ == lxSockStream:
		r.full = k
	case k < len(h.data):
		r.flags |= lxMsgTrunc
	}
	switch {
	case peek:
		for _, d := range h.rights {
			d.refs.Add(1)
		}
	case sk.typ == lxSockStream && k < len(h.data):
		h.data, h.oob, h.rights, h.cut = h.data[k:], nil, nil, 0
	default:
		sk.held = nil
	}
	return r, true
}

// heldLen is the length of the held message, if there is one.
func (sk *dsock) heldLen() (int, bool) {
	sk.mu.Lock()
	defer sk.mu.Unlock()
	if sk.held == nil {
		return 0, false
	}
	return len(sk.held.data), true
}

func (r *recvResult) hasControl() bool { return len(r.oob) > 0 || len(r.rights) > 0 }

// recvInto receives into the iovec list. MSG_WAITALL on a blocking stream
// keeps receiving, a chunk at a time, until the whole list is filled or the
// stream ends, fails or times out. It returns the first chunk's result and the
// byte count delivered.
func (g *dguest) recvInto(d *dfile, iovs [][2]uint64, oobCap int, flags uint32) (recvResult, int, lxErrno) {
	n := iovTotal(iovs)
	if e, ok := g.vsynIO(d, false, d.nonblock.Load() || flags&lxMsgDontwait != 0); ok {
		return recvResult{}, 0, e
	}
	r, e := g.recv(d, n, oobCap, flags)
	if e != 0 {
		return r, 0, e
	}
	if len(r.data) == 0 && n > 0 && d.sk.pub.takeRst() {
		return r, 0, lxECONNRESET // at its end, a reset the connection took
	}
	if d.sk.nl != nil {
		g.netlinkReceived(d, n)
	}
	if d.sk.virt && r.from == nil {
		// A reply the UDP egress relay delivered comes from no named sender;
		// report it as from the server the guest queried.
		d.sk.mu.Lock()
		r.from = d.sk.vdnsServer
		d.sk.mu.Unlock()
	}
	if e := g.scatter(iovs, 0, r.data); e != 0 {
		return r, 0, e
	}
	got := len(r.data)
	if d.sk.typ != lxSockStream || flags&lxMsgWaitall == 0 || flags&(lxMsgPeek|lxMsgDontwait) != 0 || d.nonblock.Load() || r.hasControl() {
		return r, got, 0
	}
	// A chunk that came back short means EOF, an error or a timeout; one
	// with control data ends the read, which delivers it.
	for want, last := min(n, sendChunk), got; got < n && last == want; {
		want = min(n-got, sendChunk)
		more, e := g.recv(d, want, oobCap, flags)
		if e != 0 {
			break
		}
		r.oob, r.rights = more.oob, more.rights
		if e := g.scatter(iovs, got, more.data); e != 0 {
			break
		}
		last = len(more.data)
		got += last
		if more.hasControl() {
			break
		}
	}
	return r, got, 0
}

// guestFrom renders a sender address for the guest: a unix sender by its guest
// name, and a DNS answer as coming from the server the guest asked.
func (g *dguest) guestFrom(sk *dsock, sa unix.Sockaddr) []byte {
	if sk.nl != nil {
		return sockaddrNl(0)
	}
	if sk.family == lxAFUnix {
		if su, ok := sa.(*unix.SockaddrUnix); ok && su.Name != "" {
			if c := g.netState().guestName(su.Name); c != nil {
				return c
			}
		}
		return []byte{lxAFUnix, 0}
	}
	if su, ok := sa.(*unix.SockaddrUnix); ok && (sk.virt || sk.vlo != nil) {
		// A datagram from another virtual socket is named by its backing's
		// path; a DNS reply the proxy self-delivered, by this socket's own,
		// and comes from the server the guest queried.
		sk.mu.Lock()
		own, srv := sk.unlink, sk.vdnsServer
		sk.mu.Unlock()
		if su.Name != "" && su.Name != own {
			if from := g.netState().vudpFrom(sk, su.Name); from != nil {
				return from
			}
		}
		return srv
	}
	if sk.typ == lxSockDgram {
		if ns := g.netState().dnsServer(sa); ns != nil {
			return ns
		}
	}
	return linuxSockaddr(sa)
}

// guestControl converts received Darwin control messages to the guest's
// layout within room bytes. SCM_RIGHTS fds become guest fds; ones that do
// not fit are dropped and reported with MSG_CTRUNC.
func (g *dguest) guestControl(r *recvResult, room int, cloexec, peek bool) ([]byte, uint32) {
	var out []byte
	var flags uint32
	if len(r.rights) > 0 {
		out, flags = g.putRights(out, r.rights, room, cloexec)
	}
	msgs, err := unix.ParseSocketControlMessage(r.oob)
	if err != nil {
		return out, flags
	}
	sort.SliceStable(msgs, func(i, j int) bool {
		_, _, _, ri, _ := lxCmsg(&msgs[i])
		_, _, _, rj, _ := lxCmsg(&msgs[j])
		return ri < rj
	})
	for i := range msgs {
		if level, typ, data, _, ok := lxCmsg(&msgs[i]); ok {
			var f uint32
			out, f = putCmsg(out, room, level, typ, data)
			flags |= f
			continue
		}
		fds, err := unix.ParseUnixRights(&msgs[i])
		if err != nil {
			continue
		}
		ds := make([]*dfile, len(fds))
		for j, fd := range fds {
			ds[j] = g.received(fd, peek)
		}
		var f uint32
		out, f = g.putRights(out, ds, room, cloexec)
		flags |= f
	}
	return out, flags
}

// putRights installs the descriptions ds, one reference each for the
// caller, in the guest's table and appends them to out as an SCM_RIGHTS
// message within room bytes; those that do not fit, or find the table full,
// are released, with MSG_CTRUNC, as Linux's scm_detach_fds.
func (g *dguest) putRights(out []byte, ds []*dfile, room int, cloexec bool) ([]byte, uint32) {
	fit := 0
	if left := room - len(out) - 16; left >= 4 {
		fit = min(len(ds), left/4)
	}
	var gfds []int
	for i, d := range ds {
		gfd := -1
		if i < fit && len(gfds) == i {
			gfd = g.ft.add(d, 0)
		}
		d.unref()
		if gfd < 0 {
			continue
		}
		if cloexec {
			g.ft.setCloexec(gfd, true)
		}
		gfds = append(gfds, gfd)
	}
	var flags uint32
	if len(gfds) < len(ds) {
		flags = lxMsgCtrunc
	}
	if len(gfds) == 0 {
		return out, flags
	}
	c := make([]byte, 16+4*len(gfds))
	put64(c, uint64(len(c)))
	put32(c[8:], 1)
	put32(c[12:], lxScmRights)
	for j, gfd := range gfds {
		put32(c[16+4*j:], uint32(gfd))
	}
	for len(c)%8 != 0 && len(out)+len(c) < room {
		c = append(c, 0)
	}
	return append(out, c...), flags
}

// adoptRecvFd wraps a host fd received over SCM_RIGHTS as a new open-file
// description of the right kind.
func adoptRecvFd(fd int) *dfile {
	var st unix.Stat_t
	unix.Fstat(fd, &st)
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFSOCK:
		typ, _ := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
		fam := lxAFUnix
		if sa, err := unix.Getsockname(fd); err == nil {
			switch sa.(type) {
			case *unix.SockaddrInet4:
				fam = lxAFInet
			case *unix.SockaddrInet6:
				fam = lxAFInet6
			}
		}
		d := newSockFile(fd, fam, typ, 0)
		d.sk.adopted = true
		if v, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ACCEPTCONN); err == nil && v != 0 {
			d.sk.listening = true
		}
		return d
	case unix.S_IFIFO:
		unix.CloseOnExec(fd)
		unix.SetNonblock(fd, true)
		return &dfile{f: os.NewFile(uintptr(fd), "pipe:"), gp: "pipe:", stub: -1, ops: hostStreamOps{}}
	}
	unix.CloseOnExec(fd)
	f := os.NewFile(uintptr(fd), "file:")
	if st.Mode&unix.S_IFMT == unix.S_IFREG {
		if d := inheritedFile(f); d != nil {
			f.Close()
			return d
		}
	}
	return &dfile{f: f, gp: "file:", stub: -1, ops: hostStreamOps{}}
}

// ---- syscalls ------------------------------------------------------------------

// ---- DNS -----------------------------------------------------------------------

// dnsBind gives a datagram socket a local port (any address) if it has none,
// so a DNS answer has somewhere to arrive.
func (g *dguest) dnsBind(d *dfile) lxErrno {
	h := hostFd(d.f)
	sa, err := unix.Getsockname(h)
	if err == nil && saPortOf(sa) != 0 {
		return 0
	}
	var any unix.Sockaddr = &unix.SockaddrInet4{}
	if d.sk.family == lxAFInet6 {
		any = &unix.SockaddrInet6{}
	}
	if err := unix.Bind(h, any); err != nil {
		return osErrno(err)
	}
	return 0
}

// dnsSend answers a DNS query the guest sent to the server ns. The answer is
// resolved off the guest's thread and delivered as a real datagram from a
// supervisor loopback socket dedicated to ns, so readiness (poll, epoll) and
// recv work unchanged; recv reports that socket as ns.
func (g *dguest) dnsSend(d *dfile, iovs [][2]uint64, ns []byte) int64 {
	total := iovTotal(iovs)
	q, e := g.gather(iovs, 0, min(total, 65536))
	if e != 0 {
		return sErr(e)
	}
	if e := g.dnsBind(d); e != 0 {
		return sErr(e)
	}
	local, err := unix.Getsockname(hostFd(d.f))
	if err != nil {
		return sErr(osErrno(err))
	}
	var dst unix.Sockaddr
	switch sa := local.(type) {
	case *unix.SockaddrInet4:
		dst = &unix.SockaddrInet4{Port: sa.Port, Addr: [4]byte{127, 0, 0, 1}}
	case *unix.SockaddrInet6:
		v6 := &unix.SockaddrInet6{Port: sa.Port}
		copy(v6.Addr[:], net.IPv6loopback)
		dst = v6
	default:
		return sErr(lxEINVAL)
	}
	n := g.netState()
	from, e := n.dnsSender(d.sk.family, ns)
	if e != 0 {
		return sErr(e)
	}
	n.eg.answerAsync(q, hostLookup, func(reply []byte) { unix.Sendto(from, reply, 0, dst) })
	return int64(total)
}

// dnsServers bounds the DNS servers (address and port) one run's guests can
// query; a resolver configures a handful.
const dnsServers = 256

// dnsSender returns the loopback UDP socket answers from server ns are sent
// from, creating it on first use.
func (n *dnet) dnsSender(family int, ns []byte) (int, lxErrno) {
	key := string(rune(family)) + string(ns)
	n.mu.Lock()
	defer n.mu.Unlock()
	if fd, ok := n.dnsFrom[key]; ok {
		return fd, 0
	}
	if len(n.dnsFrom) >= dnsServers {
		return -1, lxENOBUFS // each server costs a host socket until the run ends
	}
	var bindTo unix.Sockaddr = &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}
	dw := unix.AF_INET
	if family == lxAFInet6 {
		v6 := &unix.SockaddrInet6{}
		copy(v6.Addr[:], net.IPv6loopback)
		bindTo, dw = v6, unix.AF_INET6
	}
	fd, err := unix.Socket(dw, unix.SOCK_DGRAM, 0)
	if err != nil {
		return -1, osErrno(err)
	}
	unix.CloseOnExec(fd)
	if err := unix.Bind(fd, bindTo); err != nil {
		unix.Close(fd)
		return -1, osErrno(err)
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		unix.Close(fd)
		return -1, osErrno(err)
	}
	n.dnsFrom[key] = fd
	n.dnsPort[[2]int{family, saPortOf(sa)}] = ns
	return fd, 0
}

// dnsServer maps the source of a received datagram back to the DNS server
// the guest queried, when it is one of the answer sockets; nil otherwise.
func (n *dnet) dnsServer(sa unix.Sockaddr) []byte {
	var key [2]int
	switch sa := sa.(type) {
	case *unix.SockaddrInet4:
		if sa.Addr != [4]byte{127, 0, 0, 1} {
			return nil
		}
		key = [2]int{lxAFInet, sa.Port}
	case *unix.SockaddrInet6:
		if !net.IP(sa.Addr[:]).Equal(net.IPv6loopback) {
			return nil
		}
		key = [2]int{lxAFInet6, sa.Port}
	default:
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.dnsPort[key]
}

// dnsStream returns the address of the supervisor's DNS-over-TCP resolver,
// as a guest socket of the given family reaches it, starting it on first use.
// Each connection is a stream of 2-byte length-framed queries, each answered
// by the egress policy in the same framing.
func (n *dnet) dnsStream(family int) (unix.Sockaddr, lxErrno) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.dnsTCP == nil {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, osErrno(err)
		}
		n.dnsTCP = l
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go n.eg.serveStream(c)
			}
		}()
	}
	port := n.dnsTCP.Addr().(*net.TCPAddr).Port
	if family == lxAFInet6 {
		sa := &unix.SockaddrInet6{Port: port}
		copy(sa.Addr[:], net.IPv4(127, 0, 0, 1).To16())
		return sa, 0
	}
	return &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}, 0
}

// recvOobCap is the control buffer a receive on sk takes from the host.
func recvOobCap(sk *dsock) int {
	switch {
	case sk.family == lxAFUnix:
		return unix.CmsgSpace(4 * 253)
	case sk.inet():
		return 512
	}
	return 0
}
