//go:build darwin || linux

package sandbox

import (
	"os"
	"runtime"
	"sync"

	"golang.org/x/sys/unix"
)

// hostSeqpacket is whether the host has AF_UNIX SOCK_SEQPACKET; Darwin does not.
const hostSeqpacket = runtime.GOOS != "darwin"

// seqPair is a connected pair of AF_UNIX SOCK_SEQPACKET sockets on a host
// without them, made of two datagram sockets: each message is one datagram,
// so it keeps its boundaries, truncation and SCM_RIGHTS as a seqpacket does.
// What datagrams lack the pair supplies: once an end is closed (or shut down
// for writing) its peer reads the end of the stream, 0 from every receive as
// on Linux, and writing to a closed end fails with EPIPE. The end is an empty
// datagram, sent again each time a receive takes it, so the peer stays
// readable for poll; the pair keeps both host sockets open (fd) to send it. A
// sender whose peer has no room left gets ENOBUFS rather than blocking, as
// Darwin datagrams do. The pair counts the bytes queued to each end, which
// SIOCINQ of a seqpacket socket sums over every record (unix_inq_len) and
// the host reports for one datagram only.
type seqPair struct {
	mu      sync.Mutex
	fd      [2]int  // the pair's own descriptors of the two host sockets
	closed  [2]bool // the guest closed that end
	ended   [2]bool // that end will send no more: closed or shut down for writing
	pending [2]bool // the end of the stream is owed to that end: its buffer was full
	queued  [2]int  // the bytes of the records sent to that end and not yet taken
}

// queue counts n more bytes (fewer for a negative n) sent to side, before
// the send so a receive never takes a record not yet counted.
func (p *seqPair) queue(side, n int) {
	p.mu.Lock()
	p.queued[side] += n
	p.mu.Unlock()
}

// inq is SIOCINQ of side: the bytes of every record waiting for it.
func (p *seqPair) inq(side int) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return max(p.queued[side], 0)
}

// newSeqPair makes the host datagram pair and the pair's own descriptors.
func newSeqPair() (*seqPair, [2]int, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		return nil, fds, err
	}
	p := &seqPair{}
	for i, fd := range fds {
		d, err := unix.Dup(fd)
		if err != nil {
			unix.Close(fds[0])
			unix.Close(fds[1])
			if i == 1 {
				unix.Close(p.fd[0])
			}
			return nil, fds, err
		}
		unix.CloseOnExec(d)
		p.fd[i] = d
	}
	return p, fds, nil
}

// peerEnded reports whether the end opposite side sends no more.
func (p *seqPair) peerEnded(side int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ended[1-side]
}

// peerClosed reports whether the end opposite side is closed.
func (p *seqPair) peerClosed(side int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed[1-side]
}

// end marks side as sending no more and owes its peer the end of the stream.
func (p *seqPair) end(side int) {
	p.mu.Lock()
	first := !p.ended[side]
	p.ended[side] = true
	p.mu.Unlock()
	if first {
		p.deliverEnd(1 - side)
	}
}

// deliverEnd sends side the empty datagram that ends its stream, from its
// peer, or owes it while side's buffer is full.
func (p *seqPair) deliverEnd(side int) {
	_, err := unix.SendmsgN(p.fd[1-side], nil, nil, nil, unix.MSG_DONTWAIT)
	p.mu.Lock()
	p.pending[side] = err != nil
	p.mu.Unlock()
}

// received is told that side took a message (empty is its length 0): an end
// of the stream it took is sent again, so the next receive and a poll see it
// too, and one still owed is sent now that there may be room.
func (p *seqPair) received(side int, empty bool) {
	p.mu.Lock()
	again := p.ended[1-side] && (empty || p.pending[side])
	p.mu.Unlock()
	if again {
		p.deliverEnd(side)
	}
}

// release is the guest's last close of side; the host sockets go with the
// second end.
func (p *seqPair) release(side int) {
	p.mu.Lock()
	p.closed[side] = true
	both := p.closed[1-side]
	p.mu.Unlock()
	if both {
		unix.Close(p.fd[0])
		unix.Close(p.fd[1])
		return
	}
	p.end(side)
}

// A SOCK_SEQPACKET socket from socket() on such a host is a host stream
// socket until it connects, so binding, listening, fchmod and a name in the
// filesystem behave as on Linux. A connect makes a seqPair: its other end goes
// to the acceptor over the stream along with a token naming the pair, and each
// side's stream is replaced by its end of the pair.

// seqPending holds the pairs on their way to an acceptor, by token, for
// every run.
var seqPending = struct {
	mu   sync.Mutex
	next uint64
	m    map[uint64]*seqPair
}{m: map[uint64]*seqPair{}}

func (g *dguest) seqConnect(d *dfile) lxErrno {
	sp, fds, err := newSeqPair()
	if err != nil {
		return osErrno(err)
	}
	seqPending.mu.Lock()
	seqPending.next++
	tok := seqPending.next
	seqPending.m[tok] = sp
	seqPending.mu.Unlock()
	var b [8]byte
	put64(b[:], tok)
	h := hostFd(d.f)
	err = unix.Sendmsg(h, b[:], unix.UnixRights(fds[1]), nil, 0)
	unix.Close(fds[1])
	if err != nil {
		unix.Close(fds[0])
		seqPending.mu.Lock()
		delete(seqPending.m, tok)
		seqPending.mu.Unlock()
		sp.release(0)
		sp.release(1)
		return osErrno(err)
	}
	seqAdopt(d, fds[0])
	d.sk.mu.Lock()
	d.sk.sp, d.sk.side = sp, 0
	d.sk.mu.Unlock()
	return 0
}

// seqTake reads the token and pair end a connect sent over the accepted host
// stream c, and claims its pair.
func seqTake(c int, wait bool) (*seqPair, int, bool) {
	var b [8]byte
	oob := make([]byte, unix.CmsgSpace(4))
	var got, oobn int
	var err error
	for {
		got, oobn, _, _, err = unix.Recvmsg(c, b[:], oob, unix.MSG_DONTWAIT)
		if err == unix.EAGAIN && wait {
			unix.Poll([]unix.PollFd{{Fd: int32(c), Events: unix.POLLIN}}, -1)
			continue
		}
		if err != unix.EINTR {
			break
		}
	}
	if err != nil || got != len(b) {
		return nil, -1, false
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(msgs) != 1 {
		return nil, -1, false
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) != 1 {
		for _, fd := range fds {
			unix.Close(fd)
		}
		return nil, -1, false
	}
	seqPending.mu.Lock()
	sp := seqPending.m[le64(b[:])]
	delete(seqPending.m, le64(b[:]))
	seqPending.mu.Unlock()
	if sp == nil {
		unix.Close(fds[0])
		return nil, -1, false
	}
	return sp, fds[0], true
}

func (g *dguest) seqAccept(d *dfile) lxErrno {
	sp, fd, ok := seqTake(hostFd(d.f), true)
	if !ok {
		return lxECONNABORTED
	}
	seqAdopt(d, fd)
	d.sk.mu.Lock()
	d.sk.sp, d.sk.side = sp, 1
	d.sk.mu.Unlock()
	return 0
}

// seqDrop is a closing listener's connection c that was never accepted: its
// pair's acceptor end goes, with the descriptions sent to it, and its
// connector reads the end of the stream.
func seqDrop(c int) {
	sp, fd, ok := seqTake(c, false)
	if !ok {
		return
	}
	dropRights(fd)
	unix.Close(fd)
	sp.release(1)
}

// seqAdopt puts the pair's datagram socket dfd behind d in place of its stream.
func seqAdopt(d *dfile, dfd int) {
	unix.CloseOnExec(dfd)
	unix.SetNonblock(dfd, true)
	sockNoSigpipe(dfd)
	unix.SetsockoptInt(dfd, unix.SOL_SOCKET, unix.SO_SNDBUF, 256<<10)
	unix.SetsockoptInt(dfd, unix.SOL_SOCKET, unix.SO_RCVBUF, 256<<10)
	d.swapFile(os.NewFile(uintptr(dfd), "socket"))
}
