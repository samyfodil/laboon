package sandbox

import (
	"sync"
	"testing"
)

// TestSockWakeKey checks that a socket's pollers are woken with the
// direction that changed, as Linux's sock_def_readable and
// sock_def_write_space are: bytes sent are an IN wake-up of the peer, bytes
// taken an OUT one of the sender, though the peer is writable and the sender
// readable all along. An EPOLLEXCLUSIVE registration takes only a
// one-direction wake-up alone (TestEpollExclusiveWake).
func TestSockWakeKey(t *testing.T) {
	n := &dnet{bus: make(chan struct{}), names: map[any]*dsock{}}
	n.cond = sync.NewCond(&n.mu)
	a, b := n.newSock(lxAFUnix, lxSockStream, 0, ucred{}, 0), n.newSock(lxAFUnix, lxSockStream, 0, ucred{}, 0)
	a.pair, b.pair = b, a
	a.state, b.state = skConnected, skConnected
	g := &dguest{}
	keys := map[*dsock][]uint16{}
	for _, s := range []*dsock{a, b} {
		s.wq.add(&waiter{exclusive: true, wake: func(k uint16) bool {
			keys[s] = append(keys[s], k)
			return true
		}})
	}
	if r := g.unixSend(b, sendSrc{b: []byte("x")}, 1, nil, nil, ucred{}, true); r != 1 {
		t.Fatalf("send %d", r)
	}
	if r := g.unixSend(a, sendSrc{b: []byte("y")}, 1, nil, nil, ucred{}, true); r != 1 {
		t.Fatalf("send %d", r)
	}
	clear(keys)
	if r := g.unixSend(b, sendSrc{b: []byte("z")}, 1, nil, nil, ucred{}, true); r != 1 {
		t.Fatalf("send %d", r)
	}
	if len(keys[a]) != 1 || keys[a][0]&lxPollIn == 0 || keys[a][0]&lxPollOut != 0 || len(keys[b]) != 0 {
		t.Fatalf("bytes in: keys %#v", keys)
	}
	clear(keys)
	if _, e := g.recv(&dfile{sk: a}, 2, 0, lxMsgDontwait); e != 0 {
		t.Fatalf("recv %d", e)
	}
	if len(keys[b]) != 1 || keys[b][0]&lxPollOut == 0 || keys[b][0]&lxPollIn != 0 || len(keys[a]) != 0 {
		t.Fatalf("room made: keys %#v", keys)
	}
}
