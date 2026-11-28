package sandbox

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// TestEgressAnswerInflight checks that a guest flooding the DNS proxy cannot
// have more than dnsInflight lookups in flight: the rest are dropped, and a
// slot frees once its lookup ends.
func TestEgressAnswerInflight(t *testing.T) {
	e := newEgress(Config{})
	release := make(chan struct{})
	var started atomic.Int32
	slow := func(_, _ string) ([]net.IP, dnsmessage.RCode) {
		started.Add(1)
		<-release
		return nil, dnsmessage.RCodeNameError
	}
	replies := make(chan []byte, 4*dnsInflight)
	deliver := func(r []byte) { replies <- r }
	for i := 0; i < 4*dnsInflight; i++ {
		e.answerAsync(dnsQuery(t, uint16(i), "flood.example."), slow, deliver)
	}
	deadline := time.Now().Add(5 * time.Second)
	for started.Load() < dnsInflight && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // a lookup past the bound would have started by now
	if n := started.Load(); n != dnsInflight {
		t.Fatalf("%d lookups in flight, want %d", n, dnsInflight)
	}
	close(release)
	for i := 0; i < dnsInflight; i++ {
		<-replies
	}
	for len(e.inflight) > 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	e.answerAsync(dnsQuery(t, 1, "after.example."), slow, deliver)
	select {
	case <-replies:
	case <-time.After(5 * time.Second):
		t.Fatal("no answer once the flood drained")
	}
}
