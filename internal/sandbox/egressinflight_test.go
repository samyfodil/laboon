package sandbox

import (
	"net"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// TestEgressAnswerInflight checks that a guest flooding the DNS proxy cannot
// have more than dnsInflight lookups in flight: the rest are dropped, and a
// slot frees once its lookup ends.
func TestEgressAnswerInflight(t *testing.T) {
	e := newEgress(Config{})
	release := make(chan struct{})
	slow := func(_, _ string) ([]net.IP, dnsmessage.RCode) {
		<-release
		return nil, dnsmessage.RCodeNameError
	}
	replies := make(chan []byte, 4*dnsInflight)
	deliver := func(r []byte) { replies <- r }
	taken := 0
	for i := 0; i < 4*dnsInflight; i++ {
		if e.answerAsync(dnsQuery(t, uint16(i), "flood.example."), slow, deliver) {
			taken++
		}
	}
	if taken != dnsInflight {
		t.Fatalf("%d lookups in flight, want %d", taken, dnsInflight)
	}
	close(release)
	for i := 0; i < dnsInflight; i++ {
		<-replies
	}
	if !e.answerAsync(dnsQuery(t, 1, "after.example."), slow, deliver) {
		t.Fatal("query dropped once the flood drained")
	}
	<-replies
}
