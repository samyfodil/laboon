package sandbox

import (
	"net"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// TestEgressBadCIDR checks that an AllowCIDRs entry that does not parse keeps
// the policy restricted: it admits nothing, and it does not leave the run
// with no allowlist and every address open.
func TestEgressBadCIDR(t *testing.T) {
	for _, bad := range []string{"10.0.0.0/33", "10.0.0.0", "nonsense"} {
		e := newEgress(Config{AllowCIDRs: []string{bad}})
		for _, ip := range []string{"8.8.8.8", "10.0.0.1", "2001:4860:4860::8888"} {
			if e.connectAllowed(net.ParseIP(ip), 443) {
				t.Errorf("AllowCIDRs %q admits %s", bad, ip)
			}
		}
	}
}

// TestEgressSetPolicy: a policy change decides the next connect. An address
// a lookup pinned stays connectable while its name is allowed, and no longer
// once the change drops the name, though its pin has not expired.
func TestEgressSetPolicy(t *testing.T) {
	ip := net.ParseIP("93.184.216.34")
	lookup := func(_, _ string) ([]net.IP, dnsmessage.RCode) { return []net.IP{ip}, dnsmessage.RCodeSuccess }
	e := &egress{allowDomains: []string{"a.example", "b.example"}}
	e.answer(dnsQuery(t, 1, "www.a.example."), lookup)
	if !e.connectAllowed(ip, 443) {
		t.Fatal("a resolved address is refused")
	}
	e.setPolicy([]string{"b.example"}, nil, nil)
	if e.connectAllowed(ip, 443) {
		t.Fatal("an address pinned for a name no longer allowed is still connectable")
	}
	e.answer(dnsQuery(t, 2, "b.example."), lookup)
	if !e.connectAllowed(ip, 443) {
		t.Fatal("an address pinned for an allowed name is refused")
	}
	e.setPolicy([]string{"b.example"}, nil, []int{80})
	if e.connectAllowed(ip, 443) || !e.connectAllowed(ip, 80) {
		t.Fatal("the port allowlist does not decide")
	}
	e.setPolicy(nil, nil, nil)
	if !e.connectAllowed(net.ParseIP("1.1.1.1"), 443) {
		t.Fatal("no allowlist refuses a public address")
	}
	_, ten, _ := net.ParseCIDR("10.0.0.0/8")
	if e.connectAllowed(net.ParseIP("10.1.2.3"), 443) {
		t.Fatal("an internal address is connectable without a CIDR")
	}
	e.setPolicy(nil, []*net.IPNet{ten}, nil)
	if !e.connectAllowed(net.ParseIP("10.1.2.3"), 443) {
		t.Fatal("an allowed CIDR is refused")
	}
}
