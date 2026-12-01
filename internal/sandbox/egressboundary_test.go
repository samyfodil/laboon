package sandbox

import (
	"net"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// TestEgressBoundary checks that, once an egress allowlist is set, the internal
// ranges are a real boundary: a name resolving to a public address becomes
// connectable, but one resolving to private / cloud-metadata does not, unless
// explicitly opted in (AllowCIDRs). The host's loopback is never connectable,
// allowlist or not. With no allowlist, every public address stays open.
func TestEgressBoundary(t *testing.T) {
	lookup := func(ips ...string) func(string, string) ([]net.IP, dnsmessage.RCode) {
		return func(_, _ string) ([]net.IP, dnsmessage.RCode) {
			out := make([]net.IP, 0, len(ips))
			for _, s := range ips {
				out = append(out, net.ParseIP(s))
			}
			return out, dnsmessage.RCodeSuccess
		}
	}

	// A public resolved address is pinned and connectable.
	e := &egress{allowDomains: []string{"ok.com"}}
	e.answer(dnsQuery(t, 1, "ok.com."), lookup("93.184.216.34"))
	if !e.connectAllowed(net.ParseIP("93.184.216.34"), 443) {
		t.Error("public resolved IP should be connectable")
	}

	// A name resolving to the cloud-metadata address does NOT become reachable.
	em := &egress{allowDomains: []string{"evil.com"}}
	em.answer(dnsQuery(t, 2, "evil.com."), lookup("169.254.169.254"))
	if em.connectAllowed(net.ParseIP("169.254.169.254"), 80) {
		t.Error("metadata IP from a resolved name must be refused (SSRF/rebinding)")
	}

	// Same for a private (RFC1918) address.
	ep := &egress{allowDomains: []string{"evil.com"}}
	ep.answer(dnsQuery(t, 3, "evil.com."), lookup("10.0.0.5"))
	if ep.connectAllowed(net.ParseIP("10.0.0.5"), 80) {
		t.Error("private IP from a resolved name must be refused")
	}

	// An explicit CIDR opts a private range back in.
	_, cidr, _ := net.ParseCIDR("10.0.0.0/8")
	ec := &egress{allowDomains: []string{"x.com"}, allowCIDRs: []*net.IPNet{cidr}}
	if !ec.connectAllowed(net.ParseIP("10.0.0.5"), 80) {
		t.Error("an explicit AllowCIDRs should permit the private range")
	}

	// The host's loopback (and 0.0.0.0, which routes to localhost) is never a
	// target, whatever the policy: the guest's loopback is its own. Not even a
	// CIDR covering it opens it.
	_, lo, _ := net.ParseCIDR("127.0.0.0/8")
	for _, el := range []*egress{{}, {allowDomains: []string{"x.com"}}, {allowCIDRs: []*net.IPNet{lo}}} {
		if el.connectAllowed(net.ParseIP("127.0.0.1"), 8080) || el.connectAllowed(net.IPv4zero, 8080) || el.connectAllowed(net.IPv6loopback, 8080) {
			t.Errorf("the host's loopback must be refused (%+v)", el)
		}
	}

	// No allowlist at all: everything else open.
	eo := &egress{}
	if !eo.connectAllowed(net.ParseIP("8.8.8.8"), 1) {
		t.Error("with no allowlist, every connection should be permitted")
	}
}

// TestEgressInternalLiteral checks that the internal ranges stay closed to a
// literal address too, not only to a resolved name: with no allowlist, with
// only a port allowlist, and over IPv4, IPv6 and v4-mapped IPv6. Only a CIDR
// covering the address opens it.
func TestEgressInternalLiteral(t *testing.T) {
	internal := []string{
		"10.0.0.5", "172.17.0.2", "192.168.1.1", "100.64.0.1", "169.254.169.254",
		"224.0.0.251", "239.255.255.250", "255.255.255.255",
		"fd00::1", "fe80::1", "ff02::1",
		"::ffff:10.0.0.5", "::ffff:169.254.169.254", "::ffff:100.100.100.100",
		// IPv4 embedded for a translator or tunnel: NAT64, local-use NAT64,
		// IPv4-compatible, SIIT, 6to4, Teredo server and (inverted) client.
		"64:ff9b::a9fe:a9fe", "64:ff9b::10.0.0.5", "64:ff9b:1::808:808", "::10.0.0.5",
		"::ffff:0:192.168.1.1", "2002:a00:5::1", "2001:0:a9fe:a9fe::1", "2001:0:808:808::f5ff:fffa",
	}
	_, ten, _ := net.ParseCIDR("10.0.0.0/8")
	for _, e := range []*egress{{}, {allowPorts: []int{80}}, {allowCIDRs: []*net.IPNet{ten}}} {
		for _, s := range internal {
			ip := net.ParseIP(s)
			want := e.allowCIDRs != nil && ten.Contains(ip)
			if got := e.connectAllowed(ip, 80); got != want {
				t.Errorf("connectAllowed(%s) = %v, want %v (ports %v, cidrs %v)", s, got, want, e.allowPorts, e.allowCIDRs)
			}
		}
	}
	eo := &egress{}
	for _, s := range []string{"8.8.8.8", "2001:4860:4860::8888", "::ffff:8.8.8.8", "100.128.0.1",
		"64:ff9b::808:808", "2002:808:808::1", "2001:0:808:808::f7f7:f7f7"} {
		if !eo.connectAllowed(net.ParseIP(s), 443) {
			t.Errorf("public %s should be connectable with no allowlist", s)
		}
	}

	// The host's own addresses are internal: a service bound to 0.0.0.0 is
	// reachable through every one of them, not only the loopback.
	pub := &egress{hostAddrs: []net.IP{net.ParseIP("203.0.113.9")}}
	if pub.connectAllowed(net.ParseIP("203.0.113.9"), 80) || pub.connectAllowed(net.ParseIP("::ffff:203.0.113.9"), 80) {
		t.Error("the host's own public address must be refused")
	}
	eh := newEgress(Config{})
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && eh.connectAllowed(n.IP, 80) {
			t.Errorf("the host's own address %s must be refused", n.IP)
		}
	}
}
