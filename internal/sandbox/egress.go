package sandbox

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// egress is a sandbox's outbound network policy (Config.AllowDomains,
// AllowCIDRs, AllowPorts) and the addresses the guest has resolved through
// the supervisor's DNS proxy, which a domain allowlist then lets it connect to.
//
// The supervisor is the guest's DNS resolver: each backend intercepts the
// guest's datagrams to any :53 nameserver and answers them with answer, which
// resolves on the host (so the host's resolver config applies) and enforces
// the domain allowlist. That is the policy chokepoint plain pass-through
// sockets lack.
type egress struct {
	pmu          sync.RWMutex // guards the policy, which setPolicy replaces while the run runs
	allowDomains []string     // empty = all
	allowCIDRs   []*net.IPNet // networks the guest may dial without resolving
	allowPorts   []int        // destination ports allowed (empty = all)
	hostAddrs    []net.IP     // the host's own interface addresses, internal like its loopback

	mu     sync.Mutex
	pinned map[string]map[string]time.Time // resolved IP -> each name it was resolved for -> expiry

	inflight chan struct{} // a slot per DNS lookup in flight (answerAsync)
}

// dnsInflight bounds the lookups a run's DNS proxy has in flight at once, so a
// guest flooding it cannot pile up goroutines and host resolver queries.
const dnsInflight = 64

// pinTTL bounds how long a resolved address stays connectable after its lookup,
// so a name that later points elsewhere (its DNS TTL is ~30s) cannot grant
// access forever. A connect is always preceded by a fresh resolve, which re-pins.
const pinTTL = 2 * time.Minute

func newEgress(cfg Config) *egress {
	e := &egress{allowDomains: cfg.AllowDomains, allowPorts: cfg.AllowPorts, inflight: make(chan struct{}, dnsInflight)}
	for _, c := range cfg.AllowCIDRs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			// An entry that does not parse still restricts: it admits nothing,
			// rather than leaving no allowlist and every address open.
			n = &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(128, 128)}
		}
		e.allowCIDRs = append(e.allowCIDRs, n)
	}
	// Read once per run: an address the host gains later is not internal.
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				e.hostAddrs = append(e.hostAddrs, n.IP)
			}
		}
	}
	return e
}

// setPolicy replaces the allowlists, as a firewall rule change does: it
// decides each connect and lookup from then on, and leaves the connections
// already made alone. An address pinned by a lookup stays connectable only
// while its name is still allowed.
func (e *egress) setPolicy(domains []string, cidrs []*net.IPNet, ports []int) {
	e.pmu.Lock()
	e.allowDomains, e.allowCIDRs, e.allowPorts = domains, cidrs, ports
	e.pmu.Unlock()
}

// cgnat is the shared address space (RFC 6598) carrier NAT and VPN overlays
// such as Tailscale number their peers from.
var cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

// internal reports whether ip is in a range the guest must not reach without
// an explicit CIDR: loopback, RFC1918/ULA private, shared (CGNAT), link-local
// (which includes the cloud metadata address 169.254.169.254), multicast,
// broadcast, the unspecified address, or one of the host's own addresses. A
// v4-mapped IPv6 address is judged as its IPv4 address, and so is an IPv6
// address that carries one for a translator or tunnel to reach (embedded4).
func (e *egress) internal(ip net.IP) bool {
	if ip.To4() == nil && len(ip) == net.IPv6len {
		if ip[0] == 0x00 && ip[1] == 0x64 && ip[2] == 0xff && ip[3] == 0x9b && ip[4] == 0 && ip[5] == 1 {
			return true // the local-use NAT64 prefix 64:ff9b:1::/48 (RFC 8215) maps addresses of the site's choosing
		}
		for _, v4 := range embedded4(ip) {
			if e.internal(v4) {
				return true
			}
		}
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsMulticast() ||
		ip.IsUnspecified() || ip.Equal(net.IPv4bcast) || cgnat.Contains(ip) {
		return true
	}
	for _, h := range e.hostAddrs {
		if h.Equal(ip) {
			return true
		}
	}
	return false
}

// embedded4 returns the IPv4 addresses an IPv6 address hands to a translator
// or tunnel on the host's path, which then sends to them over IPv4: NAT64's
// well-known prefix 64:ff9b::/96 (RFC 6052), the deprecated IPv4-compatible
// ::/96 and SIIT's ::ffff:0:0/96 (RFC 2765), 6to4's 2002::/16 (RFC 3056), and
// Teredo's 2001::/32 server and client (RFC 4380).
func embedded4(ip net.IP) []net.IP {
	zero := func(b []byte) bool {
		for _, c := range b {
			if c != 0 {
				return false
			}
		}
		return true
	}
	switch {
	case ip[0] == 0x00 && ip[1] == 0x64 && ip[2] == 0xff && ip[3] == 0x9b && zero(ip[4:12]),
		zero(ip[:12]),
		zero(ip[:8]) && ip[8] == 0xff && ip[9] == 0xff && ip[10] == 0 && ip[11] == 0:
		return []net.IP{net.IP(ip[12:16])}
	case ip[0] == 0x20 && ip[1] == 0x02:
		return []net.IP{net.IP(ip[2:6])}
	case ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0 && ip[3] == 0:
		return []net.IP{net.IP(ip[4:8]), net.IPv4(^ip[12], ^ip[13], ^ip[14], ^ip[15])}
	}
	return nil
}

// domainAllowed reports whether name may be resolved. An empty allowlist
// permits everything; otherwise name must equal or be a subdomain of an entry.
func (e *egress) domainAllowed(name string) bool {
	e.pmu.RLock()
	defer e.pmu.RUnlock()
	return domainIn(e.allowDomains, name)
}

func domainIn(domains []string, name string) bool {
	if len(domains) == 0 {
		return true
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSuffix(d, "."))
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}

// pin records an IP the guest resolved through us for name, so a later
// connect to it is permitted under the egress policy while name is allowed.
func (e *egress) pin(ip, name string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	if e.pinned == nil {
		e.pinned = map[string]map[string]time.Time{}
	}
	if len(e.pinned) >= 8192 { // bound growth: sweep expired entries
		for k, names := range e.pinned {
			for n, exp := range names {
				if now.After(exp) {
					delete(names, n)
				}
			}
			if len(names) == 0 {
				delete(e.pinned, k)
			}
		}
	}
	names := e.pinned[ip]
	if names == nil {
		names = map[string]time.Time{}
		e.pinned[ip] = names
	}
	names[strings.ToLower(name)] = now.Add(pinTTL)
}

// connectAllowed reports whether the egress policy permits connecting to
// ip:port on the host's network. The loopback (and 0.0.0.0, which Linux routes
// to localhost) never: it reaches every unauthenticated service on the host,
// and the guest's loopback is its own, served before the policy is asked. The
// port allowlist (if any) applies next. An address in a configured CIDR is
// permitted; otherwise an internal one never is, allowlist or not. For any
// other address: with no domain or CIDR allowlist it is permitted, with one
// only if it was previously resolved through our DNS.
func (e *egress) connectAllowed(ip net.IP, port int) bool {
	if ip.IsLoopback() || ip.IsUnspecified() {
		return false
	}
	e.pmu.RLock()
	domains, cidrs, ports := e.allowDomains, e.allowCIDRs, e.allowPorts
	e.pmu.RUnlock()
	if len(ports) > 0 && !slices.Contains(ports, port) {
		return false
	}
	for _, n := range cidrs {
		if n.Contains(ip) {
			return true
		}
	}
	if e.internal(ip) {
		return false
	}
	if len(domains) == 0 && len(cidrs) == 0 {
		return true
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	for name, exp := range e.pinned[ip.String()] {
		if now.Before(exp) && domainIn(domains, name) {
			return true
		}
	}
	return false
}

// answer builds the reply to a DNS query datagram per the policy, resolving
// A/AAAA questions with lookup (which may block). It builds the reply with
// dnsmessage rather than assembling wire bytes by hand. nil means the query
// was unparseable and gets no reply.
func (e *egress) answer(query []byte, lookup func(network, name string) ([]net.IP, dnsmessage.RCode)) []byte {
	var p dnsmessage.Parser
	hdr, err := p.Start(query)
	if err != nil {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	name := strings.TrimSuffix(q.Name.String(), ".")

	if !e.domainAllowed(name) {
		h := dnsmessage.Header{ID: hdr.ID, Response: true, RCode: dnsmessage.RCodeRefused}
		rb := dnsmessage.NewBuilder(nil, h)
		rb.StartQuestions()
		rb.Question(q)
		out, _ := rb.Finish()
		return out
	}
	// Resolve before building the reply so it carries the resolver's real result
	// code: a lookup failure must be SERVFAIL and a missing name NXDOMAIN, not an
	// empty NOERROR the guest's resolver would cache as "exists, no such address".
	rcode := dnsmessage.RCodeSuccess
	var ips []net.IP
	network := ""
	switch q.Type {
	case dnsmessage.TypeA:
		network = "ip4"
	case dnsmessage.TypeAAAA:
		network = "ip6"
	}
	if network != "" {
		ips, rcode = lookup(network, name)
	}

	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID: hdr.ID, Response: true, RecursionAvailable: true,
		RecursionDesired: hdr.RecursionDesired, RCode: rcode,
	})
	b.EnableCompression()
	b.StartQuestions()
	b.Question(q)
	b.StartAnswers()

	if rcode == dnsmessage.RCodeSuccess {
		for _, ip := range ips {
			// Resolving a name to an internal address does not grant access to
			// it (DNS rebinding / SSRF to the host or cloud metadata): it is only
			// reachable through an explicit CIDR, the loopback never. The answer
			// still carries the address, so split-horizon names keep working.
			if !e.internal(ip) {
				e.pin(ip.String(), name)
			}
			rh := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 30}
			if v4 := ip.To4(); v4 != nil && q.Type == dnsmessage.TypeA {
				var a [4]byte
				copy(a[:], v4)
				b.AResource(rh, dnsmessage.AResource{A: a})
			} else if q.Type == dnsmessage.TypeAAAA && ip.To4() == nil {
				var a [16]byte
				copy(a[:], ip.To16())
				b.AAAAResource(rh, dnsmessage.AAAAResource{AAAA: a})
			}
		}
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

// answerAsync answers the query datagram q with lookup off the caller's thread
// and hands the reply to deliver, reporting whether it took the query. With
// dnsInflight lookups already in flight the query is dropped, as a saturated
// resolver drops a datagram; the guest's resolver retries. The slot is free
// again before the reply is delivered.
func (e *egress) answerAsync(q []byte, lookup func(network, name string) ([]net.IP, dnsmessage.RCode), deliver func(reply []byte)) bool {
	select {
	case e.inflight <- struct{}{}:
	default:
		return false
	}
	q = append([]byte(nil), q...) // the guest thread's next send reuses q's buffer
	go func() {
		reply := e.answer(q, lookup)
		<-e.inflight
		if reply != nil {
			deliver(reply)
		}
	}()
	return true
}

// serveStream answers DNS over a stream connection: 2-byte length-framed
// queries, each answered by the policy in the same framing.
func (e *egress) serveStream(c net.Conn) {
	defer c.Close()
	var hdr [2]byte
	for {
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		q := make([]byte, int(hdr[0])<<8|int(hdr[1]))
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		reply := e.answer(q, hostLookup)
		if reply == nil {
			return
		}
		out := append([]byte{byte(len(reply) >> 8), byte(len(reply))}, reply...)
		if _, err := c.Write(out); err != nil {
			return
		}
	}
}

// hostLookup resolves name on the host, giving up after five seconds. It
// reports the DNS result code so the reply distinguishes a real negative answer
// (NXDOMAIN) and a resolver failure (SERVFAIL) from a successful empty result --
// the guest's resolver treats each very differently.
func hostLookup(network, name string) ([]net.IP, dnsmessage.RCode) {
	return resolverLookup(net.DefaultResolver, network, name)
}

// resolverLookup is hostLookup through r. A name that has an address of some
// family is NODATA when the asked family fails, however the host reports that:
// Go says not found on Linux, and on Windows passes on getaddrinfo's
// WSANO_DATA, which a host without IPv6 gives every AAAA query. A guest
// resolver such as musl's drops the whole name when its AAAA query gets
// NXDOMAIN or SERVFAIL.
func resolverLookup(r *net.Resolver, network, name string) ([]net.IP, dnsmessage.RCode) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := r.LookupIP(ctx, network, name)
	if err == nil {
		return ips, dnsmessage.RCodeSuccess
	}
	if network != "ip" {
		if _, err := r.LookupIP(ctx, "ip", name); err == nil {
			return nil, dnsmessage.RCodeSuccess // NODATA
		}
	}
	var de *net.DNSError
	if errors.As(err, &de) && de.IsNotFound {
		return nil, dnsmessage.RCodeNameError // NXDOMAIN
	}
	return nil, dnsmessage.RCodeServerFailure // SERVFAIL (timeout, refused, ...)
}

// Linux address families, as the guest writes them in a sockaddr.
const (
	lxAFUnix  = 1
	lxAFInet  = 2
	lxAFInet6 = 10
)
