//go:build darwin || linux || windows

package sandbox

import (
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// A network namespace lives while something holds it, as on Linux: a process
// in it, a socket made in it, or a bind mount of its namespace file. When the
// last holder lets go, its interfaces, routes, rules and published ports go
// with it, so a guest that creates namespaces in a loop does not grow the
// supervisor. The host network, id 0, is never let go.

// netHold takes a hold on network namespace id.
func (fs *dfs) netHold(id int32) {
	if id == 0 {
		return
	}
	fs.netRefMu.Lock()
	if fs.netRefs == nil {
		fs.netRefs = map[int32]int{}
	}
	fs.netRefs[id]++
	fs.netRefMu.Unlock()
}

// netHoldLive takes a hold on network namespace id if it is still live, as
// a namespace found by a walk must be to be held: one whose last holder let
// go has ended, and its id names nothing.
func (fs *dfs) netHoldLive(id int32) bool {
	if id == 0 {
		return true
	}
	fs.netRefMu.Lock()
	defer fs.netRefMu.Unlock()
	if fs.netRefs[id] <= 0 {
		return false
	}
	fs.netRefs[id]++
	return true
}

// netRelease lets go of a hold on id, ending the namespace with its last one.
func (fs *dfs) netRelease(id int32) {
	if id == 0 {
		return
	}
	fs.netRefMu.Lock()
	fs.netRefs[id]--
	last := fs.netRefs[id] <= 0
	if last {
		delete(fs.netRefs, id)
		delete(fs.netOwner, id)
		delete(fs.netPorts, id)
	}
	fs.netRefMu.Unlock()
	if n := fs.netReady.Load(); last && n != nil {
		n.mu.Lock()
		n.dropNetns(id)
		n.mu.Unlock()
	}
}

// newNetns is a fresh, empty network namespace id, made in user namespace
// owner; the caller holds fs.mu.
func (fs *dfs) newNetns(owner *userNs) int32 {
	id := int32(fs.nextNsID)
	fs.nextNsID++
	if owner != nil {
		fs.netRefMu.Lock()
		if fs.netOwner == nil {
			fs.netOwner = map[int32]*userNs{}
		}
		fs.netOwner[id] = owner
		fs.netRefMu.Unlock()
	}
	return id
}

// netnsOwner is the user namespace network namespace id was made in.
func (fs *dfs) netnsOwner(id int32) *userNs {
	fs.netRefMu.Lock()
	defer fs.netRefMu.Unlock()
	return fs.netOwner[id]
}

// capableIn is whether g holds one of caps in user namespace u.
func (g *dguest) capableIn(u *userNs, caps ...uint) bool {
	g.dfs.mu.Lock()
	defer g.dfs.mu.Unlock()
	for _, c := range caps {
		if g.cred.nsCapable(u, c) {
			return true
		}
	}
	return false
}

// netCapable is whether g holds one of caps over network namespace id, in
// the user namespace it was made in, as Linux's ns_capable(net->user_ns).
func (g *dguest) netCapable(id int32, caps ...uint) bool {
	return g.capableIn(g.dfs.netnsOwner(id), caps...)
}

// initCapable is whether g holds one of caps in the initial user namespace,
// as Linux's capable().
func (g *dguest) initCapable(caps ...uint) bool { return g.capableIn(nil, caps...) }

const (
	capNetBindService = 10
	capNetAdmin       = 12
	capNetRaw         = 13
	capBpf            = 39

	lxAFPacket = 17

	lxIPFreebind    = 15
	lxIPTransparent = 19

	unprivPortDefault = 1024
	localPortLow      = 32768 // ip_local_port_range's low end, which ip_unprivileged_port_start may not pass
)

// unprivPort is network namespace id's ip_unprivileged_port_start: binding
// a port below it needs CAP_NET_BIND_SERVICE over the namespace.
func (fs *dfs) unprivPort(id int32) int {
	fs.netRefMu.Lock()
	defer fs.netRefMu.Unlock()
	if v, ok := fs.netPorts[id]; ok {
		return v
	}
	return unprivPortDefault
}

// setUnprivPort sets network namespace id's ip_unprivileged_port_start, if
// the namespace is still live.
func (fs *dfs) setUnprivPort(id int32, v int) {
	fs.netRefMu.Lock()
	defer fs.netRefMu.Unlock()
	if id != 0 && fs.netRefs[id] <= 0 {
		return
	}
	if fs.netPorts == nil {
		fs.netPorts = map[int32]int{}
	}
	fs.netPorts[id] = v
}

// netOwned makes n, a file or directory under /proc/sys/net, owned by root
// of the user namespace that made network namespace netns, global root's
// where that maps none (net_ctl_set_ownership).
func (g *dguest) netOwned(netns int32, n *pnode) *pnode {
	fs := g.dfs
	n.attr = func() (uint32, uint32, uint32) {
		owner := fs.netnsOwner(netns)
		fs.mu.Lock()
		defer fs.mu.Unlock()
		uid, _ := owner.kid(0, false)
		gid, _ := owner.kid(0, true)
		return uid, gid, n.perm
	}
	return n
}

// netSysctl makes n a sysctl file of network namespace netns: owned as
// netOwned, and written by the global root or one holding CAP_NET_ADMIN over
// the namespace, refused EACCES at open and EPERM at write
// (net_ctl_permissions).
func (g *dguest) netSysctl(netns int32, n *pnode) *pnode {
	fs := g.dfs
	may := func(w *dguest) bool {
		fs.mu.Lock()
		root := w.cred.euid == 0
		fs.mu.Unlock()
		return root || w.netCapable(netns, capNetAdmin)
	}
	g.netOwned(netns, n)
	n.mayOpen = func(o *dguest, write bool) lxErrno {
		if write && !may(o) {
			return lxEACCES
		}
		return 0
	}
	put := n.put
	n.put = func(w *dguest, by *opener, b []byte) lxErrno {
		if !may(w) {
			return lxEPERM
		}
		if put == nil {
			return 0
		}
		return put(w, by, b)
	}
	return n
}

// unprivPortFile is /proc/sys/net/ipv4/ip_unprivileged_port_start of network
// namespace netns: a port, none above ip_local_port_range's low end
// (ipv4_privileged_ports).
func unprivPortFile(netns int32) *pnode {
	return &pnode{kind: pFile, perm: 0o644, write: true,
		gen: func(r *dguest) []byte { return []byte(strconv.Itoa(r.dfs.unprivPort(netns)) + "\n") },
		put: func(w *dguest, _ *opener, b []byte) lxErrno {
			f := strings.Fields(string(b))
			if len(f) == 0 {
				return lxEINVAL
			}
			v, err := strconv.Atoi(f[0])
			if err != nil || v < 0 || v > localPortLow {
				return lxEINVAL
			}
			w.dfs.setUnprivPort(netns, v)
			return 0
		}}
}

// disableIPv6File is /proc/sys/net/ipv6/conf/<dev>/disable_ipv6 of network
// namespace netns: all's, default's or a modelled link's, set as
// addrconf_disable_ipv6 sets it; another interface's reads 0 and takes a
// write without effect.
func disableIPv6File(netns int32, dev string) *pnode {
	return &pnode{kind: pFile, perm: 0o644, write: true,
		gen: func(r *dguest) []byte {
			n := r.netState()
			n.mu.Lock()
			defer n.mu.Unlock()
			m, v := n.linkModel(netns), 0
			switch l := m.byName(dev); {
			case dev == "all":
				v = m.v6all
			case dev == "default":
				v = m.v6dflt
			case l != nil:
				v = l.v6off
			}
			return []byte(strconv.Itoa(v) + "\n")
		},
		put: func(w *dguest, _ *opener, b []byte) lxErrno {
			f := strings.Fields(string(b))
			if len(f) == 0 {
				return lxEINVAL
			}
			v, err := strconv.ParseInt(f[0], 10, 32)
			if err != nil {
				return lxEINVAL
			}
			n := w.netState()
			n.mu.Lock()
			defer n.mu.Unlock()
			m := n.linkModel(netns)
			switch l := m.byName(dev); {
			case dev == "all":
				m.v6all, m.v6dflt = int(v), int(v)
				for _, l := range m.links {
					n.setV6Off(m, l, int(v))
				}
			case dev == "default":
				m.v6dflt = int(v)
			case l != nil:
				n.setV6Off(m, l, int(v))
			}
			return 0
		}}
}

// acceptDadFile is net/ipv6/conf/<dev>/accept_dad of netns: whether an
// address added to the link goes through duplicate address detection
// (startDad). all's starts 0 and default's 1, which a new link takes.
func acceptDadFile(netns int32, dev string) *pnode {
	return &pnode{kind: pFile, perm: 0o644, write: true,
		gen: func(r *dguest) []byte {
			n := r.netState()
			n.mu.Lock()
			defer n.mu.Unlock()
			m := n.linkModel(netns)
			v := m.dadDflt // a host interface's, which laboon does not model
			switch l := m.byName(dev); {
			case dev == "all":
				v = m.dadAll
			case l != nil:
				v = l.acceptDad
			}
			return []byte(strconv.Itoa(v) + "\n")
		},
		put: func(w *dguest, _ *opener, b []byte) lxErrno {
			f := strings.Fields(string(b))
			if len(f) == 0 {
				return lxEINVAL
			}
			v, err := strconv.ParseInt(f[0], 10, 32)
			if err != nil {
				return lxEINVAL
			}
			n := w.netState()
			n.mu.Lock()
			defer n.mu.Unlock()
			m := n.linkModel(netns)
			switch l := m.byName(dev); {
			case dev == "all":
				m.dadAll = int(v)
			case dev == "default":
				m.dadDflt = int(v)
			case l != nil:
				l.acceptDad = int(v)
			}
			return 0
		}}
}

// mayBindPort refuses a bind of an INET socket of network namespace netns to
// the address raw as Linux's inet_bind and inet6_bind: an IPv4 address, or an
// IPv6 socket's v4-mapped one, the namespace does not have, or an IPv6
// unicast address none of its links holds, is EADDRNOTAVAIL unless nonlocal
// (IP_FREEBIND or IP_TRANSPARENT), and a port below the
// namespace's ip_unprivileged_port_start without CAP_NET_BIND_SERVICE over
// it is EACCES, which IPv4 checks after the address and IPv6 before. The host
// namespace's addresses are the host's to check but for a privileged port.
// An address of the wrong length or family (but AF_UNSPEC of INADDR_ANY,
// which IPv4 takes as AF_INET) is left to the bind to refuse.
func (g *dguest) mayBindPort(netns int32, family int, raw []byte, nonlocal bool) lxErrno {
	want := 16
	if family == lxAFInet6 {
		want = 24
	}
	if len(raw) < want {
		return 0
	}
	if f := saFamily(raw); f != family && (family != lxAFInet || f != 0 || le32(raw[4:]) != 0) {
		return 0
	}
	port := int(raw[2])<<8 | int(raw[3])
	priv := port != 0 && port < g.dfs.unprivPort(netns) && !g.netCapable(netns, capNetBindService)
	if priv && family == lxAFInet6 {
		return lxEACCES
	}
	a := netip.AddrFrom4([4]byte(raw[4:8]))
	if family == lxAFInet6 {
		a = netip.AddrFrom16([16]byte(raw[8:24]))
	}
	switch {
	case a.Is4In6() || a.Is4():
		if !nonlocal && (priv || netns != 0) && !g.localAddr4(netns, a.Unmap()) {
			return lxEADDRNOTAVAIL
		}
	case !nonlocal && netns != 0 && !a.IsUnspecified() && !a.IsMulticast() && !g.holds6(netns, a):
		return lxEADDRNOTAVAIL
	}
	if priv {
		return lxEACCES
	}
	return 0
}

// localAddr4 is whether IPv4 address a may be bound in network namespace
// netns without IP_FREEBIND, as inet_addr_valid_or_nonlocal with
// __inet_dev_addr_type: an address in 0/8, a broadcast or multicast one, one
// local or broadcast by the namespace's local table, or any while it has no
// local table, as a new namespace has none until lo comes up or it is given
// an IPv4 address; in the host namespace also a loopback address or one of
// the host's interfaces.
func (g *dguest) localAddr4(netns int32, a netip.Addr) bool {
	b := a.As4()
	if b[0] == 0 || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || a.IsMulticast() || netns == 0 && a.IsLoopback() {
		return true
	}
	n := g.netState()
	n.mu.Lock()
	m := n.linkModel(netns)
	ok := m.addrType4(beIP(b[:])) != rtnUnicast || netns != 0 && !m.local
	n.mu.Unlock()
	if ok || netns != 0 {
		return ok
	}
	for _, ifc := range g.guestIfaces() {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, ad := range addrs {
			if ipn, ok := ad.(*net.IPNet); ok && ipn.IP.Equal(a.AsSlice()) {
				return true
			}
		}
	}
	return false
}

// holds6 is whether a link of network namespace netns holds IPv6 address a
// (ipv6_chk_addr).
func (g *dguest) holds6(netns int32, a netip.Addr) bool {
	n := g.netState()
	n.mu.Lock()
	defer n.mu.Unlock()
	k := addrKey(lxAFInet6, a.AsSlice())
	for _, l := range n.linkModel(netns).links {
		if l.has[k] > 0 {
			return true
		}
	}
	return false
}

// mayRawSocket refuses a socket of family, base type typ and protocol proto
// that needs CAP_NET_RAW over the caller's network namespace without it: a
// packet socket (packet_create) and a raw INET socket, whose protocol 0 is
// EPROTONOSUPPORT first (inet_create, inet6_create).
func (g *dguest) mayRawSocket(family, typ, proto int) lxErrno {
	switch {
	case family == lxAFPacket:
	case (family == lxAFInet || family == lxAFInet6) && typ == lxSockRaw:
		if proto == 0 {
			return lxEPROTONOSUPPORT
		}
	default:
		return 0
	}
	if !g.netCapable(g.netns(), capNetRaw) {
		return lxEPERM
	}
	return 0
}

// maySetsockopt refuses setting option {level, name} to v on a socket of
// network namespace netns without the capability Linux's sk_setsockopt and
// do_ip_setsockopt need: CAP_NET_RAW or CAP_NET_ADMIN over the namespace for
// SO_MARK, an SO_PRIORITY outside 0-6 and IP_TRANSPARENT on, CAP_NET_ADMIN in
// the initial user namespace for SO_SNDBUFFORCE, SO_RCVBUFFORCE and SO_DEBUG
// on, the last EACCES.
func (g *dguest) maySetsockopt(netns int32, level, name int, v int32) lxErrno {
	const (
		soDebug       = 1
		soPriority    = 12
		soSndbufforce = 32
		soRcvbufforce = 33
		soMark        = 36
	)
	switch {
	case level == lxSolSocket && name == soMark,
		level == lxSolSocket && name == soPriority && (v < 0 || v > 6),
		level == lxSolIP && name == lxIPTransparent && v != 0:
		if !g.netCapable(netns, capNetRaw, capNetAdmin) {
			return lxEPERM
		}
	case level == lxSolSocket && (name == soSndbufforce || name == soRcvbufforce):
		if !g.initCapable(capNetAdmin) {
			return lxEPERM
		}
	case level == lxSolSocket && name == soDebug && v != 0:
		if !g.initCapable(capNetAdmin) {
			return lxEACCES
		}
	}
	return 0
}

// nsHold is a socket's hold on the namespace it was made in.
type nsHold struct {
	fs *dfs
	id int32
}

func (h *nsHold) set(fs *dfs, id int32) {
	fs.netHold(id)
	h.drop()
	h.fs, h.id = fs, id
}

// hold makes h a hold on id, if that namespace is still live.
func (h *nsHold) hold(fs *dfs, id int32) bool {
	if !fs.netHoldLive(id) {
		return false
	}
	h.drop()
	h.fs, h.id = fs, id
	return true
}

func (h *nsHold) drop() {
	if h.fs != nil {
		h.fs.netRelease(h.id)
		h.fs = nil
	}
}

// dropNetns forgets everything namespace id held; the caller holds n.mu.
func (n *dnet) dropNetns(id int32) {
	if m := n.nets[id]; m != nil {
		for _, l := range m.links {
			nlRefund(m.used, linkCost(l))
		}
		nlRefund(m.used, nlRouteCost*len(m.routes))
		delete(n.nets, id)
	}
	if s := n.nftns[id]; s != nil {
		for _, t := range s.tables {
			s.refund(tableCost(t))
		}
		delete(n.nftns, id)
	}
	for ip, ns := range n.ipNetns {
		if ns == id {
			delete(n.ipNetns, ip)
		}
	}
	// A veth pair ends with either of its namespaces, as Linux destroys both
	// ends of a pair whose namespace goes.
	for oid, om := range n.nets {
		kept := om.links[:0]
		for _, l := range om.links {
			if l.kind == "veth" && l.peerNs == id {
				nlRefund(om.used, linkCost(l))
				continue
			}
			kept = append(kept, l)
		}
		if len(kept) != len(om.links) {
			clear(om.links[len(kept):])
			om.links = kept
			if oid != 0 {
				n.syncIPNetns(oid, om)
			}
		}
	}
	n.dropPubs(id)
}
