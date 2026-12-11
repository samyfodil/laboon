//go:build darwin || linux || windows

package sandbox

import (
	"crypto/rand"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Per-network-namespace interface/address/route model: the control plane of
// laboon's network layer. A non-host netns (one a guest entered with unshare or
// clone CLONE_NEWNET) owns its own network configuration -- the guest brings
// interfaces up, assigns addresses and adds routes with routing netlink, and
// getifaddrs / `ip addr` / `ip route` / RTM_GET* must then report exactly what
// it set. laboon models that state here rather than acknowledging the mutations
// and reporting the host; the old ack-and-fake left a container unable to see
// the very interface and address it had just configured.
//
// The host netns (id 0) still reports the real host interfaces; only an
// unshared netns is modelled. The data plane (vnet) moves the packets and shares
// the netns id as its key.

// netAddr is one address on an interface. An IPv4 address also has the
// fields of Linux's in_ifaddr: the address at the other end of a
// point-to-point link, its broadcast address, label, scope, and whether it is
// secondary, in the subnet of an earlier address.
type netAddr struct {
	family int // lxAFInet / lxAFInet6
	ip     []byte
	prefix uint8
	peer   []byte // nil: ip
	brd    []byte // nil: none
	label  string // "": the interface's name
	scope  uint8
	sec    bool
	lpfx   bool   // a loopback's primary whose prefix is a local route (fib_add_ifaddr)
	seq    uint64 // when it was added (netModel.seq)
	flags  uint32 // the IFA_F_* flags it was given (ifaKept)
	born   time.Time
	// An IPv6 address is tentative while duplicate address detection runs:
	// until dadEnd, or while dadWait, until its link is ready to start it.
	dadWait bool
	dadEnd  time.Time
}

const (
	ifaFSecondary     = 0x01
	ifaFNodad         = 0x02
	ifaFOptimistic    = 0x04
	ifaFHomeaddress   = 0x10
	ifaFTentative     = 0x40
	ifaFPermanent     = 0x80
	ifaFManagetemp    = 0x100
	ifaFNoprefixroute = 0x200
	ifaFMcautojoin    = 0x400

	// ifaKept6 is what inet6_rtm_newaddr keeps of the flags asked for.
	ifaKept6 = ifaFNodad | ifaFHomeaddress | ifaFManagetemp | ifaFNoprefixroute | ifaFMcautojoin
)

// tentative is whether IPv6 address a is still under duplicate address
// detection at now.
func (a *netAddr) tentative(now time.Time) bool {
	return a.dadWait || now.Before(a.dadEnd)
}

// ifaFlags is the flags a dump reports of a at now.
func (a *netAddr) ifaFlags(now time.Time) uint32 {
	f := a.flags | ifaFPermanent
	if a.sec {
		f |= ifaFSecondary
	}
	if a.family == lxAFInet6 && a.tentative(now) {
		f |= ifaFTentative
	}
	return f
}

// startDad begins duplicate address detection of IPv6 address a on link l of
// m, as addrconf_dad_begin: none on a loopback or NOARP link, with IFA_F_NODAD,
// or with accept_dad off for the link and all links (it is not tentative);
// none until l is ready (it stays tentative); else it takes a random delay of
// up to rtr_solicit_delay (1s) and then dad_transmits (1) solicitations
// retrans_time (1s) apart.
func (m *netModel) startDad(l *netLink, a *netAddr) {
	a.dadWait, a.dadEnd = false, time.Time{}
	if l.loop || l.flags&lxIffNoarp != 0 || a.flags&ifaFNodad != 0 || m.dadAll < 1 && l.acceptDad < 1 {
		return
	}
	if !l.ready {
		a.dadWait = true
		return
	}
	var r [2]byte
	rand.Read(r[:])
	delay := time.Duration(int(r[0])<<8|int(r[1])) * time.Second / 65536
	a.dadEnd = time.Now().Add(delay + time.Second)
}

// addr4 is IPv4 address a's ifa_address: its peer's, else its own.
func (a *netAddr) addr4() uint32 {
	if a.peer != nil {
		return beIP(a.peer)
	}
	return beIP(a.ip)
}

// beBytes is beIP's inverse.
func beBytes(v uint32) []byte { return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)} }

// netLink is one interface in a netns.
type netLink struct {
	index     int32
	name      string
	kind      string // "" (device), "veth", "bridge", "dummy", "tun", "tap"
	flags     uint32 // dev->flags: IFF_*, RUNNING and LOWER_UP derived (devFlags)
	mtu       uint32
	txqlen    uint32
	hw        [6]byte
	master    int32 // IFLA_MASTER: the bridge this link is enslaved to (0 = none)
	peer      int32 // IFLA_LINK: the peer interface index (a veth's other end)
	peerNs    int32 // a veth pair's end: the namespace its other end is in
	loop      bool  // loopback
	addrs     []netAddr
	has       map[string]int // how many of addrs hold each addrKey
	host      bool           // a snapshot of a real host interface, flags as the host reports them
	ready     bool           // addrconf configured it since it came up (IF_READY)
	v6off     int            // its disable_ipv6
	acceptDad int            // its accept_dad
	upSeq     uint64         // when it last came up (netModel.seq)
	llSeq     uint64         // when addrconf gave it fe80::/64 (ready)
	mSeq      uint64         // when it gained IPv6's multicast route, 0 for none (addrconf_add_mroute)
}

func addrKey(family int, ip []byte) string { return string(rune(family)) + string(ip) }

// netRoute is one route. A nil dst is the default route.
type netRoute struct {
	family   int
	dstLen   uint8
	dst      []byte
	gateway  []byte
	oif      int32
	table    uint32
	priority uint32
	scope    uint8
	proto    uint8
	rtype    uint8
	prefsrc  []byte
	seq      uint64 // when it was added (netModel.seq)
}

// netModel is one netns's interfaces and routes.
type netModel struct {
	links   []*netLink
	routes  []netRoute
	nextIdx int32
	used    *int   // the run's netlink model bytes (nlBudget)
	v6all   int    // conf/all/disable_ipv6
	v6dflt  int    // conf/default/disable_ipv6, a new link's
	dadAll  int    // conf/all/accept_dad
	dadDflt int    // conf/default/accept_dad, a new link's
	local   bool   // its IPv4 local table exists (fib_new_table): it was given an IPv4 address or local route
	seq     uint64 // counts changes, so routes that share a prefix keep the order they were added in
}

// A run's netlink models (interfaces, addresses and routes, and the nftables
// rulesets) together hold at most nlBudget bytes, so a guest cannot grow the
// supervisor's memory, or the per-packet work, without bound.
const (
	nlBudget    = 64 << 20
	nlLinkCost  = 256
	nlAddrCost  = 64
	nlRouteCost = 128
	ifNameMax   = 15 // IFNAMSIZ less its NUL
)

func nlCharge(used *int, n int) bool {
	if used == nil {
		return true
	}
	if *used+n > nlBudget {
		return false
	}
	*used += n
	return true
}

func nlRefund(used *int, n int) {
	if used != nil {
		*used -= n
	}
}

// linkCost is what link l holds of the budget; a namespace's own loopback is
// part of the namespace.
func linkCost(l *netLink) int {
	n := nlAddrCost * len(l.addrs)
	if !l.loop {
		n += nlLinkCost
	}
	return n
}

// ipLen is the address length of family, 0 for an unknown one.
func ipLen(family int) int {
	switch family {
	case lxAFInet:
		return 4
	case lxAFInet6:
		return 16
	}
	return 0
}

// seedNetns returns a fresh netns's model: a single loopback interface, DOWN and
// address-less, exactly as the kernel presents a newly unshared netns.
func seedNetns() *netModel {
	return &netModel{
		links:   []*netLink{{index: 1, name: "lo", loop: true, mtu: 65536, flags: lxIffLoopback, txqlen: 1000, acceptDad: 1}},
		nextIdx: 2,
		dadDflt: 1,
	}
}

// virtBase is the first index given to a link created in the host netns (id 0).
// Host interfaces keep their real, small indices and are reported live; a link a
// guest creates there (a runtime's bridge) is an overlay on top, indexed high so
// it can never collide with a real one.
const virtBase = 1 << 20

// linkModel returns netns id's model, creating it on first use. A non-host netns
// is seeded with lo (down), as the kernel presents a fresh namespace; the host
// netns (id 0) starts empty -- its real interfaces are reported live and only
// the guest's own additions live in the model. Caller holds n.mu.
func (n *dnet) linkModel(id int32) *netModel {
	if n.nets == nil {
		n.nets = map[int32]*netModel{}
	}
	m := n.nets[id]
	if m == nil {
		if id == 0 {
			m = &netModel{nextIdx: virtBase, dadDflt: 1}
		} else {
			m = seedNetns()
		}
		m.used = &n.nlUsed
		n.nets[id] = m
	}
	return m
}

// byIndexOrName finds a link by index (preferred) or name.
func (m *netModel) byIndexOrName(idx int32, name string) *netLink {
	if idx != 0 {
		return m.byIndex(idx)
	}
	if name != "" {
		return m.byName(name)
	}
	return nil
}

// owns reports whether a mutating message targets a link the model holds (used
// only for the host netns, where a mutation of a real host interface is instead
// acknowledged without touching the host). A typed create (a bridge or veth, by
// IFLA_INFO_KIND) is taken as the model's; everything else is the model's only
// if the target link already exists in it.
func (m *netModel) owns(typ uint16, body []byte) bool {
	switch typ {
	case rtmNewlink, rtmSetlink:
		if len(body) < 16 {
			return false
		}
		at := parseNlAttrs(body[16:])
		if m.byIndexOrName(int32(le32(body[4:])), cstr(at[iflaIfname])) != nil {
			return true
		}
		if typ == rtmNewlink {
			if li := at[iflaLinkinfo]; li != nil && cstr(parseNlAttrs(li)[iflaInfoKind]) != "" {
				return true
			}
		}
		return false
	case rtmDellink:
		return len(body) >= 16 && m.byIndex(int32(le32(body[4:]))) != nil
	case rtmNewaddr, rtmDeladdr:
		return len(body) >= 8 && m.byIndex(int32(le32(body[4:]))) != nil
	}
	return false // routes in the host netns are not modelled
}

func (m *netModel) byIndex(i int32) *netLink {
	for _, l := range m.links {
		if l.index == i {
			return l
		}
	}
	return nil
}

func (m *netModel) byName(name string) *netLink {
	for _, l := range m.links {
		if l.name == name {
			return l
		}
	}
	return nil
}

// addAddr adds address a to link l. An IPv6 address needs the link's IPv6
// (EINVAL below its minimum MTU, EACCES with disable_ipv6), is EADDRNOTAVAIL
// if l takes it not (takes6) and EEXIST if l holds it; it goes before the first of l's of no wider source scope, as
// ipv6_link_dev_addr keeps them. An IPv4 address of 0.0.0.0 is dropped;
// another is placed as __inet_insert_ifa places it: EEXIST if l holds it
// with a's mask in its subnet, secondary, last, in the subnet of one l holds
// (EINVAL if their scopes differ), else after the last primary of no
// narrower scope.
func (m *netModel) addAddr(l *netLink, a netAddr) lxErrno {
	k := addrKey(a.family, a.ip)
	pos := len(l.addrs)
	switch a.family {
	case lxAFInet6:
		switch {
		case !l.loop && l.mtu < ipv6MinMTU:
			return lxEINVAL
		case l.v6off != 0:
			return lxEACCES
		case !l.takes6(a.ip):
			return lxEADDRNOTAVAIL
		case l.has[k] > 0:
			return lxEEXIST
		}
		sc := srcScope6(a.ip)
		for i := range l.addrs {
			if b := &l.addrs[i]; b.family == lxAFInet6 && sc >= srcScope6(b.ip) {
				pos = i
				break
			}
		}
	case lxAFInet:
		if beIP(a.ip) == 0 {
			return 0
		}
		mask, last := prefixMask(a.prefix), -1
		for i := range l.addrs {
			b := &l.addrs[i]
			if b.family != lxAFInet {
				continue
			}
			if !b.sec && a.scope <= b.scope {
				last = i
			}
			if prefixMask(b.prefix) == mask && (b.addr4()^a.addr4())&mask == 0 {
				if beIP(b.ip) == beIP(a.ip) {
					return lxEEXIST
				}
				if b.scope != a.scope {
					return lxEINVAL
				}
				a.sec = true
			}
		}
		if !a.sec {
			pos = last + 1
			a.lpfx = l.loop && l.flags&lxIffUp != 0
		}
	}
	if !nlCharge(m.used, nlAddrCost) {
		return lxENOMEM
	}
	if l.has == nil {
		l.has = map[string]int{}
	}
	m.local = m.local || a.family == lxAFInet
	m.seq++
	a.seq, a.born = m.seq, time.Now()
	if a.family == lxAFInet6 && !l.loop && l.mSeq == 0 {
		l.mSeq = m.seq // inet6_addr_add's addrconf_add_dev
	}
	if a.family == lxAFInet6 {
		m.startDad(l, &a)
	}
	l.has[k]++
	a.ip = append([]byte(nil), a.ip...)
	l.addrs = append(l.addrs[:pos], append([]netAddr{a}, l.addrs[pos:]...)...)
	return 0
}

// takes6 is whether l may be given IPv6 address ip, as ipv6_add_addr: not
// ::, a multicast address, or ::1 but on a loopback.
func (l *netLink) takes6(ip []byte) bool {
	return string(ip) != string(net.IPv6unspecified) && ip[0] != 0xff && (l.loop || string(ip) != string(net.IPv6loopback))
}

// srcScope6 is IPv6 address ip's ipv6_addr_src_scope: a multicast
// address's own, 2 for link-local and ::1, 5 for site-local, else global's
// 0xe.
func srcScope6(ip []byte) int {
	switch {
	case ip[0]&0xe0 != 0 && ip[0]&0xe0 != 0xe0:
	case ip[0] == 0xff:
		return int(ip[1] & 0xf)
	case ip[0] == 0xfe && ip[1]&0xc0 == 0x80, string(ip) == string(net.IPv6loopback):
		return 2
	case ip[0] == 0xfe && ip[1]&0xc0 == 0xc0:
		return 5
	}
	return 0xe
}

// scope6 is the scope Linux reports of IPv6 address ip (rt_scope of
// ipv6_addr_scope).
func scope6(ip []byte) uint8 {
	switch {
	case string(ip) == string(net.IPv6loopback):
		return rtScopeHost
	case ip[0] == 0xfe && ip[1]&0xc0 == 0x80:
		return rtScopeLink
	case ip[0] == 0xfe && ip[1]&0xc0 == 0xc0:
		return rtScopeSite
	}
	return rtScopeUniv
}

// loopRoute is how a socket of namespace netns reaches ip, ::1 when v6, else
// an IPv4 address in 127/8 or, sending a datagram, 0.0.0.0, which Linux
// sends out lo without a route lookup: EADDRNOTAVAIL for ::1 while no link
// holds it, ENETUNREACH for an address in 127/8 its local table holds not
// (a new namespace's, until lo comes up); drop while lo is down, which drops
// what goes out of it. The run's own namespace's lo is the host's, up.
func (n *dnet) loopRoute(netns int32, ip uint32, v6 bool) (drop bool, e lxErrno) {
	if netns == 0 {
		return false, 0
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.linkModel(netns).loopRoute(ip, v6)
}

// loopRoute is dnet.loopRoute in m's namespace, not the run's own.
func (m *netModel) loopRoute(ip uint32, v6 bool) (drop bool, e lxErrno) {
	switch {
	case v6:
		held := false
		for _, l := range m.links {
			held = held || l.has[addrKey(lxAFInet6, net.IPv6loopback)] > 0
		}
		if !held {
			return false, lxEADDRNOTAVAIL
		}
	case ip != 0 && m.addrType4(ip) != rtnLocal:
		return false, lxENETUNREACH
	}
	for _, l := range m.links {
		if l.loop {
			return l.flags&lxIffUp == 0, 0
		}
	}
	return true, 0
}

// unhas drops one count of address a from l.has.
func (l *netLink) unhas(a *netAddr) {
	k := addrKey(a.family, a.ip)
	if l.has[k]--; l.has[k] <= 0 {
		delete(l.has, k)
	}
}

// find is the index of the address of l that a RTM_NEWADDR of a updates, -1
// for none: for IPv6 the same address (ipv6_get_ifaddr), for IPv4 the same
// local address with the same mask in its subnet (find_matching_ifa).
func (l *netLink) find(a *netAddr) int {
	if l.has[addrKey(a.family, a.ip)] == 0 {
		return -1
	}
	for i := range l.addrs {
		b := &l.addrs[i]
		if b.family != a.family || string(b.ip) != string(a.ip) {
			continue
		}
		if a.family == lxAFInet6 || b.prefix == a.prefix && (b.addr4()^a.addr4())&prefixMask(a.prefix) == 0 {
			return i
		}
	}
	return -1
}

// delAddr removes l.addrs[i] and, for an IPv4 primary, the secondaries of
// its subnet, as __inet_del_ifa without promote_secondaries.
func (m *netModel) delAddr(l *netLink, i int) {
	a := l.addrs[i]
	mask := prefixMask(a.prefix)
	kept := l.addrs[:0]
	for j, b := range l.addrs {
		if j == i || j > i && a.family == lxAFInet && !a.sec && b.family == lxAFInet && b.sec &&
			prefixMask(b.prefix) == mask && (b.addr4()^a.addr4())&mask == 0 {
			l.unhas(&b)
			nlRefund(m.used, nlAddrCost)
			continue
		}
		kept = append(kept, b)
	}
	clear(l.addrs[len(kept):])
	l.addrs = kept
}

// dropFamily removes every address of family from l, and with IPv6's its
// routes (addrconf_ifdown).
func (m *netModel) dropFamily(l *netLink, family int) {
	if family == lxAFInet6 {
		l.mSeq = 0
	}
	for i := len(l.addrs) - 1; i >= 0; i-- {
		if l.addrs[i].family == family {
			l.unhas(&l.addrs[i])
			nlRefund(m.used, nlAddrCost)
			l.addrs = append(l.addrs[:i], l.addrs[i+1:]...)
		}
	}
}

// label is IPv4 address a's label on l.
func (l *netLink) label(a *netAddr) string {
	if a.label != "" {
		return a.label
	}
	return l.name
}

// rename names l name and relabels its IPv4 addresses as
// inetdev_changename: the first takes the name, each other keeps its alias
// suffix, or is given ":<n>" for the nth address.
func (l *netLink) rename(name string) {
	named := 0
	for i := range l.addrs {
		a := &l.addrs[i]
		if a.family != lxAFInet {
			continue
		}
		old := l.label(a)
		a.label = ""
		if named++; named == 1 {
			continue
		}
		dot := ":" + strconv.Itoa(named)
		if k := strings.IndexByte(old, ':'); k >= 0 {
			dot = old[k:]
		}
		if len(dot)+len(name) <= ifNameMax {
			a.label = name + dot
		} else {
			a.label = name[:ifNameMax-len(dot)] + dot
		}
	}
	l.name = name
}

const (
	lxIffDebug      = 0x4
	lxIffNotrailers = 0x20
	lxIffNoarp      = 0x80
	lxIffPromisc    = 0x100
	lxIffAllmulti   = 0x200
	lxIffPortsel    = 0x2000
	lxIffAutomedia  = 0x4000
	lxIffDynamic    = 0x8000
	lxIffLowerUp    = 0x10000
	lxIffDormant    = 0x20000

	// iffChangeable is what dev_change_flags takes from its caller; the rest
	// of dev->flags is the device's own.
	iffChangeable = lxIffUp | lxIffDebug | lxIffNotrailers | lxIffNoarp | lxIffPromisc | lxIffAllmulti |
		lxIffMulticast | lxIffPortsel | lxIffAutomedia | lxIffDynamic

	ipv4MinMTU = 68
	ipv6MinMTU = 1280
)

// newLink makes a link of kind with m's next index, not yet added to m,
// with the flags, MTU, queue length, disable_ipv6 and hardware address a new
// device of that kind has: an Ethernet one a random one (eth_hw_addr_random).
func (m *netModel) newLink(name, kind string) *netLink {
	l := &netLink{index: m.nextIdx, name: name, kind: kind, mtu: 1500, txqlen: 1000, flags: lxIffBroadcast | lxIffMulticast, v6off: m.v6dflt, acceptDad: m.dadDflt}
	m.nextIdx++
	switch kind {
	case "dummy":
		l.flags = lxIffBroadcast | lxIffNoarp
	case "tun":
		l.flags, l.txqlen = lxIffP2P|lxIffNoarp|lxIffMulticast, 500
	}
	if l.arphrd() == 1 {
		rand.Read(l.hw[:])
		l.hw[0] = l.hw[0]&^1 | 2
	}
	return l
}

// arphrd is l's device type, ARPHRD_*.
func (l *netLink) arphrd() uint16 {
	switch {
	case l.loop:
		return 772 // ARPHRD_LOOPBACK
	case l.kind == "tun":
		return 0xfffe // ARPHRD_NONE
	}
	return 1 // ARPHRD_ETHER
}

// carrier is whether up link l has carrier: a veth while its peer is up, a
// bridge while a port of it has carrier, anything else while it is up.
func (n *dnet) carrier(m *netModel, l *netLink) bool {
	if l.flags&lxIffUp == 0 {
		return false
	}
	switch l.kind {
	case "veth":
		pm := n.nets[l.peerNs]
		if pm == nil {
			return false
		}
		p := pm.byIndex(l.peer)
		return p != nil && p.flags&lxIffUp != 0
	case "bridge":
		for _, p := range m.links {
			if p.master == l.index && p.kind != "bridge" && n.carrier(m, p) {
				return true
			}
		}
		return false
	}
	return true
}

// devFlags is what Linux reports of l's flags, as dev_get_flags: an up link
// with carrier is RUNNING and LOWER_UP.
func (n *dnet) devFlags(m *netModel, l *netLink) uint32 {
	if l.host {
		return l.flags
	}
	f := l.flags &^ (lxIffRunning | lxIffLowerUp | lxIffDormant)
	if n.carrier(m, l) {
		f |= lxIffRunning | lxIffLowerUp
	}
	return f
}

// changeFlags sets l's flags as dev_change_flags: its own flags stay. Brought
// up, a loopback's primary IPv4 prefixes become local routes and it gains
// 127.0.0.1/8 (its IPv6 is addrconf's); taken down, a link loses its IPv6
// addresses.
func (m *netModel) changeFlags(l *netLink, flags uint32) lxErrno {
	was := l.flags
	l.flags = l.flags&^iffChangeable | flags&iffChangeable
	if was&lxIffUp == 0 && l.flags&lxIffUp != 0 {
		m.seq++
		l.upSeq = m.seq
	}
	switch {
	case was&lxIffUp == 0 && l.flags&lxIffUp != 0 && l.loop:
		for i := range l.addrs {
			if a := &l.addrs[i]; a.family == lxAFInet && !a.sec {
				a.lpfx = true
			}
		}
		if e := m.addAddr(l, netAddr{family: lxAFInet, ip: []byte{127, 0, 0, 1}, prefix: 8, scope: rtScopeHost}); e != 0 && e != lxEEXIST {
			return e
		}
	case was&lxIffUp != 0 && l.flags&lxIffUp == 0:
		m.dropFamily(l, lxAFInet6)
		m.flushRoutes(l.index, false)
		l.ready = false
	}
	return 0
}

// flushRoutes drops the routes through link oif, as fib_sync_down_dev and
// fib6_ifdown do as it goes down or, gone, away: its nexthops die, and the
// routes with no other go. Going down spares an IPv4 host-scope route, whose
// nexthop has no scope to lose (fib_disable_ip without force).
func (m *netModel) flushRoutes(oif int32, gone bool) {
	m.routes = slices.DeleteFunc(m.routes, func(r netRoute) bool {
		if r.oif == oif && (gone || !r.hostNh()) {
			nlRefund(m.used, nlRouteCost)
			return true
		}
		return false
	})
}

// hostNh is whether route r's nexthop is one a link's carrier or state does
// not touch: an IPv4 host-scope route's (RT_SCOPE_NOWHERE), an IPv6 local
// route's (RTF_LOCAL).
func (r *netRoute) hostNh() bool {
	if r.family == lxAFInet {
		return r.scope == rtScopeHost
	}
	return r.rtype == rtnLocal
}

// nhFlags is the rtm_flags a dump gives route r of m: RTNH_F_LINKDOWN while
// its link has no carrier, but on a host nexthop (hostNh).
func (n *dnet) nhFlags(m *netModel, r *netRoute) uint32 {
	const rtnhFLinkdown = 0x10
	if r.hostNh() || r.oif == 0 {
		return 0
	}
	if l := m.byIndex(r.oif); l != nil && !l.host && !n.carrier(m, l) {
		return rtnhFLinkdown
	}
	return 0
}

// addrconf configures IPv6 on link l once it is up with carrier, as
// addrconf_notify's NETDEV_UP and NETDEV_CHANGE do once per up: a loopback
// gains ::1 (init_loopback), another link the link-local address
// addrconf_addr_gen makes, EUI-64 from its MAC, or a random interface
// identifier on a link without one (ARPHRD_NONE). A link with disable_ipv6,
// or without IPv6 for an MTU below 1280, gains none. n.mu held.
func (n *dnet) addrconf(m *netModel, l *netLink) {
	if l.ready || l.host || l.flags&lxIffUp == 0 || l.v6off != 0 || !l.loop && l.mtu < ipv6MinMTU || !n.carrier(m, l) {
		return
	}
	l.ready = true
	for i := range l.addrs {
		if a := &l.addrs[i]; a.dadWait {
			m.startDad(l, a) // addrconf_dad_run
		}
	}
	m.seq++
	l.llSeq = m.seq
	if !l.loop && l.mSeq == 0 {
		l.mSeq = m.seq
	}
	a := netAddr{family: lxAFInet6, ip: make([]byte, 16), prefix: 64}
	switch {
	case l.loop:
		a.ip, a.prefix = net.IPv6loopback, 128
	case l.arphrd() == 0xfffe:
		a.ip[0], a.ip[1] = 0xfe, 0x80
		rand.Read(a.ip[8:])
	default:
		a.ip[0], a.ip[1] = 0xfe, 0x80
		copy(a.ip[8:11], l.hw[:3])
		a.ip[11], a.ip[12] = 0xff, 0xfe
		copy(a.ip[13:], l.hw[3:])
		a.ip[8] ^= 2
	}
	m.addAddr(l, a) // EEXIST: assigned by hand already
}

// linkChanged runs addrconf for link l of m and for the links whose carrier
// follows l's: its veth peer, and their bridges. n.mu held.
func (n *dnet) linkChanged(m *netModel, l *netLink) {
	for range 2 {
		n.addrconf(m, l)
		if b := m.byIndex(l.master); l.master != 0 && b != nil {
			n.addrconf(m, b)
		}
		if l.kind != "veth" || n.nets[l.peerNs] == nil {
			return
		}
		m = n.nets[l.peerNs]
		if l = m.byIndex(l.peer); l == nil {
			return
		}
	}
}

// setV6Off sets link l's disable_ipv6 to v, as addrconf_disable_ipv6: one
// that turns IPv6 off takes its IPv6 addresses (NETDEV_DOWN), one that turns
// it on configures it again (NETDEV_UP). n.mu held.
func (n *dnet) setV6Off(m *netModel, l *netLink, v int) {
	old := l.v6off
	l.v6off = v
	switch {
	case old == 0 && v != 0:
		m.dropFamily(l, lxAFInet6)
		l.ready = false
	case old != 0 && v == 0:
		l.ready = false
		n.linkChanged(m, l)
	}
}

// addrType4 is IPv4 address ip's type in m's local table (inet_addr_type) as
// fib_add_ifaddr and the guest's routes fill it: rtnLocal for an address a
// link holds, up or down, one in a loopback primary's prefix routed while it
// was up, or one in a local route; rtnBroadcast for an up link's broadcast
// address or one in a broadcast route; else rtnUnicast.
func (m *netModel) addrType4(ip uint32) uint8 {
	k := addrKey(lxAFInet, beBytes(ip))
	t := uint8(rtnUnicast)
	for _, l := range m.links {
		if l.has[k] > 0 {
			return rtnLocal
		}
		if !l.loop && l.flags&lxIffUp == 0 {
			continue
		}
		for i := range l.addrs {
			a := &l.addrs[i]
			if a.family != lxAFInet {
				continue
			}
			mask := prefixMask(a.prefix)
			if a.lpfx && (a.addr4()&mask)>>24 != 0 && (ip^a.addr4())&mask == 0 {
				return rtnLocal
			}
			if a.brd != nil && l.flags&lxIffUp != 0 && beIP(a.brd) == ip && ip != 0xffffffff {
				t = rtnBroadcast
			}
		}
	}
	for _, r := range m.routes {
		dst := uint32(0)
		if r.family != lxAFInet || r.table != rtTableLocal || r.rtype != rtnLocal && r.rtype != rtnBroadcast {
			continue
		}
		if r.dst != nil {
			dst = beIP(r.dst)
		}
		if (dst^ip)&prefixMask(r.dstLen) == 0 {
			if r.rtype == rtnLocal {
				return rtnLocal
			}
			t = rtnBroadcast
		}
	}
	return t
}

// mtuRange is the least and most MTU l takes, the most 0 for no bound.
func (l *netLink) mtuRange() (int64, int64) {
	if l.loop || l.kind == "dummy" {
		return 0, 0
	}
	return ipv4MinMTU, 65535
}

// setMTU sets l's MTU as dev_set_mtu: EINVAL out of the device's range. An
// MTU too small for IPv4 or IPv6 takes that family's addresses; a link other
// than a loopback loses its IPv6 with them, and an MTU raised back gives it
// IPv6 anew, with the default disable_ipv6 (ipv6_add_dev).
func (m *netModel) setMTU(l *netLink, mtu int64) lxErrno {
	if mtu == int64(l.mtu) {
		return 0
	}
	lo, hi := l.mtuRange()
	if mtu < 0 || mtu < lo || hi > 0 && mtu > hi {
		return lxEINVAL
	}
	old := l.mtu
	l.mtu = uint32(mtu)
	if mtu < ipv4MinMTU {
		m.dropFamily(l, lxAFInet)
	}
	switch {
	case mtu < ipv6MinMTU:
		m.dropFamily(l, lxAFInet6)
		if !l.loop {
			l.ready = false
		}
	case old < ipv6MinMTU && !l.loop:
		l.v6off = m.v6dflt
	}
	return 0
}

// parseNlAttrs walks a netlink attribute stream (after the fixed header) into a
// type->value map. A truncated attribute ends the walk.
func parseNlAttrs(b []byte) map[uint16][]byte {
	out := map[uint16][]byte{}
	for off := 0; off+4 <= len(b); {
		l := int(rd16(b[off:]))
		typ := rd16(b[off+2:]) & 0x3fff // strip NESTED / NET_BYTEORDER flags
		if l < 4 || off+l > len(b) {
			break
		}
		out[typ] = b[off+4 : off+l]
		off += (l + 3) &^ 3
	}
	return out
}

// RTNL attribute and constant values used below.
const (
	nlmFDump    = 0x300 // NLM_F_ROOT | NLM_F_MATCH: a dump rather than a single get
	nlmFReplace = 0x100
	nlmFExcl    = 0x200

	iflaAddress  = 1
	iflaIfname   = 3
	iflaMtu      = 4
	iflaLink     = 5
	iflaMaster   = 10
	iflaNetNsFd  = 28
	iflaLinkinfo = 18
	iflaInfoKind = 1
	iflaInfoData = 2
	vethInfoPeer = 1

	iflaTxqlen = 13

	ifaAddress   = 1
	ifaLocal     = 2
	ifaLabel     = 3
	ifaBroadcast = 4
	ifaCacheinfo = 6
	ifaFlagsAttr = 8

	rtaDst      = 1
	rtaOif      = 4
	rtaGateway  = 5
	rtaPriority = 6
	rtaPrefsrc  = 7
	rtaTable    = 15
	rtaPref     = 20

	rtTableMain    = 254
	rtTableLocal   = 255
	rtScopeHost    = 254
	rtScopeLink    = 253
	rtScopeSite    = 200
	rtScopeUniv    = 0
	rtnUnicast     = 1
	rtnLocal       = 2
	rtnBroadcast   = 3
	rtnMulticast   = 5
	rtnUnreachable = 7
	rtnProhibit    = 8
	rtProtoKernel  = 2
	rtProtoStatic  = 4
	rtTableCompat  = 252
)

// nlModeled answers one routing-netlink message from the model of netns (the
// namespace of the socket the request arrived on). The host netns (id 0) reports
// its real interfaces live and layers the model's own additions on top (a
// runtime's bridge/veth), and a mutation there that does not target a modelled
// link is acknowledged without touching the host; a non-host netns is answered
// entirely from its model. rq is the request message (for the ACK/error
// reply). It takes n.mu for the whole message so concurrent guest
// threads see a consistent model.
func (g *dguest) nlModeled(typ, flags uint16, seq, pid uint32, rq, body []byte, netns int32) []nlOut {
	host := netns == 0 // the host netns reports real interfaces live, plus the model's additions
	n := g.netState()
	n.mu.Lock()
	defer n.mu.Unlock()
	m := n.linkModel(netns)

	family := 0
	if len(body) > 0 {
		family = int(body[0])
	}
	var out []nlOut
	// A dump is never acked, NLM_F_ACK or not: netlink_dump_start returns
	// -EINTR to say so.
	dump := func(msgs [][]byte) []nlOut {
		msgs = append(msgs, nlMsg(nlmsgDone, nlmFMulti, seq, pid, make([]byte, 4)))
		return []nlOut{{dump: msgs, req: append([]byte(nil), rq...)}}
	}
	switch typ {
	case rtmGetlink:
		if flags&nlmFDump != 0 {
			var links [][]byte
			if host {
				links = g.nlLinks(seq, pid) // real host interfaces, live
			}
			out = dump(append(links, g.nlModelLinks(n, m, seq, pid)...))
		} else {
			// A non-dump GETLINK is a single lookup by index or IFLA_IFNAME: one
			// RTM_NEWLINK reply, or ENODEV. The kernel does not terminate it with
			// NLMSG_DONE.
			idx := int32(0)
			if len(body) >= 8 {
				idx = int32(le32(body[4:]))
			}
			name := ""
			if len(body) > 16 {
				name = cstr(parseNlAttrs(body[16:])[iflaIfname])
			}
			var one []byte
			if l := m.byIndexOrName(idx, name); l != nil {
				one = g.nlLinkMsg(n.devFlags(m, l), l, 0, seq, pid)
			} else if host {
				one = g.nlHostLink(idx, name, seq, pid)
			}
			if one == nil {
				out = append(out, nlOut{dgram: nlErr(seq, pid, lxENODEV, rq)})
			} else {
				out = append(out, nlOut{dgram: one})
			}
		}
	case rtmGetaddr:
		var addrs [][]byte
		if host {
			addrs = g.nlAddrs(seq, pid, family) // real host addresses, live
		}
		out = dump(append(addrs, g.nlModelAddrs(m, seq, pid, family)...))
	case rtmGetroute:
		out = dump(g.nlModelRoutes(n, m, seq, pid, family))
	case rtmNewlink, rtmSetlink, rtmDellink, rtmNewaddr, rtmDeladdr, rtmNewroute, rtmDelroute:
		if peerBody, ok := vethPeer(body); typ == rtmNewlink && ok {
			// A veth pair: the primary end in this socket's namespace and the peer
			// in the namespace its IFLA_NET_NS_FD names (how a runtime wires a
			// container). Created across both models here, since nlConfigure sees
			// only one namespace's model.
			target := netns
			if fd := vethPeerNetns(peerBody); fd >= 0 {
				target = g.resolveNetnsFd(fd, netns)
			}
			if e := n.createVeth(m, netns, body, peerBody, target); e != 0 {
				out = append(out, nlOut{dgram: nlErr(seq, pid, e, rq)})
			} else if flags&nlmFAck != 0 {
				out = append(out, nlOut{dgram: nlErr(seq, pid, 0, rq)})
			}
		} else if host && !m.owns(typ, body) {
			// A mutation of a real host interface (or a host route) is acknowledged
			// without touching the host, as it was before any modelling.
			if flags&nlmFAck != 0 {
				out = append(out, nlOut{dgram: nlErr(seq, pid, 0, rq)})
			}
		} else {
			e := n.nlConfigure(m, typ, flags, body)
			if e != 0 { // the kernel always reports an error, ack or not
				out = append(out, nlOut{dgram: nlErr(seq, pid, e, rq)})
			} else {
				switch {
				case netns == 0:
				case typ == rtmNewaddr || typ == rtmDeladdr:
					n.syncAddr(netns, m, body)
				default:
					n.syncIPNetns(netns, m) // feed vnet delivery from the model
				}
				if flags&nlmFAck != 0 {
					out = append(out, nlOut{dgram: nlErr(seq, pid, 0, rq)})
				}
			}
		}
	default:
		out = append(out, nlOut{dgram: nlErr(seq, pid, lxEOPNOTSUPP, rq)})
	}
	return out
}

// vethPeer returns the nested peer LinkMessage of a veth RTM_NEWLINK (the bytes
// after IFLA_LINKINFO/IFLA_INFO_DATA/VETH_INFO_PEER), or ok=false when the
// message is not a veth create carrying a peer. The kernel creates a veth pair
// from one message: the primary end in the sending socket's namespace and the
// peer described here, which may name its own target namespace.
func vethPeer(body []byte) ([]byte, bool) {
	if len(body) < 16 {
		return nil, false
	}
	li := parseNlAttrs(body[16:])[iflaLinkinfo]
	if li == nil {
		return nil, false
	}
	sub := parseNlAttrs(li)
	if cstr(sub[iflaInfoKind]) != "veth" || sub[iflaInfoData] == nil {
		return nil, false
	}
	peer := parseNlAttrs(sub[iflaInfoData])[vethInfoPeer]
	if peer == nil {
		return nil, false
	}
	return peer, true
}

// vethPeerNetns returns the IFLA_NET_NS_FD the peer LinkMessage carries (the
// descriptor of the namespace the peer end should be created in), or -1.
func vethPeerNetns(peerBody []byte) int {
	if len(peerBody) < 16 {
		return -1
	}
	if fd := parseNlAttrs(peerBody[16:])[iflaNetNsFd]; len(fd) >= 4 {
		return int(int32(le32(fd)))
	}
	return -1
}

// newVethEnd builds one end of a veth pair in model m from a LinkMessage's
// attributes. An empty name (the kernel auto-names the primary end) becomes
// vethN. Caller holds n.mu.
func newVethEnd(m *netModel, at map[uint16][]byte) *netLink {
	l := m.newLink(cstr(at[iflaIfname]), "veth")
	if l.name == "" {
		l.name = "veth" + strconv.Itoa(int(l.index))
	}
	if mtu := at[iflaMtu]; len(mtu) >= 4 {
		l.mtu = le32(mtu)
	}
	if mac := at[iflaAddress]; len(mac) >= 6 {
		copy(l.hw[:], mac)
	}
	if mst := at[iflaMaster]; len(mst) >= 4 {
		l.master = int32(le32(mst))
	}
	return l
}

// createVeth creates a veth pair: the primary end in m (the sending socket's
// namespace) and the peer end in the target namespace's model, each pointing at
// the other via IFLA_LINK. Caller holds n.mu.
func (n *dnet) createVeth(m *netModel, self int32, body, peerBody []byte, target int32) lxErrno {
	at, pat := parseNlAttrs(body[16:]), parseNlAttrs(peerBody[16:])
	if len(cstr(at[iflaIfname])) > ifNameMax || len(cstr(pat[iflaIfname])) > ifNameMax {
		return lxEINVAL
	}
	if !nlCharge(&n.nlUsed, 2*nlLinkCost) {
		return lxENOMEM
	}
	host := newVethEnd(m, at)
	pm := n.linkModel(target)
	peer := newVethEnd(pm, pat)
	host.peer, peer.peer = peer.index, host.index
	host.peerNs, peer.peerNs = target, self
	m.links = append(m.links, host)
	pm.links = append(pm.links, peer)
	return 0
}

// resolveNetnsFd maps a guest fd referring to a network-namespace file to its
// laboon namespace id, via the bind mount that pins it (how a runtime hands a
// container's netns to netavark). It returns fallback when the fd is not a known
// pinned namespace.
func (g *dguest) resolveNetnsFd(fd int, fallback int32) int32 {
	if d, ok := g.ft.get(fd); ok {
		if ns, ok := d.pinnedNetns(); ok {
			return ns
		}
	}
	return fallback
}

// nlConfigure applies a mutating RTNL message of netlink flags nlFlags to the
// model m. body is the message after the netlink header. Caller holds n.mu.
func (n *dnet) nlConfigure(m *netModel, typ, nlFlags uint16, body []byte) lxErrno {
	switch typ {
	case rtmNewlink, rtmSetlink:
		if len(body) < 16 {
			return lxEINVAL
		}
		// struct ifinfomsg: family, _, type(2), index(4), flags(4), change(4).
		index := int32(le32(body[4:]))
		flags := le32(body[8:])
		change := le32(body[12:])
		at := parseNlAttrs(body[16:])
		name := cstr(at[iflaIfname])
		if len(name) > ifNameMax {
			return lxEINVAL
		}
		var l *netLink
		switch {
		case index != 0:
			l = m.byIndex(index)
		case name != "":
			l = m.byName(name)
		}
		if l == nil {
			if typ == rtmSetlink {
				return lxENODEV
			}
			kind := ""
			if li := at[iflaLinkinfo]; li != nil {
				kind = cstr(parseNlAttrs(li)[iflaInfoKind])
			}
			if len(kind) > ifNameMax {
				return lxEOPNOTSUPP
			}
			if !nlCharge(m.used, nlLinkCost) {
				return lxENOMEM
			}
			l = m.newLink(name, kind)
			m.links = append(m.links, l)
		}
		if mtu := at[iflaMtu]; len(mtu) >= 4 {
			if e := m.setMTU(l, int64(int32(le32(mtu)))); e != 0 {
				return e
			}
		}
		if q := at[iflaTxqlen]; len(q) >= 4 {
			l.txqlen = le32(q)
		}
		if mac := at[iflaAddress]; len(mac) >= 6 {
			copy(l.hw[:], mac)
		}
		if mst := at[iflaMaster]; len(mst) >= 4 {
			l.master = int32(le32(mst)) // bridge enslave
		}
		if lk := at[iflaLink]; len(lk) >= 4 {
			l.peer = int32(le32(lk))
		}
		if index != 0 && name != "" && name != l.name {
			l.rename(name) // SETLINK by index carrying IFLA_IFNAME renames
		}
		var e lxErrno
		if flags != 0 || change != 0 { // rtnl_dev_combine_flags: no change mask changes all
			if change != 0 {
				flags = flags&change | l.flags&^change
			}
			e = m.changeFlags(l, flags)
		}
		n.linkChanged(m, l)
		return e
	case rtmDellink:
		if len(body) < 16 {
			return lxEINVAL
		}
		index := int32(le32(body[4:]))
		for i, l := range m.links {
			if l.index == index {
				nlRefund(m.used, linkCost(l))
				m.flushRoutes(index, true)
				m.links = append(m.links[:i], m.links[i+1:]...)
				return 0
			}
		}
		return lxENODEV
	case rtmNewaddr, rtmDeladdr:
		if len(body) < 8 {
			return lxEINVAL
		}
		// struct ifaddrmsg: family, prefixlen, flags, scope, index(4).
		fam := int(body[0])
		prefix := body[1]
		index := int32(le32(body[4:]))
		l := m.byIndex(index)
		if l == nil {
			return lxENODEV
		}
		at := parseNlAttrs(body[8:])
		if typ == rtmDeladdr {
			i, e := l.delMatch(fam, prefix, at)
			if e == 0 {
				m.delAddr(l, i)
			}
			return e
		}
		raw := at[ifaLocal]
		if raw == nil {
			raw = at[ifaAddress]
		}
		ip := append([]byte(nil), raw...)
		if len(ip) == 0 || len(ip) != ipLen(fam) {
			return lxEINVAL
		}
		fl := uint32(body[2])
		if f := at[ifaFlagsAttr]; len(f) >= 4 {
			fl = le32(f) // IFA_FLAGS supersedes ifa_flags
		}
		if fam == lxAFInet6 {
			fl &= ifaKept6
		} else {
			fl &^= ifaFSecondary | ifaFPermanent
		}
		a := netAddr{family: fam, ip: ip, prefix: prefix, scope: body[3], flags: fl}
		if fam == lxAFInet {
			if p := at[ifaAddress]; len(p) == 4 && string(p) != string(ip) {
				a.peer = append([]byte(nil), p...)
			}
			if b := at[ifaBroadcast]; len(b) == 4 {
				a.brd = append([]byte(nil), b...)
			}
			if lb := cstr(at[ifaLabel]); lb != "" && lb != l.name {
				a.label = lb[:min(len(lb), ifNameMax)]
			}
		}
		if l.find(&a) >= 0 { // inet_rtm_newaddr, inet6_rtm_newaddr
			if nlFlags&nlmFExcl != 0 || nlFlags&nlmFReplace == 0 {
				return lxEEXIST
			}
			return 0
		}
		return m.addAddr(l, a)
	case rtmNewroute, rtmDelroute:
		if len(body) < 12 {
			return lxEINVAL
		}
		// struct rtmsg: family, dst_len, src_len, tos, table, protocol, scope, type, flags(4).
		r := netRoute{
			family: int(body[0]),
			dstLen: body[1],
			table:  uint32(body[4]),
			proto:  body[5],
			scope:  body[6],
			rtype:  body[7],
		}
		at := parseNlAttrs(body[12:])
		if d := at[rtaDst]; d != nil {
			if len(d) != ipLen(r.family) {
				return lxEINVAL
			}
			r.dst = append([]byte(nil), d...)
		}
		if gw := at[rtaGateway]; gw != nil {
			if len(gw) != ipLen(r.family) {
				return lxEINVAL
			}
			r.gateway = append([]byte(nil), gw...)
		}
		if o := at[rtaOif]; len(o) >= 4 {
			r.oif = int32(le32(o))
		}
		if p := at[rtaPriority]; len(p) >= 4 {
			r.priority = le32(p)
		}
		if t := at[rtaTable]; len(t) >= 4 {
			r.table = le32(t)
		}
		if l := m.byIndex(r.oif); typ == rtmNewroute && r.oif != 0 && l == nil {
			return lxENODEV
		} else if typ == rtmNewroute && l != nil && l.flags&lxIffUp == 0 && !(r.family == lxAFInet && r.hostNh()) {
			return lxENETDOWN // fib_check_nh, fib6_nh_init: "Nexthop device is not up"
		}
		if typ == rtmDelroute {
			for i, e := range m.routes {
				if e.family == r.family && e.dstLen == r.dstLen && e.table == r.table && string(e.dst) == string(r.dst) {
					nlRefund(m.used, nlRouteCost)
					m.routes = append(m.routes[:i], m.routes[i+1:]...)
					break
				}
			}
			return 0
		}
		m.local = m.local || r.family == lxAFInet && r.table == rtTableLocal
		if !nlCharge(m.used, nlRouteCost) {
			return lxENOMEM
		}
		m.seq++
		r.seq = m.seq
		m.routes = append(m.routes, r)
		return 0
	}
	return lxEOPNOTSUPP
}

// delMatch is the index of the address of l a RTM_DELADDR of family fam,
// prefix length prefix and attributes at deletes. IPv4's is the first that
// matches each of IFA_LOCAL, IFA_LABEL and IFA_ADDRESS the message carries,
// IFA_ADDRESS in its subnet with its prefix length (inet_rtm_deladdr);
// IPv6's the address of that prefix length (inet6_addr_del). None is
// EADDRNOTAVAIL.
func (l *netLink) delMatch(fam int, prefix uint8, at map[uint16][]byte) (int, lxErrno) {
	switch fam {
	case lxAFInet:
		local, address, label := at[ifaLocal], at[ifaAddress], at[ifaLabel]
		if local != nil && len(local) != 4 || address != nil && len(address) != 4 {
			return -1, lxEINVAL
		}
		for i := range l.addrs {
			a := &l.addrs[i]
			if a.family != lxAFInet || local != nil && string(a.ip) != string(local) ||
				label != nil && cstr(label) != l.label(a) ||
				address != nil && (a.prefix != prefix || (beIP(address)^a.addr4())&prefixMask(a.prefix) != 0) {
				continue
			}
			return i, 0
		}
	case lxAFInet6:
		ip := at[ifaLocal]
		if ip == nil {
			ip = at[ifaAddress]
		}
		switch {
		case len(ip) != 16 || prefix > 128:
			return -1, lxEINVAL
		case !l.loop && l.mtu < ipv6MinMTU:
			return -1, lxENXIO
		}
		for i := range l.addrs {
			if a := &l.addrs[i]; a.family == lxAFInet6 && a.prefix == prefix && string(a.ip) == string(ip) {
				return i, 0
			}
		}
	default:
		return -1, lxEOPNOTSUPP
	}
	return -1, lxEADDRNOTAVAIL
}

// nlLinkMsg serializes one interface, whose flags devFlags reports, as an
// RTM_NEWLINK message with the given netlink flags (nlmFMulti in a dump, 0
// for a single get).
func (g *dguest) nlLinkMsg(devFlags uint32, l *netLink, flags uint16, seq, pid uint32) []byte {
	b := make([]byte, 16) // struct ifinfomsg
	arphrd := l.arphrd()
	b[2], b[3] = byte(arphrd), byte(arphrd>>8)
	put32(b[4:], uint32(l.index))
	put32(b[8:], devFlags)
	b = append(b, rtattr(iflaIfname, append([]byte(l.name), 0))...)
	if arphrd != 0xfffe {
		b = append(b, rtattr(iflaAddress, l.hw[:])...)
	}
	var mtu [4]byte
	put32(mtu[:], l.mtu)
	b = append(b, rtattr(iflaMtu, mtu[:])...)
	put32(mtu[:], l.txqlen)
	b = append(b, rtattr(iflaTxqlen, mtu[:])...)
	if l.master != 0 {
		var mi [4]byte
		put32(mi[:], uint32(l.master))
		b = append(b, rtattr(iflaMaster, mi[:])...)
	}
	if l.peer != 0 {
		var pi [4]byte
		put32(pi[:], uint32(l.peer))
		b = append(b, rtattr(iflaLink, pi[:])...)
	}
	if l.kind != "" { // IFLA_LINKINFO { IFLA_INFO_KIND } -- netavark checks the kind
		b = append(b, rtattr(iflaLinkinfo, rtattr(iflaInfoKind, append([]byte(l.kind), 0)))...)
	}
	return nlMsg(rtmNewlink, flags, seq, pid, b)
}

// nlModelLinks serializes the model's interfaces as RTM_NEWLINK dump
// messages. n.mu held.
func (g *dguest) nlModelLinks(n *dnet, m *netModel, seq, pid uint32) [][]byte {
	var msgs [][]byte
	for _, l := range m.links {
		msgs = append(msgs, g.nlLinkMsg(n.devFlags(m, l), l, nlmFMulti, seq, pid))
	}
	return msgs
}

// nlModelAddrs serializes the model's addresses of family as RTM_NEWADDR
// dump messages; for a family without addresses of its own, those of every
// family, as rtnl_dump_all dumps them: IPv4's, then IPv6's.
func (g *dguest) nlModelAddrs(m *netModel, seq, pid uint32, family int) [][]byte {
	if family != lxAFInet && family != lxAFInet6 {
		return append(g.nlModelAddrs(m, seq, pid, lxAFInet), g.nlModelAddrs(m, seq, pid, lxAFInet6)...)
	}
	var msgs [][]byte
	now := time.Now()
	for _, l := range m.links {
		for _, a := range l.addrs {
			if family != a.family {
				continue
			}
			scope, fl := a.scope, a.ifaFlags(now)
			if a.family == lxAFInet6 {
				scope = scope6(a.ip)
			}
			b := []byte{byte(a.family), a.prefix, byte(fl), scope, 0, 0, 0, 0} // struct ifaddrmsg
			put32(b[4:], uint32(l.index))
			if a.family == lxAFInet {
				b = append(b, rtattr(ifaAddress, beBytes(a.addr4()))...)
				b = append(b, rtattr(ifaLocal, a.ip)...)
				if a.brd != nil {
					b = append(b, rtattr(ifaBroadcast, a.brd)...)
				}
				b = append(b, rtattr(ifaLabel, append([]byte(l.label(&a)), 0))...)
			} else {
				b = append(b, rtattr(ifaAddress, a.ip)...)
			}
			// struct ifa_cacheinfo: forever lifetimes, and when it was made
			// and last changed in hundredths of a second since boot.
			ci := make([]byte, 16)
			stamp := uint32(a.born.Sub(bootTime()) / (10 * time.Millisecond))
			put32(ci, 0xffffffff)
			put32(ci[4:], 0xffffffff)
			put32(ci[8:], stamp)
			put32(ci[12:], stamp)
			b = append(b, rtattr(ifaCacheinfo, ci)...)
			b = append(b, rtattr(ifaFlagsAttr, le32b(fl))...)
			msgs = append(msgs, nlMsg(rtmNewaddr, nlmFMulti, seq, pid, b))
		}
	}
	return msgs
}

// nlModelRoutes serializes the model's routes as RTM_NEWROUTE dump messages,
// as inet_dump_fib and inet6_dump_fib do: IPv4's, then IPv6's, for a family
// with no routes of its own (rtnl_dump_all).
func (g *dguest) nlModelRoutes(n *dnet, m *netModel, seq, pid uint32, family int) [][]byte {
	var fams []int
	switch family {
	case lxAFInet, lxAFInet6:
		fams = []int{family}
	case rtnlFamilyIPMR, rtnlFamilyIP6MR:
	default:
		fams = []int{lxAFInet, lxAFInet6}
	}
	var msgs [][]byte
	for _, f := range fams {
		for _, r := range m.fibRoutes(f) {
			msgs = append(msgs, nlMsg(rtmNewroute, nlmFMulti, seq, pid, r.rtmsg(n.nhFlags(m, &r))))
		}
	}
	return msgs
}
