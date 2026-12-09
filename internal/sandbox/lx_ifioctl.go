//go:build darwin || linux || windows

package sandbox

import (
	"math/bits"
	"net"
	"strconv"
	"strings"
)

// The interface ioctls on a socket, answered from the socket's network
// namespace as Linux's dev_ioctl and, for an INET or packet socket's address
// requests and SIOCSIFFLAGS, devinet_ioctl: from the namespace's model, which
// routing netlink reads and changes too, and in the host namespace (id 0)
// from the host's interfaces as well, whose changes are accepted without
// touching the host, as routing netlink accepts them.

const (
	lxSiocgifname        = 0x8910
	lxSiocgifconf        = 0x8912
	lxSiocgifflags       = 0x8913
	lxSiocsifflags       = 0x8914
	lxSiocgifaddr        = 0x8915
	lxSiocsifaddr        = 0x8916
	lxSiocgifdstaddr     = 0x8917
	lxSiocsifdstaddr     = 0x8918
	lxSiocgifbrdaddr     = 0x8919
	lxSiocsifbrdaddr     = 0x891a
	lxSiocgifnetmask     = 0x891b
	lxSiocsifnetmask     = 0x891c
	lxSiocgifmetric      = 0x891d
	lxSiocsifmetric      = 0x891e
	lxSiocgifmtu         = 0x8921
	lxSiocsifmtu         = 0x8922
	lxSiocsifname        = 0x8923
	lxSiocsifhwaddr      = 0x8924
	lxSiocgifhwaddr      = 0x8927
	lxSiocgifslave       = 0x8929
	lxSiocsifslave       = 0x8930
	lxSiocgifindex       = 0x8933
	lxSiocsifpflags      = 0x8934
	lxSiocgifpflags      = 0x8935
	lxSiocdifaddr        = 0x8936
	lxSiocsifhwbroadcast = 0x8937
	lxSiocgiftxqlen      = 0x8942
	lxSiocsiftxqlen      = 0x8943
	lxSiocgifmap         = 0x8970
	lxSiocsifmap         = 0x8971

	ifreqSize    = 40 // struct ifreq: char[16] name + 24-byte union
	in6IfreqSize = 24 // struct in6_ifreq: address, prefix length, index
)

// ifIoctl serves interface request req (struct ifreq at arg, struct ifconf
// for SIOCGIFCONF, struct in6_ifreq for an INET6 socket's address requests)
// on a socket of family in network namespace netns. ok is false for a
// request Linux refuses with ENOTTY.
func (g *dguest) ifIoctl(req, arg uint64, netns int32, family int) (int64, bool) {
	inet := family == lxAFInet || family == lxAFPacket
	switch req {
	case lxSiocgifconf:
		return g.ifconf(arg, netns), true
	case lxSiocsifaddr, lxSiocdifaddr, lxSiocsifdstaddr:
		if family == lxAFInet6 {
			return g.in6Ioctl(req, arg, netns), true
		}
	}
	var admin bool
	switch req {
	case lxSiocgifaddr, lxSiocgifbrdaddr, lxSiocgifnetmask, lxSiocgifdstaddr, lxSiocgifpflags, lxSiocsifpflags:
		if !inet {
			return 0, false
		}
	case lxSiocsifaddr, lxSiocsifbrdaddr, lxSiocsifnetmask, lxSiocsifdstaddr:
		if !inet {
			return 0, false
		}
		admin = g.netCapable(netns, capNetAdmin)
	case lxSiocsifflags, lxSiocsifmetric, lxSiocsifmtu, lxSiocsifhwaddr, lxSiocsifslave, lxSiocsifhwbroadcast,
		lxSiocsifname:
		admin = g.netCapable(netns, capNetAdmin)
	case lxSiocsiftxqlen, lxSiocsifmap:
		admin = g.initCapable(capNetAdmin)
	case lxSiocgifname, lxSiocgifflags, lxSiocgifmetric, lxSiocgifmtu, lxSiocgifslave, lxSiocgifmap,
		lxSiocgifindex, lxSiocgiftxqlen, lxSiocgifhwaddr:
	default:
		return 0, false
	}
	b, err := g.readMem(arg, ifreqSize)
	if err != nil {
		return sErr(lxEFAULT), true
	}
	var e lxErrno
	var out bool
	if inet && (req == lxSiocsifflags || isDevinet(req)) {
		e, out = g.devinetIoctl(req, b, netns, admin)
	} else {
		e, out = g.devIoctl(req, b, netns, admin)
	}
	if e != 0 {
		return sErr(e), true
	}
	if out {
		if err := g.writeMem(arg, b); err != nil {
			return sErr(lxEFAULT), true
		}
	}
	return 0, true
}

func isDevinet(req uint64) bool {
	switch req {
	case lxSiocgifaddr, lxSiocgifbrdaddr, lxSiocgifnetmask, lxSiocgifdstaddr, lxSiocgifpflags,
		lxSiocsifaddr, lxSiocsifbrdaddr, lxSiocsifnetmask, lxSiocsifdstaddr, lxSiocsifpflags:
		return true
	}
	return false
}

// ifNet is a network namespace's interfaces as an interface request sees
// them, n.mu held while it is in use: the model's and, in the host
// namespace, snapshots of the host's.
type ifNet struct {
	n     *dnet
	m     *netModel
	netns int32
	hosts []*netLink
}

// ifNetOf locks n.mu and returns netns's interfaces; done unlocks.
func (g *dguest) ifNetOf(netns int32) *ifNet {
	var hosts []*netLink
	if netns == 0 {
		hosts = g.hostLinks()
	}
	n := g.netState()
	n.mu.Lock()
	return &ifNet{n: n, m: n.linkModel(netns), netns: netns, hosts: hosts}
}

func (f *ifNet) done() { f.n.mu.Unlock() }

func (f *ifNet) byName(name string) *netLink {
	if l := f.m.byName(name); l != nil {
		return l
	}
	for _, l := range f.hosts {
		if l.name == name {
			return l
		}
	}
	return nil
}

func (f *ifNet) byIndex(idx int32) *netLink {
	if l := f.m.byIndex(idx); l != nil {
		return l
	}
	for _, l := range f.hosts {
		if l.index == idx {
			return l
		}
	}
	return nil
}

// all is every interface, in the order routing netlink dumps them.
func (f *ifNet) all() []*netLink { return append(f.hosts[:len(f.hosts):len(f.hosts)], f.m.links...) }

// changed runs addrconf and feeds the data plane after link l's model
// changed.
func (f *ifNet) changed(l *netLink) {
	f.n.linkChanged(f.m, l)
	if f.netns != 0 {
		f.n.syncIPNetns(f.netns, f.m)
	}
}

// hostLinks is the host's interfaces the guest sees, as links.
func (g *dguest) hostLinks() []*netLink {
	var out []*netLink
	for _, ifc := range g.guestIfaces() {
		l := &netLink{index: int32(ifc.Index), name: ifc.Name, flags: ifFlags(ifc.Flags), mtu: uint32(ifc.MTU),
			txqlen: 1000, loop: ifc.Flags&net.FlagLoopback != 0, host: true}
		copy(l.hw[:], ifc.HardwareAddr)
		addrs, _ := ifc.Addrs()
		for _, ad := range addrs {
			ipn, ok := ad.(*net.IPNet)
			if !ok {
				continue
			}
			ones, _ := ipn.Mask.Size()
			a := netAddr{family: lxAFInet6, ip: ipn.IP.To16(), prefix: uint8(ones)}
			if ip := ipn.IP.To4(); ip != nil {
				a.family, a.ip = lxAFInet, ip
				if ip.IsLoopback() {
					a.scope = rtScopeHost
				}
				if l.flags&lxIffBroadcast != 0 && ones < 31 {
					a.brd = beBytes(beIP(ip) | ^prefixMask(uint8(ones)))
				}
			}
			l.addrs = append(l.addrs, a)
		}
		out = append(out, l)
	}
	return out
}

// devIoctl is dev_ioctl: the device requests any socket makes. out is
// whether the request's ifreq is copied back.
func (g *dguest) devIoctl(req uint64, b []byte, netns int32, admin bool) (lxErrno, bool) {
	f := g.ifNetOf(netns)
	defer f.done()
	u := b[16:]
	if req == lxSiocgifname {
		l := f.byIndex(int32(le32(u)))
		if l == nil {
			return lxENODEV, false
		}
		copy(b, append([]byte(l.name), 0))
		return 0, true
	}
	b[15] = 0
	name, _, _ := strings.Cut(cstr(b[:16]), ":")
	switch req {
	case lxSiocgifflags, lxSiocgifmetric, lxSiocgifmtu, lxSiocgifslave, lxSiocgifmap, lxSiocgifindex,
		lxSiocgiftxqlen, lxSiocgifhwaddr:
	default:
		if !admin {
			return lxEPERM, false
		}
	}
	l := f.byName(name)
	if l == nil {
		return lxENODEV, false
	}
	switch req {
	case lxSiocgifflags:
		fl := f.n.devFlags(f.m, l)
		u[0], u[1] = byte(fl), byte(fl>>8)
	case lxSiocgifmetric:
		put32(u, 0)
	case lxSiocgifmtu:
		put32(u, l.mtu)
	case lxSiocgifmap:
		clear(u[:21]) // struct ifmap's fields: a virtual device has no memory, port, IRQ or DMA
	case lxSiocgifindex:
		put32(u, uint32(l.index))
	case lxSiocgiftxqlen:
		put32(u, l.txqlen)
	case lxSiocgifhwaddr:
		t := l.arphrd()
		u[0], u[1] = byte(t), byte(t>>8)
		if t == 0xfffe {
			clear(u[2:16])
		} else {
			copy(u[2:8], l.hw[:])
		}
	case lxSiocgifslave, lxSiocsifslave:
		return lxEINVAL, false
	case lxSiocsifmetric, lxSiocsifmap:
		return lxEOPNOTSUPP, false
	case lxSiocsifhwbroadcast:
		if rd16(u) != l.arphrd() {
			return lxEINVAL, false
		}
		return 0, false
	case lxSiocsifname:
		u[15] = 0
		return f.rename(l, cstr(u[:16])), true
	default:
		if l.host {
			return 0, false
		}
		var e lxErrno
		switch req {
		case lxSiocsifflags:
			e = f.m.changeFlags(l, uint32(int32(int16(rd16(u)))))
		case lxSiocsifmtu:
			e = f.m.setMTU(l, int64(int32(le32(u))))
		case lxSiocsifhwaddr:
			e = l.setHW(rd16(u), u[2:8])
		case lxSiocsiftxqlen:
			if q := int32(le32(u)); q < 0 {
				e = lxEINVAL
			} else {
				l.txqlen = uint32(q)
			}
		}
		f.changed(l)
		return e, false
	}
	return 0, true
}

// setHW sets l's hardware address as dev_set_mac_address and eth_mac_addr:
// a device without one refuses (EOPNOTSUPP), the family must be its type,
// and a new address must be a unicast, non-zero one.
func (l *netLink) setHW(family uint16, mac []byte) lxErrno {
	switch {
	case l.arphrd() == 0xfffe:
		return lxEOPNOTSUPP
	case family != l.arphrd():
		return lxEINVAL
	case string(mac) == string(l.hw[:]):
		return 0
	case mac[0]&1 != 0 || string(mac) == string(make([]byte, 6)):
		return lxEADDRNOTAVAIL
	}
	copy(l.hw[:], mac)
	return 0
}

// rename is dev_change_name: a name like eth%d takes the least free number.
func (f *ifNet) rename(l *netLink, name string) lxErrno {
	if name == l.name {
		return 0
	}
	if !devValidName(name) {
		return lxEINVAL
	}
	used := map[string]bool{}
	for _, o := range f.all() {
		used[o.name] = true
	}
	if pre, post, ok := strings.Cut(name, "%"); ok {
		if !strings.HasPrefix(post, "d") || strings.Contains(post[1:], "%") {
			return lxEINVAL
		}
		name = ""
		for i := 0; i < 32768 && name == ""; i++ {
			c := pre + strconv.Itoa(i) + post[1:]
			c = c[:min(len(c), ifNameMax)]
			if !used[c] {
				name = c
			}
		}
		if name == "" {
			return lxENFILE
		}
	} else if used[name] {
		return lxEEXIST
	}
	if !l.host {
		l.rename(name)
	}
	return 0
}

// devValidName is dev_valid_name.
func devValidName(s string) bool {
	return s != "" && len(s) <= ifNameMax && s != "." && s != ".." &&
		!strings.ContainsAny(s, "/: \t\n\v\f\r") && strings.IndexByte(s, 0xa0) < 0
}

// devinetIoctl is devinet_ioctl: an INET socket's address requests and
// SIOCSIFFLAGS, whose name may carry an alias's label ("eth0:1").
func (g *dguest) devinetIoctl(req uint64, b []byte, netns int32, admin bool) (lxErrno, bool) {
	b[15] = 0
	label := cstr(b[:16])
	name, _, alias := strings.Cut(label, ":")
	sin := b[16:32]
	given := append([]byte(nil), sin[4:8]...)
	match := false
	switch req {
	case lxSiocgifaddr, lxSiocgifbrdaddr, lxSiocgifdstaddr, lxSiocgifnetmask:
		match = rd16(sin) == lxAFInet
		clear(sin)
		sin[0] = lxAFInet
	case lxSiocsifflags:
		if !admin {
			return lxEPERM, false
		}
	case lxSiocsifaddr, lxSiocsifbrdaddr, lxSiocsifdstaddr, lxSiocsifnetmask:
		if !admin {
			return lxEPERM, false
		}
		if rd16(sin) != lxAFInet {
			return lxEINVAL, false
		}
	default:
		return lxEINVAL, false
	}
	f := g.ifNetOf(netns)
	defer f.done()
	l := f.byName(name)
	if l == nil {
		return lxENODEV, false
	}
	i := -1
	for pass := 0; pass < 2 && i < 0; pass++ {
		if pass == 0 && !match {
			continue
		}
		for j := range l.addrs {
			a := &l.addrs[j]
			if a.family == lxAFInet && l.label(a) == label && (pass == 1 || string(a.ip) == string(given)) {
				i = j
				break
			}
		}
	}
	if i < 0 && req != lxSiocsifaddr && req != lxSiocsifflags {
		return lxEADDRNOTAVAIL, false
	}
	var a netAddr
	if i >= 0 {
		a = l.addrs[i]
	}
	v := beIP(given)
	switch req {
	case lxSiocgifaddr:
		copy(sin[4:], a.ip)
		return 0, true
	case lxSiocgifbrdaddr:
		if a.brd != nil {
			copy(sin[4:], a.brd)
		}
		return 0, true
	case lxSiocgifdstaddr:
		copy(sin[4:], beBytes(a.addr4()))
		return 0, true
	case lxSiocgifnetmask:
		copy(sin[4:], beBytes(prefixMask(a.prefix)))
		return 0, true
	case lxSiocsifaddr:
		if inetABCLen(v) < 0 {
			return lxEINVAL, false
		}
		if i >= 0 && beIP(a.ip) == v {
			return 0, false
		}
	case lxSiocsifdstaddr:
		if a.addr4() != v && inetABCLen(v) < 0 {
			return lxEINVAL, false
		}
	case lxSiocsifnetmask:
		if badMask(v) {
			return lxEINVAL, false
		}
	case lxSiocsifflags:
		if alias && i < 0 {
			return lxEADDRNOTAVAIL, false
		}
	}
	if l.host {
		return 0, false
	}
	defer f.changed(l)
	switch req {
	case lxSiocsifflags:
		fl := uint32(int32(int16(rd16(sin))))
		if !alias {
			return f.m.changeFlags(l, fl), false
		}
		if fl&lxIffUp == 0 {
			f.m.delAddr(l, i)
		}
		return 0, false
	case lxSiocsifaddr:
		n := netAddr{family: lxAFInet, ip: beBytes(v), prefix: 32}
		if i >= 0 {
			n.label = a.label
			f.m.delAddr(l, i)
		} else if alias {
			n.label = label
		}
		if l.flags&lxIffP2P == 0 {
			n.prefix = uint8(inetABCLen(v))
			if l.flags&lxIffBroadcast != 0 && n.prefix < 31 {
				n.brd = beBytes(v | ^prefixMask(n.prefix))
			}
		}
		if v>>24 == 127 {
			n.scope = rtScopeHost
		}
		return f.m.addAddr(l, n), false
	case lxSiocsifbrdaddr:
		if a.brd == nil && v == 0 || a.brd != nil && beIP(a.brd) == v {
			return 0, false
		}
		a.brd = nil
		if v != 0 {
			a.brd = beBytes(v)
		}
	case lxSiocsifdstaddr:
		if a.addr4() == v {
			return 0, false
		}
		a.peer = nil
		if v != beIP(a.ip) {
			a.peer = beBytes(v)
		}
	case lxSiocsifnetmask:
		old := prefixMask(a.prefix)
		if old == v {
			return 0, false
		}
		a.prefix = uint8(bits.OnesCount32(v))
		if l.flags&lxIffBroadcast != 0 && a.prefix < 31 && a.brd != nil && beIP(a.brd) == beIP(a.ip)|^old {
			a.brd = beBytes(beIP(a.ip) | ^v)
		}
	}
	// The address leaves and comes back, as Linux deletes and reinserts it;
	// a failed reinsertion loses it.
	f.m.delAddr(l, i)
	a.sec = false
	f.m.addAddr(l, a)
	return 0, false
}

// inetABCLen is the classful prefix length of IPv4 address v, -1 for a
// class D address, as inet_abc_len.
func inetABCLen(v uint32) int {
	switch {
	case v>>24 == 0 || v == 0xffffffff:
		return 0
	case v>>31 == 0:
		return 8
	case v>>30 == 2:
		return 16
	case v>>29 == 6:
		return 24
	case v>>28 == 15:
		return 32
	}
	return -1
}

// badMask is whether v is no netmask: its ones not contiguous from the top.
func badMask(v uint32) bool {
	h := ^v
	return h&(h+1) != 0
}

// in6Ioctl is an INET6 socket's SIOCSIFADDR and SIOCDIFADDR (struct
// in6_ifreq), as addrconf_add_ifaddr and addrconf_del_ifaddr with
// inet6_addr_add and inet6_addr_del, and its SIOCSIFDSTADDR, which only a SIT
// tunnel takes. An address is added to a link with IPv6 (EINVAL below its
// minimum MTU, EACCES with disable_ipv6) unless it is ::, multicast, or ::1
// on a link other than a loopback (EADDRNOTAVAIL), or the link holds it
// (EEXIST); another link may hold it too.
func (g *dguest) in6Ioctl(req, arg uint64, netns int32) int64 {
	if req != lxSiocsifdstaddr && !g.netCapable(netns, capNetAdmin) {
		return sErr(lxEPERM)
	}
	b, err := g.readMem(arg, in6IfreqSize)
	if err != nil {
		return sErr(lxEFAULT)
	}
	if req == lxSiocsifdstaddr {
		return sErr(lxENODEV)
	}
	ip, plen, idx := b[:16], le32(b[16:]), int32(le32(b[20:]))
	if plen > 128 {
		return sErr(lxEINVAL)
	}
	f := g.ifNetOf(netns)
	defer f.done()
	l := f.byIndex(idx)
	if l == nil {
		return sErr(lxENODEV)
	}
	noIPv6 := !l.loop && l.mtu < ipv6MinMTU
	if req == lxSiocdifaddr {
		if noIPv6 {
			return sErr(lxENXIO)
		}
		for i, a := range l.addrs {
			if a.family == lxAFInet6 && a.prefix == uint8(plen) && string(a.ip) == string(ip) {
				if !l.host {
					f.m.delAddr(l, i)
				}
				return 0
			}
		}
		return sErr(lxEADDRNOTAVAIL)
	}
	switch {
	case noIPv6:
		return sErr(lxEINVAL)
	case l.v6off != 0:
		return sErr(lxEACCES)
	case !l.takes6(ip):
		return sErr(lxEADDRNOTAVAIL)
	}
	if !l.host {
		return sErr(f.m.addAddr(l, netAddr{family: lxAFInet6, ip: ip, prefix: uint8(plen)}))
	}
	for _, a := range l.addrs {
		if a.family == lxAFInet6 && string(a.ip) == string(ip) {
			return sErr(lxEEXIST)
		}
	}
	return 0
}

// ifconf fills struct ifconf {int ifc_len; char *ifc_buf} as dev_ifconf and
// inet_gifconf: an ifreq of label and address for each IPv4 address of the
// namespace's interfaces, as many as fit; a NULL buffer asks only for the
// length needed.
func (g *dguest) ifconf(arg uint64, netns int32) int64 {
	b, err := g.readMem(arg, 16)
	if err != nil {
		return sErr(lxEFAULT)
	}
	room, buf := int(int32(le32(b))), le64(b[8:])
	var out []byte
	f := g.ifNetOf(netns)
	for _, l := range f.all() {
		for i := range l.addrs {
			a := &l.addrs[i]
			if a.family != lxAFInet {
				continue
			}
			r := make([]byte, ifreqSize)
			copy(r[:15], l.label(a))
			r[16] = lxAFInet
			copy(r[20:24], a.ip)
			out = append(out, r...)
		}
	}
	f.done()
	if buf != 0 {
		out = out[:min(len(out), max(room, 0)/ifreqSize*ifreqSize)]
		if err := g.writeMem(buf, out); err != nil {
			return sErr(lxEFAULT)
		}
	}
	put32(b, uint32(len(out)))
	if err := g.writeMem(arg, b[:4]); err != nil {
		return sErr(lxEFAULT)
	}
	return 0
}
