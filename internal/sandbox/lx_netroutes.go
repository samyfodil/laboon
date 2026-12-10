//go:build darwin || linux || windows

package sandbox

import (
	"bytes"
	"slices"
	"time"
)

const (
	rtnlFamilyIPMR  = 128
	rtnlFamilyIP6MR = 129

	ip6RtPrioAddrconf = 256  // IP6_RT_PRIO_ADDRCONF
	ip6RtPrioUser     = 1024 // IP6_RT_PRIO_USER
)

// kernelRoutes4 is the IPv4 routes fib_add_ifaddr gives m's addresses: each
// address a local route, up or down; and while its link is up, an explicit
// broadcast address's route, and a primary's prefix route and its subnet's
// broadcast. A loopback's prefix route is a local one, which survives the
// loopback going down (lpfx); the others go with it (fib_sync_down_dev).
func (m *netModel) kernelRoutes4() []netRoute {
	var rs []netRoute
	add := addOnce(&rs)
	for _, l := range m.links {
		up := l.flags&lxIffUp != 0
		for i := range l.addrs {
			a := &l.addrs[i]
			if a.family != lxAFInet {
				continue
			}
			mask := prefixMask(a.prefix)
			prefix := a.addr4() & mask
			prim := a
			if a.sec {
				for j := range l.addrs {
					b := &l.addrs[j]
					if b.family == lxAFInet && !b.sec && b.prefix == a.prefix && b.addr4()&mask == prefix {
						prim = b
						break
					}
				}
			}
			src := prim.ip
			at := max(a.seq, l.upSeq)
			kr := func(table uint32, typ uint8, dst uint32, plen uint8, seq uint64) netRoute {
				scope := uint8(rtScopeLink)
				if typ == rtnLocal {
					scope = rtScopeHost
				}
				return netRoute{family: lxAFInet, table: table, rtype: typ, scope: scope, proto: rtProtoKernel,
					dst: beBytes(dst), dstLen: plen, oif: l.index, prefsrc: src, seq: seq}
			}
			add(kr(rtTableLocal, rtnLocal, beIP(a.ip), 32, a.seq))
			if a.brd != nil && up && beIP(a.brd) != 0xffffffff && beIP(a.brd) != 0 {
				add(kr(rtTableLocal, rtnBroadcast, beIP(a.brd), 32, at))
			}
			if prefix>>24 == 0 || a.sec || prefix == beIP(a.ip) && a.prefix == 32 {
				continue
			}
			switch {
			case a.flags&ifaFNoprefixroute != 0:
			case l.loop && a.lpfx:
				add(kr(rtTableLocal, rtnLocal, prefix, a.prefix, at))
			case !l.loop && up:
				add(kr(rtTableMain, rtnUnicast, prefix, a.prefix, at))
			}
			if up && a.prefix < 31 {
				add(kr(rtTableLocal, rtnBroadcast, prefix|^mask, 32, at))
			}
		}
	}
	return rs
}

// kernelRoutes6 is the IPv6 routes addrconf gives m's links: each address a
// local route in the local table once duplicate address detection is done
// with it (ip6_ins_rt of its rt) and, short of /128 and without
// IFA_F_NOPREFIXROUTE, its prefix's in the main table
// (addrconf_prefix_route); a configured link fe80::/64 (addrconf_addr_gen),
// and a link other than a loopback with IPv6 ff00::/8 (addrconf_add_mroute).
func (m *netModel) kernelRoutes6() []netRoute {
	var rs []netRoute
	add := addOnce(&rs)
	now := time.Now()
	kr := func(l *netLink, table uint32, typ uint8, dst []byte, plen uint8, prio uint32, seq uint64) netRoute {
		return netRoute{family: lxAFInet6, table: table, rtype: typ, proto: rtProtoKernel, dst: dst, dstLen: plen,
			oif: l.index, priority: prio, seq: seq}
	}
	for _, l := range m.links {
		for i := range l.addrs {
			a := &l.addrs[i]
			if a.family != lxAFInet6 {
				continue
			}
			if !a.tentative(now) {
				add(kr(l, rtTableLocal, rtnLocal, a.ip, 128, 0, a.seq))
			}
			if a.prefix < 128 && a.flags&ifaFNoprefixroute == 0 {
				add(kr(l, rtTableMain, rtnUnicast, mask6(a.ip, a.prefix), a.prefix, ip6RtPrioAddrconf, a.seq))
			}
		}
		if l.ready && !l.loop {
			add(kr(l, rtTableMain, rtnUnicast, []byte{0xfe, 0x80, 15: 0}, 64, ip6RtPrioAddrconf, l.llSeq))
		}
		if l.mSeq != 0 {
			add(kr(l, rtTableLocal, rtnMulticast, []byte{0xff, 15: 0}, 8, ip6RtPrioAddrconf, l.mSeq))
		}
	}
	return rs
}

// addOnce is an append to rs that skips a route rs has, keeping the older of
// the two: the kernel's second insertion of one finds it there (EEXIST).
func addOnce(rs *[]netRoute) func(netRoute) {
	at := map[string]int{}
	return func(r netRoute) {
		k := string([]byte{byte(r.table), r.rtype, r.dstLen}) + string(beBytes(uint32(r.oif))) + string(r.dst) + string(r.prefsrc)
		if i, ok := at[k]; ok {
			(*rs)[i].seq = min((*rs)[i].seq, r.seq)
			return
		}
		at[k] = len(*rs)
		*rs = append(*rs, r)
	}
}

// mask6 is ip's first plen bits.
func mask6(ip []byte, plen uint8) []byte {
	out := make([]byte, 16)
	for i := 0; i < 16 && plen > 0; i++ {
		b := min(plen, 8)
		out[i] = ip[i] & (0xff << (8 - b))
		plen -= b
	}
	return out
}

// tableID is the table r is in: a route added without one is main's.
func (r *netRoute) tableID() uint32 {
	if r.table == 0 {
		return rtTableMain
	}
	return r.table
}

// key is r's destination masked to its prefix.
func (r *netRoute) key() []byte {
	n := ipLen(r.family)
	dst := make([]byte, n)
	copy(dst, r.dst)
	if r.family == lxAFInet {
		return beBytes(beIP(dst) & prefixMask(r.dstLen))
	}
	return mask6(dst, r.dstLen)
}

// fibRoutes is m's routes of family, the kernel's and the guest's, as a dump
// lists them: table by table in the order of their hash (the id's low byte),
// each in its tree's order. IPv4's trie goes by destination, a longer prefix
// first within one; IPv6's tree walk visits a prefix after the longer ones
// within it. Routes of one prefix go by metric, then in the order they were
// added.
func (m *netModel) fibRoutes(family int) []netRoute {
	var rs []netRoute
	switch family {
	case lxAFInet:
		rs = m.kernelRoutes4()
	case lxAFInet6:
		rs = m.kernelRoutes6()
	}
	for _, r := range m.routes {
		if r.family == family {
			rs = append(rs, r)
		}
	}
	slices.SortStableFunc(rs, func(a, b netRoute) int {
		if ta, tb := a.tableID()&0xff, b.tableID()&0xff; ta != tb {
			return int(ta) - int(tb)
		}
		if c := prefixOrder(family, a.key(), a.dstLen, b.key(), b.dstLen); c != 0 {
			return c
		}
		if pa, pb := a.metric(), b.metric(); pa != pb {
			return cmpU32(pa, pb)
		}
		return cmpU64(a.seq, b.seq)
	})
	return rs
}

// prefixOrder orders two prefixes as family's route tree does.
func prefixOrder(family int, a []byte, alen uint8, b []byte, blen uint8) int {
	if family == lxAFInet {
		if c := bytes.Compare(a, b); c != 0 {
			return c
		}
		return int(blen) - int(alen)
	}
	common := min(alen, blen)
	if c := bytes.Compare(mask6(a, common), mask6(b, common)); c != 0 {
		return c
	}
	return int(blen) - int(alen)
}

func cmpU64(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// metric is r's priority as the kernel keeps it: an IPv6 route added
// without one has IP6_RT_PRIO_USER.
func (r *netRoute) metric() uint32 {
	if r.family == lxAFInet6 && r.priority == 0 && r.proto != rtProtoKernel {
		return ip6RtPrioUser
	}
	return r.priority
}

// rtmsg is r's RTM_NEWROUTE body, as fib_dump_info and rt6_fill_node make
// it: IPv6's have a metric and a preference always, and the universe scope.
// flags is its nexthop's flags (nhFlags).
func (r *netRoute) rtmsg(flags uint32) []byte {
	id := r.tableID()
	table := byte(id)
	if id > 255 {
		table = rtTableCompat
	}
	proto := r.proto
	if proto == 0 {
		proto = rtProtoStatic
	}
	rtype := r.rtype
	if rtype == 0 {
		rtype = rtnUnicast
	}
	scope := r.scope
	if r.family == lxAFInet6 {
		scope = rtScopeUniv
	}
	u32 := func(v uint32) []byte {
		var b [4]byte
		put32(b[:], v)
		return b[:]
	}
	b := []byte{byte(r.family), r.dstLen, 0, 0, table, proto, scope, rtype, 0, 0, 0, 0} // struct rtmsg
	put32(b[8:], flags)
	b = append(b, rtattr(rtaTable, u32(id))...)
	if r.dstLen > 0 {
		b = append(b, rtattr(rtaDst, r.key())...)
	}
	if p := r.metric(); p != 0 || r.family == lxAFInet6 {
		b = append(b, rtattr(rtaPriority, u32(p))...)
	}
	if r.prefsrc != nil {
		b = append(b, rtattr(rtaPrefsrc, r.prefsrc)...)
	}
	if r.gateway != nil {
		b = append(b, rtattr(rtaGateway, r.gateway)...)
	}
	if r.oif != 0 {
		b = append(b, rtattr(rtaOif, u32(uint32(r.oif)))...)
	}
	if r.family == lxAFInet6 {
		b = append(b, rtattr(rtaPref, []byte{0})...) // ICMPV6_ROUTER_PREF_MEDIUM
	}
	return b
}
