//go:build darwin || linux || windows

package sandbox

import (
	"bytes"
	"fmt"
	"net"
	"time"
)

// /proc/<pid>/net as Linux shows the network namespace of task t: the run's
// own namespace its host interfaces, live, and the links a guest made there;
// any other namespace its model. /proc/net is self/net.

func procNet(t *dguest) *pnode {
	return pdir(func() []pchild {
		return []pchild{
			{"if_inet6", pfileR(func(r *dguest) []byte { return r.procIfInet6(t) })},
			{"route", pfileR(func(r *dguest) []byte { return r.procRoute(t) })},
			{"dev", pfileR(func(r *dguest) []byte { return r.procNetDev(t) })},
			{"tcp", pstr("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")},
			{"tcp6", pstr("  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")},
			{"udp", pstr("   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n")},
			{"udp6", pstr("  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n")},
			{"unix", pstr("Num       RefCount Protocol Flags    Type St Inode Path\n")},
		}
	})
}

// withNetModel runs fn on the model of t's namespace, n.mu held; host is
// whether that is the run's own namespace, whose real interfaces are
// reported live beside it. A namespace that has ended shows nothing.
func (g *dguest) withNetModel(t *dguest, fn func(m *netModel, host bool)) {
	netns := t.netns()
	if !g.dfs.netHoldLive(netns) {
		return
	}
	defer g.dfs.netRelease(netns)
	n := g.netState()
	n.mu.Lock()
	defer n.mu.Unlock()
	fn(n.linkModel(netns), netns == 0)
}

// addrScope6 is ipv6_addr_scope: the scope bits of __ipv6_addr_type.
func addrScope6(ip []byte) byte {
	switch {
	case ip[0]&0xe0 != 0 && ip[0]&0xe0 != 0xe0:
		return 0
	case ip[0] == 0xfe && ip[1]&0xc0 == 0x80:
		return 0x20
	case ip[0] == 0xfe && ip[1]&0xc0 == 0xc0:
		return 0x40
	case string(ip) == string(net.IPv6loopback):
		return 0x10
	case string(ip[:12]) == string(make([]byte, 12)):
		return 0x80 // IPV6_ADDR_COMPATv4
	}
	return 0
}

// procIfInet6 is /proc/net/if_inet6 (if6_seq_show): each IPv6 address with
// its link's index, its prefix length, scope and flags, and the link's name.
// Linux walks a hash of the addresses salted per namespace, so it promises no
// order; these are in each link's order, links in index order.
func (g *dguest) procIfInet6(t *dguest) []byte {
	var b bytes.Buffer
	line := func(ip []byte, idx int, plen byte, flags uint32, name string) {
		fmt.Fprintf(&b, "%x %02x %02x %02x %02x %8s\n", ip, idx, plen, addrScope6(ip), byte(flags), name)
	}
	g.withNetModel(t, func(m *netModel, host bool) {
		if host {
			for _, ifc := range g.guestIfaces() {
				addrs, err := ifc.Addrs()
				if err != nil {
					continue
				}
				for _, a := range addrs {
					ipn, ok := a.(*net.IPNet)
					if !ok || ipn.IP.To4() != nil {
						continue
					}
					ones, _ := ipn.Mask.Size()
					line(ipn.IP.To16(), ifc.Index, byte(ones), ifaFPermanent, ifc.Name)
				}
			}
		}
		now := time.Now()
		for _, l := range m.links {
			for _, a := range l.addrs {
				if a.family == lxAFInet6 {
					line(a.ip, int(l.index), a.prefix, a.ifaFlags(now), l.name)
				}
			}
		}
	})
	return b.Bytes()
}

// procNetDev is /proc/net/dev (dev_seq_show): each link in the namespace's
// order, its counters zero, as laboon counts no traffic.
func (g *dguest) procNetDev(t *dguest) []byte {
	b := bytes.NewBufferString("Inter-|   Receive                                                |  Transmit\n" +
		" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n")
	line := func(name string) {
		fmt.Fprintf(b, "%6s: %7d %7d %4d %4d %4d %5d %10d %9d %8d %7d %4d %4d %4d %5d %7d %10d\n", name, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	}
	g.withNetModel(t, func(m *netModel, host bool) {
		if host {
			for _, ifc := range g.guestIfaces() {
				line(ifc.Name)
			}
		}
		for _, l := range m.links {
			line(l.name)
		}
	})
	return b.Bytes()
}

// procRoute is /proc/net/route (fib_route_seq_show): the IPv4 main table's
// routes in its trie's order (fibRoutes), broadcast and multicast ones left
// out. Each line is padded to 127 bytes.
func (g *dguest) procRoute(t *dguest) []byte {
	const rtfUp, rtfGateway, rtfHost, rtfReject = 0x1, 0x2, 0x4, 0x200
	var b bytes.Buffer
	fmt.Fprintf(&b, "%-127s\n", "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT")
	g.withNetModel(t, func(m *netModel, _ bool) {
		for _, r := range m.fibRoutes(lxAFInet) {
			if r.tableID() != rtTableMain || r.rtype == rtnBroadcast || r.rtype == rtnMulticast {
				continue
			}
			dst, gw, mask := beIP(r.key()), uint32(0), prefixMask(r.dstLen)
			if r.gateway != nil {
				gw = beIP(r.gateway)
			}
			dev := "*"
			if l := m.byIndex(r.oif); l != nil {
				dev = l.name
			} else if l := m.gatewayLink(gw); l != nil {
				dev = l.name
			}
			f := uint32(rtfUp)
			if r.rtype == rtnUnreachable || r.rtype == rtnProhibit {
				f |= rtfReject
			}
			if gw != 0 {
				f |= rtfGateway
			}
			if mask == 0xffffffff {
				f |= rtfHost
			}
			s := fmt.Sprintf("%s\t%08X\t%08X\t%04X\t%d\t%d\t%d\t%08X\t%d\t%d\t%d", dev, le32(beBytes(dst)), le32(beBytes(gw)), f, 0, 0, r.priority, le32(beBytes(mask)), 0, 0, 0)
			fmt.Fprintf(&b, "%-127s\n", s)
		}
	})
	return b.Bytes()
}

func cmpU32(a, b uint32) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// gatewayLink is the up link whose primary IPv4 subnet holds gw, which a
// route through gw without a device goes out of (fib_check_nh), nil for none.
func (m *netModel) gatewayLink(gw uint32) *netLink {
	if gw == 0 {
		return nil
	}
	for _, l := range m.links {
		if l.flags&lxIffUp == 0 {
			continue
		}
		for i := range l.addrs {
			a := &l.addrs[i]
			if a.family == lxAFInet && !a.sec && (a.addr4()^gw)&prefixMask(a.prefix) == 0 {
				return l
			}
		}
	}
	return nil
}
