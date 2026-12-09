package sandbox

// netlinkSock is whether d is a netlink socket, which a SIGEV_THREAD
// registration wakes (netlink_getsockbyfilp).
func netlinkSock(d *dfile) bool { return d.sk != nil && d.sk.family == lxAFNetlink }

// netlinkDeliver queues b on netlink socket d, as from the kernel.
func netlinkDeliver(d *dfile, b []byte) {
	s := d.sk
	s.n.mu.Lock()
	defer s.n.mu.Unlock()
	s.rx.push(sockSeg{b: b, from: sockaddrNl(0)})
	s.n.changed(s)
}
