//go:build darwin || linux

package sandbox

// netlinkSock is whether d is a netlink socket, which a SIGEV_THREAD
// registration wakes (netlink_getsockbyfilp).
func netlinkSock(d *dfile) bool { return d.sk != nil && d.sk.nl != nil }

// netlinkDeliver queues b on netlink socket d, as from the kernel.
func netlinkDeliver(d *dfile, b []byte) { d.sk.nl.put(b) }
