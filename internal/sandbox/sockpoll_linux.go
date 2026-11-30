package sandbox

// sockLevel is socket d's readiness: its host socket's, readable too when its
// side of the run's own loopback is.
//
// A vnet TCP socket whose peer closed while its own write side is open is the
// exception (vnetHalfOpen): its readiness is TCP's CLOSE_WAIT, readable and
// writable, without the hangup the unix stream behind it reports.
func sockLevel(d *dfile) uint16 {
	m := hostLevel(hostFd(d.f), 0)
	if d.sk.vlo != nil {
		m |= hostLevel(hostFd(d.sk.vlo), 0) & (lxPollIn | lxPollRdnorm)
	}
	if m&lxPollHup != 0 && vnetHalfOpen(d) {
		return lxPollIn | lxPollRdnorm | lxPollRdhup | lxPollOut | lxPollWrnorm
	}
	return m
}

// vnetHalfOpen reports whether d is a connected vnet TCP socket whose own
// write side is open. When its peer closes, the unix stream behind it hangs
// up (Linux's unix_release_sock shuts both its directions), where TCP (CLOSE_WAIT) reads the end and stays writable, and hangs up
// only once its own write side is shut too.
func vnetHalfOpen(d *dfile) bool {
	if !vnetStream(d) {
		return false
	}
	d.sk.mu.Lock()
	defer d.sk.mu.Unlock()
	return d.sk.peer != nil && !d.sk.listening && !d.sk.wrShut
}
