//go:build darwin

package sandbox

// sockLevel is socket d's readiness: its host socket's, readable too when its
// side of the run's own loopback is, with a stream socket's hangup
// reinterpreted through sockPollState, because Darwin and Linux disagree on
// when a stream socket has hung up.
func sockLevel(d *dfile) uint16 {
	if st, ok := sockPollState(d, false); ok && st&lxPollHup != 0 {
		return st
	}
	m := hostLevel(hostFd(d.f), 0)
	if d.sk.vlo != nil {
		m |= hostLevel(hostFd(d.sk.vlo), levelRdonly) & (lxPollIn | lxPollRdnorm)
	}
	rev := m & (lxPollIn | lxPollRdnorm | lxPollOut | lxPollWrnorm)
	if m&lxPollErr != 0 && !d.sk.virt { // a vnet socket's stream ends where TCP has no error
		rev |= lxPollErr
	}
	if m&lxPollHup != 0 {
		if st, ok := sockPollState(d, true); ok {
			rev = st | rev&lxPollErr
		} else if m&lxPollErr == 0 {
			rev |= lxPollIn | lxPollRdnorm | lxPollRdhup
		} else {
			rev |= lxPollHup | lxPollRdhup
		}
	}
	return rev
}
