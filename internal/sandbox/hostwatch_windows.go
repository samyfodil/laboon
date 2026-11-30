package sandbox

// hostWatch is the unix host poller's registration of a host-backed kind
// (hostwatch_unix.go); Windows waits through its own readiness bus.
type hostWatch struct{}

func (d *dfile) unwatchHost() {}
