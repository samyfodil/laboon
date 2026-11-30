package sandbox

// Windows waits on pipes, sockets, host streams and epolls through its own
// readiness bus (poll_windows.go).

func (streamOps) poll(*dguest, *dfile, *waiter) (uint16, pollKind) { return 0, pollHost }

func (epOps) poll(*dguest, *dfile, *waiter) (uint16, pollKind) { return 0, pollHost }
