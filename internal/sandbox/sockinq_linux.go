package sandbox

import "golang.org/x/sys/unix"

// sockInq is SIOCINQ of a host socket, which the host's is.
func sockInq(fd int, _ bool) (int, error) { return unix.IoctlGetInt(fd, hostFIONREAD) }
