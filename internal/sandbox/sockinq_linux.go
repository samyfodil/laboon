package sandbox

import "golang.org/x/sys/unix"

// sockInq is SIOCINQ of a host socket, which the host's is.
func sockInq(fd int, _ bool) (int, error) { return unix.IoctlGetInt(fd, hostFIONREAD) }

// hostPeeksRights: a peek hands out the descriptors its message carries.
const hostPeeksRights = true

// nextRecord is unused here: Linux has seqpacket sockets of its own (no
// seqPair).
func nextRecord(int) int { return 0 }
