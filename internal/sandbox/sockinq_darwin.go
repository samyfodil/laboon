package sandbox

import "golang.org/x/sys/unix"

// sockInq is SIOCINQ of a host socket: the bytes queued on a stream, the next
// datagram's length on any other type, as Linux reports them. Darwin's
// FIONREAD counts every queued datagram with its address; SO_NREAD is the
// first one's data.
func sockInq(fd int, stream bool) (int, error) {
	if stream {
		return unix.IoctlGetInt(fd, hostFIONREAD)
	}
	return unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_NREAD)
}

// hostPeeksRights: Darwin hands out no descriptors to a peek (the message's
// SCM_RIGHTS holds zeros), so a peek that finds some takes the message off
// the host socket and holds it (holdPeeked).
const hostPeeksRights = false

// nextRecord is the length of the datagram a receive on fd takes next.
func nextRecord(fd int) int {
	n, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_NREAD)
	if err != nil {
		return 0
	}
	return n
}
