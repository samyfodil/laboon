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
