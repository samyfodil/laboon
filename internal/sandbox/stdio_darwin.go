//go:build darwin

package sandbox

import (
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// kickSignal has a stub route its pending signals to its threads.
const kickSignal = unix.SIGUSR1

const (
	ioctlGetTermios  = unix.TIOCGETA
	ioctlSetTermiosW = unix.TIOCSETAW
)

func isHostTTY(fd int) bool {
	_, err := unix.IoctlGetTermios(fd, unix.TIOCGETA)
	return err == nil
}

func hostPtsNum(host string) (int, bool) {
	s, ok := strings.CutPrefix(host, "/dev/ttys")
	if !ok || s == "" {
		return 0, false
	}
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

// ttyRdev is the Linux st_rdev of a host terminal or well-known device node
// (Darwin numbers them differently), or false for any other device.
func ttyRdev(fi os.FileInfo) (uint64, bool) {
	if n, ok := hostPtsNum("/dev/" + fi.Name()); ok {
		return lxMakedev(136, uint64(n)), true
	}
	switch fi.Name() {
	case "null":
		return lxMakedev(1, 3), true
	case "zero":
		return lxMakedev(1, 5), true
	case "random":
		return lxMakedev(1, 8), true
	case "urandom":
		return lxMakedev(1, 9), true
	case "tty":
		return lxMakedev(5, 0), true
	case "ptmx":
		return lxMakedev(5, 2), true
	}
	return 0, false
}
