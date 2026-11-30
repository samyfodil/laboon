package sandbox

import (
	"os"

	"github.com/samyfodil/laboon/filesystems/hostfs"
	"golang.org/x/sys/unix"
)

// kickSignal has a stub route its pending signals to its threads.
const kickSignal = unix.SIGURG

const (
	ioctlGetTermios  = unix.TCGETS
	ioctlSetTermiosW = unix.TCSETSW
)

func isHostTTY(fd int) bool {
	_, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	return err == nil
}

// ttyRdev is the Linux st_rdev of a host device node: the host's own.
func ttyRdev(fi os.FileInfo) (uint64, bool) {
	if st, ok := hostfs.StatOf(fi); ok && st.Mode()&unix.S_IFMT == unix.S_IFCHR {
		return st.Rdev(), true
	}
	return 0, false
}
