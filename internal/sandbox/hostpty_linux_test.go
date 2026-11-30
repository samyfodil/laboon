package sandbox

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func hostUnlockpt(m *os.File) error { return unix.IoctlSetPointerInt(hostFd(m), unix.TIOCSPTLCK, 0) }

func hostPtsName(m *os.File) (string, error) {
	n, err := unix.IoctlGetInt(hostFd(m), unix.TIOCGPTN)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("/dev/pts/%d", n), nil
}
