package sandbox

import (
	"bytes"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

func hostUnlockpt(m *os.File) error {
	if err := unix.IoctlSetInt(hostFd(m), unix.TIOCPTYGRANT, 0); err != nil {
		return err
	}
	return unix.IoctlSetInt(hostFd(m), unix.TIOCPTYUNLK, 0)
}

func hostPtsName(m *os.File) (string, error) {
	var buf [128]byte
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(hostFd(m)), unix.TIOCPTYGNAME, uintptr(unsafe.Pointer(&buf[0]))); e != 0 {
		return "", e
	}
	return string(buf[:bytes.IndexByte(buf[:], 0)]), nil
}
