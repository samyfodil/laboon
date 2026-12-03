//go:build darwin || linux

package hostfs

import (
	"os"

	"golang.org/x/sys/unix"
)

// hostFd is the host file descriptor backing f, or -1.
func hostFd(f *os.File) int {
	fd := -1
	if rc, err := f.SyscallConn(); err == nil {
		rc.Control(func(h uintptr) { fd = int(h) })
	}
	return fd
}

func closeHandleFd(fd int) { unix.Close(fd) }

// dupHandleFd is a descriptor of f's object for a handle to own.
func dupHandleFd(f *os.File) (int, error) {
	return unix.FcntlInt(fdOf(f), unix.F_DUPFD_CLOEXEC, 0)
}

// nofileLimit is the process's soft descriptor limit.
func nofileLimit() int {
	var r unix.Rlimit
	if unix.Getrlimit(unix.RLIMIT_NOFILE, &r) != nil {
		return 1024
	}
	return int(min(r.Cur, 1<<20))
}
