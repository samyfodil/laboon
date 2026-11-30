package hostfs

import (
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

func lutimesAt(dir *os.File, name string, at, mt time.Time) error {
	h, _, err := ntCreate(windows.Handle(dir.Fd()), name, windows.FILE_WRITE_ATTRIBUTES, shareAll, 0, windows.FILE_OPEN, 0)
	if err != nil {
		return &os.PathError{Op: "lutimes", Path: name, Err: err}
	}
	defer windows.CloseHandle(h)
	return setTimes(h, syscall.NsecToTimespec(at.UnixNano()), syscall.NsecToTimespec(mt.UnixNano()))
}
