package flock

import (
	"os"

	"golang.org/x/sys/windows"
)

// Lock holds an exclusive lock on p, creating it, until unlock; another
// process taking it waits, and a process that dies lets go.
func Lock(p string) (unlock func(), err error) {
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	return Hold(f)
}

// Hold is Lock on the open file f, which unlock closes; f is closed on error.
func Hold(f *os.File) (unlock func(), err error) {
	ol := new(windows.Overlapped)
	if err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, ^uint32(0), ^uint32(0), ol); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}
