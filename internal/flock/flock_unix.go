//go:build !windows

// Package flock locks a file across processes.
package flock

import (
	"os"

	"golang.org/x/sys/unix"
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
	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX)
		if err != unix.EINTR {
			break
		}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}
