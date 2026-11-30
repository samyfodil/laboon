//go:build linux || darwin

package main

import "golang.org/x/sys/unix"

// saveTerminal records the settings of each standard fd that is a terminal
// and returns what puts back any that changed, while laboon is in that
// terminal's foreground (from the background, setting them would stop it).
func saveTerminal() func() {
	type saved struct {
		fd int
		t  *unix.Termios
	}
	var ts []saved
	for fd := range 3 {
		if t, err := unix.IoctlGetTermios(fd, ioctlGetTermios); err == nil {
			ts = append(ts, saved{fd, t})
		}
	}
	return func() {
		for _, s := range ts {
			cur, err := unix.IoctlGetTermios(s.fd, ioctlGetTermios)
			if err != nil || *cur == *s.t {
				continue
			}
			if fg, err := unix.IoctlGetInt(s.fd, unix.TIOCGPGRP); err == nil && fg == unix.Getpgrp() {
				unix.IoctlSetTermios(s.fd, ioctlSetTermios, s.t)
			}
		}
	}
}
