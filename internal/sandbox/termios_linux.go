package sandbox

import "golang.org/x/sys/unix"

// A host terminal's settings seed the guest's terminal (console_unix.go); on
// Linux its struct termios is the guest's own.

const hostFIONREAD = unix.TIOCINQ

func toLxTermios(d *unix.Termios) *lxTermios {
	t := &lxTermios{iflag: d.Iflag, oflag: d.Oflag, cflag: d.Cflag, lflag: d.Lflag, line: d.Line,
		ispeed: d.Ispeed, ospeed: d.Ospeed}
	copy(t.cc[:], d.Cc[:])
	return t
}
