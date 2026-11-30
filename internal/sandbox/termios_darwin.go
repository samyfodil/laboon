//go:build darwin

package sandbox

import "golang.org/x/sys/unix"

// A host terminal's settings seed the guest's terminal (console_unix.go).
// Darwin's struct termios differs from Linux's in nearly every bit (flag
// positions, the c_cc indices, the "disabled" char, field widths, Linux's
// speed codes in c_cflag vs Darwin's numeric speeds), so it is translated
// here.

// dwFIONREAD is Darwin's FIONREAD, which x/sys does not name.
const dwFIONREAD = 0x4004667f

// bitMap pairs a Linux flag bit (or multi-bit field value) with Darwin's.
type bitMap struct{ lx, dw uint64 }

var iflagMap = []bitMap{
	{0x1, unix.IGNBRK}, {0x2, unix.BRKINT}, {0x4, unix.IGNPAR}, {0x8, unix.PARMRK},
	{0x10, unix.INPCK}, {0x20, unix.ISTRIP}, {0x40, unix.INLCR}, {0x80, unix.IGNCR},
	{0x100, unix.ICRNL}, {0x400, unix.IXON}, {0x800, unix.IXANY}, {0x1000, unix.IXOFF},
	{0x2000, unix.IMAXBEL}, {0x4000, unix.IUTF8},
}

var oflagMap = []bitMap{
	{0x1, unix.OPOST}, {0x4, unix.ONLCR}, {0x8, unix.OCRNL}, {0x10, unix.ONOCR},
	{0x20, unix.ONLRET}, {0x40, unix.OFILL}, {0x80, unix.OFDEL},
	{0x100, unix.NL1}, {0x2000, unix.BS1}, {0x4000, unix.VT1}, {0x8000, unix.FF1},
}

// Multi-bit oflag delay fields: Linux mask, Darwin mask, then value pairs.
var oflagFields = []struct {
	lxMask, dwMask uint64
	vals           []bitMap
}{
	{0x600, unix.CRDLY, []bitMap{{0x200, unix.CR1}, {0x400, unix.CR2}, {0x600, unix.CR3}}},
	{0x1800, unix.TABDLY, []bitMap{{0x800, unix.TAB1}, {0x1000, unix.TAB2}, {0x1800, unix.TAB3}}},
}

var cflagMap = []bitMap{
	{0x40, unix.CSTOPB}, {0x80, unix.CREAD}, {0x100, unix.PARENB}, {0x200, unix.PARODD},
	{0x400, unix.HUPCL}, {0x800, unix.CLOCAL}, {0x80000000, unix.CRTSCTS},
}

var lflagMap = []bitMap{
	{0x1, unix.ISIG}, {0x2, unix.ICANON}, {0x8, unix.ECHO}, {0x10, unix.ECHOE},
	{0x20, unix.ECHOK}, {0x40, unix.ECHONL}, {0x80, unix.NOFLSH}, {0x100, unix.TOSTOP},
	{0x200, unix.ECHOCTL}, {0x400, unix.ECHOPRT}, {0x800, unix.ECHOKE}, {0x1000, unix.FLUSHO},
	{0x4000, unix.PENDIN}, {0x8000, unix.IEXTEN}, {0x10000, unix.EXTPROC},
}

// ccMap pairs Linux c_cc indices with Darwin's.
var ccMap = []struct{ lx, dw int }{
	{0, unix.VINTR}, {1, unix.VQUIT}, {2, unix.VERASE}, {3, unix.VKILL},
	{4, unix.VEOF}, {5, unix.VTIME}, {6, unix.VMIN}, {8, unix.VSTART},
	{9, unix.VSTOP}, {10, unix.VSUSP}, {11, unix.VEOL}, {12, unix.VREPRINT},
	{13, unix.VDISCARD}, {14, unix.VWERASE}, {15, unix.VLNEXT}, {16, unix.VEOL2},
}

// dwVDISABL is Darwin _POSIX_VDISABLE; Linux disables a char with 0.
const dwVDISABL = 0xff

func mapTo(v uint64, m []bitMap, toLx bool) uint64 {
	var out uint64
	for _, b := range m {
		from, to := b.dw, b.lx
		if !toLx {
			from, to = b.lx, b.dw
		}
		if v&from == from {
			out |= to
		}
	}
	return out
}

func toLxTermios(d *unix.Termios) *lxTermios {
	t := &lxTermios{
		iflag: uint32(mapTo(d.Iflag, iflagMap, true)),
		oflag: uint32(mapTo(d.Oflag, oflagMap, true)),
		cflag: uint32(mapTo(d.Cflag, cflagMap, true) | (d.Cflag&unix.CSIZE)>>4),
		// Darwin raises PENDIN itself on every switch to canonical mode
		// (Linux never does), so it would read back as a flag nobody set.
		lflag: uint32(mapTo(d.Lflag&^unix.PENDIN, lflagMap, true)),
	}
	for _, f := range oflagFields {
		for _, v := range f.vals {
			if d.Oflag&f.dwMask == v.dw {
				t.oflag |= uint32(v.lx)
			}
		}
	}
	for _, c := range ccMap {
		v := d.Cc[c.dw]
		if v == dwVDISABL && c.dw != unix.VMIN && c.dw != unix.VTIME {
			v = 0
		}
		t.cc[c.lx] = v
	}
	ocode, _ := baudCode(d.Ospeed)
	t.cflag |= uint32(ocode)
	if d.Ispeed != d.Ospeed {
		icode, _ := baudCode(d.Ispeed)
		t.cflag |= uint32(icode) << 16
	}
	t.ispeed, t.ospeed = uint32(d.Ispeed), uint32(d.Ospeed)
	return t
}

const hostFIONREAD = dwFIONREAD
