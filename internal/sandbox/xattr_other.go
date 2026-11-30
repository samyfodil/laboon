//go:build linux || windows

package sandbox

func init() {
	for nr := uint64(lxSetxattr); nr <= lxFremovexattr; nr++ {
		op, kind := (nr-lxSetxattr)/3, (nr-lxSetxattr)%3 // path, lpath, fd
		syscalls[nr] = func(g *dguest, a [6]uint64) int64 { return g.noXattrCall(op, kind, a) }
	}
}
