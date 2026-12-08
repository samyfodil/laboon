//go:build darwin || windows

package sandbox

import "syscall"

// Linux's pipefs device number.
const pipefsDev = 0xe

// pipeStat is fstat of a pipe end with no node: a supervisor pipe's pipefs
// inode, which both its ends share (the host pipes behind them are not one
// object), else its host object's.
func (g *dguest) pipeStat(d *dfile) (lxStat, lxErrno) {
	p := d.pipe
	if p == nil || p.ino == 0 {
		return g.hostKindStat(d)
	}
	t := syscall.NsecToTimespec(p.born)
	st := lxStat{dev: pipefsDev, ino: p.ino, mode: lxSIFIFO | 0o600, nlink: 1, uid: p.uid, gid: p.gid, blksize: 4096, atime: t, mtime: t, ctime: t}
	d.attrs().over(&st)
	return st, 0
}
