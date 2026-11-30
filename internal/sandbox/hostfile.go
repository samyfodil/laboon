//go:build darwin || linux || windows

package sandbox

import (
	"os"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/hostfs"
)

// hostDupOf is an owned duplicate of the descriptor behind f, named name: the
// stream plane of a host special whose bytes the supervisor moves itself, as
// it does a pipe's (a directory, FIFO, device or O_PATH pin). The caller
// closes it; f stays open until its own Close.
func hostDupOf(f core.File, name string) (*os.File, bool) {
	h, ok := f.(hostStreamer)
	if !ok {
		return nil, false
	}
	nf, e := dupFd(int(h.HostFd()), name)
	return nf, e == 0
}

// hostStreamer is a host-backed File whose descriptor a host special's
// stream plane is duplicated from (hostDupOf).
type hostStreamer interface{ HostFd() uintptr }

// hostBacked reports whether f is a host object's (hostStreamer).
func hostBacked(f core.File) bool {
	_, ok := f.(hostStreamer)
	return ok
}

// reopenedFile is the description for f, a fresh host open of the object an
// O_PATH descriptor pins: a regular file is a host-backed File on it, at its
// own offset; anything else is a host stream.
func reopenedFile(f *os.File, gp string) *dfile {
	if fi, err := f.Stat(); err == nil && fi.Mode().IsRegular() {
		vf := hostfs.Inherited(f)
		return &dfile{vf: vf, hf: vf, gp: gp, stub: -1}
	}
	return &dfile{f: f, gp: gp, stub: -1, ops: hostStreamOps{}}
}

// withMapObject runs fn with the host object f maps from (core.Mapper),
// lent for fn's length only. ok is false for a File the host cannot map
// itself, which is mapped from its ReadAt instead.
func withMapObject(f core.File, write bool, fn func(fd int) error) (ok bool, err error) {
	m, ok := f.(core.Mapper)
	if !ok {
		return false, nil
	}
	return true, m.WithMapping(write, func(o core.MapObject) error { return fn(int(o)) })
}

// inheritedFile is the guest's open file for f, a caller's stdio file, if it is
// a regular file: a host-backed File on the supervisor's own duplicate of it,
// whose offset is the caller's open file description's (core.OffsetHolder), so
// the guest's reads, writes and seeks move the offset the caller sees, and its
// fstat, ftruncate and O_APPEND are the file's. nil for anything else.
func inheritedFile(f *os.File) *dfile {
	if f == nil {
		return nil
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	nf, e := dupFd(hostFd(f), f.Name())
	if e != 0 {
		return nil
	}
	vf := hostfs.Inherited(nf)
	d := &dfile{vf: vf, hf: vf, stub: -1}
	if fl, ok := hostStatusFlags(nf); ok {
		d.fx.oflags, d.fx.hasFlags = fl|lxOLargefile, true
	}
	return d
}

// withMapObject runs fn with the host object d's file maps from: a
// supervisor-owned object's own descriptor, else its File's (core.Mapper).
// ok is false for a file with neither.
func (d *dfile) withMapObject(write bool, fn func(fd int) error) (ok bool, err error) {
	if d.f != nil {
		return true, fn(hostFd(d.f))
	}
	if d.vf == nil {
		return false, nil
	}
	return withMapObject(d.vf, write, fn)
}

// hostObj lends the host object a file's content is mapped from to fn, for
// fn's length; false when there is none.
type hostObj func(fn func(fd int)) bool

// mapObj is d's hostObj: its withMapObject for a read mapping.
func (d *dfile) mapObj(fn func(fd int)) bool {
	ok, err := d.withMapObject(false, func(fd int) error { fn(fd); return nil })
	return ok && err == nil
}

// held reports whether the supervisor holds d's object (a descriptor, a
// regular file's backing or a kind of its own), which stub-served stdio is not.
func (d *dfile) held() bool {
	return d.f != nil || d.vf != nil || d.ops != nil && !d.fx.opath && d.stub < 0
}

// fsFile is d's filesystem handle: a host-backed object's, or a non-host
// regular file's backing; nil for a supervisor-owned object.
func (d *dfile) fsFile() core.File {
	if d.hf != nil {
		return d.hf
	}
	return d.vf
}

// hostStat returns the open file's portable type bits and size. A guest
// filesystem object (hf set) is read through its vfs handle, so the sandbox
// never interprets host metadata itself; a supervisor-owned object (memfd, pipe,
// device, socket) is read from its own descriptor, which it owns. The mode's
// type and permission bits and the size are portable across platforms; callers
// that need the full Linux stat (identity, rdev) go through hf.Stat.
func (d *dfile) hostStat() (os.FileMode, int64, error) {
	if h := d.fsFile(); h != nil {
		info, err := h.Stat()
		if err != nil {
			return 0, 0, err
		}
		return info.Mode(), info.Size(), nil
	}
	if d.f == nil {
		return 0, 0, os.ErrInvalid
	}
	fi, err := d.f.Stat()
	if err != nil {
		return 0, 0, err
	}
	return fi.Mode(), fi.Size(), nil
}

// hostDevIno returns the open file's device and inode numbers (a Linux dev_t and
// ino). A filesystem object's identity comes through its vfs handle; a
// supervisor-owned object (memfd, device) reports its own descriptor's. Zero on
// error, so callers must not treat an all-zero result as a real identity.
func (d *dfile) hostDevIno() (dev, ino uint64) {
	if h := d.fsFile(); h != nil {
		info, err := h.Stat()
		if err != nil {
			return 0, 0
		}
		id := info.ID()
		return id.Dev, id.Ino
	}
	if d.f != nil {
		if fi, err := hostfs.FileStat(d.f); err == nil {
			return HostDevIno(fi)
		}
	}
	return 0, 0
}

// guestDevIno is the open file's identity as its fstat reports it: a special's
// or a regular file's vfs node's (the overlay's, kept across copy-up), else the
// handle's (hostDevIno).
func (d *dfile) guestDevIno() (dev, ino uint64) {
	if d.sn != nil {
		id := d.sn.ID()
		return id.Dev, id.Ino
	}
	if d.vf != nil && d.vn != nil {
		id := d.vn.ID()
		return id.Dev, id.Ino
	}
	return d.hostDevIno()
}
