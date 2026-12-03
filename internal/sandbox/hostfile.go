//go:build darwin || linux || windows

package sandbox

import (
	"io"
	"os"
	"sync"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/hostfs"
	"github.com/samyfodil/laboon/internal/namespace"
)

// hostBacked reports whether f is an open host object's handle, which follows
// the object wherever its name goes: its backend lends that object itself
// (core.Mapper) instead of serving it from memory.
func hostBacked(f core.File) bool {
	_, ok := f.(core.Mapper)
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
	if d.ops == nil {
		return false, nil
	}
	return d.ops.mapObject(d, write, func(fd int, _ io.ReaderAt) error { return fn(fd) })
}

// hostObj lends the host object a file's content is mapped from to fn, for
// fn's length; false when there is none.
type hostObj func(fn func(fd int)) bool

// mapObj is d's hostObj: its withMapObject for a read mapping.
func (d *dfile) mapObj(fn func(fd int)) bool {
	ok, err := d.withMapObject(false, func(fd int) error { fn(fd); return nil })
	return ok && err == nil
}

// held reports whether the supervisor holds d's object: a regular file's
// backing or an open file of any kind but O_PATH.
func (d *dfile) held() bool {
	return d.vf != nil || d.ops != nil && !d.fx.opath
}

// vnPin is a regular file description's pin of the node it was opened
// through, taken by its File (core.NodePinner) the first time a link jumps to
// the node, and released with the description.
type vnPin struct {
	mu   sync.Mutex
	rel  func()
	done bool
}

// fileLoc is the node the regular file d was opened through, pinned so it
// reaches d's object after its names are renamed, removed or given to another
// object, with its filesystem; false for a description with none.
func (d *dfile) fileLoc(name string) (namespace.Loc, bool) {
	if d.vf == nil || d.vn == nil || d.nfs == nil || d.fx.unnamed {
		return namespace.Loc{}, false
	}
	d.vpin.mu.Lock()
	if !d.vpin.done && d.vpin.rel == nil {
		d.vpin.rel = core.PinNode(d.vf)
	}
	d.vpin.mu.Unlock()
	return namespace.Loc{FS: d.nfs, Node: d.vn, Path: name}, true
}

// unpin releases d's pin of its node, for good.
func (d *dfile) unpin() {
	d.vpin.mu.Lock()
	rel := d.vpin.rel
	d.vpin.rel, d.vpin.done = nil, true
	d.vpin.mu.Unlock()
	if rel != nil {
		rel()
	}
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
	return 0, 0, os.ErrInvalid
}

// ident is the open file's identity as its fstat reports it; zero for a
// descriptor that does no I/O or a failed stat.
func (g *dguest) ident(d *dfile) (dev, ino uint64) {
	if d.ops == nil {
		return 0, 0
	}
	st, e := d.ops.stat(g, d)
	if e != 0 {
		return 0, 0
	}
	return st.dev, st.ino
}
