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

// vnUse is what a regular file description keeps of the node it was opened
// through, until the description goes: its filesystem follows the node from
// the open (core.Follow), the File pins it (core.NodePinner) once a
// /proc/<pid>/fd link to the file is followed where no name reaches the file,
// and an open for writing is a writer of the object (textBusy).
type vnUse struct {
	mu     sync.Mutex
	follow func()
	pin    func()
	busy   *textBusy
	w      *writeHold
	done   bool
}

// useVn starts d's use of the node it was opened through. A file opened for
// writing through a mount made read-only since its walk is refused (EROFS),
// as Linux's mnt_want_write is.
func (g *dguest) useVn(d *dfile) lxErrno {
	if d.fx.opath || d.vf == nil || d.vn == nil {
		return 0
	}
	d.vuse.follow = core.Follow(d.vn)
	if d.fx.pseudo || !d.writable() {
		return 0
	}
	busy := &g.dfs.busy
	w := &writeHold{loc: namespace.Loc{FS: d.nfs, Node: d.vn}}
	busy.mu.Lock()
	defer busy.mu.Unlock()
	if g.writerMount(d, w) {
		return lxEROFS
	}
	if busy.execBusyLocked(w.loc) {
		return lxETXTBSY
	}
	busy.addLocked(w)
	d.vuse.busy, d.vuse.w = busy, w
	return 0
}

// fileLoc is the node the regular file d was opened through, which its
// filesystem keeps current with the file's renames, with its filesystem and
// mount; false for a description with none.
func (d *dfile) fileLoc(name string) (namespace.Loc, bool) {
	if d.vf == nil || d.vn == nil || d.nfs == nil || d.fx.unnamed {
		return namespace.Loc{}, false
	}
	return namespace.Loc{FS: d.nfs, Node: d.vn, Path: name, Mnt: d.vmnt}, true
}

// specLoc is the node the FIFO or device d was opened through by path, with
// its filesystem and mount; false for a description with none.
func (d *dfile) specLoc(name string) (namespace.Loc, bool) {
	if d.spec.Node == nil {
		return namespace.Loc{}, false
	}
	l := d.spec
	l.Path = name
	return l, true
}

// pinVn pins the node d was opened through, so it reaches d's object once no
// name does.
func (d *dfile) pinVn() {
	d.vuse.mu.Lock()
	defer d.vuse.mu.Unlock()
	if !d.vuse.done && d.vuse.pin == nil {
		d.vuse.pin = core.PinNode(d.vf)
	}
}

// unuseVn ends d's use of its node, for good.
func (d *dfile) unuseVn() {
	d.vuse.mu.Lock()
	pin, follow, busy, w := d.vuse.pin, d.vuse.follow, d.vuse.busy, d.vuse.w
	d.vuse.follow, d.vuse.pin, d.vuse.busy, d.vuse.w, d.vuse.done = nil, nil, nil, nil, true
	d.vuse.mu.Unlock()
	for _, rel := range []func(){pin, follow} {
		if rel != nil {
			rel()
		}
	}
	if busy != nil {
		busy.done(w)
	}
}

// writerKey is the mount and superblock d writes through; false when d is
// no writer.
func (d *dfile) writerKey() (writerKey, bool) {
	d.vuse.mu.Lock()
	defer d.vuse.mu.Unlock()
	if d.vuse.w == nil {
		return writerKey{}, false
	}
	return writerKey{d.vuse.w.mnt, d.vuse.w.sb}, true
}

type writerKey struct{ mnt, sb int }

// writer is another hold of d's writer, for a mapping made from d, which
// holds its file as long as it lives, as a Linux VMA holds its struct file;
// nil when d is no writer.
func (d *dfile) writer() func() {
	d.vuse.mu.Lock()
	busy, w := d.vuse.busy, d.vuse.w
	d.vuse.mu.Unlock()
	if busy == nil {
		return nil
	}
	c := *w
	busy.mu.Lock()
	busy.addLocked(&c)
	busy.mu.Unlock()
	return func() { busy.done(&c) }
}

// writeHold is a writer of an object: a regular file open for writing, as
// Linux's file with FMODE_WRITER, whose execve it refuses (ETXTBSY) and a
// remount read-only of the mount it was opened through or of that mount's
// superblock (EBUSY).
type writeHold struct {
	loc     namespace.Loc
	mnt, sb int    // the mount it was opened through and its superblock; 0 for none
	rel     func() // releases a hold on loc.Node, for an exec hold whose node no open description pins; nil for a writer
}

// textBusy holds the writers of the run, which execve and a remount
// read-only refuse to run with, as Linux's deny_write_access and
// mnt_make_readonly do. A writer in a filesystem whose nodes of one object
// can differ in ID (a core.Samer: an overlay's from before a copy-up, and one
// found at a name only the copy has) is matched by its node too, which its
// filesystem keeps current, for busy to ask the filesystem. mu also orders a
// writer's start against a remount read-only of its mount.
type textBusy struct {
	mu sync.Mutex
	n  map[core.NodeID]int
	w  map[*writeHold]struct{}
	// en/ew mirror n/w for running executables: a program image a process has
	// loaded, which a write open is refused against (ETXTBSY), as Linux's
	// deny_write_access. Under the same mu, so a write open and an execve of
	// the same object cannot both pass.
	en map[core.NodeID]int
	ew map[*writeHold]struct{}
}

func (t *textBusy) addLocked(w *writeHold) {
	if t.n == nil {
		t.n, t.w = map[core.NodeID]int{}, map[*writeHold]struct{}{}
	}
	t.n[w.loc.Node.ID()]++
	t.w[w] = struct{}{}
}

func (t *textBusy) done(w *writeHold) {
	t.mu.Lock()
	defer t.mu.Unlock()
	id := w.loc.Node.ID()
	if t.n[id]--; t.n[id] <= 0 {
		delete(t.n, id)
	}
	delete(t.w, w)
}

// busy is whether a file open for writing has l's object open.
func (t *textBusy) busy(l namespace.Loc) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return held(t.n, t.w, l)
}

// held is whether the object l names is counted in n/w (busy or execBusy).
func held(n map[core.NodeID]int, w map[*writeHold]struct{}, l namespace.Loc) bool {
	if n[l.Node.ID()] > 0 {
		return true
	}
	for h := range w {
		if _, ok := h.loc.FS.(core.Samer); ok && namespace.SameObject(l, h.loc) {
			return true
		}
	}
	return false
}

// addExec registers a running executable's image. The caller gives a fresh
// writeHold whose loc names the image; doneExec releases it.
func (t *textBusy) addExec(w *writeHold) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.en == nil {
		t.en, t.ew = map[core.NodeID]int{}, map[*writeHold]struct{}{}
	}
	t.en[w.loc.Node.ID()]++
	t.ew[w] = struct{}{}
}

func (t *textBusy) doneExec(w *writeHold) {
	t.mu.Lock()
	id := w.loc.Node.ID()
	if t.en[id]--; t.en[id] <= 0 {
		delete(t.en, id)
	}
	delete(t.ew, w)
	t.mu.Unlock()
	if w.rel != nil {
		w.rel()
	}
}

// execBusyLocked is whether a running executable has l's object loaded. The
// caller holds t.mu, so the check orders against a concurrent writer start.
func (t *textBusy) execBusyLocked(l namespace.Loc) bool {
	return held(t.en, t.ew, l)
}

// writingLocked is whether a writer is open through the mount mnt, or with
// mnt 0, through any mount of the superblock sb. t.mu held.
func (t *textBusy) writingLocked(mnt, sb int) bool {
	for w := range t.w {
		if mnt != 0 && w.mnt == mnt || mnt == 0 && w.sb == sb {
			return true
		}
	}
	return false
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
