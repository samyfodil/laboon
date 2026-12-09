package quota

import (
	"errors"

	"github.com/samyfodil/laboon/core"
)

// file is an open regular file of a FS: what grows it is charged first, and a
// write that only partly fits is short, as on a full tmpfs.
type file struct {
	core.File
	q  *FS
	id core.NodeID
	o  *object
}

// mapFile is a file whose host object the host maps.
type mapFile struct {
	*file
	m core.Mapper
}

func (m mapFile) WithMapping(write bool, fn func(core.MapObject) error) error {
	return m.m.WithMapping(write, fn)
}

func (f *file) PinNode() func() { return core.PinNode(f.File) }

func (f *file) Stat() (core.Info, error) {
	i, err := f.File.Stat()
	if err != nil || f.q.dev == 0 {
		return i, err
	}
	return shownInfo{i, f.q.shown(i.ID())}, nil
}

// shownInfo is an Info of the wrapped filesystem with its identity here.
type shownInfo struct {
	core.Info
	id core.NodeID
}

func (i shownInfo) ID() core.NodeID { return i.id }

type duper interface{ Dup() (core.File, error) }

// dupFile and dupMapFile are a file and a mapFile whose backing gives a second
// handle; a file whose backing does not has no Dup, as the backing has none.
type (
	dupFile    struct{ *file }
	dupMapFile struct{ mapFile }
)

func (f dupFile) Dup() (core.File, error)    { return f.dup() }
func (f dupMapFile) Dup() (core.File, error) { return f.dup() }

func (q *FS) wrapFile(f core.File, id core.NodeID, o *object) core.File {
	w := &file{File: f, q: q, id: id, o: o}
	m, mok := f.(core.Mapper)
	_, dok := f.(duper)
	switch {
	case mok && dok:
		return dupMapFile{mapFile{w, m}}
	case mok:
		return mapFile{w, m}
	case dok:
		return dupFile{w}
	}
	return w
}

// grow charges a write of n bytes at off and returns how many of them fit. The
// caller holds mu.
func (q *FS) grow(o *object, off int64, n int) int {
	end := off + int64(n)
	if end <= o.size {
		return n
	}
	have := pagesOf(max(o.size, o.alloc))
	room := have + q.roomPages()
	if pagesOf(max(end, o.alloc)) > room {
		end = int64(room) * PageSize
		if end <= off {
			return 0
		}
	}
	o.size = end
	q.recharge(o)
	return int(end - off)
}

// resync charges o for f's size as it is, after a change that failed or fell
// short of what was charged.
func (f *file) resync() {
	info, err := f.File.Stat()
	if err != nil {
		return
	}
	f.q.mu.Lock()
	f.o.size = info.Size()
	f.q.recharge(f.o)
	f.q.mu.Unlock()
}

func (f *file) WriteAt(p []byte, off int64) (int, error) {
	f.q.mu.Lock()
	n := f.q.grow(f.o, off, len(p))
	f.q.mu.Unlock()
	if n == 0 && len(p) > 0 {
		return 0, errNoSpace
	}
	w, err := f.File.WriteAt(p[:n], off)
	if w < n || err != nil {
		f.resync()
	}
	return w, err
}

// Append writes p at the end: through the backing's own append where it has
// one, else at its size with every such append of the FS serialized.
func (f *file) Append(p []byte) (int, int64, error) {
	a, ok := f.File.(core.Appender)
	if !ok {
		f.q.appendMu.Lock()
		defer f.q.appendMu.Unlock()
		info, err := f.File.Stat()
		if err != nil {
			return 0, 0, err
		}
		n, err := f.WriteAt(p, info.Size())
		return n, info.Size() + int64(n), err
	}
	f.q.mu.Lock()
	n := f.q.grow(f.o, f.o.size, len(p))
	f.q.mu.Unlock()
	if n == 0 && len(p) > 0 {
		return 0, 0, errNoSpace
	}
	w, end, err := a.Append(p[:n])
	if w < n || err != nil {
		f.resync()
	} else {
		f.q.mu.Lock()
		if end > f.o.size {
			f.o.size = end
			f.q.recharge(f.o)
		}
		f.q.mu.Unlock()
	}
	return w, end, err
}

func (f *file) Truncate(size int64) error {
	q := f.q
	q.mu.Lock()
	if size > f.o.size {
		have := pagesOf(max(f.o.size, f.o.alloc))
		if pagesOf(max(size, f.o.alloc)) > have+q.roomPages() {
			q.mu.Unlock()
			return errNoSpace
		}
		f.o.size = size
		q.recharge(f.o)
	} else {
		f.o.size, f.o.alloc = size, min(f.o.alloc, size)
		q.recharge(f.o)
	}
	q.mu.Unlock()
	if err := f.File.Truncate(size); err != nil {
		f.resync()
		return err
	}
	return nil
}

// Allocate reserves through the backing's own allocate where it has one;
// else, as for a file that manages no storage, it extends the size and
// KEEP_SIZE does nothing.
func (f *file) Allocate(off, n int64, keepSize bool) error {
	a, ok := f.File.(core.Allocator)
	if !ok {
		if keepSize {
			return nil
		}
		info, err := f.File.Stat()
		if err != nil || off+n <= info.Size() {
			return err
		}
		return f.Truncate(off + n)
	}
	q := f.q
	q.mu.Lock()
	end, alloc := off+n, f.o.alloc
	if end > max(f.o.size, f.o.alloc) {
		if pagesOf(end)-pagesOf(max(f.o.size, f.o.alloc)) > q.roomPages() {
			q.mu.Unlock()
			return errNoSpace
		}
		if keepSize {
			f.o.alloc = end
		} else {
			f.o.size = end
		}
		q.recharge(f.o)
	} else if !keepSize && end > f.o.size {
		f.o.size = end
	}
	q.mu.Unlock()
	if err := a.Allocate(off, n, keepSize); err != nil {
		q.mu.Lock()
		f.o.alloc = alloc
		q.mu.Unlock()
		f.resync()
		return err
	}
	return nil
}

// PunchHole frees through the backing where it can, else zeroes the range
// inside the file, which a punched hole reads as.
func (f *file) PunchHole(off, n int64) error {
	if a, ok := f.File.(core.Allocator); ok {
		return a.PunchHole(off, n)
	}
	info, err := f.File.Stat()
	if err != nil {
		return err
	}
	zero := make([]byte, 64<<10)
	for end := min(off+n, info.Size()); off < end; {
		c := min(int64(len(zero)), end-off)
		if _, err := f.File.WriteAt(zero[:c], off); err != nil {
			return err
		}
		off += c
	}
	return nil
}

func (f *file) Close() error {
	err := f.File.Close()
	f.q.mu.Lock()
	f.o.opens--
	f.q.settle(f.id, f.o)
	f.q.mu.Unlock()
	return err
}

func (f *file) dup() (core.File, error) {
	nf, err := f.File.(duper).Dup()
	if err != nil {
		return nil, err
	}
	f.q.mu.Lock()
	f.o.opens++
	f.q.mu.Unlock()
	return f.q.wrapFile(nf, f.id, f.o), nil
}

func (f *file) StatFS() (core.StatFS, error) {
	var s core.StatFS
	if sf, ok := f.File.(core.FileStatFSer); ok {
		var err error
		if s, err = sf.StatFS(); err != nil && f.q.host {
			return s, err
		}
	} else if f.q.host {
		return s, errors.ErrUnsupported
	}
	return f.q.statfs(s), nil
}

func (f *file) SetAppend(on bool) error {
	if a, ok := f.File.(core.AppendSetter); ok {
		return a.SetAppend(on)
	}
	return nil
}

func (f *file) Sync() error {
	if s, ok := f.File.(interface{ Sync() error }); ok {
		return s.Sync()
	}
	return nil
}

func (f *file) DataSync() error {
	if s, ok := f.File.(core.Syncer); ok {
		return s.DataSync()
	}
	return f.Sync()
}

func (f *file) SeekData(off int64) (int64, error) { return f.seek(off, false) }
func (f *file) SeekHole(off int64) (int64, error) { return f.seek(off, true) }

func (f *file) seek(off int64, hole bool) (int64, error) {
	h, ok := f.File.(core.HoleSeeker)
	if !ok {
		info, err := f.File.Stat()
		if err != nil {
			return 0, err
		}
		if off < 0 || off >= info.Size() {
			return 0, core.Errno(6) // ENXIO
		}
		if hole {
			return info.Size(), nil
		}
		return off, nil
	}
	if hole {
		return h.SeekHole(off)
	}
	return h.SeekData(off)
}

func (f *file) Getxattr(name string) ([]byte, error) {
	if x, ok := f.File.(core.XattrFile); ok {
		return x.Getxattr(name)
	}
	return nil, core.ErrXattrUnsupported
}

func (f *file) Listxattr() ([]byte, error) {
	if x, ok := f.File.(core.XattrFile); ok {
		return x.Listxattr()
	}
	return nil, core.ErrXattrUnsupported
}

func (f *file) Setxattr(name string, value []byte, flags int) error {
	if x, ok := f.File.(core.XattrFile); ok {
		return x.Setxattr(name, value, flags)
	}
	return core.ErrXattrUnsupported
}

func (f *file) Removexattr(name string) error {
	if x, ok := f.File.(core.XattrFile); ok {
		return x.Removexattr(name)
	}
	return core.ErrXattrUnsupported
}
