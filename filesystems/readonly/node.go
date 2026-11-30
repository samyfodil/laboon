package readonly

import (
	"errors"
	"os"
	"syscall"

	. "github.com/samyfodil/laboon/core"
)

// roNode is a node of a read-only mount: it reads through to the wrapped node
// and refuses every change with EROFS, as Linux refuses any change to an inode
// reached through a read-only mount, whichever handle names it.
type roNode struct{ Node }

func wrap(n Node) Node {
	if n == nil {
		return nil
	}
	if r, ok := n.(roNode); ok {
		return r
	}
	return roNode{n}
}

func unwrap(n Node) Node {
	if r, ok := n.(roNode); ok {
		return r.Node
	}
	return n
}

func (roNode) SetAttr(AttrUpdate) error { return syscall.EROFS }

func (n roNode) Open(flags int) (File, error) {
	if flags&(os.O_WRONLY|os.O_RDWR|os.O_TRUNC|os.O_CREATE) != 0 {
		return nil, syscall.EROFS
	}
	f, err := n.Node.Open(flags)
	if err != nil {
		return nil, err
	}
	return wrapFile(f), nil
}

func (n roNode) CloneNode() Node {
	if c, ok := n.Node.(Cloner); ok {
		return roNode{c.CloneNode()}
	}
	return n
}

func (n roNode) MagicLink() (string, bool) {
	if m, ok := n.Node.(MagicLinker); ok {
		return m.MagicLink()
	}
	return "", false
}

func (n roNode) Getxattr(name string) ([]byte, error) {
	if x, ok := n.Node.(XattrNode); ok {
		return x.Getxattr(name)
	}
	return nil, ErrXattrUnsupported
}

func (n roNode) Listxattr() ([]byte, error) {
	if x, ok := n.Node.(XattrNode); ok {
		return x.Listxattr()
	}
	return nil, ErrXattrUnsupported
}

func (roNode) Setxattr(string, []byte, int) error { return syscall.EROFS }
func (roNode) Removexattr(string) error           { return syscall.EROFS }

// roFile is a file opened through a read-only mount: reads and the host object
// pass through, and no change reaches the file.
type roFile struct{ File }

func (roFile) WriteAt([]byte, int64) (int, error) { return 0, syscall.EROFS }
func (roFile) Truncate(int64) error               { return syscall.EROFS }
func (roFile) SetAttr(AttrUpdate) error           { return syscall.EROFS }
func (roFile) Setxattr(string, []byte, int) error { return syscall.EROFS }
func (roFile) Removexattr(string) error           { return syscall.EROFS }

func (f roFile) Getxattr(name string) ([]byte, error) {
	if x, ok := f.File.(XattrFile); ok {
		return x.Getxattr(name)
	}
	return nil, ErrXattrUnsupported
}

func (f roFile) Listxattr() ([]byte, error) {
	if x, ok := f.File.(XattrFile); ok {
		return x.Listxattr()
	}
	return nil, ErrXattrUnsupported
}

func (f roFile) StatFS() (StatFS, error) {
	if s, ok := f.File.(FileStatFSer); ok {
		return s.StatFS()
	}
	return StatFS{}, errors.ErrUnsupported
}

func (f roFile) Sync() error {
	if s, ok := f.File.(interface{ Sync() error }); ok {
		return s.Sync()
	}
	return nil
}

func (f roFile) Dup() (File, error) {
	d, ok := f.File.(interface{ Dup() (File, error) })
	if !ok {
		return nil, errors.ErrUnsupported
	}
	nf, err := d.Dup()
	if err != nil {
		return nil, err
	}
	return wrapFile(nf), nil
}

func (f roFile) DataSync() error {
	if s, ok := f.File.(Syncer); ok {
		return s.DataSync()
	}
	return f.Sync()
}

func (f roFile) SeekData(off int64) (int64, error) { return f.seekExtent(off, false) }
func (f roFile) SeekHole(off int64) (int64, error) { return f.seekExtent(off, true) }

// seekExtent is the wrapped file's own answer when it knows its holes, else
// the whole file as data with its end the only hole.
func (f roFile) seekExtent(off int64, hole bool) (int64, error) {
	if h, ok := f.File.(HoleSeeker); ok {
		if hole {
			return h.SeekHole(off)
		}
		return h.SeekData(off)
	}
	info, err := f.File.Stat()
	if err != nil {
		return 0, err
	}
	if off < 0 || off >= info.Size() {
		return 0, syscall.ENXIO
	}
	if hole {
		return info.Size(), nil
	}
	return off, nil
}

// roMapFile is a read-only file the host can map: it lends the wrapped file's
// object for a read mapping only, as Linux refuses a shared writable mapping
// of a file a read-only mount opened.
type roMapFile struct {
	roFile
	m Mapper
}

func (f roMapFile) WithMapping(write bool, fn func(MapObject) error) error {
	if write {
		return syscall.EACCES
	}
	return f.m.WithMapping(false, fn)
}

// roHostFile lends the wrapped file's host descriptor, which the sandbox moves
// a host special's bytes (a FIFO's, a device's) through.
type roHostFile struct {
	roFile
	h interface{ HostFd() uintptr }
}

func (f roHostFile) HostFd() uintptr { return f.h.HostFd() }

type roMapHostFile struct {
	roMapFile
	h interface{ HostFd() uintptr }
}

func (f roMapHostFile) HostFd() uintptr { return f.h.HostFd() }

func wrapFile(f File) File {
	m, mok := f.(Mapper)
	h, hok := f.(interface{ HostFd() uintptr })
	switch {
	case mok && hok:
		return roMapHostFile{roMapFile{roFile{f}, m}, h}
	case mok:
		return roMapFile{roFile{f}, m}
	case hok:
		return roHostFile{roFile{f}, h}
	}
	return roFile{f}
}

func (n roNode) Hold() func() { return Hold(n.Node) }
