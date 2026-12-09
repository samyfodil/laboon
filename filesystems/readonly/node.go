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

// Open refuses a write open of a regular file, a directory or a symlink, as
// Linux's sb_permission does; a special's data is not the mount's, so a FIFO
// opens for writing there too, its O_TRUNC ignored as may_open ignores it.
func (n roNode) Open(flags int) (File, error) {
	switch n.Kind() {
	case Reg, Dir, Symlink:
		if flags&(os.O_WRONLY|os.O_RDWR|os.O_TRUNC|os.O_CREATE) != 0 {
			return nil, syscall.EROFS
		}
	default:
		flags &^= os.O_TRUNC | os.O_CREATE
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

func (n roNode) LinkedObject() Node {
	if o, ok := n.Node.(ObjectLinker); ok {
		return wrap(o.LinkedObject())
	}
	return n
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

// roStreamFile passes an open host FIFO's stream through: a read-only mount
// refuses no FIFO's writes, as Linux's refuses only those of regular files,
// directories and symlinks.
type roStreamFile struct {
	roFile
	s FifoStreamer
}

func (f roStreamFile) Stream() (*os.File, error) { return f.s.Stream() }

type roMapStreamFile struct {
	roMapFile
	s FifoStreamer
}

func (f roMapStreamFile) Stream() (*os.File, error) { return f.s.Stream() }

func (f roFile) PinNode() func() { return PinNode(f.File) }

func wrapFile(f File) File {
	m, mok := f.(Mapper)
	s, sok := f.(FifoStreamer)
	switch {
	case mok && sok:
		return roMapStreamFile{roMapFile{roFile{f}, m}, s}
	case mok:
		return roMapFile{roFile{f}, m}
	case sok:
		return roStreamFile{roFile{f}, s}
	}
	return roFile{f}
}

func (n roNode) Hold() func() { return Hold(n.Node) }

func (n roNode) Follow() func() { return Follow(n.Node) }
