package readonly

import (
	"errors"
	"os"
	"syscall"

	. "github.com/samyfodil/laboon/core"
)

// roNode is a node of a read-only mount: it reads through to the wrapped node
// and refuses every change with EROFS, as Linux refuses any change to an inode
// reached through a read-only mount, whichever handle names it. A node is
// shown with the Cloner, MagicLinker and XattrNode capabilities exactly when
// the wrapped node has them: each is told by whether a node has it.
type roNode struct{ Node }

type ro interface{ inner() Node }

func (n roNode) inner() Node { return n.Node }

type (
	roNodeC struct {
		roNode
		cloner
	}
	roNodeM struct {
		roNode
		magic
	}
	roNodeX struct {
		roNode
		xattrs
	}
	roNodeCM struct {
		roNode
		cloner
		magic
	}
	roNodeCX struct {
		roNode
		cloner
		xattrs
	}
	roNodeMX struct {
		roNode
		magic
		xattrs
	}
	roNodeCMX struct {
		roNode
		cloner
		magic
		xattrs
	}
)

func wrap(n Node) Node {
	if n == nil {
		return nil
	}
	if _, ok := n.(ro); ok {
		return n
	}
	r := roNode{n}
	c, cok := n.(Cloner)
	m, mok := n.(MagicLinker)
	x, xok := n.(XattrNode)
	switch {
	case cok && mok && xok:
		return roNodeCMX{r, cloner{c}, magic{m}, xattrs{x}}
	case cok && mok:
		return roNodeCM{r, cloner{c}, magic{m}}
	case cok && xok:
		return roNodeCX{r, cloner{c}, xattrs{x}}
	case mok && xok:
		return roNodeMX{r, magic{m}, xattrs{x}}
	case cok:
		return roNodeC{r, cloner{c}}
	case mok:
		return roNodeM{r, magic{m}}
	case xok:
		return roNodeX{r, xattrs{x}}
	}
	return r
}

func unwrap(n Node) Node {
	if r, ok := n.(ro); ok {
		return r.inner()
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

func (n roNode) Hold() func()    { return Hold(n.Node) }
func (n roNode) Follow() func()  { return Follow(n.Node) }
func (n roNode) PathBound() bool { return IsPathBound(n.Node) }
func (n roNode) InPlace() bool   { return WritableInPlace(n.Node) }

type cloner struct{ c Cloner }

func (c cloner) CloneNode() Node { return wrap(c.c.CloneNode()) }

// magic passes a magic link on, and the object it links to, if any: a link to
// no object of its own resolves to itself.
type magic struct{ m MagicLinker }

func (m magic) MagicLink() (string, bool) { return m.m.MagicLink() }

func (m magic) LinkedObject() Node {
	if o, ok := m.m.(ObjectLinker); ok {
		return wrap(o.LinkedObject())
	}
	return wrap(m.m.(Node))
}

type xattrs struct{ x XattrNode }

func (x xattrs) Getxattr(name string) ([]byte, error) { return x.x.Getxattr(name) }
func (x xattrs) Listxattr() ([]byte, error)           { return x.x.Listxattr() }
func (xattrs) Setxattr(string, []byte, int) error     { return syscall.EROFS }
func (xattrs) Removexattr(string) error               { return syscall.EROFS }

// roFile is a file opened through a read-only mount: reads and the host object
// pass through, and no change reaches the file. A file is shown with the
// Mapper, XattrFile and Dup capabilities exactly when the wrapped file has
// them.
type roFile struct{ File }

type (
	roFileM struct {
		roFile
		mapper
	}
	roFileX struct {
		roFile
		fxattrs
	}
	roFileD struct {
		roFile
		duper
	}
	roFileMX struct {
		roFile
		mapper
		fxattrs
	}
	roFileMD struct {
		roFile
		mapper
		duper
	}
	roFileXD struct {
		roFile
		fxattrs
		duper
	}
	roFileMXD struct {
		roFile
		mapper
		fxattrs
		duper
	}
)

type dupFile interface{ Dup() (File, error) }

func wrapFile(f File) File {
	r := roFile{f}
	m, mok := f.(Mapper)
	x, xok := f.(XattrFile)
	d, dok := f.(dupFile)
	switch {
	case mok && xok && dok:
		return roFileMXD{r, mapper{m}, fxattrs{x}, duper{d}}
	case mok && xok:
		return roFileMX{r, mapper{m}, fxattrs{x}}
	case mok && dok:
		return roFileMD{r, mapper{m}, duper{d}}
	case xok && dok:
		return roFileXD{r, fxattrs{x}, duper{d}}
	case mok:
		return roFileM{r, mapper{m}}
	case xok:
		return roFileX{r, fxattrs{x}}
	case dok:
		return roFileD{r, duper{d}}
	}
	return r
}

func (roFile) WriteAt([]byte, int64) (int, error) { return 0, syscall.EROFS }
func (roFile) Truncate(int64) error               { return syscall.EROFS }
func (roFile) SetAttr(AttrUpdate) error           { return syscall.EROFS }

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

// Stream passes an open host FIFO's stream through: a read-only mount refuses
// no FIFO's writes, as Linux's refuses only those of regular files,
// directories and symlinks.
func (f roFile) Stream() (*os.File, error) {
	if s, ok := f.File.(FifoStreamer); ok {
		return s.Stream()
	}
	return nil, errors.ErrUnsupported
}

func (f roFile) PinNode() func() { return PinNode(f.File) }

// mapper lends the wrapped file's object for a read mapping only, as Linux
// refuses a shared writable mapping of a file a read-only mount opened.
type mapper struct{ m Mapper }

func (m mapper) WithMapping(write bool, fn func(MapObject) error) error {
	if write {
		return syscall.EACCES
	}
	return m.m.WithMapping(false, fn)
}

type fxattrs struct{ x XattrFile }

func (x fxattrs) Getxattr(name string) ([]byte, error) { return x.x.Getxattr(name) }
func (x fxattrs) Listxattr() ([]byte, error)           { return x.x.Listxattr() }
func (fxattrs) Setxattr(string, []byte, int) error     { return syscall.EROFS }
func (fxattrs) Removexattr(string) error               { return syscall.EROFS }

type duper struct{ d dupFile }

func (d duper) Dup() (File, error) {
	nf, err := d.d.Dup()
	if err != nil {
		return nil, err
	}
	return wrapFile(nf), nil
}
