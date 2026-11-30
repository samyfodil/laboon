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

// roHostFile is a read-only file backed by a host object, which it lends as
// the wrapped file does.
type roHostFile struct {
	roFile
	h interface{ HostFd() uintptr }
}

func (f roHostFile) HostFd() uintptr { return f.h.HostFd() }

func wrapFile(f File) File {
	if h, ok := f.(interface{ HostFd() uintptr }); ok {
		return roHostFile{roFile{f}, h}
	}
	return roFile{f}
}
