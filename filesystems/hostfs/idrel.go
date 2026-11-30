//go:build darwin || linux || windows

package hostfs

import (
	"os"
	"path"

	"github.com/samyfodil/laboon/core"
)

// idRooted is a HostFS that reaches a directory by its identity, wherever its
// name now is: idPath is a host path its own calls take, for rel (a clean
// guest path, "" for the directory itself) below the directory id of the tree
// rooted at root. A held directory of such a host is reached that way, so
// names made, found or removed relative to it land in that directory, as a
// Linux dentry's do, even while it is renamed, and no host descriptor of it is
// kept open (NTFS refuses to rename a directory above an open one).
type idRooted interface {
	idPath(root string, id core.NodeID, rel string) string
}

// idRel is a node's place below the directory id.
type idRel struct {
	dir core.NodeID
	rel string
}

// relOf is where n is reached by identity: n itself when it is a held
// directory, else the place below the held directory it was found from; nil
// when n goes by its path.
func (f *HostDirFS) relOf(n *HostNode) *idRel {
	if f.ir == nil {
		return nil
	}
	if n.kind == core.Dir && f.held.holds(n.id) {
		return &idRel{dir: n.id}
	}
	return n.via
}

// childRel is where name below dn is reached by identity, nil when by path.
func (f *HostDirFS) childRel(dn *HostNode, name string) *idRel {
	r := f.relOf(dn)
	if r == nil {
		return nil
	}
	return &idRel{dir: r.dir, rel: path.Join(r.rel, name)}
}

func (f *HostDirFS) relPath(r *idRel, p string) string {
	if r == nil {
		return f.hp(p)
	}
	return f.ir.idPath(f.root, r.dir, r.rel)
}

// npath is the host path n's operations reach its object by.
func (f *HostDirFS) npath(n *HostNode) string { return f.relPath(f.relOf(n), n.p) }

// cpath is the host path of name below dn, and the place a node found there
// keeps.
func (f *HostDirFS) cpath(dn *HostNode, name string) (string, *idRel) {
	r := f.childRel(dn, name)
	return f.relPath(r, path.Join(dn.p, name)), r
}

// openIDDir opens the directory n for reading, as an idDir.
func (f *HostDirFS) openIDDir(n *HostNode) (core.File, error) {
	d := idDir{fs: f, id: n.id, name: n.p}
	if err := d.with(func(*os.File) error { return nil }); err != nil {
		return nil, err
	}
	return d, nil
}

// idDir is an opened directory of an idRooted host: it keeps no host
// descriptor, and each call reaches the directory by its identity, or, once
// laboon removed it, through the descriptor its hold took then.
type idDir struct {
	fs   *HostDirFS
	id   core.NodeID
	name string
}

func (d idDir) with(use func(f *os.File) error) error {
	f, err := d.fs.h.hOpen(d.fs.ir.idPath(d.fs.root, d.id, ""), os.O_RDONLY, 0)
	if err != nil {
		var uerr error
		if d.fs.held.file(d.id, func(pf *os.File) { uerr = use(pf) }) {
			return uerr
		}
		return err
	}
	defer f.Close()
	return use(f)
}

func (d idDir) file(f *os.File) hostFile { return hostFile{File: f, meta: d.fs.meta, name: d.name} }

func (d idDir) Stat() (info core.Info, err error) {
	err = d.with(func(f *os.File) error {
		var serr error
		info, serr = d.file(f).Stat()
		if serr == nil && unlinkedPin(f) {
			a := info.Attr()
			a.Nlink = 0
			info = core.FileInfo(d.name, a, info.ID())
		}
		return serr
	})
	if err != nil {
		if a, ok := d.fs.held.lost(d.id); ok {
			return core.FileInfo(d.name, a, d.id), nil
		}
	}
	return info, err
}

func (d idDir) SetAttr(u core.AttrUpdate) error {
	return d.with(func(f *os.File) error { return d.file(f).SetAttr(u) })
}

func (d idDir) StatFS() (s core.StatFS, err error) {
	err = d.with(func(f *os.File) error {
		var serr error
		s, serr = FstatfsOf(f)
		return serr
	})
	return s, err
}

const eisdir = core.Errno(21)

func (d idDir) ReadAt([]byte, int64) (int, error)  { return 0, eisdir }
func (d idDir) WriteAt([]byte, int64) (int, error) { return 0, eisdir }
func (d idDir) Truncate(int64) error               { return eisdir }
func (d idDir) Close() error                       { return nil }
func (d idDir) Sync() error                        { return nil }
func (d idDir) Dup() (core.File, error)            { return d, nil }

// WithMapping marks an idDir host-backed; a directory is never mapped.
func (d idDir) WithMapping(bool, func(core.MapObject) error) error { return core.Errno(19) }
