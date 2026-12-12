package hostfs

import (
	"os"
	"path"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/samyfodil/laboon/core"
)

// DiskFS is a writable host-directory FileSystem that is faithful to guest
// metadata a host file cannot itself hold: a non-root owner, a sub-floor mode
// (e.g. 0400 the unprivileged host owner must still be able to write), and a
// special-node kind (device, fifo, socket). Those are kept in an override map
// DiskFS owns, keyed by the layer-relative path and persisted to an on-disk
// sidecar, so Stat is authoritative and a kept directory reloads them. Entries
// are reported raw -- a ".wh." name is just a file -- so a copy-on-write overlay
// above interprets the whiteout convention. It is the writable top of an image
// composition: OverlayFS(TarFS(layers)..., NewDiskFS(upper)).
type DiskFS struct {
	root string
	mu   sync.Mutex
	over map[string]*core.Override
	base map[string]*core.Override // the sidecar as loaded or last saved
}

// NewDiskFS presents the host directory root as a faithful writable FileSystem,
// loading any metadata sidecar it already holds.
func NewDiskFS(root string) *DiskFS {
	os.MkdirAll(root, 0o755)
	d := &DiskFS{root: root, over: map[string]*core.Override{}, base: decodeMeta(readSidecar(root))}
	for p, o := range d.base {
		oc := *o
		d.over[p] = &oc
	}
	return d
}

// Save writes the metadata sidecar so a kept upper reloads the guest owners,
// sub-floor modes and special-node kinds its host files cannot carry. What it
// writes is what this DiskFS changed since it loaded or last saved, merged
// with what other writers of the directory, in any process, saved since.
func (d *DiskFS) Save() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	m, err := mergeMeta(d.root, d.base, d.over)
	if err != nil {
		return err
	}
	d.base = m
	d.over = make(map[string]*core.Override, len(m))
	for p, o := range m {
		oc := *o
		d.over[p] = &oc
	}
	return nil
}

// Persist is Save, so a union over a DiskFS top persists it.
func (d *DiskFS) Persist() error { return d.Save() }

// at runs op on the path p through an os.Root of the directory, so a symlink
// in it cannot carry the call outside.
func (d *DiskFS) at(p string, op func(r *os.Root, name string) error) error {
	r, err := os.OpenRoot(d.root)
	if err != nil {
		return err
	}
	defer r.Close()
	if p = clean(p); p == "" {
		p = "."
	}
	return op(r, filepath.FromSlash(p))
}

func (d *DiskFS) lstat(p string) (os.FileInfo, error) {
	var fi os.FileInfo
	err := d.at(p, func(r *os.Root, name string) error {
		var err error
		fi, err = r.Lstat(name)
		return err
	})
	return fi, err
}

func (d *DiskFS) ov(p string) *core.Override {
	p = clean(p)
	o := d.over[p]
	if o == nil {
		o = &core.Override{}
		d.over[p] = o
	}
	return o
}

func (d *DiskFS) gc(p string) {
	p = clean(p)
	if o := d.over[p]; o != nil && o.Empty() {
		delete(d.over, p)
	}
}

type diskNode struct {
	fs   *DiskFS
	p    string
	kind core.Kind
	id   core.NodeID
}

func (d *DiskFS) node(p string) (core.Node, error) {
	p = clean(p)
	fi, err := d.lstat(p)
	if err != nil {
		return nil, core.NotExist("lookup", p)
	}
	id, _ := core.StatID(fi)
	k := kindOf2(fi)
	d.mu.Lock()
	if o := d.over[p]; o != nil && o.Special {
		k = o.Kind
	}
	d.mu.Unlock()
	return &diskNode{fs: d, p: p, kind: k, id: id}, nil
}

func (d *DiskFS) Root() core.Node { n, _ := d.node(""); return n }

func (d *DiskFS) Lookup(dir core.Node, name string) (core.Node, error) {
	return d.node(path.Join(dir.(*diskNode).p, name))
}

func (d *DiskFS) ReadDir(dir core.Node) ([]core.Dirent, error) {
	var ents []os.DirEntry
	err := d.at(dir.(*diskNode).p, func(r *os.Root, name string) error {
		var err error
		ents, err = readDirAt(r, name)
		return err
	})
	if err != nil {
		return nil, err
	}
	out := make([]core.Dirent, 0, len(ents))
	for _, e := range ents {
		if e.Name() == core.MetaFileName {
			continue // the sidecar is internal, not a guest entry
		}
		out = append(out, core.Dirent{Name: e.Name(), Kind: kindOfDirEntry(e)})
	}
	return out, nil
}

func (d *DiskFS) Create(dir core.Node, name string, spec core.CreateSpec) (core.Node, error) {
	p := path.Join(dir.(*diskNode).p, name)
	err := d.at(p, func(r *os.Root, name string) error {
		r.MkdirAll(filepath.Dir(name), 0o755)
		switch spec.Kind {
		case core.Dir:
			return r.Mkdir(name, os.FileMode(core.HostMode(spec.Mode, true))&0o7777)
		case core.Symlink:
			return r.Symlink(hostLink(spec.Target), name)
		}
		// A regular file, or a special node's placeholder (an unprivileged host
		// cannot mknod one), made the same way so its mode reads back alike;
		// record keeps the node's kind and device number.
		file, err := r.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, os.FileMode(core.HostMode(spec.Mode, false))&0o777)
		if file != nil {
			file.Close()
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	d.record(p, spec)
	return d.node(p)
}

// CloneFile makes name in dir from spec sharing the blocks of src, a regular
// file of d, as hostfs.Dir's does. It fails errors.ErrUnsupported, having made
// nothing, where the volume cannot share them.
func (d *DiskFS) CloneFile(dir core.Node, name string, spec core.CreateSpec, src core.Node) (core.Node, error) {
	sn, ok := src.(*diskNode)
	if !ok || sn.fs != d {
		return nil, core.ErrCrossDevice
	}
	if spec.Kind != core.Reg || sn.kind != core.Reg {
		return nil, syscall.EINVAL
	}
	p := path.Join(dir.(*diskNode).p, name)
	from := filepath.FromSlash(clean(sn.p))
	if err := d.at(p, func(r *os.Root, name string) error {
		return cloneIn(r, from, name, os.FileMode(core.HostMode(spec.Mode, false))&0o777)
	}); err != nil {
		return nil, err
	}
	d.record(p, spec)
	return d.node(p)
}

func (d *DiskFS) WriteFile(dir core.Node, name string, spec core.CreateSpec, data []byte) (core.Node, error) {
	p := path.Join(dir.(*diskNode).p, name)
	if err := d.at(p, func(r *os.Root, name string) error {
		r.MkdirAll(filepath.Dir(name), 0o755)
		return writeRegular(r, name, data, os.FileMode(core.HostMode(spec.Mode, false))&0o777)
	}); err != nil {
		return nil, err
	}
	spec.Kind = core.Reg
	d.record(p, spec)
	return d.node(p)
}

// record keeps, for the path, the guest metadata the host file cannot hold: a
// sub-floor mode, a non-root owner, a special-node kind.
func (d *DiskFS) record(p string, spec core.CreateSpec) {
	d.mu.Lock()
	defer d.mu.Unlock()
	cp := clean(p)
	sub := subFloor(spec.Mode, spec.Kind == core.Dir)
	special := spec.Kind >= core.Fifo
	if !sub && spec.Uid == 0 && spec.Gid == 0 && !special {
		delete(d.over, cp)
		return
	}
	o := d.ov(p)
	o.Mode, o.HasMode = spec.Mode&0o7777, sub
	o.Uid, o.Gid, o.HasOwner = spec.Uid, spec.Gid, spec.Uid != 0 || spec.Gid != 0
	if special {
		o.Special, o.Kind, o.Rdev = true, spec.Kind, spec.Rdev
	} else {
		o.Special, o.Kind, o.Rdev = false, 0, 0
	}
}

func (d *DiskFS) Link(dir core.Node, name string, target core.Node) (core.Node, error) {
	p := path.Join(dir.(*diskNode).p, name)
	if err := d.at(p, func(r *os.Root, name string) error {
		return r.Link(filepath.FromSlash(clean(target.(*diskNode).p)), name)
	}); err != nil {
		return nil, err
	}
	return d.node(p)
}

func (d *DiskFS) Remove(dir core.Node, name string, isDir bool) error {
	p := path.Join(dir.(*diskNode).p, name)
	if err := d.at(p, func(r *os.Root, name string) error { return r.Remove(name) }); err != nil {
		return err
	}
	d.mu.Lock()
	delete(d.over, clean(p))
	d.mu.Unlock()
	return nil
}

func (d *DiskFS) Rename(fromDir core.Node, from string, toDir core.Node, to string) error {
	fp := path.Join(fromDir.(*diskNode).p, from)
	tp := path.Join(toDir.(*diskNode).p, to)
	if err := d.at(tp, func(r *os.Root, name string) error {
		return r.Rename(filepath.FromSlash(clean(fp)), name)
	}); err != nil {
		return err
	}
	d.mu.Lock()
	if o := d.over[clean(fp)]; o != nil {
		delete(d.over, clean(fp))
		d.over[clean(tp)] = o
	}
	d.mu.Unlock()
	return nil
}

func (n *diskNode) ID() core.NodeID { return n.id }
func (n *diskNode) Kind() core.Kind { return n.kind }

func (n *diskNode) Stat() (core.Attr, error) {
	fi, err := n.fs.lstat(n.p)
	if err != nil {
		return core.Attr{}, err
	}
	a := core.Attr{Kind: kindOf2(fi), Mode: uint32(fi.Mode().Perm()), Size: fi.Size(), Mtime: fi.ModTime().UnixNano()}
	if _, nlink, ok := core.FileID(fi); ok {
		a.Nlink = nlink
	}
	if a.Nlink == 0 { // a host that carries no link count (NTFS via os.Lstat): a live file has at least one
		a.Nlink = 1
	}
	if a.Kind == core.Symlink {
		a.Target, _ = n.Readlink()
	}
	n.fs.mu.Lock()
	if o := n.fs.over[clean(n.p)]; o != nil {
		if o.HasMode {
			a.Mode = o.Mode
		}
		if o.HasOwner {
			a.Uid, a.Gid = o.Uid, o.Gid
		}
		if o.Special {
			a.Kind, a.Rdev = o.Kind, o.Rdev
		}
		a.Fcaps = o.Fcaps
	}
	n.fs.mu.Unlock()
	return a, nil
}

func (n *diskNode) SetAttr(u core.AttrUpdate) error {
	if u.Mode != nil {
		floored := uint32(core.HostMode(*u.Mode, n.kind == core.Dir)) & 0o7777
		if err := n.fs.at(n.p, func(r *os.Root, name string) error {
			return r.Chmod(name, os.FileMode(floored))
		}); err != nil {
			return err
		}
		n.fs.mu.Lock()
		if subFloor(*u.Mode, n.kind == core.Dir) {
			o := n.fs.ov(n.p)
			o.Mode, o.HasMode = *u.Mode&0o7777, true
		} else if o := n.fs.over[clean(n.p)]; o != nil {
			o.HasMode = false
			n.fs.gc(n.p)
		}
		n.fs.mu.Unlock()
	}
	if u.Uid != nil || u.Gid != nil {
		// A guest owner the unprivileged host cannot set is recorded, not chowned.
		n.fs.mu.Lock()
		o := n.fs.ov(n.p)
		if u.Uid != nil {
			o.Uid = *u.Uid
		}
		if u.Gid != nil {
			o.Gid = *u.Gid
		}
		o.HasOwner = o.Uid != 0 || o.Gid != 0
		n.fs.gc(n.p)
		n.fs.mu.Unlock()
	}
	if u.Fcaps != nil {
		n.fs.mu.Lock()
		n.fs.ov(n.p).Fcaps = *u.Fcaps
		n.fs.gc(n.p)
		n.fs.mu.Unlock()
	}
	if u.Atime != nil || u.Mtime != nil {
		if err := n.fs.at(n.p, func(r *os.Root, name string) error {
			at, mt, err := statTimes(r, name, u)
			if err != nil {
				return err
			}
			if n.kind == core.Symlink {
				return lchtimesIn(r, name, at, mt)
			}
			return r.Chtimes(name, at, mt)
		}); err != nil {
			return err
		}
	}
	return nil
}

func (n *diskNode) Readlink() (string, error) {
	var t string
	err := n.fs.at(n.p, func(r *os.Root, name string) error {
		var err error
		t, err = r.Readlink(name)
		return err
	})
	return guestLink(t), err
}

func (n *diskNode) Open(flags int) (core.File, error) {
	var f *os.File
	err := n.fs.at(n.p, func(r *os.Root, name string) error {
		var err error
		f, err = r.OpenFile(name, flags, 0)
		return err
	})
	if err != nil {
		return nil, err
	}
	return hostFile{File: f}, nil
}

// lchtimesIn sets the times of the symlink name itself, opened relative to its
// parent inside r.
func lchtimesIn(r *os.Root, name string, at, mt time.Time) error {
	d, err := r.Open(filepath.Dir(name))
	if err != nil {
		return err
	}
	defer d.Close()
	return lutimesAt(d, filepath.Base(name), at, mt)
}

func statTimes(r *os.Root, name string, u core.AttrUpdate) (time.Time, time.Time, error) {
	var at, mt time.Time
	if u.Atime == nil || u.Mtime == nil {
		fi, err := r.Lstat(name)
		if err != nil {
			return at, mt, err
		}
		at, mt = fi.ModTime(), fi.ModTime()
	}
	if u.Atime != nil {
		at = time.Unix(0, *u.Atime)
	}
	if u.Mtime != nil {
		mt = time.Unix(0, *u.Mtime)
	}
	return at, mt, nil
}
