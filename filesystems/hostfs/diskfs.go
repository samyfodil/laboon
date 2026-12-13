package hostfs

import (
	"errors"
	"os"
	"path"
	"path/filepath"
	"strings"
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
	open openNames
	over map[string]*core.Override
	base map[string]*core.Override // the sidecar as loaded or last saved

	// Snapshots (disksnap.go), and what is being written other than through
	// a call to the DiskFS: files open for writing and those a shared writable
	// mapping was made of, by host inode. Guarded by mu; keepMu orders the
	// keeping of files for snapshots.
	snaps   []*DiskSnapshot
	wopen   map[uint64]int
	wmapped map[uint64]bool
	keepMu  sync.Mutex
}

// openNames are the names DiskFS's open files find their records under. Open
// holds mv for reading, Rename and Remove for writing, so a file opened takes
// the name its object has and keeps it as the name changes.
type openNames struct {
	mv sync.RWMutex
	at map[string]*openName // guarded by DiskFS.mu
}

// openName is where the open files of one object find its record: at the path
// p, which Rename keeps current, or, once Remove unlinks it, in gone.
type openName struct {
	p    string
	refs int
	gone *core.Override
}

// NewDiskFS presents the host directory root as a faithful writable FileSystem,
// loading any metadata sidecar it already holds.
func NewDiskFS(root string) *DiskFS {
	os.MkdirAll(root, 0o755)
	d := &DiskFS{root: root, over: map[string]*core.Override{}, base: decodeMeta(readSidecar(root)), wopen: map[uint64]int{}, wmapped: map[uint64]bool{}}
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

// note records for p what of u its host file cannot hold. The caller holds d.mu.
func (d *DiskFS) note(p string, u core.AttrUpdate, dir bool) {
	setOverride(d.ov(p), u, dir)
	d.gc(p)
}

// setOverride records in o the sub-floor mode, owner and capabilities u sets.
func setOverride(o *core.Override, u core.AttrUpdate, dir bool) {
	if u.Mode != nil {
		if subFloor(*u.Mode, dir) {
			o.Mode, o.HasMode = *u.Mode&0o7777, true
		} else {
			o.HasMode = false
		}
	}
	if u.Uid != nil {
		o.Uid = *u.Uid
	}
	if u.Gid != nil {
		o.Gid = *u.Gid
	}
	if u.Uid != nil || u.Gid != nil {
		o.HasOwner = o.Uid != 0 || o.Gid != 0
	}
	if u.Fcaps != nil {
		o.Fcaps = *u.Fcaps
	}
}

// opened is the name of a file just opened at p.
func (d *DiskFS) opened(p string) *openName {
	d.mu.Lock()
	defer d.mu.Unlock()
	nm := d.open.at[p]
	if nm == nil {
		if d.open.at == nil {
			d.open.at = map[string]*openName{}
		}
		nm = &openName{p: p}
		d.open.at[p] = nm
	}
	nm.refs++
	return nm
}

func (d *DiskFS) closed(nm *openName) {
	d.mu.Lock()
	if nm.refs--; nm.refs == 0 && d.open.at[nm.p] == nm {
		delete(d.open.at, nm.p)
	}
	d.mu.Unlock()
}

// unlinked gives the files open at p, a name just removed, a copy of its
// record. The caller holds d.mu.
func (d *DiskFS) unlinked(p string) {
	nm := d.open.at[p]
	if nm == nil {
		return
	}
	delete(d.open.at, p)
	nm.gone = &core.Override{}
	if o := d.over[p]; o != nil {
		*nm.gone = *o
	}
}

// moved renames the files open at from or below it to the same names at to.
// The caller holds d.mu.
func (d *DiskFS) moved(from, to string) {
	var nms []*openName
	for p, nm := range d.open.at {
		if atOrBelow(p, from) {
			delete(d.open.at, p)
			nms = append(nms, nm)
		}
	}
	for _, nm := range nms {
		nm.p = to + nm.p[len(from):]
		d.open.at[nm.p] = nm
	}
}

// recordOf is the record an open file's name finds, or nil. The caller holds
// d.mu.
func (d *DiskFS) recordOf(nm *openName) *core.Override {
	if nm.gone != nil {
		return nm.gone
	}
	return d.over[nm.p]
}

type diskNode struct {
	fs   *DiskFS
	p    string
	kind core.Kind
	id   core.NodeID
}

func (d *DiskFS) node(p string) (core.Node, error) {
	p = clean(p)
	if reserved(p) {
		return nil, core.NotExist("lookup", p)
	}
	fi, err := d.lstat(p)
	if err != nil {
		return nil, core.NotExist("lookup", p)
	}
	id := pathID(d.root, p, fi)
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

// StatFS reports the host filesystem that holds the DiskFS's directory, every
// node of which is on it.
func (d *DiskFS) StatFS(core.Node) (core.StatFS, error) {
	f, err := os.Open(d.root)
	if err != nil {
		return core.StatFS{}, err
	}
	defer f.Close()
	return FstatfsOf(f)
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
	atRoot := clean(dir.(*diskNode).p) == ""
	hide := func(name string) bool {
		return name == core.MetaFileName || atRoot && name == core.SnapshotDir
	}
	return dirents(d.root, dir.(*diskNode).p, ents, hide), nil
}

func (d *DiskFS) Create(dir core.Node, name string, spec core.CreateSpec) (core.Node, error) {
	p := path.Join(dir.(*diskNode).p, name)
	if reserved(p) {
		return nil, syscall.EPERM
	}
	d.open.mv.RLock()
	defer d.open.mv.RUnlock()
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
	if reserved(p) {
		return nil, syscall.EPERM
	}
	d.open.mv.RLock()
	defer d.open.mv.RUnlock()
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
	if reserved(p) {
		return nil, syscall.EPERM
	}
	d.open.mv.RLock()
	defer d.open.mv.RUnlock()
	// What is there is written over in place, or, if it is not a regular
	// file, removed with everything below it.
	if err := d.keep(p); err != nil {
		return nil, err
	}
	if err := d.keepTree(p); err != nil {
		return nil, err
	}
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
	if reserved(p) {
		return nil, syscall.EPERM
	}
	d.open.mv.RLock()
	defer d.open.mv.RUnlock()
	if err := d.at(p, func(r *os.Root, name string) error {
		return r.Link(filepath.FromSlash(clean(target.(*diskNode).p)), name)
	}); err != nil {
		return nil, err
	}
	return d.node(p)
}

func (d *DiskFS) Remove(dir core.Node, name string, isDir bool) error {
	p := clean(path.Join(dir.(*diskNode).p, name))
	d.open.mv.Lock()
	defer d.open.mv.Unlock()
	moved, _, err := d.keepGone(p)
	if err != nil {
		return err
	}
	if !moved {
		if err := d.at(p, func(r *os.Root, name string) error { return r.Remove(name) }); err != nil {
			return err
		}
	}
	d.mu.Lock()
	d.unlinked(p)
	delete(d.over, p)
	d.mu.Unlock()
	return nil
}

func (d *DiskFS) Rename(fromDir core.Node, from string, toDir core.Node, to string) error {
	fp := clean(path.Join(fromDir.(*diskNode).p, from))
	tp := clean(path.Join(toDir.(*diskNode).p, to))
	if reserved(fp) || reserved(tp) {
		return syscall.EPERM
	}
	d.open.mv.Lock()
	defer d.open.mv.Unlock()
	undo := func() {}
	if fp != tp {
		_, u, err := d.keepGone(tp)
		if err != nil {
			return err
		}
		if u != nil {
			undo = u
		}
	}
	if err := d.at(tp, func(r *os.Root, name string) error {
		return r.Rename(filepath.FromSlash(fp), name)
	}); err != nil {
		undo()
		return err
	}
	if fp == tp {
		return nil
	}
	d.mu.Lock()
	d.renamed(fp, tp)
	d.unlinked(tp)
	d.moved(fp, tp)
	// What was at tp is replaced, and fp takes its records, and those of
	// what is under it, to tp.
	moved := map[string]*core.Override{}
	for p, o := range d.over {
		if atOrBelow(p, tp) {
			delete(d.over, p)
		}
		if atOrBelow(p, fp) {
			moved[tp+p[len(fp):]] = o
			delete(d.over, p)
		}
	}
	for p, o := range moved {
		d.over[p] = o
	}
	d.mu.Unlock()
	return nil
}

// atOrBelow reports whether p is dir or a path below it.
func atOrBelow(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, dir+"/")
}

func (n *diskNode) ID() core.NodeID { return n.id }
func (n *diskNode) Kind() core.Kind { return n.kind }

func (n *diskNode) Stat() (core.Attr, error) {
	fi, err := n.fs.lstat(n.p)
	if err != nil {
		return core.Attr{}, err
	}
	a := hostAttr(fi)
	if a.Kind == core.Symlink {
		t, _ := n.Readlink()
		withTarget(&a, t)
	}
	n.fs.mu.Lock()
	if o := n.fs.over[clean(n.p)]; o != nil {
		applyOverride(&a, o)
	}
	n.fs.mu.Unlock()
	return a, nil
}

// hostAttr is what a DiskFS reports of a host file from its lstat fi, before
// its record and a symlink's target: the same attributes an open file's fstat
// reports (diskFile.Stat), so a path and a descriptor agree, as ldconfig's
// cache requires of them.
func hostAttr(fi os.FileInfo) core.Attr {
	var a core.Attr
	if st, ok := StatOf(fi); ok {
		a = attrFromHostStat(st)
		a.Uid, a.Gid = 0, 0
	} else {
		mtime := fi.ModTime().UnixNano()
		a = core.Attr{Kind: kindOf2(fi), Mode: uint32(fi.Mode().Perm()), Size: fi.Size(), Atime: mtime, Mtime: mtime, Ctime: mtime}
		if _, nlink, ok := core.FileID(fi); ok {
			a.Nlink = nlink
		}
	}
	if a.Nlink == 0 { // a host that carries no link count (NTFS via os.Lstat): a live file has at least one
		a.Nlink = 1
	}
	return a
}

// withTarget gives a's symlink its target t, sized by it as Linux sizes one;
// an NTFS link reports 0.
func withTarget(a *core.Attr, t string) {
	a.Target = t
	a.Size = int64(len(t))
}

func (n *diskNode) SetAttr(u core.AttrUpdate) error {
	n.fs.open.mv.RLock()
	defer n.fs.open.mv.RUnlock()
	if u.Mode != nil {
		floored := uint32(core.HostMode(*u.Mode, n.kind == core.Dir)) & 0o7777
		if err := n.fs.at(n.p, func(r *os.Root, name string) error {
			return r.Chmod(name, os.FileMode(floored))
		}); err != nil {
			return err
		}
	}
	if recorded(u) {
		n.fs.mu.Lock()
		n.fs.note(n.p, u, n.kind == core.Dir)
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
	n.fs.open.mv.RLock()
	defer n.fs.open.mv.RUnlock()
	write := flags&(os.O_WRONLY|os.O_RDWR|os.O_TRUNC) != 0 && n.kind == core.Reg
	if write {
		if err := n.fs.keep(n.p); err != nil {
			return nil, err
		}
	}
	var f *os.File
	err := n.fs.at(n.p, func(r *os.Root, name string) error {
		var err error
		f, err = r.OpenFile(name, flags, 0)
		return err
	})
	if err != nil {
		return nil, err
	}
	df := diskFile{hostFile: hostFile{File: f}, fs: n.fs, open: n.fs.opened(n.p), dir: n.kind == core.Dir}
	if write {
		if ino, _, ok := fileIdentOf(f); ok {
			df.wino, df.w = ino, true
			n.fs.mu.Lock()
			n.fs.wopen[ino]++
			n.fs.mu.Unlock()
		}
	}
	return df, nil
}

// recorded reports whether u sets anything DiskFS records rather than the
// host file holding it: a guest owner the unprivileged host cannot set, a mode
// that may be sub-floor, capabilities.
func recorded(u core.AttrUpdate) bool {
	return u.Mode != nil || u.Uid != nil || u.Gid != nil || u.Fcaps != nil
}

// diskFile is a DiskFS file opened through its node. Its metadata is the
// host file's with the record of its name applied, the same record its path
// reads and changes.
type diskFile struct {
	hostFile
	fs   *DiskFS
	open *openName
	dir  bool
	w    bool   // opened for writing,
	wino uint64 // the host inode it writes
}

func (f diskFile) Stat() (core.Info, error) {
	i, err := f.hostFile.Stat()
	if err != nil {
		return nil, err
	}
	a := i.Attr()
	a.Uid, a.Gid = 0, 0
	f.fs.mu.Lock()
	if o := f.fs.recordOf(f.open); o != nil {
		applyOverride(&a, o)
	}
	f.fs.mu.Unlock()
	return core.FileInfo(i.Name(), a, i.ID()), nil
}

func (f diskFile) SetAttr(u core.AttrUpdate) error {
	f.fs.open.mv.RLock()
	defer f.fs.open.mv.RUnlock()
	if u.Mode != nil || u.Atime != nil || u.Mtime != nil {
		if err := f.hostFile.SetAttr(core.AttrUpdate{Mode: u.Mode, Atime: u.Atime, Mtime: u.Mtime}); err != nil {
			return err
		}
	}
	if !recorded(u) {
		return nil
	}
	f.fs.mu.Lock()
	if f.open.gone != nil {
		setOverride(f.open.gone, u, f.dir)
	} else {
		f.fs.note(f.open.p, u, f.dir)
	}
	f.fs.mu.Unlock()
	return nil
}

func (f diskFile) Dup() (core.File, error) {
	h, err := dupOf(f.File)
	if err != nil {
		return nil, err
	}
	f.fs.mu.Lock()
	f.open.refs++
	if f.w {
		f.fs.wopen[f.wino]++
	}
	f.fs.mu.Unlock()
	f.hostFile = hostFile{File: h}
	return f, nil
}

func (f diskFile) Close() error {
	err := f.hostFile.Close()
	if !errors.Is(err, os.ErrClosed) {
		if f.w {
			f.fs.mu.Lock()
			if f.fs.wopen[f.wino]--; f.fs.wopen[f.wino] <= 0 {
				delete(f.fs.wopen, f.wino)
			}
			f.fs.mu.Unlock()
		}
		f.fs.closed(f.open)
	}
	return err
}

// WithMapping marks a file a shared writable mapping is made of as written
// from then on, since the mapping outlives the descriptor and writes past the
// DiskFS: a snapshot taken later keeps it at once.
func (f diskFile) WithMapping(write bool, fn func(obj core.MapObject) error) error {
	if write && f.w {
		f.fs.mu.Lock()
		f.fs.wmapped[f.wino] = true
		f.fs.mu.Unlock()
	}
	return f.hostFile.WithMapping(write, fn)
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
