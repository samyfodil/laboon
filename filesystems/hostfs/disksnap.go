package hostfs

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sync/atomic"
	"syscall"

	"github.com/samyfodil/laboon/core"
)

// A DiskSnapshot is a DiskFS as it was when Snapshot was called: its tree,
// every file's records and attributes, and the content of its files, however
// the DiskFS changes afterwards. Taking one walks the tree's metadata and
// copies no file. A file keeps being read from where it lives in the DiskFS
// until the DiskFS is about to change it: then the DiskFS first keeps it in
// the snapshot's store, moving a file it is about to unlink and copying (or
// cloning) one it is about to write in place. A file a snapshot opens is
// cloned into the store where the volume can clone, so it cannot change under
// the reader; on a volume that cannot, a file the DiskFS writes in place
// later shows that write through a descriptor the snapshot opened before it.
// Only changes made through the DiskFS are seen: another process writing its
// directory changes the snapshot too.
type DiskSnapshot struct {
	d     *DiskFS
	store string // slash path of the store below d's root
	ents  map[string]*snapEnt
	kids  map[string][]string
	files map[uint64]*snapFile // by host inode; guarded by d.mu
	byLoc map[string]uint64    // a file still read from d, by where; guarded by d.mu
}

type snapEnt struct {
	attr core.Attr
	id   core.NodeID
}

// snapFile is a regular file a snapshot holds: at loc in its DiskFS, the same
// file unchanged, until it is stored.
type snapFile struct {
	loc    string
	stored bool
}

var snapSeq atomic.Uint64

// Snapshot is a read-only view of d as it is now (DiskSnapshot).
func (d *DiskFS) Snapshot() (core.Snapshot, error) {
	d.open.mv.Lock()
	defer d.open.mv.Unlock()
	r, err := os.OpenRoot(d.root)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	if err := r.MkdirAll(core.SnapshotDir, 0o700); err != nil {
		return nil, err
	}
	s := &DiskSnapshot{d: d, ents: map[string]*snapEnt{}, kids: map[string][]string{}, files: map[uint64]*snapFile{}, byLoc: map[string]uint64{}}
	for {
		s.store = path.Join(core.SnapshotDir, fmt.Sprintf("%d-%d", os.Getpid(), snapSeq.Add(1)))
		err := r.Mkdir(filepath.FromSlash(s.store), 0o700)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	d.mu.Lock()
	recs := make(map[string]*core.Override, len(d.over))
	for p, o := range d.over {
		oc := *o
		recs[p] = &oc
	}
	var writing []uint64
	for ino, n := range d.wopen {
		if n > 0 {
			writing = append(writing, ino)
		}
	}
	for ino := range d.wmapped {
		writing = append(writing, ino)
	}
	d.mu.Unlock()
	abs, err := filepath.Abs(d.root)
	if err != nil {
		abs = d.root
	}
	ids := newLayerIdents(abs)
	defer ids.close()
	w := snapWalk{s: s, r: r, ids: ids, abs: abs, recs: recs}
	fi, err := r.Lstat(".")
	if err == nil {
		err = w.add("", fi)
	}
	if err == nil {
		err = w.dir("")
	}
	if err != nil {
		r.RemoveAll(filepath.FromSlash(s.store))
		return nil, err
	}
	d.mu.Lock()
	d.snaps = append(d.snaps, s)
	d.mu.Unlock()
	// What is being written now, through a descriptor or a shared mapping, is
	// kept now: those writes do not pass through the DiskFS.
	for _, ino := range writing {
		d.mu.Lock()
		f := s.files[ino]
		loc := ""
		if f != nil && !f.stored {
			loc = f.loc
		}
		d.mu.Unlock()
		if loc != "" {
			if err := d.keep(loc); err != nil {
				s.Close()
				return nil, err
			}
		}
	}
	return s, nil
}

type snapWalk struct {
	s    *DiskSnapshot
	r    *os.Root
	ids  layerIdents
	abs  string
	recs map[string]*core.Override
}

func (w snapWalk) dir(p string) error {
	name := "."
	if p != "" {
		name = filepath.FromSlash(p)
	}
	ents, err := readDirAt(w.r, name)
	if err != nil {
		return err
	}
	kids := make([]string, 0, len(ents))
	for _, e := range ents {
		if e.Name() == core.MetaFileName || p == "" && e.Name() == core.SnapshotDir {
			continue
		}
		cp := path.Join(p, e.Name())
		fi, err := w.r.Lstat(filepath.FromSlash(cp))
		if err != nil {
			continue // gone since it was listed
		}
		if err := w.add(cp, fi); err != nil {
			return err
		}
		kids = append(kids, e.Name())
		if fi.IsDir() {
			if err := w.dir(cp); err != nil {
				return err
			}
		}
	}
	w.s.kids[p] = kids
	return nil
}

func (w snapWalk) add(p string, fi os.FileInfo) error {
	a := hostAttr(fi)
	name := "."
	if p != "" {
		name = filepath.FromSlash(p)
	}
	if a.Kind == core.Symlink {
		t, _ := w.r.Readlink(name)
		withTarget(&a, guestLink(t))
	}
	if o := w.recs[p]; o != nil {
		applyOverride(&a, o)
	}
	dev, ino := w.ids.pathDevIno(filepath.Join(w.abs, name), fi)
	w.s.ents[p] = &snapEnt{attr: a, id: core.NodeID{Dev: dev, Ino: ino}}
	if fi.Mode().IsRegular() && w.s.files[ino] == nil {
		w.s.files[ino] = &snapFile{loc: p}
		w.s.byLoc[p] = ino
	}
	return nil
}

// Close forgets the snapshot and removes what only it held. Files it opened
// stay readable until they are closed, where the host lets an open file go.
func (s *DiskSnapshot) Close() error {
	d := s.d
	d.keepMu.Lock()
	defer d.keepMu.Unlock()
	d.mu.Lock()
	for i, o := range d.snaps {
		if o == s {
			d.snaps = append(d.snaps[:i], d.snaps[i+1:]...)
			break
		}
	}
	d.mu.Unlock()
	return d.at(s.store, func(r *os.Root, name string) error { return r.RemoveAll(name) })
}

// writing reports whether the file ino is open for writing or has a shared
// writable mapping. The caller holds d.mu.
func (d *DiskFS) writing(ino uint64) bool { return d.wopen[ino] > 0 || d.wmapped[ino] }

// needing is the snapshots that still read the file ino from the DiskFS. The
// caller holds d.mu.
func (d *DiskFS) needing(ino uint64) []*DiskSnapshot {
	var need []*DiskSnapshot
	for _, s := range d.snaps {
		if f := s.files[ino]; f != nil && !f.stored {
			need = append(need, s)
		}
	}
	return need
}

// keep stores the regular file at p for the snapshots that still read it
// from the DiskFS, before the DiskFS writes it in place.
func (d *DiskFS) keep(p string) error {
	_, _, err := d.keepAt(p, false)
	return err
}

// keepGone stores the regular file at p for the snapshots that still read it
// from the DiskFS, before its name p goes. It reports whether it moved the
// file away, so the name is gone already, and how to put it back: it moves
// one that no other name and no writer still reaches, and copies any other.
func (d *DiskFS) keepGone(p string) (bool, func(), error) { return d.keepAt(p, true) }

func (d *DiskFS) keepAt(p string, gone bool) (bool, func(), error) {
	d.mu.Lock()
	none := len(d.snaps) == 0
	d.mu.Unlock()
	if none {
		return false, nil, nil
	}
	d.keepMu.Lock()
	defer d.keepMu.Unlock()
	fi, err := d.lstat(p)
	if err != nil || !fi.Mode().IsRegular() {
		return false, nil, nil
	}
	ino, nlink, ok := d.ident(p, fi)
	if !ok {
		return false, nil, nil
	}
	d.mu.Lock()
	need := d.needing(ino)
	if gone {
		// A snapshot reading the file under another name still reaches it.
		at := need[:0]
		for _, s := range need {
			if s.files[ino].loc == clean(p) {
				at = append(at, s)
			}
		}
		need = at
	}
	move := gone && nlink <= 1 && !d.writing(ino)
	d.mu.Unlock()
	if len(need) == 0 {
		return false, nil, nil
	}
	name := fmt.Sprint(ino)
	first := path.Join(need[0].store, name)
	moved := false
	if move {
		moved = d.at(p, func(r *os.Root, from string) error {
			return r.Rename(from, filepath.FromSlash(first))
		}) == nil
	}
	undo := func() {}
	if moved {
		undo = func() {
			d.keepMu.Lock()
			defer d.keepMu.Unlock()
			d.at(p, func(r *os.Root, to string) error { return r.Rename(filepath.FromSlash(first), to) })
			d.mu.Lock()
			for _, s := range need {
				if f := s.files[ino]; f != nil {
					f.loc, f.stored = p, false
					s.byLoc[p] = ino
				}
			}
			d.mu.Unlock()
			for _, s := range need[1:] {
				d.at(path.Join(s.store, name), func(r *os.Root, name string) error { return r.Remove(name) })
			}
		}
	} else if err := d.copyIn(p, first); err != nil {
		return false, nil, err
	}
	for _, s := range need[1:] {
		to := path.Join(s.store, name)
		if d.at(to, func(r *os.Root, to string) error { return r.Link(filepath.FromSlash(first), to) }) != nil {
			if err := d.copyIn(first, to); err != nil {
				undo()
				return false, nil, err
			}
		}
	}
	d.mu.Lock()
	for _, s := range need {
		f := s.files[ino]
		delete(s.byLoc, f.loc)
		f.loc, f.stored = "", true
	}
	d.mu.Unlock()
	return moved, undo, nil
}

// ident is the host inode and link count of the file at p, which fi, its
// lstat, describes.
func (d *DiskFS) ident(p string, fi os.FileInfo) (ino, nlink uint64, ok bool) {
	abs, err := filepath.Abs(d.root)
	if err != nil {
		return 0, 0, false
	}
	l := newLayerIdents(abs)
	defer l.close()
	return l.fileIdent(filepath.Join(abs, filepath.FromSlash(clean(p))), fi)
}

// keepTree stores the regular files at or below p that snapshots still read
// from the DiskFS, before the tree at p goes.
func (d *DiskFS) keepTree(p string) error {
	d.mu.Lock()
	var locs []string
	for _, s := range d.snaps {
		for loc := range s.byLoc {
			if atOrBelow(loc, p) {
				locs = append(locs, loc)
			}
		}
	}
	d.mu.Unlock()
	// Copied, not moved: the tree stays whole if removing it fails.
	for _, loc := range locs {
		if err := d.keep(loc); err != nil {
			return err
		}
	}
	return nil
}

// renamed follows a rename from fp to tp in where the snapshots read the
// files they still read from the DiskFS. The caller holds d.mu.
func (d *DiskFS) renamed(fp, tp string) {
	for _, s := range d.snaps {
		if ino, ok := s.byLoc[fp]; ok {
			delete(s.byLoc, fp)
			s.byLoc[tp] = ino
			s.files[ino].loc = tp
			continue
		}
		moved := map[string]uint64{}
		for loc, ino := range s.byLoc {
			if atOrBelow(loc, fp) {
				delete(s.byLoc, loc)
				moved[tp+loc[len(fp):]] = ino
			}
		}
		for loc, ino := range moved {
			s.byLoc[loc] = ino
			s.files[ino].loc = loc
		}
	}
}

// copyIn makes the file to, below the root, a copy of the file from: a clone
// where the volume shares blocks, else a copy of its bytes.
func (d *DiskFS) copyIn(from, to string) error {
	return d.at(to, func(r *os.Root, to string) error {
		err := cloneIn(r, filepath.FromSlash(clean(from)), to, 0o600)
		if !errors.Is(err, errors.ErrUnsupported) {
			return err
		}
		in, err := r.Open(filepath.FromSlash(clean(from)))
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := r.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, in)
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			r.Remove(to)
		}
		return err
	})
}

// reserved reports whether p is the snapshot store or below it, which the
// DiskFS keeps from the guest.
func reserved(p string) bool { return atOrBelow(clean(p), core.SnapshotDir) }

// open is the file the snapshot holds as e, opened read-only: from its store,
// or, where it is still read from the DiskFS, a clone of it the store keeps
// from then on, or the file itself on a volume that cannot clone.
func (s *DiskSnapshot) open(e *snapEnt) (*os.File, error) {
	d := s.d
	d.open.mv.RLock()
	defer d.open.mv.RUnlock()
	d.keepMu.Lock()
	defer d.keepMu.Unlock()
	d.mu.Lock()
	f := s.files[e.id.Ino]
	var loc string
	stored := f == nil || f.stored
	if !stored {
		loc = f.loc
	}
	d.mu.Unlock()
	at := path.Join(s.store, fmt.Sprint(e.id.Ino))
	if !stored {
		err := d.at(at, func(r *os.Root, to string) error {
			return cloneIn(r, filepath.FromSlash(loc), to, 0o600)
		})
		switch {
		case err == nil:
			d.mu.Lock()
			delete(s.byLoc, f.loc)
			f.loc, f.stored = "", true
			d.mu.Unlock()
		case errors.Is(err, errors.ErrUnsupported):
			at = loc
		default:
			return nil, err
		}
	}
	var h *os.File
	err := d.at(at, func(r *os.Root, name string) error {
		var err error
		h, err = r.Open(name)
		return err
	})
	return h, err
}

func (s *DiskSnapshot) node(p string) (core.Node, error) {
	e := s.ents[p]
	if e == nil {
		return nil, core.NotExist("lookup", p)
	}
	return &snapNode{s: s, p: p, e: e}, nil
}

func (s *DiskSnapshot) Root() core.Node { n, _ := s.node(""); return n }

func (s *DiskSnapshot) Lookup(dir core.Node, name string) (core.Node, error) {
	return s.node(path.Join(dir.(*snapNode).p, name))
}

func (s *DiskSnapshot) ReadDir(dir core.Node) ([]core.Dirent, error) {
	n := dir.(*snapNode)
	if n.e.attr.Kind != core.Dir {
		return nil, syscall.ENOTDIR
	}
	p := n.p
	kids := s.kids[p]
	out := make([]core.Dirent, 0, len(kids))
	for _, name := range kids {
		e := s.ents[path.Join(p, name)]
		out = append(out, core.Dirent{Name: name, Kind: e.attr.Kind, Ino: e.id.Ino})
	}
	return out, nil
}

func (s *DiskSnapshot) Create(core.Node, string, core.CreateSpec) (core.Node, error) {
	return nil, syscall.EROFS
}
func (s *DiskSnapshot) Link(core.Node, string, core.Node) (core.Node, error) {
	return nil, syscall.EROFS
}
func (s *DiskSnapshot) Remove(core.Node, string, bool) error              { return syscall.EROFS }
func (s *DiskSnapshot) Rename(core.Node, string, core.Node, string) error { return syscall.EROFS }
func (s *DiskSnapshot) StatFS(core.Node) (core.StatFS, error)             { return s.d.StatFS(nil) }

type snapNode struct {
	s *DiskSnapshot
	p string
	e *snapEnt
}

func (n *snapNode) ID() core.NodeID               { return n.e.id }
func (n *snapNode) Kind() core.Kind               { return n.e.attr.Kind }
func (n *snapNode) Stat() (core.Attr, error)      { return n.e.attr, nil }
func (n *snapNode) SetAttr(core.AttrUpdate) error { return syscall.EROFS }
func (n *snapNode) Readlink() (string, error) {
	if n.e.attr.Kind != core.Symlink {
		return "", syscall.EINVAL
	}
	return n.e.attr.Target, nil
}

func (n *snapNode) Open(flags int) (core.File, error) {
	if flags&(os.O_WRONLY|os.O_RDWR|os.O_TRUNC|os.O_CREATE) != 0 {
		return nil, syscall.EROFS
	}
	info := snapInfo{name: path.Base("/" + n.p), e: n.e}
	if n.e.attr.Kind != core.Reg {
		return snapOther{info}, nil
	}
	h, err := n.s.open(n.e)
	if err != nil {
		return nil, err
	}
	return snapOpen{snapInfo: info, h: hostFile{File: h}}, nil
}

type snapInfo struct {
	name string
	e    *snapEnt
}

func (i snapInfo) Stat() (core.Info, error)         { return core.FileInfo(i.name, i.e.attr, i.e.id), nil }
func (snapInfo) SetAttr(core.AttrUpdate) error      { return syscall.EROFS }
func (snapInfo) WriteAt([]byte, int64) (int, error) { return 0, syscall.EBADF }
func (snapInfo) Truncate(int64) error               { return syscall.EINVAL }

// snapOther is an open directory or special node of a snapshot, which holds
// no bytes of its own.
type snapOther struct{ snapInfo }

func (snapOther) ReadAt([]byte, int64) (int, error) { return 0, syscall.EISDIR }
func (snapOther) Close() error                      { return nil }

// snapOpen is an open regular file of a snapshot: reads only, from the file
// the snapshot holds, with the attributes it had.
type snapOpen struct {
	snapInfo
	h hostFile
}

func (f snapOpen) ReadAt(p []byte, off int64) (int, error) { return f.h.ReadAt(p, off) }
func (f snapOpen) Close() error                            { return f.h.File.Close() }

func (f snapOpen) WithMapping(write bool, fn func(core.MapObject) error) error {
	if write {
		return syscall.EACCES
	}
	return f.h.WithMapping(false, fn)
}

func (f snapOpen) Dup() (core.File, error) {
	h, err := dupOf(f.h.File)
	if err != nil {
		return nil, err
	}
	f.h = hostFile{File: h}
	return f, nil
}
