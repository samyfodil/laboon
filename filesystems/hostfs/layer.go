package hostfs

import (
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/internal/flock"
)

// Layer is one overlay layer, backed by a host directory (aufs/overlayfs style):
// its files, directories and symlinks are real on disk, a deletion is an OCI
// whiteout marker (".wh.<name>") and an opaque directory a ".wh..wh..opq" marker,
// so the directory is a complete image layer on its own. The only state not on
// disk is the override map: the guest-visible owner, mode and special-node kind
// that the host file cannot hold because laboon runs unprivileged. It is small —
// one entry per path the guest changed that way — and can be saved to a sidecar.
// A Layer is safe for concurrent use.
type Layer struct {
	dir string

	mu   sync.Mutex
	over map[string]*core.Override
	base map[string]*core.Override // the sidecar as loaded or last saved
	wh   map[string]bool           // whiteout index: deleted paths, mirrored by on-disk .wh. markers
}

// NewLayer makes a layer backed by the host directory dir (created if absent).
func NewLayer(dir string) (*Layer, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	return &Layer{dir: dir, over: map[string]*core.Override{}, wh: map[string]bool{}}, nil
}

// Dir is the layer's host directory.
func (l *Layer) Dir() string { return l.dir }

// SaveMeta writes the layer's changes to its override map to the sidecar
// file, so the guest owner, mode and special-node metadata persist with the
// directory. A sidecar left recording nothing is removed, as its entries would
// otherwise describe files since deleted to any file later made at their
// names.
func (l *Layer) SaveMeta() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.saveFrom(l.base)
}

// saveFrom merges into the sidecar what the override map changes from base,
// which becomes the sidecar as written. l.mu is held.
func (l *Layer) saveFrom(base map[string]*core.Override) error {
	m, err := mergeMeta(l.dir, base, l.over)
	if err == nil {
		l.base = m
	}
	return err
}

// SaveOverrides writes the metadata sidecar in dir from m (slash paths relative
// to dir, no leading slash, as LoadSidecar reads them). The OCI unpacker uses
// it to carry owners and special mode bits a non-root host cannot set on the
// unpacked files. Nothing is written when m records no override.
func SaveOverrides(dir string, m map[string]*core.Override) error {
	if len(core.EncodeMeta(m)) == 0 {
		return nil
	}
	_, err := mergeMeta(dir, nil, m)
	return err
}

// metaLock is the file every writer of a directory's sidecar, in any process,
// takes its turn on.
const metaLock = core.TmpfilePrefix + "meta.lock"

// mergeMeta writes into dir's sidecar, as it is when its lock is taken, what
// now changes from base, the sidecar as the writer read it: a record another
// writer made since stays, and one this writer dropped goes. Both maps are
// keyed by path, as the sidecar is. It is the sidecar's whole map as written;
// one left recording nothing is removed.
func mergeMeta(dir string, base, now map[string]*core.Override) (map[string]*core.Override, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	if fi, err := r.Lstat(metaLock); err == nil && !fi.Mode().IsRegular() {
		if err := r.RemoveAll(metaLock); err != nil {
			return nil, err
		}
	}
	lf, err := r.OpenFile(metaLock, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	unlock, err := flock.Hold(lf)
	if err != nil {
		return nil, err
	}
	defer unlock()
	m := decodeMeta(readSidecarAt(r))
	kept := func(o *core.Override) bool { return o != nil && !o.Empty() }
	for p, o := range now {
		if b := base[p]; kept(o) && (b == nil || *b != *o) {
			oc := *o
			m[p] = &oc
		}
	}
	for p := range base {
		if !kept(now[p]) {
			delete(m, p)
		}
	}
	return m, replaceMeta(r, core.EncodeMeta(m))
}

// replaceMeta makes b the sidecar in r at once, so a reader sees the old one
// or the new one whole; b empty removes it. An image's own entry of the
// sidecar's name, a symlink say, is replaced, never followed out of r.
func replaceMeta(r *os.Root, b []byte) error {
	if len(b) == 0 {
		if err := r.RemoveAll(core.MetaFileName); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	tmp := core.TmpfilePrefix + "meta.new"
	if err := writeRegular(r, tmp, b, 0o600); err != nil {
		return err
	}
	if fi, err := r.Lstat(core.MetaFileName); err == nil && !fi.Mode().IsRegular() {
		if err := r.RemoveAll(core.MetaFileName); err != nil {
			return err
		}
	}
	return r.Rename(tmp, core.MetaFileName)
}

// writeRegular writes name in r as a regular file. Whatever else holds the
// name, a symlink say, is replaced rather than written through.
func writeRegular(r *os.Root, name string, b []byte, perm os.FileMode) error {
	if fi, err := r.Lstat(name); err == nil && !fi.Mode().IsRegular() {
		if err := r.RemoveAll(name); err != nil {
			return err
		}
	}
	return r.WriteFile(name, b, perm)
}

// readSidecar is dir's sidecar, or nil when dir holds none or holds something
// other than a regular file of its name.
func readSidecar(dir string) []byte {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil
	}
	defer r.Close()
	return readSidecarAt(r)
}

func readSidecarAt(r *os.Root) []byte {
	if fi, err := r.Lstat(core.MetaFileName); err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	b, _ := r.ReadFile(core.MetaFileName)
	return b
}

// loadMeta reads the sidecar override map if present.
func (l *Layer) loadMeta() {
	b := readSidecar(l.dir)
	if b == nil {
		return
	}
	l.base = decodeMeta(b)
	for p, o := range l.base {
		oc := *o
		l.over[p] = &oc
	}
}

// decodeMeta is the sidecar b as a path-keyed map.
func decodeMeta(b []byte) map[string]*core.Override {
	m := map[string]*core.Override{}
	core.DecodeMeta(b, func(p string, o core.Override) {
		oc := o
		m[p] = &oc
	})
	return m
}

func split(p string) []string {
	p = clean(p)
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

func (l *Layer) ov(p string) *core.Override {
	p = clean(p)
	o := l.over[p]
	if o == nil {
		o = &core.Override{}
		l.over[p] = o
	}
	return o
}

// --- building a layer ---------------------------------------------------------

func (l *Layer) mkparent(p string) error {
	return l.at(path.Dir(clean(p)), func(r *os.Root, name string) error {
		if name == "." {
			return nil
		}
		return r.MkdirAll(name, 0o755)
	})
}

// at runs op on the layer path p through an os.Root of the layer's directory,
// so a symlink in the layer cannot carry the call outside it.
func (l *Layer) at(p string, op func(r *os.Root, name string) error) error {
	r, err := os.OpenRoot(l.dir)
	if err != nil {
		return err
	}
	defer r.Close()
	if p = clean(p); p == "" {
		p = "."
	}
	return op(r, filepath.FromSlash(p))
}

// Mkdir creates a directory at p.
func (l *Layer) Mkdir(p string, mode uint32) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.mkparent(p); err != nil {
		return err
	}
	return l.at(p, func(r *os.Root, name string) error {
		return r.Mkdir(name, core.HostMode(mode, true))
	})
}

// Put creates a regular file at p with the given bytes and mode.
func (l *Layer) Put(p string, mode uint32, data []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.mkparent(p); err != nil {
		return err
	}
	if err := l.at(p, func(r *os.Root, name string) error {
		return writeRegular(r, name, data, core.HostMode(mode, false))
	}); err != nil {
		return err
	}
	l.recordMode(p, mode, false)
	return nil
}

// Symlink creates a symlink at p pointing to target.
func (l *Layer) Symlink(p, target string, mode uint32) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.mkparent(p); err != nil {
		return err
	}
	return l.symlinkLocked(p, target)
}

// symlinkLocked makes p a symlink to target: a host symlink, or where the host
// has none a placeholder file holding the target, typed in the override map.
func (l *Layer) symlinkLocked(p, target string) error {
	return l.at(p, func(r *os.Root, name string) error {
		r.Remove(name)
		if hostSymlinks {
			if o := l.over[clean(p)]; o != nil {
				o.Special, o.Kind, o.Rdev = false, 0, 0
				l.gc(p)
			}
			return r.Symlink(target, name)
		}
		if err := r.WriteFile(name, []byte(target), 0o600); err != nil {
			return err
		}
		l.markSymlinkLocked(p)
		return nil
	})
}

// isSymlink reports whether the placeholder at p is a symlink.
func (l *Layer) isSymlink(p string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	o := l.over[clean(p)]
	return o != nil && o.Special && o.Kind == core.Symlink
}

// markSymlinkLocked types the placeholder at p, which holds a target, as a
// symlink.
func (l *Layer) markSymlinkLocked(p string) {
	o := l.ov(p)
	o.Special, o.Kind, o.Rdev, o.Mode, o.HasMode = true, core.Symlink, 0, 0, false
}

// Hardlink adds the name newp for the file already at oldp (a host hardlink, so
// they share one inode).
func (l *Layer) Hardlink(newp, oldp string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.mkparent(newp); err != nil {
		return err
	}
	return l.at(newp, func(r *os.Root, name string) error {
		r.Remove(name)
		return r.Link(filepath.FromSlash(clean(oldp)), name)
	})
}

// Special records a device, fifo or socket node at p as a placeholder file with
// its kind in the override map (an unprivileged layer cannot make a real one).
// A real special node the host already holds there (a fifo a run made) is kept
// as it is: writing it would open it, which blocks a fifo with no reader.
func (l *Layer) Special(p string, k core.Kind, rdev uint64, mode uint32) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.mkparent(p); err != nil {
		return err
	}
	if err := l.at(p, func(r *os.Root, name string) error {
		if fi, err := r.Lstat(name); err == nil && !fi.Mode().IsRegular() {
			return nil
		}
		return r.WriteFile(name, nil, 0o600)
	}); err != nil {
		return err
	}
	o := l.ov(p)
	o.Special, o.Kind, o.Rdev, o.Mode, o.HasMode = true, k, rdev, mode&0o7777, true
	return nil
}

// Whiteout records that p deletes the lower layers' entry there: an in-memory
// index entry (fast to check) backed by an on-disk marker (so the layer is
// durable and serializable).
func (l *Layer) Whiteout(p string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	cp := clean(p)
	if err := l.mkparent(cp); err != nil {
		return err
	}
	if err := l.at(whiteoutName(cp), func(r *os.Root, name string) error {
		return writeRegular(r, name, nil, 0o600)
	}); err != nil {
		return err
	}
	l.wh[cp] = true
	return nil
}

// Unwhiteout removes the whiteout at p (a path recreated over a deletion).
func (l *Layer) Unwhiteout(p string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	cp := clean(p)
	l.at(whiteoutName(cp), func(r *os.Root, name string) error { return r.Remove(name) })
	delete(l.wh, cp)
}

// whiteoutName is the layer path of the marker that whites out p.
func whiteoutName(p string) string {
	dir, base := path.Split(p)
	return dir + core.WhiteoutPrefix + base
}

// IsWhiteout reports whether p is whited out in this layer.
func (l *Layer) IsWhiteout(p string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.wh[clean(p)]
}

// DropDir removes the layer's on-disk copy of the directory p — including any
// whiteout or opaque marker files it holds — and forgets the whiteout keys at or
// below p. It is a no-op if the layer has nothing there.
func (l *Layer) DropDir(p string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	cp := clean(p)
	if err := l.at(cp, func(r *os.Root, name string) error {
		if name != "." {
			return r.RemoveAll(name)
		}
		ents, err := readDirAt(r, name)
		for _, e := range ents {
			if err := r.RemoveAll(e.Name()); err != nil {
				return err
			}
		}
		return err
	}); err != nil {
		return err
	}
	prefix := cp + "/"
	for k := range l.wh {
		if k == cp || strings.HasPrefix(k, prefix) {
			delete(l.wh, k)
		}
	}
	return nil
}

// SetOpaque marks the directory at p as hiding every lower entry.
func (l *Layer) SetOpaque(p string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.at(p, func(r *os.Root, name string) error {
		if err := r.MkdirAll(name, 0o755); err != nil {
			return err
		}
		return writeRegular(r, filepath.Join(name, core.OpaqueMarker), nil, 0o600)
	})
}

// SetMode sets the guest permission bits at p.
func (l *Layer) SetMode(p string, mode uint32) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	dir := false
	l.at(p, func(r *os.Root, name string) error {
		fi, err := r.Lstat(name)
		dir = err == nil && fi.IsDir()
		return err
	})
	l.recordMode(p, mode, dir)
	return nil
}

// recordMode sets the host file's permission and, only when the host cannot hold
// the exact guest bits, records them in the override map; otherwise it clears any
// stale override. The caller holds l.mu.
func (l *Layer) recordMode(p string, mode uint32, dir bool) {
	hm := core.HostMode(mode, dir)
	l.at(p, func(r *os.Root, name string) error { return r.Chmod(name, hm) })
	p = clean(p)
	if hostModes && uint32(hm)&0o7777 == mode&0o7777 {
		if o := l.over[p]; o != nil {
			o.HasMode = false
			l.gc(p)
		}
		return
	}
	o := l.ov(p)
	o.Mode, o.HasMode = mode&0o7777, true
}

// gc drops an override that no longer records anything. The caller holds l.mu.
func (l *Layer) gc(p string) {
	p = clean(p)
	if o := l.over[p]; o != nil && o.Empty() {
		delete(l.over, p)
	}
}

// SetOwner sets the guest owner at p.
func (l *Layer) SetOwner(p string, uid, gid uint32) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	o := l.ov(p)
	o.Uid, o.Gid, o.HasOwner = uid, gid, true
	return nil
}

// SetFcaps sets the capabilities of the file at p.
func (l *Layer) SetFcaps(p string, c core.Fcaps) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.ov(p).Fcaps = c
	l.gc(p)
}

// SetOwnerAll sets the owner of every path in the layer, for COPY --chown.
func (l *Layer) SetOwnerAll(uid, gid uint32) {
	filepath.WalkDir(l.dir, func(hp string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, e := filepath.Rel(l.dir, hp)
		if e != nil || rel == "." {
			return nil
		}
		name := filepath.ToSlash(rel)
		if strings.HasPrefix(path.Base(name), core.WhiteoutPrefix) {
			return nil
		}
		l.SetOwner(name, uid, gid)
		return nil
	})
}

// SetModeAll sets mode (the full 07777, including setuid/setgid/sticky) on every
// entry, recording an override where the host file cannot hold the exact bits.
// It is COPY/ADD --chmod, whose special bits a plain host file drops.
func (l *Layer) SetModeAll(mode uint32) {
	filepath.WalkDir(l.dir, func(hp string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, e := filepath.Rel(l.dir, hp)
		if e != nil || rel == "." {
			return nil
		}
		name := filepath.ToSlash(rel)
		if core.Internal(path.Base(name)) || d.Type()&os.ModeSymlink != 0 || l.isSymlink(name) {
			return nil // markers/sidecar, and symlinks carry no mode
		}
		l.SetMode(name, mode)
		return nil
	})
}

// --- reading a layer ----------------------------------------------------------

// Stat returns what the layer records at p: a file, a whiteout, or nothing.
func (l *Layer) Stat(p string) (core.Attr, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	p = clean(p)
	if l.wh[p] {
		return core.Attr{Whiteout: true}, true
	}
	var a core.Attr
	if l.at(p, func(r *os.Root, name string) error {
		fi, err := r.Lstat(name)
		if err == nil {
			a = l.attrLocked(r, p, name, fi)
		}
		return err
	}) != nil {
		return core.Attr{}, false
	}
	return a, true
}

func (l *Layer) attrLocked(r *os.Root, p, name string, fi os.FileInfo) core.Attr {
	a := core.Attr{Mode: uint32(fi.Mode().Perm())}
	switch {
	case fi.IsDir():
		a.Kind = core.Dir
		if _, err := r.Lstat(filepath.Join(name, core.OpaqueMarker)); err == nil {
			a.Opaque = true
		}
	case fi.Mode()&os.ModeSymlink != 0:
		a.Kind, a.Mode = core.Symlink, 0o777
		if t, err := r.Readlink(name); err == nil {
			a.Target = guestLink(t)
		}
	default:
		a.Kind = core.Reg
	}
	if o := l.over[p]; o != nil {
		if o.Special {
			a.Kind, a.Rdev = o.Kind, o.Rdev
			if o.Kind == core.Symlink {
				a.Mode = 0o777
				if b, err := readRegular(r, name); err == nil {
					a.Target = string(b)
				}
			}
		}
		if o.HasMode {
			a.Mode = o.Mode
		}
		if o.HasOwner {
			a.Uid, a.Gid = o.Uid, o.Gid
		}
		a.Fcaps = o.Fcaps
	}
	return a
}

// ReadFile returns the bytes of the regular file at p.
func (l *Layer) ReadFile(p string) ([]byte, error) {
	var b []byte
	err := l.at(p, func(r *os.Root, name string) error {
		var err error
		b, err = r.ReadFile(name)
		return err
	})
	return b, err
}

// open opens the regular file at p for reading, never through a symlink.
func (l *Layer) open(p string) (*os.File, error) {
	r, err := os.OpenRoot(l.dir)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	name := filepath.FromSlash(clean(p))
	if fi, err := r.Lstat(name); err != nil {
		return nil, err
	} else if !fi.Mode().IsRegular() {
		return nil, &os.PathError{Op: "open", Path: name, Err: os.ErrInvalid}
	}
	return r.Open(name)
}

// readRegular reads name in r when it is a regular file, never through a
// symlink.
func readRegular(r *os.Root, name string) ([]byte, error) {
	if fi, err := r.Lstat(name); err != nil {
		return nil, err
	} else if !fi.Mode().IsRegular() {
		return nil, &os.PathError{Op: "read", Path: name, Err: os.ErrInvalid}
	}
	return r.ReadFile(name)
}

// adopt copies the path p from src into this layer with the attributes a — a
// copy-up. The parent must already exist.
func (l *Layer) adopt(src *Layer, p string, a core.Attr) error {
	if err := l.mkparent(p); err != nil {
		return err
	}
	switch {
	case a.Kind == core.Dir:
		if err := l.at(p, func(r *os.Root, name string) error {
			return r.MkdirAll(name, core.HostMode(a.Mode, true))
		}); err != nil {
			return err
		}
	case a.Kind == core.Symlink:
		l.mu.Lock()
		err := l.symlinkLocked(p, a.Target)
		l.mu.Unlock()
		if err != nil {
			return err
		}
	case a.Kind >= core.Fifo: // a special node placeholder
		if err := l.at(p, func(r *os.Root, name string) error {
			return writeRegular(r, name, nil, 0o600)
		}); err != nil {
			return err
		}
	default: // regular file
		if err := src.at(p, func(sr *os.Root, name string) error {
			in, err := sr.Open(name)
			if err != nil {
				return err
			}
			defer in.Close()
			return l.at(p, func(r *os.Root, name string) error {
				return copyInto(r, name, in, core.HostMode(a.Mode, false))
			})
		}); err != nil {
			return err
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if a.Kind != core.Symlink {
		l.recordMode(p, a.Mode, a.Kind == core.Dir)
	}
	if a.Uid != 0 || a.Gid != 0 {
		o := l.ov(p)
		o.Uid, o.Gid, o.HasOwner = a.Uid, a.Gid, true
	}
	if a.Kind >= core.Fifo {
		o := l.ov(p)
		o.Special, o.Kind, o.Rdev = true, a.Kind, a.Rdev
	}
	return nil
}

// removeOverride drops any override recorded for p.
func (l *Layer) removeOverride(p string) {
	l.mu.Lock()
	delete(l.over, clean(p))
	l.mu.Unlock()
}

// Entries lists directory p's own entries, whether it is opaque, and whether it
// is a directory in this layer.
func (l *Layer) Entries(p string) (entries []core.Entry, opaque, ok bool) {
	var ents []os.DirEntry
	if l.at(p, func(r *os.Root, name string) error {
		var err error
		ents, err = readDirAt(r, name)
		return err
	}) != nil {
		return nil, false, false
	}
	for _, e := range ents {
		name := e.Name()
		switch {
		case name == core.MetaFileName, name == core.SnapshotDir:
			// internal sidecar or snapshot store, not a layer entry
		case name == core.OpaqueMarker:
			opaque = true
		case strings.HasPrefix(name, core.WhiteoutPrefix):
			entries = append(entries, core.Entry{Name: name[len(core.WhiteoutPrefix):], Whiteout: true})
		default:
			entries = append(entries, core.Entry{Name: name, Kind: kindOf(e)})
		}
	}
	return entries, opaque, true
}

// readDirAt lists directory name in r, sorted by name as os.ReadDir lists.
func readDirAt(r *os.Root, name string) ([]os.DirEntry, error) {
	d, err := r.Open(name)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	ents, err := d.ReadDir(-1)
	slices.SortFunc(ents, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return ents, err
}

// dirents is ents, listed from the directory at slash path dir below the host
// directory root, as entries that each carry the inode its node reports
// (pathID): glibc's readdir skips an entry whose d_ino is 0. An entry gone
// since it was listed is left out, and so is one hide names.
func dirents(root, dir string, ents []os.DirEntry, hide func(string) bool) []core.Dirent {
	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	l := newLayerIdents(root)
	defer l.close()
	out := make([]core.Dirent, 0, len(ents))
	for _, e := range ents {
		if hide != nil && hide(e.Name()) {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		_, ino := l.pathDevIno(filepath.Join(root, filepath.FromSlash(path.Join(dir, e.Name()))), fi)
		out = append(out, core.Dirent{Name: e.Name(), Kind: kindOfDirEntry(e), Ino: ino})
	}
	return out
}

func kindOf(e os.DirEntry) core.Kind {
	switch {
	case e.IsDir():
		return core.Dir
	case e.Type()&os.ModeSymlink != 0:
		return core.Symlink
	}
	return core.Reg
}
