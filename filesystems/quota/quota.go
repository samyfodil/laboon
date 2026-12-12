// Package quota bounds one filesystem instance's space and objects, as a
// tmpfs's size= and nr_inodes= bound it and a container runtime's
// --storage-opt size bounds a writable layer. It wraps any core.FileSystem and
// counts what goes through it, so the limit is the mount's, whatever backs it.
package quota

import (
	"errors"
	"io/fs"
	"os"
	"sync"
	"syscall"

	"github.com/samyfodil/laboon/core"
)

// PageSize is the unit space is counted in, a page as tmpfs counts its blocks.
const PageSize = 4096

var (
	errNoSpace = core.Errno(28) // ENOSPC
	errInval   = core.Errno(22) // EINVAL
)

// Options configure a FS.
type Options struct {
	// Bytes caps the space the files take, rounded up to pages (0 =
	// unlimited). A regular file takes its size, sparse or not, and what
	// fallocate reserved past it.
	Bytes uint64
	// Inodes caps the objects (0 = unlimited). As on tmpfs, each name of a
	// file takes one, and a file open after its last name is gone keeps one.
	Inodes uint64
	// ObjectBytes is what every object takes beside its data, rounded up to
	// pages: a disk's block per inode. tmpfs objects take none.
	ObjectBytes uint64
	// HostCounts makes an unlimited count report the wrapped filesystem's own
	// statfs figures, as a quota over a disk does, instead of 0, as tmpfs does.
	HostCounts bool
	// Shared, if set, is space this FS draws from together with others, past
	// its own Bytes.
	Shared *Budget
	// Dev, if set, is the device its objects report in place of the wrapped
	// filesystem's: a tmpfs superblock's own.
	Dev uint64
}

// Budget is space several FSes draw from together: the disk a run's writable
// layers share.
type Budget struct {
	mu   sync.Mutex
	max  uint64 // pages
	used uint64
}

// NewBudget is a Budget of bytes, rounded up to pages.
func NewBudget(bytes uint64) *Budget { return &Budget{max: pagesOf(int64(bytes))} }

func (b *Budget) add(d uint64) {
	b.mu.Lock()
	b.used += d
	b.mu.Unlock()
}

func (b *Budget) room() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used >= b.max {
		return 0
	}
	return b.max - b.used
}

// FS is a FileSystem whose space and objects are counted against Options.
type FS struct {
	inner core.FileSystem
	host  bool
	b     *Budget
	obj   uint64 // pages every object takes beside its data
	dev   uint64

	nsMu     sync.Mutex // serializes changes to the names, so a removal's victim is the one looked up
	appendMu sync.Mutex // serializes appends to files whose backing cannot append itself

	mu        sync.Mutex
	maxPages  uint64
	maxInodes uint64
	pages     uint64
	inodes    uint64
	objs      map[core.NodeID]*object
}

// object is what one inode is charged.
type object struct {
	dir   bool
	links int   // its names
	opens int   // its open Files and holds of its node
	size  int64 // a regular file's size
	alloc int64 // the end of what fallocate reserved past size
	pages uint64
	slots uint64
}

// New wraps inner, counting what its tree already holds.
func New(inner core.FileSystem, o Options) (*FS, error) {
	q := &FS{inner: inner, host: o.HostCounts, b: o.Shared, obj: pagesOf(int64(o.ObjectBytes)), dev: o.Dev, objs: map[core.NodeID]*object{}}
	q.maxPages, q.maxInodes = pagesOf(int64(o.Bytes)), o.Inodes
	root := inner.Root()
	if root == nil {
		return nil, errors.New("quota: the filesystem has no root")
	}
	if err := q.scan(root); err != nil {
		return nil, err
	}
	return q, nil
}

// Wrap is New's FS as a FileSystem that keeps inner's generational
// capabilities when it has them (an owned tree's).
func Wrap(inner core.FileSystem, o Options) (core.FileSystem, error) {
	q, err := New(inner, o)
	if err != nil {
		return nil, err
	}
	if _, ok := inner.(ownedFS); ok {
		return Owned{q}, nil
	}
	return q, nil
}

type ownedFS interface {
	core.DirGenerational
	core.OwnedNames
}

// Owned is a FS over an owned tree (core.OwnedNames), whose generations it
// passes through: the wrapper changes no names of its own.
type Owned struct{ *FS }

// NewOwned wraps inner, an owned tree, as New does.
func NewOwned(inner core.FileSystem, o Options) (Owned, error) {
	if _, ok := inner.(ownedFS); !ok {
		return Owned{}, errors.New("quota: not an owned tree")
	}
	q, err := New(inner, o)
	return Owned{q}, err
}

func (o Owned) Gen() uint64              { return o.inner.(ownedFS).Gen() }
func (o Owned) Touch()                   { o.inner.(ownedFS).Touch() }
func (o Owned) Epoch() uint64            { return o.inner.(ownedFS).Epoch() }
func (o Owned) DirGen(dir string) uint64 { return o.inner.(ownedFS).DirGen(dir) }
func (Owned) OwnsNames()                 {}

// Unwrap is the wrapped filesystem.
func (q *FS) Unwrap() core.FileSystem { return q.inner }

func pagesOf(n int64) uint64 {
	if n <= 0 {
		return 0
	}
	return uint64((n + PageSize - 1) / PageSize)
}

// scan charges every object below dir, each once whatever its names.
func (q *FS) scan(dir core.Node) error {
	seen := map[core.NodeID]bool{}
	var walk func(d core.Node) error
	walk = func(d core.Node) error {
		q.adopt(d)
		ents, err := q.inner.ReadDir(d)
		if err != nil {
			return err
		}
		for _, e := range ents {
			n, err := q.inner.Lookup(d, e.Name)
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					continue
				}
				return err
			}
			if n.Kind() == core.Dir {
				if err := walk(n); err != nil {
					return err
				}
				continue
			}
			if !seen[n.ID()] {
				seen[n.ID()] = true
				q.adopt(n)
			}
		}
		return nil
	}
	return walk(dir)
}

// adopt records n's object as it is, charged past the limits: what is
// already there. An object with no name left is kept only by its opens and
// holds, so its record goes with the last of them.
func (q *FS) adopt(n core.Node) *object {
	a, _ := n.Stat()
	o := &object{dir: n.Kind() == core.Dir, links: 1}
	if !o.dir {
		o.links = int(a.Nlink)
		if n.Kind() == core.Reg {
			o.size = a.Size
		}
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if old := q.objs[n.ID()]; old != nil {
		return old
	}
	q.objs[n.ID()] = o
	q.recharge(o)
	return o
}

// object is n's record, adopting an object nothing recorded.
func (q *FS) object(n core.Node) *object {
	q.mu.Lock()
	o := q.objs[n.ID()]
	q.mu.Unlock()
	if o != nil {
		return o
	}
	return q.adopt(n)
}

// want is the pages and slots o takes now. The caller holds mu.
func (q *FS) want(o *object) (pages, slots uint64) {
	pages = q.obj
	if !o.dir {
		pages += pagesOf(max(o.size, o.alloc))
	}
	return pages, uint64(max(o.links, 1))
}

// recharge brings o's charge to what it takes. The caller holds mu.
func (q *FS) recharge(o *object) {
	p, s := q.want(o)
	q.addPages(p - o.pages)
	q.inodes += s - o.slots
	o.pages, o.slots = p, s
}

// settle frees o once neither a name nor an open File keeps it, else
// recharges it. The caller holds mu.
func (q *FS) settle(id core.NodeID, o *object) {
	if o.links > 0 || o.opens > 0 {
		q.recharge(o)
		return
	}
	q.addPages(-o.pages)
	q.inodes -= o.slots
	o.pages, o.slots = 0, 0
	if q.objs[id] == o {
		delete(q.objs, id)
	}
}

// addPages adds d, two's complement, to the pages counted here and in the
// shared budget. The caller holds mu.
func (q *FS) addPages(d uint64) {
	q.pages += d
	if q.b != nil {
		q.b.add(d)
	}
}

// roomPages is how many more pages fit. The caller holds mu.
func (q *FS) roomPages() uint64 {
	room := ^uint64(0) / 2
	if q.maxPages != 0 {
		room = q.maxPages - min(q.pages, q.maxPages)
	}
	if q.b != nil {
		room = min(room, q.b.room())
	}
	return room
}

// takeSlots reserves n inode slots and pages for new objects, or fails
// ENOSPC. The caller holds mu.
func (q *FS) takeSlots(n, pages uint64) error {
	if q.maxInodes != 0 && q.inodes+n > q.maxInodes || pages > q.roomPages() {
		return errNoSpace
	}
	q.inodes += n
	q.addPages(pages)
	return nil
}

func (q *FS) giveSlots(n, pages uint64) {
	q.mu.Lock()
	q.inodes -= n
	q.addPages(-pages)
	q.mu.Unlock()
}

// SetLimits changes the limits, as a tmpfs remount does: a nil field is kept,
// and a count may not be newly limited, nor limited below what is used (EINVAL).
func (q *FS) SetLimits(bytes, inodes *uint64) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	mp, mi := q.maxPages, q.maxInodes
	if bytes != nil {
		mp = pagesOf(int64(*bytes))
		if mp != 0 && (q.maxPages == 0 || q.pages > mp) {
			return errInval
		}
	}
	if inodes != nil {
		mi = *inodes
		if mi != 0 && (q.maxInodes == 0 || q.inodes > mi) {
			return errInval
		}
	}
	q.maxPages, q.maxInodes = mp, mi
	return nil
}

// Usage is the bytes and inodes in use and their limits (0 = unlimited).
func (q *FS) Usage() (bytes, maxBytes, inodes, maxInodes uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.pages * PageSize, q.maxPages * PageSize, q.inodes, q.maxInodes
}

// statfs overlays the counts on the wrapped filesystem's statfs s.
func (q *FS) statfs(s core.StatFS) core.StatFS {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.maxPages != 0 || !q.host {
		s.Bsize = PageSize
		s.Blocks, s.Bfree = q.maxPages, q.maxPages-min(q.pages, q.maxPages)
		if q.b != nil && q.maxPages != 0 {
			s.Bfree = min(s.Bfree, q.b.room())
		}
		s.Bavail = s.Bfree
	}
	if q.maxInodes != 0 || !q.host {
		s.Files, s.Ffree = q.maxInodes, q.maxInodes-min(q.inodes, q.maxInodes)
	}
	return s
}

func (q *FS) StatFS(n core.Node) (core.StatFS, error) {
	var s core.StatFS
	if sf, ok := q.inner.(core.StatFSer); ok {
		var err error
		if s, err = sf.StatFS(unwrap(n)); err != nil && q.host {
			return s, err
		}
	} else if q.host {
		return s, errors.ErrUnsupported
	}
	return q.statfs(s), nil
}

func (q *FS) Root() core.Node { return q.wrap(q.inner.Root()) }

func (q *FS) Lookup(dir core.Node, name string) (core.Node, error) {
	n, err := q.inner.Lookup(unwrap(dir), name)
	if err != nil {
		return nil, err
	}
	return q.wrap(n), nil
}

func (q *FS) ReadDir(dir core.Node) ([]core.Dirent, error) { return q.inner.ReadDir(unwrap(dir)) }

func (q *FS) Create(dir core.Node, name string, spec core.CreateSpec) (core.Node, error) {
	return q.made(func() (core.Node, error) { return q.inner.Create(unwrap(dir), name, spec) })
}

// Tmpfile makes an unnamed file in dir, charged as a new object no name
// keeps: its open files and holds do, until a Link gives it one.
func (q *FS) Tmpfile(dir core.Node, spec core.CreateSpec) (core.Node, core.File, error) {
	var f core.File
	n, err := q.made(func() (core.Node, error) {
		n, nf, err := core.Tmpfile(q.inner, unwrap(dir), spec)
		f = nf
		return n, err
	})
	if err != nil {
		return nil, nil, err
	}
	in := unwrap(n)
	q.mu.Lock()
	o := q.objs[in.ID()]
	o.links, o.opens = 0, 1
	q.recharge(o)
	q.mu.Unlock()
	return n, q.wrapFile(f, in.ID(), o), nil
}

// CloneFile clones src, charged as a new file of the clone's size: the host
// shares its blocks, but the limit is the mount's, which counts what each of
// its files holds.
func (q *FS) CloneFile(dir core.Node, name string, spec core.CreateSpec, src core.Node) (core.Node, error) {
	c, ok := q.inner.(core.FileCloner)
	if !ok {
		return nil, errors.ErrUnsupported
	}
	s := unwrap(src)
	a, err := s.Stat()
	if err != nil {
		return nil, err
	}
	data := pagesOf(a.Size)
	q.mu.Lock()
	err = q.takeSlots(0, data)
	q.mu.Unlock()
	if err != nil {
		return nil, err
	}
	n, err := q.made(func() (core.Node, error) { return c.CloneFile(unwrap(dir), name, spec, s) })
	if err != nil {
		q.giveSlots(0, data)
		return nil, err
	}
	in := unwrap(n)
	if st, err := in.Stat(); err == nil {
		a = st
	}
	q.mu.Lock()
	o := q.objs[in.ID()]
	o.pages += data
	o.size = a.Size
	q.recharge(o)
	q.mu.Unlock()
	return n, nil
}

// made makes a new object with mk, its slot and pages reserved first.
func (q *FS) made(mk func() (core.Node, error)) (core.Node, error) {
	q.nsMu.Lock()
	defer q.nsMu.Unlock()
	q.mu.Lock()
	err := q.takeSlots(1, q.obj)
	q.mu.Unlock()
	if err != nil {
		return nil, err
	}
	n, err := mk()
	if err != nil {
		q.giveSlots(1, q.obj)
		return nil, err
	}
	o := &object{dir: n.Kind() == core.Dir, links: 1, pages: q.obj, slots: 1}
	q.mu.Lock()
	if old := q.objs[n.ID()]; old != nil { // a stale record of a reused identity
		q.addPages(-old.pages)
		q.inodes -= old.slots
		old.pages, old.slots = 0, 0
	}
	q.objs[n.ID()] = o
	q.mu.Unlock()
	return q.wrap(n), nil
}

func (q *FS) Link(dir core.Node, name string, target core.Node) (core.Node, error) {
	q.nsMu.Lock()
	defer q.nsMu.Unlock()
	t := unwrap(target)
	o := q.object(t)
	q.mu.Lock()
	err := q.takeSlots(1, 0)
	q.mu.Unlock()
	if err != nil {
		return nil, err
	}
	n, err := q.inner.Link(unwrap(dir), name, t)
	q.mu.Lock()
	defer q.mu.Unlock()
	q.inodes--
	if err != nil {
		return nil, err
	}
	o.links++
	q.recharge(o)
	return q.wrap(n), nil
}

func (q *FS) Remove(dir core.Node, name string, isDir bool) error {
	q.nsMu.Lock()
	defer q.nsMu.Unlock()
	d := unwrap(dir)
	victim, _ := q.inner.Lookup(d, name)
	if err := q.inner.Remove(d, name, isDir); err != nil {
		return err
	}
	q.unlinked(victim)
	return nil
}

// unlinked drops a name of n's object, freeing it once nothing keeps it.
func (q *FS) unlinked(n core.Node) {
	if n == nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	id := n.ID()
	o := q.objs[id]
	if o == nil {
		return
	}
	if o.dir {
		o.links = 0
	} else if o.links > 0 {
		o.links--
	}
	q.settle(id, o)
}

func (q *FS) Rename(fromDir core.Node, from string, toDir core.Node, to string) error {
	q.nsMu.Lock()
	defer q.nsMu.Unlock()
	fd, td := unwrap(fromDir), unwrap(toDir)
	victim, _ := q.inner.Lookup(td, to)
	if victim != nil {
		if src, err := q.inner.Lookup(fd, from); err == nil && src.ID() == victim.ID() {
			victim = nil // two names of one object: nothing is replaced
		}
	}
	if err := q.inner.Rename(fd, from, td, to); err != nil {
		return err
	}
	q.unlinked(victim)
	return nil
}

func (q *FS) RenameExchange(fromDir core.Node, from string, toDir core.Node, to string) error {
	x, ok := q.inner.(core.ExchangeRenamer)
	if !ok {
		return syscall.EINVAL
	}
	return x.RenameExchange(unwrap(fromDir), from, unwrap(toDir), to)
}

func (q *FS) BindSocket(dir core.Node, name string, bind func(addr string) error) (core.Node, error) {
	s, ok := q.inner.(core.SocketFS)
	if !ok {
		return nil, core.ErrSocketUnsupported
	}
	return q.made(func() (core.Node, error) { return s.BindSocket(unwrap(dir), name, bind) })
}

func (q *FS) ReachSocket(n core.Node, op func(addr string) error) error {
	s, ok := q.inner.(core.SocketFS)
	if !ok {
		return core.ErrSocketUnsupported
	}
	return s.ReachSocket(unwrap(n), op)
}

func (q *FS) LookupPath(dir core.Node, rel string) (core.Node, error) {
	l, ok := q.inner.(core.PathLooker)
	if !ok {
		return nil, core.ErrStepwise
	}
	n, err := l.LookupPath(unwrap(dir), rel)
	if err != nil {
		return nil, err
	}
	return q.wrap(n), nil
}

func (q *FS) Same(a, b core.Node) bool {
	s, ok := q.inner.(core.Samer)
	return ok && s.Same(unwrap(a), unwrap(b))
}

func (q *FS) Locate(n core.Node) (string, bool) {
	if l, ok := q.inner.(core.Locator); ok {
		return l.Locate(unwrap(n))
	}
	return "", false
}

func (q *FS) Parent(n core.Node) (core.Node, bool) {
	p, ok := q.inner.(core.Parenter)
	if !ok {
		return nil, false
	}
	pn, ok := p.Parent(unwrap(n))
	if !ok {
		return nil, false
	}
	return q.wrap(pn), true
}

func (q *FS) LooseNames() bool {
	l, ok := q.inner.(core.LooseNames)
	return ok && l.LooseNames()
}

func (q *FS) Persist() error { return core.Persist(q.inner) }

// node is a node of a FS: its regular files open counted. The FS keys its
// records by the wrapped node's identity.
type node struct {
	core.Node
	q *FS
}

func (n node) ID() core.NodeID { return n.q.shown(n.Node.ID()) }

// shown is the identity an object of the wrapped filesystem has here.
func (q *FS) shown(id core.NodeID) core.NodeID {
	if q.dev != 0 {
		id.Dev = q.dev
	}
	return id
}

func (q *FS) wrap(n core.Node) core.Node {
	if n == nil {
		return nil
	}
	return node{n, q}
}

func unwrap(n core.Node) core.Node {
	if w, ok := n.(node); ok {
		return w.Node
	}
	return n
}

func (n node) Open(flags int) (core.File, error) {
	if n.Kind() != core.Reg {
		return n.Node.Open(flags)
	}
	o := n.q.object(n.Node)
	f, err := n.Node.Open(flags)
	if err != nil {
		return nil, err
	}
	n.q.mu.Lock()
	o.opens++
	if flags&os.O_TRUNC != 0 {
		o.size, o.alloc = 0, 0
		n.q.recharge(o)
	}
	n.q.mu.Unlock()
	return n.q.wrapFile(f, n.Node.ID(), o), nil
}

// Hold keeps a regular file's object charged while held, as an inode
// reference keeps its pages after its last name and open file are gone.
func (n node) Hold() func() {
	release := core.Hold(n.Node)
	if n.Kind() != core.Reg {
		return release
	}
	o := n.q.object(n.Node)
	n.q.mu.Lock()
	o.opens++
	n.q.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			release()
			n.q.mu.Lock()
			o.opens--
			n.q.settle(n.Node.ID(), o)
			n.q.mu.Unlock()
		})
	}
}

func (n node) Follow() func() { return core.Follow(n.Node) }

func (n node) PathBound() bool { return core.IsPathBound(n.Node) }

func (n node) CloneNode() core.Node {
	if c, ok := n.Node.(core.Cloner); ok {
		return node{c.CloneNode(), n.q}
	}
	return n
}

func (n node) Getxattr(name string) ([]byte, error) {
	if x, ok := n.Node.(core.XattrNode); ok {
		return x.Getxattr(name)
	}
	return nil, core.ErrXattrUnsupported
}

func (n node) Listxattr() ([]byte, error) {
	if x, ok := n.Node.(core.XattrNode); ok {
		return x.Listxattr()
	}
	return nil, core.ErrXattrUnsupported
}

func (n node) Setxattr(name string, value []byte, flags int) error {
	if x, ok := n.Node.(core.XattrNode); ok {
		return x.Setxattr(name, value, flags)
	}
	return core.ErrXattrUnsupported
}

func (n node) Removexattr(name string) error {
	if x, ok := n.Node.(core.XattrNode); ok {
		return x.Removexattr(name)
	}
	return core.ErrXattrUnsupported
}
