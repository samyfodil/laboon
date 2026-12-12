package sandbox

import (
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"

	"github.com/samyfodil/laboon/core"
)

// shBacking is the one host object that backs a non-host file while any part of
// it is mapped MAP_SHARED: a memfd on Linux, an unlinked temp file on the other
// backends. It is keyed by vnode on the shared dfs, so independent opens and
// fork children map the same object and see each other's writes. While it exists
// it is the authoritative copy of the file's data — reads, writes, size and
// truncate for that vnode go through it — and its content is written back to the
// core.File on msync(MS_SYNC), fsync and when it is evicted. The object is sized
// to the file, so a page wholly past the end of the file faults as on Linux. It
// is a plain *os.File, so the coherence and write-back logic here is backend-
// and platform-independent; only creating it (memfd vs temp file) and mapping
// it into the stub are per-platform.
type shBacking struct {
	id    core.NodeID
	mu    sync.Mutex
	f     *os.File  // the mapping-capable host object; the stub maps this
	ro    *os.File  // a read-only description of f, mapped for a reader (Linux, darwin)
	vn    core.Node // the file, reopened for writing when a writer first uses the backing
	vf    core.File // the backing's own handle on the file: written back to, closed with it
	rw    bool      // vf is open for writing
	size  int64     // the object's allocated length (>= eof)
	eof   int64     // the file's logical size: reads stop here, write-back covers [0,eof)
	gone  bool      // evicted: its content is in the file, which callers use instead
	idle  bool      // nothing maps it; kept as a cache of the file (fs.shMu and mu)
	stamp nodeStamp // the file as it was when the backing went idle
	dirty atomic.Bool
	maps  atomic.Int64 // live mapped pages across all address spaces; evicted at zero
	path  string       // the backing file to delete on release (Windows, which cannot unlink an open file); empty when already unlinked
	key   uint64       // the shared-futex key every mapping of this backing uses (Windows)

	closePast func(off int64) // closes every mapping's lazy pages from off on, after a shrink (darwin, Windows)

	lazy  bool            // filled on demand, page by page (pager.go); else filled whole when made
	pg    []uint8         // per page: pgReady, pgDirty (lazy)
	wopen map[int64]int32 // per page: the mappings holding it writable (lazy)
	blind map[int64]int32 // per page: those of wopen held whole, with no store seen (pgOpHold)

	fs     *dfs                  // the run it is a backing of
	pc     *pageCache            // the run's budget its ready pages count against (lazy)
	nready int64                 // ready pages (lazy)
	hand   int64                 // where reclaim looks next (pagecache.go)
	users  map[*memProc]struct{} // the address spaces that have mapped it lazily (Linux)
	pins   []pagePin             // the page runs supervisor copies opened and have not finished (pagecache.go)
	cutLo  int64                 // reclaim is closing [cutLo, cutHi) in the stubs (darwin, Windows)
	cutHi  int64
	cutEnd *sync.Cond // signalled when a reclaim close ends; on mu
}

// errEvicted reports a backing evicted after the caller found it; the caller
// goes to the file, which then holds the backing's content.
var errEvicted = errors.New("shared backing evicted")

// newShBacking makes the backing of d's vnode over host object f, already
// filled with the file's eof bytes. It opens a handle of its own on the file, so
// closing the descriptor that mapped it leaves the backing able to write back;
// the handle is writable when d is, and a later writer reopens it so.
func newShBacking(d *dfile, f *os.File, size, eof int64) (*shBacking, error) {
	rw := d.writable()
	flag := os.O_RDONLY
	if rw {
		flag = os.O_RDWR
	}
	vf, err := d.vn.Open(flag)
	if err != nil {
		return nil, err
	}
	return &shBacking{f: f, vn: d.vn, vf: vf, rw: rw, size: size, eof: eof}, nil
}

// fd is the raw descriptor the platform maps into the stub.
func (sb *shBacking) fd() int { return int(sb.f.Fd()) }

// writableLocked makes the backing's handle on the file writable, for a writer
// using a backing a reader made. sb.mu held.
func (sb *shBacking) writableLocked() error {
	if sb.rw {
		return nil
	}
	vf, err := sb.vn.Open(os.O_RDWR)
	if err != nil {
		return err
	}
	sb.vf.Close()
	sb.vf, sb.rw = vf, true
	return nil
}

// mapFor readies the backing for a mapping through d: a writable d may store
// through it, so the handle the stores are written back through is made
// writable. fs.shMu held, so it cannot race the eviction.
func (sb *shBacking) mapFor(d *dfile) error {
	if !d.writable() {
		return nil
	}
	sb.mu.Lock()
	defer sb.mu.Unlock()
	return sb.writableLocked()
}

// ReadAt reads the file's bytes from the backing, stopping at the logical end of
// file (a short read there reports io.EOF, as a regular file does), so a read or
// a fresh private mapping sees writes made through a shared mapping.
func (sb *shBacking) ReadAt(p []byte, off int64) (int, error) {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	if sb.gone {
		return 0, errEvicted
	}
	if off >= sb.eof {
		if len(p) == 0 {
			return 0, nil
		}
		return 0, io.EOF
	}
	if err := sb.fillLocked(off, off+int64(len(p))); err != nil {
		return 0, err
	}
	short := false
	if int64(len(p)) > sb.eof-off {
		p = p[:sb.eof-off]
		short = true
	}
	n, err := sb.f.ReadAt(p, off)
	if err == nil && short {
		err = io.EOF
	}
	return n, err
}

// writeAt writes into the backing (so every mapping of the vnode sees it) and
// extends the logical size if the write runs past the end; the bytes reach the
// core.File at the next write-back. off is an absolute file offset.
func (sb *shBacking) writeAt(p []byte, off int64) (int, error) {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	return sb.writeAtLocked(p, off)
}

// appendAt writes p at the logical end and returns the new end, atomically
// with every other use of the backing.
func (sb *shBacking) appendAt(p []byte) (int, int64, error) {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	off := sb.eof
	n, err := sb.writeAtLocked(p, off)
	return n, off + int64(n), err
}

func (sb *shBacking) writeAtLocked(p []byte, off int64) (int, error) {
	if sb.gone {
		return 0, errEvicted
	}
	if err := sb.writableLocked(); err != nil {
		return 0, err
	}
	if err := sb.fillLocked(off, off+int64(len(p))); err != nil {
		return 0, err
	}
	if err := sb.growLocked(off + int64(len(p))); err != nil {
		return 0, err
	}
	sb.markDirtyLocked(off, off+int64(len(p)))
	n, err := sb.f.WriteAt(p, off)
	if off+int64(n) > sb.eof {
		sb.eof = off + int64(n)
	}
	if err == nil && sb.idle {
		err = sb.writeThroughLocked(off, off+int64(n))
	}
	return n, err
}

// writeThroughLocked writes [lo, hi) of an idle backing to the file at once:
// with no mapping left, the file is as current as it would be without the
// cache. sb.mu held.
func (sb *shBacking) writeThroughLocked(lo, hi int64) error {
	if err := sb.writeBackLocked(lo, hi); err != nil {
		return err
	}
	sb.stamp, _ = stampOf(sb.vn)
	return nil
}

// truncate resizes the logical file: the backend is truncated now, the backing
// object is resized to match (so the pages past the new end fault, and a grown
// end reads zeros), and the logical end moves.
func (sb *shBacking) truncate(size int64) error {
	sb.mu.Lock()
	cut, err := sb.truncateLocked(size)
	sb.mu.Unlock()
	if cut && sb.closePast != nil {
		sb.closePast(size)
	}
	return err
}

// truncateLocked is truncate under sb.mu; cut reports a shrink whose
// mappings close their pages past the end (resizeLocked).
func (sb *shBacking) truncateLocked(size int64) (cut bool, err error) {
	if sb.gone {
		return false, errEvicted
	}
	if err := sb.writableLocked(); err != nil {
		return false, err
	}
	if err := sb.vf.Truncate(size); err != nil {
		return false, err
	}
	if cut, err = sb.resizeLocked(size); err != nil {
		return false, err
	}
	sb.truncPagesLocked(size)
	sb.eof = size
	if sb.idle {
		sb.stamp, _ = stampOf(sb.vn)
	}
	return cut, nil
}

// size0 is the current logical size (for SEEK_END, O_APPEND and fstat). An
// evicted backing's size is the file's: it was written back whole.
func (sb *shBacking) size0() int64 {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	return sb.eof
}

// growLocked makes the backing object at least n bytes. sb.mu held.
func (sb *shBacking) growLocked(n int64) error {
	if n <= sb.size {
		return nil
	}
	if err := sb.f.Truncate(n); err != nil {
		return err
	}
	sb.size = n
	if sb.lazy {
		sb.growPagesLocked(n)
	}
	return nil
}

// writeBack copies the logical content out to the core.File, so the guest's
// shared-mapping and write() stores reach the backend.
func (sb *shBacking) writeBack() error {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	if sb.gone {
		return nil
	}
	return sb.writeBackLocked(0, sb.eof)
}

// writeBackLocked writes [lo, hi) of the content, clipped to the end of file,
// back to the file: the zero tail of the last page is not part of it. Only a
// whole write-back clears dirty. A backing no writer has used is the file's
// content already. sb.mu held.
func (sb *shBacking) writeBackLocked(lo, hi int64) error {
	if sb.lazy {
		if !sb.rw {
			return nil
		}
		return sb.writeBackPagesLocked(lo, hi)
	}
	hi = min(hi, sb.eof)
	if lo <= 0 && hi >= sb.eof {
		sb.dirty.Store(false)
	}
	if lo >= hi || !sb.rw {
		return nil
	}
	buf := make([]byte, min(hi-lo, 1<<20))
	for off := lo; off < hi; {
		n, rerr := sb.f.ReadAt(buf[:min(int64(len(buf)), hi-off)], off)
		if n > 0 {
			if _, werr := sb.vf.WriteAt(buf[:n], off); werr != nil {
				sb.dirty.Store(true)
				return werr
			}
			off += int64(n)
		}
		if rerr == io.EOF {
			return nil
		}
		if rerr != nil {
			sb.dirty.Store(true)
			return rerr
		}
	}
	return nil
}

// syncRange writes [lo, hi) of the content back to the file and has the file
// make it durable (msync MS_SYNC, fsync), reporting any failure.
func (sb *shBacking) syncRange(lo, hi int64) error {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	if sb.gone {
		return errEvicted
	}
	if err := sb.writeBackLocked(lo, hi); err != nil {
		return err
	}
	if s, ok := sb.vf.(interface{ Sync() error }); ok && sb.rw {
		return s.Sync()
	}
	return nil
}

// closeFile releases the backing's host object and its handle on the file,
// removing the backing file too where it could not be unlinked while open
// (Windows).
func (sb *shBacking) closeFile() {
	sb.f.Close()
	if sb.ro != nil {
		sb.ro.Close()
	}
	sb.vf.Close()
	if sb.path != "" {
		os.Remove(sb.path)
	}
}

// reserve raises sb's mapped-page count for a mapping about to be made. It runs
// under fs.shMu so it cannot race an eviction's zero check: once reserved, the
// backing stays live until the mapping is released. A mapping may store into the
// backing, so it is dirty from here on. fs.shMu held.
func (sb *shBacking) reserve(pages int64) {
	sb.maps.Add(pages)
	if !sb.lazy {
		sb.dirty.Store(true)
	}
}

// release lowers the mapped-page count when a mapping goes away and evicts the
// backing once nothing maps it.
func (fs *dfs) release(sb *shBacking, pages int64) {
	if sb.maps.Add(-pages) <= 0 {
		fs.evict(sb)
	}
}

// evict writes a no-longer-mapped backing back to its file and releases it. The
// backing stays the vnode's authoritative copy until its write-back is complete:
// it is written back while still registered, so a read, write or new mapping in
// the meantime goes through it, and it is dropped only if nothing mapped or
// changed it since (else it is written back again, or a new mapping keeps it).
// A failed write-back keeps the backing and its data in place, for a later sync
// or the teardown to retry, rather than losing the stores. A lazy backing is
// not dropped but kept idle, its pages a cache of the file as Linux's page
// cache keeps a file's pages after its last mapping goes, so mapping the file
// again does not read it again.
func (fs *dfs) evict(sb *shBacking) {
	for sb.maps.Load() <= 0 {
		if sb.writeBack() != nil {
			return
		}
		fs.shMu.Lock()
		sb.mu.Lock()
		if sb.gone || sb.idle || sb.maps.Load() > 0 || fs.shared[sb.id] != sb {
			sb.mu.Unlock()
			fs.shMu.Unlock()
			return
		}
		if !sb.dirty.Load() {
			if sb.lazy {
				if st, ok := stampOf(sb.vn); ok {
					sb.idle, sb.stamp = true, st
					sb.mu.Unlock()
					fs.idle = append(fs.idle, sb)
					var old *shBacking
					if len(fs.idle) > maxIdle {
						old = fs.idle[0]
						fs.dropIdleLocked(old)
					}
					fs.shMu.Unlock()
					if old != nil {
						old.closeFile()
					}
					return
				}
			}
			sb.goneLocked()
			delete(fs.shared, sb.id)
			fs.sharedN.Add(-1)
			sb.mu.Unlock()
			fs.shMu.Unlock()
			sb.closeFile()
			return
		}
		sb.mu.Unlock()
		fs.shMu.Unlock()
	}
}

// maxIdle bounds the backings kept idle, each of which holds host descriptors.
const maxIdle = 64

// nodeStamp is what a file's attributes say of its content: an idle backing
// whose file no longer matches it was changed past the backing, and is
// dropped rather than mapped again.
type nodeStamp struct{ size, mtime, ctime int64 }

func stampOf(n core.Node) (nodeStamp, bool) {
	a, err := n.Stat()
	if err != nil {
		return nodeStamp{}, false
	}
	return nodeStamp{a.Size, a.Mtime, a.Ctime}, true
}

// mapBackingLocked returns vnode n's backing for a new mapping, or nil: an
// idle one is mapped again only if its file is as it left it, and stops
// being idle. fs.shMu held.
func (fs *dfs) mapBackingLocked(n core.Node) *shBacking {
	sb := fs.shared[n.ID()]
	if sb == nil || !sb.idle {
		return sb
	}
	if st, ok := stampOf(n); !ok || st != sb.stamp {
		fs.dropIdleLocked(sb)
		sb.closeFile()
		return nil
	}
	sb.mu.Lock()
	sb.idle = false
	sb.mu.Unlock()
	fs.unlistIdleLocked(sb)
	return sb
}

// dropIdleLocked releases idle backing sb. Its content is the file's, so
// nothing is written back; the caller closes it. fs.shMu held.
func (fs *dfs) dropIdleLocked(sb *shBacking) {
	sb.mu.Lock()
	sb.idle = false
	sb.goneLocked()
	sb.mu.Unlock()
	delete(fs.shared, sb.id)
	fs.sharedN.Add(-1)
	fs.unlistIdleLocked(sb)
}

func (fs *dfs) unlistIdleLocked(sb *shBacking) {
	for i, q := range fs.idle {
		if q == sb {
			fs.idle = append(fs.idle[:i], fs.idle[i+1:]...)
			return
		}
	}
}

// unlinked drops the idle backing of n once its last name is gone, so it
// does not keep a deleted file's content alive.
func (fs *dfs) unlinked(n core.Node) {
	if n == nil || fs.sharedN.Load() == 0 {
		return
	}
	fs.shMu.Lock()
	defer fs.shMu.Unlock()
	sb := fs.shared[n.ID()]
	if sb == nil || !sb.idle {
		return
	}
	if a, err := n.Stat(); err == nil && a.Nlink > 0 {
		return
	}
	fs.dropIdleLocked(sb)
	sb.closeFile()
}

// dropIdle releases idle backings, oldest first, until need pages are
// freed, and reports how many were.
func (fs *dfs) dropIdle(need int64) int64 {
	var sbs []*shBacking
	freed := int64(0)
	fs.shMu.Lock()
	for len(fs.idle) > 0 && freed < need {
		sb := fs.idle[0]
		sb.mu.Lock()
		freed += sb.nready
		sb.mu.Unlock()
		fs.dropIdleLocked(sb)
		sbs = append(sbs, sb)
	}
	fs.shMu.Unlock()
	for _, sb := range sbs {
		sb.closeFile()
	}
	return freed
}

// backing returns the live shared backing of vnode id, or nil. The atomic count
// makes the common case (nothing shared-mapped) a single load with no lock.
func (fs *dfs) backing(id core.NodeID) *shBacking {
	if fs.sharedN.Load() == 0 {
		return nil
	}
	fs.shMu.Lock()
	sb := fs.shared[id]
	fs.shMu.Unlock()
	return sb
}

// liveBacking is the live shared backing of d's file, a non-host one, or nil.
func (g *dguest) liveBacking(d *dfile) *shBacking {
	if d.vn == nil || !d.nonHost() {
		return nil
	}
	return g.dfs.backing(d.vn.ID())
}

// liveSize gives st the size of vnode id's live shared backing, which leads
// the backend while writes go to it. A host file has no backing.
func (fs *dfs) liveSize(id core.NodeID, st *lxStat) {
	if sb := fs.backing(id); sb != nil {
		st.size = sb.size0()
		st.blocks = (st.size + 511) / 512
	}
}

// putBacking records sb as vnode id's backing. fs.shMu held.
func (fs *dfs) putBacking(id core.NodeID, sb *shBacking) {
	sb.id = id
	if fs.shared == nil {
		fs.shared = map[core.NodeID]*shBacking{}
	}
	fs.shared[id] = sb
	fs.sharedN.Add(1)
	sb.fs, sb.pc = fs, &fs.pc
}

// sharedOf lends the host object that holds node's content for a truncate:
// f's own (core.Mapper) for a host file, the live shared backing's object for a
// non-host file that is mapped shared (whose views Windows must let go of).
func (fs *dfs) sharedOf(n core.Node, f core.File) hostObj {
	return func(fn func(fd int)) bool {
		if ok, err := withMapObject(f, false, func(fd int) error { fn(fd); return nil }); ok {
			return err == nil
		}
		if sb := fs.backing(n.ID()); sb != nil {
			fn(sb.fd())
			return true
		}
		return false
	}
}

// truncateLive truncates node, opened as f, through its live shared backing if
// it has one, so its mappings and the backing's size follow the file.
func (fs *dfs) truncateLive(n core.Node, f core.File, size int64) error {
	if done, err := fs.truncateShared(n, f, size); done {
		return err
	}
	return f.Truncate(size)
}

// truncateShared truncates node, opened as f, through its live shared backing,
// reporting whether it had one.
func (fs *dfs) truncateShared(n core.Node, f core.File, size int64) (bool, error) {
	if _, ok := f.(core.Mapper); ok {
		return false, nil
	}
	for sb := fs.backing(n.ID()); sb != nil; sb = fs.backing(n.ID()) {
		if err := sb.truncate(size); err != errEvicted {
			return true, err
		}
	}
	return false, nil
}

// flushSharedMem writes every backing out to its file and releases them, at
// teardown.
func (fs *dfs) flushSharedMem() {
	fs.shMu.Lock()
	sbs := fs.shared
	fs.shared, fs.idle = nil, nil
	fs.sharedN.Store(0)
	fs.shMu.Unlock()
	for _, sb := range sbs {
		sb.mu.Lock()
		sb.writeBackLocked(0, sb.eof)
		sb.goneLocked()
		sb.mu.Unlock()
		sb.closeFile()
	}
}
