package sandbox

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/memfs"
)

// mmapGuestBin is the multi-mode mmap guest (testdata/mmapguest.c).
func mmapGuestBin(t *testing.T) string { return guestPath(t, "mmapguest") }

// Writable MAP_SHARED of a non-host file works on every backend: cross-open
// coherence, a mapping store visible to read() with no msync, a write() visible
// through the mapping, and write-back to the composed filesystem. The guest runs
// on Linux and on macOS (where it exercises the darwin host-file backing).
func TestMmapSharedCrossPlatform(t *testing.T) {
	exe := mmapGuestBin(t)
	mem := memfs.NewMemFS()
	if _, err := mem.(core.WriteFileSystem).WriteFile(mem.Root(), "f", core.CreateSpec{Kind: core.Reg, Mode: 0o644}, make([]byte, 4096)); err != nil {
		t.Fatal(err)
	}
	runMmapGuest(t, exe, mem, "MMAP-OK")
	if got := memReadAt(t, mem, "f", 0, 14); string(got) != "SHARED-WRITTEN" {
		t.Fatalf("offset 0 = %q, want SHARED-WRITTEN written back", got)
	}
	if got := memReadAt(t, mem, "f", 100, 5); string(got) != "WROTE" {
		t.Fatalf("offset 100 = %q, want the write() WROTE written back", got)
	}
}

// An msync of a shared mapping writes the backing back to the composed
// filesystem then, not only at teardown. The guest msyncs; the supervisor's
// write-back goes through vf.WriteAt, so counting those shows the msync produced
// a write-back of its own, which leaves no dirty page for teardown. The
// guest's own stores go to the host backing, not here, so they are not counted.
func TestMmapMsyncWriteBack(t *testing.T) {
	exe := mmapGuestBin(t)
	cfs := newWBFS(4096)
	runMmapGuest(t, exe, cfs, "MMAP-OK")
	if n := cfs.file.writes.Load(); n != 1 {
		t.Fatalf("vf write-backs = %d, want 1 for the msync, which leaves no dirty page", n)
	}
	cfs.file.mu.Lock()
	got := string(cfs.file.data[:14])
	cfs.file.mu.Unlock()
	if got != "SHARED-WRITTEN" {
		t.Fatalf("file = %q, want SHARED-WRITTEN written back", got)
	}
}

// Closing the descriptor a file was mapped through leaves the mapping's
// backing a handle of its own on the file: the stores still reach it.
func TestMmapSharedCloseFd(t *testing.T) {
	cfs := newWBFS(4096)
	runMmapGuest(t, mmapGuestBin(t), cfs, "MMAP-OK", "closefd")
	if got := wbData(cfs, 0, 9); got != "CLOSED-FD" {
		t.Fatalf("file = %q, want CLOSED-FD written back after close(fd)", got)
	}
}

// fsync and fdatasync write a shared mapping's stores back before syncing.
func TestMmapSharedFsync(t *testing.T) {
	cfs := newWBFS(4096)
	runMmapGuest(t, mmapGuestBin(t), cfs, "MMAP-OK", "fsync")
	cfs.file.mu.Lock()
	defer cfs.file.mu.Unlock()
	if len(cfs.file.synced) < 2 {
		t.Fatalf("syncs = %d, want 2 (fsync, fdatasync)", len(cfs.file.synced))
	}
	if got := string(cfs.file.synced[0][:10]); got != "FSYNC-DATA" {
		t.Fatalf("file at fsync = %q, want the mapping store FSYNC-DATA", got)
	}
}

// msync(MS_SYNC) writes back only the range it names and syncs; MS_ASYNC
// writes nothing back, as on Linux.
func TestMmapMsyncRange(t *testing.T) {
	cfs := newWBFS(1 << 16)
	runMmapGuest(t, mmapGuestBin(t), cfs, "MMAP-OK", "msyncrange")
	cfs.file.mu.Lock()
	defer cfs.file.mu.Unlock()
	if len(cfs.file.synced) != 1 {
		t.Fatalf("syncs = %d, want 1 (the MS_SYNC only)", len(cfs.file.synced))
	}
	snap := cfs.file.synced[0]
	if snap[0] != 0 || bytes.IndexByte(snap, 'B') <= 0 {
		t.Fatalf("file at msync: [0]=%q, B at %d; want only the msynced page written", snap[0], bytes.IndexByte(snap, 'B'))
	}
	if cfs.file.data[0] != 'A' {
		t.Fatalf("file at exit [0] = %q, want A written back at teardown", cfs.file.data[0])
	}
}

// A write-back the file refuses is EIO from msync(MS_SYNC) and fsync.
func TestMmapMsyncEIO(t *testing.T) {
	cfs := newWBFS(4096)
	cfs.file.fail = true
	runMmapGuest(t, mmapGuestBin(t), cfs, "MMAP-OK", "msyncerr")
}

// A page of a shared mapping wholly past the end of a non-host file raises
// SIGBUS, the partial last page does not, ftruncate moves the boundary both
// ways, and only the file's bytes are written back.
func TestMmapSharedSigbus(t *testing.T) {
	cfs := newWBFS(100)
	runMmapGuest(t, mmapGuestBin(t), cfs, "MMAP-OK", "sigbus")
	cfs.file.mu.Lock()
	defer cfs.file.mu.Unlock()
	if len(cfs.file.data) != 100 || string(cfs.file.data[:2]) != "IN" {
		t.Fatalf("file = %d bytes %q, want 100 bytes starting IN", len(cfs.file.data), cfs.file.data[:min(2, len(cfs.file.data))])
	}
}

// open(O_TRUNC) of a file mapped shared truncates through its backing: the
// mapping faults and the old content does not come back when it is unmapped.
func TestMmapSharedOTrunc(t *testing.T) {
	mem := memfs.NewMemFS()
	if _, err := mem.(core.WriteFileSystem).WriteFile(mem.Root(), "f", core.CreateSpec{Kind: core.Reg, Mode: 0o644}, []byte("CONTENT")); err != nil {
		t.Fatal(err)
	}
	runMmapGuest(t, mmapGuestBin(t), mem, "MMAP-OK", "otrunc")
	node, err := mem.Lookup(mem.Root(), "f")
	if err != nil {
		t.Fatal(err)
	}
	a, err := node.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if a.Size != 0 {
		t.Fatalf("file is %d bytes after open(O_TRUNC) and munmap, want 0", a.Size)
	}
}

// A descriptor mapped again after its first mapping's backing was evicted maps
// the file's new backing, not the evicted one, and its private and shared
// mappings each map what they should.
func TestMmapSharedRemapFd(t *testing.T) {
	cfs := newWBFS(4096)
	runMmapGuest(t, mmapGuestBin(t), cfs, "MMAP-OK", "remapfd")
	if got := wbData(cfs, 0, 5); got != "THIRD" {
		t.Fatalf("file = %q, want the last shared store THIRD", got)
	}
}

func wbData(c *wbFS, off, n int) string {
	c.file.mu.Lock()
	defer c.file.mu.Unlock()
	return string(c.file.data[off : off+n])
}

// runMmapGuest runs exe (with any guest args) in a private root with mem
// mounted at /data, requiring want in its output.
func runMmapGuest(t *testing.T, exe string, mem core.FileSystem, want string, args ...string) {
	t.Helper()
	runMmapGuestWith(t, exe, mem, want, func(*Config) {}, args...)
}

// runMmapGuestWith is runMmapGuest with the run's Config changed by set.
func runMmapGuestWith(t *testing.T, exe string, mem core.FileSystem, want string, set func(*Config), args ...string) {
	t.Helper()
	dir := t.TempDir()
	copyFile(t, exe, filepath.Join(dir, filepath.Base(exe)))
	root, gp := HostRoot(dir), "/"+filepath.Base(exe)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	var out bytes.Buffer
	cfg := Config{
		Args:   append([]string{gp}, args...),
		RootFS: root,
		Mounts: []Mount{{Guest: "/data", FS: mem}},
		Stdout: &out,
		Stderr: &out,
	}
	set(&cfg)
	code, err := Run(ctx, gp, cfg)
	if err != nil || code != 0 || !strings.Contains(out.String(), want) {
		t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
	}
}

// Each unmap of a non-host file's shared mapping writes its backing back and
// releases it, instead of the backing living for the whole run. The guest maps,
// writes and unmaps twice; counting vf.WriteAt shows two write-backs (one per
// unmap) rather than a single flush at teardown, and the file ends with the
// second store.
func TestMmapReevict(t *testing.T) {
	exe := mmapGuestBin(t)
	cfs := newWBFS(4096)
	runMmapGuest(t, exe, cfs, "MMAP-OK", "reevict")
	if n := cfs.file.writes.Load(); n != 2 {
		t.Fatalf("vf write-backs = %d, want 2 (one per unmap, evicted each time)", n)
	}
	cfs.file.mu.Lock()
	got := string(cfs.file.data[:11])
	cfs.file.mu.Unlock()
	if got != "SECOND-STOR" {
		t.Fatalf("file = %q, want the second store written back", got)
	}
}

// A MAP_SHARED mapping of a non-host file is coherent across fork and its backing
// survives while a child maps it (the parent unmapping its copy must not evict
// it from under the child); both stores reach the composed filesystem.
func TestMmapForkShared(t *testing.T) {
	exe := mmapGuestBin(t)
	mem := memfs.NewMemFS()
	if _, err := mem.(core.WriteFileSystem).WriteFile(mem.Root(), "f", core.CreateSpec{Kind: core.Reg, Mode: 0o644}, make([]byte, 4096)); err != nil {
		t.Fatal(err)
	}
	runMmapGuest(t, exe, mem, "MMAP-OK", "fork")
	if got := memReadAt(t, mem, "f", 0, 6); string(got) != "PARENT" {
		t.Fatalf("offset 0 = %q, want PARENT", got)
	}
	if got := memReadAt(t, mem, "f", 100, 5); string(got) != "CHILD" {
		t.Fatalf("offset 100 = %q, want the fork child's store CHILD", got)
	}
}

func memReadAt(t *testing.T, mem core.FileSystem, name string, off int64, n int) []byte {
	t.Helper()
	node, err := mem.Lookup(mem.Root(), name)
	if err != nil {
		t.Fatal(err)
	}
	f, err := node.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b := make([]byte, n)
	if _, err := f.ReadAt(b, off); err != nil && err != io.EOF {
		t.Fatal(err)
	}
	return b
}

func memSize(t *testing.T, mem core.FileSystem, name string) int64 {
	t.Helper()
	node, err := mem.Lookup(mem.Root(), name)
	if err != nil {
		t.Fatal(err)
	}
	a, err := node.Stat()
	if err != nil {
		t.Fatal(err)
	}
	return a.Size
}

// wbFS is a minimal filesystem with a single regular file "f" whose WriteAt
// calls are counted, so a test can see each write-back the supervisor makes.
type wbFS struct {
	root, file *wbNode
}

func newWBFS(size int) *wbFS {
	w := &atomic.Int64{}
	fsys := &wbFS{}
	fsys.root = &wbNode{id: core.NodeID{Dev: 99, Ino: 1}, dir: true, writes: w}
	fsys.file = &wbNode{id: core.NodeID{Dev: 99, Ino: 2}, data: make([]byte, size), writes: w}
	return fsys
}

func (c *wbFS) Root() core.Node { return c.root }
func (c *wbFS) Lookup(dir core.Node, name string) (core.Node, error) {
	if dir == c.root && name == "f" {
		return c.file, nil
	}
	return nil, &fs.PathError{Op: "lookup", Path: name, Err: fs.ErrNotExist}
}
func (c *wbFS) ReadDir(dir core.Node) ([]core.Dirent, error) {
	return []core.Dirent{{Name: "f", Kind: core.Reg, Ino: c.file.id.Ino}}, nil
}
func (c *wbFS) Create(core.Node, string, core.CreateSpec) (core.Node, error) {
	return nil, fs.ErrPermission
}
func (c *wbFS) Link(core.Node, string, core.Node) (core.Node, error) { return nil, fs.ErrPermission }
func (c *wbFS) Remove(core.Node, string, bool) error                 { return fs.ErrPermission }
func (c *wbFS) Rename(core.Node, string, core.Node, string) error    { return fs.ErrPermission }

type wbNode struct {
	id     core.NodeID
	dir    bool
	mu     sync.Mutex
	data   []byte
	writes *atomic.Int64
	fail   bool       // WriteAt fails, as a backend that cannot store does
	synced [][]byte   // the content at each Sync
	reads  [][2]int64 // each ReadAt's offset and length
	wrote  [][2]int64 // each WriteAt's offset and length
}

func (n *wbNode) ID() core.NodeID { return n.id }
func (n *wbNode) Kind() core.Kind {
	if n.dir {
		return core.Dir
	}
	return core.Reg
}
func (n *wbNode) Stat() (core.Attr, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	a := core.Attr{Kind: n.Kind(), Mode: 0o644, Nlink: 1}
	if n.dir {
		a.Mode = 0o755
	} else {
		a.Size = int64(len(n.data))
	}
	return a, nil
}
func (n *wbNode) SetAttr(core.AttrUpdate) error { return nil }
func (n *wbNode) Readlink() (string, error)     { return "", fs.ErrInvalid }
func (n *wbNode) Open(int) (core.File, error)   { return &wbFile{n: n}, nil }

// wbFile is an open handle on a wbNode; once closed it refuses I/O, as a real
// backend's handle does.
type wbFile struct {
	n      *wbNode
	closed atomic.Bool
}

func (f *wbFile) ReadAt(p []byte, off int64) (int, error) {
	f.n.mu.Lock()
	defer f.n.mu.Unlock()
	f.n.reads = append(f.n.reads, [2]int64{off, int64(len(p))})
	if off >= int64(len(f.n.data)) {
		return 0, io.EOF
	}
	k := copy(p, f.n.data[off:])
	if k < len(p) {
		return k, io.EOF
	}
	return k, nil
}
func (f *wbFile) WriteAt(p []byte, off int64) (int, error) {
	f.n.writes.Add(1)
	f.n.mu.Lock()
	defer f.n.mu.Unlock()
	if f.closed.Load() {
		return 0, fs.ErrClosed
	}
	if f.n.fail {
		return 0, syscall.EIO
	}
	f.n.wrote = append(f.n.wrote, [2]int64{off, int64(len(p))})
	if end := off + int64(len(p)); end > int64(len(f.n.data)) {
		f.n.data = append(f.n.data, make([]byte, end-int64(len(f.n.data)))...)
	}
	return copy(f.n.data[off:], p), nil
}
func (f *wbFile) Truncate(size int64) error {
	f.n.mu.Lock()
	defer f.n.mu.Unlock()
	if size <= int64(len(f.n.data)) {
		f.n.data = f.n.data[:size]
	} else {
		f.n.data = append(f.n.data, make([]byte, size-int64(len(f.n.data)))...)
	}
	return nil
}
func (f *wbFile) SetAttr(u core.AttrUpdate) error { return f.n.SetAttr(u) }
func (f *wbFile) Close() error                    { f.closed.Store(true); return nil }
func (f *wbFile) Sync() error {
	f.n.mu.Lock()
	defer f.n.mu.Unlock()
	f.n.synced = append(f.n.synced, bytes.Clone(f.n.data))
	return nil
}
func (f *wbFile) Stat() (core.Info, error) {
	a, err := f.n.Stat()
	if err != nil {
		return nil, err
	}
	return core.FileInfo("", a, f.n.ID()), nil
}
