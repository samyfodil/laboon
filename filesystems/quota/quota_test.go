package quota

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/hostfs"
	"github.com/samyfodil/laboon/filesystems/memfs"
)

func newTmpfs(t *testing.T, o Options) Owned {
	t.Helper()
	inner := hostfs.NewOwnedDir(tempDir(t))
	t.Cleanup(inner.Release)
	q, err := NewOwned(inner, o)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func create(t *testing.T, q core.FileSystem, name string) (core.Node, core.File) {
	t.Helper()
	n, err := q.Create(q.Root(), name, core.CreateSpec{Kind: core.Reg, Mode: 0o644})
	if err != nil {
		t.Fatalf("create %s: %v", name, err)
	}
	f, err := n.Open(os.O_RDWR)
	if err != nil {
		t.Fatal(err)
	}
	return n, f
}

func isNoSpace(err error) bool { return errors.Is(err, errNoSpace) }

func TestSizeShortWriteAndFree(t *testing.T) {
	q := newTmpfs(t, Options{Bytes: 4 * PageSize})
	_, f := create(t, q, "a")
	buf := make([]byte, 3*PageSize)
	if n, err := f.WriteAt(buf, 0); n != len(buf) || err != nil {
		t.Fatalf("first write: %d %v", n, err)
	}
	n, err := f.WriteAt(buf, int64(len(buf)))
	if n != PageSize || err != nil {
		t.Fatalf("partly fitting write: %d %v, want %d short", n, err, PageSize)
	}
	if _, err := f.WriteAt([]byte{1}, 4*PageSize); !isNoSpace(err) {
		t.Fatalf("write past the size: %v, want ENOSPC", err)
	}
	if err := f.Truncate(8 * PageSize); !isNoSpace(err) {
		t.Fatalf("truncate past the size: %v", err)
	}
	if a, ok := f.(core.Allocator); !ok || !isNoSpace(a.Allocate(0, 5*PageSize, false)) {
		t.Fatal("fallocate past the size should fail ENOSPC")
	}
	s, err := q.StatFS(q.Root())
	if err != nil || s.Blocks != 4 || s.Bfree != 0 || s.Bavail != 0 {
		t.Fatalf("statfs full: %+v %v", s, err)
	}
	if err := q.Remove(q.Root(), "a", false); err != nil {
		t.Fatal(err)
	}
	if s, _ := q.StatFS(q.Root()); s.Bfree != 0 {
		t.Fatalf("an unlinked file still open keeps its pages: bfree %d", s.Bfree)
	}
	f.Close()
	if s, _ := q.StatFS(q.Root()); s.Bfree != 4 {
		t.Fatalf("closed and unlinked: bfree %d, want 4", s.Bfree)
	}
}

func TestInodes(t *testing.T) {
	q := newTmpfs(t, Options{Inodes: 4})
	n, f := create(t, q, "a")
	f.Close()
	if _, err := q.Create(q.Root(), "d", core.CreateSpec{Kind: core.Dir, Mode: 0o755}); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Link(q.Root(), "b", n); err != nil {
		t.Fatalf("link: %v", err)
	}
	// The root, a, d and b's name take all four.
	if _, err := q.Create(q.Root(), "c", core.CreateSpec{Kind: core.Reg, Mode: 0o644}); !isNoSpace(err) {
		t.Fatalf("create past nr_inodes: %v", err)
	}
	if s, _ := q.StatFS(q.Root()); s.Files != 4 || s.Ffree != 0 {
		t.Fatalf("statfs: %+v", s)
	}
	if err := q.Remove(q.Root(), "a", false); err != nil {
		t.Fatal(err)
	}
	if s, _ := q.StatFS(q.Root()); s.Ffree != 1 {
		t.Fatalf("after unlinking one of two names: ffree %d", s.Ffree)
	}
	if err := q.Rename(q.Root(), "d", q.Root(), "e"); err != nil {
		t.Fatal(err)
	}
	_, g := create(t, q, "c")
	g.Close()
	if err := q.Rename(q.Root(), "c", q.Root(), "b"); err != nil {
		t.Fatal(err)
	}
	if s, _ := q.StatFS(q.Root()); s.Ffree != 1 {
		t.Fatalf("a rename over a file frees it: ffree %d", s.Ffree)
	}
}

func TestSetLimits(t *testing.T) {
	q := newTmpfs(t, Options{Bytes: 4 * PageSize, Inodes: 10})
	_, f := create(t, q, "a")
	defer f.Close()
	f.WriteAt(make([]byte, 2*PageSize), 0)
	one := uint64(PageSize)
	if err := q.SetLimits(&one, nil); !errors.Is(err, errInval) {
		t.Fatalf("shrink below use: %v", err)
	}
	more := uint64(8 * PageSize)
	if err := q.SetLimits(&more, nil); err != nil {
		t.Fatal(err)
	}
	if n, err := f.WriteAt(make([]byte, 6*PageSize), 2*PageSize); n != 6*PageSize || err != nil {
		t.Fatalf("write after growing: %d %v", n, err)
	}
	zero := uint64(0)
	if err := q.SetLimits(&zero, nil); err != nil {
		t.Fatal(err)
	}
	if err := q.SetLimits(&more, nil); !errors.Is(err, errInval) {
		t.Fatalf("limit an unlimited size: %v", err)
	}
	if s, _ := q.StatFS(q.Root()); s.Blocks != 0 || s.Files != 10 {
		t.Fatalf("unlimited size: %+v", s)
	}
}

func TestObjectBytesAndScan(t *testing.T) {
	dir := tempDir(t)
	if err := os.WriteFile(dir+"/old", make([]byte, PageSize+1), 0o644); err != nil {
		t.Fatal(err)
	}
	inner := hostfs.NewOwnedDir(dir)
	defer inner.Release()
	q, err := New(inner, Options{Bytes: 8 * PageSize, ObjectBytes: 1, HostCounts: true})
	if err != nil {
		t.Fatal(err)
	}
	// The root (1) and old (1 + 2) take 4 pages.
	if used, _, _, _ := q.Usage(); used != 4*PageSize {
		t.Fatalf("scanned use %d", used)
	}
	if s, _ := q.StatFS(q.Root()); s.Blocks != 8 || s.Bfree != 4 || s.Files == 0 {
		t.Fatalf("statfs: %+v", s)
	}
	for i := range 4 {
		_, err := q.Create(q.Root(), string(rune('a'+i)), core.CreateSpec{Kind: core.Reg, Mode: 0o644})
		if err != nil {
			t.Fatalf("empty file %d: %v", i, err)
		}
	}
	if _, err := q.Create(q.Root(), "e", core.CreateSpec{Kind: core.Reg, Mode: 0o644}); !isNoSpace(err) {
		t.Fatalf("empty files take a page each: %v", err)
	}
}

// tempDir is a test directory by a path with no symlink in it, which an
// owned tree's root must be (macOS's temp dir is under /var -> /private/var).
func tempDir(t *testing.T) string {
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestHeldUnlinkedReopen(t *testing.T) {
	q := newTmpfs(t, Options{Bytes: 8 * PageSize})
	n, f := create(t, q, "a")
	if _, err := f.WriteAt(make([]byte, 2*PageSize), 0); err != nil {
		t.Fatal(err)
	}
	f.Close()
	release := core.Hold(n)
	if err := q.Remove(q.Root(), "a", false); err != nil {
		t.Fatal(err)
	}
	if b, _, i, _ := q.Usage(); b != 2*PageSize || i != 2 {
		t.Fatalf("a held unlinked file keeps its pages: bytes %d inodes %d", b, i)
	}
	g, err := n.Open(os.O_RDWR)
	if err != nil {
		t.Fatal(err)
	}
	g.Close()
	release()
	if b, _, i, _ := q.Usage(); b != 0 || i != 1 {
		t.Fatalf("released: bytes %d inodes %d, want 0 and the root's 1", b, i)
	}
}

func TestOpenAfterUnlink(t *testing.T) {
	q := newTmpfs(t, Options{Bytes: 8 * PageSize})
	n, f := create(t, q, "a")
	if _, err := f.WriteAt(make([]byte, 2*PageSize), 0); err != nil {
		t.Fatal(err)
	}
	f.Close()
	inner := core.Hold(unwrap(n))
	defer inner()
	if err := q.Remove(q.Root(), "a", false); err != nil {
		t.Fatal(err)
	}
	if g, err := n.Open(os.O_RDWR); err == nil {
		g.Close()
	}
	if b, _, i, _ := q.Usage(); b != 0 || i != 1 {
		t.Fatalf("closed: bytes %d inodes %d, want 0 and the root's 1", b, i)
	}
}

func TestSharedBudget(t *testing.T) {
	b := NewBudget(4 * PageSize)
	a := newTmpfs(t, Options{Bytes: 8 * PageSize, Shared: b})
	c := newTmpfs(t, Options{Shared: b})
	_, fa := create(t, a, "a")
	if n, err := fa.WriteAt(make([]byte, 3*PageSize), 0); n != 3*PageSize || err != nil {
		t.Fatalf("first write: %d %v", n, err)
	}
	_, fc := create(t, c, "c")
	if n, err := fc.WriteAt(make([]byte, 2*PageSize), 0); n != PageSize || err != nil {
		t.Fatalf("write past the shared budget: %d %v, want %d short", n, err, PageSize)
	}
	if s, _ := a.StatFS(a.Root()); s.Blocks != 8 || s.Bfree != 0 {
		t.Fatalf("statfs under a spent budget: %+v", s)
	}
	fc.Close()
	if err := c.Remove(c.Root(), "c", false); err != nil {
		t.Fatal(err)
	}
	if s, _ := a.StatFS(a.Root()); s.Bfree != 1 {
		t.Fatalf("statfs after the other freed: bfree %d, want 1", s.Bfree)
	}
	fa.Close()
}

func TestDev(t *testing.T) {
	const dev = 0x123
	q := newTmpfs(t, Options{Bytes: 8 * PageSize, Dev: dev})
	n, f := create(t, q, "a")
	if _, err := f.WriteAt(make([]byte, 2*PageSize), 0); err != nil {
		t.Fatal(err)
	}
	i, err := f.Stat()
	if err != nil || i.ID() != n.ID() || n.ID().Dev != dev || q.Root().ID().Dev != dev {
		t.Fatalf("node %v, open file %v (%v), root %v: want device %#x", n.ID(), i.ID(), err, q.Root().ID(), dev)
	}
	if l, err := q.Lookup(q.Root(), "a"); err != nil || l.ID() != n.ID() {
		t.Fatalf("lookup: %v %v", l, err)
	}
	release := core.Hold(n)
	f.Close()
	if err := q.Remove(q.Root(), "a", false); err != nil {
		t.Fatal(err)
	}
	release()
	if b, _, i, _ := q.Usage(); b != 0 || i != 1 {
		t.Fatalf("freed: bytes %d inodes %d, want 0 and the root's 1", b, i)
	}
}

// TestHostDirs proves the cap holds over each host-directory FileSystem, each
// file charged its own size.
func TestHostDirs(t *testing.T) {
	for name, inner := range map[string]core.FileSystem{"Dir": hostfs.Dir(tempDir(t)), "DirFS": hostfs.NewDirFS(tempDir(t)), "DiskFS": hostfs.NewDiskFS(tempDir(t))} {
		t.Run(name, func(t *testing.T) {
			q, err := Wrap(inner, Options{Bytes: 4 * PageSize})
			if err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 3*PageSize)
			_, a := create(t, q, "a")
			defer a.Close()
			if n, err := a.WriteAt(buf, 0); n != len(buf) || err != nil {
				t.Fatalf("a: %d %v", n, err)
			}
			_, b := create(t, q, "b")
			defer b.Close()
			if n, err := b.WriteAt(buf, 0); n != PageSize || err != nil {
				t.Fatalf("b past the cap: %d %v, want %d short", n, err, PageSize)
			}
		})
	}
}

// copyCloner clones by copying, standing in for a volume that shares blocks.
type copyCloner struct{ core.FileSystem }

func (c copyCloner) CloneFile(dir core.Node, name string, spec core.CreateSpec, src core.Node) (core.Node, error) {
	a, err := src.Stat()
	if err != nil {
		return nil, err
	}
	r, err := src.Open(os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	b := make([]byte, a.Size)
	if _, err := r.ReadAt(b, 0); err != nil {
		return nil, err
	}
	return core.WriteFile(c.FileSystem, dir, name, spec, b)
}

// A clone is charged as a new file of its size, and one that does not fit
// fails ENOSPC, making nothing; a filesystem that cannot clone answers
// errors.ErrUnsupported.
func TestCloneCharged(t *testing.T) {
	q, err := New(copyCloner{memfs.NewMemFS()}, Options{Bytes: 5 * PageSize, Inodes: 10})
	if err != nil {
		t.Fatal(err)
	}
	src, f := create(t, q, "src")
	if _, err := f.WriteAt(make([]byte, 2*PageSize), 0); err != nil {
		t.Fatal(err)
	}
	f.Close()
	spec := core.CreateSpec{Kind: core.Reg, Mode: 0o644}
	if _, err := core.CloneFile(q, q.Root(), "c1", spec, src); err != nil {
		t.Fatal(err)
	}
	if used, _, inodes, _ := q.Usage(); used != 4*PageSize || inodes != 3 {
		t.Errorf("after a clone: %d bytes, %d inodes, want %d and 3 (the root's, the source's and the clone's)", used, inodes, 4*PageSize)
	}
	if _, err := core.CloneFile(q, q.Root(), "c2", spec, src); !isNoSpace(err) {
		t.Errorf("a clone past the limit: %v, want ENOSPC", err)
	}
	if _, err := q.Lookup(q.Root(), "c2"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a clone past the limit left a name: %v", err)
	}
	if used, _, inodes, _ := q.Usage(); used != 4*PageSize || inodes != 3 {
		t.Errorf("after a clone that did not fit: %d bytes, %d inodes", used, inodes)
	}
	if err := q.Remove(q.Root(), "c1", false); err != nil {
		t.Fatal(err)
	}
	if used, _, _, _ := q.Usage(); used != 2*PageSize {
		t.Errorf("after the clone's removal: %d bytes", used)
	}
	b, err := New(memfs.NewMemFS(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.CloneFile(b.Root(), "c", spec, b.Root()); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("over a filesystem that cannot clone: %v", err)
	}
}
