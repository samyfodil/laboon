package hostfs

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/samyfodil/laboon/core"
)

func snapWrite(t *testing.T, fs core.FileSystem, p, data string) core.Node {
	t.Helper()
	n, err := core.WriteFile(fs, snapWalkTo(t, fs, path.Dir(p)), path.Base(p), core.CreateSpec{Kind: core.Reg, Mode: 0o644}, []byte(data))
	if err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return n
}

func snapWalkTo(t *testing.T, fs core.FileSystem, p string) core.Node {
	t.Helper()
	n := fs.Root()
	for _, name := range strings.Split(strings.Trim(p, "/"), "/") {
		if name == "" || name == "." {
			continue
		}
		var err error
		if n, err = fs.Lookup(n, name); err != nil {
			t.Fatalf("lookup %s: %v", p, err)
		}
	}
	return n
}

func snapRead(t *testing.T, fs core.FileSystem, p string) string {
	t.Helper()
	f, err := snapWalkTo(t, fs, p).Open(os.O_RDONLY)
	if err != nil {
		t.Fatalf("open %s: %v", p, err)
	}
	defer f.Close()
	b := make([]byte, 256)
	n, err := f.ReadAt(b, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("read %s: %v", p, err)
	}
	return string(b[:n])
}

func snapNames(t *testing.T, fs core.FileSystem, p string) []string {
	t.Helper()
	ents, err := fs.ReadDir(snapWalkTo(t, fs, p))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name)
	}
	sort.Strings(names)
	return names
}

func snapshotOf(t *testing.T, d *DiskFS) core.Snapshot {
	t.Helper()
	s, err := d.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestDiskSnapshotKeepsContent(t *testing.T) {
	d := NewDiskFS(t.TempDir())
	if _, err := d.Create(d.Root(), "dir", core.CreateSpec{Kind: core.Dir, Mode: 0o755}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"rewritten", "truncated", "removed", "renamed", "replaced", "dir/inner", "kept"} {
		snapWrite(t, d, p, "old "+p)
	}
	s := snapshotOf(t, d)

	snapWrite(t, d, "rewritten", "new")
	f, err := snapWalkTo(t, d, "truncated").Open(os.O_WRONLY | os.O_TRUNC)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteAt([]byte("new"), 0)
	f.Close()
	if err := d.Remove(d.Root(), "removed", false); err != nil {
		t.Fatal(err)
	}
	if err := d.Rename(d.Root(), "renamed", d.Root(), "moved"); err != nil {
		t.Fatal(err)
	}
	snapWrite(t, d, "other", "new other")
	if err := d.Rename(d.Root(), "other", d.Root(), "replaced"); err != nil {
		t.Fatal(err)
	}
	if err := d.Rename(d.Root(), "dir", d.Root(), "dir2"); err != nil {
		t.Fatal(err)
	}
	snapWrite(t, d, "dir2/inner", "new inner")
	snapWrite(t, d, "added", "new")

	for _, p := range []string{"rewritten", "truncated", "removed", "renamed", "replaced", "dir/inner", "kept"} {
		if got := snapRead(t, s, p); got != "old "+p {
			t.Errorf("snapshot %s = %q, want %q", p, got, "old "+p)
		}
	}
	if got, want := strings.Join(snapNames(t, s, ""), ","), "dir,kept,removed,renamed,replaced,rewritten,truncated"; got != want {
		t.Errorf("snapshot root = %s, want %s", got, want)
	}
	if got := snapRead(t, d, "moved"); got != "old renamed" {
		t.Errorf("live moved = %q", got)
	}
	if got := snapRead(t, d, "dir2/inner"); got != "new inner" {
		t.Errorf("live dir2/inner = %q", got)
	}
}

func TestDiskSnapshotWriterOpenBefore(t *testing.T) {
	d := NewDiskFS(t.TempDir())
	snapWrite(t, d, "log", "before")
	f, err := snapWalkTo(t, d, "log").Open(os.O_RDWR)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s := snapshotOf(t, d)
	if _, err := f.WriteAt([]byte("AFTER!"), 0); err != nil {
		t.Fatal(err)
	}
	if got := snapRead(t, s, "log"); got != "before" {
		t.Fatalf("snapshot log = %q, want %q", got, "before")
	}
}

func TestDiskSnapshotOpenBeforeChange(t *testing.T) {
	d := NewDiskFS(t.TempDir())
	snapWrite(t, d, "f", "old")
	s := snapshotOf(t, d)
	sf, err := snapWalkTo(t, s, "f").Open(os.O_RDONLY)
	if err != nil {
		t.Fatal(err)
	}
	defer sf.Close()
	if err := d.Remove(d.Root(), "f", false); err != nil {
		t.Fatal(err)
	}
	snapWrite(t, d, "f", "new")
	b := make([]byte, 8)
	n, _ := sf.ReadAt(b, 0)
	if string(b[:n]) != "old" {
		t.Fatalf("snapshot file opened before the change reads %q", b[:n])
	}
}

func TestDiskSnapshotTwoSnapshotsAndLinks(t *testing.T) {
	d := NewDiskFS(t.TempDir())
	n := snapWrite(t, d, "a", "shared")
	if _, err := d.Link(d.Root(), "b", n); err != nil {
		t.Fatal(err)
	}
	s1 := snapshotOf(t, d)
	s2 := snapshotOf(t, d)
	if err := d.Remove(d.Root(), "a", false); err != nil {
		t.Fatal(err)
	}
	snapWrite(t, d, "b", "changed")
	for i, s := range []core.Snapshot{s1, s2} {
		for _, p := range []string{"a", "b"} {
			if got := snapRead(t, s, p); got != "shared" {
				t.Errorf("snapshot %d %s = %q, want shared", i+1, p, got)
			}
		}
		an, _ := s.Lookup(s.Root(), "a")
		bn, _ := s.Lookup(s.Root(), "b")
		if an.ID() != bn.ID() {
			t.Errorf("snapshot %d: a and b no longer one file: %v %v", i+1, an.ID(), bn.ID())
		}
	}
}

func TestDiskSnapshotRecords(t *testing.T) {
	d := NewDiskFS(t.TempDir())
	n, err := d.WriteFile(d.Root(), "owned", core.CreateSpec{Kind: core.Reg, Mode: 0o600, Uid: 1000, Gid: 1000}, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	s := snapshotOf(t, d)
	uid, mode := uint32(0), uint32(0o644)
	if err := n.SetAttr(core.AttrUpdate{Uid: &uid, Mode: &mode}); err != nil {
		t.Fatal(err)
	}
	a, err := snapWalkTo(t, s, "owned").Stat()
	if err != nil {
		t.Fatal(err)
	}
	if a.Uid != 1000 || a.Mode != 0o600 {
		t.Fatalf("snapshot owned = uid %d mode %o, want 1000 600", a.Uid, a.Mode)
	}
}

// TestDiskSnapshotConcurrent takes snapshots while names are rewritten,
// removed and renamed over, then reads each snapshot after more changes:
// every file a snapshot lists reads whole, as written under its name.
func TestDiskSnapshotConcurrent(t *testing.T) {
	d := NewDiskFS(t.TempDir())
	const names = 8
	name := func(i int) string { return fmt.Sprintf("f%d", i) }
	for i := range names {
		snapWrite(t, d, name(i), name(i)+":0")
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for w := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for gen := 1; ; gen++ {
				select {
				case <-stop:
					return
				default:
				}
				n := name((gen*7 + w) % names)
				body := []byte(fmt.Sprintf("%s:%d", n, gen))
				switch gen % 3 {
				case 0:
					d.WriteFile(d.Root(), n, core.CreateSpec{Kind: core.Reg, Mode: 0o644}, body)
				case 1:
					d.Remove(d.Root(), n, false)
					d.WriteFile(d.Root(), n, core.CreateSpec{Kind: core.Reg, Mode: 0o644}, body)
				case 2:
					tmp := fmt.Sprintf("tmp%d", w)
					if _, err := d.WriteFile(d.Root(), tmp, core.CreateSpec{Kind: core.Reg, Mode: 0o644}, body); err == nil {
						d.Rename(d.Root(), tmp, d.Root(), n)
					}
				}
			}
		}()
	}
	var snaps []core.Snapshot
	for range 20 {
		s, err := d.Snapshot()
		if err != nil {
			t.Fatal(err)
		}
		snaps = append(snaps, s)
	}
	close(stop)
	wg.Wait()
	for i, s := range snaps {
		for _, n := range snapNames(t, s, "") {
			if strings.HasPrefix(n, "tmp") {
				continue
			}
			got := snapRead(t, s, n)
			if !strings.HasPrefix(got, n+":") || strings.Count(got, ":") != 1 {
				t.Errorf("snapshot %d %s reads %q", i, n, got)
			}
		}
		if err := s.Close(); err != nil {
			t.Errorf("close snapshot %d: %v", i, err)
		}
	}
}

func TestDiskSnapshotReadOnlyAndHidden(t *testing.T) {
	root := t.TempDir()
	d := NewDiskFS(root)
	snapWrite(t, d, "f", "x")
	s, err := d.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(s.Root(), "g", core.CreateSpec{Kind: core.Reg}); !errors.Is(err, syscall.EROFS) {
		t.Errorf("snapshot create = %v, want EROFS", err)
	}
	if _, err := snapWalkTo(t, s, "f").Open(os.O_RDWR); !errors.Is(err, syscall.EROFS) {
		t.Errorf("snapshot open for writing = %v, want EROFS", err)
	}
	if err := s.Remove(s.Root(), "f", false); !errors.Is(err, syscall.EROFS) {
		t.Errorf("snapshot remove = %v, want EROFS", err)
	}
	if got := strings.Join(snapNames(t, d, ""), ","); got != "f" {
		t.Errorf("live root lists %s, want f", got)
	}
	if _, err := d.Lookup(d.Root(), core.SnapshotDir); err == nil {
		t.Errorf("store is reachable by name")
	}
	if _, err := d.Create(d.Root(), core.SnapshotDir, core.CreateSpec{Kind: core.Dir, Mode: 0o755}); err == nil {
		t.Errorf("store can be created over")
	}
	if err := d.Remove(d.Root(), "f", false); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	ents, err := os.ReadDir(root + "/" + core.SnapshotDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 0 {
		t.Errorf("closed snapshot left %d entries in the store", len(ents))
	}
}
