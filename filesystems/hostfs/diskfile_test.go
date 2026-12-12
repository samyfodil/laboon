package hostfs

import (
	"os"
	"testing"

	"github.com/samyfodil/laboon/core"
)

func diskAttr(t *testing.T, d *DiskFS, p string) core.Attr {
	t.Helper()
	n := d.Root()
	if p != "" {
		var err error
		if n, err = d.node(p); err != nil {
			t.Fatal(err)
		}
	}
	a, err := n.Stat()
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func fileAttr(t *testing.T, f core.File) core.Attr {
	t.Helper()
	i, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	return i.Attr()
}

func openDisk(t *testing.T, d *DiskFS, p string) core.File {
	t.Helper()
	n, err := d.node(p)
	if err != nil {
		t.Fatal(err)
	}
	f, err := n.Open(os.O_RDWR)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func ptr[T any](v T) *T { return &v }

// A DiskFS file's descriptor reads and changes the owner, sub-floor mode and
// capabilities DiskFS records for its path, as the path does.
func TestDiskFSFileMeta(t *testing.T) {
	d := NewDiskFS(t.TempDir())
	if _, err := d.Create(d.Root(), "f", core.CreateSpec{Kind: core.Reg, Mode: 0o644, Uid: 42, Gid: 100}); err != nil {
		t.Fatal(err)
	}
	f := openDisk(t, d, "f")
	defer f.Close()
	if a := fileAttr(t, f); a.Uid != 42 || a.Gid != 100 || a.Mode != 0o644 {
		t.Fatalf("fstat: %d:%d %o, want 42:100 644", a.Uid, a.Gid, a.Mode)
	}
	if err := f.SetAttr(core.AttrUpdate{Mode: ptr[uint32](0o400)}); err != nil {
		t.Fatal(err)
	}
	if a := diskAttr(t, d, "f"); a.Mode != 0o400 {
		t.Errorf("stat after fchmod 0400: %o", a.Mode)
	}
	if a := fileAttr(t, f); a.Mode != 0o400 {
		t.Errorf("fstat after fchmod 0400: %o", a.Mode)
	}
	if err := f.SetAttr(core.AttrUpdate{Uid: ptr[uint32](7), Gid: ptr[uint32](8)}); err != nil {
		t.Fatal(err)
	}
	if a := diskAttr(t, d, "f"); a.Uid != 7 || a.Gid != 8 || a.Mode != 0o400 {
		t.Errorf("stat after fchown 7:8: %d:%d %o", a.Uid, a.Gid, a.Mode)
	}
	n, err := d.node("f")
	if err != nil {
		t.Fatal(err)
	}
	if err := n.SetAttr(core.AttrUpdate{Uid: ptr[uint32](9)}); err != nil {
		t.Fatal(err)
	}
	if a := fileAttr(t, f); a.Uid != 9 || a.Gid != 8 {
		t.Errorf("fstat after chown 9: %d:%d", a.Uid, a.Gid)
	}
	caps := core.Fcaps{Magic: 0x2000001, Permitted: 1 << 10}
	if err := f.SetAttr(core.AttrUpdate{Fcaps: &caps}); err != nil {
		t.Fatal(err)
	}
	if a := diskAttr(t, d, "f"); a.Fcaps != caps {
		t.Errorf("stat after fsetxattr: %+v", a.Fcaps)
	}
	if err := f.SetAttr(core.AttrUpdate{Mode: ptr[uint32](0o666), Uid: ptr[uint32](0), Gid: ptr[uint32](0), Fcaps: &core.Fcaps{}}); err != nil {
		t.Fatal(err)
	}
	if a := fileAttr(t, f); a.Uid != 0 || a.Gid != 0 || a.Mode != 0o666 {
		t.Errorf("fstat after fchown 0:0 and fchmod 0666: %d:%d %o", a.Uid, a.Gid, a.Mode)
	}
	d.mu.Lock()
	if o := d.over["f"]; o != nil {
		t.Errorf("a record of nothing is kept: %+v", *o)
	}
	d.mu.Unlock()
}

// An open DiskFS directory reads and changes its records as its path does.
func TestDiskFSDirFileMeta(t *testing.T) {
	d := NewDiskFS(t.TempDir())
	if _, err := d.Create(d.Root(), "dir", core.CreateSpec{Kind: core.Dir, Mode: 0o755, Uid: 42, Gid: 42}); err != nil {
		t.Fatal(err)
	}
	n, err := d.node("dir")
	if err != nil {
		t.Fatal(err)
	}
	f, err := n.Open(os.O_RDONLY)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if a := fileAttr(t, f); a.Uid != 42 || a.Kind != core.Dir {
		t.Fatalf("fstat: uid %d kind %v", a.Uid, a.Kind)
	}
	if err := f.SetAttr(core.AttrUpdate{Mode: ptr[uint32](0o1500), Gid: ptr[uint32](5)}); err != nil {
		t.Fatal(err)
	}
	if a := diskAttr(t, d, "dir"); a.Mode != 0o1500 || a.Uid != 42 || a.Gid != 5 {
		t.Errorf("stat after fchmod 1500, fchown -1:5: %d:%d %o", a.Uid, a.Gid, a.Mode)
	}
}

// An open file keeps finding its records when its name moves, and a rename
// onto its name leaves it the record it had.
func TestDiskFSFileRenamed(t *testing.T) {
	d := NewDiskFS(t.TempDir())
	for _, c := range []struct {
		p   string
		uid uint32
	}{{"a", 42}, {"c", 50}} {
		if _, err := d.Create(d.Root(), c.p, core.CreateSpec{Kind: core.Reg, Mode: 0o644, Uid: c.uid, Gid: c.uid}); err != nil {
			t.Fatal(err)
		}
	}
	fa, fc := openDisk(t, d, "a"), openDisk(t, d, "c")
	defer fa.Close()
	defer fc.Close()

	if err := d.Rename(d.Root(), "a", d.Root(), "b"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Create(d.Root(), "a", core.CreateSpec{Kind: core.Reg, Mode: 0o644}); err != nil {
		t.Fatal(err)
	}
	if a := fileAttr(t, fa); a.Uid != 42 {
		t.Errorf("fstat of a renamed to b: uid %d, want 42", a.Uid)
	}
	if err := fa.SetAttr(core.AttrUpdate{Uid: ptr[uint32](43)}); err != nil {
		t.Fatal(err)
	}
	if a, b := diskAttr(t, d, "a"), diskAttr(t, d, "b"); a.Uid != 0 || b.Uid != 43 {
		t.Errorf("fchown 43 of a renamed to b: a uid %d, b uid %d", a.Uid, b.Uid)
	}

	if err := d.Rename(d.Root(), "b", d.Root(), "c"); err != nil {
		t.Fatal(err)
	}
	if a := fileAttr(t, fc); a.Uid != 50 {
		t.Errorf("fstat of c replaced by a rename: uid %d, want 50", a.Uid)
	}
	if err := fc.SetAttr(core.AttrUpdate{Uid: ptr[uint32](51)}); err != nil {
		t.Fatal(err)
	}
	if err := fa.SetAttr(core.AttrUpdate{Gid: ptr[uint32](44)}); err != nil {
		t.Fatal(err)
	}
	if a := diskAttr(t, d, "c"); a.Uid != 43 || a.Gid != 44 {
		t.Errorf("c after the rename onto it: %d:%d, want 43:44", a.Uid, a.Gid)
	}
	if a := fileAttr(t, fc); a.Uid != 51 {
		t.Errorf("fstat of the replaced c after its fchown 51: uid %d", a.Uid)
	}
}

// An open file whose name is removed keeps the record it had, for itself: a
// file made later at the name neither sees nor changes it.
func TestDiskFSFileUnlinked(t *testing.T) {
	d := NewDiskFS(t.TempDir())
	if _, err := d.Create(d.Root(), "f", core.CreateSpec{Kind: core.Reg, Mode: 0o400, Uid: 42, Gid: 42}); err != nil {
		t.Fatal(err)
	}
	f := openDisk(t, d, "f")
	defer f.Close()
	if err := d.Remove(d.Root(), "f", false); err != nil {
		t.Fatal(err)
	}
	if a := fileAttr(t, f); a.Uid != 42 || a.Mode != 0o400 {
		t.Errorf("fstat of the unlinked f: %d %o, want 42 400", a.Uid, a.Mode)
	}
	if _, err := d.Create(d.Root(), "f", core.CreateSpec{Kind: core.Reg, Mode: 0o644, Uid: 7, Gid: 7}); err != nil {
		t.Fatal(err)
	}
	if err := f.SetAttr(core.AttrUpdate{Uid: ptr[uint32](43), Mode: ptr[uint32](0o444)}); err != nil {
		t.Fatal(err)
	}
	if a := fileAttr(t, f); a.Uid != 43 || a.Gid != 42 || a.Mode != 0o444 {
		t.Errorf("fstat of the unlinked f after fchown 43, fchmod 444: %d:%d %o", a.Uid, a.Gid, a.Mode)
	}
	if a := diskAttr(t, d, "f"); a.Uid != 7 || a.Mode != 0o644 {
		t.Errorf("the new f: %d %o, want 7 644", a.Uid, a.Mode)
	}
}

// A second handle on an open file shares its name; the name is dropped with
// the last close, once, however often a handle is closed.
func TestDiskFSFileDup(t *testing.T) {
	d := NewDiskFS(t.TempDir())
	if _, err := d.Create(d.Root(), "f", core.CreateSpec{Kind: core.Reg, Mode: 0o644, Uid: 42, Gid: 42}); err != nil {
		t.Fatal(err)
	}
	f := openDisk(t, d, "f")
	g, err := f.(interface{ Dup() (core.File, error) }).Dup()
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	f.Close()
	if err := d.Rename(d.Root(), "f", d.Root(), "h"); err != nil {
		t.Fatal(err)
	}
	if err := g.SetAttr(core.AttrUpdate{Uid: ptr[uint32](43)}); err != nil {
		t.Fatal(err)
	}
	if a := diskAttr(t, d, "h"); a.Uid != 43 {
		t.Errorf("h after fchown 43 through the dup: uid %d", a.Uid)
	}
	g.Close()
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.open.at) != 0 {
		t.Errorf("names kept after the last close: %v", d.open.at)
	}
}
