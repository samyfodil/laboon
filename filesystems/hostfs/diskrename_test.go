package hostfs

import (
	"testing"

	"github.com/samyfodil/laboon/core"
)

// A rename carries the records of a directory's whole subtree to its new
// name, and replaces those of the name it lands on, as the files themselves
// are: a file with no record that replaces one with a record is the host's
// own, not the old file's. The same holds once saved and loaded again.
func TestDiskFSRenameRecords(t *testing.T) {
	dir := t.TempDir()
	d := NewDiskFS(dir)
	sub, err := d.Create(d.Root(), "d", core.CreateSpec{Kind: core.Dir, Mode: 0o755, Uid: 7, Gid: 7})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Create(sub, "f", core.CreateSpec{Kind: core.Reg, Mode: 0o600, Uid: 42, Gid: 43}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		uid  uint32
	}{{"plain", 0}, {"owned", 50}} {
		if _, err := d.Create(d.Root(), c.name, core.CreateSpec{Kind: core.Reg, Mode: 0o644, Uid: c.uid, Gid: c.uid}); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.Rename(d.Root(), "d", d.Root(), "e"); err != nil {
		t.Fatal(err)
	}
	if err := d.Rename(d.Root(), "plain", d.Root(), "owned"); err != nil {
		t.Fatal(err)
	}
	check := func(d *DiskFS, when string) {
		t.Helper()
		if a := diskAttr(t, d, "e"); a.Uid != 7 {
			t.Errorf("%s: the renamed directory: uid %d, want 7", when, a.Uid)
		}
		if a := diskAttr(t, d, "e/f"); a.Uid != 42 || a.Gid != 43 || a.Mode != 0o600 {
			t.Errorf("%s: a file under the renamed directory: %d:%d %o, want 42:43 600", when, a.Uid, a.Gid, a.Mode)
		}
		if a := diskAttr(t, d, "owned"); a.Uid != 0 || a.Gid != 0 {
			t.Errorf("%s: a file with no record renamed onto one with a record: %d:%d, want 0:0", when, a.Uid, a.Gid)
		}
	}
	check(d, "live")
	if err := d.Save(); err != nil {
		t.Fatal(err)
	}
	check(NewDiskFS(dir), "reloaded")
}
