//go:build !windows

package hostfs

import (
	"testing"

	"github.com/samyfodil/laboon/core"
)

// An open file's name moves with a directory above it. Windows refuses to
// rename a directory holding an open file.
func TestDiskFSFileDirRenamed(t *testing.T) {
	d := NewDiskFS(t.TempDir())
	if _, err := d.Create(d.Root(), "d", core.CreateSpec{Kind: core.Dir, Mode: 0o755}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Create(d.Root(), "d/x", core.CreateSpec{Kind: core.Reg, Mode: 0o644}); err != nil {
		t.Fatal(err)
	}
	f := openDisk(t, d, "d/x")
	defer f.Close()
	if err := d.Rename(d.Root(), "d", d.Root(), "e"); err != nil {
		t.Fatal(err)
	}
	if err := f.SetAttr(core.AttrUpdate{Uid: ptr[uint32](61)}); err != nil {
		t.Fatal(err)
	}
	if a := diskAttr(t, d, "e/x"); a.Uid != 61 {
		t.Errorf("e/x after fchown 61 of d/x before d moved to e: uid %d", a.Uid)
	}
	if a := fileAttr(t, f); a.Uid != 61 {
		t.Errorf("fstat of d/x moved to e/x after fchown 61: uid %d", a.Uid)
	}
}
