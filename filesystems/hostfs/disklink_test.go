package hostfs

import (
	"testing"

	"github.com/samyfodil/laboon/core"
)

// TestDiskFSSymlinkTimes: setting a symlink node's times sets the link's own,
// leaving the file it names untouched.
func TestDiskFSSymlinkTimes(t *testing.T) {
	d := NewDiskFS(t.TempDir())
	target, err := d.WriteFile(d.Root(), "target", core.CreateSpec{Kind: core.Reg, Mode: 0o644}, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	before, err := target.Stat()
	if err != nil {
		t.Fatal(err)
	}
	link, err := d.Create(d.Root(), "link", core.CreateSpec{Kind: core.Symlink, Target: "target"})
	if err != nil {
		t.Fatal(err)
	}
	mtime := before.Mtime - 7200e9
	if err := link.SetAttr(core.AttrUpdate{Atime: &mtime, Mtime: &mtime}); err != nil {
		t.Fatal(err)
	}
	if a, err := link.Stat(); err != nil || a.Kind != core.Symlink || a.Mtime != mtime {
		t.Errorf("link = %+v %v, want a symlink with mtime %d", a, err, mtime)
	}
	if a, _ := target.Stat(); a.Mtime != before.Mtime {
		t.Errorf("target mtime = %d after setting the link's, was %d", a.Mtime, before.Mtime)
	}
}
