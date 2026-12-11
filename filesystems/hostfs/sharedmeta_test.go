package hostfs

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/samyfodil/laboon/core"
)

// TestDiskFSSharedDir proves DiskFS values over one directory, as separate
// processes have, keep each other's records: each saves only what it changed,
// onto what the others saved since. A record one drops stays dropped when
// another that loaded it saves.
func TestDiskFSSharedDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "gone"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	seed := NewDiskFS(dir)
	chown(t, seed, "gone", 7)
	if err := seed.Save(); err != nil {
		t.Fatal(err)
	}

	const n = 6
	fss := make([]*DiskFS, n)
	for i := range fss {
		fss[i] = NewDiskFS(dir)
	}
	var wg sync.WaitGroup
	for i, d := range fss {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := fmt.Sprintf("f%d", i)
			if _, err := d.Create(d.Root(), name, core.CreateSpec{Kind: core.Reg, Mode: 0o600}); err != nil {
				t.Error(err)
				return
			}
			chown(t, d, name, uint32(1000+i))
			if i == 0 {
				if err := d.Remove(d.Root(), "gone", false); err != nil {
					t.Error(err)
				}
			}
			if err := d.Save(); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()

	check := NewDiskFS(dir)
	for i := range n {
		a := stat(t, check, fmt.Sprintf("f%d", i))
		if a.Uid != uint32(1000+i) || a.Mode&0o777 != 0o600 {
			t.Errorf("f%d: uid %d mode %o, want %d 600", i, a.Uid, a.Mode&0o777, 1000+i)
		}
	}
	if _, ok := check.over["gone"]; ok {
		t.Errorf("a dropped record came back")
	}
	if err := os.WriteFile(filepath.Join(dir, "gone"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if a := stat(t, check, "gone"); a.Uid != 0 {
		t.Errorf("a new file at a dropped name reads uid %d", a.Uid)
	}
}

func chown(t *testing.T, d *DiskFS, name string, uid uint32) {
	t.Helper()
	n, err := d.Lookup(d.Root(), name)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.SetAttr(core.AttrUpdate{Uid: &uid, Gid: &uid}); err != nil {
		t.Fatal(err)
	}
}

func stat(t *testing.T, d *DiskFS, name string) core.Attr {
	t.Helper()
	n, err := d.Lookup(d.Root(), name)
	if err != nil {
		t.Fatal(err)
	}
	a, err := n.Stat()
	if err != nil {
		t.Fatal(err)
	}
	return a
}
