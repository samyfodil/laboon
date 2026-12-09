package hostfs

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samyfodil/laboon/core"
)

// An unnamed file is the object its links name: they share its identity,
// data and link count, from 0; once its names are gone it is linked no more,
// and its staging (where the host has no unnamed files) leaves no name to
// list or look up, and none in the host directory once it is closed.
func TestTmpfileLink(t *testing.T) {
	for name, mk := range map[string]func(string) core.FileSystem{
		"owned": func(d string) core.FileSystem { return NewOwnedDir(d) },
		"dir":   Dir,
	} {
		t.Run(name, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			f := mk(root)
			dir, err := f.Create(f.Root(), "d", core.CreateSpec{Kind: core.Dir, Mode: 0o755})
			if err != nil {
				t.Fatal(err)
			}
			n, nf, err := core.Tmpfile(f, dir, core.CreateSpec{Kind: core.Reg, Mode: 0o640})
			if err != nil {
				t.Fatal(err)
			}
			nlink := func(want uint64) {
				t.Helper()
				a, err := n.Stat()
				if err != nil || a.Nlink != want {
					t.Fatalf("node nlink %d (%v), want %d", a.Nlink, err, want)
				}
				i, err := nf.Stat()
				if err != nil || i.Sys().(core.Attr).Nlink != want {
					t.Fatalf("file nlink %v (%v), want %d", i, err, want)
				}
			}
			nlink(0)
			if _, err := nf.WriteAt([]byte("data"), 0); err != nil {
				t.Fatal(err)
			}
			hidden := func() {
				t.Helper()
				ents, err := f.ReadDir(f.Root())
				if err != nil {
					t.Fatal(err)
				}
				for _, e := range ents {
					if strings.HasPrefix(e.Name, core.TmpfilePrefix) {
						t.Fatalf("root lists %s", e.Name)
					}
					if _, err := f.Lookup(f.Root(), e.Name); err != nil {
						t.Fatal(err)
					}
				}
			}
			hidden()
			a, err := f.Link(dir, "a", n)
			if err != nil {
				t.Fatal(err)
			}
			if a.ID() != n.ID() {
				t.Fatalf("link id %v, want %v", a.ID(), n.ID())
			}
			nlink(1)
			af, err := a.Open(os.O_RDWR)
			if err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 4)
			if _, err := af.ReadAt(b, 0); err != nil || string(b) != "data" {
				t.Fatalf("link reads %q %v", b, err)
			}
			af.WriteAt([]byte("D"), 0)
			af.Close()
			if _, err := nf.ReadAt(b, 0); err != nil || string(b) != "Data" {
				t.Fatalf("unnamed file reads %q %v", b, err)
			}
			if _, err := f.Link(f.Root(), "b", n); err != nil {
				t.Fatal(err)
			}
			nlink(2)
			hidden()
			if f.Remove(dir, "a", false) != nil || f.Remove(f.Root(), "b", false) != nil {
				t.Fatal("remove")
			}
			nlink(0)
			if _, err := f.Link(dir, "c", n); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("relink of a file whose names are gone: %v", err)
			}
			nf.Close()
			ents, err := os.ReadDir(root)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range ents {
				if strings.HasPrefix(e.Name(), core.TmpfilePrefix) {
					t.Fatalf("%s left in the host directory", e.Name())
				}
			}
		})
	}
}
