package sandbox

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/hostfs"
)

// mapOnlyFS is a host directory whose regular files offer core.Mapper and
// nothing else past core.File.
type mapOnlyFS struct{ core.FileSystem }

func (m mapOnlyFS) Lookup(dir core.Node, name string) (core.Node, error) {
	n, err := m.FileSystem.Lookup(dir, name)
	if err != nil || n.Kind() != core.Reg {
		return n, err
	}
	return mapOnlyNode{n}, nil
}

type mapOnlyNode struct{ core.Node }

func (n mapOnlyNode) Open(flags int) (core.File, error) {
	f, err := n.Node.Open(flags)
	if err != nil {
		return nil, err
	}
	return mapOnlyFile{f, f.(core.Mapper)}, nil
}

type mapOnlyFile struct {
	core.File
	m core.Mapper
}

func (f mapOnlyFile) WithMapping(write bool, fn func(core.MapObject) error) error {
	return f.m.WithMapping(write, fn)
}

// A program on a backend that maps its files itself (core.Mapper) is loaded
// from the backend's own object, not from a copy.
func TestOpenProgMapper(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "p")
	if err := os.WriteFile(p, []byte("\x7fELF"), 0o755); err != nil {
		t.Fatal(err)
	}
	fs, err := newDfs(HostRoot(t.TempDir()), "", 0, nil, nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	g := newDguest(fs, nil, nil, 0, Config{Mounts: []Mount{{"/m", mapOnlyFS{hostfs.Dir(dir)}}}})
	po, e := g.openProg("/m/p")
	if e != 0 {
		t.Fatalf("errno %d", e)
	}
	defer po.release()
	want, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	var got os.FileInfo
	ok, err := withMapObject(po.f, false, func(fd int) error {
		f, e := dupFd(fd, "p")
		if e != 0 {
			return lxErr(e)
		}
		defer f.Close()
		var err error
		got, err = f.Stat()
		return err
	})
	if !ok || err != nil || !os.SameFile(got, want) {
		t.Errorf("the loader maps a copy of /m/p, not the file itself: lent=%v err=%v", ok, err)
	}
}
