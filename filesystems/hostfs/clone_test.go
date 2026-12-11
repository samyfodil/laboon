package hostfs

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"github.com/samyfodil/laboon/core"
)

// A clone has the source's content and the spec's mode, and a write to it
// leaves the source as it was. Where the volume cannot share blocks, CloneFile
// fails errors.ErrUnsupported and makes nothing. The test's temporary
// directory takes whichever answer its volume gives; LC_REFLINK_DIR names a
// directory on a volume that clones (btrfs, XFS, APFS, ReFS), where it must.
func TestCloneFile(t *testing.T) {
	dirs := map[string]bool{t.TempDir(): false}
	if d := os.Getenv("LC_REFLINK_DIR"); d != "" {
		dirs[d] = true
	}
	for d, must := range dirs {
		for name, mk := range map[string]func(string) core.FileSystem{
			"dir":  Dir,
			"path": func(root string) core.FileSystem { return NewHostDirFS(root, struct{ HostFS }{NewRawHostFS(root)}) },
		} {
			t.Run(name+"/"+filepath.Base(d), func(t *testing.T) {
				root, err := os.MkdirTemp(d, "clone")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { os.RemoveAll(root) })
				if root, err = filepath.EvalSymlinks(root); err != nil {
					t.Fatal(err)
				}
				cloneFile(t, mk(root), root, must)
			})
		}
	}
}

func cloneFile(t *testing.T, f core.FileSystem, root string, must bool) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 70000)[:1<<20+123]
	if err := os.WriteFile(filepath.Join(root, "src"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	src, err := f.Lookup(f.Root(), "src")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := f.Create(f.Root(), "d", core.CreateSpec{Kind: core.Dir, Mode: 0o755})
	if err != nil {
		t.Fatal(err)
	}
	spec := core.CreateSpec{Kind: core.Reg, Mode: 0o640}
	if _, err := core.CloneFile(f, f.Root(), "x", spec, dir); !errors.Is(err, syscall.EINVAL) {
		t.Errorf("a clone of a directory: %v, want EINVAL", err)
	}
	n, err := core.CloneFile(f, dir, "dst", spec, src)
	if errors.Is(err, errors.ErrUnsupported) && !must {
		if _, err := f.Lookup(dir, "dst"); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("an unsupported clone left a name: %v", err)
		}
		if ents, _ := os.ReadDir(filepath.Join(root, "d")); len(ents) != 0 {
			t.Errorf("an unsupported clone left %v on the host", ents)
		}
		t.Logf("the volume of %s cannot clone", root)
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(root, "d", "dst")); err != nil || !bytes.Equal(b, data) {
		t.Fatalf("the clone holds %d bytes (%v), want the source's %d", len(b), err, len(data))
	}
	a, err := n.Stat()
	if err != nil || a.Kind != core.Reg || a.Size != int64(len(data)) {
		t.Errorf("the clone's node: %+v %v", a, err)
	}
	if runtime.GOOS != "windows" && a.Mode&0o777 != spec.Mode {
		t.Errorf("the clone's mode %o, want %o", a.Mode&0o777, spec.Mode)
	}
	w, err := n.Open(os.O_WRONLY)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteAt([]byte("CLONE"), 0); err != nil {
		t.Fatal(err)
	}
	w.Close()
	if b, err := os.ReadFile(filepath.Join(root, "src")); err != nil || !bytes.Equal(b, data) {
		t.Errorf("a write to the clone reached the source (%v)", err)
	}
	if _, err := core.CloneFile(f, dir, "dst", spec, src); !errors.Is(err, fs.ErrExist) {
		t.Errorf("a clone onto a name taken: %v, want EEXIST", err)
	}
}
