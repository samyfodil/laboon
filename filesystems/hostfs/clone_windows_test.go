package hostfs

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/samyfodil/laboon/core"
)

// On ReFS (LC_REFLINK_DIR), a clone of a file with integrity streams and of a
// sparse file holds the source's bytes: the target takes the source's
// integrity setting and sparseness first, as block cloning needs.
func TestCloneFileReFS(t *testing.T) {
	d := os.Getenv("LC_REFLINK_DIR")
	if d == "" {
		t.Skip("LC_REFLINK_DIR names no ReFS directory")
	}
	root, err := os.MkdirTemp(d, "clone")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	data := bytes.Repeat([]byte("integrity"), 100000)
	for name, prep := range map[string]func(*os.File) error{
		"integrity": func(f *os.File) error {
			set := setIntegrityInfo{ChecksumAlgorithm: 2} // CHECKSUM_TYPE_CRC64
			var n uint32
			return windows.DeviceIoControl(windows.Handle(f.Fd()), windows.FSCTL_SET_INTEGRITY_INFORMATION, (*byte)(unsafe.Pointer(&set)), uint32(unsafe.Sizeof(set)), nil, 0, &n, nil)
		},
		"sparse": func(f *os.File) error {
			var n uint32
			if err := windows.DeviceIoControl(windows.Handle(f.Fd()), windows.FSCTL_SET_SPARSE, nil, 0, nil, 0, &n, nil); err != nil {
				return err
			}
			return f.Truncate(8 << 20)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, err := os.Create(filepath.Join(root, name))
			if err != nil {
				t.Fatal(err)
			}
			if err := prep(f); err != nil {
				t.Fatal(err)
			}
			if _, err := f.WriteAt(data, 1<<20); err != nil {
				t.Fatal(err)
			}
			f.Close()
			want, err := os.ReadFile(filepath.Join(root, name))
			if err != nil {
				t.Fatal(err)
			}
			fsys := Dir(root)
			src, err := fsys.Lookup(fsys.Root(), name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := core.CloneFile(fsys, fsys.Root(), name+".clone", core.CreateSpec{Kind: core.Reg, Mode: 0o644}, src); err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(filepath.Join(root, name+".clone")); err != nil || !bytes.Equal(got, want) {
				t.Errorf("the clone holds %d bytes (%v), want the source's %d", len(got), err, len(want))
			}
		})
	}
}
