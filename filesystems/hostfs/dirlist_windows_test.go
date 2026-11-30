package hostfs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TestDirListAlignment proves a directory listing needs a buffer aligned for
// its 8-byte records, which is why dirList lists into words.
func TestDirListAlignment(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	list := func(off int) error {
		h, err := windows.CreateFile(extPath(dir), windows.FILE_LIST_DIRECTORY|windows.SYNCHRONIZE, shareAll, nil, windows.OPEN_EXISTING, fileFlagsReparseBackup, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(h)
		words := make([]uint64, 1<<10)
		buf := unsafe.Slice((*byte)(unsafe.Pointer(&words[0])), 8*len(words))[off:]
		return windows.GetFileInformationByHandleEx(h, windows.FileIdBothDirectoryRestartInfo, &buf[0], uint32(len(buf)))
	}
	if err := list(0); err != nil {
		t.Fatalf("aligned: %v", err)
	}
	for _, off := range []int{1, 4} {
		if err := list(off); !errors.Is(err, windows.ERROR_NOACCESS) {
			t.Errorf("offset %d: %v, want %v", off, err, windows.ERROR_NOACCESS)
		}
	}
	fs := &WinFS{rootAbs: dir}
	fs.addAnchor(dir, false)
	if ents := fs.dirList(dir); len(ents) != 3 {
		t.Errorf("dirList: %d names, want ., .. and f", len(ents))
	}
}
