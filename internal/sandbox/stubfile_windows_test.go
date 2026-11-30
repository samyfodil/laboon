package sandbox

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// The stub runs in the guest's address space, so the file handle a reader's
// shared mapping hands it must not let the guest map the file writable.
func TestStubFileReaderReadOnly(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "b"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(make([]byte, 4096)); err != nil {
		t.Fatal(err)
	}
	for _, write := range []bool{false, true} {
		h, err := dupStubFile(windows.CurrentProcess(), windows.Handle(f.Fd()), write)
		if err != nil {
			t.Fatal(err)
		}
		sec, err := windows.CreateFileMapping(h, nil, windows.PAGE_READWRITE, 0, 4096, nil)
		if err == nil {
			windows.CloseHandle(sec)
		}
		if write != (err == nil) {
			t.Errorf("write=%v: a writable section over the stub's handle: %v", write, err)
		}
		sec, err = windows.CreateFileMapping(h, nil, windows.PAGE_READONLY, 0, 4096, nil)
		if err != nil {
			t.Errorf("write=%v: a read-only section over the stub's handle: %v", write, err)
		} else {
			windows.CloseHandle(sec)
		}
		windows.CloseHandle(h)
	}
}
