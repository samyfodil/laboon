package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"github.com/samyfodil/laboon/internal/rewrite"
	winstub "github.com/samyfodil/laboon/stub/windows"
	"golang.org/x/sys/windows"
)

// TestImgCacheReused: a program in the root's lower layer is saved to the
// cache directory's img store on its first run and mapped from it on the next.
func TestImgCacheReused(t *testing.T) {
	root, prog := guestRoot(t, "hello")
	dir := t.TempDir()
	run := func() {
		var o bytes.Buffer
		code, err := Run(context.Background(), prog, Config{RootFS: HostRoot(root), Args: []string{"hello"}, Cache: rewrite.NewCache(dir), Stdout: &o, Stderr: &o})
		if err != nil || code != 7 {
			t.Fatalf("code=%d err=%v\n%s", code, err, o.String())
		}
	}
	entries := func() []string {
		ents, err := os.ReadDir(filepath.Join(dir, "img"))
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		var names []string
		for _, e := range ents {
			names = append(names, e.Name())
		}
		return names
	}
	run()
	first := entries()
	if len(first) == 0 {
		t.Fatal("the first run saved no image")
	}
	run()
	if second := entries(); strings.Join(second, ",") != strings.Join(first, ",") {
		t.Fatalf("the second run changed the store: %v, then %v", first, second)
	}
}

// TestImgCacheAcrossStubs: an image one run saves is mapped by the next,
// whose stub is at another address: the rewrite reaches the stub through its
// TEB, so neither the cached bytes nor their key hold a stub address.
func TestImgCacheAcrossStubs(t *testing.T) {
	root, prog := guestRoot(t, "hello")
	dir, stubs := t.TempDir(), t.TempDir()
	run := func(exe string) string {
		testStubExe = exe
		defer func() { testStubExe = "" }()
		var o, tr bytes.Buffer
		code, err := Run(context.Background(), prog, Config{RootFS: HostRoot(root), Args: []string{"hello"}, Cache: rewrite.NewCache(dir), Stdout: &o, Stderr: &o, Trace: &tr})
		if err != nil || code != 7 {
			t.Fatalf("code=%d err=%v\n%s", code, err, o.String())
		}
		return tr.String()
	}
	first, at := pinnedStub(t, stubs, 0)
	second, at2 := pinnedStub(t, stubs, 1)
	for i := 2; at2 == at; i++ {
		if i == 8 {
			t.Fatalf("every copy of the stub loads at %#x", at)
		}
		second, at2 = pinnedStub(t, stubs, i)
	}
	const saved, mapped = "saved to the cache", "mapped from the cache"
	if tr := run(first); !strings.Contains(tr, saved) {
		t.Fatal("the first run saved no image")
	}
	if tr := run(second); strings.Contains(tr, saved) || !strings.Contains(tr, mapped) {
		t.Fatalf("the second run, on a stub at %#x rather than %#x, missed the cache: saved=%v mapped=%v",
			at2, at, strings.Contains(tr, saved), strings.Contains(tr, mapped))
	}
}

// pinnedStub writes the embedded stub to a file of its own in dir and keeps
// one instance of it started suspended until the test ends. Windows picks an
// image's address when it makes the file's image section, which that
// instance holds, so every stub started from the file loads where it did:
// pinnedStub returns the file and that address.
func pinnedStub(t *testing.T, dir string, n int) (string, uint64) {
	t.Helper()
	path := filepath.Join(dir, fmt.Sprintf("stub-%d.exe", n))
	if err := os.WriteFile(path, winstub.Binary, 0o700); err != nil {
		t.Fatal(err)
	}
	job, err := newJob(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.CloseHandle(job) })
	cmd, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	var si windows.StartupInfo
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(nil, cmd, nil, nil, false, windows.CREATE_SUSPENDED, nil, nil, &si, &pi); err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(pi.Thread)
	t.Cleanup(func() { windows.CloseHandle(pi.Process) })
	if err := windows.AssignProcessToJobObject(job, pi.Process); err != nil {
		windows.TerminateProcess(pi.Process, 1)
		t.Fatal(err)
	}
	var bi windows.PROCESS_BASIC_INFORMATION
	var got uint32
	if err := windows.NtQueryInformationProcess(pi.Process, windows.ProcessBasicInformation, unsafe.Pointer(&bi), uint32(unsafe.Sizeof(bi)), &got); err != nil {
		t.Fatal(err)
	}
	var base uint64
	if err := windows.ReadProcessMemory(pi.Process, uintptr(unsafe.Pointer(bi.PebBaseAddress))+0x10, (*byte)(unsafe.Pointer(&base)), 8, nil); err != nil {
		t.Fatal(err)
	}
	return path, base
}

// TestImgCacheMappedKept: a save of an entry a run has mapped leaves the
// file under its view. Windows drops the data of a file a rename replaces
// while a section still maps it, so the pages the run had not yet read would
// come back as zeros.
func TestImgCacheMappedKept(t *testing.T) {
	st := newImgStore(t.TempDir(), maxImgFiles, maxImgBytes)
	const view = 1 << 20
	save := func(b byte) {
		saveImage(st, imgName(0), &wimage{lo: 0x10000, hi: 0x10000 + view, bytes: bytes.Repeat([]byte{b}, view)}, view)
	}
	save(1)
	img := cachedImage(st, imgName(0))
	if img == nil {
		t.Fatal("the saved entry is not found")
	}
	defer windows.CloseHandle(img.view.sec)
	save(2)
	at, err := windows.MapViewOfFile(img.view.sec, windows.FILE_MAP_READ, 0, 0, view)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.UnmapViewOfFile(at)
	got := make([]byte, view)
	if err := windows.ReadProcessMemory(windows.CurrentProcess(), at, &got[0], view, nil); err != nil {
		t.Fatal(err)
	}
	if i := bytes.IndexFunc(got, func(r rune) bool { return r != 1 }); i >= 0 {
		t.Fatalf("the mapped entry reads %#x at %#x after a save", got[i], i)
	}
}
