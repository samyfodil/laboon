//go:build windows

package sandbox

import (
	"os"
	"strconv"
	"sync"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Supervisors starting stubs at once, each making sure of the stubs'
// AppContainer profile first, never take the profile from under one another:
// every stub starts, and the profile made by the first is the one kept.
func TestAppContainerProfileShared(t *testing.T) {
	name := "laboon.stub.test" + strconv.Itoa(os.Getpid())
	t.Cleanup(func() { deleteAppContainer(name) })
	saved := appContainerSID
	t.Cleanup(func() { appContainerSID = saved })
	appContainerSID = func() (*windows.SID, error) { return ensureAppContainer(name) }

	job, err := newJob(0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(job)
	sec, err := windows.CreateFileMapping(windows.InvalidHandle, nil, windows.PAGE_READWRITE, 0, chunkLen, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(sec)
	var evs [2]windows.Handle
	for i := range evs {
		if evs[i], err = windows.CreateEvent(nil, 0, 0, nil); err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(evs[i])
	}

	const supervisors, starts = 4, 25
	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		failed []error
		first  uint64
	)
	start := func() {
		sp, err := startStub(job, []windows.Handle{sec, evs[0], evs[1]}, 0)
		if err != nil {
			mu.Lock()
			failed = append(failed, err)
			mu.Unlock()
			return
		}
		windows.TerminateProcess(sp.proc, 1)
		sp.close()
	}
	start()
	first = profileFolderID(t, name)
	for range supervisors {
		wg.Go(func() {
			for range starts {
				start()
			}
		})
	}
	wg.Wait()
	if len(failed) > 0 {
		t.Errorf("%d of %d stubs failed to start, first: %v", len(failed), 1+supervisors*starts, failed[0])
	}
	if id := profileFolderID(t, name); id != first {
		t.Fatalf("profile folder replaced: id %#x, was %#x", id, first)
	}
}

// profileFolderID is the file ID of the AppContainer name's profile folder.
func profileFolderID(t *testing.T, name string) uint64 {
	t.Helper()
	sid, err := ensureAppContainer(name)
	if err != nil {
		t.Fatal(err)
	}
	s, err := windows.UTF16PtrFromString(sid.String())
	if err != nil {
		t.Fatal(err)
	}
	var path *uint16
	if hr, _, _ := procGetAppContainerFolderPath.Call(uintptr(unsafe.Pointer(s)), uintptr(unsafe.Pointer(&path))); hr != 0 {
		t.Fatalf("GetAppContainerFolderPath: hresult %#x", hr)
	}
	defer windows.CoTaskMemFree(unsafe.Pointer(path))
	h, err := windows.CreateFile(path, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		t.Fatal(err)
	}
	return uint64(fi.FileIndexHigh)<<32 | uint64(fi.FileIndexLow)
}

func deleteAppContainer(name string) {
	if p, err := windows.UTF16PtrFromString(name); err == nil {
		modUserenv.NewProc("DeleteAppContainerProfile").Call(uintptr(unsafe.Pointer(p)))
	}
}
