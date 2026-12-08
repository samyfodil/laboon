//go:build windows

package sandbox

import (
	"fmt"
	"os"
	"strconv"
	"sync"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Stubs start in their AppContainer without its profile, which lives in the
// user's registry hive and is gone while no logon session of the user holds
// it: supervisors starting stubs at once, in an AppContainer with no profile,
// start every one in it, and none makes the profile.
func TestStubNeedsNoProfile(t *testing.T) {
	sid, err := deriveAppContainerSID("laboon.stub.test" + strconv.Itoa(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	if hasProfile(sid) {
		t.Fatal("the test's AppContainer has a profile")
	}
	saved := appContainerSID
	t.Cleanup(func() { appContainerSID = saved })
	appContainerSID = func() (*windows.SID, error) { return sid, nil }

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
	)
	for range supervisors {
		wg.Go(func() {
			for range starts {
				sp, err := startStub(job, []windows.Handle{sec, evs[0], evs[1]}, 0)
				if err == nil {
					err = inAppContainer(sp.proc, sid)
					windows.TerminateProcess(sp.proc, 1)
					sp.close()
				}
				if err != nil {
					mu.Lock()
					failed = append(failed, err)
					mu.Unlock()
				}
			}
		})
	}
	wg.Wait()
	if len(failed) > 0 {
		t.Errorf("%d of %d stubs failed, first: %v", len(failed), supervisors*starts, failed[0])
	}
	if hasProfile(sid) {
		t.Fatal("starting stubs made the AppContainer's profile")
	}
}

// inAppContainer checks that process p runs in the AppContainer sid.
func inAppContainer(p windows.Handle, sid *windows.SID) error {
	var tok windows.Token
	if err := windows.OpenProcessToken(p, windows.TOKEN_QUERY, &tok); err != nil {
		return err
	}
	defer tok.Close()
	const tokenAppContainerSid = 31
	var b [16]uint64
	var n uint32
	if err := windows.GetTokenInformation(tok, tokenAppContainerSid, (*byte)(unsafe.Pointer(&b[0])), uint32(unsafe.Sizeof(b)), &n); err != nil {
		return err
	}
	got := *(**windows.SID)(unsafe.Pointer(&b[0]))
	if got == nil || !got.Equals(sid) {
		return fmt.Errorf("stub in AppContainer %v, want %v", got, sid)
	}
	return nil
}

// hasProfile reports whether sid's AppContainer has a profile.
func hasProfile(sid *windows.SID) bool {
	s, err := windows.UTF16PtrFromString(sid.String())
	if err != nil {
		return false
	}
	var path *uint16
	if hr, _, _ := modUserenv.NewProc("GetAppContainerFolderPath").Call(uintptr(unsafe.Pointer(s)), uintptr(unsafe.Pointer(&path))); hr != 0 {
		return false
	}
	windows.CoTaskMemFree(unsafe.Pointer(path))
	return true
}
