//go:build windows

package main

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// assertFrozen checks that every thread of the stubs monitor started is
// suspended: suspending one again reports an earlier suspension, and is
// undone at once.
func assertFrozen(t *testing.T, monitor int) {
	t.Helper()
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS|windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(snap)
	stubs := map[uint32]bool{}
	pe := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err := windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
		if pe.ParentProcessID == uint32(monitor) {
			stubs[pe.ProcessID] = true
		}
	}
	threads := 0
	te := windows.ThreadEntry32{Size: uint32(unsafe.Sizeof(windows.ThreadEntry32{}))}
	for err := windows.Thread32First(snap, &te); err == nil; err = windows.Thread32Next(snap, &te) {
		if !stubs[te.OwnerProcessID] {
			continue
		}
		h, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, te.ThreadID)
		if err != nil {
			continue
		}
		prev, _, _ := procSuspendThread.Call(uintptr(h))
		if uint32(prev) != 0xffffffff {
			windows.ResumeThread(h)
		}
		windows.CloseHandle(h)
		if uint32(prev) == 0xffffffff {
			continue // it has exited
		}
		if prev == 0 {
			t.Errorf("thread %d of stub %d runs while paused", te.ThreadID, te.OwnerProcessID)
		}
		threads++
	}
	if threads == 0 {
		t.Fatalf("no stub threads of monitor %d", monitor)
	}
}
