package sandbox

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procGetProcessAffinityMask = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessAffinityMask")
	procSetProcessAffinityMask = windows.NewLazySystemDLL("kernel32.dll").NewProc("SetProcessAffinityMask")
)

// stubSpin: a Windows stub reads its own affinity, so the test sees it only
// through the guest still running.
func stubSpin() uint64 { return 0 }

// pinOneCPU confines this process, and so the processes it starts, to one CPU
// until the returned func runs.
func pinOneCPU(t *testing.T) func() {
	self := windows.CurrentProcess()
	var mask, sys uintptr
	if r, _, err := procGetProcessAffinityMask.Call(uintptr(self), uintptr(unsafe.Pointer(&mask)), uintptr(unsafe.Pointer(&sys))); r == 0 {
		t.Fatal(err)
	}
	if r, _, err := procSetProcessAffinityMask.Call(uintptr(self), mask&-mask); r == 0 {
		t.Fatal(err)
	}
	return func() { procSetProcessAffinityMask.Call(uintptr(self), mask) }
}
