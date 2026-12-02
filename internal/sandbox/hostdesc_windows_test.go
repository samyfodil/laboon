package sandbox

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var procGetProcessHandleCount = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessHandleCount")

// hostNofileLimit is the most handles a Windows process can hold, 2^24.
func hostNofileLimit() uint64 { return 1 << 24 }

// hostDescriptors is the number of handles the test process has open.
func hostDescriptors() int {
	var n uint32
	if r, _, _ := procGetProcessHandleCount.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&n))); r == 0 {
		return -1
	}
	return int(n)
}
