package sandbox

import (
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows reports a set of its clock only to top-level windows
// (WM_TIMECHANGE): the watch is a hidden one of its own, on a thread that
// pumps its messages while it lives.

const (
	wmDestroy    = 0x0002
	wmClose      = 0x0010
	wmTimeChange = 0x001e
)

var (
	modUser32            = windows.NewLazySystemDLL("user32.dll")
	procRegisterClassExW = modUser32.NewProc("RegisterClassExW")
	procCreateWindowExW  = modUser32.NewProc("CreateWindowExW")
	procDefWindowProcW   = modUser32.NewProc("DefWindowProcW")
	procGetMessageW      = modUser32.NewProc("GetMessageW")
	procDispatchMessageW = modUser32.NewProc("DispatchMessageW")
	procPostMessageW     = modUser32.NewProc("PostMessageW")
	procPostQuitMessage  = modUser32.NewProc("PostQuitMessage")

	clockClassOnce sync.Once
	clockClass     *uint16
	clockSetFns    sync.Map // window -> func()
)

type wndClassEx struct {
	size, style                   uint32
	wndProc                       uintptr
	clsExtra, wndExtra            int32
	instance, icon, cursor, bkgnd windows.Handle
	menuName, className           *uint16
	iconSm                        windows.Handle
}

type winMsg struct {
	hwnd    windows.HWND
	message uint32
	wparam  uintptr
	lparam  uintptr
	time    uint32
	pt      [2]int32
	private uint32
}

func clockWndProc(hwnd, msg, wparam, lparam uintptr) uintptr {
	switch msg {
	case wmTimeChange:
		if f, ok := clockSetFns.Load(hwnd); ok {
			f.(func())()
		}
		return 0
	case wmDestroy:
		clockSetFns.Delete(hwnd)
		procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, msg, wparam, lparam)
	return r
}

func registerClockClass() *uint16 {
	clockClassOnce.Do(func() {
		name, err := windows.UTF16PtrFromString("laboonClockSet")
		if err != nil {
			return
		}
		var inst windows.Handle
		if windows.GetModuleHandleEx(0, nil, &inst) != nil {
			return
		}
		wc := wndClassEx{wndProc: windows.NewCallback(clockWndProc), instance: inst, className: name}
		wc.size = uint32(unsafe.Sizeof(wc))
		if r, _, _ := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r != 0 {
			clockClass = name
		}
	})
	return clockClass
}

// watchHostClockSet calls set on each set of the host's clock, until the
// returned stop.
func watchHostClockSet(set func()) (stop func()) {
	class := registerClockClass()
	if class == nil {
		return nil
	}
	made := make(chan uintptr)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		hwnd, _, _ := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(class)), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
		if hwnd != 0 {
			clockSetFns.Store(hwnd, set)
		}
		made <- hwnd
		if hwnd == 0 {
			return
		}
		var m winMsg
		for {
			if r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0); int32(r) <= 0 {
				return
			}
			procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
		}
	}()
	hwnd := <-made
	if hwnd == 0 {
		return nil
	}
	return func() { procPostMessageW.Call(hwnd, wmClose, 0, 0) }
}
