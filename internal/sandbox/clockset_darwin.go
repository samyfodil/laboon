package sandbox

import (
	"os"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

var (
	notifyOnce   sync.Once
	notifyRegFd  *ffiCall // notify_register_file_descriptor
	notifyCancel *ffiCall // notify_cancel
)

func initNotify() bool {
	notifyOnce.Do(func() {
		lib, err := ffiOpenLibSystem()
		if err != nil {
			return
		}
		reg, err := ffiPrep(lib, "notify_register_file_descriptor", ffiU32, ffiPtr, ffiPtr, ffiS32, ffiPtr)
		if err != nil {
			return
		}
		cancel, err := ffiPrep(lib, "notify_cancel", ffiU32, ffiS32)
		if err != nil {
			return
		}
		notifyRegFd, notifyCancel = reg, cancel
	})
	return notifyCancel != nil
}

// clockSetName is the notification Darwin posts when its clock is set
// (kNotifyClockSet).
var clockSetName = []byte("com.apple.system.clock_set\x00")

// watchHostClockSet calls set on each set of the host's clock, until the
// returned stop: the clock-set notification, delivered to a descriptor.
func watchHostClockSet(set func()) (stop func()) {
	if !initNotify() {
		return nil
	}
	name := unsafe.Pointer(&clockSetName[0])
	var fd, token, flags int32
	fdp, tokp := unsafe.Pointer(&fd), unsafe.Pointer(&token)
	var ret uint32
	notifyRegFd.call(unsafe.Pointer(&ret), unsafe.Pointer(&name), unsafe.Pointer(&fdp), unsafe.Pointer(&flags), unsafe.Pointer(&tokp))
	if ret != 0 {
		return nil
	}
	cancel := func() {
		var r uint32
		notifyCancel.call(unsafe.Pointer(&r), unsafe.Pointer(&token))
	}
	// The registration closes its descriptor when cancelled: the watch reads
	// a duplicate of its own.
	own, err := unix.Dup(int(fd))
	if err != nil {
		cancel()
		return nil
	}
	unix.CloseOnExec(own)
	unix.SetNonblock(own, true)
	f := os.NewFile(uintptr(own), "clockset")
	go func() {
		var b [4]byte
		for {
			if n, err := f.Read(b[:]); n == 0 || err != nil {
				return
			}
			set()
		}
	}()
	return func() {
		cancel()
		f.Close()
	}
}
