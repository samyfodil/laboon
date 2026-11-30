package hostfs

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// nlinkFloor is the least link count a stat reports: a live object has at
// least one, and the host may carry no count.
const nlinkFloor = 1

// holdDirOpen is unset: an open directory stops every directory above it
// from being renamed, so a held directory is kept by identity.
const holdDirOpen = false

// unlinkedPin reports whether f's file has had its last name removed: a
// POSIX delete leaves the open file delete-pending.
func unlinkedPin(f *os.File) bool { return deletePending(windows.Handle(f.Fd())) }

// deletePending is whether the object h is open on has lost its last name.
func deletePending(h windows.Handle) bool {
	var si struct {
		alloc, eof     int64
		links          uint32
		pending, isDir bool
	}
	if windows.GetFileInformationByHandleEx(h, windows.FileStandardInfo, (*byte)(unsafe.Pointer(&si)), uint32(unsafe.Sizeof(si))) != nil {
		return false
	}
	return si.pending
}
