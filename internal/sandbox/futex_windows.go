//go:build windows

package sandbox

import (
	"sync/atomic"

	"golang.org/x/sys/windows"
)

// sectionKeys numbers the sections made for shared anonymous memory; a file
// section is named by its file instead.
var sectionKeys atomic.Uint64

func init() { sectionKeys.Store(1 << 63) }

// futexFileKey names the file behind h for shared futexes: its volume and file
// index, as Linux keys a shared futex by inode.
func futexFileKey(h windows.Handle) uint64 {
	var fi windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &fi) != nil {
		return sectionKeys.Add(1)
	}
	k := uint64(fi.VolumeSerialNumber)<<32 ^ uint64(fi.FileIndexHigh)<<16 ^ uint64(fi.FileIndexLow)
	return k&^(1<<63) | 1
}
